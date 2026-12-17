// SPDX-License-Identifier: MIT
pragma solidity >=0.8.24 <0.10.0;

/**
 * @title MixGuardTreasury
 * @notice Spend-capped BNB Chain treasury & agent dispatch contract designed to be
 *         operated exclusively over the Nym 5-hop mixnet (network-layer metadata privacy).
 * @dev    Nym hides the operator/agent IP address and network metadata from RPC providers.
 *         On-chain addresses, amounts, and calldata remain public on BNB Smart Chain.
 */
contract MixGuardTreasury {
    struct DispatchRecord {
        address caller;
        address recipient;
        uint256 amountWei;
        bytes32 routeProofHash;
        uint256 timestamp;
        string memo;
    }

    error Unauthorized();
    error ContractPaused();
    error InvalidAddress();
    error InvalidPolicy();
    error InvalidAmount();
    error ExceedsPerTxCap(uint256 requested, uint256 cap);
    error ExceedsDailyCap(uint256 requested, uint256 remaining);
    error InsufficientBalance(uint256 requested, uint256 available);
    error TransferFailed();
    error ReentrancyBlocked();
    error MemoTooLong();

    event PolicyUpdated(address indexed agent, uint256 maxPerTxWei, uint256 dailyCapWei);
    event PauseToggled(bool paused);
    event TreasuryFunded(address indexed sender, uint256 amountWei);
    event PrivateDispatchRecorded(
        uint256 indexed dispatchId,
        address indexed caller,
        address indexed recipient,
        uint256 amountWei,
        bytes32 routeProofHash,
        string memo
    );
    event EmergencyWithdrawal(address indexed to, uint256 amountWei);

    address public owner;
    address public agent;
    bool public paused;
    uint256 public maxPerTxWei;
    uint256 public dailyCapWei;
    uint256 public totalDispatches;
    bytes32 public lastRouteProofHash;
    uint256 public lastDispatchTimestamp;

    uint256 private locked = 1;

    mapping(uint256 => uint256) public dailySpentWei;
    mapping(uint256 => DispatchRecord) public dispatches;

    modifier onlyOwner() {
        if (msg.sender != owner) revert Unauthorized();
        _;
    }

    modifier onlyAuthorized() {
        if (msg.sender != owner && msg.sender != agent) revert Unauthorized();
        _;
    }

    modifier whenNotPaused() {
        if (paused) revert ContractPaused();
        _;
    }

    modifier nonReentrant() {
        if (locked != 1) revert ReentrancyBlocked();
        locked = 2;
        _;
        locked = 1;
    }

    constructor(address _agent, uint256 _maxPerTxWei, uint256 _dailyCapWei) payable {
        if (_agent == address(0)) revert InvalidAddress();
        if (_maxPerTxWei == 0 || _dailyCapWei == 0 || _maxPerTxWei > _dailyCapWei) {
            revert InvalidPolicy();
        }
        owner = msg.sender;
        agent = _agent;
        maxPerTxWei = _maxPerTxWei;
        dailyCapWei = _dailyCapWei;
        emit PolicyUpdated(_agent, _maxPerTxWei, _dailyCapWei);
        if (msg.value > 0) {
            emit TreasuryFunded(msg.sender, msg.value);
        }
    }

    receive() external payable {
        if (msg.value > 0) {
            emit TreasuryFunded(msg.sender, msg.value);
        }
    }

    function setPolicy(address _agent, uint256 _maxPerTxWei, uint256 _dailyCapWei) external onlyOwner {
        if (_agent == address(0)) revert InvalidAddress();
        if (_maxPerTxWei == 0 || _dailyCapWei == 0 || _maxPerTxWei > _dailyCapWei) {
            revert InvalidPolicy();
        }
        agent = _agent;
        maxPerTxWei = _maxPerTxWei;
        dailyCapWei = _dailyCapWei;
        emit PolicyUpdated(_agent, _maxPerTxWei, _dailyCapWei);
    }

    function setPaused(bool _paused) external onlyOwner {
        paused = _paused;
        emit PauseToggled(_paused);
    }

    /**
     * @notice Records a mixnet-routed audit/heartbeat dispatch without moving funds.
     */
    function recordPrivateDispatch(
        bytes32 routeProofHash,
        string calldata memo
    ) external onlyAuthorized whenNotPaused returns (uint256 dispatchId) {
        if (bytes(memo).length > 160) revert MemoTooLong();
        dispatchId = ++totalDispatches;
        lastRouteProofHash = routeProofHash;
        lastDispatchTimestamp = block.timestamp;
        dispatches[dispatchId] = DispatchRecord({
            caller: msg.sender,
            recipient: address(0),
            amountWei: 0,
            routeProofHash: routeProofHash,
            timestamp: block.timestamp,
            memo: memo
        });
        emit PrivateDispatchRecorded(dispatchId, msg.sender, address(0), 0, routeProofHash, memo);
    }

    /**
     * @notice Executes a spend-capped treasury payout submitted over the Nym mixnet.
     */
    function executeCappedPayout(
        address payable recipient,
        uint256 amountWei,
        bytes32 routeProofHash,
        string calldata memo
    ) external onlyAuthorized whenNotPaused nonReentrant returns (uint256 dispatchId) {
        if (recipient == address(0)) revert InvalidAddress();
        if (amountWei == 0) revert InvalidAmount();
        if (bytes(memo).length > 160) revert MemoTooLong();
        if (amountWei > maxPerTxWei) revert ExceedsPerTxCap(amountWei, maxPerTxWei);

        uint256 dayBucket = block.timestamp / 1 days;
        uint256 spentToday = dailySpentWei[dayBucket];
        uint256 remaining = dailyCapWei > spentToday ? dailyCapWei - spentToday : 0;
        if (amountWei > remaining) {
            revert ExceedsDailyCap(amountWei, remaining);
        }
        if (address(this).balance < amountWei) {
            revert InsufficientBalance(amountWei, address(this).balance);
        }

        // Effects before interaction
        dailySpentWei[dayBucket] = spentToday + amountWei;
        dispatchId = ++totalDispatches;
        lastRouteProofHash = routeProofHash;
        lastDispatchTimestamp = block.timestamp;
        dispatches[dispatchId] = DispatchRecord({
            caller: msg.sender,
            recipient: recipient,
            amountWei: amountWei,
            routeProofHash: routeProofHash,
            timestamp: block.timestamp,
            memo: memo
        });

        emit PrivateDispatchRecorded(dispatchId, msg.sender, recipient, amountWei, routeProofHash, memo);

        (bool ok, ) = recipient.call{value: amountWei}("");
        if (!ok) revert TransferFailed();
    }

    function emergencyWithdraw(address payable to, uint256 amountWei) external onlyOwner nonReentrant {
        if (to == address(0)) revert InvalidAddress();
        if (amountWei == 0) revert InvalidAmount();
        if (address(this).balance < amountWei) {
            revert InsufficientBalance(amountWei, address(this).balance);
        }
        emit EmergencyWithdrawal(to, amountWei);
        (bool ok, ) = to.call{value: amountWei}("");
        if (!ok) revert TransferFailed();
    }

    function getTreasurySummary()
        external
        view
        returns (
            address _owner,
            address _agent,
            bool _paused,
            uint256 _balanceWei,
            uint256 _maxPerTxWei,
            uint256 _dailyCapWei,
            uint256 _todaySpentWei,
            uint256 _totalDispatches,
            bytes32 _lastRouteProofHash,
            uint256 _lastDispatchTimestamp
        )
    {
        uint256 dayBucket = block.timestamp / 1 days;
        return (
            owner,
            agent,
            paused,
            address(this).balance,
            maxPerTxWei,
            dailyCapWei,
            dailySpentWei[dayBucket],
            totalDispatches,
            lastRouteProofHash,
            lastDispatchTimestamp
        );
    }
}
