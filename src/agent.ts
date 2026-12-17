import { formatEther, keccak256, toUtf8Bytes, Wallet } from 'ethers';
import {
  ERC20_MIN_ABI,
  MIXGUARD_TREASURY_ABI,
  createMixEthersProvider,
  createMixViemClient,
  createTreasuryContract,
} from './bnbClient.js';
import type { MixGuardConfig } from './config.js';
import { MixGuardFirewall, isValidIpAddress } from './firewall.js';

export interface TreasurySnapshot {
  blockNumber: bigint;
  treasuryAddress: string;
  owner: string;
  agent: string;
  paused: boolean;
  balanceWei: bigint;
  balanceBnb: string;
  maxPerTxWei: bigint;
  dailyCapWei: bigint;
  todaySpentWei: bigint;
  totalDispatches: bigint;
  lastRouteProofHash: string;
  usdcMockTotalSupply: bigint;
  bnbSpotUsd?: string;
}

export class MixGuardBnbAgent {
  private readonly config: MixGuardConfig;
  private readonly firewall: MixGuardFirewall;
  public readonly ethersProvider;
  public readonly viemClient;

  constructor(config: MixGuardConfig, firewall: MixGuardFirewall) {
    this.config = config;
    this.firewall = firewall;
    this.ethersProvider = createMixEthersProvider(config.rpcUrl, config.chainId, firewall);
    this.viemClient = createMixViemClient(config.rpcUrl, firewall);
  }

  /**
   * Probes echo services over Nym mixnet (falling back across echo providers if an exit blocks one).
   */
  public async verifyExitIp(): Promise<{ echoUrl: string; exitIp: string; durationMs: number }> {
    let lastError: unknown;
    for (const url of this.config.echoUrls) {
      const t0 = performance.now();
      try {
        const res = await this.firewall.fetch(url);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const text = (await res.text()).trim();
        if (!isValidIpAddress(text)) {
          throw new Error(`Non-IP echo body: ${text.slice(0, 60)}`);
        }
        return { echoUrl: url, exitIp: text, durationMs: Math.round(performance.now() - t0) };
      } catch (err) {
        lastError = err;
      }
    }
    throw new Error(
      `All echo services failed over mixnet: ${lastError instanceof Error ? lastError.message : String(lastError)}`
    );
  }

  /**
   * Fetches BNB/USDT spot mark price over Nym mixnet without exposing operator IP.
   */
  public async fetchBnbSpotUsd(): Promise<string | undefined> {
    try {
      const res = await this.firewall.fetch(this.config.priceFeedUrl);
      if (!res.ok) return undefined;
      const data = (await res.json()) as { binancecoin?: { usd?: number }; price?: string };
      const val = data.binancecoin?.usd ?? (data.price ? Number(data.price) : undefined);
      return typeof val === 'number' && Number.isFinite(val) ? val.toFixed(2) : undefined;
    } catch {
      return undefined;
    }
  }

  /**
   * Reads live BSC Testnet state using BOTH viem (custom mixFetch transport) and
   * ethers v6 (mixGetUrl) over the Nym mixnet.
   */
  public async inspectTreasury(): Promise<TreasurySnapshot> {
    const blockNumber = await this.viemClient.getBlockNumber({ cacheTime: 0 });

    const usdcMockTotalSupply = (await this.viemClient.readContract({
      address: this.config.usdcMockAddress as `0x${string}`,
      abi: ERC20_MIN_ABI,
      functionName: 'totalSupply',
    })) as bigint;

    const summary = (await this.viemClient.readContract({
      address: this.config.treasuryAddress as `0x${string}`,
      abi: MIXGUARD_TREASURY_ABI,
      functionName: 'getTreasurySummary',
    })) as readonly [
      string,
      string,
      boolean,
      bigint,
      bigint,
      bigint,
      bigint,
      bigint,
      string,
      bigint,
    ];

    const bnbSpotUsd = await this.fetchBnbSpotUsd();

    return {
      blockNumber,
      treasuryAddress: this.config.treasuryAddress,
      owner: summary[0],
      agent: summary[1],
      paused: summary[2],
      balanceWei: summary[3],
      balanceBnb: formatEther(summary[3]),
      maxPerTxWei: summary[4],
      dailyCapWei: summary[5],
      todaySpentWei: summary[6],
      totalDispatches: summary[7],
      lastRouteProofHash: summary[8],
      usdcMockTotalSupply,
      bnbSpotUsd,
    };
  }

  /**
   * Computes a deterministic route-proof commitment linking the Nym exit gateway IP,
   * BSC Testnet chain ID, and audit timestamp, then signs and broadcasts
   * `recordPrivateDispatch` strictly through Nym mixnet (`eth_sendRawTransaction`).
   */
  public async broadcastPrivateDispatch(
    privateKey: string,
    exitIp: string,
    memo: string
  ): Promise<{ txHash: string; routeProofHash: string; durationMs: number }> {
    const wallet = new Wallet(privateKey, this.ethersProvider);
    const treasury = createTreasuryContract(this.config.treasuryAddress, wallet);
    const routeProofHash = keccak256(
      toUtf8Bytes(`mixguard-bnb|chain:${this.config.chainId}|exit:${exitIp}|memo:${memo}`)
    );

    const t0 = performance.now();
    const tx = await treasury.recordPrivateDispatch(routeProofHash, memo);
    const receipt = await tx.wait();
    const durationMs = Math.round(performance.now() - t0);

    return {
      txHash: receipt?.hash ?? tx.hash,
      routeProofHash,
      durationMs,
    };
  }

  /**
   * Executes a spend-capped treasury payout signed locally and broadcast
   * strictly through Nym mixnet (`eth_sendRawTransaction`).
   */
  public async broadcastCappedPayout(
    privateKey: string,
    recipient: string,
    amountWei: bigint,
    exitIp: string,
    memo: string
  ): Promise<{ txHash: string; routeProofHash: string; durationMs: number }> {
    const wallet = new Wallet(privateKey, this.ethersProvider);
    const treasury = createTreasuryContract(this.config.treasuryAddress, wallet);
    const routeProofHash = keccak256(
      toUtf8Bytes(
        `mixguard-payout|chain:${this.config.chainId}|to:${recipient}|wei:${amountWei.toString()}|exit:${exitIp}`
      )
    );

    const t0 = performance.now();
    const tx = await treasury.executeCappedPayout(recipient, amountWei, routeProofHash, memo);
    const receipt = await tx.wait();
    const durationMs = Math.round(performance.now() - t0);

    return {
      txHash: receipt?.hash ?? tx.hash,
      routeProofHash,
      durationMs,
    };
  }
}
