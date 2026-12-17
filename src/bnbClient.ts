import {
  FetchRequest,
  JsonRpcProvider,
  Contract,
  Wallet,
  type GetUrlResponse,
  type FetchCancelSignal,
} from 'ethers';
import { createPublicClient, custom, defineChain, type PublicClient } from 'viem';
import { MixGuardFirewall } from './firewall.js';

export const bscTestnetChain = defineChain({
  id: 97,
  name: 'BNB Smart Chain Testnet',
  nativeCurrency: { name: 'tBNB', symbol: 'tBNB', decimals: 18 },
  rpcUrls: {
    default: { http: ['https://bsc-testnet-rpc.publicnode.com'] },
  },
  blockExplorers: {
    default: { name: 'BscScan Testnet', url: 'https://testnet.bscscan.com' },
  },
  testnet: true,
});

export const ERC20_MIN_ABI = [
  {
    type: 'function',
    name: 'symbol',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'string' }],
  },
  {
    type: 'function',
    name: 'decimals',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'uint8' }],
  },
  {
    type: 'function',
    name: 'totalSupply',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'balanceOf',
    stateMutability: 'view',
    inputs: [{ name: 'account', type: 'address' }],
    outputs: [{ name: '', type: 'uint256' }],
  },
] as const;

export const MIXGUARD_TREASURY_ABI = [
  {
    type: 'function',
    name: 'owner',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'address' }],
  },
  {
    type: 'function',
    name: 'agent',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'address' }],
  },
  {
    type: 'function',
    name: 'paused',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'bool' }],
  },
  {
    type: 'function',
    name: 'totalDispatches',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'recordPrivateDispatch',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'routeProofHash', type: 'bytes32' },
      { name: 'memo', type: 'string' },
    ],
    outputs: [{ name: 'dispatchId', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'executeCappedPayout',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'recipient', type: 'address' },
      { name: 'amountWei', type: 'uint256' },
      { name: 'routeProofHash', type: 'bytes32' },
      { name: 'memo', type: 'string' },
    ],
    outputs: [{ name: 'dispatchId', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'getTreasurySummary',
    stateMutability: 'view',
    inputs: [],
    outputs: [
      { name: '_owner', type: 'address' },
      { name: '_agent', type: 'address' },
      { name: '_paused', type: 'bool' },
      { name: '_balanceWei', type: 'uint256' },
      { name: '_maxPerTxWei', type: 'uint256' },
      { name: '_dailyCapWei', type: 'uint256' },
      { name: '_todaySpentWei', type: 'uint256' },
      { name: '_totalDispatches', type: 'uint256' },
      { name: '_lastRouteProofHash', type: 'bytes32' },
      { name: '_lastDispatchTimestamp', type: 'uint256' },
    ],
  },
] as const;

/**
 * Builds an ethers v6 GetUrlFunc backed strictly by MixGuardFirewall (and Nym mixFetch).
 * Guarantees every ethers RPC request respects host allowlist + fail-closed policy.
 */
export function createFirewallEthersGetUrl(firewall: MixGuardFirewall) {
  return async (req: FetchRequest, cancel?: FetchCancelSignal): Promise<GetUrlResponse> => {
    const controller = new AbortController();
    if (cancel) {
      cancel.addListener(() => controller.abort());
    }

    const headers: Record<string, string> = {};
    for (const [k, v] of Object.entries(req.headers)) {
      headers[k] = String(v);
    }

    const body = req.body ? new Uint8Array(req.body) : undefined;
    const response = await firewall.fetch(req.url, {
      method: req.method,
      headers,
      body,
      signal: controller.signal,
    });

    const respHeaders: Record<string, string> = {};
    response.headers.forEach((value, key) => {
      respHeaders[key.toLowerCase()] = value;
    });

    const buf = new Uint8Array(await response.arrayBuffer());
    return {
      statusCode: response.status,
      statusMessage: response.statusText,
      headers: respHeaders,
      body: buf,
    };
  };
}

/**
 * Creates an ethers v6 JsonRpcProvider routed exclusively through Nym via MixGuardFirewall.
 */
export function createMixEthersProvider(
  rpcUrl: string,
  chainId: number,
  firewall: MixGuardFirewall
): JsonRpcProvider {
  const request = new FetchRequest(rpcUrl);
  request.timeout = 35_000;
  request.getUrlFunc = createFirewallEthersGetUrl(firewall);
  return new JsonRpcProvider(request, chainId, { staticNetwork: true });
}

/**
 * Creates a viem PublicClient routed exclusively through Nym via MixGuardFirewall.
 */
export function createMixViemClient(rpcUrl: string, firewall: MixGuardFirewall): PublicClient {
  let nextId = 1;
  return createPublicClient({
    chain: bscTestnetChain,
    transport: custom({
      async request({ method, params }) {
        const res = await firewall.fetch(rpcUrl, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: nextId++,
            method,
            params: params ?? [],
          }),
        });
        if (!res.ok) {
          throw new Error(`BSC RPC HTTP ${res.status} (${method})`);
        }
        const payload = (await res.json()) as {
          result?: unknown;
          error?: { code?: number; message?: string };
        };
        if (payload.error) {
          throw new Error(
            `BSC RPC error ${payload.error.code ?? ''}: ${payload.error.message ?? 'unknown'}`
          );
        }
        return payload.result;
      },
    }),
  });
}

export function createTreasuryContract(
  address: string,
  runner: JsonRpcProvider | Wallet
): Contract {
  return new Contract(address, MIXGUARD_TREASURY_ABI, runner);
}
