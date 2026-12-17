export type RouteMode = 'mixnet' | 'clearnet';
export type FailurePolicy = 'fail-closed' | 'fail-open';

export interface OutboundFlowSpec {
  id: string;
  name: string;
  destination: string;
  host: string;
  protocol: 'HTTPS' | 'WSS' | 'OS-DNS';
  route: RouteMode;
  purpose: string;
  clearnetReason?: string;
}

export interface MixGuardConfig {
  privacyEnabled: boolean;
  failurePolicy: FailurePolicy;
  chainId: number;
  chainName: string;
  rpcUrl: string;
  explorerBaseUrl: string;
  treasuryAddress: string;
  usdcMockAddress: string;
  echoUrls: string[];
  priceFeedUrl: string;
  maxConcurrentMixRequests: number;
  requestTimeoutMs: number;
  disableCoverTraffic: boolean;
}

export const BSC_TESTNET_DEFAULTS = {
  chainId: 97,
  chainName: 'BNB Smart Chain Testnet',
  rpcUrl: 'https://bsc-testnet-rpc.publicnode.com',
  explorerBaseUrl: 'https://testnet.bscscan.com',
  // Official BNB Privacy Hackathon BSC Testnet USDCMock token
  usdcMockAddress: '0xf468c93b4f9c5fc72698d0674b7c5c61ced124dc',
  echoUrls: [
    'https://api.ipify.org',
    'https://icanhazip.com',
    'https://checkip.amazonaws.com',
  ],
  priceFeedUrl: 'https://api.coingecko.com/api/v3/simple/price?ids=binancecoin&vs_currencies=usd',
} as const;

export const OUTBOUND_FLOWS: OutboundFlowSpec[] = [
  {
    id: 'nym-topology',
    name: 'Nym Network Topology & Exit Discovery',
    destination: 'https://validator.nymtech.net',
    host: 'validator.nymtech.net',
    protocol: 'HTTPS',
    route: 'clearnet',
    purpose: 'Fetch Nym network directory, epoch mixnode keys, and IPR candidates',
    clearnetReason:
      'Required tunnel bootstrap: the Nym client must fetch topology before constructing Sphinx packets.',
  },
  {
    id: 'nym-entry-gateway',
    name: 'Nym Entry Gateway WebSocket',
    destination: 'wss://<selected-entry-gateway>:9001',
    host: '<selected-entry-gateway>',
    protocol: 'WSS',
    route: 'clearnet',
    purpose: 'Carry Sphinx-encrypted mixnet packets to the first hop',
    clearnetReason:
      'Required tunnel transport: the entry gateway sees client IP but never sees destination hosts or payloads.',
  },
  {
    id: 'bsc-rpc-ethers',
    name: 'BSC Testnet JSON-RPC (ethers v6 mixGetUrl)',
    destination: BSC_TESTNET_DEFAULTS.rpcUrl,
    host: new URL(BSC_TESTNET_DEFAULTS.rpcUrl).hostname,
    protocol: 'HTTPS',
    route: 'mixnet',
    purpose:
      'Wallet balance queries, nonce/gas lookup, contract bytecode checks, and signed eth_sendRawTransaction broadcasts',
  },
  {
    id: 'bsc-rpc-viem',
    name: 'BSC Testnet JSON-RPC (viem custom mixFetch transport)',
    destination: BSC_TESTNET_DEFAULTS.rpcUrl,
    host: new URL(BSC_TESTNET_DEFAULTS.rpcUrl).hostname,
    protocol: 'HTTPS',
    route: 'mixnet',
    purpose:
      'Block head sync (eth_blockNumber) and smart contract state reads (USDCMock.totalSupply & MixGuardTreasury.getTreasurySummary)',
  },
  {
    id: 'price-feed',
    name: 'BNB/USDT Spot Reference Feed',
    destination: BSC_TESTNET_DEFAULTS.priceFeedUrl,
    host: new URL(BSC_TESTNET_DEFAULTS.priceFeedUrl).hostname,
    protocol: 'HTTPS',
    route: 'mixnet',
    purpose: 'Fetch BNB/USDT mark price for treasury USD exposure estimation without leaking operator IP',
  },
  {
    id: 'echo-ip-mixnet',
    name: 'Source-IP Echo Verification (Mixnet Path)',
    destination: 'https://api.ipify.org (fallbacks: icanhazip.com, checkip.amazonaws.com)',
    host: new URL(BSC_TESTNET_DEFAULTS.echoUrls[0]).hostname,
    protocol: 'HTTPS',
    route: 'mixnet',
    purpose: 'Positive proof that outbound HTTPS exits via a Nym IP Packet Router rather than client IP',
  },
  {
    id: 'echo-ip-baseline',
    name: 'Source-IP & Latency Direct Baseline (Report Only)',
    destination: `${BSC_TESTNET_DEFAULTS.echoUrls[0]} + ${BSC_TESTNET_DEFAULTS.rpcUrl} (baseline phase)`,
    host: `${new URL(BSC_TESTNET_DEFAULTS.echoUrls[0]).hostname}, ${new URL(BSC_TESTNET_DEFAULTS.rpcUrl).hostname}`,
    protocol: 'HTTPS',
    route: 'clearnet',
    purpose: 'Compare exit IP and median latency against clearnet baseline after the app phase completes',
    clearnetReason:
      'Executed exclusively during the explicit post-app baseline measurement phase of the Routing Report; never used in production app flows.',
  },
  {
    id: 'os-dns-bootstrap',
    name: 'OS DNS Resolution (Bootstrap Only)',
    destination: 'Local OS / system resolver (UDP/53 or DoH)',
    host: 'system-resolver',
    protocol: 'OS-DNS',
    route: 'clearnet',
    purpose: 'Resolve validator.nymtech.net and selected entry gateway hostnames during tunnel setup',
    clearnetReason:
      'OS-level DNS for bootstrap hosts only; routed application hostnames (BSC RPC, CoinGecko API, echo IP) are resolved inside the Nym exit IPR, not by the local OS.',
  },
];

export const ROUTED_HOSTS: ReadonlySet<string> = new Set([
  ...OUTBOUND_FLOWS.filter((f) => f.route === 'mixnet').map((f) => f.host),
  ...BSC_TESTNET_DEFAULTS.echoUrls.map((u) => new URL(u).hostname),
]);

export function resolveConfig(overrides: Partial<MixGuardConfig> = {}): MixGuardConfig {
  const privacyFlagEnv = process.env.MIXGUARD_PRIVACY_ENABLED;
  const privacyEnabled =
    overrides.privacyEnabled ??
    (privacyFlagEnv !== undefined ? privacyFlagEnv !== 'false' && privacyFlagEnv !== '0' : true);

  const policyEnv = process.env.MIXGUARD_FAILURE_POLICY as FailurePolicy | undefined;
  const failurePolicy: FailurePolicy =
    overrides.failurePolicy ?? (policyEnv === 'fail-open' ? 'fail-open' : 'fail-closed');

  return {
    privacyEnabled,
    failurePolicy,
    chainId: overrides.chainId ?? BSC_TESTNET_DEFAULTS.chainId,
    chainName: overrides.chainName ?? BSC_TESTNET_DEFAULTS.chainName,
    rpcUrl: overrides.rpcUrl ?? process.env.BSC_TESTNET_RPC_URL ?? BSC_TESTNET_DEFAULTS.rpcUrl,
    explorerBaseUrl: overrides.explorerBaseUrl ?? BSC_TESTNET_DEFAULTS.explorerBaseUrl,
    treasuryAddress:
      overrides.treasuryAddress ??
      process.env.MIXGUARD_TREASURY_ADDRESS ??
      '0x0000000000000000000000000000000000000000',
    usdcMockAddress: overrides.usdcMockAddress ?? BSC_TESTNET_DEFAULTS.usdcMockAddress,
    echoUrls: overrides.echoUrls ?? [...BSC_TESTNET_DEFAULTS.echoUrls],
    priceFeedUrl: overrides.priceFeedUrl ?? BSC_TESTNET_DEFAULTS.priceFeedUrl,
    maxConcurrentMixRequests: overrides.maxConcurrentMixRequests ?? 2,
    requestTimeoutMs: overrides.requestTimeoutMs ?? 35_000,
    disableCoverTraffic: overrides.disableCoverTraffic ?? false,
  };
}

export function buildRoutedHosts(config: MixGuardConfig): ReadonlySet<string> {
  return new Set([
    ...ROUTED_HOSTS,
    new URL(config.rpcUrl).hostname,
    new URL(config.priceFeedUrl).hostname,
    ...config.echoUrls.map((u) => new URL(u).hostname),
  ]);
}

/**
 * Per Nym integration guidance: ALWAYS log resolved routing config at startup even when
 * the privacy flag is disabled, so "switched off" and "never ran" never produce identical silence.
 */
export function formatStartupConfigLog(config: MixGuardConfig): string {
  return JSON.stringify({
    event: 'mixguard_startup_config',
    privacyEnabled: config.privacyEnabled,
    failurePolicy: config.failurePolicy,
    chainId: config.chainId,
    rpcHost: new URL(config.rpcUrl).hostname,
    routedHosts: [...buildRoutedHosts(config)],
    maxConcurrentMixRequests: config.maxConcurrentMixRequests,
    requestTimeoutMs: config.requestTimeoutMs,
    disableCoverTraffic: config.disableCoverTraffic,
  });
}
