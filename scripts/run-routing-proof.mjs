/**
 * Fresh-process end-to-end Nym Routing Proof & BSC Testnet Agent Execution.
 *
 * Subscribes NodeBypassMonitor BEFORE setupMixTunnel(), executes ALL application
 * reads & signed BSC Testnet transactions strictly through Nym mixnet during the
 * `app` phase (verifying 0 direct TCP sockets), and ONLY THEN runs post-app direct
 * baselines so HTTP Keep-Alive sockets cannot hide a leak.
 */
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { JsonRpcProvider, Wallet, parseEther } from 'ethers';
import { createPublicClient, http } from 'viem';
import { setupMixTunnel, mixFetch, getTunnelState } from '@nymproject/mix-fetch';
import {
  BSC_TESTNET_DEFAULTS,
  buildRoutedHosts,
  formatStartupConfigLog,
  resolveConfig,
} from '../src/config.ts';
import {
  MixGuardFirewall,
  isValidIpAddress,
  median,
  redactClientIpForReport,
} from '../src/firewall.ts';
import { NodeBypassMonitor } from '../src/bypassMonitor.ts';
import { ERC20_MIN_ABI, bscTestnetChain } from '../src/bnbClient.ts';
import { MixGuardBnbAgent } from '../src/agent.ts';
import {
  buildDefaultOutboundFlows,
  renderRoutingReportMarkdown,
} from '../src/routingReport.ts';

function loadPrivateKey() {
  if (process.env.PRIVATE_KEY) return process.env.PRIVATE_KEY.trim();
  const localEnv = path.resolve(import.meta.dirname, '..', '.env');
  if (fs.existsSync(localEnv)) {
    const content = fs.readFileSync(localEnv, 'utf8');
    const match = content.match(/^PRIVATE_KEY=(.+)$/m);
    if (match) return match[1].trim().replace(/^['"]|['"]$/g, '');
  }
  throw new Error('PRIVATE_KEY environment variable (or repo-root .env) is required.');
}

function extractCspFromIndexHtml(rootDir) {
  const html = fs.readFileSync(path.join(rootDir, 'web', 'index.html'), 'utf8');
  const m = html.match(/http-equiv="Content-Security-Policy"\s+content="([^"]+)"/i);
  if (!m) throw new Error('Missing Content-Security-Policy meta tag in web/index.html');
  return m[1];
}

const root = path.resolve(import.meta.dirname, '..');
const deployment = JSON.parse(
  fs.readFileSync(path.join(root, 'artifacts', 'deployment.bscTestnet.json'), 'utf8')
);

const config = resolveConfig({
  treasuryAddress: deployment.treasuryAddress,
  disableCoverTraffic: true,
});
console.log(formatStartupConfigLog(config));

// 1. Subscribe NodeBypassMonitor BEFORE setupMixTunnel()
const monitor = new NodeBypassMonitor();
monitor.start();

// 2. Cold-start Nym 5-hop mixnet tunnel (supports optional preferredGateway/preferredIpr env overrides)
const tSetupStart = performance.now();
const tunnelOpts = {
  disableCoverTraffic: config.disableCoverTraffic,
  forceTls: true,
  ...(process.env.NYM_PREFERRED_GATEWAY ? { preferredGateway: process.env.NYM_PREFERRED_GATEWAY } : {}),
  ...(process.env.NYM_PREFERRED_IPR ? { preferredIpr: process.env.NYM_PREFERRED_IPR } : {}),
};
await setupMixTunnel(tunnelOpts);
const tunnelStateAfterSetup = await getTunnelState();
console.log(`Nym tunnel ready in ${Math.round(performance.now() - tSetupStart)} ms (state=${tunnelStateAfterSetup.state})`);
const tunnelSetupMs = Math.round(performance.now() - tSetupStart);

// 3. Switch monitor to `app` phase — NO direct TCP sockets allowed from here until `baseline`!
monitor.setPhase('app');

const firewall = new MixGuardFirewall({
  routedHosts: buildRoutedHosts(config),
  failurePolicy: config.failurePolicy,
  isTunnelReady: async () => (await getTunnelState()).state === 'ready',
  mixFetchFn: (input, init) => mixFetch(input, init),
  maxConcurrent: config.maxConcurrentMixRequests,
  defaultTimeoutMs: config.requestTimeoutMs,
});

const agent = new MixGuardBnbAgent(config, firewall);

// 4. Warm-up request (per Nym guidance: warm tunnel before measuring flows)
const tWarm = performance.now();
const ipProofMix = await agent.verifyExitIp();
const warmupRequestMs = Math.round(performance.now() - tWarm);
console.log(`Warm-up + Mixnet Exit IP (${ipProofMix.echoUrl}): ${ipProofMix.exitIp} (${warmupRequestMs} ms)`);

// Helper to time N iterations cleanly
async function bench(fn, runs = 3) {
  const samples = [];
  let lastResult;
  for (let i = 0; i < runs; i++) {
    const t0 = performance.now();
    lastResult = await fn();
    samples.push(Math.round(performance.now() - t0));
  }
  return { samples, med: median(samples), lastResult };
}

const RUNS = 3;

// Flow 1: Echo IP via mixFetch (warm)
const echoMix = await bench(async () => {
  const res = await firewall.fetch(ipProofMix.echoUrl);
  const ip = (await res.text()).trim();
  if (!isValidIpAddress(ip)) throw new Error(`Bad IP: ${ip}`);
  return ip;
}, RUNS);
console.log(`Flow 1 [mixFetch echo IP] median=${echoMix.med}ms samples=${echoMix.samples}`);

// Flow 2: viem eth_blockNumber over Nym mixnet (cacheTime: 0 ensures every run hits the network)
const blockMix = await bench(() => agent.viemClient.getBlockNumber({ cacheTime: 0 }), RUNS);
console.log(`Flow 2 [viem eth_blockNumber] block=${blockMix.lastResult} median=${blockMix.med}ms`);

// Flow 3: viem eth_call USDCMock.totalSupply() over Nym mixnet
const usdcMix = await bench(
  () =>
    agent.viemClient.readContract({
      address: config.usdcMockAddress,
      abi: ERC20_MIN_ABI,
      functionName: 'totalSupply',
    }),
  RUNS
);
console.log(`Flow 3 [viem eth_call USDCMock.totalSupply] val=${usdcMix.lastResult} median=${usdcMix.med}ms`);

// Flow 4: ethers eth_getBalance(treasury) over Nym mixnet
const balMix = await bench(() => agent.ethersProvider.getBalance(config.treasuryAddress), RUNS);
console.log(`Flow 4 [ethers eth_getBalance] wei=${balMix.lastResult} median=${balMix.med}ms`);

// Flow 5: ethers eth_getCode(treasury) over Nym mixnet
const codeMix = await bench(() => agent.ethersProvider.getCode(config.treasuryAddress), RUNS);
console.log(`Flow 5 [ethers eth_getCode] bytes=${(codeMix.lastResult.length - 2) / 2} median=${codeMix.med}ms`);

// Bonus app flow: BNB/USDT spot feed over Nym mixnet
const bnbSpotUsd = await agent.fetchBnbSpotUsd();
console.log(`BNB/USDT via mixnet: ${bnbSpotUsd ?? 'unavailable'}`);

// Flow 6: Live signed BSC Testnet transactions broadcast STRICTLY over Nym mixnet
const pk = loadPrivateKey();
const signerAddr = new Wallet(pk).address;
const dispatchRes = await agent.broadcastPrivateDispatch(
  pk,
  ipProofMix.exitIp,
  'MixGuard BNB live mixnet-routed compliance heartbeat'
);
console.log(`Mixnet recordPrivateDispatch tx=${dispatchRes.txHash} (${dispatchRes.durationMs} ms)`);

// Ephemeral deterministic recipient (not user's personal payout wallet)
const testRecipient = '0x000000000000000000000000000000000000dEaD';
const payoutRes = await agent.broadcastCappedPayout(
  pk,
  testRecipient,
  parseEther('0.0005'),
  ipProofMix.exitIp,
  'MixGuard BNB live mixnet-routed capped payout (0.0005 tBNB)'
);
console.log(`Mixnet executeCappedPayout tx=${payoutRes.txHash} (${payoutRes.durationMs} ms)`);

// Read updated treasury summary over mixnet
const snapshot = await agent.inspectTreasury();
console.log(
  `Post-tx Treasury summary via Nym: dispatches=${snapshot.totalDispatches} balance=${snapshot.balanceBnb} tBNB`
);

// 5. Switch monitor to `baseline` phase AFTER all app flows complete
monitor.setPhase('baseline');

const directIpBench = await bench(async () => {
  const res = await fetch(ipProofMix.echoUrl, { signal: AbortSignal.timeout(15_000) });
  const ip = (await res.text()).trim();
  if (!isValidIpAddress(ip)) throw new Error(`Bad direct IP: ${ip}`);
  return ip;
}, RUNS);

const directViem = createPublicClient({
  chain: bscTestnetChain,
  transport: http(config.rpcUrl),
});
const directEthers = new JsonRpcProvider(config.rpcUrl, config.chainId, { staticNetwork: true });

const blockDirect = await bench(() => directViem.getBlockNumber({ cacheTime: 0 }), RUNS);
const usdcDirect = await bench(
  () =>
    directViem.readContract({
      address: config.usdcMockAddress,
      abi: ERC20_MIN_ABI,
      functionName: 'totalSupply',
    }),
  RUNS
);
const balDirect = await bench(() => directEthers.getBalance(config.treasuryAddress), RUNS);
const codeDirect = await bench(() => directEthers.getCode(config.treasuryAddress), RUNS);

// 6. Stop monitor & summarize Node.js bypass check
monitor.stop();
const bypassSummary = monitor.summarize();
console.log(`Node Bypass Check Verdict: ${bypassSummary.verdict} (app sockets=${bypassSummary.appPhaseConnections.length})`);

// 7. Run isolated negative-control script to prove detector catches bypasses
const negRaw = execFileSync(
  process.execPath,
  ['--import', 'tsx', path.join(root, 'scripts', 'verify-bypass-negative.mjs')],
  { encoding: 'utf8' }
);
const negParsed = JSON.parse(negRaw);

const directIpRaw = directIpBench.lastResult;
const addressesDiffer = ipProofMix.exitIp !== directIpRaw;

const report = {
  generatedAt: new Date().toISOString(),
  project: 'MixGuard BNB',
  track: 'Nym — Network Privacy for Wallets, Apps and Agents ($10,000 USD)',
  nymPackage: '@nymproject/mix-fetch@3.1.2 (@nymproject/mix-tunnel@0.3.7)',
  nodeVersion: process.versions.node,
  tunnelSetupMs,
  warmupRequestMs,
  privacyPolicy: {
    privacyEnabled: config.privacyEnabled,
    failurePolicy: config.failurePolicy,
    maxConcurrentMixRequests: config.maxConcurrentMixRequests,
    disableCoverTraffic: config.disableCoverTraffic,
    forceTls: true,
  },
  outboundFlows: buildDefaultOutboundFlows(),
  sourceIpProof: {
    echoService: ipProofMix.echoUrl,
    mixnetExitIp: ipProofMix.exitIp,
    directClientIpRedacted: redactClientIpForReport(directIpRaw),
    addressesDiffer,
    nymIprIdentity:
      process.env.NYM_PREFERRED_IPR ??
      'auto-discovered Nym IPR v1.46+ (via validator.nymtech.net)',
  },
  nodeBypassCheck: bypassSummary,
  negativeControlCheck: {
    mechanism: 'node:diagnostics_channel (net.client.socket) deliberate native TCP bypass',
    injectedBypassHost: '127.0.0.1',
    verdict: negParsed.verdict,
    detectedHosts: negParsed.detectedBypassHosts,
  },
  browserEnforcement: {
    leakGuard:
      'Startup window.fetch + XMLHttpRequest.prototype.open fail-closed interceptor (logs loudly even when privacy flag is toggled off).',
    cspPolicy: extractCspFromIndexHtml(root),
    routedHostsOmittedFromConnectSrc: [
      new URL(config.rpcUrl).hostname,
      new URL(config.priceFeedUrl).hostname,
      ...config.echoUrls.map((u) => new URL(u).hostname),
    ],
  },
  latencyBenchmarks: [
    {
      flowName: 'Source-IP Echo (api.ipify.org)',
      sdk: 'mixFetch',
      endpoint: ipProofMix.echoUrl,
      iterations: RUNS,
      mixnetSamplesMs: echoMix.samples,
      directSamplesMs: directIpBench.samples,
      mixnetMedianMs: echoMix.med,
      directMedianMs: directIpBench.med,
      overheadMs: Math.max(0, echoMix.med - directIpBench.med),
    },
    {
      flowName: 'BSC Testnet eth_blockNumber',
      sdk: 'viem',
      endpoint: config.rpcUrl,
      iterations: RUNS,
      mixnetSamplesMs: blockMix.samples,
      directSamplesMs: blockDirect.samples,
      mixnetMedianMs: blockMix.med,
      directMedianMs: blockDirect.med,
      overheadMs: Math.max(0, blockMix.med - blockDirect.med),
    },
    {
      flowName: 'BSC Testnet eth_call USDCMock.totalSupply()',
      sdk: 'viem',
      endpoint: config.rpcUrl,
      iterations: RUNS,
      mixnetSamplesMs: usdcMix.samples,
      directSamplesMs: usdcDirect.samples,
      mixnetMedianMs: usdcMix.med,
      directMedianMs: usdcDirect.med,
      overheadMs: Math.max(0, usdcMix.med - usdcDirect.med),
    },
    {
      flowName: 'BSC Testnet eth_getBalance (MixGuardTreasury)',
      sdk: 'ethers',
      endpoint: config.rpcUrl,
      iterations: RUNS,
      mixnetSamplesMs: balMix.samples,
      directSamplesMs: balDirect.samples,
      mixnetMedianMs: balMix.med,
      directMedianMs: balDirect.med,
      overheadMs: Math.max(0, balMix.med - balDirect.med),
    },
    {
      flowName: 'BSC Testnet eth_getCode (MixGuardTreasury)',
      sdk: 'ethers',
      endpoint: config.rpcUrl,
      iterations: RUNS,
      mixnetSamplesMs: codeMix.samples,
      directSamplesMs: codeDirect.samples,
      mixnetMedianMs: codeMix.med,
      directMedianMs: codeDirect.med,
      overheadMs: Math.max(0, codeMix.med - codeDirect.med),
    },
    {
      flowName: 'BSC Testnet Signed Tx (recordPrivateDispatch + wait)',
      sdk: 'ethers (signed tx)',
      endpoint: config.rpcUrl,
      iterations: 1,
      mixnetSamplesMs: [dispatchRes.durationMs],
      directSamplesMs: [],
      mixnetMedianMs: dispatchRes.durationMs,
      directMedianMs: 0,
      overheadMs: 0,
    },
  ],
  onChainProof: {
    network: config.chainName,
    chainId: config.chainId,
    rpcEndpoint: config.rpcUrl,
    treasuryContract: config.treasuryAddress,
    deployTxHash: deployment.deployTxHash,
    mixnetDispatchTxHash: dispatchRes.txHash,
    mixnetPayoutTxHash: payoutRes.txHash,
    blockNumber: Number(blockMix.lastResult),
    routeProofHash: dispatchRes.routeProofHash,
    usdcMockAddress: config.usdcMockAddress,
    usdcMockTotalSupplyRaw: usdcMix.lastResult.toString(),
    bnbSpotUsd,
    explorerContractUrl: `${config.explorerBaseUrl}/address/${config.treasuryAddress}`,
    explorerDispatchTxUrl: `${config.explorerBaseUrl}/tx/${dispatchRes.txHash}`,
    explorerPayoutTxUrl: `${config.explorerBaseUrl}/tx/${payoutRes.txHash}`,
  },
  threatModel: {
    protected: [
      'Hides operator/agent source IP address, ISP, and geographic location from BSC RPC providers (bsc-testnet-rpc.publicnode.com) and price APIs.',
      'Routes all BNB Chain RPC reads, price queries, and signed broadcasts through 5-hop Sphinx mixnet packets (benchmark/demo runs with disableCoverTraffic=true for lower latency; enable cover traffic in production for full timing-correlation resistance).',
      'Blocks accidental clearnet RPC leaks via Fail-Closed MixGuardFirewall, Node.js net.client.socket audit (never auto-whitelisting loopback proxy hosts), browser Leak Guard, and CSP connect-src enforcement.',
      'Enforces on-chain per-tx and daily spend caps inside MixGuardTreasury.sol even if the agent runtime is compromised.',
    ],
    notProtected: [
      'Does NOT hide on-chain sender/recipient addresses, calldata, or tBNB amounts once confirmed on BNB Smart Chain (compose with Zama FHEVM or shielded pools for on-chain payload confidentiality).',
      'Does NOT conceal the operator IP from the Nym entry gateway (the entry gateway sees client IP but cannot read destination hosts or TLS payloads).',
      'Not designed for ultra-low-latency MEV swaps, grid trading, or bulk uploads (mixnet adds ~1–4s per warm hop).',
    ],
  },
};

// Never include signerAddr or directIpRaw in report artifacts
const reportJson = JSON.stringify(report, null, 2);
if (reportJson.includes(directIpRaw)) {
  throw new Error('SECURITY CHECK FAILED: raw direct client IP leaked into report JSON!');
}
if (reportJson.toLowerCase().includes(signerAddr.toLowerCase())) {
  throw new Error('SECURITY CHECK FAILED: deployer/signer address leaked into report JSON!');
}

const md = renderRoutingReportMarkdown(report);
fs.writeFileSync(path.join(root, 'ROUTING_REPORT.md'), md, 'utf8');
fs.mkdirSync(path.join(root, 'web', 'public'), { recursive: true });
fs.writeFileSync(path.join(root, 'web', 'public', 'routing-report.json'), reportJson, 'utf8');
fs.writeFileSync(path.join(root, 'artifacts', 'routing-report.json'), reportJson, 'utf8');

console.log('Wrote ROUTING_REPORT.md and web/public/routing-report.json');
console.log(`Summary: addressesDiffer=${addressesDiffer} | nodeBypass=${bypassSummary.verdict} | negativeControl=${negParsed.verdict}`);

if (!addressesDiffer || bypassSummary.verdict !== 'PASS' || negParsed.verdict !== 'CAUGHT_FAIL') {
  console.error('Routing proof verification failed!');
  process.exit(1);
}
process.exit(0);
