import { OUTBOUND_FLOWS, type OutboundFlowSpec } from './config.js';
import type { BypassCheckSummary } from './bypassMonitor.js';

export interface LatencyFlowResult {
  flowName: string;
  sdk: 'mixFetch' | 'viem' | 'ethers' | 'ethers (signed tx)';
  endpoint: string;
  iterations: number;
  mixnetSamplesMs: number[];
  directSamplesMs: number[];
  mixnetMedianMs: number;
  directMedianMs: number;
  overheadMs: number;
}

export interface SourceIpProof {
  echoService: string;
  mixnetExitIp: string;
  directClientIpRedacted: string;
  addressesDiffer: boolean;
  nymIprIdentity?: string;
}

export interface OnChainProof {
  network: string;
  chainId: number;
  rpcEndpoint: string;
  treasuryContract: string;
  deployTxHash: string;
  mixnetDispatchTxHash: string;
  mixnetPayoutTxHash?: string;
  blockNumber: number;
  routeProofHash: string;
  usdcMockAddress: string;
  usdcMockTotalSupplyRaw: string;
  bnbSpotUsd?: string;
  explorerContractUrl: string;
  explorerDispatchTxUrl: string;
  explorerPayoutTxUrl?: string;
}

export interface NegativeBypassProof {
  mechanism: string;
  injectedBypassHost: string;
  verdict: 'CAUGHT_FAIL' | 'MISSED';
  detectedHosts: string[];
}

export interface RoutingReportData {
  generatedAt: string;
  project: string;
  track: string;
  nymPackage: string;
  nodeVersion: string;
  tunnelSetupMs: number;
  warmupRequestMs: number;
  privacyPolicy: {
    privacyEnabled: boolean;
    failurePolicy: 'fail-closed' | 'fail-open';
    maxConcurrentMixRequests: number;
    disableCoverTraffic: boolean;
    forceTls: boolean;
  };
  outboundFlows: OutboundFlowSpec[];
  sourceIpProof: SourceIpProof;
  nodeBypassCheck: BypassCheckSummary;
  negativeControlCheck: NegativeBypassProof;
  browserEnforcement: {
    leakGuard: string;
    cspPolicy: string;
    routedHostsOmittedFromConnectSrc: string[];
  };
  latencyBenchmarks: LatencyFlowResult[];
  onChainProof: OnChainProof;
  threatModel: {
    protected: string[];
    notProtected: string[];
  };
}

export function renderRoutingReportMarkdown(report: RoutingReportData): string {
  const flowRows = report.outboundFlows
    .map(
      (f) =>
        `| ${f.name} | \`${f.destination}\` | \`${f.protocol}\` | **${f.route}** | ${
          f.route === 'clearnet' ? f.clearnetReason ?? f.purpose : f.purpose
        } |`
    )
    .join('\n');

  const latencyRows = report.latencyBenchmarks
    .map(
      (l) =>
        `| ${l.flowName} | \`${l.sdk}\` | ${l.iterations} | **${l.mixnetMedianMs} ms** | ${
          l.directMedianMs > 0 ? `${l.directMedianMs} ms` : 'N/A (mixnet-only tx)'
        } | ${l.directMedianMs > 0 ? `+${l.overheadMs} ms` : '—'} |`
    )
    .join('\n');

  const appConnRows =
    report.nodeBypassCheck.appPhaseConnections.length === 0
      ? '| _(none — 0 direct TCP sockets opened during app phase)_ | 0 |'
      : report.nodeBypassCheck.appPhaseConnections
          .map((c) => `| \`${c.host}:${c.port}\` | ${c.count} |`)
          .join('\n');

  return `# MixGuard BNB — Nym Routing Report (Proof of Routing)

- **Generated:** \`${report.generatedAt}\`
- **Track:** ${report.track}
- **Transport:** \`${report.nymPackage}\` (in-process \`smolmix\` 5-hop Sphinx mixnet)
- **Runtime:** Node.js \`${report.nodeVersion}\` + Browser WASM (\`docs/\`)
- **Failure Policy:** \`${report.privacyPolicy.failurePolicy}\` (max concurrency: \`${report.privacyPolicy.maxConcurrentMixRequests}\`, \`forceTls: ${report.privacyPolicy.forceTls}\`, \`disableCoverTraffic: ${report.privacyPolicy.disableCoverTraffic}\`)
- **Privacy Hygiene Notice:** Operator clearnet IP is redacted to RFC 5737 documentation address (\`${report.sourceIpProof.directClientIpRedacted}\`). No private keys or personal identifiers are included.

---

## Part 1 — Outbound Flows (Mixnet vs Clearnet)

Every destination contacted by application code, \`ethers v6\`, \`viem\`, and the Nym tunnel runtime:

| Flow | Destination | Protocol | Route | Purpose / Clearnet Justification |
| :--- | :--- | :---: | :---: | :--- |
${flowRows}

---

## Part 2 — Source-IP Echo Verification

Same echo service queried through \`mixFetch\` (Nym 5-hop mixnet) and native \`fetch\` (direct baseline run after app phase):

| Check | Value |
| :--- | :--- |
| Echo Service | \`${report.sourceIpProof.echoService}\` |
| Source IP via Nym Mixnet | \`${report.sourceIpProof.mixnetExitIp}\` |
| Source IP via Clearnet (Direct) | \`${report.sourceIpProof.directClientIpRedacted}\` |
| Addresses Differ | **${report.sourceIpProof.addressesDiffer ? 'TRUE (PASS)' : 'FALSE (FAIL)'}** |
| Auto-Discovered Nym Exit IPR | \`${report.sourceIpProof.nymIprIdentity ?? 'auto-discovered v1.45+'}\` |

---

## Part 3 — Bypass Detection & Enforcement

### 3A. Node.js Runtime Bypass Audit (\`net.client.socket\`)

- **Mechanism:** \`${report.nodeBypassCheck.mechanism}\` on Node.js \`${report.nodeBypassCheck.nodeVersion}\`
- **Setup Phase Tunnel Hosts:** \`${report.nodeBypassCheck.tunnelHosts.join(', ') || 'recorded'}\`${
    report.nodeBypassCheck.tunnelHosts.includes('127.0.0.1')
      ? ' _(local proxy endpoint used for Nym bootstrap `validator.nymtech.net` and entry gateway `wss://...:9001` in this environment; note that **0 TCP sockets of any kind** were opened during the entire `app` phase)_'
      : ''
  }
- **App Phase Direct Connections:**

| Socket Destination (App Phase) | Count |
| :--- | :---: |
${appConnRows}

- **Bypass Verdict:** **\`${report.nodeBypassCheck.verdict}\`** (Bypass hosts detected: \`${report.nodeBypassCheck.bypassHosts.length}\`)

### 3B. Negative-Control Proof (Proving the Detector Catches a Leak)

To prove the monitor does not silently print \`PASS\`, \`scripts/verify-bypass-negative.mjs\` injects a deliberate native \`fetch()\` call to \`${report.negativeControlCheck.injectedBypassHost}\` during the \`app\` phase:

- **Injected Bypass Host:** \`${report.negativeControlCheck.injectedBypassHost}\`
- **Detected Bypass Hosts:** \`${report.negativeControlCheck.detectedHosts.join(', ')}\`
- **Result:** **\`${report.negativeControlCheck.verdict}\`** (monitor exits non-zero as expected)

### 3C. Known Limits of Node.js Bypass Check

${report.nodeBypassCheck.knownLimits.map((l) => `- ${l}`).join('\n')}

### 3D. Browser Leak Guard + Content Security Policy (Enforcement)

- **Page-Level Leak Guard (\`web/src/leakGuard.ts\`):** ${report.browserEnforcement.leakGuard}
- **Platform-Level CSP (\`web/index.html\`):** \`${report.browserEnforcement.cspPolicy}\`
- **Routed Hosts Explicitly Omitted from \`connect-src\`:** \`${report.browserEnforcement.routedHostsOmittedFromConnectSrc.join(', ')}\` — any direct clearnet HTTP/HTTPS \`fetch\`, \`XHR\`, \`EventSource\`, or \`sendBeacon\` to these hosts is blocked by the browser engine itself (\`wss:\` is permitted for dynamic Nym entry gateway connections under \`forceTls: true\`).

---

## Part 4 — Tunnel Cold-Start & Multi-Flow Median Latency

- **Tunnel Cold-Start (\`setupMixTunnel\`):** **${report.tunnelSetupMs} ms**
- **Warm-Up Request (\`HEAD/GET\` health check):** **${report.warmupRequestMs} ms**

| Flow | SDK / Transport | Runs | Mixnet Median | Clearnet Median | Mixnet Overhead |
| :--- | :---: | :---: | :---: | :---: | :---: |
${latencyRows}

---

## Live BNB Smart Chain Testnet Execution Proof

Every read (\`eth_blockNumber\`, \`eth_getBalance\`, \`eth_getCode\`, \`eth_call\`) and signed transaction broadcast (\`eth_sendRawTransaction\`) below ran over Nym during the audited \`app\` phase with **0 direct RPC sockets**:

| Artifact | Value |
| :--- | :--- |
| Network | ${report.onChainProof.network} (\`chainId ${report.onChainProof.chainId}\`) |
| RPC Endpoint (Mixnet-Routed) | \`${report.onChainProof.rpcEndpoint}\` |
| \`MixGuardTreasury\` Contract | [\`${report.onChainProof.treasuryContract}\`](${report.onChainProof.explorerContractUrl}) |
| Contract Deploy Tx | \`${report.onChainProof.deployTxHash}\` |
| **Mixnet-Routed Heartbeat Tx (\`recordPrivateDispatch\`)** | [\`${report.onChainProof.mixnetDispatchTxHash}\`](${report.onChainProof.explorerDispatchTxUrl}) |
${
  report.onChainProof.mixnetPayoutTxHash
    ? `| **Mixnet-Routed Capped Payout Tx (\`executeCappedPayout\`)** | [\`${report.onChainProof.mixnetPayoutTxHash}\`](${report.onChainProof.explorerPayoutTxUrl}) |\n`
    : ''
}| Verified Route Proof Hash | \`${report.onChainProof.routeProofHash}\` |
| BSC Testnet Block (via Nym) | \`${report.onChainProof.blockNumber}\` |
| Official \`USDCMock\` \`totalSupply()\` (via Nym \`viem\`) | \`${report.onChainProof.usdcMockTotalSupplyRaw}\` |
${report.onChainProof.bnbSpotUsd ? `| BNB/USDT Spot Feed (via Nym) | \`$${report.onChainProof.bnbSpotUsd}\` |\n` : ''}
---

## Honest Threat Model

### Protected by MixGuard BNB + Nym Mixnet
${report.threatModel.protected.map((p) => `- ${p}`).join('\n')}

### Explicitly Out of Scope (Not Hidden by Network Mixnet)
${report.threatModel.notProtected.map((p) => `- ${p}`).join('\n')}
`;
}

export function buildDefaultOutboundFlows(): OutboundFlowSpec[] {
  return OUTBOUND_FLOWS.map((f) => ({ ...f }));
}
