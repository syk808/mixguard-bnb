import './style.css';
import {
  BROWSER_ROUTED_HOSTS,
  installBrowserLeakGuard,
  subscribeLeakEvents,
  testBrowserCspBypassBlock,
  type LeakEvent,
} from './leakGuard.js';

// MUST run at module entry BEFORE any app logic touches fetch/XHR
installBrowserLeakGuard();

interface RoutingReport {
  generatedAt: string;
  project: string;
  track: string;
  nymPackage: string;
  nodeVersion: string;
  tunnelSetupMs: number;
  warmupRequestMs: number;
  privacyPolicy: {
    privacyEnabled: boolean;
    failurePolicy: string;
    maxConcurrentMixRequests: number;
  };
  outboundFlows: Array<{
    name: string;
    destination: string;
    protocol: string;
    route: 'mixnet' | 'clearnet';
    purpose: string;
    clearnetReason?: string;
  }>;
  sourceIpProof: {
    echoService: string;
    mixnetExitIp: string;
    directClientIpRedacted: string;
    addressesDiffer: boolean;
    nymIprIdentity?: string;
  };
  nodeBypassCheck: {
    mechanism: string;
    nodeVersion: string;
    verdict: string;
    tunnelHosts: string[];
    appPhaseConnections: Array<{ host: string; port: number; count: number }>;
    bypassHosts: string[];
    knownLimits: string[];
  };
  negativeControlCheck: {
    injectedBypassHost: string;
    verdict: string;
    detectedHosts: string[];
  };
  browserEnforcement: {
    leakGuard: string;
    cspPolicy: string;
    routedHostsOmittedFromConnectSrc: string[];
  };
  latencyBenchmarks: Array<{
    flowName: string;
    sdk: string;
    iterations: number;
    mixnetMedianMs: number;
    directMedianMs: number;
    overheadMs: number;
  }>;
  onChainProof: {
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
  };
  threatModel: {
    protected: string[];
    notProtected: string[];
  };
}

function esc(s: string): string {
  return s
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

function safeHttpsUrl(raw: string): string {
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'https:' ? parsed.toString() : '#';
  } catch {
    return '#';
  }
}

function shortHash(h: string): string {
  if (!h || h.length < 16) return h;
  return `${h.slice(0, 10)}...${h.slice(-8)}`;
}

async function boot(): Promise<void> {
  const root = document.getElementById('app');
  if (!root) return;

  let report: RoutingReport | null = null;
  try {
    const res = await fetch('./routing-report.json');
    if (res.ok) report = (await res.json()) as RoutingReport;
  } catch (err) {
    console.error('Failed to load routing-report.json', err);
  }

  if (!report) {
    root.innerHTML = `<div class="shell"><h1>MixGuard BNB</h1><p>Missing <code>routing-report.json</code>. Run <code>npm run prove:mixnet</code> then <code>npm run build:web</code>.</p></div>`;
    return;
  }

  const maxLatency = Math.max(
    1,
    ...report.latencyBenchmarks
      .filter((b) => b.directMedianMs > 0)
      .map((b) => Math.max(b.mixnetMedianMs, b.directMedianMs))
  );

  root.innerHTML = `
    <div class="shell">
      <header class="topbar">
        <div class="brand">
          <div class="logo-badge">MG</div>
          <div>
            <h1>MixGuard BNB</h1>
            <p>Metadata-Private BNB Chain Treasury & Agent Router over the Nym 5-Hop Mixnet</p>
          </div>
        </div>
        <div class="badges">
          <span class="pill emerald">NYM MIXNET · @nymproject/mix-fetch</span>
          <span class="pill bnb">BSC TESTNET · CHAIN 97</span>
          <span class="pill emerald">POLICY: ${esc(report.privacyPolicy.failurePolicy.toUpperCase())}</span>
          <span class="pill">ZERO 3RD-PARTY FONTS / ANALYTICS</span>
        </div>
      </header>

      <section class="kpi-grid">
        <div class="kpi">
          <div class="label">Verified Nym Exit IP</div>
          <div class="val" style="color: var(--emerald)">${esc(report.sourceIpProof.mixnetExitIp)}</div>
          <div class="sub">Direct IP: ${esc(report.sourceIpProof.directClientIpRedacted)} · Differ: <strong>${report.sourceIpProof.addressesDiffer ? 'TRUE' : 'FALSE'}</strong></div>
        </div>
        <div class="kpi">
          <div class="label">Node.js Bypass Audit</div>
          <div class="val" style="color: ${report.nodeBypassCheck.verdict === 'PASS' ? 'var(--emerald)' : 'var(--danger)'}">${esc(report.nodeBypassCheck.verdict)} (${report.nodeBypassCheck.bypassHosts.length} leaks)</div>
          <div class="sub">Negative control: <strong>${esc(report.negativeControlCheck.verdict)}</strong> · Node ${esc(report.nodeVersion)}</div>
        </div>
        <div class="kpi">
          <div class="label">MixGuardTreasury (BSC 97)</div>
          <div class="val" style="font-size: 15px">
            <a href="${esc(safeHttpsUrl(report.onChainProof.explorerContractUrl))}" target="_blank" rel="noreferrer">${esc(shortHash(report.onChainProof.treasuryContract))}</a>
          </div>
          <div class="sub">Mixnet Tx: <a href="${esc(safeHttpsUrl(report.onChainProof.explorerDispatchTxUrl))}" target="_blank" rel="noreferrer">${esc(shortHash(report.onChainProof.mixnetDispatchTxHash))}</a></div>
        </div>
        <div class="kpi">
          <div class="label">Tunnel Setup / Warm RPC</div>
          <div class="val">${(report.tunnelSetupMs / 1000).toFixed(1)}s / ${report.latencyBenchmarks[1]?.mixnetMedianMs ?? 0}ms</div>
          <div class="sub">Block #${report.onChainProof.blockNumber} read via Nym viem + ethers</div>
        </div>
      </section>

      <div class="two-col">
        <section class="card">
          <div class="card-head">
            <div>
              <h2>Interactive Browser Bypass-Prevention Proof (Part 3)</h2>
              <div class="subtitle">Tests both startup JS Leak Guard and Browser CSP <code>connect-src</code> enforcement</div>
            </div>
            <span class="pill emerald">FAIL-CLOSED ACTIVE</span>
          </div>
          <div class="btn-row">
            <button id="btn-js-guard" class="warn">1. Trigger Direct BSC RPC (JS Leak Guard)</button>
            <button id="btn-csp-block" class="bnb-btn">2. Bypass JS Guard (Test Browser CSP Block)</button>
          </div>
          <div id="guard-console" class="console">[ready] Startup Leak Guard installed for: ${esc([...BROWSER_ROUTED_HOSTS].join(', '))}
[ready] Browser CSP connect-src omits bsc-testnet-rpc.publicnode.com, api.coingecko.com &amp; echo IP hosts.
Click either button above to prove direct clearnet bypasses fail loudly.</div>
        </section>

        <section class="card">
          <div class="card-head">
            <div>
              <h2>Live Browser Nym WASM Mixnet Tunnel</h2>
              <div class="subtitle">Real <code>@nymproject/mix-fetch</code> v3.1.2 in-browser 5-hop Sphinx tunnel</div>
            </div>
            <span id="tunnel-badge" class="pill">IDLE</span>
          </div>
          <div class="btn-row">
            <button id="btn-live-nym" class="primary">Connect Nym Mixnet &amp; Query BSC Testnet Live</button>
          </div>
          <div id="nym-console" class="console">[idle] Tunnel cold-start takes ~20-35s in browser WASM (fetches topology from validator.nymtech.net + registers gateway + IPR handshake).
Once connected, queries api.ipify.org &amp; BSC Testnet eth_blockNumber strictly inside Sphinx packets (zero clearnet RPC sockets).</div>
        </section>
      </div>

      <section class="card">
        <div class="card-head">
          <div>
            <h2>Part 1 — Complete Outbound Flow Classification</h2>
            <div class="subtitle">Every destination contacted by app code, ethers v6, viem, and Nym runtime (${report.outboundFlows.length} flows)</div>
          </div>
          <span class="pill">100% ACCOUNTED</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Flow</th>
                <th>Destination</th>
                <th>Protocol</th>
                <th>Route</th>
                <th>Purpose / Clearnet Justification</th>
              </tr>
            </thead>
            <tbody>
              ${report.outboundFlows
                .map(
                  (f) => `
                <tr>
                  <td><strong>${esc(f.name)}</strong></td>
                  <td><code>${esc(f.destination)}</code></td>
                  <td><code>${esc(f.protocol)}</code></td>
                  <td><span class="pill ${f.route === 'mixnet' ? 'emerald' : 'bnb'}">${esc(f.route.toUpperCase())}</span></td>
                  <td>${esc(f.route === 'clearnet' ? f.clearnetReason ?? f.purpose : f.purpose)}</td>
                </tr>`
                )
                .join('')}
            </tbody>
          </table>
        </div>
      </section>

      <div class="two-col">
        <section class="card">
          <div class="card-head">
            <div>
              <h2>Part 4 — Multi-Flow Median Latency (Mixnet vs Clearnet)</h2>
              <div class="subtitle">Warm tunnel · ${report.latencyBenchmarks[0]?.iterations ?? 3} runs per read flow · emerald = Nym 5-hop mixnet, gold = direct clearnet</div>
            </div>
          </div>
          ${report.latencyBenchmarks
            .filter((b) => b.directMedianMs > 0)
            .map((b) => {
              const mixPct = Math.min(100, Math.max(4, Math.round((b.mixnetMedianMs / maxLatency) * 100)));
              const dirPct = Math.min(100, Math.max(2, Math.round((b.directMedianMs / maxLatency) * 100)));
              return `
                <div class="bar-row">
                  <div class="bar-meta">
                    <span><strong>${esc(b.flowName)}</strong> <code>${esc(b.sdk)}</code></span>
                    <span style="font-family: var(--mono)">Nym <strong>${b.mixnetMedianMs}ms</strong> vs Direct ${b.directMedianMs}ms (+${b.overheadMs}ms)</span>
                  </div>
                  <div class="bar-track">
                    <div class="bar-mix" style="width: ${mixPct}%"></div>
                    <div class="bar-direct" style="width: ${dirPct}%"></div>
                  </div>
                </div>`;
            })
            .join('')}
          <div style="margin-top: 14px; font-size: 12px; color: var(--muted)">
            Signed BSC Testnet Tx broadcast + confirmation strictly over Nym mixnet:
            <strong>${report.latencyBenchmarks.at(-1)?.mixnetMedianMs ?? 0} ms</strong>
            (<a href="${esc(safeHttpsUrl(report.onChainProof.explorerDispatchTxUrl))}" target="_blank" rel="noreferrer">Heartbeat Tx</a>${
              report.onChainProof.explorerPayoutTxUrl
                ? ` · <a href="${esc(safeHttpsUrl(report.onChainProof.explorerPayoutTxUrl))}" target="_blank" rel="noreferrer">Capped Payout Tx</a>`
                : ''
            })
          </div>
        </section>

        <section class="card">
          <div class="card-head">
            <div>
              <h2>Part 2 &amp; 3 — Cryptographic / Socket Evidence &amp; Honest Threat Model</h2>
              <div class="subtitle">Exact scope of Nym network-layer privacy on BNB Chain</div>
            </div>
          </div>
          <div style="font-size: 13px; margin-bottom: 10px">
            <strong>Protected by MixGuard BNB + Nym Mixnet:</strong>
            <ul class="list">
              ${report.threatModel.protected.map((p) => `<li>${esc(p)}</li>`).join('')}
            </ul>
          </div>
          <div style="font-size: 13px; margin-bottom: 10px">
            <strong>Explicitly Out of Scope (Honest Limits):</strong>
            <ul class="list">
              ${report.threatModel.notProtected.map((p) => `<li>${esc(p)}</li>`).join('')}
            </ul>
          </div>
          <div style="font-size: 12px; color: var(--muted); border-top: 1px solid var(--border); padding-top: 10px">
            <strong>Node.js <code>net.client.socket</code> Known Limits:</strong>
            ${esc(report.nodeBypassCheck.knownLimits.join(' '))}
          </div>
        </section>
      </div>

      <footer class="footer">
        <span>MixGuard BNB · Built for BNB Privacy Hackathon (Nym Track) · Generated ${esc(report.generatedAt)}</span>
        <span>
          <a href="https://github.com/syk808/mixguard-bnb" target="_blank" rel="noreferrer">GitHub Repo</a> ·
          <a href="${esc(safeHttpsUrl(report.onChainProof.explorerContractUrl))}" target="_blank" rel="noreferrer">BscScan Contract</a>
        </span>
      </footer>
    </div>
  `;

  const guardConsole = document.getElementById('guard-console') as HTMLDivElement;
  const nymConsole = document.getElementById('nym-console') as HTMLDivElement;
  const tunnelBadge = document.getElementById('tunnel-badge') as HTMLSpanElement;

  const appendLog = (el: HTMLDivElement, line: string) => {
    el.textContent += `\n${line}`;
    el.scrollTop = el.scrollHeight;
  };

  subscribeLeakEvents((ev: LeakEvent) => {
    appendLog(
      guardConsole,
      `[${ev.timestamp.slice(11, 19)}] [${ev.layer.toUpperCase()}] ${ev.blocked ? 'BLOCKED' : 'DETECTED'} ${ev.method} ${ev.url} — ${ev.detail}`
    );
  });

  document.getElementById('btn-js-guard')?.addEventListener('click', async () => {
    appendLog(guardConsole, `> Attempting window.fetch("${report!.onChainProof.rpcEndpoint}")...`);
    try {
      await window.fetch(report!.onChainProof.rpcEndpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_blockNumber', params: [] }),
      });
    } catch (err) {
      appendLog(guardConsole, `✓ Caught error: ${err instanceof Error ? err.message : String(err)}`);
    }
  });

  document.getElementById('btn-csp-block')?.addEventListener('click', async () => {
    appendLog(
      guardConsole,
      `> Bypassing JS guard via pre-wrap nativeFetch("${report!.onChainProof.rpcEndpoint}") to test Browser CSP...`
    );
    const res = await testBrowserCspBypassBlock(report!.onChainProof.rpcEndpoint);
    appendLog(
      guardConsole,
      res.blockedByCsp
        ? `✓ PASS: Direct request refused at browser platform level (${res.errorMessage})`
        : `✗ FAIL: ${res.errorMessage}`
    );
  });

  let tunnelConnected = false;
  const liveBtn = document.getElementById('btn-live-nym') as HTMLButtonElement;
  liveBtn?.addEventListener('click', async () => {
    liveBtn.disabled = true;
    tunnelBadge.textContent = 'CONNECTING...';
    tunnelBadge.className = 'pill bnb';
    try {
      const mod = await import('@nymproject/mix-fetch');
      if (!tunnelConnected) {
        appendLog(nymConsole, '> Calling setupMixTunnel({ disableCoverTraffic: true, forceTls: true })...');
        const t0 = performance.now();
        await mod.setupMixTunnel({ disableCoverTraffic: true, forceTls: true });
        tunnelConnected = true;
        appendLog(nymConsole, `✓ Nym 5-hop WASM mixnet tunnel READY in ${Math.round(performance.now() - t0)} ms`);
      }
      tunnelBadge.textContent = 'CONNECTED · 5-HOP MIXNET';
      tunnelBadge.className = 'pill emerald';

      const tIp = performance.now();
      const ipRes = await mod.mixFetch('https://api.ipify.org');
      const exitIp = (await ipRes.text()).trim();
      appendLog(nymConsole, `✓ mixFetch("https://api.ipify.org") -> Exit IP: ${exitIp} (${Math.round(performance.now() - tIp)} ms)`);

      const tRpc = performance.now();
      const rpcRes = await mod.mixFetch(report!.onChainProof.rpcEndpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_blockNumber', params: [] }),
      });
      const rpcJson = (await rpcRes.json()) as { result?: string };
      const blockDec = rpcJson.result ? parseInt(rpcJson.result, 16) : 0;
      appendLog(
        nymConsole,
        `✓ mixFetch("${report!.onChainProof.rpcEndpoint}") -> BSC Testnet Block #${blockDec} (${Math.round(performance.now() - tRpc)} ms) — ZERO direct RPC connection!`
      );
    } catch (err) {
      tunnelBadge.textContent = 'ERROR';
      tunnelBadge.className = 'pill danger';
      appendLog(nymConsole, `✗ Error: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      liveBtn.disabled = false;
    }
  });
}

void boot();
