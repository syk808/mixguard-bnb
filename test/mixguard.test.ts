import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import fs from 'node:fs';
import path from 'node:path';
import {
  MixGuardFirewall,
  MixGuardFailClosedError,
  MixGuardHostPolicyError,
  BoundedConcurrencyPool,
  isValidIpAddress,
  redactClientIpForReport,
  median,
} from '../src/firewall.js';
import {
  ROUTED_HOSTS,
  formatStartupConfigLog,
  resolveConfig,
} from '../src/config.js';
import { NodeBypassMonitor, isSupportedNodeVersion } from '../src/bypassMonitor.js';
import { renderRoutingReportMarkdown, buildDefaultOutboundFlows } from '../src/routingReport.js';

test('MixGuardFirewall blocks requests fail-closed when tunnel is not ready', async () => {
  let clearnetCalled = false;
  const fw = new MixGuardFirewall({
    routedHosts: new Set(['bsc-testnet-rpc.publicnode.com']),
    failurePolicy: 'fail-closed',
    isTunnelReady: () => false,
    mixFetchFn: async () => new Response('ok'),
    directFetchFn: async () => {
      clearnetCalled = true;
      return new Response('leak');
    },
  });

  await assert.rejects(
    () => fw.fetch('https://bsc-testnet-rpc.publicnode.com'),
    MixGuardFailClosedError
  );
  assert.equal(clearnetCalled, false);
  assert.equal(fw.auditLog.at(-1)?.action, 'blocked_fail_closed');
});

test('MixGuardFirewall rejects unapproved outbound hosts even when tunnel is ready', async () => {
  const fw = new MixGuardFirewall({
    routedHosts: new Set(['bsc-testnet-rpc.publicnode.com']),
    failurePolicy: 'fail-closed',
    isTunnelReady: () => true,
    mixFetchFn: async () => new Response('ok'),
  });

  await assert.rejects(
    () => fw.fetch('https://unapproved-tracker.example/collect'),
    MixGuardHostPolicyError
  );
  assert.equal(fw.auditLog.at(-1)?.action, 'blocked_unapproved_host');
});

test('MixGuardFirewall never falls back to clearnet on mixnet transport error in fail-closed mode', async () => {
  let clearnetCalled = false;
  const fw = new MixGuardFirewall({
    routedHosts: new Set(['bsc-testnet-rpc.publicnode.com']),
    failurePolicy: 'fail-closed',
    isTunnelReady: () => true,
    mixFetchFn: async () => {
      throw new Error('IPR stream reset');
    },
    directFetchFn: async () => {
      clearnetCalled = true;
      return new Response('leak');
    },
  });

  await assert.rejects(
    () => fw.fetch('https://bsc-testnet-rpc.publicnode.com'),
    MixGuardFailClosedError
  );
  assert.equal(clearnetCalled, false);
});

test('MixGuardFirewall routes approved hosts through mixFetch and records audit log', async () => {
  const fw = new MixGuardFirewall({
    routedHosts: ROUTED_HOSTS,
    failurePolicy: 'fail-closed',
    isTunnelReady: () => true,
    mixFetchFn: async () => new Response('{"result":"0x1"}', { status: 200 }),
  });

  const res = await fw.fetch('https://bsc-testnet-rpc.publicnode.com', { method: 'POST' });
  assert.equal(res.status, 200);
  assert.equal(fw.auditLog.at(-1)?.action, 'routed_mixnet');
});

test('BoundedConcurrencyPool enforces maxConcurrent limit without serializing to 1', async () => {
  const pool = new BoundedConcurrencyPool(2);
  let peak = 0;
  let running = 0;

  await Promise.all(
    Array.from({ length: 6 }, () =>
      pool.run(async () => {
        running += 1;
        peak = Math.max(peak, running);
        await new Promise((r) => setTimeout(r, 20));
        running -= 1;
      })
    )
  );

  assert.equal(peak, 2);
  assert.equal(pool.inFlight, 0);
});

test('IP validation, RFC 5737/3849 redaction, and median helpers behave strictly', () => {
  assert.equal(isValidIpAddress('185.246.188.211'), true);
  assert.equal(isValidIpAddress('2001:db8::1'), true);
  assert.equal(isValidIpAddress('999.1.2.3'), false);
  assert.equal(isValidIpAddress('<html>error</html>'), false);

  assert.match(redactClientIpForReport('1.2.3.4'), /203\.0\.113\.7/);
  assert.match(redactClientIpForReport('2606:4700::1'), /2001:db8::7/);
  assert.equal(median([900, 300, 600]), 600);
  assert.equal(median([100, 200, 300, 400]), 250);
});

test('Startup config log emits full state even when privacyEnabled is false', () => {
  const cfg = resolveConfig({ privacyEnabled: false, failurePolicy: 'fail-closed' });
  const parsed = JSON.parse(formatStartupConfigLog(cfg));
  assert.equal(parsed.event, 'mixguard_startup_config');
  assert.equal(parsed.privacyEnabled, false);
  assert.equal(parsed.failurePolicy, 'fail-closed');
  assert.ok(Array.isArray(parsed.routedHosts) && parsed.routedHosts.length >= 3);
});

test('NodeBypassMonitor version check and positive/negative socket detection work accurately', async () => {
  assert.equal(isSupportedNodeVersion('22.17.0'), true);
  assert.equal(isSupportedNodeVersion('22.16.9'), false);
  assert.equal(isSupportedNodeVersion('24.2.0'), true);
  assert.equal(isSupportedNodeVersion('24.1.0'), false);
  assert.equal(isSupportedNodeVersion('26.15.0'), true);

  // Positive control: zero sockets during app phase -> PASS
  const cleanMonitor = new NodeBypassMonitor();
  cleanMonitor.start();
  cleanMonitor.setPhase('app');
  cleanMonitor.stop();
  const cleanSummary = cleanMonitor.summarize();
  assert.equal(cleanSummary.verdict, 'PASS');
  assert.equal(cleanSummary.bypassHosts.length, 0);

  // Negative control: deliberate TCP connect during app phase -> FAIL
  const server = net.createServer((s) => s.end());
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  assert.ok(addr && typeof addr !== 'string');

  const leakMonitor = new NodeBypassMonitor();
  leakMonitor.start();
  leakMonitor.setPhase('app');
  await new Promise<void>((resolve) => {
    const client = net.connect({ host: '127.0.0.1', port: addr.port }, () => {
      client.end();
      resolve();
    });
    client.on('error', () => resolve());
  });
  leakMonitor.stop();
  server.close();

  const leakSummary = leakMonitor.summarize();
  assert.equal(leakSummary.verdict, 'FAIL');
  assert.ok(leakSummary.bypassHosts.includes('127.0.0.1'));

  // Proxy-masking defense: even if 127.0.0.1 was contacted during `setup`, a `127.0.0.1` socket in `app` MUST FAIL
  const server2 = net.createServer((s) => s.end());
  await new Promise<void>((resolve) => server2.listen(0, '127.0.0.1', () => resolve()));
  const addr2 = server2.address();
  assert.ok(addr2 && typeof addr2 !== 'string');

  const proxyLeakMonitor = new NodeBypassMonitor();
  proxyLeakMonitor.start(); // phase === 'setup'
  await new Promise<void>((resolve) => {
    const c = net.connect({ host: '127.0.0.1', port: addr2.port }, () => { c.end(); resolve(); });
    c.on('error', () => resolve());
  });
  proxyLeakMonitor.setPhase('app');
  await new Promise<void>((resolve) => {
    const c = net.connect({ host: '127.0.0.1', port: addr2.port }, () => { c.end(); resolve(); });
    c.on('error', () => resolve());
  });
  proxyLeakMonitor.stop();
  server2.close();

  const proxySummary = proxyLeakMonitor.summarize();
  assert.equal(proxySummary.verdict, 'FAIL');
  assert.ok(proxySummary.bypassHosts.includes('127.0.0.1'));
});

test('Compiled MixGuardTreasury artifact exists and exposes required ABI functions', () => {
  const artifactPath = path.resolve(import.meta.dirname, '..', 'artifacts', 'MixGuardTreasury.json');
  assert.ok(fs.existsSync(artifactPath), 'MixGuardTreasury.json must be compiled first');
  const artifact = JSON.parse(fs.readFileSync(artifactPath, 'utf8'));
  const fnNames = new Set(
    artifact.abi.filter((x: { type: string }) => x.type === 'function').map((x: { name: string }) => x.name)
  );
  for (const required of ['recordPrivateDispatch', 'executeCappedPayout', 'getTreasurySummary', 'setPolicy', 'setPaused']) {
    assert.ok(fnNames.has(required), `Missing ABI function: ${required}`);
  }
  assert.ok(artifact.deployedBytecodeLength > 500);
});

test('renderRoutingReportMarkdown produces all 4 mandatory Nym Routing Report sections', () => {
  const md = renderRoutingReportMarkdown({
    generatedAt: '2026-12-17T08:00:00.000Z',
    project: 'MixGuard BNB',
    track: 'Nym Track',
    nymPackage: '@nymproject/mix-fetch@3.1.2',
    nodeVersion: process.versions.node,
    tunnelSetupMs: 32000,
    warmupRequestMs: 11000,
    privacyPolicy: {
      privacyEnabled: true,
      failurePolicy: 'fail-closed',
      maxConcurrentMixRequests: 2,
      disableCoverTraffic: true,
      forceTls: true,
    },
    outboundFlows: buildDefaultOutboundFlows(),
    sourceIpProof: {
      echoService: 'https://api.ipify.org',
      mixnetExitIp: '185.246.188.211',
      directClientIpRedacted: '203.0.113.7 (redacted RFC 5737)',
      addressesDiffer: true,
    },
    nodeBypassCheck: {
      mechanism: 'node:diagnostics_channel (net.client.socket)',
      nodeVersion: process.versions.node,
      supported: true,
      verdict: 'PASS',
      tunnelHosts: ['validator.nymtech.net'],
      appPhaseConnections: [],
      bypassHosts: [],
      baselineHosts: ['api.ipify.org'],
      totalRecordedAttempts: 2,
      knownLimits: ['Captures new TCP sockets only.'],
    },
    negativeControlCheck: {
      mechanism: 'net.client.socket',
      injectedBypassHost: '127.0.0.1',
      verdict: 'CAUGHT_FAIL',
      detectedHosts: ['127.0.0.1'],
    },
    browserEnforcement: {
      leakGuard: 'window.fetch + XHR',
      cspPolicy: "connect-src 'self' https://validator.nymtech.net wss:",
      routedHostsOmittedFromConnectSrc: ['bsc-testnet-rpc.publicnode.com'],
    },
    latencyBenchmarks: [
      {
        flowName: 'BSC eth_blockNumber',
        sdk: 'viem',
        endpoint: 'https://bsc-testnet-rpc.publicnode.com',
        iterations: 3,
        mixnetSamplesMs: [900, 1100, 1000],
        directSamplesMs: [120, 130, 110],
        mixnetMedianMs: 1000,
        directMedianMs: 120,
        overheadMs: 880,
      },
    ],
    onChainProof: {
      network: 'BNB Smart Chain Testnet',
      chainId: 97,
      rpcEndpoint: 'https://bsc-testnet-rpc.publicnode.com',
      treasuryContract: '0x0000000000000000000000000000000000000001',
      deployTxHash: '0x01',
      mixnetDispatchTxHash: '0x02',
      blockNumber: 148967657,
      routeProofHash: '0x03',
      usdcMockAddress: '0xf468c93b4f9c5fc72698d0674b7c5c61ced124dc',
      usdcMockTotalSupplyRaw: '1000000000',
      explorerContractUrl: 'https://testnet.bscscan.com/address/0x0000000000000000000000000000000000000001',
      explorerDispatchTxUrl: 'https://testnet.bscscan.com/tx/0x02',
    },
    threatModel: {
      protected: ['Hides IP'],
      notProtected: ['On-chain calldata remains public'],
    },
  });

  assert.match(md, /Part 1 — Outbound Flows/);
  assert.match(md, /Part 2 — Source-IP Echo Verification/);
  assert.match(md, /Part 3 — Bypass Detection & Enforcement/);
  assert.match(md, /Part 4 — Tunnel Cold-Start & Multi-Flow Median Latency/);
  assert.match(md, /203\.0\.113\.7/);
});
