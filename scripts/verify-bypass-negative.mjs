/**
 * Negative-control proof for Part 3 of the Nym Routing Report.
 *
 * Intentionally initiates a direct native `fetch()` request inside the `app` phase
 * (simulating an accidental clearnet bypass of MixGuardFirewall) to prove that
 * NodeBypassMonitor detects the leak via `net.client.socket` and fails loudly
 * rather than silently printing PASS.
 */
import http from 'node:http';
import { NodeBypassMonitor } from '../src/bypassMonitor.ts';

const monitor = new NodeBypassMonitor();
monitor.start();

// Setup phase has zero pre-authorized application hosts; enter app phase now
monitor.setPhase('app');

// Spin up an ephemeral loopback HTTP server so this negative control runs deterministically in CI
const server = http.createServer((_req, res) => {
  res.writeHead(200, { 'content-type': 'text/plain' });
  res.end('bypass-probe-ok');
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const { port } = server.address();

// Deliberate direct native fetch() bypassing MixGuardFirewall during `app` phase
await fetch(`http://127.0.0.1:${port}/bypass-probe`);

monitor.stop();
server.close();

const summary = monitor.summarize();
const caught = summary.verdict === 'FAIL' && summary.bypassHosts.includes('127.0.0.1');

console.log(
  JSON.stringify(
    {
      test: 'negative-control-bypass-detection',
      mechanism: 'native fetch() captured on net.client.socket',
      verdict: caught ? 'CAUGHT_FAIL' : 'MISSED',
      monitorVerdict: summary.verdict,
      detectedBypassHosts: summary.bypassHosts,
      nodeVersion: summary.nodeVersion,
    },
    null,
    2
  )
);

if (!caught) {
  console.error('ERROR: Bypass monitor failed to detect deliberate clearnet fetch()!');
  process.exit(1);
}
