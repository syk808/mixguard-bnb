import dc from 'node:diagnostics_channel';
import type { Socket } from 'node:net';

export type MonitorPhase = 'setup' | 'app' | 'baseline';

export interface SocketAttemptRecord {
  phase: MonitorPhase;
  host: string;
  port: number;
  timestamp: string;
}

export interface BypassCheckSummary {
  mechanism: 'node:diagnostics_channel (net.client.socket)';
  nodeVersion: string;
  supported: boolean;
  verdict: 'PASS' | 'FAIL' | 'UNSUPPORTED_NODE';
  tunnelHosts: string[];
  appPhaseConnections: Array<{ host: string; port: number; count: number }>;
  bypassHosts: string[];
  baselineHosts: string[];
  totalRecordedAttempts: number;
  knownLimits: string[];
}

export function isSupportedNodeVersion(versionString: string = process.versions.node): boolean {
  const parts = versionString.split('.').map(Number);
  const major = parts[0] ?? 0;
  const minor = parts[1] ?? 0;
  if (major === 22) return minor >= 17;
  if (major === 24) return minor >= 2;
  return major >= 25;
}

/**
 * Implements Nym's official Node.js bypass check using the built-in
 * `net.client.socket` diagnostics channel.
 *
 * Subscribe BEFORE `setupMixTunnel()`, switch to `'app'` before running routed
 * application flows, and switch to `'baseline'` AFTER all app flows complete so
 * HTTP Keep-Alive sockets from direct baselines cannot mask a leak.
 */
export function isLoopbackHost(host: string): boolean {
  return host === '127.0.0.1' || host === '::1' || host === 'localhost';
}

export class NodeBypassMonitor {
  private phase: MonitorPhase = 'setup';
  private subscribed = false;
  private readonly records: SocketAttemptRecord[] = [];
  private readonly listener: (message: unknown) => void;

  constructor() {
    this.listener = (message: unknown) => {
      const payload = message as { socket?: Socket } | null;
      const socket = payload?.socket;
      if (!socket || typeof socket.on !== 'function') return;

      const openedIn = this.phase;
      let resolvedHost: string | undefined;
      let recorded = false;

      socket.once('lookup', (_err: unknown, _addr: unknown, _fam: unknown, host?: string) => {
        if (typeof host === 'string' && host.length > 0) {
          resolvedHost = host;
        }
      });

      socket.on('connectionAttempt', (ip: string, port: number) => {
        if (recorded) return;
        recorded = true;
        this.records.push({
          phase: openedIn,
          host: resolvedHost ?? ip,
          port,
          timestamp: new Date().toISOString(),
        });
      });
    };
  }

  public start(): void {
    if (!isSupportedNodeVersion()) {
      throw new Error(
        `Node.js ${process.versions.node} does not publish all sockets on net.client.socket. Require 22.17.0+, 24.2.0+, or 25+.`
      );
    }
    if (this.subscribed) return;
    this.phase = 'setup';
    dc.subscribe('net.client.socket', this.listener);
    this.subscribed = true;
  }

  public setPhase(nextPhase: MonitorPhase): void {
    this.phase = nextPhase;
  }

  public stop(): void {
    if (!this.subscribed) return;
    dc.unsubscribe('net.client.socket', this.listener);
    this.subscribed = false;
  }

  public getRecords(): readonly SocketAttemptRecord[] {
    return this.records;
  }

  public summarize(allowedExtraHosts: Iterable<string> = []): BypassCheckSummary {
    const supported = isSupportedNodeVersion();
    const tunnelHosts = new Set<string>(
      this.records.filter((r) => r.phase === 'setup').map((r) => r.host)
    );
    // Security hardening: never auto-allow loopback/local-proxy hosts from setup phase,
    // so a proxied clearnet leak during `app` phase cannot hide behind a setup proxy entry.
    const allowedSet = new Set<string>([
      ...[...tunnelHosts].filter((h) => !isLoopbackHost(h)),
      ...allowedExtraHosts,
    ]);

    const appMap = new Map<string, { host: string; port: number; count: number }>();
    const bypassHosts = new Set<string>();
    const baselineHosts = new Set<string>();

    for (const rec of this.records) {
      if (rec.phase === 'baseline') {
        baselineHosts.add(rec.host);
      } else if (rec.phase === 'app') {
        const key = `${rec.host}:${rec.port}`;
        const existing = appMap.get(key);
        if (existing) {
          existing.count += 1;
        } else {
          appMap.set(key, { host: rec.host, port: rec.port, count: 1 });
        }
        if (!allowedSet.has(rec.host)) {
          bypassHosts.add(rec.host);
        }
      }
    }

    const verdict: BypassCheckSummary['verdict'] = !supported
      ? 'UNSUPPORTED_NODE'
      : bypassHosts.size === 0
        ? 'PASS'
        : 'FAIL';

    return {
      mechanism: 'node:diagnostics_channel (net.client.socket)',
      nodeVersion: process.versions.node,
      supported,
      verdict,
      tunnelHosts: [...tunnelHosts],
      appPhaseConnections: [...appMap.values()],
      bypassHosts: [...bypassHosts],
      baselineHosts: [...baselineHosts],
      totalRecordedAttempts: this.records.length,
      knownLimits: [
        'Captures new TCP client socket attempts only; idle HTTP Keep-Alive reuse is avoided by running all direct baselines strictly AFTER the app phase.',
        'Does not capture UDP (QUIC) or OS-level DNS lookups; bootstrap OS DNS is listed explicitly in Part 1 outbound flows, and routed hosts resolve inside the Nym exit IPR.',
        'Detects bypasses in Node.js (detection-only); hard platform-level enforcement is provided in the browser build via Content-Security-Policy (connect-src) omitting BSC RPC hosts.',
      ],
    };
  }
}
