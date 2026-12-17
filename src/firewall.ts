import type { FailurePolicy } from './config.js';

export class MixGuardFailClosedError extends Error {
  public readonly host: string;
  public readonly reason: string;

  constructor(host: string, reason: string) {
    super(`MixGuard fail-closed blocked request to ${host}: ${reason}`);
    this.name = 'MixGuardFailClosedError';
    this.host = host;
    this.reason = reason;
  }
}

export class MixGuardHostPolicyError extends Error {
  public readonly host: string;

  constructor(host: string) {
    super(`MixGuard blocked unapproved outbound host: ${host}`);
    this.name = 'MixGuardHostPolicyError';
    this.host = host;
  }
}

export type FetchLike = (input: string | URL, init?: RequestInit) => Promise<Response>;

/**
 * Bounded concurrency semaphore (Nym guidance: bound concurrent mixnet requests without
 * strictly serializing them, so a connection pool is reused and one slow request cannot
 * stall all others behind a queue of 1).
 */
export class BoundedConcurrencyPool {
  private readonly maxConcurrent: number;
  private active = 0;
  private readonly queue: Array<() => void> = [];

  constructor(maxConcurrent: number) {
    if (!Number.isInteger(maxConcurrent) || maxConcurrent < 1) {
      throw new Error(`maxConcurrent must be a positive integer, got ${maxConcurrent}`);
    }
    this.maxConcurrent = maxConcurrent;
  }

  public get inFlight(): number {
    return this.active;
  }

  public async run<T>(task: () => Promise<T>): Promise<T> {
    if (this.active >= this.maxConcurrent) {
      await new Promise<void>((resolve) => this.queue.push(resolve));
    }
    this.active += 1;
    try {
      return await task();
    } finally {
      this.active -= 1;
      const next = this.queue.shift();
      if (next) next();
    }
  }
}

export interface FirewallOptions {
  routedHosts: ReadonlySet<string>;
  failurePolicy: FailurePolicy;
  isTunnelReady: () => boolean | Promise<boolean>;
  mixFetchFn: FetchLike;
  directFetchFn?: FetchLike;
  maxConcurrent?: number;
  defaultTimeoutMs?: number;
  onEvent?: (event: FirewallAuditEvent) => void;
}

export interface FirewallAuditEvent {
  timestamp: string;
  host: string;
  action: 'routed_mixnet' | 'blocked_fail_closed' | 'blocked_unapproved_host' | 'fallback_clearnet';
  reason: string;
  durationMs?: number;
}

/**
 * Fail-closed MixGuard firewall wrapping Nym mixFetch.
 * - Enforces explicit host allowlist for routed hosts.
 * - Refuses to fall back to clearnet when failurePolicy === 'fail-closed' (default),
 *   preventing accidental clearnet leaks from catch/retry wrappers.
 */
export class MixGuardFirewall {
  private readonly routedHosts: ReadonlySet<string>;
  private readonly failurePolicy: FailurePolicy;
  private readonly isTunnelReady: () => boolean | Promise<boolean>;
  private readonly mixFetchFn: FetchLike;
  private readonly directFetchFn?: FetchLike;
  private readonly pool: BoundedConcurrencyPool;
  private readonly defaultTimeoutMs: number;
  private readonly onEvent?: (event: FirewallAuditEvent) => void;
  public readonly auditLog: FirewallAuditEvent[] = [];

  constructor(opts: FirewallOptions) {
    this.routedHosts = opts.routedHosts;
    this.failurePolicy = opts.failurePolicy;
    this.isTunnelReady = opts.isTunnelReady;
    this.mixFetchFn = opts.mixFetchFn;
    this.directFetchFn = opts.directFetchFn;
    this.pool = new BoundedConcurrencyPool(opts.maxConcurrent ?? 2);
    this.defaultTimeoutMs = opts.defaultTimeoutMs ?? 35_000;
    this.onEvent = opts.onEvent;
  }

  private record(event: FirewallAuditEvent): void {
    this.auditLog.push(event);
    this.onEvent?.(event);
  }

  public async fetch(input: string | URL, init?: RequestInit): Promise<Response> {
    const parsed = input instanceof URL ? input : new URL(input);
    const host = parsed.hostname;

    if (!this.routedHosts.has(host)) {
      this.record({
        timestamp: new Date().toISOString(),
        host,
        action: 'blocked_unapproved_host',
        reason: 'Host is not in MixGuard ROUTED_HOSTS allowlist',
      });
      throw new MixGuardHostPolicyError(host);
    }

    const ready = await this.isTunnelReady();
    if (!ready) {
      if (this.failurePolicy === 'fail-closed') {
        const reason = 'Nym mixnet tunnel is not ready';
        this.record({
          timestamp: new Date().toISOString(),
          host,
          action: 'blocked_fail_closed',
          reason,
        });
        throw new MixGuardFailClosedError(host, reason);
      }

      if (!this.directFetchFn) {
        throw new MixGuardFailClosedError(host, 'fail-open requested but no directFetchFn provided');
      }
      this.record({
        timestamp: new Date().toISOString(),
        host,
        action: 'fallback_clearnet',
        reason: 'Explicit fail-open policy active while tunnel unavailable',
      });
      return this.directFetchFn(parsed.toString(), init);
    }

    return this.pool.run(async () => {
      const started = performance.now();
      const timeoutSignal = AbortSignal.timeout(this.defaultTimeoutMs);
      const signal = init?.signal
        ? AbortSignal.any([init.signal, timeoutSignal])
        : timeoutSignal;

      try {
        const response = await this.mixFetchFn(parsed.toString(), { ...init, signal });
        this.record({
          timestamp: new Date().toISOString(),
          host,
          action: 'routed_mixnet',
          reason: `HTTP ${response.status}`,
          durationMs: Math.round(performance.now() - started),
        });
        return response;
      } catch (err) {
        if (this.failurePolicy === 'fail-closed') {
          const message = err instanceof Error ? err.message : String(err);
          this.record({
            timestamp: new Date().toISOString(),
            host,
            action: 'blocked_fail_closed',
            reason: `Mixnet transport error (no clearnet fallback): ${message}`,
            durationMs: Math.round(performance.now() - started),
          });
          throw new MixGuardFailClosedError(host, message);
        }
        throw err;
      }
    });
  }
}

const IPV4_REGEX = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const IPV6_REGEX = /^[0-9a-f]*:[0-9a-f:.]+$/i;

export function isValidIpAddress(candidate: string): boolean {
  const trimmed = candidate.trim();
  if (IPV4_REGEX.test(trimmed)) {
    return trimmed.split('.').every((octet) => Number(octet) >= 0 && Number(octet) <= 255);
  }
  return IPV6_REGEX.test(trimmed);
}

/**
 * Per Nym Routing Report checklist: never share a real operator/client clearnet IP.
 * Replace direct client IP with RFC 5737 documentation IPv4 (203.0.113.7) or
 * RFC 3849 documentation IPv6 (2001:db8::7) while retaining boolean differ proof.
 */
export function redactClientIpForReport(rawIp: string): string {
  const trimmed = rawIp.trim();
  if (trimmed.includes(':')) {
    return '2001:db8::7 (redacted RFC 3849)';
  }
  return '203.0.113.7 (redacted RFC 5737)';
}

export function median(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1
    ? Math.round(sorted[mid])
    : Math.round((sorted[mid - 1] + sorted[mid]) / 2);
}
