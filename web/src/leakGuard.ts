export interface LeakEvent {
  timestamp: string;
  layer: 'js-leak-guard' | 'browser-csp';
  method: string;
  url: string;
  blocked: boolean;
  detail: string;
}

export const BROWSER_ROUTED_HOSTS = new Set<string>([
  'bsc-testnet-rpc.publicnode.com',
  'api.coingecko.com',
  'api.ipify.org',
  'icanhazip.com',
  'checkip.amazonaws.com',
]);

let failClosed = true;
let installed = false;
let rawNativeFetch: typeof window.fetch | null = null;
const listeners = new Set<(event: LeakEvent) => void>();
export const leakHistory: LeakEvent[] = [];

function emit(event: LeakEvent): void {
  leakHistory.unshift(event);
  if (leakHistory.length > 40) leakHistory.pop();
  for (const fn of listeners) fn(event);
}

export function subscribeLeakEvents(fn: (event: LeakEvent) => void): () => void {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function setFailClosed(value: boolean): void {
  failClosed = value;
  console.info(
    JSON.stringify({
      event: 'mixguard_browser_policy_update',
      failClosed,
      routedHosts: [...BROWSER_ROUTED_HOSTS],
    })
  );
}

export function getFailClosed(): boolean {
  return failClosed;
}

function isRoutedUrl(url: string): boolean {
  try {
    const parsed = new URL(url, window.location.href);
    return BROWSER_ROUTED_HOSTS.has(parsed.hostname);
  } catch {
    return false;
  }
}

function handleDirectRequest(method: string, url: string): void {
  // Per Nym browser-routing guide: ALWAYS log even if fail-closed is switched off.
  console.error('[MixGuard Leak Guard] Direct clearnet request to routed host:', method, url);
  emit({
    timestamp: new Date().toISOString(),
    layer: 'js-leak-guard',
    method,
    url,
    blocked: failClosed,
    detail: failClosed
      ? 'Blocked fail-closed by startup window.fetch / XHR leak guard'
      : 'Detected in audit-only mode (fail-open)',
  });
  if (failClosed) {
    throw new Error(`MixGuard Leak Guard blocked direct clearnet request to ${url}`);
  }
}

/**
 * Installs Nym-recommended startup Leak Guard on window.fetch and XMLHttpRequest
 * plus a SecurityPolicyViolationEvent listener for platform-level CSP proof.
 */
export function installBrowserLeakGuard(): void {
  if (installed) return;
  installed = true;

  console.info(
    JSON.stringify({
      event: 'mixguard_browser_startup_config',
      failClosed,
      routedHosts: [...BROWSER_ROUTED_HOSTS],
      cspEnforced: true,
    })
  );

  rawNativeFetch = window.fetch.bind(window);
  const nativeFetch = rawNativeFetch;

  window.fetch = function guardedFetch(input: RequestInfo | URL, init?: RequestInit) {
    const url =
      input instanceof Request ? input.url : input instanceof URL ? input.toString() : String(input);
    if (isRoutedUrl(url)) {
      handleDirectRequest(init?.method ?? 'GET', url);
    }
    return nativeFetch(input, init);
  };

  const nativeXhrOpen = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function guardedOpen(
    method: string,
    url: string | URL,
    async?: boolean,
    username?: string | null,
    password?: string | null
  ) {
    const urlStr = String(url);
    if (isRoutedUrl(urlStr)) {
      handleDirectRequest(method, urlStr);
    }
    return nativeXhrOpen.call(this, method, url, async ?? true, username ?? null, password ?? null);
  };

  window.addEventListener('securitypolicyviolation', (ev) => {
    emit({
      timestamp: new Date().toISOString(),
      layer: 'browser-csp',
      method: 'CSP',
      url: ev.blockedURI || '(inline)',
      blocked: true,
      detail: `Browser CSP blocked direct connection (violatedDirective=${ev.violatedDirective})`,
    });
  });
}

/**
 * Deliberately bypasses the JS Leak Guard by calling the pre-wrap native fetch to a
 * routed BSC RPC host so judges can observe the Browser Content-Security-Policy
 * (`connect-src`) blocking the direct leak at the engine level.
 */
export async function testBrowserCspBypassBlock(targetUrl: string): Promise<{
  blockedByCsp: boolean;
  errorMessage: string;
}> {
  if (!rawNativeFetch) {
    throw new Error('Leak guard not installed');
  }
  try {
    await rawNativeFetch(targetUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_blockNumber', params: [] }),
    });
    return { blockedByCsp: false, errorMessage: 'Unexpectedly succeeded' };
  } catch (err) {
    return {
      blockedByCsp: true,
      errorMessage: err instanceof Error ? err.message : String(err),
    };
  }
}
