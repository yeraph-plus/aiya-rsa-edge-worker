// rsa-edge: CF Worker relay for WAF-blocked sources (docs/22).
//   /proxy/{sig}/{b64host}/{path}?<origin query>  — HMAC-bound fetch relay for WAF-blocked sources.
// The /ai route (Workers AI quota channel) was dropped in 2026-12-06: Workers AI is callable directly
// via the public REST API, so the worker-internal forwarding adds nothing.

export interface Env {
  PROXY_KEY: string;
  // Optional JSON object mapping host -> user agent override, e.g. {"www.btsj6.com": "Mozilla/5.0 ..."}.
  // Absent or unparsable values fall back to the built-in browser UA.
  UA_MAP?: string;
}

const SIG_LEN = 24;
const BROWSER_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36';

async function hostSig(key: string, host: string): Promise<string> {
  const enc = new TextEncoder();
  const k = await crypto.subtle.importKey('raw', enc.encode(key), {name: 'HMAC', hash: 'SHA-256'}, false, ['sign']);
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', k, enc.encode(host)));
  return [...mac].map(b => b.toString(16).padStart(2, '0')).join('').slice(0, SIG_LEN);
}

// Defense in depth behind the HMAC: the relay must never reach internal names or ranges.
function privateHost(host: string): boolean {
  if (/(^|\.)(workers\.dev|localhost|local|internal)$/.test(host)) return true;
  const m = host.match(/^(\d{1,3})(\.\d{1,3}){3}$/);
  if (!m) return false;
  const a = Number(m[1]), b = Number(m[2]);
  return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || a >= 224;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/proxy/')) return proxy(request, env, url);
    return new Response('not found\n', {status: 404});
  },
};

// Request shape produced by the app's managed-block generator (src/recipes.ts):
//   https://<worker>/proxy/{hmac24(host)}/{base64url(host)}/{origin path}?{origin query string}
// The signature covers the host only: a valid sig cannot pivot to another host, and it is computable
// at generation time because the host is fixed per source. Query terms are not signed (worst case an
// attacker searches a signed public site — no security boundary crossed).
async function proxy(request: Request, env: Env, url: URL): Promise<Response> {
  if (request.method !== 'GET' && request.method !== 'HEAD') return new Response('method not allowed\n', {status: 405});
  if (!env.PROXY_KEY) return new Response('worker missing PROXY_KEY\n', {status: 500});
  const m = url.pathname.match(/^\/proxy\/([0-9a-f]{24})\/([A-Za-z0-9_-]+)((?:\/.*)?)$/);
  if (!m) return new Response('bad request shape\n', {status: 400});
  let host: string;
  try {
    const b64 = m[2].replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (m[2].length % 4)) % 4);
    host = atob(b64).toLowerCase();
  } catch { return new Response('bad host encoding\n', {status: 400}); }
  if (!/^[a-z0-9][a-z0-9.-]*[a-z0-9]$/.test(host) || host.includes('..') || privateHost(host)) return new Response('host not allowed\n', {status: 403});
  if ((await hostSig(env.PROXY_KEY, host)) !== m[1]) return new Response('signature mismatch\n', {status: 403});
  let uaMap: Record<string, string> = {};
  try { uaMap = env.UA_MAP ? JSON.parse(env.UA_MAP) : {}; } catch { /* fall back to the default UA */ }
  // _abs=1 (relay-control parameter, stripped before forwarding): rewrite relative href/src/action
  // attributes to absolute origin URLs in the response body. SearXNG xpath engines resolve relative
  // result links against the request URL — through the relay that would be the worker's own domain,
  // which the app's result-scope validation then rejects. Sites emitting absolute links are unaffected.
  const params = new URLSearchParams(url.search);
  const abs = params.get('_abs') === '1';
  params.delete('_abs');
  const qs = params.toString();
  const target = 'https://' + host + (m[3] || '/') + (qs ? '?' + qs : '');
  let upstream: Response;
  try {
    upstream = await fetch(target, {
      method: request.method,
      headers: {'user-agent': uaMap[host] ?? BROWSER_UA, 'accept-language': 'zh-CN,zh;q=0.9,en;q=0.8', accept: 'text/html,*/*;q=0.8'},
      redirect: 'follow',
      signal: AbortSignal.timeout(15000),
    });
  } catch {
    // Origin timeout/DNS failure: report a clean 504 instead of a worker exception (1101).
    return new Response('origin unreachable\n', {status: 504, headers: {'x-rsa-proxy': 'cf'}});
  }
  // Only the HTML body matters downstream (SearXNG xpath parsing); strip everything else so cookies,
  // CSP and cache hints from the origin never leak into the container's response handling.
  const contentType = upstream.headers.get('content-type') ?? 'text/html; charset=utf-8';
  if (!abs || request.method === 'HEAD' || !contentType.includes('text/html')) {
    return new Response(upstream.body, {status: upstream.status, headers: {'content-type': contentType, 'x-rsa-proxy': 'cf'}});
  }
  const html = await upstream.text();
  const origin = 'https://' + host;
  // Attribute values only, quoted with " or '; a leading "//" is protocol-relative, not site-relative.
  const rewritten = html.replace(/(\s(?:href|src|action|poster)\s*=\s*)(["'])\/(?!\/)/gi, `$1$2${origin}/`);
  return new Response(rewritten, {status: upstream.status, headers: {'content-type': contentType, 'x-rsa-proxy': 'cf'}});
}
