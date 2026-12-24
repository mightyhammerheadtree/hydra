#!/usr/bin/env node
// nanoweb-wtws server: the original nanoweb idea (tiny web browser) rebuilt
// on WTWS instead of chemical.js + Ultraviolet + libcurl/epoxy + a public
// WISP server. No build step, no framework — three tiny HTTP roles:
//
//   1. WebTransport relay (WTWS, ../wtws)        --port 4433 (UDP)
//   2. Loopback-only fetch helper               --app-port 18080
//      Browsers cannot terminate TLS over a raw TCP stream, so HTTPS targets are
//      fetched here server-side and handed back through the tunnel. This
//      port binds loopback: reachable ONLY via a WTWS TCP stream from a
//      client that already passed the tunnel handshake.
//   3. Static client server (this folder)       --static-port 8080
//
//   node nanoweb/server.mjs [--token SECRET] [--host 0.0.0.0] [--port 4433]
//                           [--static-host 127.0.0.1] [--static-port 8080]
//                           [--app-port 18080]
import http from 'node:http';
import { Readable } from 'node:stream';
import { readFileSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { loadOrCreateCert } from '../wtws/cert.mjs';
import { startWtServer } from '../wtws/server.mjs';

const CLIENT_DIR = fileURLToPath(new URL('./client/', import.meta.url));
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36';

// --- /p/ codec (server copy of client/codec.js; keep in sync) -----------------
function encodeTarget(str) {
  const bytes = new TextEncoder().encode(String(str));
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// --- minimal HTML link rewriting ------------------------------------------------
// Turns target-site URLs into /p/<b64url> routes so the service worker keeps
// navigation + subresources inside the tunnel. Deliberately simple (this is
// the anti-Ultraviolet): attributes href/src/action/poster and CSS url().
// JS-driven navigation is not rewritten here (the service worker's
// NWCodec.decideRoute covers fetch/XHR/EventSource instead).
export function rewriteHtml(html, finalUrl) {
  let base = finalUrl;
  const baseMatch = html.match(/<base[^>]*\bhref\s*=\s*["']([^"']*)["']/i);
  if (baseMatch) {
    try { base = new URL(baseMatch[1], finalUrl).href; } catch { /* keep finalUrl */ }
    html = html.replace(/<base[^>]*>/i, '');
  }
  const proxify = (val) => {
    const v = String(val).trim();
    if (!v || v.startsWith('#') || /^(javascript|data|blob|mailto|tel|about):/i.test(v)) return val;
    try {
      const abs = new URL(v, base);
      if (abs.protocol !== 'http:' && abs.protocol !== 'https:') return val;
      return '/p/' + encodeTarget(abs.href);
    } catch {
      return val;
    }
  };
  // srcset: rewrite each candidate URL (data: URIs pass through via
  // proxify's guards). URLs containing literal commas are not handled.
  html = html.replace(/\bsrcset\s*=\s*("([^"]*)"|'([^']*)')/gi, (m, quoted, dq, sq) => {
    const val = dq !== undefined ? dq : sq;
    const rewritten = val.split(',').map((cand) => {
      const t = cand.trim();
      if (!t) return cand;
      const parts = t.split(/\s+/);
      const prox = proxify(parts[0]);
      return parts.length > 1 ? prox + ' ' + parts.slice(1).join(' ') : prox;
    }).join(', ');
    return `srcset=${quoted[0]}${rewritten}${quoted[0]}`;
  });
  html = html.replace(/\b(href|src|action|poster)\s*=\s*("([^"]*)"|'([^']*)')/gi, (m, attr, quoted, dq, sq) => {
    const val = dq !== undefined ? dq : sq;
    return `${attr}=${quoted[0]}${proxify(val)}${quoted[0]}`;
  });
  html = html.replace(/url\(\s*(?:"([^"]*)"|'([^']*)'|([^)'"\s]+))\s*\)/gi, (m, dq, sq, uq) => {
    const val = dq !== undefined ? dq : (sq !== undefined ? sq : uq);
    const q = dq !== undefined ? '"' : (sq !== undefined ? "'" : '');
    return `url(${q}${proxify(val)}${q})`;
  });
  return html;
}

// --- minimal CSS rewriting ----------------------------------------------------------
// Stylesheets fetched through the tunnel must not leak raw target URLs:
// url(...) and @import references are re-rooted the same way as HTML attrs.
export function rewriteCss(css, finalUrl) {
  const proxify = (val) => {
    const v = String(val).trim();
    if (!v || v.startsWith('#') || /^(javascript|data|blob|mailto|tel|about):/i.test(v)) return val;
    try {
      const abs = new URL(v, finalUrl);
      if (abs.protocol !== 'http:' && abs.protocol !== 'https:') return val;
      return '/p/' + encodeTarget(abs.href);
    } catch {
      return val;
    }
  };
  let out = css.replace(/url\(\s*(?:"([^"]*)"|'([^']*)'|([^)'"\s]+))\s*\)/gi, (m, dq, sq, uq) => {
    const val = dq !== undefined ? dq : (sq !== undefined ? sq : uq);
    const q = dq !== undefined ? '"' : (sq !== undefined ? "'" : '');
    return `url(${q}${proxify(val)}${q})`;
  });
  out = out.replace(/@import\s+(?:"([^"]*)"|'([^']*)')/gi, (m, dq, sq) => {
    return `@import "${proxify(dq !== undefined ? dq : sq)}"`;
  });
  return out;
}

// --- loopback fetch helper --------------------------------------------------------
const FORWARD_REQ_HEADERS = ['range', 'cookie', 'content-type', 'if-none-match', 'if-modified-since'];
const FORWARD_RES_HEADERS = ['content-length', 'content-range', 'accept-ranges', 'etag', 'last-modified', 'cache-control', 'expires', 'vary', 'location'];

// Fetch a target URL server-side (browsers cannot terminate TLS over a raw
// tunnel stream). opts: { method, headers, body } forwarded from the tunnel
// client (the SW passes the page request's method/body/Range/etc.).
// Returns { status, contentType, finalUrl, headers, body } where body is a
// Buffer for rewritten text (HTML/CSS) or a web ReadableStream for streamed
// passthrough (binary, media, SSE...). Upstream is asked for identity
// encoding so streamed bytes — and any forwarded content-length — stay exact.
export async function handleAppFetch(targetUrl, opts = {}) {
  let target;
  try {
    target = new URL(targetUrl);
  } catch {
    return { status: 400, contentType: 'text/plain', body: Buffer.from('nanoweb: bad target URL\n') };
  }
  if (target.protocol !== 'http:' && target.protocol !== 'https:') {
    return { status: 400, contentType: 'text/plain', body: Buffer.from('nanoweb: only http/https targets\n') };
  }
  const method = String(opts.method || 'GET').toUpperCase();
  const upHeaders = {
    'user-agent': UA,
    accept: '*/*',
    'accept-language': 'en-US,en;q=0.9',
    'accept-encoding': 'identity',
  };
  if (opts.headers) {
    for (const k of FORWARD_REQ_HEADERS) {
      const v = opts.headers[k];
      if (v !== undefined) upHeaders[k] = Array.isArray(v) ? v.join('; ') : v;
    }
  }
  let res;
  try {
    const init = { method, redirect: 'follow', headers: upHeaders };
    if (opts.body != null && method !== 'GET' && method !== 'HEAD') init.body = opts.body;
    res = await fetch(target.href, init);
  } catch (e) {
    return { status: 502, contentType: 'text/plain', body: Buffer.from('nanoweb: fetch failed: ' + ((e && e.message) || e) + '\n') };
  }
  const contentType = res.headers.get('content-type') || 'application/octet-stream';
  const outHeaders = {};
  for (const k of FORWARD_RES_HEADERS) {
    const v = res.headers.get(k);
    if (v != null) outHeaders[k] = v;
  }
  const setCookie = typeof res.headers.getSetCookie === 'function'
    ? res.headers.getSetCookie()
    : (res.headers.get('set-cookie') ? [res.headers.get('set-cookie')] : []);
  if (setCookie.length) outHeaders['set-cookie'] = setCookie;
  if (method === 'HEAD') {
    return { status: res.status, contentType, finalUrl: res.url, body: Buffer.alloc(0), headers: outHeaders };
  }
  if (/text\/html/i.test(contentType)) {
    const text = Buffer.from(await res.arrayBuffer()).toString('utf8');
    const body = Buffer.from(rewriteHtml(text, res.url), 'utf8');
    return { status: res.status, contentType, finalUrl: res.url, body, headers: { ...outHeaders, 'content-length': String(body.length) } };
  }
  if (/text\/css/i.test(contentType)) {
    const text = Buffer.from(await res.arrayBuffer()).toString('utf8');
    const body = Buffer.from(rewriteCss(text, res.url), 'utf8');
    return { status: res.status, contentType, finalUrl: res.url, body, headers: { ...outHeaders, 'content-length': String(body.length) } };
  }
  return { status: res.status, contentType, finalUrl: res.url, body: res.body, headers: outHeaders };
}

export function createAppServer() {
  return http.createServer(async (req, res) => {
    try {
      const u = new URL(req.url || '/', 'http://127.0.0.1');
      if (u.pathname !== '/fetch') {
        res.writeHead(404, { 'content-type': 'text/plain' });
        res.end('nanoweb app helper: only /fetch\n');
        return;
      }
      const target = u.searchParams.get('u') || '';
      const method = (req.method || 'GET').toUpperCase();
      let reqBody = null;
      if (method !== 'GET' && method !== 'HEAD') {
        const chunks = [];
        let total = 0;
        for await (const c of req) {
          total += c.length;
          if (total > 16 * 1024 * 1024) {
            res.writeHead(413, { 'content-type': 'text/plain' });
            res.end('nanoweb: request body too large\n');
            return;
          }
          chunks.push(c);
        }
        reqBody = Buffer.concat(chunks);
      }
      const headers = {};
      for (const k of FORWARD_REQ_HEADERS) {
        if (req.headers[k] !== undefined) headers[k] = req.headers[k];
      }
      const out = await handleAppFetch(target, { method, headers, body: reqBody });
      const respHeaders = {
        'content-type': out.contentType || 'application/octet-stream',
        connection: 'close',
      };
      const oh = out.headers || {};
      for (const k of FORWARD_RES_HEADERS) {
        if (oh[k] !== undefined) respHeaders[k] = oh[k];
      }
      if (oh['set-cookie']) respHeaders['set-cookie'] = oh['set-cookie'];
      if (Buffer.isBuffer(out.body) || out.body instanceof Uint8Array) {
        respHeaders['content-length'] = out.body.length;
      }
      if (out.finalUrl) respHeaders['x-nw-final-url'] = out.finalUrl;
      res.writeHead(out.status, respHeaders);
      if (out.body == null) { res.end(); return; }
      if (Buffer.isBuffer(out.body) || out.body instanceof Uint8Array) { res.end(out.body); return; }
      const nodeStream = Readable.fromWeb(out.body);
      nodeStream.on('error', () => { try { res.destroy(); } catch { /* response gone */ } });
      nodeStream.pipe(res);
    } catch (e) {
      try {
        res.writeHead(500, { 'content-type': 'text/plain' });
        res.end('nanoweb app error: ' + ((e && e.message) || e) + '\n');
      } catch { /* socket gone */ }
    }
  });
}

// --- static client server -----------------------------------------------------------
const isLoopbackHost = (h) => h === '127.0.0.1' || h === '::1' || h === 'localhost';
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
};

export function startStaticServer({ host = '127.0.0.1', port = 8080, hashB64 = '', wtPort = 4433, token = '', appPort = 18080 } = {}) {
  const injectToken = token && isLoopbackHost(host);
  const server = http.createServer((req, res) => {
    try {
      const path = new URL(req.url || '/', 'http://localhost').pathname;
      if (path === '/' || path === '/index.html') {
        let html = readFileSync(CLIENT_DIR + 'index.html', 'utf8');
        html = html
          .replaceAll('__NW_HASH__', hashB64)
          .replaceAll('__NW_PORT__', String(wtPort))
          .replaceAll('__NW_TOKEN__', injectToken ? token : '')
          .replaceAll('__NW_APP_PORT__', String(appPort));
        res.writeHead(200, { 'content-type': MIME['.html'] });
        res.end(html);
      } else if (path === '/wtws-hash.txt') {
        res.writeHead(200, { 'content-type': MIME['.txt'] });
        res.end(hashB64 + '\n');
      } else if (/^\/(wtws|codec|httputil|sw|app)\.js$/.test(path)) {
        const ext = path.slice(path.lastIndexOf('.'));
        res.writeHead(200, { 'content-type': MIME[ext] || 'text/javascript; charset=utf-8' });
        res.end(readFileSync(CLIENT_DIR + path.slice(1)));
      } else {
        res.writeHead(404, { 'content-type': 'text/plain' });
        res.end('not found\n');
      }
    } catch (e) {
      res.writeHead(500, { 'content-type': 'text/plain' });
      res.end('server error: ' + ((e && e.message) || e) + '\n');
    }
  });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => resolve(server));
  });
}

// --- main ----------------------------------------------------------------------------
function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) { out._.push(a); continue; }
    const eq = a.indexOf('=');
    if (eq >= 0) { out[a.slice(2, eq)] = a.slice(eq + 1); continue; }
    const key = a.slice(2);
    const next = argv[i + 1];
    if (next !== undefined && !next.startsWith('--')) { out[key] = next; i++; }
    else out[key] = true;
  }
  return out;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const host = String(args.host || '0.0.0.0');
  const port = Number(args.port || 4433);
  const staticHost = String(args['static-host'] || '127.0.0.1');
  const staticPort = Number(args['static-port'] || 8080);
  const appHost = String(args['app-host'] || '127.0.0.1');
  const appPort = Number(args['app-port'] || 18080);
  const token = String(args.token || process.env.WTWS_TOKEN || '');
  const keyFile = String(args['key-file'] || 'wtws-key.pem');
  const certFile = String(args['cert-file'] || 'wtws-cert.pem');

  const cert = loadOrCreateCert({ keyFile, certFile });

  // Loopback app helper first (cheap, always available), then WTWS, then static.
  const appServer = createAppServer();
  await new Promise((resolve, reject) => {
    appServer.once('error', reject);
    appServer.listen(appPort, appHost, resolve);
  });

  let wtServer;
  try {
    // NOTE: denyPrivate stays OFF here on purpose — the browser reaches the
    // app helper over a WTWS TCP stream to 127.0.0.1:appPort. Protect this
    // server with --token instead, and only run it where you want a relay.
    wtServer = await startWtServer({ host, port, token, denyPrivate: false, cert });
  } catch (e) {
    console.error('[nanoweb] ' + ((e && e.message) || e));
    appServer.close();
    process.exit(1);
  }

  const staticServer = await startStaticServer({
    host: staticHost, port: staticPort, hashB64: cert.hashB64, wtPort: port, token, appPort,
  });
  if (token && !isLoopbackHost(staticHost)) {
    console.error('[nanoweb] WARNING: static server binds a non-loopback address; the token is NOT injected ' +
      'into the page. Type it manually, or bind static to 127.0.0.1.');
  }

  const localHost = isLoopbackHost(host) ? host : '127.0.0.1';
  console.log('nanoweb-wtws server (no chemical.js, no UV — just WTWS)');
  console.log(`  Open this   : http://${staticHost}:${staticPort}/`);
  console.log(`  WebTransport: https://${localHost}:${port}/wtws  (bind ${host}:${port})`);
  console.log(`  App helper  : http://${appHost}:${appPort}/fetch (loopback only, via tunnel)`);
  console.log(`  Cert SHA-256: ${cert.hashB64}`);
  console.log(`  Auth        : ${token ? 'token required (--token / WTWS_TOKEN)' : 'OPEN — set --token if anyone else can reach this port!'}`);
  console.log('  Press Ctrl+C to stop.');

  const shutdown = async () => {
    try { await wtServer.close(); } catch { /* ignore */ }
    try { staticServer.close(); } catch { /* ignore */ }
    try { appServer.close(); } catch { /* ignore */ }
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

const invokedAsScript = (() => {
  try {
    return process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
  } catch { return false; }
})();
if (invokedAsScript) {
  main().catch((e) => { console.error('[nanoweb]', (e && e.message) || e); process.exit(1); });
}
