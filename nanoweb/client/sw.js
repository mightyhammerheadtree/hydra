// nanoweb service worker — route /p/<b64url(targetURL)> requests through WTWS.
//
// Flow: page fetch -> this SW -> WTWS TCP stream to the loopback app helper
// (127.0.0.1:appPort on the server machine) -> GET /fetch?u=<target> ->
// helper returns the target body (HTML already link-rewritten server-side).
//
// Config (WTWS url/hash/token + app port) arrives via postMessage from the
// page; the SW keeps one WTWS session open and multiplexes requests as TCP
// streams. No chemical.js, no Ultraviolet, no baremux/epoxy/libcurl.
importScripts('codec.js');
importScripts('httputil.js');

let cfg = null;
let cfgWaiters = [];
let connPromise = null;
let connKey = '';

self.addEventListener('install', () => { self.skipWaiting(); });
self.addEventListener('activate', (e) => { e.waitUntil(self.clients.claim()); });

self.addEventListener('message', (e) => {
  const d = e.data || {};
  if (d.type !== 'nw-config') return;
  const key = [d.url, d.hash, d.token, d.appPort].join('|');
  if (key !== connKey) { // config changed: drop the old session next use
    cfg = d;
    connKey = key;
    if (connPromise) {
      connPromise.then((c) => { try { c.close(); } catch { /* ignore */ } }).catch(() => {});
      connPromise = null;
    }
  } else {
    cfg = d;
  }
  const waiters = cfgWaiters;
  cfgWaiters = [];
  for (const r of waiters) r(cfg);
});

function getConfig() {
  if (cfg) return Promise.resolve(cfg);
  return new Promise((resolve) => {
    cfgWaiters.push(resolve);
    setTimeout(() => resolve(cfg), 8000); // null if page never configured us
  });
}

async function getConn(c) {
  if (!connPromise) {
    connPromise = (async () => {
      const { connect } = await import('./wtws.js');
      return connect({ url: c.url, certHashB64: c.hash || undefined, token: c.token || '' });
    })();
  }
  try {
    return await connPromise;
  } catch (e) {
    connPromise = null;
    throw e;
  }
}

async function readAll(readable) {
  const reader = readable.getReader();
  const chunks = [];
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value && value.length) chunks.push(value);
  }
  const total = chunks.reduce((a, c) => a + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { out.set(c, off); off += c.length; }
  return out;
}

async function handle(request) {
  const u = new URL(request.url);
  const idx = u.pathname.indexOf('/p/');
  if (idx < 0) return undefined; // not a nanoweb route; browser default
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    return new Response('nanoweb-wtws: only GET is supported in v1 (form POSTs are not proxied yet).', {
      status: 405, headers: { 'content-type': 'text/plain' },
    });
  }
  const target = NWCodec.decode(u.pathname.slice(idx + 3));
  const c = await getConfig();
  if (!c) {
    return new Response('nanoweb-wtws: service worker has no WTWS config yet — reload the nanoweb page.', {
      status: 502, headers: { 'content-type': 'text/plain' },
    });
  }
  const conn = await getConn(c);
  const tcp = await conn.openTCP(c.appHost || '127.0.0.1', Number(c.appPort || 18080));
  const path = '/fetch?u=' + encodeURIComponent(target);
  await tcp.write(
    `GET ${path} HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: nanoweb-wtws\r\nConnection: close\r\n\r\n`
  );
  const bytes = await readAll(tcp.readable);
  await tcp.close().catch(() => {});
  const parsed = NWHttp.parseResponse(bytes);
  const nullBody = parsed.status === 204 || parsed.status === 205 || parsed.status === 304;
  return new Response(nullBody ? null : parsed.body, {
    status: parsed.status,
    headers: { 'content-type': parsed.headers['content-type'] || 'application/octet-stream' },
  });
}

self.addEventListener('fetch', (e) => {
  if (!e.request.url.includes('/p/')) return;
  e.respondWith(handle(e.request).catch((err) =>
    new Response('nanoweb-wtws error: ' + ((err && err.message) || err), {
      status: 502, headers: { 'content-type': 'text/plain' },
    })
  ));
});
