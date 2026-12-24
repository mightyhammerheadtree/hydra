// nanoweb-pulsarwisp service worker — route proxied requests through
// pulsar-wisp (WISP v1 over direct WebRTC) to the loopback app helper.
//
// Twin of nanoweb/client/sw.js with the transport swapped: WTWS TCP streams
// -> pulsar-wisp WISP streams. Routing (NWCodec.decideRoute), method/body/
// header forwarding and response streaming are identical; only the tunnel
// carrier differs. Config (endpoint ip:port + DTLS fingerprint + app port)
// arrives via postMessage; one WebRTC session is kept open and multiplexed
// WISP streams carry each helper request. WebSocket cannot be intercepted
// by a service worker (documented limitation, both architectures).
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
  const key = [d.endpoint, d.fingerprint, d.appPort].join('|');
  if (key !== connKey) {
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
    setTimeout(() => resolve(cfg), 8000);
  });
}

async function getConn(c) {
  if (!connPromise) {
    connPromise = (async () => {
      const { connect } = await import('./wisp.js');
      return connect(c.endpoint, { fingerprint: c.fingerprint });
    })();
  }
  try {
    return await connPromise;
  } catch (e) {
    connPromise = null;
    throw e;
  }
}

function concat2(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
}

function pickHeaders(h) {
  const out = {};
  const chunked = /chunked/i.test(h['transfer-encoding'] || '');
  for (const k of ['content-type', 'content-range', 'accept-ranges', 'etag', 'last-modified', 'cache-control', 'expires', 'vary']) {
    if (h[k] !== undefined) out[k] = h[k];
  }
  if (!chunked && h['content-length'] !== undefined) out['content-length'] = h['content-length'];
  // set-cookie is a forbidden response header in service workers (see the
  // wtws twin's sw.js for the full note).
  return out;
}

async function streamResponse(readable, cleanup) {
  const reader = readable.getReader();
  let buf = new Uint8Array(0);
  let head = null;
  while (!head) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value && value.length) buf = concat2(buf, value);
    head = NWHttp.parseResponseHead(buf);
    if (!head && buf.length > 262144) throw new Error('helper response headers too large');
  }
  if (!head) {
    cleanup();
    throw new Error('helper closed without a response');
  }
  const respHeaders = pickHeaders(head.headers);
  if (head.status === 204 || head.status === 205 || head.status === 304) {
    try { await reader.cancel(); } catch { /* ignore */ }
    cleanup();
    return new Response(null, { status: head.status, headers: respHeaders });
  }
  const inner = NWHttp.makeBodyStream(reader, head.headers, head.rest);
  const innerReader = inner.getReader();
  const outer = new ReadableStream({
    async pull(ctrl) {
      const { done, value } = await innerReader.read();
      if (done) { cleanup(); ctrl.close(); return; }
      if (value && value.length) ctrl.enqueue(value);
    },
    cancel(reason) {
      cleanup();
      return innerReader.cancel(reason).catch(() => {});
    },
  });
  return new Response(outer, { status: head.status, headers: respHeaders });
}

async function handle(request, target) {
  const c = await getConfig();
  if (!c) {
    return new Response('nanoweb-pulsarwisp: service worker has no pulsar-wisp config yet — reload the page.', {
      status: 502, headers: { 'content-type': 'text/plain' },
    });
  }
  const conn = await getConn(c);
  const stream = conn.openTCP(c.appHost || '127.0.0.1', Number(c.appPort || 18081));
  const method = (request.method || 'GET').toUpperCase();
  let body = null;
  if (method !== 'GET' && method !== 'HEAD') {
    try {
      const ab = await request.arrayBuffer();
      if (ab.byteLength) body = new Uint8Array(ab);
    } catch { /* bodyless */ }
  }
  const path = '/fetch?u=' + encodeURIComponent(target);
  let head = `${method} ${path} HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: nanoweb-pulsarwisp\r\nConnection: close\r\n`;
  for (const h of ['range', 'content-type', 'if-none-match', 'if-modified-since', 'cookie']) {
    const v = request.headers.get(h);
    if (v) head += `${h}: ${v}\r\n`;
  }
  if (body) head += `content-length: ${body.length}\r\n`;
  head += '\r\n';
  await stream.send(head);
  if (body && body.length) await stream.send(body);
  return streamResponse(stream.readable, () => { try { stream.close(); } catch { /* ignore */ } });
}

self.addEventListener('fetch', (e) => {
  e.respondWith((async () => {
    let clientUrl = '';
    try {
      const client = e.clientId ? await self.clients.get(e.clientId) : null;
      clientUrl = client ? client.url : (e.request.referrer || '');
    } catch {
      clientUrl = e.request.referrer || '';
    }
    const target = NWCodec.decideRoute(e.request.url, clientUrl, e.request.method);
    if (!target) return fetch(e.request);
    return handle(e.request, target);
  })().catch((err) =>
    new Response('nanoweb-pulsarwisp error: ' + ((err && err.message) || err), {
      status: 502, headers: { 'content-type': 'text/plain' },
    })
  ));
});
