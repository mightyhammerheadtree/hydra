#!/usr/bin/env node
/*
 * Hydra — domain-less web proxy backend
 * =======================================
 * Zero-dependency Node.js server (node >= 18). Addressable by raw IP:
 *
 *   node hydra-server.js [port]
 *
 * Endpoints:
 *   /                       single-file frontend (hydra.html, served from disk)
 *   /inject.js              client-side rewriter injected into proxied HTML
 *   /api/session            POST -> {sid}  (session = cookie jar + storage)
 *   /api/cookies            GET/POST document.cookie bridge
 *   /api/storage            GET/POST/DELETE localStorage shim
 *   /api/stats              live counters
 *   /f/<sid>/<target-url>   HTTP(S) fetch proxy w/ rewriting + cookie jar
 *   /f/<sid>/ws/<enc-url>   WebSocket tunnel (upgrade)
 *   /wisp  (WebSocket)      WISP v1 protocol server (TCP + UDP relay) —
 *                           speaks the same wire protocol as wisp-js /
 *                           wisp-server-python, so wisp/epoxy/libcurl.js
 *                           clients can use Hydra as their backend.
 *
 * Design goals: fast (streaming, keep-alive agents, no deps), resilient
 * (no domain, no TLS needed when the frontend is served from this host),
 * compatible (cookies, storage, WS, wasm/css/esm pass-through).
 */

'use strict';

const http = require('http');
const https = require('https');
const net = require('net');
const tls = require('tls');
const dgram = require('dgram');
const dns = require('dns');
const crypto = require('crypto');
const zlib = require('zlib');
const fs = require('fs');
const path = require('path');
const os = require('os');

const VERSION = '1.0.0';

// ---------------------------------------------------------------------------
// config
// ---------------------------------------------------------------------------

const PORT = parseInt(process.env.PORT || (process.argv[2] && !process.argv[2].startsWith('-') ? process.argv[2] : '8080'), 10);
const HOST = process.env.HYDRA_HOST || '0.0.0.0';

// optional access token: --auth <secret> or HYDRA_AUTH env. When set, ?key=
// gates /hydra, /wisp and /api/session; /f/ requires a session created with
// the key (sids are unguessable, so proxied URLs can't be forged).
const AUTH = (() => {
  const i = process.argv.indexOf('--auth');
  if (i > 0 && process.argv[i + 1]) return process.argv[i + 1];
  return process.env.HYDRA_AUTH || null;
})();
function keyEquals(got) {
  // Constant-time compare: hash both sides to fixed length, then
  // timingSafeEqual (no early-exit string === on the secret).
  const a = crypto.createHash('sha256').update(String(got)).digest();
  const b = crypto.createHash('sha256').update(AUTH).digest();
  return crypto.timingSafeEqual(a, b);
}
function hasKey(u) {
  if (!AUTH) return true;
  const q = (String(u).split('?')[1] || '');
  return q.split('&').some((kv) => {
    const eq = kv.indexOf('=');
    if (eq < 0 || kv.slice(0, eq) !== 'key') return false;
    try { return keyEquals(decodeURIComponent(kv.slice(eq + 1))); }
    catch (e) { return false; }
  });
}

// ---------------------------------------------------------------------------
// destination policy + admission (opt-in, read from env per CONNECT so ops
// can toggle without restart; off by default so loopback/LAN development
// setups keep working — enable for publicly reachable servers)
// ---------------------------------------------------------------------------

function denyPrivateEnabled() {
  return /^(1|true|yes)$/i.test(process.env.HYDRA_DENY_PRIVATE || '');
}
function maxStreamsPerConn() {
  const n = parseInt(process.env.HYDRA_MAX_STREAMS_PER_CONN || '1024', 10);
  return Number.isFinite(n) && n >= 0 ? n : 1024;
}
function validHost(h) {
  if (typeof h !== 'string' || h.length === 0 || h.length > 255) return false;
  for (let i = 0; i < h.length; i++) {
    const c = h.charCodeAt(i);
    if (c <= 32 || c === 127) return false;
  }
  return true;
}
function isDeniedIp(ip) {
  if (!ip) return false;
  let s = String(ip).toLowerCase();
  if (s.startsWith('[')) s = s.slice(1);
  if (s.endsWith(']')) s = s.slice(0, -1);
  const pct = s.indexOf('%');
  if (pct >= 0) s = s.slice(0, pct);
  if (net.isIPv4(s)) {
    const o = s.split('.').map(Number);
    return o[0] === 0 || o[0] === 10 || o[0] === 127 || o[0] >= 224 ||
      (o[0] === 100 && (o[1] & 0xc0) === 0x40) ||
      (o[0] === 169 && o[1] === 254) ||
      (o[0] === 172 && (o[1] & 0xf0) === 16) ||
      (o[0] === 192 && o[1] === 168) ||
      (o[0] === 198 && (o[1] & 0xfe) === 18);
  }
  if (net.isIPv6(s)) {
    if (s === '::1' || s === '::') return true;
    const groups = s.split(':');
    if (groups.length === 8 && groups.slice(0, 7).every((g) => /^0*$/.test(g))) return true; // expanded :: / ::1
    if (s.startsWith('::ffff:')) {
      const tail = s.slice(7);
      if (net.isIPv4(tail)) return isDeniedIp(tail);
      const m = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(tail);
      if (m) {
        const hi = parseInt(m[1], 16), lo = parseInt(m[2], 16);
        return isDeniedIp(((hi >> 8) & 255) + '.' + (hi & 255) + '.' + ((lo >> 8) & 255) + '.' + (lo & 255));
      }
      return true; // mapped form we cannot classify: fail closed
    }
    const f = parseInt(groups[0] || '0', 16);
    return (f & 0xffc0) === 0xfe80 || (f & 0xfe00) === 0xfc00 || (f & 0xff00) === 0xff00;
  }
  return false;
}
// dns.lookup replacement for net/tls/http connect: when the deny policy is
// on, denied resolved addresses are filtered out (error if none remain).
// When off it delegates to dns.lookup unchanged.
function policyLookup(hostname, options, callback) {
  if (typeof options === 'function') { callback = options; options = {}; }
  if (!denyPrivateEnabled()) return dns.lookup(hostname, options, callback);
  const wantAll = !!(options && options.all);
  dns.lookup(hostname, Object.assign({}, options, { all: true }), (err, addrs) => {
    if (err) return callback(err);
    const ok = (addrs || []).filter((a) => !isDeniedIp(a.address));
    if (!ok.length) {
      const e = new Error('destination denied by HYDRA_DENY_PRIVATE policy: ' + hostname);
      e.code = 'EHYDRA_DENIED';
      return callback(e);
    }
    if (wantAll) return callback(null, ok);
    return callback(null, ok[0].address, ok[0].family);
  });
}
// UDP CONNECT targets: single-flight coalescing + 30s positive cache
// (repeated streams to the same host previously re-resolved every time).
const udpLookupCache = new Map();
const udpLookupFlights = new Map();
function lookupUdpTarget(host) {
  const hit = udpLookupCache.get(host);
  if (hit && hit.expires > Date.now()) return Promise.resolve(hit.addr);
  let flight = udpLookupFlights.get(host);
  if (flight) return new Promise((resolve) => flight.push(resolve));
  flight = [];
  udpLookupFlights.set(host, flight);
  dns.lookup(host, (err, addr) => {
    udpLookupFlights.delete(host);
    const cbs = flight.splice(0);
    if (!err && addr) {
      if (udpLookupCache.size > 1024) udpLookupCache.clear();
      udpLookupCache.set(host, { addr, expires: Date.now() + 30000 });
    }
    for (const r of cbs) r(err ? null : addr);
  });
  return new Promise((resolve) => flight.push(resolve));
}
const DIR = __dirname;
const MAX_REWRITE = 32 * 1024 * 1024; // max HTML/CSS size we buffer+rewrite
const SESSION_TTL = 6 * 60 * 60 * 1000;

const AGENT_HTTP = new http.Agent({ keepAlive: true, keepAliveMsecs: 30e3, maxSockets: 256, maxFreeSockets: 64, scheduling: 'lifo' });
const AGENT_HTTPS = new https.Agent({ keepAlive: true, keepAliveMsecs: 30e3, maxSockets: 256, maxFreeSockets: 64, scheduling: 'lifo' });

const REQ_STRIP = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
  'te', 'trailer', 'transfer-encoding', 'upgrade', 'host', 'cookie',
  'accept-encoding', 'origin', 'referer', 'sec-websocket-key',
  'sec-websocket-version', 'sec-websocket-extensions', 'sec-websocket-protocol',
]);
const RES_STRIP = new Set([
  'connection', 'keep-alive', 'transfer-encoding', 'upgrade',
  'content-security-policy', 'content-security-policy-report-only',
  'x-frame-options', 'strict-transport-security', 'set-cookie',
  'cross-origin-opener-policy', 'cross-origin-embedder-policy',
  'cross-origin-resource-policy', 'clear-site-data', 'report-to', 'nel',
]);

const stats = {
  started: Date.now(),
  http: { requests: 0, bytesIn: 0, bytesOut: 0 },
  wisp: { connections: 0, streams: 0, bytesIn: 0, bytesOut: 0 },
  ws: { tunnels: 0, bytesIn: 0, bytesOut: 0 },
};

// ---------------------------------------------------------------------------
// sessions + cookie jar
// ---------------------------------------------------------------------------

const sessions = new Map();

function createSession(sid) {
  sid = sid || crypto.randomBytes(8).toString('hex');
  const s = { cookies: [], storage: new Map(), created: Date.now(), last: Date.now() };
  sessions.set(sid, s);
  return sid;
}
function getSession(sid) {
  const s = sessions.get(sid);
  if (s) { s.last = Date.now(); return s; }
  return null;
}
setInterval(() => {
  const now = Date.now();
  for (const [sid, s] of sessions) if (now - s.last > SESSION_TTL) sessions.delete(sid);
}, 60e3).unref();

function parseSetCookie(str, reqURL) {
  if (!str) return null;
  const parts = str.split(';');
  const first = parts[0];
  const eq = first.indexOf('=');
  if (eq < 0) return null;
  const cookie = {
    name: first.slice(0, eq).trim(),
    value: first.slice(eq + 1).trim(),
    domain: reqURL.hostname.toLowerCase(),
    hostOnly: true,
    path: '/',
    expires: null,
    secure: false,
  };
  for (let i = 1; i < parts.length; i++) {
    const p = parts[i].trim().toLowerCase();
    if (p.startsWith('domain=')) {
      let d = parts[i].trim().slice(7).toLowerCase().replace(/^\./, '');
      if (d) { cookie.domain = d; cookie.hostOnly = false; }
    } else if (p.startsWith('path=')) {
      const pv = parts[i].trim().slice(5);
      if (pv) cookie.path = pv;
    } else if (p.startsWith('expires=')) {
      const t = Date.parse(parts[i].trim().slice(8));
      if (!isNaN(t)) cookie.expires = t;
    } else if (p.startsWith('max-age=')) {
      const n = parseInt(parts[i].trim().slice(8), 10);
      if (!isNaN(n)) cookie.expires = Date.now() + n * 1000;
    } else if (p === 'secure') {
      cookie.secure = true;
    }
  }
  if (!cookie.name) return null;
  return cookie;
}

function domainMatches(host, domain) {
  host = host.toLowerCase();
  return host === domain || host.endsWith('.' + domain);
}

function storeCookie(session, setCookieStr, reqURL) {
  const c = parseSetCookie(setCookieStr, reqURL);
  if (!c) return;
  // replace or append
  for (let i = 0; i < session.cookies.length; i++) {
    const o = session.cookies[i];
    if (o.name === c.name && o.domain === c.domain && o.path === c.path) {
      session.cookies[i] = c;
      return;
    }
  }
  session.cookies.push(c);
}

function cookiesFor(session, url) {
  if (!session || session.cookies.length === 0) return null;
  const host = url.hostname.toLowerCase();
  const isSecure = url.protocol === 'https:';
  const now = Date.now();
  const out = [];
  for (const c of session.cookies) {
    if (c.expires && c.expires < now) continue;
    if (!domainMatches(host, c.hostOnly ? host : c.domain)) continue;
    if (!url.pathname.startsWith(c.path)) continue;
    if (c.secure && !isSecure) continue;
    out.push(c.name + '=' + c.value);
  }
  return out.length ? out.join('; ') : null;
}

// merge a document.cookie style string ("k=v; k2=v2") into the jar
function storeDocumentCookies(session, cookieStr, url) {
  for (const pair of String(cookieStr).split(';')) {
    const eq = pair.indexOf('=');
    if (eq <= 0) continue;
    const name = pair.slice(0, eq).trim();
    if (!name) continue;
    if (/^(domain|path|expires|max-age|secure|httponly|samesite)$/i.test(name)) continue;
    const value = pair.slice(eq + 1).trim();
    const c = {
      name, value,
      domain: url.hostname.toLowerCase(),
      hostOnly: true,
      path: url.pathname.replace(/\/[^/]*$/, '') || '/',
      expires: null,
      secure: url.protocol === 'https:',
    };
    storeCookie(session, name + '=' + value, url);
  }
}

// ---------------------------------------------------------------------------
// WebSocket codec (RFC 6455, hand-rolled, zero deps)
// ---------------------------------------------------------------------------

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B42';
const WS_MAX_PAYLOAD = 16 * 1024 * 1024; // per-frame and per-message cap
const EMPTY = Buffer.alloc(0);

function wsAcceptKey(key) {
  return crypto.createHash('sha1').update(key + WS_GUID).digest('base64');
}

function unmaskInPlace(buf, key) {
  const len = buf.length;
  if (len === 0) return;
  if (len < 32) {
    for (let i = 0; i < len; i++) buf[i] ^= key[i & 3];
    return;
  }
  const k = key.readUInt32LE(0);
  const n4 = len & ~3;
  for (let i = 0; i < n4; i += 4) buf.writeUInt32LE((buf.readUInt32LE(i) ^ k) >>> 0, i);
  for (let i = n4; i < len; i++) buf[i] ^= key[i & 3];
}

function maskPayload(payload) {
  const key = crypto.randomBytes(4);
  const out = Buffer.allocUnsafe(payload.length);
  const k = key.readUInt32LE(0);
  const len = payload.length;
  const n4 = len & ~3;
  for (let i = 0; i < n4; i += 4) out.writeUInt32LE((payload.readUInt32LE(i) ^ k) >>> 0, i);
  for (let i = n4; i < len; i++) out[i] = payload[i] ^ key[i & 3];
  return { key, out };
}

function makeFrame(opcode, payload, mask) {
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.allocUnsafe(2); header[1] = len;
  } else if (len < 65536) {
    header = Buffer.allocUnsafe(4); header[1] = 126; header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.allocUnsafe(10); header[1] = 127; header.writeBigUInt64BE(BigInt(len), 2);
  }
  header[0] = 0x80 | (opcode & 0x0f);
  if (!mask) return Buffer.concat([header, payload]);
  header[1] |= 0x80;
  const m = maskPayload(payload);
  return Buffer.concat([header, m.key, m.out]);
}

/**
 * Attach an incremental WebSocket frame parser to a socket.
 * opts: { onMessage(opcode, payload), onClose(), onDrain() }
 * Returns a small wrapper: { send, sendMasked, close, closed, socket }
 */
function attachWS(socket, opts) {
  const chunks = [];
  let head = 0; // index of first unconsumed chunk (Array.shift() is O(n))
  let buffered = 0;
  let closed = false;
  let fragOpcode = 0;
  let fragParts = null;
  let fragLen = 0;

  function closeConn(code) {
    if (closed) return;
    closed = true;
    try {
      if (code != null) socket.write(makeFrame(0x8, Buffer.from([code >> 8, code & 0xff])));
      else socket.write(makeFrame(0x8, EMPTY));
    } catch (e) { /* ignore */ }
    socket.destroy();
    if (opts.onClose) opts.onClose();
  }

  function peek(n) {
    if (buffered < n) return null;
    if (head < chunks.length && chunks[head].length >= n) return chunks[head].subarray(0, n);
    const out = Buffer.allocUnsafe(n);
    let off = 0, i = head;
    while (off < n) {
      const c = chunks[i];
      const take = Math.min(c.length, n - off);
      c.copy(out, off, 0, take);
      off += take; i++;
    }
    return out;
  }
  function consume(n) {
    while (n > 0 && head < chunks.length) {
      const c = chunks[head];
      if (c.length <= n) { buffered -= c.length; n -= c.length; head++; }
      else { chunks[head] = c.subarray(n); buffered -= n; n = 0; }
    }
    if (head >= chunks.length) { chunks.length = 0; head = 0; }
    else if (head > 64 && head * 2 >= chunks.length) { chunks.splice(0, head); head = 0; }
  }
  function readBytes(n) {
    if (buffered < n) return null;
    if (chunks.length - head === 1 && chunks[head].length === n) {
      const out = chunks[head]; consume(n); return out;
    }
    const out = Buffer.allocUnsafe(n);
    let off = 0;
    while (off < n) {
      const c = chunks[head];
      const take = Math.min(c.length, n - off);
      c.copy(out, off, 0, take);
      off += take; consume(take);
    }
    return out;
  }

  function parse() {
    for (;;) {
      const h = peek(2);
      if (!h) return;
      const b0 = h[0], b1 = h[1];
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;
      let off = 2;
      if (len === 126) {
        const eh = peek(4); if (!eh) return;
        len = eh.readUInt16BE(2); off = 4;
      } else if (len === 127) {
        const eh = peek(10); if (!eh) return;
        const big = eh.readBigUInt64BE(2);
        if (big > BigInt(WS_MAX_PAYLOAD)) { closeConn(1009); return; }
        len = Number(big); off = 10;
      }
      if (len > WS_MAX_PAYLOAD) { closeConn(1009); return; }
      let maskKey = null;
      if (masked) {
        if (buffered < off + 4) return;
        maskKey = Buffer.from(peek(off + 4).subarray(off, off + 4));
        off += 4;
      }
      if (buffered < off + len) return;
      consume(off);
      const payload = readBytes(len);
      if (maskKey) unmaskInPlace(payload, maskKey);

      if (opcode === 0x9) { // ping -> pong
        socket.write(makeFrame(0xA, payload));
        continue;
      }
      if (opcode === 0x8) { // close
        try { socket.write(makeFrame(0x8, EMPTY)); } catch (e) { /* ignore */ }
        closed = true;
        socket.destroy();
        if (opts.onClose) opts.onClose();
        return;
      }
      if (opcode === 0xA) continue; // pong

      if (opcode === 0) { // continuation
        if (!fragParts) continue;
        fragParts.push(payload);
        fragLen += payload.length;
        if (fragLen > WS_MAX_PAYLOAD) { closeConn(1009); return; }
        if (fin) {
          const full = fragParts.length === 1 ? fragParts[0] : Buffer.concat(fragParts, fragLen);
          const op = fragOpcode;
          fragParts = null; fragLen = 0;
          if (opts.onMessage) opts.onMessage(op, full);
        }
      } else {
        if (!fin) {
          fragOpcode = opcode;
          fragParts = [payload];
          fragLen = payload.length;
        } else if (opts.onMessage) {
          opts.onMessage(opcode, payload);
        }
      }
    }
  }

  socket.on('data', (chunk) => {
    if (closed) return;
    chunks.push(chunk);
    buffered += chunk.length;
    try { parse(); }
    catch (e) { closeConn(1002); }
  });
  socket.on('error', () => { closed = true; try { socket.destroy(); } catch (e) { /* ignore */ } });
  socket.on('close', () => { closed = true; if (opts.onClose) opts.onClose(); });
  // a WS client that half-closes (FIN) is a dead client: end-of-stream must
  // tear the connection down just like a close, or sessions leak for the
  // whole keep-alive timeout (this is what parks Hydra streams for MIGRATE)
  socket.on('end', () => {
    closed = true;
    try { socket.end(); socket.destroy(); } catch (e) { /* ignore */ }
    if (opts.onClose) opts.onClose();
  });
  socket.on('drain', () => { if (opts.onDrain) opts.onDrain(); });
  socket.setNoDelay(true);

  return {
    send: (opcode, payload) => {
      if (closed) return false;
      return socket.write(makeFrame(opcode, payload, false));
    },
    // Write one unmasked frame from parts with a single allocation+copy:
    // callers pass [headBuf, dataBuf, ...] instead of pre-concatenating a
    // protocol frame and then concatenating the WS frame around it (that
    // copied every payload twice). NOTE: raw sockets have no writev API,
    // so one combined buffer is the floor here.
    sendParts: (opcode, parts) => {
      if (closed) return false;
      let total = 0;
      for (const p of parts) total += p.length;
      const hlen = total < 126 ? 2 : total < 65536 ? 4 : 10;
      const out = Buffer.allocUnsafe(hlen + total);
      out[0] = 0x80 | (opcode & 0x0f);
      if (hlen === 2) out[1] = total;
      else if (hlen === 4) { out[1] = 126; out.writeUInt16BE(total, 2); }
      else { out[1] = 127; out.writeBigUInt64BE(BigInt(total), 2); }
      let off = hlen;
      for (const part of parts) { part.copy(out, off); off += part.length; }
      return socket.write(out);
    },
    sendMasked: (opcode, payload) => {
      if (closed) return false;
      return socket.write(makeFrame(opcode, payload, true));
    },
    close: closeConn,
    get closed() { return closed; },
    socket,
  };
}

function wsServerHandshake(req, socket, extraHeaders) {
  const key = req.headers['sec-websocket-key'];
  if (!key) return false;
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\n' +
    'Connection: Upgrade\r\n' +
    'Sec-WebSocket-Accept: ' + wsAcceptKey(key) + '\r\n' +
    (extraHeaders || '') +
    '\r\n'
  );
  return true;
}

// ---------------------------------------------------------------------------
// WISP v1 server (over WebSocket)
// ---------------------------------------------------------------------------

function wispFrame(type, streamId, payload) {
  const head = Buffer.allocUnsafe(5);
  head[0] = type;
  head.writeUInt32LE(streamId >>> 0, 1);
  return Buffer.concat([head, payload]);
}

function ipToInt(ip) {
  const p = ip.split('.');
  return (((+p[0]) << 24) | ((+p[1]) << 16) | ((+p[2]) << 8) | (+p[3])) >>> 0;
}
function intToIp(n) {
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
}

function handleWispConnection(socket) {
  const streams = new Map();
  stats.wisp.connections++;

  function sendClose(streamId, reason) {
    ws.send(0x04, wispFrame(0x04, streamId, Buffer.from([reason])));
  }

  function destroyAll() {
    for (const [, st] of streams) {
      try { if (st.sock) st.sock.destroy(); if (st.udp) st.udp.close(); } catch (e) { /* ignore */ }
    }
    streams.clear();
  }

  const ws = attachWS(socket, {
    onMessage: (opcode, payload) => {
    if (opcode !== 2 || payload.length < 5) return;
    const type = payload[0];
    const streamId = payload.readUInt32LE(1);

    if (type === 0x01) { // CONNECT
      if (streams.has(streamId) || payload.length < 8) return;
      const streamType = payload[5];
      const port = payload.readUInt16LE(6);
      const host = payload.toString('utf8', 8);
      if (!validHost(host)) { sendClose(streamId, 0x03); return; }
      const wispMaxStreams = maxStreamsPerConn();
      if (wispMaxStreams > 0 && streams.size >= wispMaxStreams) { sendClose(streamId, 0x04); return; }
      if (streamType === 0x02) { // UDP stream
        const udp = dgram.createSocket('udp4');
        const st = { udp, udpTarget: null };
        streams.set(streamId, st);
        stats.wisp.streams++;
        udp.on('message', (msg, rinfo) => {
          const p = Buffer.allocUnsafe(6 + msg.length);
          p.writeUInt32LE(ipToInt(rinfo.address), 0);
          p.writeUInt16LE(rinfo.port, 4);
          msg.copy(p, 6);
          stats.wisp.bytesOut += p.length;
          const head = Buffer.allocUnsafe(5);
          head[0] = 0x02; head.writeUInt32LE(streamId >>> 0, 1);
          ws.sendParts(0x02, [head, p]);
        });
        udp.on('error', () => {});
        udp.bind(0, () => {
          // resolve the CONNECT hostname for the first send (cached +
          // coalesced; policy-checked when HYDRA_DENY_PRIVATE is on)
          lookupUdpTarget(host).then((addr) => {
            if (!addr || (denyPrivateEnabled() && isDeniedIp(addr))) { sendClose(streamId, 0x03); return; }
            st.udpTarget = addr;
          });
        });
        return;
      }
      if (streamType !== 0x01) { sendClose(streamId, 0x03); return; }
      // TCP stream
      const sock = net.connect({ port, host, lookup: policyLookup });
      const st = { sock };
      streams.set(streamId, st);
      stats.wisp.streams++;
      sock.setNoDelay(true);
      sock.on('data', (d) => {
        stats.wisp.bytesOut += d.length;
        const head = Buffer.allocUnsafe(5);
        head[0] = 0x02; head.writeUInt32LE(streamId >>> 0, 1);
        const ok = ws.sendParts(0x02, [head, d]);
        if (!ok) { st.paused = true; sock.pause(); }
      });
      sock.on('close', () => {
        if (streams.get(streamId) === st) {
          streams.delete(streamId);
          sendClose(streamId, 0x01);
        }
      });
      sock.on('error', () => {
        if (streams.get(streamId) === st) {
          streams.delete(streamId);
          sendClose(streamId, 0x04);
        }
      });
      return;
    }

    if (type === 0x02) { // DATA
      const st = streams.get(streamId);
      if (!st) return;
      const data = payload.subarray(5);
      stats.wisp.bytesIn += data.length;
      if (st.sock) {
        const ok = st.sock.write(data);
        if (ok) {
          ws.send(0x03, wispFrame(0x03, streamId, EMPTY)); // CONTINUE (flow-control ack)
        } else {
          st.pendingContinue = true;
          st.sock.once('drain', () => {
            if (st.pendingContinue && streams.get(streamId) === st) {
              st.pendingContinue = false;
              ws.send(0x03, wispFrame(0x03, streamId, EMPTY));
            }
          });
        }
      } else if (st.udp) {
        if (data.length >= 6 && st.udpTarget) {
          const addr = intToIp(data.readUInt32LE(0));
          const rport = data.readUInt16LE(4);
          try {
            const ipInt = data.readUInt32LE(0);
            if (!(denyPrivateEnabled() && ipInt !== 0 && isDeniedIp(addr))) {
              st.udp.send(data.subarray(6), rport, addr);
            }
          } catch (e) { /* ignore */ }
        }
      }
      return;
    }

    if (type === 0x04) { // CLOSE
      const st = streams.get(streamId);
      if (st) {
        streams.delete(streamId);
        try { if (st.sock) st.sock.destroy(); if (st.udp) st.udp.close(); } catch (e) { /* ignore */ }
      }
      return;
    }
    // CONTINUE (0x03) is server->client only; ignore anything else
    },
    onClose: () => destroyAll(),
    onDrain: () => {
      // WS socket drained: resume any target sockets we paused
      for (const [, st] of streams) {
        if (st.sock && st.paused) { st.paused = false; st.sock.resume(); }
      }
    },
  });
}

// ---------------------------------------------------------------------------
// WebSocket tunnel (browser WS -> proxied remote WS)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// HYDRA v1 protocol (same wire format as the Rust core)
// ---------------------------------------------------------------------------

const H = { CONNECT: 0x01, DATA: 0x02, ACK: 0x03, DISCONNECT: 0x04, MIGRATE: 0x05, PING: 0x06, PONG: 0x07, RESUMED: 0x08, READY: 0x09, TOKEN: 0x0A };
const HYDRA_INIT_CREDITS = 65536;
const HYDRA_MAX_CREDITS = 1 << 20;
const HYDRA_MIGRATION_GRACE = 30e3;

// token -> { expires, streams: Map(sid -> st) }; parked on abrupt disconnects
const hydraSaved = new Map();
setInterval(() => {
  const now = Date.now();
  for (const [tok, sess] of hydraSaved) {
    if (sess.expires < now) {
      for (const [, st] of sess.streams) {
        try { if (st.sock) st.sock.destroy(); if (st.udp) st.udp.close(); } catch (e) { /* ignore */ }
      }
      hydraSaved.delete(tok);
    }
  }
}, 2000).unref();

function hydraFrame(type, sid, payload) {
  const out = Buffer.allocUnsafe(5 + (payload ? payload.length : 0));
  out[0] = type;
  out.writeUInt32LE(sid >>> 0, 1);
  if (payload && payload.length) payload.copy(out, 5);
  return out;
}
function hydraDataFrame(sid, data) {
  const out = Buffer.allocUnsafe(9 + data.length);
  out[0] = H.DATA;
  out.writeUInt32LE(sid >>> 0, 1);
  out.writeUInt32LE(data.length, 5);
  data.copy(out, 9);
  return out;
}

function handleHydraConnection(socket) {
  const streams = new Map();
  const token = crypto.randomBytes(16);
  stats.hydra = stats.hydra || { connections: 0, streams: 0, resumed: 0 };
  stats.hydra.connections++;

  // priority backpressure: when the WS can't take more, pause upstreams
  // starting from the lowest priority lane; on drain, resume 0 -> 2
  let congested = false;

  function send(type, sid, payload) {
    const head = Buffer.allocUnsafe(5);
    head[0] = type; head.writeUInt32LE(sid >>> 0, 1);
    return payload && payload.length ? ws.sendParts(0x02, [head, payload]) : ws.sendParts(0x02, [head]);
  }
  function sendData(sid, data) {
    const head = Buffer.allocUnsafe(9);
    head[0] = H.DATA; head.writeUInt32LE(sid >>> 0, 1); head.writeUInt32LE(data.length >>> 0, 5);
    return ws.sendParts(0x02, [head, data]);
  }
  function ackStream(sid, n) {
    send(H.ACK, sid, (() => { const b = Buffer.allocUnsafe(4); b.writeUInt32LE(n >>> 0, 0); return b; })());
  }

  function applyCongestion() {
    // pause background lanes first
    for (const prio of [2, 1, 0]) {
      for (const [, st] of streams) {
        if (st.prio === prio && st.sock && !st.sockPaused && !congested) break;
        if (st.prio === prio && st.sock && congested && !st.sockPaused) {
          st.sockPaused = true;
          st.sock.pause();
        }
      }
      if (!congested) break;
    }
  }
  function releaseCongestion() {
    for (const prio of [0, 1, 2]) {
      for (const [, st] of streams) {
        if (st.prio === prio && st.sockPaused) {
          st.sockPaused = false;
          st.sock.resume();
        }
      }
    }
  }

  function sendReady(sid) {
    send(H.READY, sid, EMPTY);
  }

  // wire an upstream TCP socket to THIS connection's ws (MIGRATE rebinds)
  function attachUpstream(sid, st) {
    const sock = st.sock;
    sock.removeAllListeners('data');
    sock.removeAllListeners('close');
    sock.removeAllListeners('error');
    sock.on('data', (d) => {
      if (streams.get(sid) !== st) return;
      stats.hydra.bytesOut = (stats.hydra.bytesOut || 0) + d.length;
      // credit-limited send
      const allowed = Math.min(d.length, st.txCredits);
      if (allowed <= 0) {
        st.parked = st.parked ? Buffer.concat([st.parked, d]) : d;
        if (!st.sockPaused) { st.sockPaused = true; sock.pause(); }
        return;
      }
      if (allowed < d.length) {
        st.parked = Buffer.concat([st.parked && st.parked.length ? st.parked : Buffer.alloc(0), d.subarray(allowed)]);
        if (!st.sockPaused) { st.sockPaused = true; sock.pause(); }
      }
      st.txCredits -= allowed;
      const ok = sendData(sid, d.subarray(0, allowed));
      if (!ok) { congested = true; applyCongestion(); }
    });
    sock.on('close', () => {
      if (streams.get(sid) !== st) return;
      if (st.parked && st.parked.length) {
        // upstream ended but parked bytes remain: deliver on ACK, then close
        st.upstreamClosed = true;
        return;
      }
      streams.delete(sid);
      send(H.DISCONNECT, sid, Buffer.from([0x01]));
    });
    sock.on('error', () => {
      if (streams.get(sid) !== st) return;
      if (st.parked && st.parked.length) { st.upstreamClosed = true; return; }
      streams.delete(sid);
      send(H.DISCONNECT, sid, Buffer.from([0x04]));
    });
  }

  function connectTcp(sid, st, port, host) {
    const sock = net.connect({ port, host, lookup: policyLookup });
    st.sock = sock;
    st.pending = st.pending || Buffer.alloc(0);
    sock.setNoDelay(true);
    sock.on('connect', () => {
      if (streams.get(sid) !== st) return;
      if (st.pending.length) {
        sock.write(st.pending);
        ackStream(sid, st.pending.length);
        st.rxUnacked = 0;
        st.pending = Buffer.alloc(0);
      }
      sendReady(sid);
    });
    attachUpstream(sid, st);
  }

  function connectUdp(sid, st, port, host) {
    const udp = dgram.createSocket('udp4');
    st.udp = udp;
    udp.on('message', (msg, rinfo) => {
      if (streams.get(sid) !== st) return;
      const p = Buffer.allocUnsafe(6 + msg.length);
      p.writeUInt32LE(ipToInt(rinfo.address), 0);
      p.writeUInt16LE(rinfo.port, 4);
      msg.copy(p, 6);
      stats.hydra.bytesOut = (stats.hydra.bytesOut || 0) + p.length;
      sendData(sid, p);
    });
    udp.on('error', () => {});
    udp.bind(0, () => {
      lookupUdpTarget(host).then((addr) => {
        if (!addr || (denyPrivateEnabled() && isDeniedIp(addr))) { send(H.DISCONNECT, sid, Buffer.from([0x04])); return; }
        st.udpTarget = addr + ':' + port;
        sendReady(sid);
      });
    });
  }

  const ws = attachWS(socket, {
    onMessage: (opcode, payload) => {
      if (opcode !== 2 || payload.length < 5) return;
      let off = 0;
      // frames batch inside one message; DATA is length-prefixed
      while (off + 5 <= payload.length) {
        const type = payload[off];
        const sid = payload.readUInt32LE(off + 1);
        const rest = payload.subarray(off + 5);

        if (type === H.CONNECT) {
          if (rest.length < 6) return;
          const proto = rest[0];
          const prio = Math.min(rest[1], 2);
          const port = rest.readUInt16LE(2);
          const hlen = rest.readUInt16LE(4);
          if (rest.length < 6 + hlen) return;
          const host = rest.toString('utf8', 6, 6 + hlen);
          const hydraMaxStreams = maxStreamsPerConn();
          if (!validHost(host) || (hydraMaxStreams > 0 && streams.size >= hydraMaxStreams)) {
            send(H.DISCONNECT, sid, Buffer.from([0x04]));
            off += 5 + 6 + hlen;
            continue;
          }
          const st = { proto, prio, host, port, txCredits: HYDRA_INIT_CREDITS, rxUnacked: 0, parked: null, sockPaused: false };
          streams.set(sid, st);
          stats.hydra.streams++;
          if (proto === 1) connectTcp(sid, st, port, host);
          else if (proto === 2) connectUdp(sid, st, port, host);
          else { streams.delete(sid); send(H.DISCONNECT, sid, Buffer.from([0x03])); }
          off += 5 + 6 + hlen;
          continue;
        }
        if (type === H.DATA) {
          if (rest.length < 4) return;
          const dlen = rest.readUInt32LE(0);
          if (rest.length < 4 + dlen) return;
          const data = rest.subarray(4, 4 + dlen);
          stats.hydra.bytesIn = (stats.hydra.bytesIn || 0) + data.length;
          const st = streams.get(sid);
          if (st) {
            if (st.sock) {
              st.rxUnacked += data.length;
              const ok = st.sock.write(data);
              if (ok) {
                const n = st.rxUnacked; st.rxUnacked = 0;
                ackStream(sid, n);
              } else {
                // ack once the socket drains so the client's window refills
                const wst = st;
                wst.sock.once('drain', () => {
                  if (streams.get(sid) === wst && wst.rxUnacked > 0) {
                    const n = wst.rxUnacked; wst.rxUnacked = 0;
                    ackStream(sid, n);
                  }
                });
              }
            } else if (st.udp) {
              if (data.length >= 6) {
                const ip = data.readUInt32LE(0);
                const rport = data.readUInt16LE(4);
                let target = st.udpTarget ? st.udpTarget.split(':') : null;
                if (ip === 0) {
                  if (target) { try { st.udp.send(data.subarray(6), parseInt(target[1], 10), target[0]); } catch (e) { /* ignore */ } }
                } else {
                  const dstIp = intToIp(ip);
                  try { if (!(denyPrivateEnabled() && isDeniedIp(dstIp))) st.udp.send(data.subarray(6), rport, dstIp); } catch (e) { /* ignore */ }
                }
              }
            } else {
              // still connecting: buffer (like the Rust core)
              st.pending = st.pending && st.pending.length
                ? Buffer.concat([st.pending, data].slice(0, 65536))
                : data;
            }
          }
          off += 9 + dlen;
          continue;
        }
        if (type === H.ACK) {
          if (rest.length < 4) return;
          const n = rest.readUInt32LE(0);
          const st = streams.get(sid);
          if (st) {
            st.txCredits = Math.min(st.txCredits + n, HYDRA_MAX_CREDITS);
            while (st.parked && st.parked.length && st.txCredits > 0) {
              const allowed = Math.min(st.parked.length, st.txCredits);
              sendData(sid, st.parked.subarray(0, allowed));
              st.txCredits -= allowed;
              st.parked = st.parked.subarray(allowed);
            }
            if (!st.parked || !st.parked.length) {
              if (st.sockPaused && st.sock) { st.sockPaused = false; try { st.sock.resume(); } catch (e) { /* */ } }
              if (st.upstreamClosed && streams.get(sid) === st) {
                streams.delete(sid);
                send(H.DISCONNECT, sid, Buffer.from([0x01]));
              }
            }
          }
          off += 9;
          continue;
        }
        if (type === H.DISCONNECT) {
          const st = streams.get(sid);
          if (st) {
            streams.delete(sid);
            try { if (st.sock) st.sock.destroy(); if (st.udp) st.udp.close(); } catch (e) { /* ignore */ }
          }
          off += 6;
          continue;
        }
        if (type === H.MIGRATE) {
          if (rest.length < 16) return;
          const tok = rest.subarray(0, 16);
          const saved = hydraSaved.get(tok.toString('hex'));
          if (!saved) {
            // unknown/expired session
            ws.send(0x02, hydraFrame(H.DISCONNECT, 0, Buffer.from([0x05])));
            return;
          }
          hydraSaved.delete(tok.toString('hex'));
          const live = [];
          for (const [msid, st] of saved.streams) {
            streams.set(msid, st);
            live.push([msid, st]);
            if (st.sock) {
              if (st.sockPaused) { st.sockPaused = false; st.sock.resume(); }
              else { try { st.sock.resume(); } catch (e) { /* ignore */ } }
              // rebind the upstream to THIS connection (old listeners still
              // pointed at the dead socket's ws)
              attachUpstream(msid, st);
              if (st.parked && st.parked.length) {
                const allowed = Math.min(st.parked.length, st.txCredits);
                sendData(msid, st.parked.subarray(0, allowed));
                st.txCredits -= allowed;
                st.parked = st.parked.subarray(allowed);
              }
            }
          }
          stats.hydra.resumed++;
          const parts = [];
          const n16 = Buffer.allocUnsafe(2);
          n16.writeUInt16LE(live.length, 0);
          parts.push(n16);
          for (const [msid, st] of live) {
            const hb = Buffer.from(st.host, 'utf8');
            const rec = Buffer.allocUnsafe(4 + 1 + 1 + 2 + 2 + hb.length + 4);
            rec.writeUInt32LE(msid >>> 0, 0);
            rec[4] = st.proto;
            rec[5] = st.prio;
            rec.writeUInt16LE(st.port, 6);
            rec.writeUInt16LE(hb.length, 8);
            hb.copy(rec, 10);
            rec.writeUInt32LE(st.txCredits >>> 0, 10 + hb.length);
            parts.push(rec);
          }
          ws.send(0x02, hydraFrame(H.RESUMED, 0, Buffer.concat(parts)));
          off += 21;
          continue;
        }
        if (type === H.PING) {
          const nonce = rest.length >= 4 ? rest.subarray(0, 4) : Buffer.from([0, 0, 0, 0]);
          send(H.PONG, 0, nonce);
          off += 9;
          continue;
        }
        // unknown frame: stop parsing this batch
        return;
      }
    },
    onClose: () => {
      // abrupt close: park live streams for migration instead of killing them
      const saved = new Map();
      for (const [sid, st] of streams) {
        if (!st.sock && !st.udp) continue;
        if (st.sock) { st.sock.pause(); st.sockPaused = true; }
        saved.set(sid, st);
      }
      if (saved.size) {
        hydraSaved.set(token.toString('hex'), { expires: Date.now() + HYDRA_MIGRATION_GRACE, streams: saved });
      }
    },
    onDrain: () => {
      congested = false;
      releaseCongestion();
    },
  });

  // welcome: this session's migration token
  ws.send(0x02, hydraFrame(H.TOKEN, 0, token));
}

function handleTunnel(req, socket, head, sid, encodedTarget) {
  if (AUTH && !getSession(sid)) {
    socket.write('HTTP/1.1 401 Unauthorized\r\nContent-Length: 29\r\n\r\nunknown session (auth enabled)\n');
    socket.destroy();
    return;
  }
  let target;
  try { target = new URL(decodeURIComponent(encodedTarget)); }
  catch (e) { socket.destroy(); return; }

  const secure = target.protocol === 'wss:' || target.protocol === 'https:';
  if (target.protocol !== 'ws:' && target.protocol !== 'wss:' &&
      target.protocol !== 'http:' && target.protocol !== 'https:') {
    socket.destroy();
    return;
  }
  const port = target.port ? parseInt(target.port, 10) : (secure ? 443 : 80);
  const host = target.hostname;
  const originProto = secure ? 'https' : 'http';
  const session = getSession(sid);
  const key = crypto.randomBytes(16).toString('base64');
  const pathStr = (target.pathname || '/') + (target.search || '');

  let upstreamOk = false;
  stats.ws.tunnels++;

  const sock = secure
    ? tls.connect({ host, port, servername: host, lookup: policyLookup })
    : net.connect({ host, port, lookup: policyLookup });

  const fail = () => {
    try {
      if (!socket.destroyed && !socket.writableEnded) {
        socket.write('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
      }
    } catch (e) { /* ignore */ }
    try { sock.destroy(); } catch (e) { /* ignore */ }
    try { socket.destroy(); } catch (e) { /* ignore */ }
  };

  sock.on('error', () => { if (!upstreamOk) fail(); else try { socket.destroy(); } catch (e) { /* ignore */ } });
  sock.setTimeout(180000, () => { sock.destroy(); try { socket.destroy(); } catch (e) { /* ignore */ } });

  // parse the upstream 101 response
  let acc = EMPTY;
  function onUpstreamData(chunk) {
    acc = Buffer.concat([acc, chunk]);
    const idx = acc.indexOf('\r\n\r\n');
    if (idx === -1) {
      if (acc.length > 16384) fail();
      return;
    }
    const headStr = acc.subarray(0, idx).toString('latin1');
    const statusLine = headStr.split('\r\n')[0];
    if (!/^HTTP\/1\.[01] 101/.test(statusLine)) { fail(); return; }
    let proto = null;
    for (const line of headStr.split('\r\n')) {
      const pm = /^sec-websocket-protocol:\s*(.+)$/i.exec(line);
      if (pm) { proto = pm[1].trim(); break; }
    }
    sock.off('data', onUpstreamData);
    const rest = acc.subarray(idx + 4);
    upstreamOk = true;

    // accept the browser side
    const extra = proto ? 'Sec-WebSocket-Protocol: ' + proto + '\r\n' : '';
    if (!wsServerHandshake(req, socket, extra)) { sock.destroy(); return; }

    const clientWS = attachWS(socket, {
      onMessage: (op, payload) => {
        stats.ws.bytesIn += payload.length;
        sock.write(makeFrame(op, payload, true)); // we are the client to upstream: mask
      },
      onClose: () => {
        try { sock.write(makeFrame(0x8, EMPTY, true)); } catch (e) { /* ignore */ }
        try { sock.destroy(); } catch (e) { /* ignore */ }
      },
    });
    if (head && head.length) socket.unshift(head);

    attachWS(sock, {
      onMessage: (op, payload) => {
        stats.ws.bytesOut += payload.length;
        clientWS.sendParts(op, [payload]); // server->browser: unmasked writev
      },
      onClose: () => { try { socket.destroy(); } catch (e) { /* ignore */ } },
    });
    if (rest.length) sock.unshift(rest);
  }
  sock.on('data', onUpstreamData);

  // send the upstream handshake
  const lines = [
    'GET ' + pathStr + ' HTTP/1.1',
    'Host: ' + target.host,
    'Upgrade: websocket',
    'Connection: Upgrade',
    'Sec-WebSocket-Key: ' + key,
    'Sec-WebSocket-Version: 13',
  ];
  if (req.headers['sec-websocket-protocol']) {
    lines.push('Sec-WebSocket-Protocol: ' + req.headers['sec-websocket-protocol']);
  }
  lines.push('Origin: ' + originProto + '://' + target.host);
  if (session) {
    const ck = cookiesFor(session, target);
    if (ck) lines.push('Cookie: ' + ck);
  }
  if (req.headers['user-agent']) lines.push('User-Agent: ' + req.headers['user-agent']);
  lines.push('', '');
  sock.write(lines.join('\r\n'));
}

// ---------------------------------------------------------------------------
// upstream fetch + rewriting
// ---------------------------------------------------------------------------

function extractTargetFromProxyURL(u) {
  try {
    const url = new URL(u);
    const m = /^\/f\/([a-f0-9]{16})\/(.*)$/.exec(url.pathname);
    if (m) return m[2] + (url.search || '');
    return null;
  } catch (e) { return null; }
}

function proxyPath(sid, absUrl) {
  return '/f/' + sid + '/' + absUrl;
}

function escapeRegExp(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
  ));
}

function rewriteRefreshHeader(v, target, sid) {
  const m = /^\s*(\d+)\s*;\s*url\s*=\s*(.+)\s*$/i.exec(v);
  if (!m) return v;
  try {
    const abs = new URL(m[2].replace(/^["']|["']$/g, ''), target);
    return m[1] + '; url=' + proxyPath(sid, abs.href);
  } catch (e) { return v; }
}

function errorPage(res, code, message, targetUrl) {
  const html = '<!DOCTYPE html><html><head><meta charset="utf-8"><title>Hydra error</title><style>' +
    'body{font-family:system-ui,sans-serif;background:#0d1117;color:#e6edf3;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}' +
    '.box{max-width:640px;padding:32px;background:#161b22;border:1px solid #30363d;border-radius:12px}' +
    'h1{color:#f85149;font-size:20px;margin:0 0 12px}code{color:#79c0ff;word-break:break-all}p{color:#8b949e;line-height:1.5}' +
    '</style></head><body><div class="box"><h1>&#9888;&#65039; Hydra proxy error ' + code + '</h1>' +
    '<p>' + escapeHtml(message || '') + '</p>' +
    (targetUrl ? '<p>Target: <code>' + escapeHtml(targetUrl) + '</code></p>' : '') +
    '<p>The proxy could not reach or process this page. Check that the host is reachable from the Hydra server.</p>' +
    '<script>try{parent.postMessage({__hydra:true,type:"error",code:' + code + ',message:' +
    JSON.stringify(message || '') + '},"*")}catch(e){}</script>' +
    '</div></body></html>';
  res.writeHead(code, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
  res.end(html);
}

function cssTextRewrite(str, target, sid) {
  str = str.replace(/url\(\s*(['"]?)([^'")]*)\1\s*\)/gi, (m, q, u) => {
    try {
      if (/^(data:|blob:|#)/i.test(u)) return m;
      const abs = new URL(u, target);
      if (abs.protocol === 'http:' || abs.protocol === 'https:') {
        return 'url(' + q + proxyPath(sid, abs.href) + q + ')';
      }
    } catch (e) { /* keep */ }
    return m;
  });
  str = str.replace(/@import\s+(['"])([^'"]+)\1/gi, (m, q, u) => {
    try {
      const abs = new URL(u, target);
      if (abs.protocol === 'http:' || abs.protocol === 'https:') {
        return '@import ' + q + proxyPath(sid, abs.href) + q;
      }
    } catch (e) { /* keep */ }
    return m;
  });
  return str;
}

function cssRewrite(buf, target, sid) {
  return Buffer.from(cssTextRewrite(buf.toString('utf8'), target, sid), 'utf8');
}

// Source for the inline injector embedded into every rewritten HTML page.
// Inlining (instead of only <script src="/inject.js">) guarantees the
// rewriter runs before any page script even if the separate request
// fails (asset not deployed next to the server, stale cached 404, ...).
// Falls back to null -> caller emits the external tag as before.
let injectInlineCache = undefined; // undefined=unresolved, null=unavailable
function getInlineInjectSource() {
  if (assetInject) return typeof assetInject === 'string' ? assetInject : assetInject.toString('utf8');
  if (injectInlineCache !== undefined) return injectInlineCache;
  const tries = [path.join(DIR, 'inject.js')];
  try { tries.push(path.join(process.cwd(), 'inject.js')); } catch (e) { /* ignore */ }
  for (const p of tries) {
    try {
      const src = fs.readFileSync(p, 'utf8');
      if (src) { injectInlineCache = src; return src; }
    } catch (e) { /* next */ }
  }
  injectInlineCache = null;
  return null;
}

function rewriteAttrValue(val, target, sid) {
  try {
    var v = val.trim();
    if (!v) return val;
    if (/^(data:|blob:|javascript:|about:|mailto:|tel:|sms:|#)/i.test(v)) return val;
    if (v.indexOf('/f/' + sid + '/') === 0) return val; // already proxied
    if (/^\/\//.test(v)) {
      return proxyPath(sid, new URL(target.protocol + v, target).href);
    }
    if (/^https?:\/\//i.test(v)) {
      return proxyPath(sid, v);
    }
    if (v.charAt(0) === '/') {
      // root-relative: resolves against the backend origin in the browser,
      // so it must be pinned to the target's root
      return proxyPath(sid, new URL(v, target).href);
    }
    return val; // relative: resolves correctly against the proxy document URL
  } catch (e) { return val; }
}

function rewriteSrcsetValue(val, target, sid) {
  try {
    return String(val).split(',').map(function (part) {
      var t = part.trim().split(/\s+/);
      if (t[0]) t[0] = rewriteAttrValue(t[0], target, sid);
      return t.join(' ');
    }).join(', ');
  } catch (e) { return val; }
}

function htmlRewrite(buf, target, sid, session) {
  let str = buf.toString('utf8');
  // strip CSP meta tags (they would block /inject.js)
  str = str.replace(/<meta[^>]+http-equiv\s*=\s*['"]?content-security-policy['"]?[^>]*>/gi, '');
  // rewrite existing <base href> into proxy space
  str = str.replace(/<base\b[^>]*>/gi, (tag) => {
    const hrefM = /href\s*=\s*(['"])(.*?)\1/i.exec(tag);
    if (!hrefM) return tag;
    try {
      const abs = new URL(hrefM[2], target);
      return tag.replace(new RegExp(escapeRegExp(hrefM[2])), () => proxyPath(sid, abs.href));
    } catch (e) { return tag; }
  });
  // rewrite URL attributes server-side so parser-initiated subresource
  // fetches (<link>, <script type=module>, <img>, no-JS pages) go through
  // the proxy even before inject.js runs
  str = str.replace(
    /(\s(?:src|href|action|formaction|poster|background|data)\s*=\s*)("([^"]*)"|'([^']*)'|([^\s"'`<>=]+))/gi,
    (whole, pre, q, dq, sq, uq) => {
      const val = dq !== undefined ? dq : (sq !== undefined ? sq : uq);
      if (val === undefined) return whole;
      const nv = rewriteAttrValue(val, target, sid);
      if (nv === val) return whole;
      return pre + '"' + nv.replace(/"/g, '&quot;') + '"';
    }
  );
  str = str.replace(
    /(\ssrcset\s*=\s*)("([^"]*)"|'([^']*)')/gi,
    (whole, pre, q, dq, sq) => {
      const val = dq !== undefined ? dq : sq;
      if (val === undefined) return whole;
      const nv = rewriteSrcsetValue(val, target, sid);
      if (nv === val) return whole;
      return pre + '"' + nv.replace(/"/g, '&quot;') + '"';
    }
  );
  // inline <style> elements: url()/@import inside them are not
  // attributes, so the passes above miss them. Unrewritten root-relative
  // font/image URLs would resolve against the Hydra backend origin and
  // 404 (and <link rel=preload> copies would never be "used").
  str = str.replace(/<style\b[^>]*>([\s\S]*?)<\/style\s*>/gi, (m, inner) => {
    if (!inner || (inner.indexOf('url(') === -1 && inner.indexOf('@import') === -1)) return m;
    const open = m.slice(0, m.indexOf('>') + 1);
    return open + cssTextRewrite(inner, target, sid) + '</style>';
  });
  // meta refresh
  str = str.replace(/<meta[^>]+http-equiv\s*=\s*['"]?refresh['"]?[^>]*>/gi, (tag) => {
    const cM = /content\s*=\s*(['"])(.*?)\1/i.exec(tag);
    if (!cM) return tag;
    const rm = /^\s*(\d+)\s*;\s*url\s*=\s*['"]?(.+?)['"]?\s*$/i.exec(cM[2]);
    if (!rm) return tag;
    try {
      const abs = new URL(rm[2], target);
      return tag.replace(new RegExp(escapeRegExp(cM[2])), () => rm[1] + '; url=' + proxyPath(sid, abs.href));
    } catch (e) { return tag; }
  });
  // inject the rewriter before any page script runs
  const cookieStr = (session ? cookiesFor(session, target) : '') || '';
  const cookieScript = '<script>window.__HYDRA_COOKIES=' + JSON.stringify(cookieStr) + ';</script>';
  const inlineSrc = getInlineInjectSource();
  const inject = inlineSrc
    ? cookieScript + '<script>' + inlineSrc.replace(/<\/script/gi, '<\\/script') + '</script>'
    : cookieScript + '<script src="/inject.js"></script>';
  if (/<head[^>]*>/i.test(str)) {
    str = str.replace(/<head[^>]*>/i, (m) => m + inject);
  } else if (/<html[^>]*>/i.test(str)) {
    str = str.replace(/<html[^>]*>/i, (m) => m + '<head>' + inject + '</head>');
  } else {
    str = inject + str;
  }
  return Buffer.from(str, 'utf8');
}

// Drop directives Chromium no longer recognizes (interest-cohort was
// removed with FLoC; Edge logs an "Unrecognized feature" error for it on
// every proxied page that sends the usual DDG/Google header). Keep the
// rest of the policy intact.
function sanitizePermissionsPolicy(v) {
  if (!v) return '';
  return String(v).split(',').map((s) => s.trim())
    .filter((s) => s && !/^interest-cohort\b/i.test(s)).join(', ');
}

function handleUpstream(req, res, sid, session, target, upRes) {
  stats.http.requests++;
  const status = upRes.statusCode || 502;

  const setc = upRes.headers['set-cookie'];
  if (setc) {
    const list = Array.isArray(setc) ? setc : [setc];
    for (const c of list) storeCookie(session, c, target);
  }

  const contentType = (upRes.headers['content-type'] || '').toLowerCase();
  const isHTML = contentType.includes('text/html') || contentType.includes('application/xhtml');
  const isCSS = contentType.includes('text/css');
  const encoding = (upRes.headers['content-encoding'] || '').trim().toLowerCase();
  const knownEnc = ['', 'identity', 'gzip', 'deflate', 'br'];
  const rewritable = (isHTML || isCSS) && status !== 204 && status !== 304 && knownEnc.includes(encoding);

  const outHeaders = {};
  for (const [k, v] of Object.entries(upRes.headers)) {
    const lk = k.toLowerCase();
    if (RES_STRIP.has(lk)) continue;
    if (lk === 'permissions-policy') {
      const clean = sanitizePermissionsPolicy(v);
      if (clean) outHeaders[k] = clean;
      continue;
    }
    if (rewritable && (lk === 'content-length' || lk === 'content-encoding')) continue;
    if (lk === 'location' && status >= 300 && status < 400) {
      try {
        const abs = new URL(String(v), target);
        outHeaders['location'] = proxyPath(sid, abs.href);
      } catch (e) { outHeaders[k] = v; }
      continue;
    }
    if (lk === 'refresh') {
      outHeaders['refresh'] = rewriteRefreshHeader(String(v), target, sid);
      continue;
    }
    outHeaders[k] = Array.isArray(v) ? v.join(', ') : v;
  }
  outHeaders['access-control-allow-origin'] = '*';
  outHeaders['access-control-expose-headers'] = '*';
  outHeaders['access-control-allow-headers'] = '*';
  outHeaders['x-hydra-proxy'] = VERSION;

  if (req.method === 'HEAD' || status === 204 || status === 304) {
    res.writeHead(status, outHeaders);
    res.end();
    upRes.resume();
    return;
  }

  if (!rewritable) {
    // fast path: stream bytes through untouched
    res.writeHead(status, outHeaders);
    upRes.on('data', (d) => { stats.http.bytesOut += d.length; });
    upRes.pipe(res);
    upRes.on('error', () => { try { res.destroy(); } catch (e) { /* ignore */ } });
    return;
  }

  // buffered rewrite path (HTML/CSS only)
  let stream = upRes;
  if (encoding === 'gzip') stream = upRes.pipe(zlib.createGunzip());
  else if (encoding === 'deflate') stream = upRes.pipe(zlib.createInflate());
  else if (encoding === 'br') stream = upRes.pipe(zlib.createBrotliDecompress());

  const parts = [];
  let total = 0;
  stream.on('data', (d) => {
    total += d.length;
    if (total > MAX_REWRITE) {
      stream.destroy();
      try { res.destroy(); } catch (e) { /* ignore */ }
      return;
    }
    parts.push(d);
  });
  stream.on('end', () => {
    try {
      const buf = Buffer.concat(parts, total);
      const out = isHTML ? htmlRewrite(buf, target, sid, session) : cssRewrite(buf, target, sid);
      outHeaders['content-length'] = out.length;
      res.writeHead(status, outHeaders);
      res.end(out);
      stats.http.bytesOut += out.length;
    } catch (e) {
      if (!res.headersSent) errorPage(res, 502, 'rewrite error: ' + e.message, target.href);
      else try { res.destroy(); } catch (er) { /* ignore */ }
    }
  });
  stream.on('error', (e) => {
    if (!res.headersSent) errorPage(res, 502, 'upstream stream error: ' + e.message, target.href);
    else try { res.destroy(); } catch (er) { /* ignore */ }
  });
}

function proxyFetch(req, res, sid, targetStr) {
  if (AUTH && !getSession(sid)) {
    return errorPage(res, 401, 'unknown session (this server requires an access key)');
  }
  const session = getSession(sid) || sessions.get(createSession(sid));
  let target;
  try { target = new URL(targetStr); }
  catch (e) { return errorPage(res, 400, 'Invalid target URL: ' + targetStr); }
  if (target.protocol !== 'http:' && target.protocol !== 'https:') {
    return errorPage(res, 400, 'Hydra only proxies http/https, got ' + target.protocol);
  }

  const mod = target.protocol === 'https:' ? https : http;
  const agent = target.protocol === 'https:' ? AGENT_HTTPS : AGENT_HTTP;

  const headers = {};
  for (const [k, v] of Object.entries(req.headers)) {
    const lk = k.toLowerCase();
    if (REQ_STRIP.has(lk)) continue;
    if (typeof v === 'string') headers[k] = v;
    else if (Array.isArray(v)) headers[k] = v.join(', ');
  }
  headers['Host'] = target.host;
  headers['accept-encoding'] = 'identity';
  if (req.headers['origin']) headers['Origin'] = target.protocol + '//' + target.host;
  if (req.headers['referer']) {
    const r = extractTargetFromProxyURL(req.headers['referer']);
    if (r) {
      try { headers['Referer'] = new URL(r, target).href; } catch (e) { /* skip */ }
    }
  }
  const ck = cookiesFor(session, target);
  if (ck) headers['Cookie'] = ck;

  req.on('data', (d) => { stats.http.bytesIn += d.length; });

  const upReq = mod.request(target, { method: req.method, headers, agent, lookup: policyLookup });
  upReq.setTimeout(60000, () => { upReq.destroy(new Error('upstream timeout (60s)')); });
  upReq.on('error', (e) => {
    if (!res.headersSent) errorPage(res, 502, e.message, target.href);
    else try { res.destroy(); } catch (er) { /* ignore */ }
  });
  upReq.on('response', (upRes) => handleUpstream(req, res, sid, session, target, upRes));

  const hasBody = req.headers['content-length'] !== undefined || req.headers['transfer-encoding'] !== undefined;
  if (hasBody) req.pipe(upReq);
  else upReq.end();
}

// ---------------------------------------------------------------------------
// routing
// ---------------------------------------------------------------------------

const F_RE = /^\/f\/([a-f0-9]{16})\/(.*)$/;
const F_WS_RE = /^\/f\/([a-f0-9]{16})\/ws\/(.+)$/;

let assetHtml = null;
let assetInject = null;
function loadAssets() {
  try { assetHtml = fs.readFileSync(path.join(DIR, 'hydra.html')); }
  catch (e) { assetHtml = null; }
  try { assetInject = fs.readFileSync(path.join(DIR, 'inject.js')); }
  catch (e) { assetInject = null; }
}

function readBody(req, cb, limit) {
  limit = limit || 1024 * 1024;
  const parts = [];
  let n = 0;
  req.on('data', (d) => {
    n += d.length;
    if (n > limit) { req.destroy(); return; }
    parts.push(d);
  });
  req.on('end', () => cb(Buffer.concat(parts).toString('utf8')));
  req.on('error', () => cb(''));
}

const CORS_HEADERS = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': 'GET, POST, PUT, DELETE, OPTIONS',
  'access-control-allow-headers': '*',
};

function route(req, res) {
  const u = req.url || '/';
  const pathOnly = u.split('?')[0];

  if (req.method === 'OPTIONS') {
    res.writeHead(204, CORS_HEADERS);
    return res.end();
  }

  if (pathOnly === '/' || pathOnly === '/index.html') {
    if (assetHtml) {
      res.writeHead(200, Object.assign({ 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' }, CORS_HEADERS));
      return res.end(assetHtml);
    }
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    return res.end('<h1>Hydra server running</h1><p>Put hydra.html next to hydra-server.js and reload.</p>');
  }

  if (pathOnly === '/inject.js') {
    if (assetInject) {
      res.writeHead(200, Object.assign({ 'content-type': 'application/javascript; charset=utf-8', 'cache-control': 'no-store' }, CORS_HEADERS));
      return res.end(assetInject);
    }
    res.writeHead(404, Object.assign({ 'content-type': 'text/plain', 'cache-control': 'no-store' }, CORS_HEADERS));
    return res.end('inject.js missing');
  }

  if (pathOnly === '/favicon.ico') { res.writeHead(204); return res.end(); }

  if (pathOnly === '/healthz') {
    res.writeHead(200, Object.assign({ 'content-type': 'application/json' }, CORS_HEADERS));
    return res.end(JSON.stringify({ ok: true, version: VERSION }));
  }

  if (pathOnly === '/api/stats') {
    const out = Object.assign({}, stats, {
      uptime: Date.now() - stats.started,
      sessions: sessions.size,
      version: VERSION,
    });
    res.writeHead(200, Object.assign({ 'content-type': 'application/json' }, CORS_HEADERS));
    return res.end(JSON.stringify(out));
  }

  if (pathOnly === '/api/session') {
    if (!hasKey(u)) { res.writeHead(401, Object.assign({ 'content-type': 'application/json' }, CORS_HEADERS)); res.end('{"error":"auth required"}'); return; }
    const sid = createSession();
    res.writeHead(200, Object.assign({ 'content-type': 'application/json' }, CORS_HEADERS));
    return res.end(JSON.stringify({ sid }));
  }

  if (pathOnly === '/api/cookies') {
    const q = new URL(u, 'http://localhost').searchParams;
    const sid = q.get('sid') || '';
    const session = getSession(sid);
    if (req.method === 'GET') {
      let out = '';
      if (session && q.get('url')) {
        try { out = cookiesFor(session, new URL(q.get('url'))) || ''; } catch (e) { out = ''; }
      }
      res.writeHead(200, Object.assign({ 'content-type': 'text/plain' }, CORS_HEADERS));
      return res.end(out);
    }
    if (req.method === 'POST') {
      return readBody(req, (body) => {
        try {
          const j = JSON.parse(body || '{}');
          const s = getSession(j.sid || sid);
          if (s && j.url && j.cookie) storeDocumentCookies(s, j.cookie, new URL(j.url));
        } catch (e) { /* ignore */ }
        res.writeHead(200, Object.assign({ 'content-type': 'application/json' }, CORS_HEADERS));
        res.end('{}');
      });
    }
    res.writeHead(405);
    return res.end();
  }

  if (pathOnly === '/api/storage') {
    const q = new URL(u, 'http://localhost').searchParams;
    const sid = q.get('sid') || '';
    const origin = q.get('origin') || '';
    const key = q.get('key') || '';
    const session = getSession(sid);
    let store = null;
    if (session && origin) {
      if (!session.storage.has(origin)) session.storage.set(origin, new Map());
      store = session.storage.get(origin);
    }
    if (req.method === 'GET') {
      const out = {};
      if (store) {
        if (key) out[key] = store.get(key) == null ? null : String(store.get(key));
        else for (const [k, v] of store) out[k] = String(v);
      }
      res.writeHead(200, Object.assign({ 'content-type': 'application/json' }, CORS_HEADERS));
      return res.end(JSON.stringify(out));
    }
    if (req.method === 'POST') {
      return readBody(req, (body) => {
        try {
          const j = JSON.parse(body || '{}');
          const s = getSession(j.sid || sid);
          if (s && j.origin != null) {
            if (!s.storage.has(j.origin)) s.storage.set(j.origin, new Map());
            s.storage.get(j.origin).set(String(j.key), j.value == null ? null : String(j.value));
          }
        } catch (e) { /* ignore */ }
        res.writeHead(200, Object.assign({ 'content-type': 'application/json' }, CORS_HEADERS));
        res.end('{}');
      });
    }
    if (req.method === 'DELETE') {
      if (store && session) {
        if (key) store.delete(key);
        else session.storage.delete(origin);
      }
      res.writeHead(200, Object.assign({ 'content-type': 'application/json' }, CORS_HEADERS));
      return res.end('{}');
    }
    res.writeHead(405);
    return res.end();
  }

  const m = F_RE.exec(pathOnly);
  if (m) {
    const sid = m[1];
    const target = u.slice(('/f/' + sid + '/').length);
    return proxyFetch(req, res, sid, target);
  }

  res.writeHead(404, Object.assign({ 'content-type': 'text/plain' }, CORS_HEADERS));
  res.end('404 - hydra');
}

function onUpgrade(req, socket, head) {
  const u = req.url || '';
  const pathOnly = u.split('?')[0];

  if (pathOnly === '/wisp' || pathOnly === '/wisp/') {
    if (!hasKey(u)) { socket.write('HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\n\r\nauth required'); socket.destroy(); return; }
    if (!wsServerHandshake(req, socket, '')) { socket.destroy(); return; }
    handleWispConnection(socket);
    if (head && head.length) socket.unshift(head);
    return;
  }

  if (pathOnly === '/hydra' || pathOnly === '/hydra/') {
    if (!hasKey(u)) { socket.write('HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\n\r\nauth required'); socket.destroy(); return; }
    if (!wsServerHandshake(req, socket, '')) { socket.destroy(); return; }
    handleHydraConnection(socket);
    if (head && head.length) socket.unshift(head);
    return;
  }

  const m = F_WS_RE.exec(pathOnly);
  if (m) {
    handleTunnel(req, socket, head, m[1], m[2]);
    return;
  }

  socket.destroy();
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

function startHydraServer(port, host) {
  loadAssets();
  if (!assetInject) {
    console.warn('[hydra] WARNING: inject.js not found next to hydra-server.js — proxied pages will fall back to an external /inject.js request (likely 404). Put inject.js in the same directory as hydra-server.js.');
  }
  const server = http.createServer((req, res) => {
    try { route(req, res); }
    catch (e) {
      try { if (!res.headersSent) errorPage(res, 500, 'internal error: ' + e.message); } catch (er) { /* ignore */ }
    }
  });
  server.on('upgrade', (req, socket, head) => {
    try { onUpgrade(req, socket, head); }
    catch (e) { try { socket.destroy(); } catch (er) { /* ignore */ } }
  });
  server.keepAliveTimeout = 75e3;
  setInterval(loadAssets, 10000).unref(); // dev convenience: pick up asset edits
  return new Promise((resolve) => {
    server.listen(port || PORT, host || HOST, () => resolve(server));
  });
}

function lanIPs() {
  const out = [];
  for (const list of Object.values(os.networkInterfaces())) {
    for (const i of list || []) {
      if (i.family === 'IPv4' && !i.internal) out.push(i.address);
    }
  }
  return out;
}

if (require.main === module) {
  startHydraServer(PORT, HOST).then(() => {
    const addrs = ['127.0.0.1'].concat(lanIPs());
    console.log('');
    console.log('  Hydra v' + VERSION + ' - domain-less web proxy backend');
    console.log('  ---------------------------------------------------');
    for (const a of addrs) console.log('  UI   :  http://' + a + ':' + PORT + '/');
    for (const a of addrs) console.log('  HYDRA:  ws://' + a + ':' + PORT + '/hydra');
    for (const a of addrs) console.log('  WISP :  ws://' + a + ':' + PORT + '/wisp');
    console.log('  Stats:  http://127.0.0.1:' + PORT + '/api/stats');
    console.log('  Tip  :  hydra.html can also be opened as a local file');
    console.log('          from any device and pointed at this address.');
    console.log('');
  });
}

module.exports = {
  startHydraServer, attachWS, makeFrame, wsAcceptKey, wsServerHandshake,
  createSession, getSession, cookiesFor, storeCookie, stats, wispFrame,
  handleHydraConnection, hydraFrame, hydraDataFrame,
  // pure helpers shared with the Bun-native edge
  parseSetCookie, domainMatches, storeDocumentCookies,
  extractTargetFromProxyURL, proxyPath, escapeHtml, rewriteRefreshHeader,
  errorPage, cssRewrite, cssTextRewrite, sanitizePermissionsPolicy, rewriteAttrValue, rewriteSrcsetValue, htmlRewrite,
  VERSION, REQ_STRIP, RES_STRIP,
  // destination policy / admission helpers (shared with the Bun edge)
  isDeniedIp, validHost, denyPrivateEnabled, maxStreamsPerConn, policyLookup, lookupUdpTarget, keyEquals,
};
