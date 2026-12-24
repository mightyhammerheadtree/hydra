#!/usr/bin/env bun
/*
 * hydra-edge-bun.js — the Hydra edge server on Bun's native primitives.
 * =====================================================
 *   bun hydra-edge-bun.js [port]
 *
 * Same wire protocol and HTTP surface as hydra-server.js (Node) and the
 * Rust core, but built on:
 *   - Bun.serve          (native HTTP + WebSocket, no per-frame codec)
 *   - Bun's global fetch (native, connection-pooled upstreams)
 *   - node:net / node:tls / node:dgram (Bun's compat layer) for streams
 *
 * Endpoints identical to hydra-server.js: /, /inject.js, /api/*, /f/...,
 * /hydra (Hydra v1), /wisp (WISP v1), /f/<sid>/ws/... tunnels. The
 * session/cookie/rewrite engine is imported from hydra-server.js so both
 * edges behave identically.
 */
'use strict';

const HYDRA = require('./hydra-server.js');
const net = require('node:net');
const tls = require('node:tls');
const dgram = require('node:dgram');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const PORT = parseInt(process.argv[2] && !process.argv[2].startsWith('-') ? process.argv[2] : (process.env.PORT || '8080'), 10);

// optional access token: --auth <secret> or HYDRA_AUTH env
const AUTH = (() => {
  const i = process.argv.indexOf('--auth');
  if (i > 0 && process.argv[i + 1]) return process.argv[i + 1];
  return process.env.HYDRA_AUTH || null;
})();
function hasKey(query) {
  if (!AUTH) return true;
  return String(query || '').split('&').some((kv) => {
    const eq = kv.indexOf('=');
    if (eq < 0 || kv.slice(0, eq) !== 'key') return false;
    try { return HYDRA.keyEquals(decodeURIComponent(kv.slice(eq + 1))); }
    catch (e) { return false; }
  });
}
const HOST = process.env.HYDRA_HOST || '0.0.0.0';
const DIR = __dirname;
const MAX_REWRITE = 32 * 1024 * 1024;

const H = { CONNECT: 0x01, DATA: 0x02, ACK: 0x03, DISCONNECT: 0x04, MIGRATE: 0x05, PING: 0x06, PONG: 0x07, RESUMED: 0x08, READY: 0x09, TOKEN: 0x0A };
const INIT_CREDITS = 256 * 1024;
const MIGRATION_GRACE = 30e3;

const bstats = { http: 0, hydraConns: 0, hydraStreams: 0, resumed: 0, wispConns: 0, wispStreams: 0, tunnels: 0, bytesIn: 0, bytesOut: 0 };

// parked sessions for MIGRATE: tokenHex -> { expires, streams }
const savedHydra = new Map();
setInterval(() => {
  const now = Date.now();
  for (const [tok, sess] of savedHydra) {
    if (sess.expires < now) {
      for (const [, st] of sess.streams) {
        try { if (st.sock) st.sock.destroy(); if (st.udp) st.udp.close(); } catch (e) { /* ignore */ }
      }
      savedHydra.delete(tok);
    }
  }
}, 2000);

function hFrame(type, sid, payload) {
  const out = Buffer.allocUnsafe(5 + (payload ? payload.length : 0));
  out[0] = type;
  out.writeUInt32LE(sid >>> 0, 1);
  if (payload && payload.length) payload.copy(out, 5);
  return out;
}
function hData(sid, data) {
  const out = Buffer.allocUnsafe(9 + data.length);
  out[0] = H.DATA;
  out.writeUInt32LE(sid >>> 0, 1);
  out.writeUInt32LE(data.length, 5);
  data.copy(out, 9);
  return out;
}
function parseHydraBatch(buf) {
  const frames = [];
  let off = 0;
  while (off + 5 <= buf.length) {
    const type = buf[off];
    const sid = buf.readUInt32LE(off + 1);
    const rest = buf.subarray(off + 5);
    if (type === H.DATA) {
      if (rest.length < 4) break;
      const dlen = rest.readUInt32LE(0);
      if (rest.length < 4 + dlen) break;
      frames.push({ type, sid, data: rest.subarray(4, 4 + dlen) });
      off += 9 + dlen;
      continue;
    }
    frames.push({ type, sid, data: rest });
    off += 5 + rest.length;
    break; // control frames end the batch
  }
  return frames;
}
function ipToIntLE(ip) {
  const a = ip.split('.').map(Number);
  return (((a[0] << 24) | (a[1] << 16) | (a[2] << 8) | a[3]) >>> 0);
}
function intLEToIp(u) {
  return [(u >>> 24) & 255, (u >>> 16) & 255, (u >>> 8) & 255, u & 255].join('.');
}

// ---------------------------------------------------------------------------
// HYDRA v1 over Bun's native WebSocket (ws facade: { send(buf), close() })
// ---------------------------------------------------------------------------

function bunHydraHandler(ws) {
  const send = (buf) => ws.send(buf);
  const streams = new Map();
  const token = crypto.randomBytes(16);
  bstats.hydraConns++;

  function f(type, sid, payload) { send(hFrame(type, sid, payload || Buffer.alloc(0))); }
  function sendData(sid, data) { send(hData(sid, data)); }
  function ack(sid, n) {
    const b = Buffer.allocUnsafe(4);
    b.writeUInt32LE(n >>> 0, 0);
    f(H.ACK, sid, b);
  }

  function wireUpstream(msid, st) {
    st.sock.removeAllListeners('data');
    st.sock.removeAllListeners('close');
    st.sock.removeAllListeners('error');
    st.sock.on('data', (d) => {
      if (streams.get(msid) !== st) return;
      bstats.bytesOut += d.length;
      const allowed = Math.min(d.length, st.txCredits);
      if (allowed <= 0) {
        st.parked = st.parked && st.parked.length ? Buffer.concat([st.parked, d]) : d;
        if (!st.sockPaused) { st.sockPaused = true; st.sock.pause(); }
        return;
      }
      if (allowed < d.length) {
        st.parked = st.parked && st.parked.length ? Buffer.concat([st.parked, d.subarray(allowed)]) : d.subarray(allowed);
        if (!st.sockPaused) { st.sockPaused = true; st.sock.pause(); }
      }
      st.txCredits -= allowed;
      sendData(msid, d.subarray(0, allowed));
    });
    st.sock.on('close', () => {
      if (streams.get(msid) !== st) return;
      if (st.parked && st.parked.length) { st.upstreamClosed = true; return; }
      streams.delete(msid);
      f(H.DISCONNECT, msid, Buffer.from([0x01]));
    });
    st.sock.on('error', () => {
      if (streams.get(msid) !== st) return;
      if (st.parked && st.parked.length) { st.upstreamClosed = true; return; }
      streams.delete(msid);
      f(H.DISCONNECT, msid, Buffer.from([0x04]));
    });
  }

  function onMessage(buf) {
    bstats.bytesIn += buf.length;
    for (const fr of parseHydraBatch(buf)) {
      const d = fr.data;
      if (fr.type === H.CONNECT) {
        if (d.length < 6) continue;
        const proto = d[0];
        const prio = Math.min(d[1], 2);
        const port = d.readUInt16LE(2);
        const hlen = d.readUInt16LE(4);
        if (d.length < 6 + hlen) continue;
        const host = d.toString('utf8', 6, 6 + hlen);
        const st = { proto, prio, host, port, txCredits: INIT_CREDITS, rxUnacked: 0, parked: null, sockPaused: false, pending: Buffer.alloc(0) };
        streams.set(fr.sid, st);
        bstats.hydraStreams++;
        if (proto === 1) {
          const sock = net.connect({ port, host, lookup: HYDRA.policyLookup });
          st.sock = sock;
          sock.setNoDelay(true);
          sock.on('connect', () => {
            if (streams.get(fr.sid) !== st) return;
            if (st.pending.length) {
              sock.write(st.pending);
              ack(fr.sid, st.pending.length);
              st.rxUnacked = 0;
              st.pending = Buffer.alloc(0);
            }
            f(H.READY, fr.sid);
          });
          wireUpstream(fr.sid, st);
        } else if (proto === 2) {
          const udp = dgram.createSocket('udp4');
          st.udp = udp;
          udp.on('message', (msg, rinfo) => {
            if (streams.get(fr.sid) !== st) return;
            const p = Buffer.allocUnsafe(6 + msg.length);
            p.writeUInt32LE(ipToIntLE(rinfo.address), 0);
            p.writeUInt16LE(rinfo.port, 4);
            msg.copy(p, 6);
            bstats.bytesOut += p.length;
            sendData(fr.sid, p);
          });
          udp.on('error', () => {});
          udp.bind(0, () => {
            require('node:dns').lookup(host, (err, addr) => {
              if (err) { f(H.DISCONNECT, fr.sid, Buffer.from([0x04])); return; }
              st.udpTarget = addr + ':' + port;
              f(H.READY, fr.sid);
            });
          });
        } else {
          streams.delete(fr.sid);
          f(H.DISCONNECT, fr.sid, Buffer.from([0x03]));
        }
      } else if (fr.type === H.DATA) {
        const st = streams.get(fr.sid);
        if (!st) continue;
        if (st.sock) {
          st.rxUnacked += d.length;
          const ok = st.sock.write(d);
          if (ok) {
            const n = st.rxUnacked; st.rxUnacked = 0;
            ack(fr.sid, n);
          } else {
            st.sock.once('drain', () => {
              if (streams.get(fr.sid) === st && st.rxUnacked > 0) {
                const n = st.rxUnacked; st.rxUnacked = 0;
                ack(fr.sid, n);
              }
            });
          }
        } else if (st.udp) {
          if (d.length >= 6) {
            const ip = d.readUInt32LE(0);
            const rport = d.readUInt16LE(4);
            if (ip === 0) {
              if (st.udpTarget) {
                const [h, p] = st.udpTarget.split(':');
                try { st.udp.send(d.subarray(6), parseInt(p, 10), h); } catch (e) { /* ignore */ }
              }
            } else {
              try { st.udp.send(d.subarray(6), rport, intLEToIp(ip)); } catch (e) { /* ignore */ }
            }
          }
        } else if (st.pending.length < 65536) {
          st.pending = st.pending.length ? Buffer.concat([st.pending, d]) : Buffer.from(d);
        }
      } else if (fr.type === H.ACK) {
        const st = streams.get(fr.sid);
        if (!st || d.length < 4) continue;
        const n = d.readUInt32LE(0);
        st.txCredits = Math.min(st.txCredits + n, 4 << 20);
        while (st.parked && st.parked.length && st.txCredits > 0) {
          const allowed = Math.min(st.parked.length, st.txCredits);
          sendData(fr.sid, st.parked.subarray(0, allowed));
          st.txCredits -= allowed;
          st.parked = st.parked.subarray(allowed);
        }
        if (!st.parked || !st.parked.length) {
          if (st.sockPaused && st.sock) { st.sockPaused = false; try { st.sock.resume(); } catch (e) { /* */ } }
          if (st.upstreamClosed && streams.get(fr.sid) === st) {
            streams.delete(fr.sid);
            f(H.DISCONNECT, fr.sid, Buffer.from([0x01]));
          }
        }
      } else if (fr.type === H.DISCONNECT) {
        const st = streams.get(fr.sid);
        if (st) {
          streams.delete(fr.sid);
          try { if (st.sock) st.sock.destroy(); if (st.udp) st.udp.close(); } catch (e) { /* ignore */ }
        }
      } else if (fr.type === H.MIGRATE) {
        if (d.length < 16) continue;
        const saved = savedHydra.get(d.subarray(0, 16).toString('hex'));
        if (!saved) { f(H.DISCONNECT, 0, Buffer.from([0x05])); continue; }
        savedHydra.delete(d.subarray(0, 16).toString('hex'));
        const live = [];
        for (const [msid, st] of saved.streams) {
          streams.set(msid, st);
          live.push([msid, st]);
          if (st.sock) {
            if (st.sockPaused) { st.sockPaused = false; st.sock.resume(); }
            wireUpstream(msid, st);
            while (st.parked && st.parked.length && st.txCredits > 0) {
              const allowed = Math.min(st.parked.length, st.txCredits);
              sendData(msid, st.parked.subarray(0, allowed));
              st.txCredits -= allowed;
              st.parked = st.parked.subarray(allowed);
            }
          }
        }
        bstats.resumed++;
        const n16 = Buffer.allocUnsafe(2);
        n16.writeUInt16LE(live.length, 0);
        const parts = [n16];
        for (const [msid, st] of live) {
          const hb = Buffer.from(st.host, 'utf8');
          const rec = Buffer.allocUnsafe(4 + 1 + 1 + 2 + 2 + hb.length + 4);
          rec.writeUInt32LE(msid >>> 0, 0);
          rec[4] = st.proto; rec[5] = st.prio;
          rec.writeUInt16LE(st.port, 6);
          rec.writeUInt16LE(hb.length, 8);
          hb.copy(rec, 10);
          rec.writeUInt32LE(st.txCredits >>> 0, 10 + hb.length);
          parts.push(rec);
        }
        send(hFrame(H.RESUMED, 0, Buffer.concat(parts)));
      } else if (fr.type === H.PING) {
        f(H.PONG, 0, d.subarray(0, 4));
      }
    }
  }

  function onClose() {
    const saved = new Map();
    for (const [sid, st] of streams) {
      if (!st.sock && !st.udp) continue;
      if (st.sock) { st.sock.pause(); st.sockPaused = true; }
      saved.set(sid, st);
    }
    if (saved.size) savedHydra.set(token.toString('hex'), { expires: Date.now() + MIGRATION_GRACE, streams: saved });
  }

  // welcome: this session's migration token
  send(hFrame(H.TOKEN, 0, token));
  return { onMessage, onClose };
}

// ---------------------------------------------------------------------------
// WISP v1 over Bun's native WebSocket
// ---------------------------------------------------------------------------

function bunWispHandler(ws) {
  const send = (buf) => ws.send(buf);
  const streams = new Map();
  bstats.wispConns++;
  const wf = (type, sid, payload) => {
    const out = Buffer.allocUnsafe(5 + (payload ? payload.length : 0));
    out[0] = type;
    out.writeUInt32LE(sid >>> 0, 1);
    if (payload && payload.length) payload.copy(out, 5);
    return out;
  };

  function onMessage(buf) {
    bstats.bytesIn += buf.length;
    if (buf.length < 5) return;
    const type = buf[0];
    const sid = buf.readUInt32LE(1);
    if (type === 0x01) {
      if (buf.length < 8 || streams.has(sid)) return;
      const streamType = buf[5];
      const port = buf.readUInt16LE(6);
      const host = buf.toString('utf8', 8);
      if (streamType === 0x02) {
        const udp = dgram.createSocket('udp4');
        const st = { udp, udpTarget: null };
        streams.set(sid, st);
        bstats.wispStreams++;
        udp.on('message', (msg, rinfo) => {
          const p = Buffer.allocUnsafe(6 + msg.length);
          p.writeUInt32LE(ipToIntLE(rinfo.address), 0);
          p.writeUInt16LE(rinfo.port, 4);
          msg.copy(p, 6);
          bstats.bytesOut += p.length;
          send(wf(0x02, sid, p));
        });
        udp.on('error', () => {});
        udp.bind(0, () => {
          require('node:dns').lookup(host, (err, addr) => {
            if (err) { send(wf(0x04, sid, Buffer.from([0x04]))); return; }
            st.udpTarget = addr + ':' + port;
          });
        });
        return;
      }
      if (streamType !== 0x01) { send(wf(0x04, sid, Buffer.from([0x03]))); return; }
      const sock = net.connect({ port, host, lookup: HYDRA.policyLookup });
      const st = { sock };
      streams.set(sid, st);
      bstats.wispStreams++;
      sock.setNoDelay(true);
      sock.on('data', (d) => {
        bstats.bytesOut += d.length;
        send(wf(0x02, sid, d));
      });
      sock.on('close', () => { if (streams.get(sid) === st) { streams.delete(sid); send(wf(0x04, sid, Buffer.from([0x01]))); } });
      sock.on('error', () => { if (streams.get(sid) === st) { streams.delete(sid); send(wf(0x04, sid, Buffer.from([0x04]))); } });
      return;
    }
    if (type === 0x02) {
      const st = streams.get(sid);
      if (!st) return;
      const data = buf.subarray(5);
      if (st.sock) {
        const ok = st.sock.write(data);
        if (ok) send(wf(0x03, sid));
        else st.sock.once('drain', () => { if (streams.get(sid) === st) send(wf(0x03, sid)); });
      } else if (st.udp && data.length >= 6) {
        const ip = data.readUInt32LE(0);
        const rport = data.readUInt16LE(4);
        if (ip === 0 && st.udpTarget) {
          const [h, p] = st.udpTarget.split(':');
          try { st.udp.send(data.subarray(6), parseInt(p, 10), h); } catch (e) { /* ignore */ }
        } else {
          try { st.udp.send(data.subarray(6), rport, intLEToIp(ip)); } catch (e) { /* ignore */ }
        }
      }
      return;
    }
    if (type === 0x04) {
      const st = streams.get(sid);
      if (st) {
        streams.delete(sid);
        try { if (st.sock) st.sock.destroy(); if (st.udp) st.udp.close(); } catch (e) { /* ignore */ }
      }
    }
  }

  // wisp v1 handshake: CONTINUE(0) with a 256 KiB window
  const cont = Buffer.allocUnsafe(9);
  cont[0] = 0x03;
  cont.writeUInt32LE(0, 1);
  cont.writeUInt32LE(256 * 1024, 5);
  send(cont);
  return {
    onMessage,
    onClose() {
      for (const [, st] of streams) {
        try { if (st.sock) st.sock.destroy(); if (st.udp) st.udp.close(); } catch (e) { /* ignore */ }
      }
      streams.clear();
    },
  };
}

// ---------------------------------------------------------------------------
// /f/<sid>/ws/... tunnel: Bun WS on the browser side, raw socket upstream
// ---------------------------------------------------------------------------

function bunTunnel(ws, target) {
  const m = /^wss?:\/\/([^\/:]+)(?::(\d+))?(\/.*)?$/.exec(target);
  if (!m) { try { ws.close(); } catch (e) { /* */ } return { onMessage() {}, onClose() {} }; }
  const secure = target.startsWith('wss:');
  const host = m[1];
  const port = parseInt(m[2] || (secure ? '443' : '80'), 10);
  const urlPath = m[3] || '/';
  const key = crypto.randomBytes(16).toString('base64');
  const req = 'GET ' + urlPath + ' HTTP/1.1\r\nHost: ' + host +
    '\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ' + key +
    '\r\nSec-WebSocket-Version: 13\r\nOrigin: ' + (secure ? 'https' : 'http') + '://' + host + '\r\n\r\n';
  const sock = secure ? tls.connect({ host, port, servername: host, lookup: HYDRA.policyLookup }) : net.connect({ host, port, lookup: HYDRA.policyLookup });
  let upgraded = false;
  let rbuf = Buffer.alloc(0);
  bstats.tunnels++;

  const parseUpstream = () => {
    for (;;) {
      if (rbuf.length < 2) return;
      const op = rbuf[0] & 0x0f;
      let len = rbuf[1] & 0x7f, off = 2;
      if (len === 126) { if (rbuf.length < 4) return; len = rbuf.readUInt16BE(2); off = 4; }
      else if (len === 127) { if (rbuf.length < 10) return; len = Number(rbuf.readBigUInt64BE(2)); off = 10; }
      if (rbuf.length < off + len) return;
      const payload = rbuf.subarray(off, off + len);
      rbuf = rbuf.subarray(off + len);
      if (op === 0x8) { try { ws.close(); } catch (e) { /* */ } sock.destroy(); return; }
      if (op === 0x2 || op === 0x1 || op === 0x0) {
        bstats.bytesOut += payload.length;
        try { ws.send(Buffer.from(payload)); } catch (e) { /* */ }
      }
    }
  };

  sock.on('data', (d) => {
    rbuf = Buffer.concat([rbuf, d]);
    if (!upgraded) {
      const i = rbuf.indexOf('\r\n\r\n');
      if (i === -1) return;
      if (!/HTTP\/1\.[01] 101/.test(rbuf.subarray(0, i).toString())) {
        try { ws.close(); } catch (e) { /* */ }
        sock.destroy();
        return;
      }
      rbuf = rbuf.subarray(i + 4);
      upgraded = true;
    }
    parseUpstream();
  });
  sock.on('error', () => { try { ws.close(); } catch (e) { /* */ } });
  sock.on('close', () => { try { ws.close(); } catch (e) { /* */ } });
  sock.write(req);

  return {
    onMessage(data) {
      bstats.bytesIn += data.length;
      sock.write(HYDRA.makeFrame(0x2, Buffer.from(data), crypto.randomBytes(4)));
    },
    onClose() { sock.destroy(); },
  };
}

// ---------------------------------------------------------------------------
// HTTP: assets, /api, /f/ via Bun's native fetch
// ---------------------------------------------------------------------------

let assetHtml = fs.readFileSync(path.join(DIR, 'hydra.html'));
let assetInject = fs.readFileSync(path.join(DIR, 'inject.js'));

const CORS = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': 'GET, POST, PUT, DELETE, OPTIONS',
  'access-control-allow-headers': '*',
};

async function serveFetch(req, sid, target) {
  let u;
  try { u = new URL(target); } catch (e) {
    return new Response('bad target', { status: 400, headers: CORS });
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    return new Response('Hydra only proxies http/https, got ' + u.protocol, { status: 400, headers: CORS });
  }
  if (!/^[a-f0-9]{16}$/.test(sid)) {
    return new Response('bad session id', { status: 400, headers: CORS });
  }
  if (!HYDRA.getSession(sid)) HYDRA.createSession(sid);
  const session = HYDRA.getSession(sid);

  const headers = new Headers();
  for (const [k, v] of req.headers) {
    const lk = k.toLowerCase();
    if (HYDRA.REQ_STRIP.has(lk) || lk === 'content-length') continue;
    headers.set(k, v);
  }
  headers.set('Host', u.host);
  headers.set('Accept-Encoding', 'gzip, deflate, br'); // Bun decodes these natively
  if (req.headers.get('origin')) headers.set('Origin', u.origin);
  const referer = req.headers.get('referer');
  if (referer) {
    const inner = HYDRA.extractTargetFromProxyURL(referer);
    if (inner) {
      try { headers.set('Referer', new URL(inner, u).href); } catch (e) { /* keep */ }
    }
  }
  const cookie = HYDRA.cookiesFor(session, u.href);
  if (cookie) headers.set('Cookie', cookie);

  const method = req.method;
  const body = (method === 'GET' || method === 'HEAD') ? undefined : await req.arrayBuffer();
  bstats.http++;

  let up;
  try {
    up = await fetch(u.href, { method, headers, body, redirect: 'manual' });
  } catch (e) {
    return new Response('connect failed: ' + e.message, { status: 502, headers: CORS });
  }

  // capture upstream cookies into the jar
  const setCookies = typeof up.headers.getSetCookie === 'function' ? up.headers.getSetCookie() : [];
  for (const sc of setCookies) {
    HYDRA.storeCookie(session, sc, u.href);
  }

  const ctype = (up.headers.get('content-type') || '').toLowerCase();
  const isHtml = ctype.includes('text/html') || ctype.includes('xhtml');
  const isCss = ctype.includes('text/css');
  const noBody = up.status === 204 || up.status === 304;

  const outHeaders = new Headers(CORS);
  for (const [k, v] of up.headers) {
    const lk = k.toLowerCase();
    if (HYDRA.RES_STRIP.has(lk)) continue;
    if (lk === 'permissions-policy') {
      const clean = HYDRA.sanitizePermissionsPolicy ? HYDRA.sanitizePermissionsPolicy(v) : v;
      if (clean) outHeaders.set(k, clean);
      continue;
    }
    if (lk === 'content-length' || lk === 'transfer-encoding' || lk === 'content-encoding') continue;
    if (lk === 'location' && up.status >= 300 && up.status < 400) {
      try { outHeaders.set('Location', HYDRA.proxyPath(sid, new URL(v, u).href)); continue; } catch (e) { /* keep */ }
    }
    if (lk === 'refresh') {
      outHeaders.set('Refresh', HYDRA.rewriteRefreshHeader(v, u.href, sid));
      continue;
    }
    outHeaders.set(k, v);
  }
  outHeaders.set('X-Hydra-Proxy', HYDRA.VERSION + ' (bun)');

  if (method === 'HEAD' || noBody) {
    return new Response(null, { status: up.status, headers: outHeaders });
  }

  const rewrite = isHtml || isCss;
  if (rewrite) {
    const buf = Buffer.from(await up.arrayBuffer()); // Bun auto-decoded
    if (buf.length > MAX_REWRITE) {
      return new Response(buf, { status: up.status, headers: outHeaders });
    }
    if (isHtml) {
      const rewritten = HYDRA.htmlRewrite(buf, u.href, sid, session);
      outHeaders.set('Content-Length', String(rewritten.length));
      return new Response(rewritten, { status: up.status, headers: outHeaders });
    }
    const rewritten = HYDRA.cssRewrite(buf, u.href, sid);
    outHeaders.set('Content-Length', String(rewritten.length));
    return new Response(rewritten, { status: up.status, headers: outHeaders });
  }

  // pass-through (Bun already decoded the body)
  return new Response(up.body, { status: up.status, headers: outHeaders });
}

function json(obj, status) {
  return new Response(JSON.stringify(obj), {
    status: status || 200,
    headers: Object.assign({ 'content-type': 'application/json' }, CORS),
  });
}

const server = Bun.serve({
  port: PORT,
  hostname: HOST,
  idleTimeout: 255,
  fetch(req, srv) {
    const u = new URL(req.url);
    const p = u.pathname;

    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });

    if (req.headers.get('upgrade') === 'websocket') {
      if (!hasKey(u.search.slice(1))) {
        return new Response('auth required', { status: 401, headers: CORS });
      }
      const ok = srv.upgrade(req, { data: { path: p } });
      if (!ok) return new Response('upgrade failed', { status: 500 });
      return;
    }

    if (p === '/' || p === '/index.html') {
      return new Response(assetHtml, { headers: Object.assign({ 'content-type': 'text/html; charset=utf-8' }, CORS) });
    }
    if (p === '/inject.js') {
      return new Response(assetInject, { headers: Object.assign({ 'content-type': 'application/javascript; charset=utf-8' }, CORS) });
    }
    if (p === '/favicon.ico') return new Response(null, { status: 204, headers: CORS });
    if (p === '/healthz') return json({ ok: true, version: HYDRA.VERSION, runtime: 'bun', bun: Bun.version });
    if (p === '/api/stats') {
      return json({
        runtime: 'bun',
        bun: Bun.version,
        http: { requests: bstats.http },
        hydra: { connections: bstats.hydraConns, streams: bstats.hydraStreams, resumed: bstats.resumed },
        wisp: { connections: bstats.wispConns, streams: bstats.wispStreams },
        ws: { tunnels: bstats.tunnels },
        bytesIn: bstats.bytesIn,
        bytesOut: bstats.bytesOut,
      });
    }
    if (p === '/api/session') {
      if (!hasKey(u.search.slice(1))) return json({ error: 'auth required' }, 401);
      return json({ sid: HYDRA.createSession() });
    }

    if (p === '/api/cookies') {
      const sid = u.searchParams.get('sid') || '';
      const url = u.searchParams.get('url') || '';
      if (req.method === 'GET') {
        const s = HYDRA.getSession(sid);
        let out = '';
        if (s && url) out = HYDRA.cookiesFor(s, url) || '';
        return new Response(out, { headers: Object.assign({ 'content-type': 'text/plain' }, CORS) });
      }
      if (req.method === 'POST') {
        (async () => {
          try {
            const j = await req.json();
            if (j && j.url && j.cookie) {
              const s = HYDRA.getSession(j.sid || sid);
              if (s) HYDRA.storeDocumentCookies(s, j.cookie, j.url);
            }
          } catch (e) { /* ignore */ }
        })();
        return json({});
      }
      return new Response(null, { status: 405, headers: CORS });
    }

    if (p === '/api/storage') {
      const sid = u.searchParams.get('sid') || '';
      const origin = u.searchParams.get('origin') || '';
      const key = u.searchParams.get('key');
      const s = HYDRA.getSession(sid);
      if (req.method === 'GET') {
        if (!s || !origin) return json({});
        const store = s.storage.get(origin);
        if (!store) return json(key ? { [key]: null } : {});
        if (key) return json(store.has(key) ? { [key]: store.get(key) } : { [key]: null });
        return json(Object.fromEntries(store));
      }
      if (req.method === 'POST') {
        (async () => {
          try {
            const j = await req.json();
            const sess = HYDRA.getSession(j && j.sid ? j.sid : sid);
            if (sess && j && j.origin && j.key) {
              let store = sess.storage.get(j.origin);
              if (!store) { store = new Map(); sess.storage.set(j.origin, store); }
              store.set(j.key, j.value == null ? null : String(j.value));
            }
          } catch (e) { /* ignore */ }
        })();
        return json({});
      }
      if (req.method === 'DELETE') {
        if (s && origin) {
          const store = s.storage.get(origin);
          if (store) {
            if (key) store.delete(key);
            else s.storage.delete(origin);
          }
        }
        return json({});
      }
    }

    const fm = /^\/f\/([a-f0-9]{16})\/(.*)$/.exec(u.pathname);
    if (fm) {
      if (AUTH && !HYDRA.getSession(fm[1])) {
        return new Response('unknown session (auth enabled)', { status: 401, headers: CORS });
      }
      return serveFetch(req, fm[1], fm[2] + (u.search || ''));
    }

    return new Response('404 - hydra (bun)', { status: 404, headers: CORS });
  },
  websocket: {
    open(ws) {
      const p = (ws.data && ws.data.path) || '';
      const facade = { send: (b) => ws.send(b), close: () => ws.close() };
      if (p === '/hydra' || p === '/hydra/') {
        ws.data._h = bunHydraHandler(facade);
      } else if (p === '/wisp' || p === '/wisp/') {
        ws.data._h = bunWispHandler(facade);
      } else {
        const m = /^\/f\/([a-f0-9]{16})\/ws\/(.+)$/.exec(p);
        if (m) {
          if (AUTH && !HYDRA.getSession(m[1])) { ws.close(); return; }
          ws.data._h = bunTunnel(facade, decodeURIComponent(m[2]));
        }
      }
    },
    message(ws, data) {
      const st = ws.data && ws.data._h;
      if (st) st.onMessage(Buffer.isBuffer(data) ? data : Buffer.from(data));
    },
    close(ws) {
      const st = ws.data && ws.data._h;
      if (st && st.onClose) st.onClose();
    },
  },
});

console.log('  HYDRA edge (Bun) v' + HYDRA.VERSION + ' — runtime ' + Bun.version);
console.log('  ------------------------------------------------------');
console.log('  UI     :  http://127.0.0.1:' + server.port + '/');
console.log('  HYDRA  :  ws://127.0.0.1:' + server.port + '/hydra   (credits, priorities, migration)');
console.log('  WISP   :  ws://127.0.0.1:' + server.port + '/wisp    (wisp/epoxy/libcurl.js compat)');
console.log('  fetch  :  Bun native fetch for /f/ upstreams');
console.log('  auth   :  ' + (AUTH ? 'ENABLED (?key=...)' : 'disabled (use --auth <secret>)'));
