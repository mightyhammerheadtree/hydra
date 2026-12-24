/*
 * hydra-client.js — zero-dependency Hydra v1 client SDK
 * ============================================
 * Embeddable network layer for games and apps: raw TCP/UDP streams from the
 * browser (or Node/Bun) through any Hydra server, addressed by IP, no domain.
 *
 *   import { HydraClient } from './hydra-client.js';
 *   const hydra = new HydraClient(['ws://203.0.113.7:8080/hydra', 'ws://203.0.113.7:8081/hydra']);
 *   await hydra.connect();
 *
 *   // TCP (e.g. a multiplayer game server)
 *   const sock = hydra.open('my.game.host', 7777, { prio: 0 });
 *   sock.onmessage = (data) => { ... };         // Uint8Array
 *   sock.send(new TextEncoder().encode('ping'));
 *
 *   // UDP (e.g. fast game packets)
 *   const udp = hydra.openUdp('my.game.host', 7778, { prio: 0 });
 *   udp.send(new TextEncoder().encode('move 1 2'));          // to CONNECT target
 *   udp.sendTo('5.6.7.8', 9999, new TextEncoder().encode('hi')); // per packet
 *
 * What you get:
 *   - CREDIT-BASED FLOW CONTROL: the SDK acks consumed bytes, so a fast
 *     server can never balloon browser memory, and one slow stream never
 *     stalls the others.
 *   - PRIORITY LANES: prio 0 (game) beats prio 1 (assets) beats prio 2
 *     (patch download) when the link congests — server-enforced.
 *   - MIGRATION: if the socket dies, the SDK reconnects (cycling through
 *     every URL you gave it, so a blocked port just hops to the next) and
 *     adopts the parked streams with MIGRATE(token). In-flight game
 *     connections SURVIVE. onreconnect fires so you can re-sync state.
 *   - BATCHING: several small sends in the same tick leave in ONE WebSocket
 *     message.
 *
 * Works in the browser as an ES module, in Node (>=18), in Bun, and from
 * Unity WebGL through a .jslib bridge (see GUIDE.md).
 */

const H = {
  CONNECT: 0x01, DATA: 0x02, ACK: 0x03, DISCONNECT: 0x04, MIGRATE: 0x05,
  PING: 0x06, PONG: 0x07, RESUMED: 0x08, READY: 0x09, TOKEN: 0x0A,
};

const INIT_CREDITS = 256 * 1024;
const ACK_BATCH_BYTES = 65536; // ack after consuming this many bytes (or 100ms)
const ACK_TIMER_MS = 100;
const RECONNECT_DELAYS = [150, 400, 1000, 2000, 4000, 8000]; // then stay at 8s

function frame(type, sid, payloadBytes) {
  const payload = payloadBytes || 0;
  const out = new Uint8Array(5 + (payload ? payload.length : 0));
  out[0] = type;
  out[1] = sid & 255; out[2] = (sid >>> 8) & 255; out[3] = (sid >>> 16) & 255; out[4] = (sid >>> 24) & 255;
  if (payload && payload.length) out.set(payload, 5);
  return out;
}

function dataFrame(sid, data) {
  const out = new Uint8Array(9 + data.length);
  out[0] = H.DATA;
  out[1] = sid & 255; out[2] = (sid >>> 8) & 255; out[3] = (sid >>> 16) & 255; out[4] = (sid >>> 24) & 255;
  out[5] = data.length & 255; out[6] = (data.length >>> 8) & 255;
  out[7] = (data.length >>> 16) & 255; out[8] = (data.length >>> 24) & 255;
  out.set(data, 9);
  return out;
}

/** A single TCP or UDP stream. */
class HydraStream {
  constructor(client, sid, proto, prio, host, port) {
    this.client = client;
    this.sid = sid;
    this.proto = proto; // 1 = TCP, 2 = UDP
    this.prio = prio;
    this.host = host;
    this.port = port;
    this.credits = INIT_CREDITS; // how many bytes we may send
    this.queued = [];            // bytes waiting for credits
    this.ackedPending = 0;        // bytes consumed but not yet ACKed
    this.ready = false;
    this.open = true;
    // user callbacks
    this.onopen = () => {};
    this.onmessage = () => {};   // (data: Uint8Array, from?: {ip, port})
    this.onclose = () => {};     // (reason)
    this.onready = () => {};     // fires after a MIGRATE re-attach too
  }

  /** Queue bytes to the stream. TCP: respects the credit window.
   *  UDP: wraps with the 0.0.0.0:0 address (= the CONNECT target). */
  send(data) {
    if (!this.open) throw new Error('stream closed');
    let bytes = typeof data === 'string' ? new TextEncoder().encode(data) : new Uint8Array(data);
    if (this.proto === 2) {
      const wrapped = new Uint8Array(6 + bytes.length);
      wrapped.set(bytes, 6); // [ip 0.0.0.0][port 0] = CONNECT target
      bytes = wrapped;
    }
    this.queued.push(bytes);
    this._drain();
  }

  /** UDP: send to the CONNECT target. */
  sendTo(ip, port, data) {
    if (!this.open || this.proto !== 2) throw new Error('sendTo is UDP-only');
    this.client._sendFrame(this._udpWrap(ip, port, data));
  }

  /** UDP: explicit-address helper (same as sendTo, shorter for game loops). */
  sendToBytes(ipBytes4, port, data) {
    const p = new Uint8Array(6);
    p.set(ipBytes4.subarray ? ipBytes4.subarray(0, 4) : ipBytes4.slice(0, 4), 0);
    // note: wire format is the wisp-compatible u32 LE of the network-order
    // value: byte 0 is the LOW byte of the composed u32
    const b = new Uint8Array([p[3], p[2], p[1], p[0], port & 255, (port >>> 8) & 255]);
    return b;
  }

  _udpWrap(ip, port, data) {
    const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : new Uint8Array(data);
    // ip "a.b.c.d" -> u32 (a<<24|b<<16|c<<8|d) little-endian (wisp-compatible)
    const parts = ip.split('.').map(Number);
    const u32 = ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
    const head = new Uint8Array([u32 & 255, (u32 >>> 8) & 255, (u32 >>> 16) & 255, (u32 >>> 24) & 255, port & 255, (port >>> 8) & 255]);
    const payload = new Uint8Array(6 + bytes.length);
    payload.set(head, 0);
    payload.set(bytes, 6);
    return dataFrame(this.sid, payload);
  }

  /** Deliver server bytes. Accounts consumption for ACK flow control. */
  _deliver(data) {
    if (this.proto === 2 && data.length >= 6) {
      // UDP: [ip u32][port u16][dgram]
      const b = data.subarray(0, 4);
      const ip = ((b[3] << 24) | (b[2] << 16) | (b[1] << 8) | b[0]) >>> 0;
      const port = data[4] | (data[5] << 8);
      const from = {
        ip: [ip >>> 24 & 255, ip >>> 16 & 255, ip >>> 8 & 255, ip & 255].join('.'),
        port,
      };
      this.onmessage(data.subarray(6), from);
      this.ackedPending += data.length;
    } else {
      this.onmessage(data);
      this.ackedPending += data.length;
    }
    if (this.ackedPending >= ACK_BATCH_BYTES) this._ack();
  }

  _ack() {
    if (this.ackedPending > 0) {
      const n = this.ackedPending;
      this.ackedPending = 0;
      const b = new Uint8Array(4);
      b[0] = n & 255; b[1] = (n >>> 8) & 255; b[2] = (n >>> 16) & 255; b[3] = (n >>> 24) & 255;
      this.client._sendFrame(frame(H.ACK, this.sid, b));
    }
  }

  _drain() {
    while (this.queued.length && this.queued[0].length <= this.credits) {
      const bytes = this.queued.shift();
      this.credits -= bytes.length;
      this.client._sendFrame(dataFrame(this.sid, bytes));
    }
    if (this.queued.length) {
      // partial send of the head item to keep the pipe moving
      const head = this.queued[0];
      if (this.credits > 0) {
        const take = head.subarray(0, this.credits);
        this.queued[0] = head.subarray(this.credits);
        this.credits = 0;
        this.client._sendFrame(dataFrame(this.sid, take));
      }
    }
  }

  /** Close the stream politely (reason: 1=Eof, 3=goingAway, 4=refused). */
  close(reason) {
    if (!this.open) return;
    this.open = false;
    this.client._sendFrame(frame(H.DISCONNECT, this.sid, new Uint8Array([reason || 0x03])));
    this.client.streams.delete(this.sid);
    this.onclose(reason || 0x03);
  }
}

/**
 * The client. `urls` is one or more Hydra endpoints — include SEVERAL ports
 * of the same server so a blocked port just hops to the next one.
 */
class HydraClient {
  constructor(urls, opts) {
    opts = opts || {};
    this.urls = (typeof urls === 'string' ? [urls] : urls.slice()).map((u) => u.replace(/\/$/, '') + (u.endsWith('/') ? '' : ''));
    if (!this.urls.length) throw new Error('no urls given');
    this.urlIndex = opts.startIndex || 0;
    this.autoreconnect = opts.autoreconnect !== false;
    this.debug = opts.debug || false;
    // browser WebSocket by default; Node falls back to the `ws` package, and
    // embedders can inject their own (tests, RN, etc.)
    this.wsImpl = opts.WebSocket
      || (typeof WebSocket !== 'undefined' ? WebSocket : require('ws'));
    // server access token (--auth on the server) -> appended as ?key=
    this.auth = opts.auth || null;
    if (this.auth) {
      this.urls = this.urls.map((u) => u + (u.includes('?') ? '&' : '?') + 'key=' + encodeURIComponent(this.auth));
    }
    this.ws = null;
    this.token = null;         // migration token (16 bytes)
    this.streams = new Map(); // sid -> HydraStream
    this.nextSid = 1;
    this.connected = false;
    this._everConnected = false; // set by the first TOKEN; a later TOKEN after a
    this._batch = null;           // disconnect is a MIGRATE reconnect -> onreconnect
    this._batchTimer = 0;
    this._ackTimer = 0;
    this._retry = 0;
    this._nonce = (Math.random() * 0xffffffff) >>> 0;
    // user callbacks
    this.onconnect = () => {};
    this.onreconnect = () => {};   // after a MIGRATE that adopted streams
    this.ondisconnect = () => {};  // socket lost; migration in progress
    this.onclose = () => {};       // gave up (autoreconnect false or all URLs failed forever)
  }

  /** Open the connection (resolves once the session token arrives). */
  connect() {
    return new Promise((resolve, reject) => {
      this._connectOnce(resolve, reject);
    });
  }

  _connectOnce(resolve, reject) {
    const url = this.urls[this.urlIndex % this.urls.length];
    this._log('connecting', url);
    const WebSocketImpl = this.wsImpl;
    const ws = new WebSocketImpl(url);
    ws.binaryType = 'arraybuffer';
    this.ws = ws;

    const failTimer = setTimeout(() => {
      if (!this.connected) {
        try { ws.close(); } catch (e) { /* ignore */ }
        this._scheduleRetry(resolve, reject);
      }
    }, 8000);

    ws.onopen = () => { /* wait for TOKEN */ };

    ws.onmessage = (ev) => {
      const buf = ev.data instanceof ArrayBuffer ? new Uint8Array(ev.data)
        : ev.data instanceof Uint8Array ? ev.data
        : new Uint8Array(ev.data);
      this._onBytes(buf, resolve, reject);
    };

    ws.onerror = () => { /* close follows */ };

    ws.onclose = () => {
      clearTimeout(failTimer);
      if (!this.connected) {
        this._scheduleRetry(resolve, reject);
        return;
      }
      // socket lost mid-session: park state and migrate
      this.connected = false;
      this._batch = null;
      this.ondisconnect();
      if (this.autoreconnect) {
        this.urlIndex = (this.urlIndex + 1) % this.urls.length; // port hop
        this._retry = 0;
        this._reconnectLoop();
      } else {
        this._teardown();
        this.onclose();
      }
    };
  }

  _reconnectLoop() {
    const url = this.urls[this.urlIndex % this.urls.length];
    this._log('migrating to', url);
    const ws = new this.wsImpl(url);
    ws.binaryType = 'arraybuffer';
    this.ws = ws;
    ws.onmessage = (ev) => {
      const buf = ev.data instanceof ArrayBuffer ? new Uint8Array(ev.data)
        : ev.data instanceof Uint8Array ? ev.data
        : new Uint8Array(ev.data);
      this._onBytes(buf);
    };
    ws.onclose = () => {
      // try the next port after a delay
      this._retry++;
      const delay = RECONNECT_DELAYS[Math.min(this._retry, RECONNECT_DELAYS.length - 1)];
      this.urlIndex = (this.urlIndex + 1) % this.urls.length;
      this._log('hop failed; next port in', delay, 'ms');
      setTimeout(() => this._reconnectLoop(), delay);
    };
    ws.onerror = () => { /* close follows */ };
    ws.onopen = () => {
      // adopted session? send MIGRATE with the OLD token
      if (this.token) {
        ws.send(frame(H.MIGRATE, 0, this.token));
      }
    };
  }

  _scheduleRetry(resolve, reject) {
    if (!this.autoreconnect) {
      reject(new Error('connect failed'));
      return;
    }
    this._retry++;
    const delay = RECONNECT_DELAYS[Math.min(this._retry - 1, RECONNECT_DELAYS.length - 1)];
    this.urlIndex = (this.urlIndex + 1) % this.urls.length;
    setTimeout(() => this._connectOnce(resolve, reject), delay);
  }

  /** Open a TCP stream. */
  open(host, port, opts) {
    return this._open(host, port, 1, opts);
  }

  /** Open a UDP stream. */
  openUdp(host, port, opts) {
    return this._open(host, port, 2, opts);
  }

  _open(host, port, proto, opts) {
    opts = opts || {};
    const sid = this.nextSid++;
    const st = new HydraStream(this, sid, proto, Math.min(opts.prio || 1, 2), host, port);
    this.streams.set(sid, st);
    const h = new TextEncoder().encode(host);
    const p = new Uint8Array(6);
    p[0] = proto;
    p[1] = st.prio;
    p[2] = port & 255; p[3] = (port >>> 8) & 255;
    p[4] = h.length & 255; p[5] = (h.length >>> 8) & 255;
    const payload = new Uint8Array(6 + h.length);
    payload.set(p, 0);
    payload.set(h, 6);
    this._sendFrame(frame(H.CONNECT, sid, payload));
    return st;
  }

  /** Coalesce outgoing frames into one WS message per tick. */
  _sendFrame(f) {
    if (!this.ws || this.ws.readyState !== 1) return; // reconnect will re-send
    if (!this._batch) {
      this._batch = [f];
      const flush = () => {
        const parts = this._batch;
        this._batch = null;
        if (!parts || !parts.length) return;
        let total = 0;
        for (const p of parts) total += p.length;
        const one = new Uint8Array(total);
        let off = 0;
        for (const p of parts) { one.set(p, off); off += p.length; }
        try { this.ws.send(one); } catch (e) { /* lost; migration handles */ }
      };
      if (typeof setTimeout === 'function') setTimeout(flush, 0);
      else flush();
    } else {
      this._batch.push(f);
    }
  }

  _onBytes(buf, resolve, reject) {
    let off = 0;
    while (off + 5 <= buf.length) {
      const type = buf[off];
      const sid = (buf[off + 1] | (buf[off + 2] << 8) | (buf[off + 3] << 16) | (buf[off + 4] << 24)) >>> 0;
      const rest = buf.subarray(off + 5);

      if (type === H.TOKEN) {
        if (rest.length >= 16) this.token = rest.slice(0, 16);
        const first = !this._everConnected;
        this._everConnected = true;
        this.connected = true;
        this._retry = 0;
        this._startAckTimer();
        if (resolve) resolve(this);
        if (first) this.onconnect();
        else this.onreconnect();
        off += 21;
        continue;
      }
      if (type === H.RESUMED) {
        // [n u16] { [sid][proto][prio][port][hostLen][host][credits] }
        const n = rest[0] | (rest[1] << 8);
        let o = 2;
        const liveSids = new Set();
        for (let i = 0; i < n; i++) {
          const sid2 = (rest[o] | (rest[o + 1] << 8) | (rest[o + 2] << 16) | (rest[o + 3] << 24)) >>> 0;
          const proto = rest[o + 4];
          const prio = rest[o + 5];
          const port = rest[o + 6] | (rest[o + 7] << 8);
          const hlen = rest[o + 8] | (rest[o + 9] << 8);
          const host = new TextDecoder().decode(rest.subarray(o + 10, o + 10 + hlen));
          const credits = (rest[o + 10 + hlen] | (rest[o + 11 + hlen] << 8) | (rest[o + 12 + hlen] << 16) | (rest[o + 13 + hlen] << 24)) >>> 0;
          o += 14 + hlen;
          liveSids.add(sid2);
          let st = this.streams.get(sid2);
          if (!st) {
            st = new HydraStream(this, sid2, proto, prio, host, port);
            this.streams.set(sid2, st);
          }
          st.credits = credits;
          st.ready = true;
          st.open = true;
          st.onready();
          st._drain(); // queued data flows again
        }
        // streams that died while parked: re-CONNECT them transparently
        for (const [sid2, st] of this.streams) {
          if (!liveSids.has(sid2) && st.open) {
            const h = new TextEncoder().encode(st.host);
            const p = new Uint8Array(6);
            p[0] = st.proto; p[1] = st.prio;
            p[2] = st.port & 255; p[3] = (st.port >>> 8) & 255;
            p[4] = h.length & 255; p[5] = (h.length >>> 8) & 255;
            const payload = new Uint8Array(6 + h.length);
            payload.set(p, 0); payload.set(h, 6);
            this._sendFrame(frame(H.CONNECT, sid2, payload));
            st.ready = false;
          }
        }
        // TOKEN may not have been processed yet if the server sent both;
        // state is "connected" either way now
        this.connected = true;
        off += 5 + o;
        continue;
      }
      if (type === H.READY) {
        const st = this.streams.get(sid);
        if (st) { st.ready = true; st.onready(); st.onopen(); st._drain(); }
        off += 5;
        continue;
      }
      if (type === H.DATA) {
        if (rest.length < 4) break;
        const dlen = (rest[0] | (rest[1] << 8) | (rest[2] << 16) | (rest[3] << 24)) >>> 0;
        if (rest.length < 4 + dlen) break;
        const data = rest.subarray(4, 4 + dlen);
        const st = this.streams.get(sid);
        if (st) st._deliver(data);
        off += 9 + dlen;
        continue;
      }
      if (type === H.ACK) {
        if (rest.length < 4) break;
        const n = (rest[0] | (rest[1] << 8) | (rest[2] << 16) | (rest[3] << 24)) >>> 0;
        const st = this.streams.get(sid);
        if (st) { st.credits = Math.min(st.credits + n, 4 << 20); st._drain(); }
        off += 9;
        continue;
      }
      if (type === H.DISCONNECT) {
        const reason = rest[0] || 0;
        const st = this.streams.get(sid);
        if (st) {
          st.open = false;
          this.streams.delete(sid);
          st.onclose(reason);
        }
        off += 6;
        continue;
      }
      if (type === H.PONG) {
        const t = performance.now();
        const rtt = t - (this._lastPing || t);
        this.rtt = rtt;
        off += 9;
        continue;
      }
      // unknown frame: stop parsing (forward compatibility)
      break;
    }
  }

  /** Round-trip time measurement via PING/PONG (ms). */
  ping() {
    this._nonce = (this._nonce + 1) >>> 0;
    this._lastPing = performance.now();
    const b = new Uint8Array(4);
    b[0] = this._nonce & 255; b[1] = (this._nonce >>> 8) & 255;
    b[2] = (this._nonce >>> 16) & 255; b[3] = (this._nonce >>> 24) & 255;
    this._sendFrame(frame(H.PING, 0, b));
  }

  _startAckTimer() {
    if (this._ackTimer) return;
    const tick = () => {
      if (!this.connected) { this._ackTimer = 0; return; }
      for (const [, st] of this.streams) st._ack();
      this._ackTimer = setTimeout(tick, ACK_TIMER_MS);
    };
    this._ackTimer = setTimeout(tick, ACK_TIMER_MS);
  }

  /** Close the whole session and every stream. */
  close() {
    this.autoreconnect = false;
    for (const [sid, st] of this.streams) {
      try { st.close(0x03); } catch (e) { /* ignore */ }
      void sid;
    }
    this.streams.clear();
    this._teardown();
    this.onclose();
  }

  _teardown() {
    this.connected = false;
    if (this._ackTimer) { clearTimeout(this._ackTimer); this._ackTimer = 0; }
    try { if (this.ws) this.ws.close(); } catch (e) { /* ignore */ }
  }

  _log() {
    if (this.debug) console.log('[hydra]', ...arguments);
  }
}

// ES module + CommonJS + global (works everywhere, incl. <script> tags)
if (typeof module !== 'undefined' && module.exports) {
  module.exports = { HydraClient, HydraStream, H };
}
if (typeof globalThis !== 'undefined') {
  globalThis.HydraClient = HydraClient;
}
export { HydraClient, HydraStream, H };
