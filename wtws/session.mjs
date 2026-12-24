// WTWS/1 session handling (transport-agnostic).
//
// Works over any session object with the @webtransport-bun/server shape:
//   session.incomingBidirectionalStreams : ReadableStream<{readable, writable}>
//   session.incomingDatagrams()          : AsyncIterable<Uint8Array>
//   session.sendDatagram(bytes)          : Promise<void>
//   session.close({code, reason})        : void
//   session.closed                       : Promise (resolves on close)
//
// Protocol (mirrors protocol.go in the Go scaffold):
//   first bidi stream = CONTROL: HELLO → HELLO_REPLY, then ASSOCIATE /
//   RELEASE frames for UDP. Later bidi streams = one TCP connection each
//   (CONNECT frame, status byte, raw relay). UDP payloads ride datagrams
//   as [assocId u8][payload].
import net from 'node:net';
import dgram from 'node:dgram';
import { lookup as dnsLookup } from 'node:dns/promises';

export const FRAME = {
  HELLO: 0x01,
  ASSOCIATE: 0x02,
  RELEASE: 0x03,
  CONNECT: 0x10,
};
const STATUS_OK = 0x00;
const STATUS_ERR = 0x01;
const MAX_HOST_LEN = 1024;
const MAX_TOKEN_LEN = 4096;

// --- buffered exact reader over a Web ReadableStream -------------------------
export class ByteReader {
  constructor(readable) {
    this.reader = readable.getReader();
    this.buf = new Uint8Array(0);
    this.done = false;
  }
  async #fill(n) {
    while (this.buf.length < n && !this.done) {
      const { done, value } = await this.reader.read();
      if (done) { this.done = true; break; }
      if (value && value.length) {
        const merged = new Uint8Array(this.buf.length + value.length);
        merged.set(this.buf); merged.set(value, this.buf.length);
        this.buf = merged;
      }
    }
  }
  async readExact(n) {
    await this.#fill(n);
    if (this.buf.length < n) throw new Error('stream ended');
    const out = this.buf.slice(0, n);
    this.buf = this.buf.slice(n);
    return out;
  }
  async readChunk() {
    if (this.buf.length) { const c = this.buf; this.buf = new Uint8Array(0); return c; }
    const { done, value } = await this.reader.read();
    if (done) { this.done = true; return null; }
    return value || new Uint8Array(0);
  }
  async readU16() {
    const b = await this.readExact(2);
    return (b[0] << 8) | b[1];
  }
  async readHostPort() {
    const len = await this.readU16();
    if (len > MAX_HOST_LEN) throw new Error('host too long');
    const hb = await this.readExact(len);
    const port = await this.readU16();
    return { host: new TextDecoder().decode(hb), port };
  }
  cancel() { return this.reader.cancel().catch(() => {}); }
}

function u16be(n) { return Uint8Array.of((n >> 8) & 0xff, n & 0xff); }
function concat(...parts) {
  const total = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}
async function writeAll(writer, bytes) {
  await writer.write(bytes);
}
function statusFrame(type, id, ok, msg) {
  const msgBytes = new TextEncoder().encode(ok ? '' : (msg || '').slice(0, 512));
  const head = id === null
    ? Uint8Array.of(type, ok ? STATUS_OK : STATUS_ERR)
    : Uint8Array.of(type, id, ok ? STATUS_OK : STATUS_ERR);
  return concat(head, u16be(msgBytes.length), msgBytes);
}

// --- destination policy --------------------------------------------------------
export function isDeniedIp(ip) {
  if (!ip) return false;
  let s = String(ip).toLowerCase();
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
    if (s.startsWith('::ffff:')) {
      const tail = s.slice(7);
      if (net.isIPv4(tail)) return isDeniedIp(tail);
      const m = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(tail);
      if (m) {
        const hi = parseInt(m[1], 16), lo = parseInt(m[2], 16);
        return isDeniedIp(`${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`);
      }
      return true;
    }
    const f = parseInt(s.split(':')[0] || '0', 16);
    return (f & 0xffc0) === 0xfe80 || (f & 0xfe00) === 0xfc00 || (f & 0xff00) === 0xff00;
  }
  return false;
}

const DENIED = new Error('destination denied by --deny-private policy');

async function resolveAllowed(host, cfg) {
  if (net.isIP(host)) {
    if (cfg.denyPrivate && isDeniedIp(host)) throw DENIED;
    return [host];
  }
  const lookupAll = cfg.lookupAll || (async (h) => dnsLookup(h, { all: true }));
  const recs = await lookupAll(host);
  let ips = (recs || []).map((r) => r.address);
  if (cfg.denyPrivate) ips = ips.filter((ip) => !isDeniedIp(ip));
  if (!ips.length) throw cfg.denyPrivate ? DENIED : new Error(`no addresses for host "${host}"`);
  return ips;
}

function dialTCP(host, port, cfg) {
  return resolveAllowed(host, cfg).then((ips) => {
    const timeoutMs = cfg.dialTimeoutMs || 10000;
    const sockets = [];
    // Happy-eyeballs style race: try every resolved address in parallel and
    // keep the first that connects (Gen3: previously only ips[0] was tried,
    // so a dead first address cost the full dial timeout).
    const attempts = ips.map((ip) => new Promise((resolve, reject) => {
      const socket = net.connect({ host: ip, port });
      sockets.push(socket);
      const timer = setTimeout(() => { socket.destroy(new Error('connect timeout')); }, timeoutMs);
      const onErr = (e) => { clearTimeout(timer); reject(e); };
      socket.once('error', onErr);
      socket.once('connect', () => {
        clearTimeout(timer);
        socket.removeListener('error', onErr);
        try { socket.setNoDelay(true); } catch { /* ignore */ } // tunnel latency: no Nagle delay on small requests
        resolve(socket);
      });
    }));
    return Promise.any(attempts)
      .then((winner) => {
        for (const s of sockets) {
          if (s !== winner) { try { s.destroy(); } catch { /* ignore */ } }
        }
        return winner;
      })
      .catch((err) => { throw (err && err.errors && err.errors[0]) || new Error('connect failed'); });
  });
}

function dialUDP(host, port, cfg) {
  return resolveAllowed(host, cfg).then((ips) => new Promise((resolve, reject) => {
    const ip = ips[0];
    const socket = dgram.createSocket(net.isIPv6(ip) ? 'udp6' : 'udp4');
    const onErr = (e) => { try { socket.close(); } catch { /* ignore */ } reject(e); };
    socket.once('error', onErr);
    socket.connect(port, ip, () => { socket.removeListener('error', onErr); resolve(socket); });
  }));
}

function authOK(got, want) {
  if (!want) return true;
  if (got.length !== want.length) return false;
  let diff = 0;
  for (let i = 0; i < got.length; i++) diff |= got.charCodeAt(i) ^ want.charCodeAt(i);
  return diff === 0;
}

function incomingStreamsOf(session) {
  const inc = session.incomingBidirectionalStreams;
  if (inc && typeof inc.getReader === 'function') return inc;
  if (typeof inc === 'function') return ReadableStream.from(inc());
  if (inc && typeof inc[Symbol.asyncIterator] === 'function') return ReadableStream.from(inc);
  throw new Error('session has no incomingBidirectionalStreams');
}

// --- main session handler -------------------------------------------------------
export async function handleWtSession(session, cfg = {}) {
  const config = { token: '', denyPrivate: false, dialTimeoutMs: 10000, ...cfg };
  const assocs = new Map(); // id -> dgram socket
  let closed = false;
  const sessionClosed = Promise.resolve(session.closed)
    .then(() => { closed = true; })
    .catch(() => { closed = true; });

  const closeSession = (code, reason) => {
    try { session.close({ code, reason }); } catch { /* ignore */ }
  };
  const cleanupAssocs = () => {
    for (const s of assocs.values()) { try { s.close(); } catch { /* ignore */ } }
    assocs.clear();
  };

  let streamsReader;
  let ctrlReader;
  try {
    streamsReader = incomingStreamsOf(session).getReader();
    const first = await streamsReader.read();
    if (first.done || !first.value) return;
    const ctrl = first.value;
    ctrlReader = new ByteReader(ctrl.readable);
    const ctrlWriter = ctrl.writable.getWriter();

    // HELLO
    let token = '';
    try {
      const t = await ctrlReader.readExact(1);
      if (t[0] !== FRAME.HELLO) throw new Error('expected HELLO');
      const len = await ctrlReader.readU16();
      if (len > MAX_TOKEN_LEN) throw new Error('token too long');
      token = new TextDecoder().decode(await ctrlReader.readExact(len));
    } catch {
      closeSession(1, 'bad handshake');
      return;
    }
    if (!authOK(token, config.token)) {
      try { await writeAll(ctrlWriter, statusFrame(FRAME.HELLO, null, false, 'bad token')); } catch { /* ignore */ }
      try { await ctrlWriter.close(); } catch { /* ignore */ }
      closeSession(1, 'unauthorized');
      return;
    }
    await writeAll(ctrlWriter, statusFrame(FRAME.HELLO, null, true, ''));

    const controlLoop = (async () => {
      try {
        for (;;) {
          if (closed) break;
          const t = await ctrlReader.readExact(1);
          if (t[0] === FRAME.ASSOCIATE) {
            const id = (await ctrlReader.readExact(1))[0];
            const { host, port } = await ctrlReader.readHostPort();
            let sock = null;
            try {
              sock = await dialUDP(host, port, config);
            } catch (e) {
              await writeAll(ctrlWriter, statusFrame(FRAME.ASSOCIATE, id, false, e.message || 'dial failed'));
              continue;
            }
            if (assocs.has(id)) { try { assocs.get(id).close(); } catch { /* ignore */ } }
            assocs.set(id, sock);
            sock.on('message', (msg) => {
              session.sendDatagram(concat(Uint8Array.of(id), new Uint8Array(msg))).catch(() => {});
            });
            sock.on('error', () => { if (assocs.get(id) === sock) assocs.delete(id); });
            await writeAll(ctrlWriter, statusFrame(FRAME.ASSOCIATE, id, true, ''));
          } else if (t[0] === FRAME.RELEASE) {
            const id = (await ctrlReader.readExact(1))[0];
            const s = assocs.get(id);
            if (s) { assocs.delete(id); try { s.close(); } catch { /* ignore */ } }
          } else {
            break;
          }
        }
      } catch { /* stream ended */ }
      closeSession(1, 'control stream ended');
    })();

    const datagramLoop = (async () => {
      try {
        for await (const dg of session.incomingDatagrams()) {
          if (!dg || dg.length < 1) continue;
          const sock = assocs.get(dg[0]);
          if (sock) { try { sock.send(dg.subarray(1)); } catch { /* ignore */ } }
        }
      } catch { /* session ended */ }
    })();

    const acceptLoop = (async () => {
      try {
        for (;;) {
          const { done, value } = await streamsReader.read();
          if (done) break;
          handleTCPStream(value, config, sessionClosed).catch(() => {});
        }
      } catch { /* session ended */ }
    })();

    await sessionClosed;
    await Promise.allSettled([controlLoop, datagramLoop, acceptLoop]);
  } finally {
    cleanupAssocs();
    try { await ctrlReader?.cancel(); } catch { /* ignore */ }
    try { await streamsReader?.cancel(); } catch { /* ignore */ }
  }
}

async function handleTCPStream(stream, cfg, sessionClosed) {
  const reader = new ByteReader(stream.readable);
  const writer = stream.writable.getWriter();
  let socket = null;
  try {
    const t = await reader.readExact(1);
    if (t[0] !== FRAME.CONNECT) throw new Error('expected CONNECT');
    const { host, port } = await reader.readHostPort();
    socket = await dialTCP(host, port, cfg);
    await writer.write(Uint8Array.of(STATUS_OK));
  } catch {
    try { await writer.write(Uint8Array.of(STATUS_ERR)); } catch { /* ignore */ }
    try { await writer.close(); } catch { /* ignore */ }
    try { socket?.destroy(); } catch { /* ignore */ }
    return;
  }

  const clientToTarget = (async () => {
    try {
      for (;;) {
        const chunk = await reader.readChunk();
        if (chunk === null) break;
        if (chunk.length && !socket.write(chunk)) {
          await new Promise((r) => socket.once('drain', r));
        }
      }
    } catch { /* ignore */ }
    try { socket.end(); } catch { /* ignore */ } // half-close: FIN to target
  })();

  const targetToClient = (async () => {
    try {
      for await (const chunk of socket) {
        await writer.write(new Uint8Array(chunk));
      }
    } catch { /* ignore */ }
    try { await writer.close(); } catch { /* ignore */ }
  })();

  const both = Promise.allSettled([clientToTarget, targetToClient]);
  await Promise.race([
    both,
    sessionClosed.then(() => {
      try { socket.destroy(); } catch { /* ignore */ }
      reader.cancel().catch(() => {});
      try { writer.abort?.().catch(() => {}); } catch { /* ignore */ }
    }),
  ]);
  await both;
}
