// WTWS browser client — tunnel TCP + UDP over one WebTransport session.
//
// Embed it with a module script tag, or paste the class:
//   <script type="module">
//     import { connect } from './wtws.js';
//     const conn = await connect({ url, certHashB64, token });
//     const tcp = await conn.openTCP('127.0.0.1', 8080);
//     ...
//   </script>
//
// Protocol WTWS/1 (see ../session.ts):
//   first bidi stream = control (HELLO, ASSOCIATE/RELEASE)
//   later bidi streams = one TCP connection each (CONNECT frame + status byte)
//   UDP payloads ride QUIC datagrams as [assocId u8][payload]

const FRAME = { HELLO: 0x01, ASSOCIATE: 0x02, RELEASE: 0x03, CONNECT: 0x10 };
const STATUS_OK = 0x00;
const enc = new TextEncoder();
const dec = new TextDecoder();

function concat(...parts) {
  const total = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}
const u16be = (n) => Uint8Array.of((n >> 8) & 0xff, n & 0xff);
function hostPortBytes(host, port) {
  const hb = enc.encode(host);
  return concat(u16be(hb.length), hb, u16be(port & 0xffff));
}
function b64ToBytes(b64) {
  const bin = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// Buffered exact reader over a Web ReadableStream<Uint8Array>.
class ByteReader {
  constructor(readable) {
    this.reader = readable.getReader();
    this.buf = new Uint8Array(0);
    this.done = false;
  }
  async #fill(n) {
    while (this.buf.length < n && !this.done) {
      const { done, value } = await this.reader.read();
      if (done) { this.done = true; break; }
      if (value && value.length) this.buf = concat(this.buf, value);
    }
  }
  async readExact(n) {
    await this.#fill(n);
    if (this.buf.length < n) throw new Error('stream ended');
    const out = this.buf.slice(0, n);
    this.buf = this.buf.slice(n);
    return out;
  }
  async readU16() {
    const b = await this.readExact(2);
    return (b[0] << 8) | b[1];
  }
  cancel() { return this.reader.cancel().catch(() => {}); }
}

async function readStatusReply(reader, expectType, expectId) {
  const type = (await reader.readExact(1))[0];
  if (type !== expectType) throw new Error(`unexpected frame type ${type}`);
  let id = null;
  if (expectId !== null && expectId !== undefined) id = (await reader.readExact(1))[0];
  const status = (await reader.readExact(1))[0];
  const len = await reader.readU16();
  const msg = len ? dec.decode(await reader.readExact(len)) : '';
  return { id, status, msg };
}

export class WtwsConnection {
  constructor(transport) {
    this.transport = transport;
    this.closedFlag = false;
    this.assocs = new Map(); // id -> { onMessage, socket }
    this.nextAssocId = 1;
    this.assocWaiters = new Map(); // id -> resolve
    this._dgWriter = null;
    transport.closed.then(() => {
      this.closedFlag = true;
      for (const w of this.assocWaiters.values()) w({ id: null, status: 1, msg: 'session closed' });
      this.assocWaiters.clear();
    }).catch(() => {});
    this._datagramLoop();
  }

  async _datagramLoop() {
    try {
      const reader = this.transport.datagrams.readable.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || !value.length) continue;
        const assoc = this.assocs.get(value[0]);
        if (assoc && assoc.onMessage) {
          try { assoc.onMessage(value.subarray(1)); } catch { /* handler error */ }
        }
      }
    } catch { /* transport closed */ }
  }

  async _sendDatagram(bytes) {
    if (!this._dgWriter) this._dgWriter = this.transport.datagrams.writable.getWriter();
    await this._dgWriter.write(bytes);
  }

  /** Open a TCP connection through the tunnel. Resolves after the server dials. */
  async openTCP(host, port) {
    const stream = await this.transport.createBidirectionalStream();
    const writer = stream.writable.getWriter();
    await writer.write(concat(Uint8Array.of(FRAME.CONNECT), hostPortBytes(host, port)));
    const sreader = new ByteReader(stream.readable);
    // The status byte shares the stream with payload: read exactly 1 byte via
    // the buffered reader, then hand the remainder to a merged readable.
    const status = (await sreader.readExact(1))[0];
    if (status !== STATUS_OK) {
      throw new Error(`TCP connect to ${host}:${port} failed (status ${status})`);
    }
    const self = this;
    const w = writer; // we hold the writable lock; use write() rather than .writable
    const mergedReadable = new ReadableStream({
      async start(controller) {
        try {
          if (sreader.buf.length) controller.enqueue(sreader.buf.slice());
          for (;;) {
            const { done, value } = await sreader.reader.read();
            if (done) { controller.close(); return; }
            if (value && value.length) controller.enqueue(value);
          }
        } catch { try { controller.close(); } catch { /* ignore */ } }
      },
      cancel() { sreader.cancel(); },
    });
    return {
      readable: mergedReadable,
      writable: stream.writable,
      writer: w,
      async write(data) { await w.write(typeof data === 'string' ? enc.encode(data) : data); },
      async close() {
        try { await w.close(); } catch { /* already closed */ }
      },
      get closed() { return self.closedFlag; },
    };
  }

  /** WebSocket-flavored TCP socket for embedders used to that shape. */
  socket(host, port) {
    const listeners = {};
    const sock = {
      binaryType: 'arraybuffer',
      readyState: 0, // CONNECTING
      onopen: null, onmessage: null, onerror: null, onclose: null,
      addEventListener(type, fn) { (listeners[type] ||= []).push(fn); },
      removeEventListener(type, fn) {
        const l = listeners[type] || [];
        const i = l.indexOf(fn);
        if (i >= 0) l.splice(i, 1);
      },
      _emit(type, ev) {
        const fn = sock['on' + type];
        if (typeof fn === 'function') try { fn(ev); } catch { /* ignore */ }
        for (const f of listeners[type] || []) { try { f(ev); } catch { /* ignore */ } }
      },
      _writer: null,
      send(data) {
        if (sock.readyState !== 1 || !sock._writer) {
          sock._emit('error', { type: 'error', message: 'socket not open' });
          return;
        }
        const bytes = typeof data === 'string' ? enc.encode(data) : (data instanceof ArrayBuffer ? new Uint8Array(data) : data);
        sock._writer.write(bytes).catch((e) => sock._emit('error', { type: 'error', message: String(e) }));
      },
      close() {
        if (sock.readyState === 3) return;
        sock.readyState = 3;
        try { sock._writer?.close().catch(() => {}); } catch { /* ignore */ }
        sock._emit('close', { type: 'close', code: 1000, reason: '' });
      },
    };
    (async () => {
      try {
        const tcp = await this.openTCP(host, port);
        sock._writer = tcp.writer;
        sock.readyState = 1;
        sock._emit('open', { type: 'open' });
        const reader = tcp.readable.getReader();
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          const data = value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength);
          sock._emit('message', { type: 'message', data });
        }
        if (sock.readyState !== 3) sock.close();
      } catch (e) {
        if (sock.readyState !== 3) {
          sock.readyState = 3;
          sock._emit('error', { type: 'error', message: String(e && e.message || e) });
          sock._emit('close', { type: 'close', code: 1006, reason: String(e && e.message || e) });
        }
      }
    })();
    return sock;
  }

  /** Associate a UDP endpoint. Returns { id, send, onMessage (settable), release }. */
  async associateUDP(host, port) {
    const id = this.nextAssocId++;
    if (id > 250) throw new Error('too many UDP associations');
    const assoc = { id, onMessage: null };
    const replyP = new Promise((res) => this.assocWaiters.set(id, res));
    await this._ctrlWriter.write(concat(Uint8Array.of(FRAME.ASSOCIATE, id), hostPortBytes(host, port)));
    const reply = await replyP;
    if (reply.status !== STATUS_OK) {
      this.assocWaiters.delete(id);
      throw new Error(`UDP associate to ${host}:${port} failed: ${reply.msg || 'status ' + reply.status}`);
    }
    this.assocs.set(id, assoc);
    const self = this;
    return {
      id,
      get onMessage() { return assoc.onMessage; },
      set onMessage(fn) { assoc.onMessage = fn; },
      async send(data) {
        const bytes = typeof data === 'string' ? enc.encode(data) : data;
        await self._sendDatagram(concat(Uint8Array.of(id), bytes));
      },
      async release() {
        self.assocs.delete(id);
        try { await self._ctrlWriter.write(Uint8Array.of(FRAME.RELEASE, id)); } catch { /* ignore */ }
      },
    };
  }

  close(info) {
    this.closedFlag = true;
    try { this.transport.close(info); } catch { /* ignore */ }
  }
}

// Connect and perform the HELLO handshake.
// certHashB64: base64 SHA-256 of the server cert (self-signed pinning).
// Omit it to auto-fetch /wtws-hash.txt from the server origin (same-origin
// zero-config), or pass serverCertificateHashes (ArrayBuffer values) directly.
export async function connect({ url, certHashB64, serverCertificateHashes, token = '' } = {}) {
  if (!url) throw new Error('connect: url required');
  // Zero-config pinning: with no hash passed, try the /wtws-hash.txt the
  // WTWS server serves on its own origin (same-origin pages — including
  // the demo — then need no client configuration at all). If that fails
  // (cross-origin without CORS, or a real-cert server), proceed unpinned:
  // real certificates validate normally and need no pin.
  if (!serverCertificateHashes && !certHashB64) {
    try {
      const r = await fetch(new URL('/wtws-hash.txt', url));
      if (r.ok) {
        const h = (await r.text()).trim();
        if (h) certHashB64 = h;
      }
    } catch { /* no pin available — proceed */ }
  }
  if (!serverCertificateHashes && certHashB64) {
    serverCertificateHashes = [{ algorithm: 'sha-256', value: b64ToBytes(certHashB64) }];
  }
  const transport = new WebTransport(url, serverCertificateHashes ? { serverCertificateHashes } : undefined);
  await transport.ready;
  const conn = new WtwsConnection(transport);

  const ctrl = await transport.createBidirectionalStream();
  conn._ctrlReader = new ByteReader(ctrl.readable);
  conn._ctrlWriter = ctrl.writable.getWriter();
  const tokBytes = enc.encode(token || '');
  await conn._ctrlWriter.write(concat(Uint8Array.of(FRAME.HELLO), u16be(tokBytes.length), tokBytes));
  const reply = await readStatusReply(conn._ctrlReader, FRAME.HELLO, null);
  if (reply.status !== STATUS_OK) {
    try { transport.close(); } catch { /* ignore */ }
    throw new Error(`WTWS handshake failed: ${reply.msg || 'bad token'}`);
  }

  // Control reply loop for ASSOCIATE replies.
  (async () => {
    try {
      for (;;) {
        const r = await readStatusReply(conn._ctrlReader, FRAME.ASSOCIATE, true);
        const w = conn.assocWaiters.get(r.id);
        if (w) { conn.assocWaiters.delete(r.id); w(r); }
      }
    } catch { /* control stream ended */ }
  })();

  return conn;
}

export default { connect, WtwsConnection, FRAME };
