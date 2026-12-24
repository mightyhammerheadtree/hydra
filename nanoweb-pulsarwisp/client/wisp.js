// pulsar-wisp browser client: Pulsar-style direct WebRTC connecting
// (crafted SDP answer, fixed server ICE creds, pinned DTLS fingerprint,
// bare IP:port endpoint — no signaling, no DNS, no domain) carrying
// WISP v1 framing over one ordered DataChannel.
//
// Embed:
//   import { connect } from './wisp.js';
//   const session = await connect('203.0.113.7:4393', { fingerprint: 'AA:BB:...' });
//   const tcp = session.openTCP('127.0.0.1', 8080);
//   tcp.onData = (bytes) => console.log(bytes);
//   await tcp.send('GET / HTTP/1.0\r\n\r\n');
//   const sock = session.socket('example.com', 80); // WebSocket-flavored
//
// The RTCPeerConnection implementation is injectable ({ RTCPeerConnectionImpl })
// so the same code runs under Node+werift in tests.

// --- WISP v1 wire format (MercuryWorkshop/wisp-protocol v1) -------------------
// Packet: [type u8][streamID u32 LE][payload]
//   CONNECT 0x01: [streamType u8 (1=TCP, 2=UDP)][port u16 LE][hostname utf8]
//   DATA    0x02: raw bytes
//   CONTINUE 0x03: [bufferRemaining u16? no — u32 LE] packet-count flow credit
//   CLOSE   0x04: [reason u8]
export const WISP = { CONNECT: 0x01, DATA: 0x02, CONTINUE: 0x03, CLOSE: 0x04 };
export const STREAM_TCP = 0x01;
export const STREAM_UDP = 0x02;
export const CLOSE_REASON = {
  UNSPECIFIED: 0x01,
  VOLUNTARY: 0x02,
  NETWORK_ERROR: 0x03,
  INVALID_INFO: 0x41,
  UNREACHABLE_HOST: 0x42,
  TIMEOUT: 0x43,
  REFUSED: 0x44,
  TRANSFER_TIMEOUT: 0x47,
  BLOCKED: 0x48,
  THROTTLED: 0x49,
  CLIENT_ERROR: 0x81,
};
export const MAX_FRAME_PAYLOAD = 65536;
export const TCP_CHUNK = 16384;
// Receiver window (packets) advertised in per-stream CONTINUE grants.
// Must match the server's INITIAL_BUFFER_PACKETS expectation loosely only:
// CONTINUE resets the sender's credit to the granted value, so any sane
// window works; 32 keeps parity with the server handshake.
export const DEFAULT_BUFFER_PACKETS = 32;

export function encodePacket(type, streamId, payload = new Uint8Array(0)) {
  const out = new Uint8Array(5 + payload.length);
  const view = new DataView(out.buffer);
  out[0] = type;
  view.setUint32(1, streamId >>> 0, true);
  out.set(payload, 5);
  return out;
}
export function decodePacket(bytes) {
  if (bytes.length < 5) throw new Error('wisp packet too short');
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return { type: bytes[0], streamId: view.getUint32(1, true), payload: bytes.subarray(5) };
}
export function encodeConnect(streamId, kind, host, port) {
  const hostBytes = new TextEncoder().encode(host);
  const payload = new Uint8Array(3 + hostBytes.length);
  payload[0] = kind === 'udp' ? STREAM_UDP : STREAM_TCP;
  new DataView(payload.buffer).setUint16(1, port & 0xffff, true);
  payload.set(hostBytes, 3);
  return encodePacket(WISP.CONNECT, streamId, payload);
}
export function decodeConnect(payload) {
  if (payload.length < 3) throw new Error('wisp CONNECT too short');
  const kind = payload[0] === STREAM_UDP ? 'udp' : 'tcp';
  const port = new DataView(payload.buffer, payload.byteOffset, payload.byteLength).getUint16(1, true);
  const host = new TextDecoder().decode(payload.subarray(3));
  return { kind, port, host };
}
export function encodeContinue(streamId, bufferRemaining) {
  const payload = new Uint8Array(4);
  new DataView(payload.buffer).setUint32(0, bufferRemaining >>> 0, true);
  return encodePacket(WISP.CONTINUE, streamId, payload);
}
export function decodeContinue(payload) {
  return new DataView(payload.buffer, payload.byteOffset, payload.byteLength).getUint32(0, true);
}
export function encodeClose(streamId, reason = CLOSE_REASON.UNSPECIFIED) {
  return encodePacket(WISP.CLOSE, streamId, Uint8Array.of(reason & 0xff));
}
export function encodeData(streamId, bytes) {
  return encodePacket(WISP.DATA, streamId, bytes);
}

// --- Pulsar-style direct connecting ----------------------------------------------
export const DEFAULT_UFRAG = 'pulsarwisp';
export const DEFAULT_PWD = 'pulsar-wisp-pulsar-wisp'; // 23 chars (>= 22 required)
export const DEFAULT_SCTP_PORT = 5000;

function parseEndpoint(endpoint) {
  if (typeof endpoint === 'string') {
    const i = endpoint.lastIndexOf(':');
    if (i < 0) throw new Error('endpoint must be "host:port" or {host, port}');
    return { host: endpoint.slice(0, i), port: Number(endpoint.slice(i + 1)) };
  }
  return { host: endpoint.host, port: Number(endpoint.port) };
}

export function craftAnswerSdp({ host, port, ufrag = DEFAULT_UFRAG, pwd = DEFAULT_PWD, fingerprint }) {
  if (!fingerprint) throw new Error('craftAnswerSdp: fingerprint required');
  return [
    'v=0',
    'o=- 111 222 IN IP4 0.0.0.0',
    's=-',
    't=0 0',
    `m=application ${port} UDP/DTLS/SCTP webrtc-datachannel`,
    `c=IN IP4 ${host}`,
    `a=ice-ufrag:${ufrag}`,
    `a=ice-pwd:${pwd}`,
    `a=fingerprint:sha-256 ${fingerprint}`,
    'a=setup:active',
    'a=mid:0',
    `a=sctp-port:${DEFAULT_SCTP_PORT}`,
    '',
  ].join('\r\n');
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitFor(label, fn, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const v = fn();
    if (v) return v;
    if (Date.now() > deadline) throw new Error(`pulsar-wisp: timeout waiting for ${label}`);
    await sleep(25);
  }
}

// --- WISP stream (one TCP connection or UDP association) ------------------------------
export class WispStream {
  constructor(session, id, kind, host, port) {
    this.session = session;
    this.id = id;
    this.kind = kind;
    this.host = host;
    this.port = port;
    this.closed = false;
    this.onData = null; // (bytes: Uint8Array) => void
    this.onClose = null; // (reason: number) => void
    this._writeQueue = [];
    this._credits = Infinity; // UDP: no flow control. TCP: set by CONTINUE (incl. stream 0)
    this._creditWaiters = [];
    this._deliveredSinceGrant = 0; // DATA packets delivered since last CONTINUE sent
    this._readableCtrl = null;
    this.readable = new ReadableStream({
      start: (c) => { this._readableCtrl = c; },
    });
  }
  _deliver(bytes) {
    if (this.onData) { try { this.onData(bytes); } catch { /* handler error */ } }
    if (this._readableCtrl) {
      try { this._readableCtrl.enqueue(bytes); } catch { /* closed */ }
    }
    // WISP flow control (download direction): as the receiving end, grant
    // the sender a fresh window every 8 delivered packets. Without this a
    // spec-compliant sender stalls after the initial window; the grant
    // resets (not adds to) the sender's per-stream credit.
    if (this.kind !== 'udp' && !this.closed) {
      if (++this._deliveredSinceGrant >= 8) {
        this._deliveredSinceGrant = 0;
        this.session._sendFrame(encodeContinue(this.id, DEFAULT_BUFFER_PACKETS));
      }
    }
  }
  _closeFromPeer(reason) {
    if (this.closed) return;
    this.closed = true;
    this.session.streams.delete(this.id);
    if (this._readableCtrl) { try { this._readableCtrl.close(); } catch { /* ignore */ } }
    if (this.onClose) { try { this.onClose(reason); } catch { /* ignore */ } }
    for (const w of this._creditWaiters) w();
    this._creditWaiters = [];
  }
  async _waitCredit() {
    while (!this.closed && this._credits <= 0) {
      await new Promise((r) => this._creditWaiters.push(r));
    }
  }
  _grant(n) {
    this._credits = n; // CONTINUE resets (not adds) per WISP spec
    const waiters = this._creditWaiters;
    this._creditWaiters = [];
    for (const w of waiters) w();
  }
  async send(data) {
    if (this.closed) throw new Error('pulsar-wisp: stream closed');
    const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : data;
    const chunkSize = this.kind === 'udp' ? MAX_FRAME_PAYLOAD : TCP_CHUNK;
    for (let off = 0; off < bytes.length || off === 0; off += chunkSize) {
      const piece = bytes.subarray(off, Math.min(off + chunkSize, bytes.length));
      if (this.kind !== 'udp') {
        await this._waitCredit();
        if (this.closed) throw new Error('pulsar-wisp: stream closed');
        this._credits--;
      }
      this.session._sendFrame(encodeData(this.id, piece));
      if (bytes.length === 0) break;
    }
  }
  close(reason = CLOSE_REASON.VOLUNTARY) {
    if (this.closed) return;
    try { this.session._sendFrame(encodeClose(this.id, reason)); } catch { /* ignore */ }
    this._closeFromPeer(reason);
  }
  /** WebSocket-flavored handle for embedders used to that shape. */
  asSocket() {
    const listeners = {};
    const stream = this;
    const sock = {
      binaryType: 'arraybuffer',
      readyState: 0,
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
      send(data) {
        if (sock.readyState !== 1) { sock._emit('error', { type: 'error', message: 'socket not open' }); return; }
        const bytes = typeof data === 'string' ? new TextEncoder().encode(data)
          : data instanceof ArrayBuffer ? new Uint8Array(data)
          : data;
        stream.send(bytes).catch((e) => sock._emit('error', { type: 'error', message: String(e && e.message || e) }));
      },
      close() { stream.close(); },
    };
    stream.onData = (bytes) => {
      const data = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
      sock._emit('message', { type: 'message', data });
    };
    stream.onClose = (reason) => {
      sock.readyState = 3;
      sock._emit('close', { type: 'close', code: 1000, reason: String(reason) });
    };
    // CONNECT was already sent by openTCP; open immediately (WISP streams
    // are usable before the dial completes — data buffers server-side).
    queueMicrotask(() => {
      if (!stream.closed) {
        sock.readyState = 1;
        sock._emit('open', { type: 'open' });
      }
    });
    return sock;
  }
}

// --- Session ---------------------------------------------------------------------------
export class WispSession {
  constructor(peerConnection, channel) {
    this.pc = peerConnection;
    this.channel = channel;
    this.streams = new Map();
    this.nextStreamId = 1;
    this.initialBuffer = 0; // packets, from stream-0 CONTINUE (version handshake)
    this.closed = false;
    this._readyWaiters = [];
  }
  _sendFrame(bytes) {
    if (this.channel && this.channel.readyState === 'open') this.channel.send(bytes);
  }
  _handleMessage(data) {
    let bytes = data;
    if (typeof data === 'string') return; // WISP is binary-only here
    if (data instanceof ArrayBuffer) bytes = new Uint8Array(data);
    else if (ArrayBuffer.isView(data)) bytes = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
    let pkt;
    try { pkt = decodePacket(bytes); } catch { return; }
    if (pkt.streamId === 0) {
      if (pkt.type === WISP.CONTINUE) {
        this.initialBuffer = decodeContinue(pkt.payload);
        for (const s of this.streams.values()) if (s.kind !== 'udp' && s._credits === Infinity) s._grant(this.initialBuffer);
        for (const w of this._readyWaiters) w(this.initialBuffer);
        this._readyWaiters = [];
      }
      return;
    }
    const stream = this.streams.get(pkt.streamId);
    if (!stream) return;
    if (pkt.type === WISP.DATA) stream._deliver(pkt.payload);
    else if (pkt.type === WISP.CONTINUE) stream._grant(decodeContinue(pkt.payload));
    else if (pkt.type === WISP.CLOSE) stream._closeFromPeer(pkt.payload[0] ?? CLOSE_REASON.UNSPECIFIED);
  }
  openStream(kind, host, port) {
    const id = this.nextStreamId++;
    const stream = new WispStream(this, id, kind, host, port);
    if (kind !== 'udp' && this.initialBuffer > 0) stream._credits = this.initialBuffer;
    this.streams.set(id, stream);
    this._sendFrame(encodeConnect(id, kind, host, port));
    return stream;
  }
  openTCP(host, port) { return this.openStream('tcp', host, port); }
  openUDP(host, port) { return this.openStream('udp', host, port); }
  socket(host, port) { return this.openTCP(host, port).asSocket(); }
  close() {
    this.closed = true;
    try { this.channel.close(); } catch { /* ignore */ }
    try { this.pc.close(); } catch { /* ignore */ }
  }
}

// Connect to a pulsar-wisp server at an IP endpoint (no signaling, no DNS).
// endpoint: "203.0.113.7:4393" or { host, port }. fingerprint: server DTLS
// cert SHA-256 fingerprint, colon-separated hex (printed by the server).
export async function connect(endpoint, opts = {}) {
  const { host, port } = parseEndpoint(endpoint);
  const fingerprint = opts.fingerprint;
  if (!fingerprint) throw new Error('pulsar-wisp connect: fingerprint required (printed by server at boot)');
  const RTCPC = opts.RTCPeerConnectionImpl || globalThis.RTCPeerConnection;
  if (!RTCPC) throw new Error('pulsar-wisp: no RTCPeerConnection available');
  const timeoutMs = opts.timeoutMs || 15000;

  const pc = new RTCPC();
  const channel = pc.createDataChannel('wisp', { ordered: true, negotiated: true, id: 0 });
  try { channel.binaryType = 'arraybuffer'; } catch { /* werift/nodebuffer */ }

  const offer = await pc.createOffer();
  await pc.setLocalDescription(offer);
  await pc.setRemoteDescription({
    type: 'answer',
    sdp: craftAnswerSdp({ host, port, ufrag: opts.ufrag, pwd: opts.pwd, fingerprint }),
  });
  await pc.addIceCandidate({
    candidate: `candidate:1 1 UDP 2130706431 ${host} ${port} typ host`,
    sdpMid: '0',
    sdpMLineIndex: 0,
  });

  const session = new WispSession(pc, channel);
  channel.onmessage = (e) => session._handleMessage(e.data);
  channel.onerror = () => {};
  pc.addEventListener?.('connectionstatechange', () => {
    if (pc.connectionState === 'failed' || pc.connectionState === 'closed') session.closed = true;
  });

  await waitFor('peer connection connected', () => pc.connectionState === 'connected', timeoutMs);
  await waitFor('data channel open', () => channel.readyState === 'open', timeoutMs);
  await waitFor('wisp version handshake (stream 0 CONTINUE)', () => session.initialBuffer > 0, timeoutMs);
  return session;
}

export default { connect, WispSession, WispStream, WISP, encodePacket, decodePacket, encodeConnect, decodeConnect, encodeContinue, decodeContinue, encodeClose, encodeData };
