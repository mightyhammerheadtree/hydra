// WISP v2.1 session handling over WebTransport ("wtwisp").
//
// The wire protocol is WISP v2 exactly (MercuryWorkshop/wisp-protocol,
// v2 branch): packets are [type u8][streamID u32LE][payload], with
// CONNECT / DATA / CONTINUE / CLOSE / INFO packet types, an INFO
// handshake on stream 0, per-stream packet-count flow-control credits
// (CONTINUE), spec close-reason codes, and negotiated extensions
// (UDP, password/pubkey auth, MOTD, stream-open confirmation).
//
// Behind the mask: instead of a WebSocket, packets ride one
// WebTransport bidirectional stream. WebSocket gives packet boundaries
// for free; a WT stream is a byte stream, so each WISP packet is
// wrapped in a thin transport record — [u32BE length][packet bytes] —
// that carries exactly one spec-identical packet. Everything above
// that envelope is untouched WISP v2: a stock WISP v2+ peer (including
// v1 fallback, below) interoperates at the packet layer.
//
// Handshake (spec): server sends INFO(0); client answers INFO(0)
// (with auth-extension credentials if it authenticates). Server then
// sends CONTINUE(0, initialBuffer) to accept, or CLOSE(0, reason) and
// closes. A client that sends CONNECT first is a v1 client: the server
// falls back to v1 (CONTINUE(0) + normal packets), like reference
// servers do. Server is v2.1; it does not speak below that.
import net from 'node:net';
import type { Socket } from 'node:net';
import dgram from 'node:dgram';
import type { Socket as UdpSocket } from 'node:dgram';
import { lookup as dnsLookup } from 'node:dns/promises';
import {
  createHash,
  createPublicKey,
  randomBytes,
  timingSafeEqual,
  verify as cryptoVerify,
  type KeyObject,
} from 'node:crypto';

/** One bidirectional WebTransport stream (browser or addon shape). */
export interface WtStream {
  readable: ReadableStream<Uint8Array>;
  writable: WritableStream<Uint8Array>;
}

/** One WebTransport session. Implemented by @webtransport-bun/webtransport. */
export interface WtSession {
  incomingBidirectionalStreams: ReadableStream<WtStream>;
  incomingDatagrams(): AsyncIterable<Uint8Array>;
  sendDatagram(data: Uint8Array): Promise<void>;
  close(info?: { code?: number; reason?: string }): void;
  closed: Promise<unknown>;
}

/** The slice of the @webtransport-bun/webtransport addon server.ts uses. */
export interface WtAddon {
  createServer(options: {
    host?: string;
    port?: number;
    tls: { certPem: string; keyPem: string };
    onSession: (session: WtSession) => void;
  }): Promise<{ close(): Promise<void> }>;
}

export interface WispConfig {
  /** Refuse loopback/private/link-local destinations (SSRF guard). CLOSE 0x48. */
  denyPrivate?: boolean;
  /** Per-dial timeout in ms. Default 10000. */
  dialTimeoutMs?: number;
  /** DATA packets of flow-control credit per TCP stream. Default 32. */
  bufferSize?: number;
  /** Advertise/allow UDP streams (extension 0x01). Default true. */
  allowUdp?: boolean;
  /** Server MOTD extension (0x04) payload, if set. */
  motd?: string;
  /**
   * Password auth extension (0x02). When set, the server advertises it;
   * `required` makes it mandatory (CLOSE 0xc2 when absent, 0xc0 when wrong).
   */
  passwordAuth?: { username: string; password: string; required?: boolean } | null;
  /**
   * Public-key auth extension (0x03): Ed25519 keys allowed to connect,
   * given as raw 32-byte public keys. Same `required` semantics.
   */
  pubkeyAuth?: { keys: Buffer[]; required?: boolean } | null;
  /** DNS override for tests/embedding: host → records with .address. */
  lookupAll?: (host: string) => Promise<Array<{ address: string }>>;
}

interface ResolvedConfig {
  denyPrivate: boolean;
  dialTimeoutMs: number;
  bufferSize: number;
  allowUdp: boolean;
  motd?: string;
  passwordAuth?: WispConfig['passwordAuth'];
  pubkeyAuth?: WispConfig['pubkeyAuth'];
  lookupAll?: WispConfig['lookupAll'];
}

export const PACKET = {
  CONNECT: 0x01,
  DATA: 0x02,
  CONTINUE: 0x03,
  CLOSE: 0x04,
  INFO: 0x05,
} as const;

/** Spec close reasons used by this implementation. */
export const CLOSE_REASON = {
  UNSPECIFIED: 0x01,
  VOLUNTARY: 0x02,
  NETWORK_ERROR: 0x03,
  INCOMPATIBLE_EXTENSIONS: 0x04,
  INVALID_STREAM_INFO: 0x41,
  UNREACHABLE_HOST: 0x42,
  CREATION_TIMEOUT: 0x43,
  CONNECTION_REFUSED: 0x44,
  BLOCKED_BY_POLICY: 0x48,
  AUTH_FAILED_PASSWORD: 0xc0,
  AUTH_FAILED_SIGNATURE: 0xc1,
  AUTH_REQUIRED: 0xc2,
} as const;

const EXT_UDP = 0x01;
const EXT_PASSWORD_AUTH = 0x02;
const EXT_PUBKEY_AUTH = 0x03;
const EXT_MOTD = 0x04;
const EXT_STREAM_OPEN_CONFIRM = 0x05;

const MAX_HOST_LEN = 255; // practical cap; spec host is "rest of packet"
const MAX_RECORD_LEN = 16 * 1024 * 1024;
const MAX_TCP_DATA = 64 * 1024; // max payload bytes per DATA packet we emit
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

// --- packet codec -------------------------------------------------------------
// Packet: [type u8][streamID u32LE][payload]. Record (transport envelope):
// [length u32BE][packet]. All multi-byte packet fields are little-endian.

export function encodePacket(type: number, streamID: number, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(5 + payload.length);
  out[0] = type;
  new DataView(out.buffer).setUint32(1, streamID, true);
  out.set(payload, 5);
  return out;
}

/** Wrap one packet in its transport record (length prefix). */
export function encodeRecord(type: number, streamID: number, payload: Uint8Array): Uint8Array {
  const packet = encodePacket(type, streamID, payload);
  const out = new Uint8Array(4 + packet.length);
  new DataView(out.buffer).setUint32(0, packet.length, false);
  out.set(packet, 4);
  return out;
}

export interface WispPacket {
  type: number;
  streamID: number;
  payload: Uint8Array;
}

export function decodePacket(bytes: Uint8Array): WispPacket {
  if (bytes.length < 5) throw new Error('packet too short');
  return {
    type: bytes[0],
    streamID: new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(1, true),
    payload: bytes.subarray(5),
  };
}

const u32le = (n: number): Uint8Array => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, true);
  return b;
};
const readU32le = (buf: Uint8Array, off: number): number =>
  new DataView(buf.buffer, buf.byteOffset, buf.byteLength).getUint32(off, true);

function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

/** INFO payload: [major u8][minor u8][extension entries…]. */
export function buildInfoPayload(
  major: number,
  minor: number,
  extensions: Array<readonly [number, Uint8Array]>,
): Uint8Array {
  const parts: Uint8Array[] = [Uint8Array.of(major, minor)];
  for (const [id, payload] of extensions) {
    parts.push(Uint8Array.of(id), u32le(payload.length), payload);
  }
  return concat(...parts);
}

/** Parse INFO extension data into id → payload map. Throws on truncation. */
export function parseExtensions(data: Uint8Array): Map<number, Uint8Array> {
  const out = new Map<number, Uint8Array>();
  let off = 0;
  while (off < data.length) {
    if (off + 5 > data.length) throw new Error('truncated extension entry');
    const id = data[off];
    const len = readU32le(data, off + 1);
    off += 5;
    if (off + len > data.length) throw new Error('truncated extension payload');
    out.set(id, data.subarray(off, off + len));
    off += len;
  }
  return out;
}

// --- buffered exact reader over a Web ReadableStream ---------------------------
// Incoming chunks are queued untouched (no copies on the relay path).

class ByteReader {
  private readonly reader: ReadableStreamDefaultReader<Uint8Array>;
  private parts: Uint8Array[] = [];
  private headOff = 0;
  private buffered = 0;
  private done = false;

  constructor(readable: ReadableStream<Uint8Array>) {
    this.reader = readable.getReader();
  }

  private async fill(n: number): Promise<void> {
    while (this.buffered < n && !this.done) {
      const { done, value } = await this.reader.read();
      if (done) { this.done = true; break; }
      if (value && value.length) {
        this.parts.push(value);
        this.buffered += value.length;
      }
    }
  }

  async readExact(n: number): Promise<Uint8Array> {
    if (n === 0) return new Uint8Array(0);
    await this.fill(n);
    if (this.buffered < n) throw new Error('stream ended');
    const out = new Uint8Array(n);
    let off = 0;
    while (off < n) {
      const head = this.parts[0];
      const take = Math.min(n - off, head.length - this.headOff);
      out.set(head.subarray(this.headOff, this.headOff + take), off);
      off += take;
      this.headOff += take;
      this.buffered -= take;
      if (this.headOff === head.length) {
        this.parts.shift();
        this.headOff = 0;
      }
    }
    return out;
  }

  cancel(): Promise<void> {
    return this.reader.cancel().catch(() => {});
  }
}

/** Reads length-prefixed records, returns decoded packets (null at EOF). */
class RecordReader {
  private readonly bytes: ByteReader;
  constructor(readable: ReadableStream<Uint8Array>) {
    this.bytes = new ByteReader(readable);
  }
  async readPacket(): Promise<WispPacket | null> {
    let head: Uint8Array;
    try {
      head = await this.bytes.readExact(4);
    } catch {
      return null; // EOF (clean or mid-record: transport is ending either way)
    }
    const len = new DataView(head.buffer, head.byteOffset, head.byteLength).getUint32(0, false);
    if (len < 5 || len > MAX_RECORD_LEN) throw new Error('invalid record length');
    const raw = await this.bytes.readExact(len);
    return decodePacket(raw);
  }
  cancel(): Promise<void> { return this.bytes.cancel(); }
}

// --- destination policy ---------------------------------------------------------

export function isDeniedIp(ip: string): boolean {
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

async function resolveAllowed(host: string, cfg: ResolvedConfig): Promise<string[]> {
  if (net.isIP(host)) {
    if (cfg.denyPrivate && isDeniedIp(host)) throw DENIED;
    return [host];
  }
  const lookupAll = cfg.lookupAll || (async (h: string) => dnsLookup(h, { all: true }));
  const recs = await lookupAll(host);
  let ips = (recs || []).map((r) => r.address);
  if (cfg.denyPrivate) ips = ips.filter((ip) => !isDeniedIp(ip));
  if (!ips.length) throw cfg.denyPrivate ? DENIED : new Error(`no addresses for host "${host}"`);
  return ips;
}

function dialTCP(host: string, port: number, cfg: ResolvedConfig): Promise<Socket> {
  return resolveAllowed(host, cfg).then((ips) => {
    const timeoutMs = cfg.dialTimeoutMs;
    const sockets: Socket[] = [];
    // Happy-eyeballs style race: try every resolved address in parallel and
    // keep the first that connects (a dead first address must not cost the
    // full dial timeout).
    const attempts = ips.map((ip) => new Promise<Socket>((resolve, reject) => {
      const socket = net.connect({ host: ip, port });
      sockets.push(socket);
      const timer = setTimeout(() => { socket.destroy(new Error('connect timeout')); }, timeoutMs);
      const onErr = (e: Error) => { clearTimeout(timer); reject(e); };
      socket.once('error', onErr);
      socket.once('connect', () => {
        clearTimeout(timer);
        socket.removeListener('error', onErr);
        try { socket.setNoDelay(true); } catch { /* ignore */ }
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
      .catch((err: unknown) => {
        const errors = (err as AggregateError | undefined)?.errors;
        throw (errors && errors[0]) || new Error('connect failed');
      });
  });
}

function dialUDP(host: string, port: number, cfg: ResolvedConfig): Promise<UdpSocket> {
  return resolveAllowed(host, cfg).then((ips) => new Promise<UdpSocket>((resolve, reject) => {
    const ip = ips[0];
    const socket = dgram.createSocket(net.isIPv6(ip) ? 'udp6' : 'udp4');
    const onErr = (e: Error) => { try { socket.close(); } catch { /* ignore */ } reject(e); };
    socket.once('error', onErr);
    socket.connect(port, ip, () => { socket.removeListener('error', onErr); resolve(socket); });
  }));
}

/** Map a dial failure to the spec close reason for stream creation. */
function dialCloseReason(err: unknown): number {
  const e = err as Error & { code?: string };
  if (e === DENIED) return CLOSE_REASON.BLOCKED_BY_POLICY;
  if (e?.message === 'connect timeout') return CLOSE_REASON.CREATION_TIMEOUT;
  switch (e?.code) {
    case 'ENOTFOUND':
    case 'EAI_AGAIN':
      return CLOSE_REASON.UNREACHABLE_HOST;
    case 'ECONNREFUSED':
      return CLOSE_REASON.CONNECTION_REFUSED;
    case 'ETIMEDOUT':
      return CLOSE_REASON.CREATION_TIMEOUT;
    default:
      return CLOSE_REASON.INVALID_STREAM_INFO;
  }
}

// --- auth helpers (INFO extensions 0x02 / 0x03) ----------------------------------

function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

/** Parse a password-auth client payload: [userLen u8][user][password…]. */
function parsePasswordPayload(p: Uint8Array): { username: string; password: string } | null {
  if (p.length < 1) return null;
  const ulen = p[0];
  if (1 + ulen > p.length) return null;
  return {
    username: new TextDecoder().decode(p.subarray(1, 1 + ulen)),
    password: new TextDecoder().decode(p.subarray(1 + ulen)),
  };
}

function ed25519PublicKey(raw32: Buffer): KeyObject {
  return createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, raw32]),
    format: 'der',
    type: 'spki',
  });
}

/**
 * Verify a pubkey-auth client payload against the configured keys and the
 * challenge issued in our INFO. Returns 'ok' | 'bad' | 'missing'.
 * Client payload: [userLen u8][user][algMask u8][pubkeyHash 32][signature…]
 */
function checkPubkeyPayload(
  p: Uint8Array | undefined,
  keys: Buffer[],
  challenge: Buffer,
): 'ok' | 'bad' | 'missing' {
  if (!p) return 'missing';
  if (p.length < 1) return 'bad';
  const ulen = p[0];
  const algOff = 1 + ulen;
  if (algOff + 1 + 32 > p.length) return 'bad';
  const algMask = p[algOff];
  if (!(algMask & 0x01)) return 'bad'; // Ed25519 not selected
  const hash = Buffer.from(p.subarray(algOff + 1, algOff + 33));
  const signature = p.subarray(algOff + 33);
  if (hash.length !== 32) return 'bad';
  for (const raw of keys) {
    const digest = createHash('sha256').update(raw).digest();
    if (!timingSafeEqual(Buffer.from(digest), hash)) continue;
    try {
      if (cryptoVerify(null, challenge, ed25519PublicKey(raw), signature)) return 'ok';
    } catch { /* try next key */ }
  }
  return 'bad';
}

// --- main WISP channel handler ----------------------------------------------------

interface StreamState {
  id: number;
  kind: 'pending' | 'tcp' | 'udp';
  socket: Socket | UdpSocket | null;
  /** client → target queue (DATA payloads waiting for the socket). */
  toTarget: Uint8Array[];
  pumpingToTarget: boolean;
  /** DATA packets received from client since our last CONTINUE grant. */
  receivedSinceGrant: number;
  /** Last BufferRemaining we granted this stream (avoid duplicate CONTINUEs). */
  lastCreditSent: number;
  /** DATA packets the client currently allows us to send (TCP only). */
  credit: number;
  creditWaiters: Array<() => void>;
  closed: boolean;
}

/**
 * Speak WISP v2.1 over one byte-stream pair (the first WebTransport
 * bidi stream, via handleWtSession — or any embedding transport).
 * Resolves when the channel ends and all streams are torn down.
 */
export async function handleWispStream(
  readable: ReadableStream<Uint8Array>,
  writable: WritableStream<Uint8Array>,
  cfgIn: WispConfig = {},
): Promise<void> {
  const cfg: ResolvedConfig = {
    denyPrivate: false,
    dialTimeoutMs: 10000,
    bufferSize: 32,
    allowUdp: true,
    ...cfgIn,
  };
  const reader = new RecordReader(readable);
  const writer = writable.getWriter();

  // All frames go through one serialized write chain (single writer).
  let writeChain: Promise<void> = Promise.resolve();
  let transportDead = false;
  const sendFrame = (type: number, streamID: number, payload: Uint8Array): void => {
    if (transportDead) return;
    const record = encodeRecord(type, streamID, payload);
    writeChain = writeChain.then(() => writer.write(record)).catch(() => { transportDead = true; });
  };
  const sendClose = (streamID: number, reason: number): void => {
    sendFrame(PACKET.CLOSE, streamID, Uint8Array.of(reason));
  };
  const sendContinue = (streamID: number, remaining: number): void => {
    sendFrame(PACKET.CONTINUE, streamID, u32le(remaining));
  };

  const streams = new Map<number, StreamState>();
  let negotiated = { udp: cfg.allowUdp, openConfirm: false };
  let v1Mode = false;

  const wakeCredit = (st: StreamState): void => {
    for (const res of st.creditWaiters.splice(0)) res();
  };

  const destroyStream = (st: StreamState): void => {
    if (st.closed) return;
    st.closed = true;
    wakeCredit(st);
    try {
      if (st.kind === 'udp') (st.socket as UdpSocket | null)?.close();
      else (st.socket as Socket | null)?.destroy();
    } catch { /* ignore */ }
    streams.delete(st.id);
  };

  const closeStreamWithReason = (st: StreamState, reason: number): void => {
    if (st.closed) return;
    sendClose(st.id, reason);
    destroyStream(st);
  };

  /** Grant the client more send credit when its queue drains (spec: regularly). */
  const maybeGrantContinue = (st: StreamState): void => {
    if (st.kind !== 'tcp' || st.closed) return;
    const remaining = Math.max(0, cfg.bufferSize - st.toTarget.length);
    if (remaining !== st.lastCreditSent) {
      st.lastCreditSent = remaining;
      sendContinue(st.id, remaining);
    }
  };

  const pumpToTarget = async (st: StreamState): Promise<void> => {
    if (st.pumpingToTarget || st.closed || !st.socket) return;
    st.pumpingToTarget = true;
    try {
      while (!st.closed && st.toTarget.length && st.socket) {
        const chunk = st.toTarget.shift()!;
        if (st.kind === 'udp') {
          (st.socket as UdpSocket).send(chunk);
        } else {
          const sock = st.socket as Socket;
          if (!sock.write(chunk)) {
            await new Promise<void>((r) => sock.once('drain', () => r()));
          }
        }
        st.receivedSinceGrant++;
        if (st.receivedSinceGrant >= Math.max(1, cfg.bufferSize >> 1)) {
          st.receivedSinceGrant = 0;
          maybeGrantContinue(st);
        }
      }
    } catch { /* socket died; teardown via socket handlers */ }
    st.pumpingToTarget = false;
    maybeGrantContinue(st);
    if (!st.closed && st.toTarget.length && st.socket) void pumpToTarget(st);
  };

  const waitCredit = async (st: StreamState): Promise<boolean> => {
    while (!st.closed && st.kind === 'tcp' && st.credit <= 0) {
      await new Promise<void>((res) => st.creditWaiters.push(res));
    }
    return !st.closed;
  };

  /** socket → client pump for one TCP stream (credit-gated, packet-sized). */
  const pumpFromSocket = async (st: StreamState, chunk: Uint8Array): Promise<void> => {
    let off = 0;
    while (off < chunk.length) {
      if (!(await waitCredit(st)) || st.closed) return;
      const piece = chunk.subarray(off, Math.min(off + MAX_TCP_DATA, chunk.length));
      off += piece.length;
      st.credit--;
      sendFrame(PACKET.DATA, st.id, piece);
    }
  };

  const attachTcpSocket = (st: StreamState, socket: Socket): void => {
    st.kind = 'tcp';
    st.socket = socket;
    st.credit = cfg.bufferSize; // stream-0 CONTINUE grant applies per stream
    socket.on('data', (chunk: Buffer) => {
      socket.pause();
      void pumpFromSocket(st, chunk).finally(() => {
        if (!st.closed) socket.resume();
      });
    });
    socket.on('end', () => closeStreamWithReason(st, CLOSE_REASON.VOLUNTARY));
    socket.on('error', () => closeStreamWithReason(st, CLOSE_REASON.NETWORK_ERROR));
    void pumpToTarget(st);
  };

  const attachUdpSocket = (st: StreamState, socket: UdpSocket): void => {
    st.kind = 'udp';
    st.socket = socket;
    socket.on('message', (msg: Buffer) => {
      if (!st.closed) sendFrame(PACKET.DATA, st.id, msg);
    });
    socket.on('error', () => closeStreamWithReason(st, CLOSE_REASON.NETWORK_ERROR));
    void pumpToTarget(st);
  };

  const handleConnect = (pkt: WispPacket): void => {
    const { streamID, payload } = pkt;
    if (streamID === 0) return; // reserved for handshake
    const fail = (reason: number): void => sendClose(streamID, reason);
    if (streams.has(streamID)) { fail(CLOSE_REASON.INVALID_STREAM_INFO); return; }
    if (payload.length < 4) { fail(CLOSE_REASON.INVALID_STREAM_INFO); return; }
    const streamType = payload[0];
    const port = payload[1] | (payload[2] << 8);
    const host = new TextDecoder().decode(payload.subarray(3));
    if (port === 0 || port > 65535 || !host || host.length > MAX_HOST_LEN) {
      fail(CLOSE_REASON.INVALID_STREAM_INFO);
      return;
    }
    if (streamType === 0x02 && !negotiated.udp) { fail(CLOSE_REASON.INVALID_STREAM_INFO); return; }
    if (streamType !== 0x01 && streamType !== 0x02) { fail(CLOSE_REASON.INVALID_STREAM_INFO); return; }

    const st: StreamState = {
      id: streamID,
      kind: 'pending',
      socket: null,
      toTarget: [],
      pumpingToTarget: false,
      receivedSinceGrant: 0,
      lastCreditSent: cfg.bufferSize,
      credit: cfg.bufferSize,
      creditWaiters: [],
      closed: false,
    };
    streams.set(streamID, st);

    void (async (): Promise<void> => {
      try {
        if (streamType === 0x01) {
          const socket = await dialTCP(host, port, cfg);
          if (st.closed) { socket.destroy(); return; }
          attachTcpSocket(st, socket);
          // Stream-open confirmation extension: CONTINUE on open.
          if (negotiated.openConfirm) sendContinue(streamID, cfg.bufferSize);
        } else {
          const socket = await dialUDP(host, port, cfg);
          if (st.closed) { try { socket.close(); } catch { /* ignore */ } return; }
          attachUdpSocket(st, socket);
        }
      } catch (err) {
        if (!st.closed) {
          sendClose(streamID, dialCloseReason(err));
          destroyStream(st);
        }
      }
    })();
  };

  const routeData = (pkt: WispPacket): void => {
    const st = streams.get(pkt.streamID);
    if (!st || st.closed) return;
    if (pkt.payload.length === 0) return;
    st.toTarget.push(pkt.payload);
    void pumpToTarget(st);
  };

  const grantCredit = (pkt: WispPacket): void => {
    const st = streams.get(pkt.streamID);
    if (!st || st.closed || st.kind === 'udp') return;
    if (pkt.payload.length < 4) return;
    st.credit = readU32le(pkt.payload, 0); // CONTINUE resets (not adds)
    wakeCredit(st);
  };

  // --- handshake ---------------------------------------------------------------
  const challenge = cfg.pubkeyAuth ? randomBytes(64) : Buffer.alloc(0);
  const serverExtensions: Array<readonly [number, Uint8Array]> = [];
  if (cfg.allowUdp) serverExtensions.push([EXT_UDP, new Uint8Array(0)]);
  if (cfg.passwordAuth) {
    serverExtensions.push([EXT_PASSWORD_AUTH, Uint8Array.of(cfg.passwordAuth.required ? 1 : 0)]);
  }
  if (cfg.pubkeyAuth) {
    serverExtensions.push([
      EXT_PUBKEY_AUTH,
      concat(Uint8Array.of(cfg.pubkeyAuth.required ? 1 : 0, 0x01), challenge),
    ]);
  }
  if (cfg.motd) serverExtensions.push([EXT_MOTD, new TextEncoder().encode(cfg.motd)]);
  serverExtensions.push([EXT_STREAM_OPEN_CONFIRM, new Uint8Array(0)]);

  try {
    sendFrame(PACKET.INFO, 0, buildInfoPayload(2, 1, serverExtensions));
    const first = await reader.readPacket();
    if (!first) return;

    if (first.type === PACKET.CONNECT) {
      // v1 client fallback: no INFO exchange.
      v1Mode = true;
      negotiated = { udp: cfg.allowUdp, openConfirm: false };
      sendContinue(0, cfg.bufferSize);
      handleConnect(first);
    } else if (first.type === PACKET.INFO) {
      if (first.streamID !== 0 || first.payload.length < 2) {
        sendClose(0, CLOSE_REASON.UNSPECIFIED);
        return;
      }
      const major = first.payload[0];
      if (major !== 2) {
        sendClose(0, CLOSE_REASON.INCOMPATIBLE_EXTENSIONS);
        return;
      }
      let clientExts = new Map<number, Uint8Array>();
      try {
        clientExts = parseExtensions(first.payload.subarray(2));
      } catch {
        sendClose(0, CLOSE_REASON.UNSPECIFIED);
        return;
      }
      negotiated = {
        udp: cfg.allowUdp && clientExts.has(EXT_UDP),
        openConfirm: clientExts.has(EXT_STREAM_OPEN_CONFIRM),
      };

      // Authentication (extensions 0x02 / 0x03), per spec required semantics.
      const pwResult: 'ok' | 'bad' | 'missing' = (() => {
        if (!cfg.passwordAuth) return 'missing';
        const p = clientExts.get(EXT_PASSWORD_AUTH);
        if (!p) return 'missing';
        const creds = parsePasswordPayload(p);
        if (!creds) return 'bad';
        return creds.username === cfg.passwordAuth.username &&
          safeEqual(creds.password, cfg.passwordAuth.password) ? 'ok' : 'bad';
      })();
      const keyResult: 'ok' | 'bad' | 'missing' = cfg.pubkeyAuth
        ? checkPubkeyPayload(clientExts.get(EXT_PUBKEY_AUTH), cfg.pubkeyAuth.keys, challenge)
        : 'missing';

      const pwRequired = !!cfg.passwordAuth?.required;
      const keyRequired = !!cfg.pubkeyAuth?.required;
      const authed = pwResult === 'ok' || keyResult === 'ok';
      if ((pwRequired && !authed) || (keyRequired && !authed)) {
        const bad = (pwRequired && pwResult === 'bad') || (keyRequired && keyResult === 'bad');
        sendClose(0, bad
          ? (keyRequired ? CLOSE_REASON.AUTH_FAILED_SIGNATURE : CLOSE_REASON.AUTH_FAILED_PASSWORD)
          : CLOSE_REASON.AUTH_REQUIRED);
        return;
      }
      if (authed || (!pwRequired && !keyRequired)) {
        sendContinue(0, cfg.bufferSize);
      }
    } else {
      sendClose(0, CLOSE_REASON.UNSPECIFIED);
      return;
    }
    void v1Mode;

    // --- main packet loop -------------------------------------------------------
    for (;;) {
      const pkt = await reader.readPacket();
      if (!pkt) break;
      switch (pkt.type) {
        case PACKET.CONNECT:
          handleConnect(pkt);
          break;
        case PACKET.DATA:
          routeData(pkt);
          break;
        case PACKET.CONTINUE:
          grantCredit(pkt);
          break;
        case PACKET.CLOSE: {
          const reason = pkt.payload[0] ?? CLOSE_REASON.VOLUNTARY;
          void reason;
          if (pkt.streamID === 0) {
            // Client ends the whole session.
            return;
          }
          const st = streams.get(pkt.streamID);
          if (st) destroyStream(st);
          break;
        }
        default:
          // INFO after handshake and unknown types: ignore.
          break;
      }
    }
  } catch {
    // Transport ending mid-stream: fall through to teardown.
  } finally {
    for (const st of [...streams.values()]) destroyStream(st);
    streams.clear();
    transportDead = true;
    try { await writeChain; } catch { /* ignore */ }
    try { await writer.close(); } catch { /* ignore */ }
    await reader.cancel().catch(() => {});
  }
}

/**
 * WebTransport adapter: speak WISP over the session's first bidi stream
 * (the "websocket" this backend replaces). Additional streams are ignored.
 */
export async function handleWtSession(session: WtSession, cfg: WispConfig = {}): Promise<void> {
  const inc: unknown = session.incomingBidirectionalStreams;
  if (!inc || typeof (inc as ReadableStream<WtStream>).getReader !== 'function') {
    throw new Error('session has no incomingBidirectionalStreams (ReadableStream)');
  }
  const streamsReader = (inc as ReadableStream<WtStream>).getReader();
  const first = await streamsReader.read();
  if (first.done || !first.value) return;
  await handleWispStream(first.value.readable, first.value.writable, cfg);
}
