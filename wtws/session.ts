// WTWS/1 session handling (transport-agnostic).
//
// Works over any session object with the @webtransport-bun/server shape
// (see WtSession below). Protocol:
//
//   first bidi stream = CONTROL: HELLO → HELLO_REPLY, then ASSOCIATE /
//   RELEASE frames for UDP. Later bidi streams = one TCP connection each
//   (CONNECT frame, status byte, raw relay). UDP payloads ride datagrams
//   as [assocId u8][payload].
//
//   client → server: HELLO        [0x01][u16 tokenLen][token]
//   server → client: HELLO_REPLY  [0x01][status u8][u16 msgLen][msg?]
//   client → server: ASSOCIATE    [0x02][assocId u8][hostPort]
//   server → client: ASSOC_REPLY  [0x02][assocId u8][status u8][u16 msgLen][msg?]
//   client → server: RELEASE      [0x03][assocId u8]
//   client → server: CONNECT      [0x10][hostPort]   (first frame on a TCP stream)
//   server → client: status u8    (0x00 ok, 0x01 error), then raw bytes
//
// where hostPort = [u16 hostLen][host bytes][u16 port BE] and error
// messages in replies are truncated to 512 bytes.
import net from 'node:net';
import type { Socket } from 'node:net';
import dgram from 'node:dgram';
import type { Socket as UdpSocket } from 'node:dgram';
import { lookup as dnsLookup } from 'node:dns/promises';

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

export interface WtConfig {
  /** Shared secret required in HELLO. Empty = open. */
  token?: string;
  /** Refuse loopback/private/link-local destinations (SSRF guard). */
  denyPrivate?: boolean;
  /** Per-dial timeout in ms. Default 10000. */
  dialTimeoutMs?: number;
  /** DNS override for tests/embedding: host → records with .address. */
  lookupAll?: (host: string) => Promise<Array<{ address: string }>>;
}

interface ResolvedConfig {
  token: string;
  denyPrivate: boolean;
  dialTimeoutMs: number;
  lookupAll?: WtConfig['lookupAll'];
}

export const FRAME = {
  HELLO: 0x01,
  ASSOCIATE: 0x02,
  RELEASE: 0x03,
  CONNECT: 0x10,
} as const;

const STATUS_OK = 0x00;
const STATUS_ERR = 0x01;
const MAX_HOST_LEN = 1024;
const MAX_TOKEN_LEN = 4096;

// --- buffered exact reader over a Web ReadableStream -------------------------
// Incoming chunks are queued untouched (no copies on the relay path);
// readExact assembles only the bytes it returns.

export class ByteReader {
  private readonly reader: ReadableStreamDefaultReader<Uint8Array>;
  private parts: Uint8Array[] = [];
  private headOff = 0; // consumed bytes inside parts[0]
  private buffered = 0; // total unconsumed bytes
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

  /** Next chunk for relaying: buffered leftovers first, else one raw read. */
  async readChunk(): Promise<Uint8Array | null> {
    if (this.buffered > 0) {
      if (this.parts.length === 1 && this.headOff === 0) {
        const c = this.parts[0];
        this.parts.length = 0;
        this.buffered = 0;
        return c;
      }
      const out = new Uint8Array(this.buffered);
      let off = 0;
      for (let i = 0; i < this.parts.length; i++) {
        const part = i === 0 ? this.parts[i].subarray(this.headOff) : this.parts[i];
        out.set(part, off);
        off += part.length;
      }
      this.parts.length = 0;
      this.headOff = 0;
      this.buffered = 0;
      return out;
    }
    const { done, value } = await this.reader.read();
    if (done) { this.done = true; return null; }
    return value ?? new Uint8Array(0);
  }

  async readU16(): Promise<number> {
    const b = await this.readExact(2);
    return (b[0] << 8) | b[1];
  }

  async readHostPort(): Promise<{ host: string; port: number }> {
    const len = await this.readU16();
    if (len > MAX_HOST_LEN) throw new Error('host too long');
    const hb = await this.readExact(len);
    const port = await this.readU16();
    return { host: new TextDecoder().decode(hb), port };
  }

  cancel(): Promise<void> {
    return this.reader.cancel().catch(() => {});
  }
}

// --- framing helpers ----------------------------------------------------------

function u16be(n: number): Uint8Array {
  return Uint8Array.of((n >> 8) & 0xff, n & 0xff);
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

async function writeAll(writer: WritableStreamDefaultWriter<Uint8Array>, bytes: Uint8Array): Promise<void> {
  await writer.write(bytes);
}

/** [type][id?][status][u16 msgLen][msg?] — msg truncated to 512 bytes. */
function statusFrame(type: number, id: number | null, ok: boolean, msg: string): Uint8Array {
  const msgBytes = new TextEncoder().encode(ok ? '' : (msg || '').slice(0, 512));
  const head = id === null
    ? Uint8Array.of(type, ok ? STATUS_OK : STATUS_ERR)
    : Uint8Array.of(type, id, ok ? STATUS_OK : STATUS_ERR);
  return concat(head, u16be(msgBytes.length), msgBytes);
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
    const timeoutMs = cfg.dialTimeoutMs || 10000;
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

function authOK(got: string, want: string): boolean {
  if (!want) return true;
  if (got.length !== want.length) return false;
  let diff = 0;
  for (let i = 0; i < got.length; i++) diff |= got.charCodeAt(i) ^ want.charCodeAt(i);
  return diff === 0;
}

function incomingStreamsOf(session: WtSession): ReadableStream<WtStream> {
  const inc: unknown = session.incomingBidirectionalStreams;
  if (inc && typeof (inc as ReadableStream<WtStream>).getReader === 'function') {
    return inc as ReadableStream<WtStream>;
  }
  throw new Error('session has no incomingBidirectionalStreams (ReadableStream)');
}

// --- main session handler -------------------------------------------------------

export async function handleWtSession(session: WtSession, cfg: WtConfig = {}): Promise<void> {
  const config: ResolvedConfig = { token: '', denyPrivate: false, dialTimeoutMs: 10000, ...cfg };
  const assocs = new Map<number, UdpSocket>(); // assocId -> UDP socket
  let closed = false;
  const sessionClosed: Promise<void> = Promise.resolve(session.closed)
    .then(() => { closed = true; })
    .catch(() => { closed = true; })
    .then(() => {});

  const closeSession = (code: number, reason: string): void => {
    try { session.close({ code, reason }); } catch { /* ignore */ }
  };
  const cleanupAssocs = (): void => {
    for (const s of assocs.values()) { try { s.close(); } catch { /* ignore */ } }
    assocs.clear();
  };

  let streamsReader: ReadableStreamDefaultReader<WtStream> | undefined;
  let ctrlReader: ByteReader | undefined;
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

    const controlLoop = (async (): Promise<void> => {
      try {
        for (;;) {
          if (closed) break;
          const t = await ctrlReader!.readExact(1);
          if (t[0] === FRAME.ASSOCIATE) {
            const id = (await ctrlReader!.readExact(1))[0];
            const { host, port } = await ctrlReader!.readHostPort();
            let sock: UdpSocket;
            try {
              sock = await dialUDP(host, port, config);
            } catch (e) {
              await writeAll(ctrlWriter, statusFrame(FRAME.ASSOCIATE, id, false, (e as Error).message || 'dial failed'));
              continue;
            }
            const old = assocs.get(id);
            if (old) { try { old.close(); } catch { /* ignore */ } }
            assocs.set(id, sock);
            sock.on('message', (msg) => {
              session.sendDatagram(concat(Uint8Array.of(id), msg)).catch(() => {});
            });
            sock.on('error', () => { if (assocs.get(id) === sock) assocs.delete(id); });
            await writeAll(ctrlWriter, statusFrame(FRAME.ASSOCIATE, id, true, ''));
          } else if (t[0] === FRAME.RELEASE) {
            const id = (await ctrlReader!.readExact(1))[0];
            const s = assocs.get(id);
            if (s) { assocs.delete(id); try { s.close(); } catch { /* ignore */ } }
          } else {
            break;
          }
        }
      } catch { /* stream ended */ }
      closeSession(1, 'control stream ended');
    })();

    const datagramLoop = (async (): Promise<void> => {
      try {
        for await (const dg of session.incomingDatagrams()) {
          if (!dg || dg.length < 1) continue;
          const sock = assocs.get(dg[0]);
          if (sock) { try { sock.send(dg.subarray(1)); } catch { /* ignore */ } }
        }
      } catch { /* session ended */ }
    })();

    const acceptLoop = (async (): Promise<void> => {
      try {
        for (;;) {
          const { done, value } = await streamsReader!.read();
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

async function handleTCPStream(stream: WtStream, cfg: ResolvedConfig, sessionClosed: Promise<void>): Promise<void> {
  const reader = new ByteReader(stream.readable);
  const writer = stream.writable.getWriter();
  let socket: Socket | null = null;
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

  // Relay both directions with chunk passthrough: bytes move reader → socket
  // and socket → writer with no copies of their own (backpressure via the
  // awaited write / drain wait). FIN on one side half-closes the peer
  // (socket.end() / writer.close()) instead of truncating the other way.
  const clientToTarget = (async (): Promise<void> => {
    try {
      for (;;) {
        const chunk = await reader.readChunk();
        if (chunk === null) break;
        if (chunk.length && !socket!.write(chunk)) {
          await new Promise<void>((r) => socket!.once('drain', () => r()));
        }
      }
    } catch { /* ignore */ }
    try { socket!.end(); } catch { /* ignore */ } // half-close: FIN to target
  })();

  const targetToClient = (async (): Promise<void> => {
    try {
      for await (const chunk of socket!) {
        await writer.write(chunk);
      }
    } catch { /* ignore */ }
    try { await writer.close(); } catch { /* ignore */ }
  })();

  const both = Promise.allSettled([clientToTarget, targetToClient]);
  await Promise.race([
    both,
    sessionClosed.then(() => {
      try { socket?.destroy(); } catch { /* ignore */ }
      reader.cancel().catch(() => {});
      try { writer.abort?.().catch(() => {}); } catch { /* ignore */ }
    }),
  ]);
  await both;
}
