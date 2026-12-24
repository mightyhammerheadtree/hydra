// wtwisp session tests — spec-level WISP v2 packets over in-memory
// Web Streams (no native addon, no network beyond loopback echo servers).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import dgram from 'node:dgram';
import {
  generateKeyPairSync,
  createHash,
  sign as cryptoSign,
  type KeyObject,
} from 'node:crypto';
import {
  handleWispStream,
  encodePacket,
  encodeRecord,
  decodePacket,
  buildInfoPayload,
  parseExtensions,
  PACKET,
  CLOSE_REASON,
  type WispConfig,
  type WispPacket,
} from '../session.ts';

// --- in-memory duplex Web Stream pair -------------------------------------
// Endpoint a writes → endpoint b reads, and vice versa. close() ends both
// directions (like dropping the transport).

interface Endpoint {
  readable: ReadableStream<Uint8Array>;
  writable: WritableStream<Uint8Array>;
}

function streamPair(): { a: Endpoint; b: Endpoint; close: () => void } {
  const mk = (): { readable: ReadableStream<Uint8Array>; writable: WritableStream<Uint8Array>; end: () => void } => {
    let controller: ReadableStreamDefaultController<Uint8Array> | null = null;
    const readable = new ReadableStream<Uint8Array>({ start(c) { controller = c; } });
    const writable = new WritableStream<Uint8Array>({
      write(chunk) { try { controller?.enqueue(chunk); } catch { /* ended */ } },
      close() { try { controller?.close(); } catch { /* ignore */ } },
      abort() { try { controller?.error(new Error('aborted')); } catch { /* ignore */ } },
    });
    return { readable, writable, end: () => { try { controller?.close(); } catch { /* ignore */ } } };
  };
  const a2b = mk();
  const b2a = mk();
  return {
    a: { readable: b2a.readable, writable: a2b.writable },
    b: { readable: a2b.readable, writable: b2a.writable },
    close: () => { a2b.end(); b2a.end(); },
  };
}

const withTimeout = <T>(p: Promise<T>, ms: number, label: string): Promise<T> =>
  Promise.race([
    p,
    new Promise<T>((_, reject) => setTimeout(() => reject(new Error(`timeout waiting for ${label}`)), ms)),
  ]);

/** Minimal spec client: record framing + FIFO packet queue. */
class TestClient {
  private writer: WritableStreamDefaultWriter<Uint8Array>;
  private incoming: WispPacket[] = [];
  seen: WispPacket[] = [];
  private waiters: Array<(p: WispPacket) => void> = [];
  private buf = new Uint8Array(0);
  done: Promise<void>;

  constructor(readable: ReadableStream<Uint8Array>, writable: WritableStream<Uint8Array>) {
    this.writer = writable.getWriter();
    this.done = this._loop(readable);
  }

  private async _loop(readable: ReadableStream<Uint8Array>): Promise<void> {
    const reader = readable.getReader();
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        const merged = new Uint8Array(this.buf.length + value.length);
        merged.set(this.buf, 0);
        merged.set(value, this.buf.length);
        this.buf = merged;
        for (;;) {
          if (this.buf.length < 4) break;
          const len = new DataView(this.buf.buffer, this.buf.byteOffset, this.buf.byteLength).getUint32(0, false);
          if (this.buf.length < 4 + len) break;
          const raw = this.buf.subarray(4, 4 + len);
          this.buf = this.buf.subarray(4 + len);
          const pkt = decodePacket(raw);
          this.seen.push(pkt);
          const w = this.waiters.shift();
          if (w) w(pkt);
          else this.incoming.push(pkt);
        }
      }
    } catch { /* stream errored: treat as ended */ }
  }

  send(type: number, streamID: number, payload: Uint8Array = new Uint8Array(0)): void {
    void this.writer.write(encodeRecord(type, streamID, payload)).catch(() => {});
  }

  next(label = 'packet', ms = 3000): Promise<WispPacket> {
    const head = this.incoming.shift();
    const p = head ? Promise.resolve(head) : new Promise<WispPacket>((res) => this.waiters.push(res));
    return withTimeout(p, ms, label);
  }

  async expectInfo(): Promise<Map<number, Uint8Array>> {
    const pkt = await this.next('INFO');
    assert.equal(pkt.type, PACKET.INFO, 'first packet must be INFO');
    assert.equal(pkt.streamID, 0);
    assert.equal(pkt.payload[0], 2, 'major version 2');
    assert.equal(pkt.payload[1], 1, 'minor version 1');
    return parseExtensions(pkt.payload.subarray(2));
  }

  sendInfo(extensions: Array<readonly [number, Uint8Array]> = []): void {
    this.send(PACKET.INFO, 0, buildInfoPayload(2, 1, extensions));
  }

  async expectContinue0(): Promise<number> {
    const pkt = await this.next('CONTINUE(0)');
    assert.equal(pkt.type, PACKET.CONTINUE);
    assert.equal(pkt.streamID, 0);
    return new DataView(pkt.payload.buffer, pkt.payload.byteOffset, pkt.payload.byteLength).getUint32(0, true);
  }

  connectPayload(streamType: number, host: string, port: number): Uint8Array {
    const hostBytes = new TextEncoder().encode(host);
    const out = new Uint8Array(3 + hostBytes.length);
    out[0] = streamType;
    out[1] = port & 0xff;
    out[2] = (port >> 8) & 0xff;
    out.set(hostBytes, 3);
    return out;
  }
}

const u32le = (n: number): Uint8Array => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, true);
  return b;
};
const readU32le = (buf: Uint8Array): number =>
  new DataView(buf.buffer, buf.byteOffset, buf.byteLength).getUint32(0, true);

// --- loopback echo servers ---------------------------------------------------

function startTcpEcho(): Promise<{ port: number; close: () => void }> {
  return new Promise((resolve) => {
    const server = net.createServer((s) => s.on('data', (d) => s.write(d)));
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address() as net.AddressInfo;
      resolve({ port: addr.port, close: () => server.close() });
    });
  });
}

function startUdpEcho(): Promise<{ port: number; close: () => void }> {
  return new Promise((resolve) => {
    const sock = dgram.createSocket('udp4');
    sock.on('message', (msg, rinfo) => sock.send(msg, rinfo.port, rinfo.address));
    sock.bind(0, '127.0.0.1', () => {
      resolve({ port: (sock.address() as { port: number }).port, close: () => sock.close() });
    });
  });
}

const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

// --- tests -------------------------------------------------------------------

test('packet codec round-trips spec layout', () => {
  const payload = new TextEncoder().encode('hello');
  const pkt = decodePacket(encodePacket(PACKET.DATA, 0x01020304, payload));
  assert.equal(pkt.type, PACKET.DATA);
  assert.equal(pkt.streamID, 0x01020304);
  assert.deepEqual(pkt.payload, payload);

  // Record envelope: u32BE length covers exactly one packet.
  const rec = encodeRecord(PACKET.CONNECT, 7, Uint8Array.of(1, 443 & 0xff, 443 >> 8));
  const len = new DataView(rec.buffer).getUint32(0, false);
  assert.equal(len, rec.length - 4);
  const decoded = decodePacket(rec.subarray(4));
  assert.equal(decoded.streamID, 7);
  assert.equal(decoded.payload[1] | (decoded.payload[2] << 8), 443);

  // INFO build/parse round-trip.
  const info = buildInfoPayload(2, 1, [[0x01, new Uint8Array(0)], [0x04, new TextEncoder().encode('hi')]]);
  assert.equal(info[0], 2);
  assert.equal(info[1], 1);
  const exts = parseExtensions(info.subarray(2));
  assert.ok(exts.has(0x01));
  assert.equal(new TextDecoder().decode(exts.get(0x04)!), 'hi');
});

test('INFO handshake, TCP echo, open confirmation, clean teardown', async () => {
  const echo = await startTcpEcho();
  const pair = streamPair();
  const client = new TestClient(pair.a.readable, pair.a.writable);
  const handler = handleWispStream(pair.b.readable, pair.b.writable, {});
  try {
    const exts = await client.expectInfo();
    assert.ok(exts.has(0x01), 'server advertises UDP extension');
    assert.ok(exts.has(0x05), 'server advertises stream-open confirmation');

    client.sendInfo([[0x01, new Uint8Array(0)], [0x05, new Uint8Array(0)]]);
    const initial = await client.expectContinue0();
    assert.equal(initial, 32, 'default initial buffer');

    client.send(PACKET.CONNECT, 1, client.connectPayload(0x01, '127.0.0.1', echo.port));
    const confirm = await client.next('open confirmation CONTINUE');
    assert.equal(confirm.type, PACKET.CONTINUE);
    assert.equal(confirm.streamID, 1);
    assert.equal(readU32le(confirm.payload), 32);

    client.send(PACKET.DATA, 1, new TextEncoder().encode('hello wisp'));
    const data = await client.next('echo DATA');
    assert.equal(data.type, PACKET.DATA);
    assert.equal(data.streamID, 1);
    assert.equal(new TextDecoder().decode(data.payload), 'hello wisp');

    client.send(PACKET.CLOSE, 1, Uint8Array.of(CLOSE_REASON.VOLUNTARY));
    client.send(PACKET.CLOSE, 0, Uint8Array.of(CLOSE_REASON.VOLUNTARY));
  } finally {
    pair.close();
    echo.close();
  }
  await withTimeout(handler, 3000, 'handler teardown');
});

test('v1 fallback: CONNECT first gets CONTINUE(0) and works', async () => {
  const echo = await startTcpEcho();
  const pair = streamPair();
  const client = new TestClient(pair.a.readable, pair.a.writable);
  const handler = handleWispStream(pair.b.readable, pair.b.writable, {});
  try {
    // No INFO: a v1 client opens with CONNECT. The server's INFO packet
    // (sent first, per v2 handshake) is unknown to v1 clients and ignored.
    client.send(PACKET.CONNECT, 1, client.connectPayload(0x01, '127.0.0.1', echo.port));
    client.send(PACKET.DATA, 1, new TextEncoder().encode('v1hello'));
    const ignored = await client.next('server INFO (ignored by v1 client)');
    assert.equal(ignored.type, PACKET.INFO);
    const accept = await client.next('CONTINUE(0) v1 accept');
    assert.equal(accept.type, PACKET.CONTINUE);
    assert.equal(accept.streamID, 0);
    // First stream packet must be the echo (no open-confirmation in v1 mode).
    const data = await client.next('echo DATA');
    assert.equal(data.type, PACKET.DATA, 'expected DATA echo, got type ' + data.type);
    assert.equal(new TextDecoder().decode(data.payload), 'v1hello');
  } finally {
    pair.close();
    echo.close();
  }
  await withTimeout(handler, 3000, 'handler teardown');
});

test('UDP stream echoes datagrams', async () => {
  const echo = await startUdpEcho();
  const pair = streamPair();
  const client = new TestClient(pair.a.readable, pair.a.writable);
  const handler = handleWispStream(pair.b.readable, pair.b.writable, {});
  try {
    await client.expectInfo();
    client.sendInfo([[0x01, new Uint8Array(0)]]);
    await client.expectContinue0();
    client.send(PACKET.CONNECT, 1, client.connectPayload(0x02, '127.0.0.1', echo.port));
    const payload = Uint8Array.from([0xde, 0xad, 0xbe, 0xef, 0x01]);
    client.send(PACKET.DATA, 1, payload);
    const data = await client.next('udp echo DATA');
    assert.equal(data.type, PACKET.DATA);
    assert.equal(data.streamID, 1);
    assert.deepEqual(data.payload, payload);
  } finally {
    pair.close();
    echo.close();
  }
  await withTimeout(handler, 3000, 'handler teardown');
});

test('invalid CONNECT (port 0) → CLOSE 0x41; refused → CLOSE 0x44', async () => {
  const pair = streamPair();
  const client = new TestClient(pair.a.readable, pair.a.writable);
  const handler = handleWispStream(pair.b.readable, pair.b.writable, {});
  try {
    await client.expectInfo();
    client.sendInfo([]);
    await client.expectContinue0();

    client.send(PACKET.CONNECT, 1, client.connectPayload(0x01, '127.0.0.1', 0));
    const bad = await client.next('CLOSE for port 0');
    assert.equal(bad.type, PACKET.CLOSE);
    assert.equal(bad.streamID, 1);
    assert.equal(bad.payload[0], CLOSE_REASON.INVALID_STREAM_INFO);

    // Nothing listens on 127.0.0.1:1 in the test environment.
    client.send(PACKET.CONNECT, 3, client.connectPayload(0x01, '127.0.0.1', 1));
    const refused = await client.next('CLOSE for refused');
    assert.equal(refused.type, PACKET.CLOSE);
    assert.equal(refused.streamID, 3);
    assert.equal(refused.payload[0], CLOSE_REASON.CONNECTION_REFUSED);
  } finally {
    pair.close();
  }
  await withTimeout(handler, 3000, 'handler teardown');
});

test('denyPrivate refuses loopback with CLOSE 0x48', async () => {
  const echo = await startTcpEcho();
  const pair = streamPair();
  const client = new TestClient(pair.a.readable, pair.a.writable);
  const handler = handleWispStream(pair.b.readable, pair.b.writable, { denyPrivate: true });
  try {
    await client.expectInfo();
    client.sendInfo([]);
    await client.expectContinue0();
    client.send(PACKET.CONNECT, 1, client.connectPayload(0x01, '127.0.0.1', echo.port));
    const pkt = await client.next('CLOSE blocked');
    assert.equal(pkt.type, PACKET.CLOSE);
    assert.equal(pkt.payload[0], CLOSE_REASON.BLOCKED_BY_POLICY);
  } finally {
    pair.close();
    echo.close();
  }
  await withTimeout(handler, 3000, 'handler teardown');
});

test('password auth extension: wrong → 0xc0, missing → 0xc2, correct → CONTINUE(0)', async () => {
  const cfg: WispConfig = { passwordAuth: { username: 'wtwisp', password: 's3cret', required: true } };

  const run = async (clientExts: Array<readonly [number, Uint8Array]>): Promise<WispPacket> => {
    const pair = streamPair();
    const client = new TestClient(pair.a.readable, pair.a.writable);
    const handler = handleWispStream(pair.b.readable, pair.b.writable, cfg);
    handler.catch(() => {});
    let verdict: WispPacket | null = null;
    try {
      const exts = await client.expectInfo();
      assert.ok(exts.has(0x02), 'server advertises password auth');
      assert.equal(exts.get(0x02)![0], 1, 'auth required');
      client.sendInfo(clientExts);
      verdict = await client.next('handshake verdict');
    } finally {
      pair.close();
    }
    return verdict!;
  };

  const creds = (user: string, pass: string): Array<readonly [number, Uint8Array]> => {
    const u = new TextEncoder().encode(user);
    const p = new TextEncoder().encode(pass);
    const payload = new Uint8Array(1 + u.length + p.length);
    payload[0] = u.length;
    payload.set(u, 1);
    payload.set(p, 1 + u.length);
    return [[0x02, payload]];
  };

  const wrong = await run(creds('wtwisp', 'nope'));
  assert.equal(wrong.type, PACKET.CLOSE);
  assert.equal(wrong.streamID, 0);
  assert.equal(wrong.payload[0], CLOSE_REASON.AUTH_FAILED_PASSWORD);

  const missing = await run([]);
  assert.equal(missing.type, PACKET.CLOSE);
  assert.equal(missing.payload[0], CLOSE_REASON.AUTH_REQUIRED);

  const ok = await run(creds('wtwisp', 's3cret'));
  assert.equal(ok.type, PACKET.CONTINUE);
  assert.equal(ok.streamID, 0);
});

function rawEd25519Pub(keyObject: KeyObject): Buffer {
  const der = keyObject.export({ format: 'der', type: 'spki' }) as Buffer;
  return der.subarray(der.length - 32);
}

test('pubkey auth extension (Ed25519): valid signature accepted, forged rejected 0xc1', async () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const rawPub: Buffer = rawEd25519Pub(publicKey);
  const cfg: WispConfig = { pubkeyAuth: { keys: [rawPub], required: true } };

  const attempt = async (signer: KeyObject, signerPub: Buffer): Promise<WispPacket> => {
    const pair = streamPair();
    const client = new TestClient(pair.a.readable, pair.a.writable);
    const handler = handleWispStream(pair.b.readable, pair.b.writable, cfg);
    handler.catch(() => {});
    let verdict: WispPacket | null = null;
    try {
      const exts = await client.expectInfo();
      const serverPayload = exts.get(0x03)!;
      assert.equal(serverPayload[0], 1, 'required');
      assert.equal(serverPayload[1] & 0x01, 1, 'Ed25519 advertised');
      const challenge = serverPayload.subarray(2);
      const signature = cryptoSign(null, challenge, signer);
      const user = new TextEncoder().encode('alice');
      const hash = createHash('sha256').update(signerPub).digest();
      const payload = new Uint8Array(1 + user.length + 1 + 32 + signature.length);
      payload[0] = user.length;
      payload.set(user, 1);
      payload[1 + user.length] = 0x01;
      payload.set(hash, 1 + user.length + 1);
      payload.set(signature, 1 + user.length + 1 + 32);
      client.sendInfo([[0x03, payload]]);
      verdict = await client.next('pubkey verdict');
    } finally {
      pair.close();
    }
    return verdict!;
  };

  const ok = await attempt(privateKey, rawPub);
  assert.equal(ok.type, PACKET.CONTINUE);
  assert.equal(ok.streamID, 0);

  // Different signer keypair entirely (its hash won't match allowlist).
  const other = generateKeyPairSync('ed25519');
  const forged = await attempt(other.privateKey, rawEd25519Pub(other.publicKey));
  assert.equal(forged.type, PACKET.CLOSE);
  assert.equal(forged.payload[0], CLOSE_REASON.AUTH_FAILED_SIGNATURE);
});

test('flow control: server stops at granted credits until CONTINUE', async () => {
  const payloadSize = 100 * 1024;
  const bulk = await new Promise<{ port: number; close: () => void }>((resolve) => {
    const server = net.createServer((s) => {
      s.write(Buffer.alloc(payloadSize, 0x61));
    });
    server.listen(0, '127.0.0.1', () => {
      resolve({
        port: (server.address() as net.AddressInfo).port,
        close: () => server.close(),
      });
    });
  });

  const pair = streamPair();
  const client = new TestClient(pair.a.readable, pair.a.writable);
  const handler = handleWispStream(pair.b.readable, pair.b.writable, { bufferSize: 2 });
  try {
    await client.expectInfo();
    client.sendInfo([]); // no open-confirmation: first CONTINUEs are pure credit
    await client.expectContinue0();

    client.send(PACKET.CONNECT, 1, client.connectPayload(0x01, '127.0.0.1', bulk.port));
    // Server's initial per-stream credit is bufferSize=2 packets. It may
    // send at most 2 DATA packets before we grant more.
    let received = 0;
    const first = await client.next('DATA #1');
    assert.equal(first.type, PACKET.DATA);
    received += first.payload.length;
    const second = await client.next('DATA #2');
    assert.equal(second.type, PACKET.DATA);
    received += second.payload.length;

    // No third packet may arrive until we send CONTINUE (spec flow control).
    const seenMark = client.seen.length;
    await sleep(200);
    assert.equal(client.seen.length, seenMark, 'server sent DATA beyond granted credit');

    client.send(PACKET.CONTINUE, 1, u32le(64));
    while (received < payloadSize) {
      const pkt = await client.next('bulk DATA', 5000);
      assert.equal(pkt.type, PACKET.DATA);
      received += pkt.payload.length;
    }
    assert.equal(received, payloadSize);
  } finally {
    pair.close();
    bulk.close();
  }
  await withTimeout(handler, 3000, 'handler teardown');
});
