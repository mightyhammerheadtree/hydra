// Session protocol tests with in-memory mock transports — no native
// addon, no real WebTransport session required.
// Run: npm test   (node --test wtws/test/session.test.ts)
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import dgram from 'node:dgram';
import { handleWtSession, FRAME, type WtSession, type WtStream } from '../session.ts';

const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

// --- mock transport: in-memory pipe pairs behave like web streams -----------

interface PipePair {
  readable: ReadableStream<Uint8Array>;
  writable: WritableStream<Uint8Array>;
  feed(bytes: Uint8Array): void;
  writtenBytes(): Uint8Array;
  /** End the readable side (pending/future reads resolve done). */
  finish(): void;
}

function makePipePair(): PipePair {
  let controller!: ReadableStreamDefaultController<Uint8Array>;
  const readable = new ReadableStream<Uint8Array>({
    start(c) { controller = c; },
  });
  const writableChunks: Uint8Array[] = [];
  const writable = new WritableStream<Uint8Array>({
    write(chunk) { writableChunks.push(chunk); },
    close() {},
    abort() {},
  });
  return {
    readable,
    writable,
    finish() { try { controller.close(); } catch { /* closed */ } },
    feed(bytes) { try { controller.enqueue(new Uint8Array(bytes)); } catch { /* closed */ } },
    writtenBytes() {
      const total = writableChunks.reduce((a, c) => a + c.length, 0);
      const out = new Uint8Array(total);
      let off = 0;
      for (const c of writableChunks) { out.set(c, off); off += c.length; }
      return out;
    },
  };
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

function hostPortBytes(host: string, port: number): Uint8Array {
  const hb = new TextEncoder().encode(host);
  return concat(Uint8Array.of(hb.length >> 8, hb.length & 255), hb, Uint8Array.of(port >> 8, port & 255));
}

async function readFromWritten(pair: PipePair, n: number, timeoutMs = 3000): Promise<Uint8Array> {
  const deadline = Date.now() + timeoutMs;
  while (pair.writtenBytes().length < n) {
    if (Date.now() > deadline) throw new Error(`timeout waiting for ${n} bytes, got ${pair.writtenBytes().length}`);
    await sleep(5);
  }
  return pair.writtenBytes().subarray(0, n);
}

/** Read a [type][status][u16 len][msg] reply starting at offset. */
async function readReply(pair: PipePair, offset: number): Promise<{ type: number; status: number; msg: string }> {
  const head = await readFromWritten(pair, offset + 4);
  const len = (head[offset + 2] << 8) | head[offset + 3];
  const full = await readFromWritten(pair, offset + 4 + len);
  return {
    type: full[offset],
    status: full[offset + 1],
    msg: new TextDecoder().decode(full.subarray(offset + 4 + 0, offset + 4 + len)),
  };
}

class AsyncIterableStream<T> {
  private items: T[] = [];
  private waiters: Array<(r: IteratorResult<T>) => void> = [];
  private finished = false;
  [Symbol.asyncIterator](): AsyncIterator<T> {
    const self = this;
    return {
      async next(): Promise<IteratorResult<T>> {
        if (self.items.length) return { done: false, value: self.items.shift()! };
        if (self.finished) return { done: true, value: undefined };
        return new Promise((res) => self.waiters.push(res));
      },
    };
  }
  push(v: T): void {
    if (this.waiters.length) { const r = this.waiters.shift()!; r({ done: false, value: v }); }
    else this.items.push(v);
  }
  finish(): void {
    this.finished = true;
    for (const r of this.waiters.splice(0)) r({ done: true, value: undefined });
  }
}

interface MockSession {
  session: WtSession;
  streamCtrl: ReadableStreamDefaultController<WtStream>;
  dgStream: AsyncIterableStream<Uint8Array>;
  sent: Uint8Array[];
  closeInfo: { code?: number; reason?: string } | null;
  /** Create a tracked pipe pair (finished by finish()). */
  pipe(): PipePair;
  /** End every stream + resolve session.closed so handleWtSession cleans up. */
  finish(): void;
}

function makeMockSession(): MockSession {
  let streamCtrl!: ReadableStreamDefaultController<WtStream>;
  const incoming = new ReadableStream<WtStream>({ start(c) { streamCtrl = c; } });
  const dgStream = new AsyncIterableStream<Uint8Array>();
  const pipes: PipePair[] = [];
  let resolveClosed!: () => void;
  const closedPromise = new Promise<void>((res) => { resolveClosed = res; });
  const mock: MockSession = {
    streamCtrl,
    dgStream,
    sent: [],
    closeInfo: null,
    pipe() {
      const p = makePipePair();
      pipes.push(p);
      return p;
    },
    finish() {
      for (const p of pipes) p.finish();
      try { streamCtrl.close(); } catch { /* closed */ }
      dgStream.finish();
      resolveClosed();
    },
    session: null as unknown as WtSession,
  };
  mock.session = {
    incomingBidirectionalStreams: incoming,
    incomingDatagrams: () => dgStream,
    sendDatagram: async (b: Uint8Array) => { mock.sent.push(b); },
    close(info?: { code?: number; reason?: string }) {
      mock.closeInfo = info ?? {};
      resolveClosed();
    },
    closed: closedPromise,
  };
  return mock;
}

async function connectCtrl(mock: MockSession, token: string): Promise<PipePair> {
  const ctrl = mock.pipe();
  mock.streamCtrl.enqueue({ readable: ctrl.readable, writable: ctrl.writable });
  const tok = new TextEncoder().encode(token);
  ctrl.feed(concat(Uint8Array.of(FRAME.HELLO), Uint8Array.of(0, tok.length), tok));
  return ctrl;
}

// --- targets -------------------------------------------------------------------

let echoPort: number;
let udpPort: number;
const echoServer = net.createServer((s) => s.pipe(s));
const udpSrv = dgram.createSocket('udp4');

before(async () => {
  await new Promise<void>((r) => echoServer.listen(0, '127.0.0.1', () => r()));
  echoPort = (echoServer.address() as net.AddressInfo).port;
  udpSrv.on('message', (msg, rinfo) => udpSrv.send(msg, rinfo.port, rinfo.address));
  await new Promise<void>((r) => udpSrv.bind(0, '127.0.0.1', () => r()));
  udpPort = (udpSrv.address() as net.AddressInfo).port;
});

after(() => {
  echoServer.close();
  udpSrv.close();
});

// --- tests ---------------------------------------------------------------------

test('HELLO auth, TCP CONNECT + relay, refused dial', async () => {
  const mock = makeMockSession();
  const handling = handleWtSession(mock.session, { token: 'sekrit' });
  const ctrl = await connectCtrl(mock, 'sekrit');

  const reply = await readReply(ctrl, 0);
  assert.equal(reply.type, FRAME.HELLO);
  assert.equal(reply.status, 0);

  // TCP stream to the echo server
  const tcp = mock.pipe();
  mock.streamCtrl.enqueue({ readable: tcp.readable, writable: tcp.writable });
  tcp.feed(concat(Uint8Array.of(FRAME.CONNECT), hostPortBytes('127.0.0.1', echoPort)));
  const st = await readFromWritten(tcp, 1);
  assert.equal(st[0], 0, 'CONNECT status ok');
  tcp.feed(new TextEncoder().encode('hello-wtws'));
  const echoed = await readFromWritten(tcp, 1 + 10);
  assert.equal(new TextDecoder().decode(echoed.subarray(1)), 'hello-wtws');

  // Connect refused → status 1
  const bad = mock.pipe();
  mock.streamCtrl.enqueue({ readable: bad.readable, writable: bad.writable });
  bad.feed(concat(Uint8Array.of(FRAME.CONNECT), hostPortBytes('127.0.0.1', 1)));
  const st2 = await readFromWritten(bad, 1);
  assert.equal(st2[0], 1, 'refused status=1');

  mock.finish();
  await handling;
});

test('UDP ASSOCIATE + datagram relay', async () => {
  const mock = makeMockSession();
  const handling = handleWtSession(mock.session, { token: '' });
  const ctrl = await connectCtrl(mock, '');

  const reply = await readReply(ctrl, 0);
  assert.equal(reply.status, 0);

  ctrl.feed(concat(Uint8Array.of(FRAME.ASSOCIATE, 7), hostPortBytes('127.0.0.1', udpPort)));
  const aHead = await readFromWritten(ctrl, 4 + 5);
  assert.equal(aHead[4], FRAME.ASSOCIATE);
  assert.equal(aHead[5], 7);
  assert.equal(aHead[6], 0, 'ASSOC_REPLY ok');

  mock.dgStream.push(concat(Uint8Array.of(7), new TextEncoder().encode('ping-udp')));
  const deadline = Date.now() + 3000;
  let gotDg: Uint8Array | undefined;
  while (!gotDg && Date.now() < deadline) {
    gotDg = mock.sent.find((b) => b[0] === 7);
    if (!gotDg) await sleep(10);
  }
  assert.ok(gotDg, 'datagram relayed to session');
  assert.equal(new TextDecoder().decode(gotDg!.subarray(1)), 'ping-udp');

  mock.finish();
  await handling;
});

test('bad token rejected in-band', async () => {
  const mock = makeMockSession();
  const handling = handleWtSession(mock.session, { token: 'right' });
  const ctrl = await connectCtrl(mock, 'wrong');

  const reply = await readReply(ctrl, 0);
  assert.equal(reply.type, FRAME.HELLO);
  assert.equal(reply.status, 1);
  assert.equal(reply.msg, 'bad token');

  mock.finish();
  await handling;
});
