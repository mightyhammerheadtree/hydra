// Self-contained smoke test for wtws/session.mjs using in-memory mock
// transports. No native addon, no real WebTransport session required.
// Run: node wtws/session_smoke.mjs   (exits non-zero on failure)
import net from 'node:net';
import { handleWtSession, ByteReader, FRAME } from './session.mjs';

function assert(cond, msg) {
  if (!cond) { console.error('FAIL:', msg); process.exit(1); }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// --- mock transport: in-memory pipe pairs behave like web streams --------------
function makePipePair() {
  let controller;
  const readable = new ReadableStream({
    start(c) { controller = c; },
  });
  const writableChunks = [];
  let writableCtrl;
  const writable = new WritableStream({
    start(c) { writableCtrl = c; },
    write(chunk) { writableChunks.push(chunk); },
    close() {},
    abort() {},
  });
  return {
    readable,
    writable,
    feed(bytes) { try { controller.enqueue(new Uint8Array(bytes)); } catch { /* closed */ } },
    feedClose() { try { controller.close(); } catch { /* closed */ } },
    written: writableChunks,
    writtenBytes() {
      const total = writableChunks.reduce((a, c) => a + c.length, 0);
      const out = new Uint8Array(total);
      let off = 0;
      for (const c of writableChunks) { out.set(c, off); off += c.length; }
      return out;
    },
  };
}

function concat(...parts) {
  const total = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}
function hostPortBytes(host, port) {
  const hb = new TextEncoder().encode(host);
  return concat(Uint8Array.of(hb.length >> 8, hb.length & 255), hb, Uint8Array.of(port >> 8, port & 255));
}
async function readFromWritten(pair, n, timeoutMs = 3000) {
  const deadline = Date.now() + timeoutMs;
  while (pair.writtenBytes().length < n) {
    if (Date.now() > deadline) throw new Error(`timeout waiting for ${n} bytes, got ${pair.writtenBytes().length}`);
    await sleep(5);
  }
  return pair.writtenBytes().subarray(0, n);
}
async function readReply(pair, offset) {
  // [type][status][u16 len][msg]
  const head = await readFromWritten(pair, offset + 4);
  const len = (head[offset + 2] << 8) | head[offset + 3];
  const full = await readFromWritten(pair, offset + 4 + len);
  return { type: full[offset], status: full[offset + 1], msg: new TextDecoder().decode(full.subarray(offset + 4)) };
}

async function main() {
  // echo TCP target
  const echo = net.createServer((s) => s.pipe(s));
  await new Promise((r) => echo.listen(0, '127.0.0.1', r));
  const echoPort = echo.address().port;

  class AsyncIterableStream {
    constructor() { this.items = []; this.waiters = []; this.finished = false; }
    [Symbol.asyncIterator]() {
      const self = this;
      return {
        async next() {
          if (self.items.length) return { done: false, value: self.items.shift() };
          if (self.finished) return { done: true };
          return new Promise((res) => self.waiters.push(res));
        },
      };
    }
    push(v) {
      if (this.waiters.length) { const r = this.waiters.shift(); r({ done: false, value: v }); }
      else this.items.push(v);
    }
  }


  // mock session
  let streamCtrl;
  const incoming = new ReadableStream({ start(c) { streamCtrl = c; } });
  const datagrams = [];
  const dgStream = new AsyncIterableStream();
  const session = {
    incomingBidirectionalStreams: incoming,
    incomingDatagrams: () => dgStream,
    sendDatagram: async (b) => { session.sent.push(b); },
    sent: [],
    closed: new Promise(() => {}),
    close() {},
  };
  const handling = handleWtSession(session, { token: 'sekrit', denyPrivate: false });

  // control stream: HELLO ok
  const ctrl = makePipePair();
  streamCtrl.enqueue({ readable: ctrl.readable, writable: ctrl.writable });
  const tok = new TextEncoder().encode('sekrit');
  ctrl.feed(concat(Uint8Array.of(FRAME.HELLO), Uint8Array.of(0, tok.length), tok));
  const reply = await readReply(ctrl, 0);
  assert(reply.type === FRAME.HELLO && reply.status === 0, `HELLO_REPLY ok (got type=${reply.type} status=${reply.status})`);
  console.log('ok: HELLO auth');

  // TCP stream to echo server
  const tcp = makePipePair();
  streamCtrl.enqueue({ readable: tcp.readable, writable: tcp.writable });
  tcp.feed(concat(Uint8Array.of(FRAME.CONNECT), hostPortBytes('127.0.0.1', echoPort)));
  const st = await readFromWritten(tcp, 1);
  assert(st[0] === 0, `CONNECT status ok (got ${st[0]})`);
  tcp.feed(new TextEncoder().encode('hello-wtws'));
  const echoed = await readFromWritten(tcp, 1 + 10);
  assert(new TextDecoder().decode(echoed.subarray(1)) === 'hello-wtws', 'echo roundtrip');
  console.log('ok: TCP CONNECT + relay');

  // connect refused -> status 1
  const bad = makePipePair();
  streamCtrl.enqueue({ readable: bad.readable, writable: bad.writable });
  bad.feed(concat(Uint8Array.of(FRAME.CONNECT), hostPortBytes('127.0.0.1', 1)));
  const st2 = await readFromWritten(bad, 1);
  assert(st2[0] === 1, `refused status=1 (got ${st2[0]})`);
  console.log('ok: refused dial status');

  // UDP associate to echo server
  const udpEcho = net.createServer(() => {});
  // use dgram echo
  const dgram = await import('node:dgram');
  const udpSrv = dgram.createSocket('udp4');
  udpSrv.on('message', (msg, rinfo) => udpSrv.send(msg, rinfo.port, rinfo.address));
  await new Promise((r) => udpSrv.bind(0, '127.0.0.1', r));
  const udpPort = udpSrv.address().port;
  ctrl.feed(concat(Uint8Array.of(FRAME.ASSOCIATE, 7), hostPortBytes('127.0.0.1', udpPort)));
  const aHead = await readFromWritten(ctrl, 4 + 5);
  assert(aHead[4] === FRAME.ASSOCIATE && aHead[5] === 7 && aHead[6] === 0, `ASSOC_REPLY ok (got type=${aHead[4]} id=${aHead[5]} status=${aHead[6]})`);
  console.log('ok: ASSOCIATE');

  dgStream.push(concat(Uint8Array.of(7), new TextEncoder().encode('ping-udp')));
  const deadline = Date.now() + 3000;
  let gotDg = null;
  while (!gotDg && Date.now() < deadline) {
    gotDg = session.sent.find((b) => b[0] === 7);
    if (!gotDg) await sleep(10);
  }
  assert(gotDg && new TextDecoder().decode(gotDg.subarray(1)) === 'ping-udp', 'UDP datagram roundtrip');
  console.log('ok: UDP datagram relay');

  // bad token on a fresh session
  let ctrl2Ctrl;
  const incoming2 = new ReadableStream({ start(c) { ctrl2Ctrl = c; } });
  let closedReason = null;
  const session2 = {
    incomingBidirectionalStreams: incoming2,
    incomingDatagrams() { return new AsyncIterableStream(); },
    sendDatagram: async () => {},
    closed: new Promise(() => {}),
    close(o) { closedReason = o; },
  };
  const handling2 = handleWtSession(session2, { token: 'right' });
  const ctrl2 = makePipePair();
  ctrl2Ctrl.enqueue({ readable: ctrl2.readable, writable: ctrl2.writable });
  const badTok = new TextEncoder().encode('wrong');
  ctrl2.feed(concat(Uint8Array.of(FRAME.HELLO), Uint8Array.of(0, badTok.length), badTok));
  const rep2 = await readReply(ctrl2, 0);
  assert(rep2.status === 1, 'bad token rejected');
  await sleep(50);
  void handling;
  void handling2;
  console.log('ok: bad token rejected');

  console.log('\nALL TESTS PASSED');
  process.exit(0);
}

main().catch((e) => { console.error('FAIL:', e); process.exit(1); });
