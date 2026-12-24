// Minimal WTWS client over in-memory mock transports (sandbox can't load
// the native WebTransport addon — glibc). Exercises the real
// wtws/session.mjs handler + real TCP dialing to the helper/targets, minus
// the QUIC leg. Presents the same openTCP shape as the pulsar-wisp bench
// client so timings are comparable modulo the carrier.
import { handleWtSession, FRAME } from '../wtws/session.mjs';

function makePipePair() {
  let controller;
  const readable = new ReadableStream({ start(c) { controller = c; } });
  const written = [];
  let writableClosed = false;
  let onCloseCb = null;
  const writable = new WritableStream({
    write(chunk) { written.push(new Uint8Array(chunk)); },
    close() { writableClosed = true; if (onCloseCb) onCloseCb(); },
    abort() { writableClosed = true; if (onCloseCb) onCloseCb(); },
  });
  return {
    readable,
    writable,
    chunks: written,
    feed(bytes) { try { controller.enqueue(new Uint8Array(bytes)); } catch { /* closed */ } },
    feedClose() { try { controller.close(); } catch { /* closed */ } },
    writtenBytes() {
      const total = written.reduce((a, c) => a + c.length, 0);
      const out = new Uint8Array(total);
      let off = 0;
      for (const c of written) { out.set(c, off); off += c.length; }
      return out;
    },
    onWritableClose(cb) { onCloseCb = cb; if (writableClosed) cb(); },
    get writableClosed() { return writableClosed; },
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
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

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
}

export async function connectMockWtws({ token = '' } = {}) {
  let streamCtrl;
  const incoming = new ReadableStream({ start(c) { streamCtrl = c; } });
  const dgStream = new AsyncIterableStream();
  const session = {
    incomingBidirectionalStreams: incoming,
    incomingDatagrams: () => dgStream,
    sendDatagram: async () => {},
    closed: new Promise(() => {}),
    close() {},
  };
  const handling = handleWtSession(session, { token, denyPrivate: false });
  handling.catch(() => {});

  const ctrl = makePipePair();
  streamCtrl.enqueue({ readable: ctrl.readable, writable: ctrl.writable });
  const tok = new TextEncoder().encode(token);
  ctrl.feed(concat(Uint8Array.of(FRAME.HELLO), Uint8Array.of(0, tok.length), tok));
  // wait HELLO_REPLY status 0 at offset1
  const deadline = Date.now() + 5000;
  for (;;) {
    const b = ctrl.writtenBytes();
    if (b.length >= 2) { if (b[1] !== 0) throw new Error('mock wtws HELLO rejected'); break; }
    if (Date.now() > deadline) throw new Error('mock wtws HELLO timeout');
    await sleep(2);
  }

  return {
    async openTCP(host, port) {
      const pair = makePipePair();
      streamCtrl.enqueue({ readable: pair.readable, writable: pair.writable });
      pair.feed(concat(Uint8Array.of(FRAME.CONNECT), hostPortBytes(host, port)));
      const dl = Date.now() + 10000;
      let status = -1;
      while (status < 0) {
        const b = pair.writtenBytes();
        if (b.length >= 1) status = b[0];
        else if (Date.now() > dl) throw new Error('mock wtws CONNECT timeout');
        else await sleep(2);
      }
      if (status !== 0) throw new Error('mock wtws CONNECT refused');
      let chunkIdx = 0;
      let skipInChunk = 1; // skip the status byte in the first chunk
      let streamCtrl2;
      const readable = new ReadableStream({
        start(c) { streamCtrl2 = c; },
      });
      const pump = setInterval(() => {
        while (chunkIdx < pair.chunks.length) {
          let piece = pair.chunks[chunkIdx++];
          if (skipInChunk) { piece = piece.subarray(skipInChunk); skipInChunk = 0; }
          if (piece.length) { try { streamCtrl2.enqueue(piece); } catch { /* closed */ } }
        }
        if (pair.writableClosed) {
          clearInterval(pump);
          try { streamCtrl2.close(); } catch { /* ignore */ }
        }
      }, 1);
      return {
        async write(data) {
          pair.feed(typeof data === 'string' ? new TextEncoder().encode(data) : data);
        },
        readable,
        async close() {
          pair.feedClose();
          clearInterval(pump);
          try { streamCtrl2.close(); } catch { /* ignore */ }
        },
      };
    },
    close() { try { streamCtrl.close(); } catch { /* ignore */ } },
  };
}
