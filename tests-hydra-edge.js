/*
 * HYDRA v1 protocol tests against the JS edge server (hydra-server.js).
 * Same wire protocol as the Rust core. Exit code 0 = all pass.
 */
'use strict';
const net = require('net');
const dgram = require('dgram');
const assert = require('assert');
const { startHydraServer } = require('./hydra-server');

const PORT = 8480;
const ECHO_TCP = 8488;
const ECHO_UDP = 8489;

const results = [];
function test(name, fn) {
  return Promise.resolve()
    .then(fn)
    .then(() => { results.push(1); console.log('  PASS  ' + name); })
    .catch((e) => { results.push(0); console.log('  FAIL  ' + name + ' :: ' + e.message); });
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// -- raw WS client (same as tests-core) --------------------------------------
function wsConnect(port, path) {
  return new Promise((resolve, reject) => {
    const crypto = require('crypto');
    const key = crypto.randomBytes(16).toString('base64');
    const sock = net.connect(port, '127.0.0.1', () => {
      sock.write('GET ' + path + ' HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ' + key + '\r\nSec-WebSocket-Version: 13\r\n\r\n');
    });
    let buf = Buffer.alloc(0);
    let upgraded = false;
    const frames = [];
    let waiter = null;
    function parseFrames() {
      for (;;) {
        if (buf.length < 2) return;
        const b0 = buf[0], b1 = buf[1];
        const opcode = b0 & 0x0f;
        let len = b1 & 0x7f, off = 2;
        if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
        else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
        if (buf.length < off + len) return;
        const payload = Buffer.from(buf.subarray(off, off + len));
        buf = buf.subarray(off + len);
        if (opcode === 0x9) { send(0xA, payload); continue; }
        frames.push({ opcode, payload });
        if (waiter) { const w = waiter; waiter = null; w(frames.shift()); }
      }
    }
    function send(opcode, payload) {
      const crypto = require('crypto');
      const mask = crypto.randomBytes(4);
      const header = Buffer.alloc(14);
      let hlen = 2;
      header[0] = 0x80 | (opcode & 0x0f);
      const len = payload.length;
      if (len < 126) header[1] = 0x80 | len;
      else if (len < 65536) { header[1] = 0x80 | 126; header.writeUInt16BE(len, 2); hlen = 4; }
      else { header[1] = 0x80 | 127; header.writeBigUInt64BE(BigInt(len), 2); hlen = 10; }
      const masked = Buffer.allocUnsafe(len);
      for (let i = 0; i < len; i++) masked[i] = payload[i] ^ mask[i & 3];
      sock.write(Buffer.concat([header.subarray(0, hlen), mask, masked]));
    }
    sock.on('data', (d) => {
      buf = Buffer.concat([buf, d]);
      if (!upgraded) {
        const idx = buf.indexOf('\r\n\r\n');
        if (idx === -1) return;
        if (!/HTTP\/1\.1 101/.test(buf.subarray(0, idx).toString())) { reject(new Error('no 101')); sock.destroy(); return; }
        buf = buf.subarray(idx + 4);
        upgraded = true;
        resolve(api);
      }
      parseFrames();
    });
    const parked = [];
    const api = {
      sock, send, parked,
      next(timeoutMs) {
        return new Promise((resolve) => {
          const t = setTimeout(() => { waiter = null; resolve(null); }, timeoutMs || 5000);
          if (frames.length) { const f = frames.shift(); clearTimeout(t); resolve(f); return; }
          waiter = (f) => { clearTimeout(t); resolve(f); };
        });
      },
      close() { try { send(0x8, Buffer.alloc(0)); sock.destroy(); } catch (e) { /* */ } },
    };
  });
}

function hFrame(type, sid, payload) {
  const head = Buffer.alloc(5);
  head[0] = type; head.writeUInt32LE(sid >>> 0, 1);
  return Buffer.concat([head, payload || Buffer.alloc(0)]);
}
function hData(sid, data) {
  const head = Buffer.alloc(9);
  head[0] = 0x02; head.writeUInt32LE(sid >>> 0, 1); head.writeUInt32LE(data.length, 5);
  return Buffer.concat([head, data]);
}
function hConnect(sid, proto, prio, port, host) {
  const h = Buffer.from(host);
  const p = Buffer.alloc(6);
  p[0] = proto; p[1] = prio; p.writeUInt16LE(port, 2); p.writeUInt16LE(h.length, 4);
  return hFrame(0x01, sid, Buffer.concat([p, h]));
}
function parseH(buf) {
  const type = buf[0];
  const sid = buf.readUInt32LE(1);
  let payload = buf.subarray(5);
  if (type === 0x02 && payload.length >= 4) payload = payload.subarray(4); // DATA has a u32 length prefix
  return { type, sid, payload };
}
async function waitFrame(ws, pred, timeoutMs) {
  const deadline = Date.now() + (timeoutMs || 6000);
  // frames parked by earlier waits are still matchable (ACK/DATA ordering)
  for (let i = 0; i < ws.parked.length; i++) {
    const fr = parseH(ws.parked[i].payload);
    if (pred(fr)) { const f = ws.parked.splice(i, 1)[0]; return fr; }
  }
  while (Date.now() < deadline) {
    const f = await ws.next(Math.max(50, deadline - Date.now()));
    if (!f) continue;
    const fr = parseH(f.payload);
    if (pred(fr)) return fr;
    ws.parked.push(f);
  }
  throw new Error('frame not found');
}

async function main() {
  // echo servers
  net.createServer((s) => s.on('data', (d) => s.write(d))).listen(ECHO_TCP, '127.0.0.1');
  const udp = dgram.createSocket('udp4');
  udp.on('message', (m, r) => udp.send(m, r.port, r.address));
  udp.bind(ECHO_UDP, '127.0.0.1');
  await sleep(100);

  const server = await startHydraServer(PORT, '127.0.0.1');

  await test('TOKEN issued on /hydra connect', async () => {
    const ws = await wsConnect(PORT, '/hydra');
    const f = await ws.next(5000);
    const fr = parseH(f.payload);
    assert.strictEqual(fr.type, 0x0a);
    assert.strictEqual(fr.payload.length, 16);
    ws.close();
  });

  await test('CONNECT/READY/DATA/ACK roundtrip', async () => {
    const ws = await wsConnect(PORT, '/hydra');
    await ws.next(5000); // TOKEN
    ws.send(0x2, hConnect(5, 1, 0, ECHO_TCP, '127.0.0.1'));
    const ready = await waitFrame(ws, (f) => f.type === 0x09 && f.sid === 5);
    assert.ok(ready);
    ws.send(0x2, hData(5, Buffer.from('edge-hydra-echo')));
    const back = await waitFrame(ws, (f) => f.type === 0x02 && f.sid === 5);
    assert.strictEqual(back.payload.toString(), 'edge-hydra-echo');
    const ack = await waitFrame(ws, (f) => f.type === 0x03 && f.sid === 5);
    assert.ok(ack.payload.readUInt32LE(0) >= 15);
    ws.close();
  });

  await test('early DATA before connect completes is buffered', async () => {
    const ws = await wsConnect(PORT, '/hydra');
    await ws.next(5000);
    ws.send(0x2, hConnect(6, 1, 0, ECHO_TCP, '127.0.0.1'));
    ws.send(0x2, hData(6, Buffer.from('early-bird'))); // before READY
    const back = await waitFrame(ws, (f) => f.type === 0x02 && f.sid === 6);
    assert.strictEqual(back.payload.toString(), 'early-bird');
    ws.close();
  });

  await test('MIGRATE adopts parked streams on a new connection', async () => {
    const ws1 = await wsConnect(PORT, '/hydra');
    const tok = parseH((await ws1.next(5000)).payload);
    assert.strictEqual(tok.type, 0x0a);
    ws1.send(0x2, hConnect(9, 1, 0, ECHO_TCP, '127.0.0.1'));
    await waitFrame(ws1, (f) => f.type === 0x09 && f.sid === 9);
    ws1.send(0x2, hData(9, Buffer.from('pre-hop')));
    const pre = await waitFrame(ws1, (f) => f.type === 0x02 && f.sid === 9);
    assert.strictEqual(pre.payload.toString(), 'pre-hop');
    ws1.sock.destroy(); // abrupt kill (no DISCONNECT)
    await sleep(200);
    const ws2 = await wsConnect(PORT, '/hydra');
    const tok2 = parseH((await ws2.next(5000)).payload);
    assert.strictEqual(tok2.type, 0x0a);
    ws2.send(0x2, hFrame(0x05, 0, tok.payload)); // adopt ws1's session
    const resumed = await waitFrame(ws2, (f) => f.type === 0x08);
    const n = resumed.payload.readUInt16LE(0);
    assert.strictEqual(n, 1);
    assert.strictEqual(resumed.payload.readUInt32LE(2), 9);
    ws2.send(0x2, hData(9, Buffer.from('-post-hop')));
    const post = await waitFrame(ws2, (f) => f.type === 0x02 && f.sid === 9);
    assert.strictEqual(post.payload.toString(), '-post-hop');
    ws2.close();
  });

  await test('UDP stream via CONNECT target', async () => {
    const ws = await wsConnect(PORT, '/hydra');
    await ws.next(5000);
    ws.send(0x2, hConnect(11, 2, 0, ECHO_UDP, '127.0.0.1'));
    await waitFrame(ws, (f) => f.type === 0x09 && f.sid === 11);
    const addr = Buffer.alloc(6, 0); // 0.0.0.0:0 => CONNECT target
    ws.send(0x2, hData(11, Buffer.concat([addr, Buffer.from('edge-udp')])));
    const back = await waitFrame(ws, (f) => f.type === 0x02 && f.sid === 11);
    assert.strictEqual(back.payload.subarray(6).toString(), 'edge-udp'); // payload already length-stripped
    ws.close();
  });

  await test('frame batching (CONNECT+PING+DATA in one message)', async () => {
    const ws = await wsConnect(PORT, '/hydra');
    await ws.next(5000);
    const nonce = Buffer.from([9, 0, 0, 0]);
    ws.send(0x2, Buffer.concat([
      hConnect(13, 1, 1, ECHO_TCP, '127.0.0.1'),
      hFrame(0x06, 0, nonce),
      hData(13, Buffer.from('batch-edge')),
    ]));
    const pong = await waitFrame(ws, (f) => f.type === 0x07);
    assert.strictEqual(pong.payload.readUInt32LE(0), 9);
    const back = await waitFrame(ws, (f) => f.type === 0x02 && f.sid === 13);
    assert.strictEqual(back.payload.toString(), 'batch-edge');
    ws.close();
  });

  console.log('');
  const fails = results.filter((r) => !r).length;
  console.log(fails === 0 ? 'ALL EDGE HYDRA TESTS PASSED (' + results.length + ')' : fails + ' FAILURES of ' + results.length);
  server.close();
  process.exit(fails === 0 ? 0 : 1);
}

main();
