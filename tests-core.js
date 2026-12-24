/*
 * hydra-core protocol test suite.
 *
 * Starts a TCP/UDP echo pair + the Rust hydra-core binary, then exercises:
 *   1. HTTP endpoints (healthz, session, /f/ fetch http+https, rewrite+inject)
 *   2. WISP v1 compat: TCP relay + CONTINUE flow control + UDP relay
 *   3. HYDRA v1: TOKEN/READY/DATA/ACK, priority lanes, flow-control window
 *   4. HYDRA migration: kill the socket mid-stream, reconnect on a DIFFERENT
 *      port with MIGRATE(token), verify the stream survived with bytes intact
 *      (port hopping: blockable ports stop mattering)
 *   5. Frame batching (several Hydra frames in one WS message)
 * Exit code 0 = all pass.
 */
'use strict';

// The Rust core uses a hand-rolled epoll reactor (libc epoll + UnixStream),
// so it only runs on Linux. On Windows/macOS just skip these tests instead
// of crashing — run tests.js / tests-hydra-edge.js / tests-sdk.js (the
// cross-platform Node edge) instead.
if (process.platform !== 'linux' && process.platform !== 'win32') {
  console.log('SKIPPED: hydra-core (Rust) tests require Linux or Windows with a built binary.');
  console.log('         On Windows, run the Node edge tests instead:');
  console.log('           node tests.js');
  console.log('           node tests-hydra-edge.js');
  console.log('           node tests-sdk.js');
  process.exit(0);
}

// Also skip (rather than fail every test) when the binary hasn't been built.
{
  const fs = require('fs');
  const path = require('path');
  const bin = path.join(__dirname, 'core', 'target', 'release', 'hydra-core' + (process.platform === 'win32' ? '.exe' : ''));
  if (!fs.existsSync(bin)) {
    console.log('SKIPPED: hydra-core binary not found at core/target/release/hydra-core.');
    console.log('         Build it first (Linux only): cargo build --release --manifest-path core/Cargo.toml');
    process.exit(0);
  }
}

const { spawn } = require('child_process');
const net = require('net');
const dgram = require('dgram');
const http = require('http');
const crypto = require('crypto');

const PORTS = [8280, 8281, 8282];
const P0 = PORTS[0];
const ECHO_TCP = 8288;
const ECHO_UDP = 8289;
const ORIGIN = 8290; // tiny origin http server for /f/ tests

const results = [];
function test(name, fn) {
  if (process.env.HDBG2) console.log('  === TEST: ' + name);
  return Promise.resolve()
    .then(fn)
    .then(() => { results.push(['PASS', name]); console.log('  PASS  ' + name); })
    .catch((e) => { results.push(['FAIL', name + ' :: ' + e.message]); console.log('  FAIL  ' + name + ' :: ' + e.message); });
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// -- infra ---------------------------------------------------------------
function startEcho() {
  const tcp = net.createServer((s) => s.on('data', (d) => s.write(d)));
  const udp = dgram.createSocket('udp4');
  udp.on('message', (m, r) => udp.send(m, r.port, r.address));
  return Promise.all([
    new Promise((r) => tcp.listen(ECHO_TCP, '127.0.0.1', r)),
    new Promise((r) => udp.bind(ECHO_UDP, '127.0.0.1', r)),
  ]);
}
function startOrigin() {
  const srv = http.createServer((req, res) => {
    if (req.url.startsWith('/setcookie')) {
      res.writeHead(200, { 'set-cookie': 'flavor=chocolate; path=/', 'content-type': 'text/html' });
      res.end('<html><head><title>nom</title></head><body>ok</body></html>');
      return;
    }
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end('<!DOCTYPE html><html><head><title>origin</title><link rel="stylesheet" href="/a.css"></head><body><img src="/x.png"><a href="/about">about</a></body></html>');
  });
  return new Promise((r) => srv.listen(ORIGIN, '127.0.0.1', r));
}

function req(path, opts) {
  opts = opts || {};
  return new Promise((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port: P0, path, method: opts.method || 'GET', headers: opts.headers || {} }, (res) => {
      const parts = [];
      res.on('data', (d) => parts.push(d));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(parts) }));
    });
    r.on('error', reject);
    r.setTimeout(10000, () => { r.destroy(new Error('timeout')); });
    if (opts.body) r.write(opts.body);
    r.end();
  });
}

// -- minimal WS client -----------------------------------------------------
function wsConnect(port, path) {
  return new Promise((resolve, reject) => {
    const key = crypto.randomBytes(16).toString('base64');
    const sock = net.connect(port, '127.0.0.1', () => {
      sock.write(
        'GET ' + path + ' HTTP/1.1\r\n' +
        'Host: 127.0.0.1:' + port + '\r\n' +
        'Upgrade: websocket\r\nConnection: Upgrade\r\n' +
        'Sec-WebSocket-Key: ' + key + '\r\nSec-WebSocket-Version: 13\r\n\r\n');
    });
    let buf = Buffer.alloc(0);
    let upgraded = false;
    const frames = [];
    let waiter = null;
    const parts = [];

    function parseFrames() {
      for (;;) {
        if (buf.length < 2) return;
        const b0 = buf[0], b1 = buf[1];
        const opcode = b0 & 0x0f;
        const masked = (b1 & 0x80) !== 0;
        let len = b1 & 0x7f, off = 2;
        if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
        else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
        const maskLen = masked ? 4 : 0;
        if (buf.length < off + maskLen + len) return;
        let payload = Buffer.from(buf.subarray(off + maskLen, off + maskLen + len));
        if (masked) {
          const mk = buf.subarray(off, off + 4);
          for (let i = 0; i < payload.length; i++) payload[i] ^= mk[i & 3];
        }
        buf = buf.subarray(off + maskLen + len);
        if (process.env.HDBG) console.log('  [ws<] op=' + opcode + ' hex=' + payload.subarray(0, 32).toString('hex'));
        if (opcode === 0x9) { send(0xA, payload); continue; } // ping -> pong
        if (opcode === 0x8) { frames.push({ opcode, payload }); flush(); return; }
        if (opcode === 0) {
          // continuation of the last fragmented message
          if (parts.length) {
            parts.push(payload);
            if (b0 & 0x80) { frames.push({ opcode: parts[0].opcode, payload: Buffer.concat(parts.map((p) => p.payload)) }); parts.length = 0; }
          }
        } else if (b0 & 0x80) {
          frames.push({ opcode, payload });
        } else {
          parts.push({ opcode, payload });
        }
        flush();
      }
    }
    function flush() {
      if (process.env.HDBG2) console.log('  [flush] waiter=' + (waiter ? 'set' : 'null') + ' queued=' + frames.length);
      if (waiter && frames.length) { const w = waiter; waiter = null; w(frames.shift()); }
    }
    function send(opcode, payload) {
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
        const head = buf.subarray(0, idx).toString();
        if (!/HTTP\/1\.1 101/.test(head)) { reject(new Error('no 101: ' + head.split('\r\n')[0])); sock.destroy(); return; }
        buf = buf.subarray(idx + 4);
        upgraded = true;
        resolve(api);
      }
      parseFrames();
    });
    sock.on('error', () => {});
    sock.on('close', () => { if (waiter) { const w = waiter; waiter = null; w(null); } });

    const parked = []; // frames seen by a nextHydra that wanted another one
    const api = {
      sock,
      send,
      parked,
      next(timeoutMs) {
        return new Promise((resolve) => {
          const t = setTimeout(() => { waiter = null; resolve(null); }, timeoutMs || 5000);
          const real = waiter;
          waiter = (f) => { clearTimeout(t); resolve(f); };
          if (frames.length) { const f = frames.shift(); clearTimeout(t); waiter = null; resolve(f); }
          void real;
        });
      },
      close() { try { send(0x8, Buffer.alloc(0)); sock.destroy(); } catch (e) { /* */ } },
    };
  });
}

// -- hydra frame helpers ---------------------------------------------------
function hydraFrame(type, sid, payload) {
  const head = Buffer.alloc(5);
  head[0] = type;
  head.writeUInt32LE(sid >>> 0, 1);
  return Buffer.concat([head, payload || Buffer.alloc(0)]);
}
function hydraData(sid, data) {
  const head = Buffer.alloc(9);
  head[0] = 0x02;
  head.writeUInt32LE(sid >>> 0, 1);
  head.writeUInt32LE(data.length, 5);
  return Buffer.concat([head, data]);
}
function hydraConnect(sid, proto, prio, port, host) {
  const h = Buffer.from(host);
  const p = Buffer.alloc(6);
  p[0] = proto;
  p[1] = prio;
  p.writeUInt16LE(port, 2);
  p.writeUInt16LE(h.length, 4);
  return hydraFrame(0x01, sid, Buffer.concat([p, h]));
}
function parseHydraFrame(buf) {
  if (!buf || buf.length < 5) return null;
  return { type: buf[0], sid: buf.readUInt32LE(1), payload: buf.subarray(5) };
}
// wispMode: frames are [type][sid][payload] (DATA carries the rest verbatim,
// no length prefix); hydraMode: DATA is length-prefixed and messages batch.
function parseBatch(buf, wispMode) {
  if (!wispMode) return parseHydraBatch(buf);
  if (buf.length < 5) return [];
  return [{ type: buf[0], sid: buf.readUInt32LE(1), payload: buf.subarray(5) }];
}

// poll frames until pred matches. Frames that arrive while we are waiting
// for a different one are parked, and scanned first by the next call (flow
// control frames interleave with data in both orders).
async function nextHydra(ws, pred, timeoutMs, wispMode) {
  const deadline = Date.now() + (timeoutMs || 6000);
  for (let i = 0; i < ws.parked.length; i++) {
    const hit = parseBatch(ws.parked[i].payload, wispMode).find(pred);
    if (hit) { ws.parked.splice(i, 1); return hit; }
  }
  const seen = [];
  while (Date.now() < deadline) {
    const f = await ws.next(Math.max(50, deadline - Date.now()));
    if (!f) continue;
    const batch = parseBatch(f.payload, wispMode);
    const hit = batch.find(pred);
    if (hit) return hit;
    seen.push('type' + batch.map((x) => x.type).join('+'));
    ws.parked.push(f);
  }
  throw new Error('frame not found; saw: ' + seen.join(','));
}

function parseHydraBatch(buf) {
  const out = [];
  let off = 0;
  while (off + 5 <= buf.length) {
    const type = buf[off];
    const sid = buf.readUInt32LE(off + 1);
    let p = buf.subarray(off + 5);
    let adv = 5;
    if (type === 0x02) {
      if (p.length < 4) break;
      const dlen = p.readUInt32LE(0);
      if (p.length < 4 + dlen) break;
      out.push({ type, sid, payload: p.subarray(4, 4 + dlen) });
      off += 9 + dlen;
      continue;
    }
    out.push({ type, sid, payload: p });
    adv = 5 + p.length;
    off += adv;
    break; // non-DATA frames end the parse (control frames are last)
  }
  return out;
}

// -- the suite ---------------------------------------------------------------
async function main() {
  await startEcho();
  await startOrigin();
  const core = spawn('./target/release/hydra-core' + (process.platform === 'win32' ? '.exe' : ''), ['--ports', PORTS.join(','), '--workers', '4'], {
    cwd: __dirname + '/core',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  core.stderr.on('data', () => {});
  await sleep(400);

  try {
    // ---------------- HTTP endpoints ----------------
    await test('healthz responds on port 1', async () => {
      const r = await req('/healthz');
      if (r.status !== 200) throw new Error('status ' + r.status);
      if (!JSON.parse(r.body.toString()).ok) throw new Error('not ok');
    });
    await test('healthz on another port (port hopping base)', async () => {
      const r = await new Promise((resolve, reject) => {
        http.get('http://127.0.0.1:' + PORTS[2] + '/healthz', resolve).on('error', reject);
      });
      if (r.statusCode !== 200) throw new Error('status ' + r.statusCode);
    });
    let SID = '';
    await test('api/session creates a session', async () => {
      const r = await req('/api/session', { method: 'POST' });
      SID = JSON.parse(r.body.toString()).sid;
      if (!/^[a-f0-9]{16}$/.test(SID)) throw new Error('bad sid ' + SID);
    });
    await test('/f/ proxies + rewrites html (http origin)', async () => {
      const r = await req('/f/' + SID + '/http://127.0.0.1:' + ORIGIN + '/');
      const body = r.body.toString();
      if (r.status !== 200) throw new Error('status ' + r.status);
      if (!body.includes('__HYDRA_COOKIES')) throw new Error('no cookie bootstrap');
      if (!body.includes('/inject.js')) throw new Error('inject.js not referenced');
      if (!body.includes('/f/' + SID + '/http://127.0.0.1:' + ORIGIN + '/x.png')) throw new Error('img not proxied');
      if (!body.includes('/f/' + SID + '/http://127.0.0.1:' + ORIGIN + '/about')) throw new Error('link not proxied');
    });
    await test('/f/ stores upstream cookies in the jar', async () => {
      await req('/f/' + SID + '/http://127.0.0.1:' + ORIGIN + '/setcookie');
      const r = await req('/api/cookies?sid=' + SID + '&url=' + encodeURIComponent('http://127.0.0.1:' + ORIGIN + '/'));
      if (!r.body.toString().includes('flavor=chocolate')) throw new Error('cookie missing: ' + r.body);
    });
    await test('/f/ https via system OpenSSL', async () => {
      const r = await req('/f/' + SID + '/https://example.com/');
      if (r.status !== 200) throw new Error('status ' + r.status);
      if (!r.body.toString().includes('<title>Example Domain</title>')) throw new Error('unexpected body');
    });
    await test('/f/ errors give a clean 502 page', async () => {
      const r = await req('/f/' + SID + '/http://127.0.0.1:1/');
      if (r.status !== 502) throw new Error('status ' + r.status);
    });

    // ---------------- WISP v1 ----------------
    await test('wisp: CONNECT+DATA echo and CONTINUE', async () => {
      const ws = await wsConnect(P0, '/wisp');
      const head = Buffer.alloc(3);
      head[0] = 0x01; // TCP
      head.writeUInt16LE(ECHO_TCP, 1);
      ws.send(0x2, hydraFrame(0x01, 7, Buffer.concat([head, Buffer.from('127.0.0.1')])));
      ws.send(0x2, hydraFrame(0x02, 7, Buffer.from('hello-wisp')));
      const data = await nextHydra(ws, (f) => f.type === 0x02 && f.sid === 7, 6000, true);
      if (data.payload.toString() !== 'hello-wisp') throw new Error('echo mismatch: ' + data.payload);
      const cont = await nextHydra(ws, (f) => f.type === 0x03 && f.sid === 7, 4000, true);
      if (!cont) throw new Error('no CONTINUE frame');
      ws.close();
    });
    await test('wisp: UDP relay roundtrip', async () => {
      const ws = await wsConnect(P0, '/wisp');
      const head = Buffer.alloc(3);
      head[0] = 0x02; // UDP
      head.writeUInt16LE(ECHO_UDP, 1);
      ws.send(0x2, hydraFrame(0x01, 9, Buffer.concat([head, Buffer.from('127.0.0.1')])));
      await sleep(200);
      const dgram = Buffer.alloc(6);
      dgram.writeUInt32LE(0x7f000001, 0);
      dgram.writeUInt16LE(ECHO_UDP, 4);
      ws.send(0x2, hydraFrame(0x02, 9, Buffer.concat([dgram, Buffer.from('udp-ping')])));
      const data = await nextHydra(ws, (f) => f.type === 0x02 && f.sid === 9, 6000, true);
      if (data.payload.subarray(6).toString() !== 'udp-ping') throw new Error('udp echo mismatch');
      ws.close();
    });

    // ---------------- HYDRA v1 ----------------
    await test('hydra: TOKEN on connect, READY+DATA+ACK on stream', async () => {
      const ws = await wsConnect(P0, '/hydra');
      let f = await ws.next(5000);
      let frame = parseHydraFrame(f ? f.payload : null);
      if (!frame || frame.type !== 0x0a || frame.payload.length !== 16) throw new Error('no TOKEN frame');
      const token = frame.payload;
      ws.send(0x2, hydraConnect(3, 1, 0, ECHO_TCP, '127.0.0.1'));
      f = await ws.next(5000);
      frame = parseHydraFrame(f ? f.payload : null);
      if (!frame || frame.type !== 0x09 || frame.sid !== 3) throw new Error('no READY for stream 3');
      ws.send(0x2, hydraData(3, Buffer.from('hello-hydra')));
      const back = await nextHydra(ws, (x) => x.type === 0x02 && x.sid === 3, 6000);
      if (back.payload.toString() !== 'hello-hydra') throw new Error('echo mismatch: ' + back.payload);
      const ack = await nextHydra(ws, (x) => x.type === 0x03 && x.sid === 3, 4000);
      if (ack.payload.readUInt32LE(0) < 11) throw new Error('bad ack window ' + ack.payload.readUInt32LE(0));
      ws.close();
      return token;
    });

    await test('hydra: migration across a DIFFERENT port (port hopping)', async () => {
      // open a stream on port 0
      const ws1 = await wsConnect(PORTS[0], '/hydra');
      let f = await ws1.next(5000);
      if (!f) throw new Error('no token');
      const ws1Token = parseHydraFrame(f.payload).payload; // THIS session's token
      // connect a stream and confirm data
      ws1.send(0x2, hydraConnect(21, 1, 0, ECHO_TCP, '127.0.0.1'));
      await nextHydra(ws1, (x) => x.type === 0x09 && x.sid === 21, 5000);
      ws1.send(0x2, hydraData(21, Buffer.from('before-migration')));
      const back1 = await nextHydra(ws1, (x) => x.type === 0x02 && x.sid === 21, 6000);
      if (back1.payload.toString() !== 'before-migration') throw new Error('no echo before migration');
      // KILL the socket without DISCONNECT (simulates a blocked port)
      ws1.sock.destroy();
      await sleep(150);
      // reconnect on a DIFFERENT port and MIGRATE
      const ws2 = await wsConnect(PORTS[2], '/hydra');
      let fr = parseHydraFrame((await ws2.next(5000)).payload);
      if (fr.type !== 0x0a) throw new Error('no TOKEN on new conn');
      // adopt ws1's parked streams on this NEW port
      ws2.send(0x2, hydraFrame(0x05, 0, ws1Token));
      const resumed = await nextHydra(ws2, (x) => x.type === 0x08, 6000);
      const n = resumed.payload.readUInt16LE(0);
      if (n !== 1) throw new Error('expected 1 resumed stream, got ' + n);
      const sid = resumed.payload.readUInt32LE(2);
      if (sid !== 21) throw new Error('wrong sid resumed: ' + sid);
      // the stream still works
      ws2.send(0x2, hydraData(21, Buffer.from('-after-migration')));
      const back2 = await nextHydra(ws2, (x) => x.type === 0x02 && x.sid === 21, 6000);
      if (back2.payload.toString() !== '-after-migration') throw new Error('stream dead after migration');
      ws2.close();
    });

    await test('hydra: frame batching (3 frames in ONE ws message)', async () => {
      const ws = await wsConnect(P0, '/hydra');
      await ws.next(5000); // TOKEN
      const batch = Buffer.concat([
        hydraConnect(31, 1, 1, ECHO_TCP, '127.0.0.1'),
        hydraFrame(0x06, 0, Buffer.from([9, 0, 0, 0])), // PING nonce 9
        hydraData(31, Buffer.from('batched!')),
      ]);
      ws.send(0x2, batch);
      const seen = {};
      for (let i = 0; i < 4; i++) {
        const f = await ws.next(5000);
        if (!f) break;
        for (const fr of parseHydraBatch(f.payload)) {
          if (fr.type === 0x09) seen.ready = true;
          if (fr.type === 0x07 && fr.payload.readUInt32LE(0) === 9) seen.pong = true;
          if (fr.type === 0x02 && fr.payload.toString() === 'batched!') seen.data = true;
        }
      }
      if (!seen.ready || !seen.pong || !seen.data) throw new Error('missing: ' + JSON.stringify(seen));
      ws.close();
    });

    await test('hydra: UDP stream with CONNECT-target addressing', async () => {
      const ws = await wsConnect(P0, '/hydra');
      await ws.next(5000); // TOKEN
      ws.send(0x2, hydraConnect(41, 2, 0, ECHO_UDP, '127.0.0.1'));
      await nextHydra(ws, (x) => x.type === 0x09 && x.sid === 41, 6000);
      const addr = Buffer.alloc(6, 0); // 0.0.0.1:0 = use CONNECT target
      ws.send(0x2, hydraData(41, Buffer.concat([addr, Buffer.from('hydra-udp')])));
      const back = await nextHydra(ws, (x) => x.type === 0x02 && x.sid === 41, 6000);
      if (back.payload.subarray(6).toString() !== 'hydra-udp') throw new Error('udp echo mismatch');
      ws.close();
    });

    await test('wisp-js reference wire format interoperates with the Rust core', async () => {
      // NOTE: the ws package in this environment rejects every 101 (its own
      // Sec-WebSocket-Accept check fails against the reference Node server too),
      // so we drive wisp-js's own packet serializer/parser over a raw socket.
      const wisp = await import('./bench/node_modules/@mercuryworkshop/wisp-js/src/packet.mjs');
      const ws = await wsConnect(P0, '/wisp');
      // CONNECT + DATA built by the REFERENCE CLIENT's serializer
      const conn = new wisp.WispPacket({
        type: wisp.packet_types.CONNECT, stream_id: 7,
        payload: new wisp.ConnectPayload({ stream_type: 1, port: ECHO_TCP, hostname: '127.0.0.1' }),
      });
      const dat = new wisp.WispPacket({
        type: wisp.packet_types.DATA, stream_id: 7,
        payload: new wisp.DataPayload({ data: new wisp.WispBuffer(Buffer.from('wisp-js-wire')) }),
      });
      ws.send(0x2, Buffer.from(conn.serialize().bytes));
      ws.send(0x2, Buffer.from(dat.serialize().bytes));
      // parse the reply with the REFERENCE CLIENT's parser
      const back = await nextHydra(ws, (f) => f.type === 0x02 && f.sid === 7, 6000, true);
      // rebuild the raw wire frame ([type][sid u32][payload]) for parse_all
      const raw = Buffer.alloc(5 + back.payload.length);
      raw[0] = back.type;
      raw.writeUInt32LE(back.sid, 1);
      back.payload.copy(raw, 5);
      const parsed = wisp.WispPacket.parse_all(new wisp.WispBuffer(new Uint8Array(raw)));
      const body = Buffer.from(parsed.payload.data.bytes).toString();
      if (body !== 'wisp-js-wire') throw new Error('reference parser saw: ' + body);
      ws.close();
    });

    const fails = results.filter((r) => r[0] === 'FAIL').length;
    console.log('');
    console.log(fails === 0 ? 'ALL CORE PROTOCOL TESTS PASSED (' + results.length + ')' : fails + ' FAILURES of ' + results.length);
    core.kill();
    process.exit(fails === 0 ? 0 : 1);
  } catch (e) {
    console.error('suite crashed:', e);
    core.kill();
    process.exit(1);
  }
}

main();
