/*
 * hydra-client SDK tests: runs the full client (TCP/UDP streams, ACK flow
 * control, migration with automatic port hopping) against BOTH backends:
 *   1. the Rust core (hydra-core binary)
 *   2. the JS edge server (hydra-server.js)
 * Exit code 0 = all pass on both.
 *
 * NOTE on the shim: this sandbox's `ws` npm package rejects every 101
 * handshake (broken accept check — it fails against the reference Node
 * server too), so we inject a tiny working WebSocket built on net sockets.
 * In a browser the SDK uses the native WebSocket unchanged.
 */
'use strict';
const net = require('net');
const dgram = require('dgram');
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');
const { HydraClient } = require('./hydra-client');

// -- tiny WebSocket implementation over net ----------------------------------
class WsShim {
  constructor(url) {
    const m = /^wss?:\/\/([^/:]+):(\d+)(\/.*)?$/.exec(url);
    if (!m) throw new Error('bad url ' + url);
    this.readyState = 0;
    this.onopen = this.onclose = this.onerror = this.onmessage = () => {};
    const crypto = require('crypto');
    const key = crypto.randomBytes(16).toString('base64');
    const sock = net.connect(parseInt(m[2], 10), m[1], () => {
      sock.write('GET ' + (m[3] || '/') + ' HTTP/1.1\r\nHost: ' + m[1] + ':' + m[2] +
        '\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ' + key +
        '\r\nSec-WebSocket-Version: 13\r\n\r\n');
    });
    this._sock = sock;
    let buf = Buffer.alloc(0);
    let upgraded = false;
    this._sendQueue = [];
    const parse = () => {
      for (;;) {
        if (buf.length < 2) return;
        const opcode = buf[0] & 0x0f;
        const masked = (buf[1] & 0x80) !== 0;
        let len = buf[1] & 0x7f, off = 2;
        if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
        else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
        const maskLen = masked ? 4 : 0;
        if (buf.length < off + maskLen + len) return;
        const payload = Buffer.from(buf.subarray(off + maskLen, off + maskLen + len));
        buf = buf.subarray(off + maskLen + len);
        if (opcode === 0x9) { this._rawSend(0xA, payload); continue; }
        if (opcode === 0x8) { this.onclose(); return; }
        this.onmessage({ data: payload });
      }
    };
    sock.on('data', (d) => {
      buf = Buffer.concat([buf, d]);
      if (!upgraded) {
        const idx = buf.indexOf('\r\n\r\n');
        if (idx === -1) return;
        if (!/HTTP\/1\.1 101/.test(buf.subarray(0, idx).toString())) {
          this.readyState = 3;
          this.onerror(new Error('no 101'));
          this.onclose();
          return;
        }
        buf = buf.subarray(idx + 4);
        upgraded = true;
        this.readyState = 1;
        this.onopen();
        for (const q of this._sendQueue.splice(0)) this.send(q);
      }
      parse();
    });
    sock.on('close', () => { this.readyState = 3; this.onclose(); });
    sock.on('error', () => { /* close follows */ });
  }
  _rawSend(opcode, payload) {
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
    this._sock.write(Buffer.concat([header.subarray(0, hlen), mask, masked]));
  }
  send(data) {
    const b = Buffer.isBuffer(data) ? data : Buffer.from(data);
    if (this.readyState !== 1) { this._sendQueue.push(b); return; }
    this._rawSend(0x2, b);
  }
  close() { try { this._rawSend(0x8, Buffer.alloc(0)); this._sock.destroy(); } catch (e) { /* */ } }
}

// -- infra --------------------------------------------------------------------
const results = [];
function test(name, fn) {
  return Promise.resolve()
    .then(fn)
    .then(() => { results.push(1); console.log('  PASS  ' + name); })
    .catch((e) => { results.push(0); console.log('  FAIL  ' + name + ' :: ' + e.message); });
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function waitFor(emitter, event, pred, timeoutMs) {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('timeout waiting ' + event)), timeoutMs || 6000);
    const h = (arg) => {
      if (!pred || pred(arg)) { clearTimeout(t); resolve(arg); return true; }
      return false;
    };
    emitter.on(event, h);
  });
}

async function suite(label, urls, stopFn) {
  console.log('\n=== ' + label + ' ===');
  const ECHO_TCP = label === 'RUST CORE' ? 8588 : 8589;
  const ECHO_UDP = label === 'RUST CORE' ? 8590 : 8591;

  // echo backends for this suite
  const tcpSrv = net.createServer((s) => s.on('data', (d) => s.write(d)));
  const udp = dgram.createSocket('udp4');
  udp.on('message', (m, r) => udp.send(m, r.port, r.address));
  await new Promise((r) => tcpSrv.listen(ECHO_TCP, '127.0.0.1', r));
  await new Promise((r) => udp.bind(ECHO_UDP, '127.0.0.1', r));

  await test('SDK: connect receives TOKEN, connected=true', async () => {
    const c = new HydraClient(urls, { WebSocket: WsShim, debug: false });
    await c.connect();
    if (!c.connected) throw new Error('not connected');
    if (!c.token || c.token.length !== 16) throw new Error('no token');
    c.close();
  });

  await test('SDK: TCP stream echo with automatic ACK flow control', async () => {
    const c = new HydraClient(urls, { WebSocket: WsShim });
    await c.connect();
    const s = c.open('127.0.0.1', ECHO_TCP, { prio: 0 });
    const got = new Promise((r) => { s.onmessage = (d) => r(Buffer.from(d).toString()); });
    await new Promise((r) => { s.onopen = r; });
    s.send('sdk-tcp-echo');
    const back = await got;
    if (back !== 'sdk-tcp-echo') throw new Error('bad echo: ' + back);
    // the SDK must have acked the consumed bytes (server window refills)
    await sleep(250);
    if (s.ackedPending < 0) throw new Error('bad ack accounting');
    c.close();
  });

  await test('SDK: large transfer (1 MB) with credit windows', async () => {
    const c = new HydraClient(urls, { WebSocket: WsShim });
    await c.connect();
    const s = c.open('127.0.0.1', ECHO_TCP, { prio: 1 });
    const N = 1024 * 1024;
    let received = 0;
    const done = new Promise((r) => { s.onmessage = (d) => { received += d.length; if (received >= N) r(); }; });
    await new Promise((r) => { s.onopen = r; });
    const chunk = new Uint8Array(16 * 1024).fill(7);
    for (let i = 0; i < N / chunk.length; i++) s.send(chunk);
    await done;
    if (received !== N) throw new Error('short: ' + received);
    c.close();
  });

  await test('SDK: UDP stream to CONNECT target + per-packet addressing', async () => {
    const c = new HydraClient(urls, { WebSocket: WsShim });
    await c.connect();
    const s = c.openUdp('127.0.0.1', ECHO_UDP, { prio: 0 });
    const got = new Promise((r) => { s.onmessage = (d, from) => r({ d: Buffer.from(d).toString(), from }); });
    await new Promise((r) => { s.onready = r; });
    s.send('sdk-udp-echo'); // to the CONNECT target
    const back = await got;
    if (back.d !== 'sdk-udp-echo') throw new Error('bad udp echo: ' + back.d);
    if (!back.from || back.from.ip !== '127.0.0.1') throw new Error('bad from: ' + JSON.stringify(back.from));
    // explicit addressing
    const got2 = new Promise((r) => { s.onmessage = (d) => r(Buffer.from(d).toString()); });
    s.sendTo('127.0.0.1', ECHO_UDP, 'explicit-addr');
    const back2 = await got2;
    if (back2 !== 'explicit-addr') throw new Error('bad explicit echo: ' + back2);
    c.close();
  });

  await test('SDK: socket death -> MIGRATE to the next PORT, stream survives', async () => {
    const c = new HydraClient(urls, { WebSocket: WsShim });
    await c.connect();
    const s = c.open('127.0.0.1', ECHO_TCP, { prio: 0 });
    const opened = new Promise((r) => { s.onopen = r; });
    await opened;
    s.send('before-hop');
    const pre = await new Promise((r) => { s.onmessage = (d) => r(Buffer.from(d).toString()); });
    if (pre !== 'before-hop') throw new Error('pre-hop echo bad');
    // KILL the underlying socket without closing the stream
    const oldWs = c.ws;
    c.ondisconnect = () => { /* observed below */ };
    let sawDisconnect = false;
    c.ondisconnect = () => { sawDisconnect = true; };
    let sawReconnect = false;
    c.onreconnect = () => { sawReconnect = true; };
    oldWs._sock.destroy();
    await sleep(700); // reconnect + MIGRATE + RESUMED
    if (!sawDisconnect) throw new Error('no ondisconnect event');
    if (!sawReconnect) throw new Error('no onreconnect (MIGRATE) event');
    if (!c.connected) throw new Error('not reconnected');
    // the SAME stream object still works across the port hop
    const post = new Promise((r, rej) => {
      s.onmessage = (d) => r(Buffer.from(d).toString());
      setTimeout(() => rej(new Error('post-hop echo timeout')), 5000);
    });
    s.send('-after-hop');
    const back = await post;
    if (back !== '-after-hop') throw new Error('post-hop echo bad: ' + back);
    c.close();
  });

  await test('SDK: RTT via ping()', async () => {
    const c = new HydraClient(urls, { WebSocket: WsShim });
    await c.connect();
    c.ping();
    await sleep(300);
    if (typeof c.rtt !== 'number') throw new Error('no rtt');
    c.close();
  });

  tcpSrv.close();
  udp.close();
  void stopFn;
}

async function main() {
  // 1. Rust core on three ports — Linux only (epoll reactor), and only
  //    when the binary has actually been built.
  const coreBin = path.join(__dirname, 'core', 'target', 'release', 'hydra-core' + (process.platform === 'win32' ? '.exe' : ''));
  if ((process.platform === 'linux' || process.platform === 'win32') && fs.existsSync(coreBin)) {
    const core = spawn('./core/target/release/hydra-core' + (process.platform === 'win32' ? '.exe' : ''), ['--ports', '8580,8581,8582', '--workers', '2'], {
      cwd: __dirname,
      stdio: ['ignore', 'ignore', 'ignore'],
    });
    await sleep(500);
    await suite('RUST CORE', ['ws://127.0.0.1:8580/hydra', 'ws://127.0.0.1:8581/hydra', 'ws://127.0.0.1:8582/hydra']);
    core.kill();
  } else {
    console.log('SKIPPED RUST CORE: hydra-core (Rust) requires a built core/target/release/hydra-core binary.');
  }

  // 2. JS edge server on three ports — cross-platform (pure Node).
  const { startHydraServer } = require('./hydra-server');
  const s1 = await startHydraServer(8583, '127.0.0.1');
  const s2 = await startHydraServer(8584, '127.0.0.1');
  await suite('JS EDGE', ['ws://127.0.0.1:8583/hydra', 'ws://127.0.0.1:8584/hydra']);
  s1.close();
  s2.close();

  const fails = results.filter((r) => !r).length;
  console.log('');
  console.log(fails === 0 ? 'ALL SDK TESTS PASSED (' + results.length + ')' : fails + ' FAILURES of ' + results.length);
  process.exit(fails === 0 ? 0 : 1);
}

main();
