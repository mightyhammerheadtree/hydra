/*
 * Hydra benchmark suite.
 * Compares, all on the same loopback machine:
 *   - direct TCP / HTTP baselines (the floor)
 *   - Hydra's WISP endpoint (hand-rolled, zero-dep)
 *   - the reference @mercuryworkshop/wisp-js server (v0.5.4, CLI)
 *   - Hydra's HTTP proxy path (/f/...)
 *   - a Pulsar-style transport: WebRTC DataChannels over DTLS/SCTP
 *     (node-datachannel, in-process peer pair)
 * Also proves interop: the reference wisp-js CLIENT talking to Hydra.
 *
 * Metrics: throughput (MB/s over 32MB), RTT (mean/median over 200 x 64B),
 * 8-stream concurrency, and memory (rss delta).
 */
'use strict';

const http = require('http');
const net = require('net');
const crypto = require('crypto');
const { spawn } = require('child_process');
const path = require('path');
const fs = require('fs');

const { startHydraServer, attachWS, wispFrame } = require('../hydra-server');

const ORIGIN_PORT = 8090;
const ECHO_PORT = 8091;
const HYDRA_PORT = 8092;
const WISPJS_PORT = 8093;
const CORE_PORT = 8094;   // Rust hydra-core binary
const BUN_PORT = 8095;    // Bun-native edge

const BLOB_BYTES = 32 * 1024 * 1024;
const BLOB = crypto.randomBytes(BLOB_BYTES);

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// --------------------------------------------------------------------------
// infrastructure
// --------------------------------------------------------------------------

async function startOrigin() {
  const server = http.createServer((req, res) => {
    if (req.url.split('?')[0] === '/blob') {
      res.writeHead(200, {
        'content-type': 'application/octet-stream',
        'content-length': BLOB_BYTES,
      });
      res.end(BLOB);
      return;
    }
    res.writeHead(404);
    res.end();
  });
  server.headersTimeout = 0; // long transfers
  server.requestTimeout = 0;
  server.keepAliveTimeout = 0;
  return new Promise((r) => server.listen(ORIGIN_PORT, '127.0.0.1', r));
}

async function startTcpEcho() {
  const server = net.createServer((sock) => {
    sock.setNoDelay(true);
    sock.on('data', (d) => sock.write(d));
  });
  return new Promise((r) => server.listen(ECHO_PORT, '127.0.0.1', r));
}

function startWispJsServer() {
  const bin = path.join(__dirname, 'node_modules', '.bin', 'wisp-js-server');
  const child = spawn(bin, ['-H', '127.0.0.1', '-P', String(WISPJS_PORT), '-L', 'NONE'], {
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout.on('data', () => { /* keep draining */ });
  child.stderr.on('data', () => { /* keep draining */ });
  return child;
}

async function waitForPort(port, timeoutMs) {
  const t0 = Date.now();
  for (;;) {
    const ok = await new Promise((r) => {
      const s = net.connect(port, '127.0.0.1', () => { s.destroy(); r(true); });
      s.on('error', () => r(false));
      s.setTimeout(500, () => { s.destroy(); r(false); });
    });
    if (ok) return true;
    if (Date.now() - t0 > timeoutMs) return false;
    await sleep(150);
  }
}

// --------------------------------------------------------------------------
// hand-rolled WS + WISP client (same as tests.js)
// --------------------------------------------------------------------------

function wsConnect(port, wsPath) {
  return new Promise((resolve, reject) => {
    const key = crypto.randomBytes(16).toString('base64');
    const sock = net.connect(port, '127.0.0.1', () => {
      sock.write(
        'GET ' + wsPath + ' HTTP/1.1\r\n' +
        'Host: 127.0.0.1:' + port + '\r\n' +
        'Upgrade: websocket\r\n' +
        'Connection: Upgrade\r\n' +
        'Sec-WebSocket-Key: ' + key + '\r\n' +
        'Sec-WebSocket-Version: 13\r\n\r\n'
      );
    });
    sock.setNoDelay(true);
    let acc = Buffer.alloc(0);
    function onData(chunk) {
      acc = Buffer.concat([acc, chunk]);
      const idx = acc.indexOf('\r\n\r\n');
      if (idx === -1) return;
      const status = acc.subarray(0, idx).toString('latin1').split('\r\n')[0];
      if (!/^HTTP\/1\.[01] 101/.test(status)) {
        sock.destroy();
        reject(new Error('handshake failed: ' + status));
        return;
      }
      sock.off('data', onData);
      const rest = acc.subarray(idx + 4);
      const ws = attachWS(sock, {
        onMessage: (op, p) => { if (ws.onmessage) ws.onmessage(op, p); },
        onClose: () => { if (ws.onclose) ws.onclose(); },
      });
      ws.onmessage = null;
      ws.onclose = null;
      if (rest.length) sock.unshift(rest);
      resolve(ws);
    }
    sock.on('data', onData);
    sock.on('error', reject);
  });
}

function wispConnectFrame(streamId, streamType, port, host) {
  const b = Buffer.alloc(8 + host.length);
  b[0] = 0x01;
  b.writeUInt32LE(streamId, 1);
  b[5] = streamType;
  b.writeUInt16LE(port, 6);
  b.write(host, 8, 'utf8');
  return b;
}

// ---- HYDRA v1 client (credits + ACK), mirrors hydra-client.js on the wire ----
function hydraConnectFrame(sid, proto, prio, port, host) {
  const b = Buffer.alloc(5 + 6 + host.length);
  b[0] = 0x01;
  b.writeUInt32LE(sid, 1);
  b[6 - 1] = proto; // relative offset trick avoided below
  return b;
}
function hydraConnectFrameFull(sid, proto, prio, port, host) {
  const b = Buffer.alloc(5 + 6 + host.length);
  b[0] = 0x01;
  b.writeUInt32LE(sid, 1);
  b[5] = proto;
  b[6] = prio;
  b.writeUInt16LE(port, 7);
  b.writeUInt16LE(host.length, 9);
  b.write(host, 11, 'utf8');
  return b;
}
function hydraDataFrame(sid, data) {
  const b = Buffer.alloc(9 + data.length);
  b[0] = 0x02;
  b.writeUInt32LE(sid, 1);
  b.writeUInt32LE(data.length, 5);
  data.copy(b, 9);
  return b;
}
function hydraAckFrame(sid, n) {
  const b = Buffer.alloc(9);
  b[0] = 0x03;
  b.writeUInt32LE(sid, 1);
  b.writeUInt32LE(n, 5);
  return b;
}
function parseHydraFrames(buf, out) {
  let off = 0;
  while (off + 5 <= buf.length) {
    const type = buf[off];
    const sid = buf.readUInt32LE(off + 1);
    const rest = buf.subarray(off + 5);
    if (type === 0x02) {
      if (rest.length < 4) break;
      const dlen = rest.readUInt32LE(0);
      if (rest.length < 4 + dlen) break;
      out.push({ type, sid, data: rest.subarray(4, 4 + dlen) });
      off += 9 + dlen;
      continue;
    }
    if (type === 0x03) { // ACK: [type][sid][n u32] — fixed size, batch continues
      out.push({ type, sid, data: rest.subarray(0, 4) });
      off += 9;
      continue;
    }
    // other control frames end the parse (they are never batched behind data)
    out.push({ type, sid, data: rest });
    off += 5 + rest.length;
    break;
  }
  return off;
}

// download BLOB_BYTES through a HYDRA v1 endpoint
async function hydraDownload(port, wsPath) {
  const t0 = performance.now();
  const ws = await wsConnect(port, wsPath);
  let received = 0;
  let unacked = 0;
  ws.onmessage = (op, p) => {
    const frames = [];
    parseHydraFrames(p, frames);
    for (const f of frames) {
      if (f.type === 0x02) {
        received += f.data.length;
        unacked += f.data.length;
        unacked += 0;
        if ((unacked += f.data.length) >= 65536) { ws.sendMasked(2, hydraAckFrame(f.sid, unacked)); unacked = 0; }
      }
    }
  };
  ws.sendMasked(2, hydraConnectFrameFull(1, 1, 0, ORIGIN_PORT, '127.0.0.1'));
  // wait for READY then request the blob
  await new Promise((resolveReady) => {
    ws.onmessage = (op, p) => {
      const frames = [];
      parseHydraFrames(p, frames);
      for (const f of frames) {
        if (f.type === 0x09 && f.sid === 1) { resolveReady(); return; }
        if (f.type === 0x02) {
          received += f.data.length;
          unacked += f.data.length;
          unacked += 0;
        if ((unacked += f.data.length) >= 65536) { ws.sendMasked(2, hydraAckFrame(f.sid, unacked)); unacked = 0; }
        }
      }
    };
  });
  ws.onmessage = (op, p) => {
    const frames = [];
    parseHydraFrames(p, frames);
    for (const f of frames) {
      if (f.type === 0x02) {
        received += f.data.length;
        unacked += f.data.length;
        unacked += 0;
        if ((unacked += f.data.length) >= 65536) { ws.sendMasked(2, hydraAckFrame(f.sid, unacked)); unacked = 0; }
      }
    }
  };
  ws.sendMasked(2, hydraDataFrame(1, Buffer.from('GET /blob HTTP/1.0\r\n\r\n')));
  const deadline = Date.now() + 60000;
  while (Date.now() < deadline && received < BLOB_BYTES) await sleep(25);
  const secs = (performance.now() - t0) / 1000;
  if (received < BLOB_BYTES) {
    // diagnose: what does the server think it sent?
    const stats = await new Promise((r) => {
      try {
        http.get({ host: '127.0.0.1', port: serverPort, path: '/api/stats' }, (res) => {
          let b = '';
          res.on('data', (d) => (b += d));
          res.on('end', () => r(b));
        }).on('error', () => r('no-stats'));
      } catch (e) { r('no-stats'); }
    });
    ws.close();
    throw new Error('short download: ' + received + ' (server bytesOut=' + stats + ')');
  }
  ws.close();
  return { secs, mbps: received / 1e6 / secs };
}

// RTT through a HYDRA v1 endpoint
async function hydraRtt(port, wsPath, n) {
  const ws = await wsConnect(port, wsPath);
  let resolveEcho = null;
  ws.onmessage = (op, p) => {
    const frames = [];
    parseHydraFrames(p, frames);
    for (const f of frames) {
      if (f.type === 0x02 && f.sid === 1 && resolveEcho) {
        const r = resolveEcho;
        resolveEcho = null;
        r();
      }
    }
  };
  ws.sendMasked(2, hydraConnectFrameFull(1, 1, 0, ECHO_PORT, '127.0.0.1'));
  await sleep(150);
  const payload = Buffer.alloc(64, 0x42);
  const times = [];
  for (let i = 0; i < n; i++) {
    const p = new Promise((r) => { resolveEcho = r; });
    const t0 = performance.now();
    ws.sendMasked(2, hydraDataFrame(1, payload));
    await p;
    times.push(performance.now() - t0);
    ws.sendMasked(2, hydraAckFrame(1, 64));
  }
  ws.close();
  times.sort((a, b) => a - b);
  return {
    mean: times.reduce((a, b) => a + b, 0) / times.length,
    median: times[Math.floor(times.length / 2)],
    p95: times[Math.floor(times.length * 0.95)],
  };
}

// download BLOB_BYTES through a wisp endpoint, return {secs, mbps, gotClose}
async function wispDownload(serverPort, wsPath) {
  const t0 = performance.now();
  const ws = await wsConnect(serverPort, wsPath);
  let received = 0;
  let closed = false;
  ws.onmessage = (op, p) => {
    if (p[0] === 0x02) received += p.length - 5;
    else if (p[0] === 0x04) closed = true;
  };
  ws.sendMasked(2, wispConnectFrame(1, 1, ORIGIN_PORT, '127.0.0.1'));
  ws.sendMasked(2, wispFrame(0x02, 1, Buffer.from('GET /blob HTTP/1.0\r\n\r\n')));
  const deadline = Date.now() + 60000;
  while (Date.now() < deadline && !(received >= BLOB_BYTES && closed)) {
    await sleep(25);
  }
  ws.close();
  const secs = (performance.now() - t0) / 1000;
  if (received < BLOB_BYTES) throw new Error('short download: ' + received);
  return { secs, mbps: received / 1e6 / secs, gotClose: closed };
}

// RTT through a wisp endpoint: N round trips of 64B
async function wispRtt(serverPort, wsPath, n) {
  const ws = await wsConnect(serverPort, wsPath);
  let resolveEcho = null;
  ws.onmessage = (op, p) => {
    if (p[0] === 0x02 && p.readUInt32LE(1) === 1 && resolveEcho) {
      const r = resolveEcho;
      resolveEcho = null;
      r();
    }
  };
  ws.sendMasked(2, wispConnectFrame(1, 1, ECHO_PORT, '127.0.0.1'));
  await sleep(100);
  const payload = Buffer.alloc(64, 0x42);
  const times = [];
  for (let i = 0; i < n; i++) {
    const p = new Promise((r) => { resolveEcho = r; });
    const t0 = performance.now();
    ws.sendMasked(2, wispFrame(0x02, 1, payload));
    await p;
    times.push(performance.now() - t0);
  }
  ws.close();
  times.sort((a, b) => a - b);
  return {
    mean: times.reduce((a, b) => a + b, 0) / times.length,
    median: times[Math.floor(times.length / 2)],
    p95: times[Math.floor(times.length * 0.95)],
  };
}

// direct TCP baselines
function directTcpDownload() {
  return new Promise((resolve, reject) => {
    const t0 = performance.now();
    const sock = net.connect(ORIGIN_PORT, '127.0.0.1', () => {
      sock.write('GET /blob HTTP/1.0\r\n\r\n');
    });
    sock.setNoDelay(true);
    let received = 0;
    let headerDone = false;
    let acc = Buffer.alloc(0);
    sock.on('data', (d) => {
      if (!headerDone) {
        acc = Buffer.concat([acc, d]);
        const idx = acc.indexOf('\r\n\r\n');
        if (idx === -1) return;
        headerDone = true;
        received += acc.length - idx - 4;
        acc = null;
        return;
      }
      received += d.length;
    });
    sock.on('close', () => {
      const secs = (performance.now() - t0) / 1000;
      if (received < BLOB_BYTES) return reject(new Error('short: ' + received));
      resolve({ secs, mbps: received / 1e6 / secs });
    });
    sock.on('error', reject);
  });
}

function directTcpRtt(n) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(ECHO_PORT, '127.0.0.1', async () => {
      sock.setNoDelay(true);
      const payload = Buffer.alloc(64, 0x42);
      const times = [];
      for (let i = 0; i < n; i++) {
        const p = new Promise((r) => { sock.once('data', r); });
        const t0 = performance.now();
        sock.write(payload);
        await p;
        times.push(performance.now() - t0);
      }
      sock.destroy();
      times.sort((a, b) => a - b);
      resolve({
        mean: times.reduce((a, b) => a + b, 0) / times.length,
        median: times[Math.floor(times.length / 2)],
        p95: times[Math.floor(times.length * 0.95)],
      });
    });
    sock.on('error', reject);
  });
}

function directHttpDownload() {
  return new Promise((resolve, reject) => {
    const t0 = performance.now();
    const req = http.get({ host: '127.0.0.1', port: ORIGIN_PORT, path: '/blob' }, (res) => {
      let received = 0;
      res.on('data', (d) => { received += d.length; });
      res.on('end', () => {
        const secs = (performance.now() - t0) / 1000;
        resolve({ secs, mbps: received / 1e6 / secs });
      });
    });
    req.on('error', reject);
    req.setTimeout(60000, () => req.destroy(new Error('timeout')));
  });
}

function hydraHttpDownload(sid) {
  return new Promise((resolve, reject) => {
    const t0 = performance.now();
    const req = http.get({
      host: '127.0.0.1', port: HYDRA_PORT,
      path: '/f/' + sid + '/http://127.0.0.1:' + ORIGIN_PORT + '/blob',
    }, (res) => {
      let received = 0;
      res.on('data', (d) => { received += d.length; });
      res.on('end', () => {
        const secs = (performance.now() - t0) / 1000;
        if (received < BLOB_BYTES) return reject(new Error('short: ' + received));
        resolve({ secs, mbps: received / 1e6 / secs });
      });
    });
    req.on('error', reject);
    req.setTimeout(60000, () => req.destroy(new Error('timeout')));
  });
}

// 8 parallel wisp streams, 4MB each, through hydra
async function wispConcurrent(nStreams, perStreamBytes) {
  const perBlob = BLOB.subarray(0, perStreamBytes);
  // small per-stream blob endpoint
  const t0 = performance.now();
  const workers = [];
  for (let i = 0; i < nStreams; i++) {
    workers.push((async () => {
      const ws = await wsConnect(HYDRA_PORT, '/wisp');
      let received = 0;
      const done = new Promise((r) => { ws._done = r; });
      ws.onmessage = (op, p) => {
        if (p[0] === 0x02) received += p.length - 5;
        if (p[0] === 0x04 && ws._done) ws._done();
      };
      // stream i+2 to avoid clashing with stream 1 elsewhere
      const sid = 100 + i;
      ws.sendMasked(2, wispConnectFrame(sid, 1, ECHO_PORT, '127.0.0.1'));
      await sleep(30);
      const chunk = Buffer.alloc(64 * 1024, 0x44);
      const chunks = Math.ceil(perStreamBytes / chunk.length);
      for (let c = 0; c < chunks; c++) {
        ws.sendMasked(2, wispFrame(0x02, sid, chunk));
        if (c % 8 === 7) await sleep(0); // let CONTINUEs breathe
      }
      await done;
      ws.close();
      return received;
    })());
  }
  const got = await Promise.all(workers);
  const total = got.reduce((a, b) => a + b, 0);
  const secs = (performance.now() - t0) / 1000;
  return { total, secs, mbps: total / 1e6 / secs, perStream: got };
}

// --------------------------------------------------------------------------
// node-datachannel: Pulsar-style WebRTC DataChannel throughput
// --------------------------------------------------------------------------

async function datachannelThroughput(bytes, msgSize) {
  const { PeerConnection } = require('node-datachannel');
  return new Promise((resolve, reject) => {
    try {
      const pc1 = new PeerConnection({ iceServers: [] });
      const pc2 = new PeerConnection({ iceServers: [] });
      let settled = false;
      const cleanup = () => { try { pc1.close(); pc2.close(); } catch (e) { /* ignore */ } };
      pc1.onLocalDescription((d) => { try { pc2.setRemoteDescription(d); } catch (e) { /* ignore */ } });
      pc2.onLocalDescription((d) => { try { pc1.setRemoteDescription(d); } catch (e) { /* ignore */ } });
      pc1.onLocalCandidate((c) => { try { pc2.addRemoteCandidate(c); } catch (e) { /* ignore */ } });
      pc2.onLocalCandidate((c) => { try { pc1.addRemoteCandidate(c); } catch (e) { /* ignore */ } });

      let received = 0;
      let resolveDone = null;
      pc2.onDataChannel((dc) => {
        dc.onMessage((msg) => {
          const n = typeof msg === 'string' ? msg.length : msg.byteLength || msg.length;
          received += n;
          if (received >= bytes && resolveDone) resolveDone();
        });
      });

      const dc = pc1.createDataChannel('bench', { ordered: true });
      dc.onOpen(async () => {
        try {
          const t0 = performance.now();
          const n = Math.ceil(bytes / msgSize);
          const done = new Promise((r) => { resolveDone = r; });
          const sendBinary = dc.sendMessageBinary || dc.sendBinary || dc.send;
          for (let i = 0; i < n; i++) {
            sendBinary.call(dc, chunkBuf(msgSize));
            // backpressure: wait if the send buffer grows too large
            let guard = 0;
            while (dc.bufferedAmount > 4 * 1024 * 1024 && guard < 1e6) {
              await sleep(0);
              guard++;
            }
          }
          await done;
          const secs = (performance.now() - t0) / 1000;
          if (!settled) { settled = true; cleanup(); resolve({ secs, mbps: bytes / 1e6 / secs }); }
        } catch (e) {
          if (!settled) { settled = true; cleanup(); reject(e); }
        }
      });
      dc.onError((e) => {
        if (!settled) { settled = true; cleanup(); reject(new Error('dc error: ' + e)); }
      });
      setTimeout(() => {
        if (!settled) { settled = true; cleanup(); reject(new Error('dc timeout')); }
      }, 90000);
    } catch (e) { reject(e); }
  });
}

const chunkCache = new Map();
function chunkBuf(size) {
  if (!chunkCache.has(size)) chunkCache.set(size, crypto.randomBytes(size));
  return chunkCache.get(size);
}

// --------------------------------------------------------------------------
// reference wisp-js CLIENT against Hydra (interop proof + throughput)
// --------------------------------------------------------------------------

async function wispJsClientDownload(targetPort, wsPath) {
  const { client: wisp } = require('@mercuryworkshop/wisp-js');
  const conn = new wisp.ClientConnection('ws://127.0.0.1:' + targetPort + wsPath);
  await new Promise((r, rej) => {
    conn.onopen = r;
    conn.onerror = () => rej(new Error('wisp-js client connection failed'));
    setTimeout(() => rej(new Error('wisp-js client open timeout')), 8000);
  });
  const t0 = performance.now();
  const stream = conn.create_stream('127.0.0.1', ORIGIN_PORT, 'tcp');
  let received = 0;
  const done = new Promise((r) => { stream.onclose = (reason) => r(reason); });
  stream.onmessage = (data) => { received += data.byteLength; };
  stream.send(new TextEncoder().encode('GET /blob HTTP/1.0\r\n\r\n'));
  const timeout = sleep(60000).then(() => 'timeout');
  const reason = await Promise.race([done, timeout]);
  conn.close();
  const secs = (performance.now() - t0) / 1000;
  if (received < BLOB_BYTES) throw new Error('wisp-js client short download: ' + received + ' reason=' + reason);
  return { secs, mbps: received / 1e6 / secs, reason };
}

async function wispJsClientEcho(targetPort, wsPath) {
  const { client: wisp } = require('@mercuryworkshop/wisp-js');
  const conn = new wisp.ClientConnection('ws://127.0.0.1:' + targetPort + wsPath);
  await new Promise((r, rej) => {
    conn.onopen = r;
    conn.onerror = () => rej(new Error('wisp-js client connection failed'));
    setTimeout(() => rej(new Error('wisp-js client open timeout')), 8000);
  });
  const stream = conn.create_stream('127.0.0.1', ECHO_PORT, 'tcp');
  const got = new Promise((r) => { stream.onmessage = (d) => r(new TextDecoder().decode(d)); });
  stream.send(new TextEncoder().encode('inter-echo'));
  const reply = await Promise.race([got, sleep(5000).then(() => null)]);
  conn.close();
  return reply;
}

// --------------------------------------------------------------------------
// run everything
// --------------------------------------------------------------------------

async function bestOf(fn, n) {
  const results = [];
  for (let i = 0; i < n; i++) results.push(await fn());
  const mbps = results.map((r) => r.mbps);
  return {
    best: Math.max(...mbps).toFixed(1),
    mean: (mbps.reduce((a, b) => a + b, 0) / mbps.length).toFixed(1),
  };
}

async function main() {
  console.log('starting benchmark infrastructure...');
  await startOrigin();
  await startTcpEcho();
  await startHydraServer(HYDRA_PORT, '127.0.0.1');
  const wispJsProc = startWispJsServer();
  const wispJsUp = await waitForPort(WISPJS_PORT, 20000);
  if (!wispJsUp) { console.log('!! wisp-js server failed to start'); }

  // Rust core + Bun edge
  const coreProc = spawn(path.join(__dirname, '..', 'core', 'target', 'release', 'hydra-core'),
    ['--ports', String(CORE_PORT), '--workers', '4'], { stdio: ['ignore', 'ignore', 'ignore'] });
  const coreUp = await waitForPort(CORE_PORT, 20000);
  if (!coreUp) { console.log('!! rust core failed to start'); }
  const bunProc = spawn('bun', [path.join(__dirname, '..', 'hydra-edge-bun.js'), String(BUN_PORT)],
    { stdio: ['ignore', 'ignore', 'ignore'] });
  const bunUp = await waitForPort(BUN_PORT, 20000);
  if (!bunUp) { console.log('!! bun edge failed to start'); }

  // session for the HTTP-path benchmarks
  const sid = await new Promise((r) => {
    const rq = http.request({ host: '127.0.0.1', port: HYDRA_PORT, path: '/api/session', method: 'POST' }, (res) => {
      let b = '';
      res.on('data', (d) => (b += d));
      res.on('end', () => r(JSON.parse(b).sid));
    });
    rq.end();
  });

  const out = { meta: {}, results: {} };
  out.meta = {
    date: new Date().toISOString(),
    node: process.version,
    blobMB: BLOB_BYTES / 1e6,
    rttSamples: 200,
    wispJs: wispJsUp ? '@mercuryworkshop/wisp-js@0.5.4' : 'unavailable',
  };

  // warmup
  console.log('warmup...');
  await wispDownload(HYDRA_PORT, '/wisp').catch(() => {});
  if (wispJsUp) await wispDownload(WISPJS_PORT, '/').catch(() => {});

  const L = [];
  const line = (s) => { console.log(s); L.push(s); };

  console.log('\n=== interop (reference wisp-js client) ===');
  const interopHydra = wispJsUp ? await wispJsClientEcho(HYDRA_PORT, '/wisp').catch((e) => 'ERR: ' + e.message) : 'skipped';
  const interopRef = wispJsUp ? await wispJsClientEcho(WISPJS_PORT, '/').catch((e) => 'ERR: ' + e.message) : 'skipped';
  line('wisp-js client -> hydra wisp endpoint : echo = ' + JSON.stringify(interopHydra));
  line('wisp-js client -> wisp-js reference   : echo = ' + JSON.stringify(interopRef));
  out.results.interop = { hydra: interopHydra, reference: interopRef };

  console.log('\n=== throughput, 32MB download (3 runs each; best/mean MB/s) ===');

  out.results.throughput = {};
  const tDirect = await bestOf(() => directTcpDownload(), 3);
  line('direct TCP (baseline floor)      : ' + tDirect.best + ' / ' + tDirect.mean + ' MB/s');

  const tHttp = await bestOf(() => directHttpDownload(), 3);
  line('direct HTTP (node client)        : ' + tHttp.best + ' / ' + tHttp.mean + ' MB/s');

  const tHydraHttp = await bestOf(() => hydraHttpDownload(sid), 3);
  line('hydra HTTP proxy path (/f/...)   : ' + tHydraHttp.best + ' / ' + tHydraHttp.mean + ' MB/s');

  const tHydraWisp = await bestOf(() => wispDownload(HYDRA_PORT, '/wisp'), 3);
  line('hydra WISP endpoint (own client) : ' + tHydraWisp.best + ' / ' + tHydraWisp.mean + ' MB/s');

  if (coreUp) {
    const tCoreHydra = await bestOf(() => hydraDownload(CORE_PORT, '/hydra'), 3);
    line('HYDRA v1 on RUST CORE            : ' + tCoreHydra.best + ' / ' + tCoreHydra.mean + ' MB/s');
    const tCoreWisp = await bestOf(() => wispDownload(CORE_PORT, '/wisp'), 3);
    line('WISP on RUST CORE                 : ' + tCoreWisp.best + ' / ' + tCoreWisp.mean + ' MB/s');
    out.results.throughput.coreHydra = tCoreHydra;
    out.results.throughput.coreWisp = tCoreWisp;
  }
  if (bunUp) {
    const tBunHydra = await bestOf(() => hydraDownload(BUN_PORT, '/hydra'), 3);
    line('HYDRA v1 on BUN EDGE (native WS)  : ' + tBunHydra.best + ' / ' + tBunHydra.mean + ' MB/s');
    out.results.throughput.bunHydra = tBunHydra;
  }
  {
    const tNodeHydra = await bestOf(() => hydraDownload(HYDRA_PORT, '/hydra'), 3);
    line('HYDRA v1 on NODE EDGE              : ' + tNodeHydra.best + ' / ' + tNodeHydra.mean + ' MB/s');
    out.results.throughput.nodeHydra = tNodeHydra;
  }
  if (wispJsUp) {
    // the third-party reference server is flaky under repeated load in this
    // sandbox; treat its numbers as best-effort
    let tRefWisp = null;
    try {
      tRefWisp = await bestOf(() => wispDownload(WISPJS_PORT, '/'), 3);
      line('wisp-js reference server (own)   : ' + tRefWisp.best + ' / ' + tRefWisp.mean + ' MB/s');
      out.results.throughput.referenceWisp = tRefWisp;
    } catch (e) {
      line('wisp-js reference server (own)   : ERR ' + e.message);
      out.results.throughput.referenceWisp = { error: e.message };
    }
    const tRefClientHydra = await bestOf(() => wispJsClientDownload(HYDRA_PORT, '/wisp'), 2).catch((e) => ({ best: 'ERR', mean: e.message }));
    line('hydra WISP + reference client    : ' + tRefClientHydra.best + ' / ' + tRefClientHydra.mean + ' MB/s');
    out.results.throughput.hydraViaRefClient = tRefClientHydra;
  }

  console.log('\n=== RTT, 200 x 64B echo (mean / median / p95, ms) ===');
  const rDirect = await directTcpRtt(200);
  line('direct TCP                       : ' + rDirect.mean.toFixed(3) + ' / ' + rDirect.median.toFixed(3) + ' / ' + rDirect.p95.toFixed(3));
  const rHydra = await wispRtt(HYDRA_PORT, '/wisp', 200);
  line('hydra WISP                       : ' + rHydra.mean.toFixed(3) + ' / ' + rHydra.median.toFixed(3) + ' / ' + rHydra.p95.toFixed(3));
  let rRef = null;
  if (wispJsUp) {
    try {
      rRef = await wispRtt(WISPJS_PORT, '/', 200);
      line('wisp-js reference                : ' + rRef.mean.toFixed(3) + ' / ' + rRef.median.toFixed(3) + ' / ' + rRef.p95.toFixed(3));
    } catch (e) {
      line('wisp-js reference                : ERR ' + e.message);
    }
  }
  const rtt = { directTcp: rDirect, hydraWisp: rHydra, referenceWisp: rRef };
  if (coreUp) {
    const rCore = await hydraRtt(CORE_PORT, '/hydra', 200);
    line('HYDRA v1 rust core                : ' + rCore.mean.toFixed(3) + ' / ' + rCore.median.toFixed(3) + ' / ' + rCore.p95.toFixed(3));
    rtt.coreHydra = rCore;
  }
  if (bunUp) {
    const rBun = await hydraRtt(BUN_PORT, '/hydra', 200);
    line('HYDRA v1 bun edge                 : ' + rBun.mean.toFixed(3) + ' / ' + rBun.median.toFixed(3) + ' / ' + rBun.p95.toFixed(3));
    rtt.bunHydra = rBun;
  }
  {
    const rNode = await hydraRtt(HYDRA_PORT, '/hydra', 200);
    line('HYDRA v1 node edge                : ' + rNode.mean.toFixed(3) + ' / ' + rNode.median.toFixed(3) + ' / ' + rNode.p95.toFixed(3));
    rtt.nodeHydra = rNode;
  }
  out.results.rtt = rtt;

  console.log('\n=== concurrency: 8 parallel WISP streams x 4MB through hydra ===');
  const conc = await wispConcurrent(8, 4 * 1024 * 1024);
  line('aggregate: ' + conc.mbps.toFixed(1) + ' MB/s (' + (conc.total / 1e6).toFixed(0) + 'MB in ' + conc.secs.toFixed(2) + 's)');
  out.results.concurrency8 = { mbps: +conc.mbps.toFixed(1), total: conc.total, secs: +conc.secs.toFixed(2) };

  console.log('\n=== Pulsar-style transport: WebRTC DataChannel (DTLS/SCTP, node-datachannel) ===');
  try {
    const dc = await datachannelThroughput(BLOB_BYTES, 16 * 1024);
    line('datachannel 16KB msgs, 32MB      : ' + dc.mbps.toFixed(1) + ' MB/s (' + dc.secs.toFixed(2) + 's)');
    out.results.datachannel16k = { mbps: +dc.mbps.toFixed(1), secs: +dc.secs.toFixed(2) };
    const dc2 = await datachannelThroughput(BLOB_BYTES, 256 * 1024);
    line('datachannel 256KB msgs, 32MB     : ' + dc2.mbps.toFixed(1) + ' MB/s (' + dc2.secs.toFixed(2) + 's)');
    out.results.datachannel256k = { mbps: +dc2.mbps.toFixed(1), secs: +dc2.secs.toFixed(2) };
  } catch (e) {
    line('datachannel benchmark failed: ' + e.message);
    out.results.datachannel = { error: e.message };
  }

  out.results.rss = { mb: (process.memoryUsage().rss / 1e6).toFixed(0) };

  fs.writeFileSync(path.join(__dirname, 'bench-results.json'), JSON.stringify(out, null, 2));
  fs.writeFileSync(path.join(__dirname, 'bench-results.txt'), L.join('\n') + '\n');
  console.log('\nsaved bench-results.json / bench-results.txt');

  try { wispJsProc.kill(); } catch (e) { /* ignore */ }
  try { coreProc.kill(); } catch (e) { /* ignore */ }
  try { bunProc.kill(); } catch (e) { /* ignore */ }
  process.exit(0);
}

main().catch((e) => { console.error('fatal:', e); process.exit(1); });
