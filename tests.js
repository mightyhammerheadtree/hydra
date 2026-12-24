/*
 * Hydra end-to-end test suite.
 * Starts hydra-server + test-site + TCP/UDP echo servers, then checks:
 *   - HTTP proxy path: HTML injection, CSP stripping, cookie jar, redirects,
 *     gzip decode+rewrite, CSS rewrite, POST bodies, referer rewrite,
 *     binary passthrough, auto-session on unknown sid, error pages
 *   - document.cookie + storage APIs
 *   - WISP protocol: TCP relay, flow control, big transfer, UDP relay
 *   - WebSocket tunneling
 * Exit code 0 = all pass.
 */
'use strict';

const http = require('http');
const net = require('net');
const dgram = require('dgram');
const crypto = require('crypto');
const assert = require('assert');

const { startHydraServer, attachWS, makeFrame, wispFrame } = require('./hydra-server');
const { startTestSite, BIN } = require('./test-site');

const HYDRA_PORT = 8080;
const SITE_PORT = 8081;
const TCP_ECHO_PORT = 8082;
const UDP_ECHO_PORT = 8083;

const results = [];
function test(name, fn) {
  return Promise.resolve()
    .then(fn)
    .then(() => { results.push(['PASS', name]); console.log('  PASS  ' + name); })
    .catch((e) => { results.push(['FAIL', name + ' :: ' + e.message]); console.log('  FAIL  ' + name + ' :: ' + e.message); });
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function req(port, path, opts) {
  opts = opts || {};
  return new Promise((resolve, reject) => {
    const r = http.request({
      host: '127.0.0.1', port, path,
      method: opts.method || 'GET',
      headers: opts.headers || {},
    }, (res) => {
      const parts = [];
      res.on('data', (d) => parts.push(d));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(parts) }));
    });
    r.on('error', reject);
    r.setTimeout(15000, () => { r.destroy(new Error('timeout')); });
    if (opts.body) r.write(opts.body);
    r.end();
  });
}

// minimal hand-rolled WebSocket CLIENT (for wisp + tunnel tests)
function wsConnect(port, path) {
  return new Promise((resolve, reject) => {
    const key = crypto.randomBytes(16).toString('base64');
    const sock = net.connect(port, '127.0.0.1', () => {
      sock.write(
        'GET ' + path + ' HTTP/1.1\r\n' +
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
      const head = acc.subarray(0, idx).toString('latin1');
      const status = head.split('\r\n')[0];
      if (!/^HTTP\/1\.[01] 101/.test(status)) {
        sock.destroy();
        reject(new Error('ws handshake failed: ' + status));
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

async function main() {
  console.log('starting servers...');
  await startHydraServer(HYDRA_PORT, '127.0.0.1');
  await startTestSite(SITE_PORT);

  // TCP echo
  const tcpEcho = net.createServer((sock) => {
    sock.setNoDelay(true);
    sock.on('data', (d) => sock.write(d));
  });
  await new Promise((r) => tcpEcho.listen(TCP_ECHO_PORT, '127.0.0.1', r));

  // UDP echo
  const udpEcho = dgram.createSocket('udp4');
  udpEcho.on('message', (msg, rinfo) => udpEcho.send(msg, rinfo.port, rinfo.address));
  await new Promise((r) => udpEcho.bind(UDP_ECHO_PORT, '127.0.0.1', r));

  console.log('running tests...\n');

  // -- session ---------------------------------------------------------
  let SID = '';
  await test('POST /api/session returns 16-hex sid', async () => {
    const r = await req(HYDRA_PORT, '/api/session', { method: 'POST' });
    assert.strictEqual(r.status, 200);
    const j = JSON.parse(r.body.toString());
    assert.ok(/^[a-f0-9]{16}$/.test(j.sid), 'bad sid: ' + j.sid);
    SID = j.sid;
  });

  // -- frontend + inject assets -----------------------------------------
  await test('GET / serves the single-file frontend', async () => {
    const r = await req(HYDRA_PORT, '/');
    assert.strictEqual(r.status, 200);
    assert.ok(r.body.toString().includes('HYDRA'));
    assert.ok(r.body.toString().includes('<!DOCTYPE html>'));
  });
  await test('GET /inject.js serves the rewriter', async () => {
    const r = await req(HYDRA_PORT, '/inject.js');
    assert.strictEqual(r.status, 200);
    assert.ok(r.headers['content-type'].includes('javascript'));
    assert.ok(r.body.toString().includes('__HYDRA_INJECTED__'));
  });

  // -- HTML proxy path ---------------------------------------------------
  const base = 'http://127.0.0.1:' + SITE_PORT;
  let pageBody = null;
  await test('proxied HTML gets inject.js + cookie snapshot + CSP meta stripped', async () => {
    const r = await req(HYDRA_PORT, '/f/' + SID + '/' + base + '/');
    assert.strictEqual(r.status, 200);
    const s = r.body.toString();
    pageBody = s;
    assert.ok(s.includes('__HYDRA_INJECTED__'), 'inline inject script missing');
    assert.ok(!s.includes('<script src="/inject.js"></script>'), 'external inject tag should be inlined');
    assert.ok(s.includes('window.__HYDRA_COOKIES='), 'cookie snapshot missing');
    assert.ok(!s.includes('<meta http-equiv="content-security-policy"'), 'CSP meta not stripped');
    assert.ok(s.includes('Hydra test page'));
    // injection must come before the first page script
    assert.ok(s.indexOf('__HYDRA_INJECTED__') < s.indexOf('/app.js'));
  });

  await test('CSS gets url() rewritten into proxy space', async () => {
    const r = await req(HYDRA_PORT, '/f/' + SID + '/' + base + '/style.css');
    assert.strictEqual(r.status, 200);
    const s = r.body.toString();
    assert.ok(s.includes('url(/f/' + SID + '/' + base + '/img.svg)'), 'css url not rewritten: ' + s);
  });

  await test('DDG-like patterns: unquoted attrs, inline <style> fonts, permissions-policy', async () => {
    const r = await req(HYDRA_PORT, '/f/' + SID + '/' + base + '/ddg-like');
    assert.strictEqual(r.status, 200);
    const s = r.body.toString();
    assert.ok(s.includes('src="/f/' + SID + '/' + base + '/s.js"'), 'unquoted src not rewritten: ' + s.slice(0, 500));
    assert.ok(s.includes('url(/f/' + SID + '/' + base + '/static-assets/font/DuckSans.woff2)'), 'inline style font url not rewritten');
    assert.ok(s.includes('href="/f/' + SID + '/' + base + '/static-assets/font/DuckSans.woff2"'), 'preload font href not rewritten');
    const pp = r.headers['permissions-policy'] || '';
    assert.ok(!/interest-cohort/i.test(pp), 'interest-cohort not stripped: ' + pp);
    assert.ok(pp.includes('camera='), 'other permissions-policy directives lost: ' + pp);
  });

  await test('cookie jar: Set-Cookie captured and replayed to upstream', async () => {
    await req(HYDRA_PORT, '/f/' + SID + '/' + base + '/'); // sets site=hydra
    const r = await req(HYDRA_PORT, '/f/' + SID + '/' + base + '/read-cookies');
    assert.strictEqual(r.status, 200);
    assert.ok(r.body.toString().includes('site=hydra'), 'cookie not replayed: ' + r.body.toString());
  });

  await test('document.cookie bridge merges into the jar', async () => {
    const r = await req(HYDRA_PORT, '/api/cookies', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ sid: SID, url: base + '/', cookie: 'docset=42' }),
    });
    assert.strictEqual(r.status, 200);
    const r2 = await req(HYDRA_PORT, '/f/' + SID + '/' + base + '/read-cookies');
    const s = r2.body.toString();
    assert.ok(s.includes('docset=42'), 'document cookie not merged: ' + s);
    assert.ok(s.includes('site=hydra'), 'original cookie lost');
  });

  await test('3xx Location header rewritten to proxy path', async () => {
    const r = await req(HYDRA_PORT, '/f/' + SID + '/' + base + '/redirect');
    assert.strictEqual(r.status, 302);
    assert.strictEqual(r.headers.location, '/f/' + SID + '/' + base + '/');
  });

  await test('POST body forwarded to upstream', async () => {
    const r = await req(HYDRA_PORT, '/f/' + SID + '/' + base + '/submit', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: 'q=formtest&extra=1',
    });
    assert.strictEqual(r.status, 200);
    assert.ok(r.body.toString().includes('SUBMITTED'));
    assert.ok(r.body.toString().includes('q=formtest'));
  });

  await test('Referer/Origin rewritten to target space', async () => {
    const referer = 'http://127.0.0.1:' + HYDRA_PORT + '/f/' + SID + '/' + base + '/page';
    const r = await req(HYDRA_PORT, '/f/' + SID + '/' + base + '/echo-headers', {
      headers: { referer, origin: 'http://127.0.0.1:' + HYDRA_PORT },
    });
    const j = JSON.parse(r.body.toString());
    assert.strictEqual(j.referer, base + '/page', 'referer: ' + j.referer);
    assert.strictEqual(j.origin, base, 'origin: ' + j.origin);
  });

  await test('gzip response decoded and rewritten', async () => {
    const r = await req(HYDRA_PORT, '/f/' + SID + '/' + base + '/gzip', {
      headers: { 'accept-encoding': 'gzip' },
    });
    assert.strictEqual(r.status, 200);
    const s = r.body.toString();
    assert.ok(s.includes('gzip page'), 'gzip body not decoded');
    assert.ok(s.includes('/inject.js'), 'gzip html not rewritten');
    assert.strictEqual(r.headers['content-encoding'], undefined);
  });

  await test('binary payload streams through byte-identical', async () => {
    const r = await req(HYDRA_PORT, '/f/' + SID + '/' + base + '/bin');
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.headers['content-type'], 'application/octet-stream');
    assert.ok(Buffer.compare(r.body, BIN) === 0, 'binary payload corrupted');
    assert.strictEqual(r.body.length, 1024);
  });

  await test('unknown sid auto-creates a session', async () => {
    const r = await req(HYDRA_PORT, '/f/0123456789abcdef/' + base + '/');
    assert.strictEqual(r.status, 200);
    assert.ok(r.body.toString().includes('Hydra test page'));
  });

  await test('unreachable upstream produces styled 502 error page', async () => {
    const r = await req(HYDRA_PORT, '/f/' + SID + '/http://127.0.0.1:9/');
    assert.strictEqual(r.status, 502);
    assert.ok(r.body.toString().includes('Hydra proxy error'));
  });

  await test('non-http protocol rejected with 400', async () => {
    const r = await req(HYDRA_PORT, '/f/' + SID + '/ftp://example.com/x');
    assert.strictEqual(r.status, 400);
  });

  // -- storage + stats ----------------------------------------------------
  await test('localStorage shim persists via /api/storage', async () => {
    const r = await req(HYDRA_PORT, '/api/storage', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ sid: SID, origin: base, key: 'k1', value: 'v1' }),
    });
    assert.strictEqual(r.status, 200);
    const r2 = await req(HYDRA_PORT, '/api/storage?sid=' + SID + '&origin=' + encodeURIComponent(base) + '&key=k1');
    const j = JSON.parse(r2.body.toString());
    assert.strictEqual(j.k1, 'v1');
  });

  await test('GET /api/stats reports live counters', async () => {
    const r = await req(HYDRA_PORT, '/api/stats');
    const j = JSON.parse(r.body.toString());
    assert.ok(j.http.requests > 0);
    assert.ok(j.uptime >= 0);
  });

  // -- WISP protocol ------------------------------------------------------
  await test('WISP: TCP CONNECT + DATA echo; client CLOSE ends stream', async () => {
    const ws = await wsConnect(HYDRA_PORT, '/wisp');
    const frames = [];
    ws.onmessage = (op, p) => frames.push(p);
    ws.sendMasked(2, wispConnectFrame(1, 1, TCP_ECHO_PORT, '127.0.0.1'));
    await sleep(50);
    ws.sendMasked(2, wispFrame(0x02, 1, Buffer.from('ping')));
    await sleep(200);
    const dataFrame = frames.find((p) => p[0] === 0x02 && p.readUInt32LE(1) === 1);
    assert.ok(dataFrame, 'no DATA frame received');
    assert.strictEqual(dataFrame.subarray(5).toString(), 'ping', 'echo mismatch');
    // per the reference wisp servers, a client CLOSE gets no reply — the
    // stream must simply be gone: further DATA is ignored
    ws.sendMasked(2, wispFrame(0x04, 1, Buffer.from([0x01])));
    await sleep(100);
    ws.sendMasked(2, wispFrame(0x02, 1, Buffer.from('after-close')));
    await sleep(200);
    const echoCount = frames.filter((p) => p[0] === 0x02 && p.readUInt32LE(1) === 1).length;
    assert.strictEqual(echoCount, 1, 'stream not closed (echo continued after CLOSE)');
    ws.close();
  });

  await test('WISP: server-initiated close emits CLOSE frame (reason 0x01)', async () => {
    const closer = net.createServer((s) => s.end());
    await new Promise((r) => closer.listen(8084, '127.0.0.1', r));
    const ws = await wsConnect(HYDRA_PORT, '/wisp');
    const frames = [];
    ws.onmessage = (op, p) => frames.push(p);
    ws.sendMasked(2, wispConnectFrame(1, 1, 8084, '127.0.0.1'));
    const deadline = Date.now() + 5000;
    let closeFrame = null;
    while (Date.now() < deadline && !closeFrame) {
      await sleep(100);
      closeFrame = frames.find((p) => p[0] === 0x04 && p.length >= 6 && p.readUInt32LE(1) === 1);
    }
    assert.ok(closeFrame, 'no CLOSE frame received');
    assert.strictEqual(closeFrame[5], 0x01, 'expected reason 0x01 (normal close)');
    closer.close();
    ws.close();
  });

  await test('WISP: 512KB transfer with flow control (CONTINUE frames)', async () => {
    const ws = await wsConnect(HYDRA_PORT, '/wisp');
    const frames = [];
    ws.onmessage = (op, p) => frames.push(p);
    ws.sendMasked(2, wispConnectFrame(7, 1, TCP_ECHO_PORT, '127.0.0.1'));
    await sleep(50);
    const chunk = Buffer.alloc(64 * 1024, 0x41);
    let sent = 0;
    for (let i = 0; i < 8; i++) {
      ws.sendMasked(2, wispFrame(0x02, 7, chunk));
      sent += chunk.length;
    }
    // read until 512KB echoed back
    const deadline = Date.now() + 15000;
    let received = 0;
    while (Date.now() < deadline) {
      await sleep(100);
      received = 0;
      let continues = 0;
      for (const p of frames) {
        if (p[0] === 0x02 && p.readUInt32LE(1) === 7) received += p.length - 5;
        if (p[0] === 0x03 && p.readUInt32LE(1) === 7) continues++;
      }
      if (received >= sent && continues > 0) break;
    }
    assert.strictEqual(received, sent, 'received ' + received + ' of ' + sent);
    let continues = 0;
    for (const p of frames) if (p[0] === 0x03 && p.readUInt32LE(1) === 7) continues++;
    assert.ok(continues > 0, 'no CONTINUE (flow control) frames seen');
    ws.sendMasked(2, wispFrame(0x04, 7, Buffer.from([0x01])));
    ws.close();
  });

  await test('WISP: UDP CONNECT + DATA relay', async () => {
    const ws = await wsConnect(HYDRA_PORT, '/wisp');
    const frames = [];
    ws.onmessage = (op, p) => frames.push(p);
    ws.sendMasked(2, wispConnectFrame(3, 2, UDP_ECHO_PORT, '127.0.0.1'));
    await sleep(150); // wait for dns lookup + bind
    const payload = Buffer.alloc(6 + 'udpping'.length);
    payload.writeUInt32LE((((127) << 24) | (0 << 16) | (0 << 8) | 1) >>> 0, 0);
    payload.writeUInt16LE(UDP_ECHO_PORT, 4);
    payload.write('udpping', 6, 'utf8');
    ws.sendMasked(2, wispFrame(0x02, 3, payload));
    const deadline = Date.now() + 5000;
    let found = null;
    while (Date.now() < deadline && !found) {
      await sleep(100);
      found = frames.find((p) => p[0] === 0x02 && p.readUInt32LE(1) === 3 && p.subarray(11).toString() === 'udpping');
    }
    assert.ok(found, 'no UDP echo received');
    assert.strictEqual(found.readUInt16LE(9), UDP_ECHO_PORT, 'udp reply port wrong');
    ws.close();
  });

  // -- WebSocket tunnel -----------------------------------------------------
  await test('WS tunnel: browser-style client -> proxied remote echo', async () => {
    const ws = await wsConnect(HYDRA_PORT, '/f/' + SID + '/ws/' + encodeURIComponent('ws://127.0.0.1:' + SITE_PORT + '/echo'));
    const got = [];
    ws.onmessage = (op, p) => got.push([op, p]);
    ws.sendMasked(1, Buffer.from('hello'));
    const deadline = Date.now() + 5000;
    while (Date.now() < deadline && got.length === 0) await sleep(50);
    assert.ok(got.length, 'no echo through tunnel');
    assert.strictEqual(got[0][0], 1, 'opcode not text');
    assert.strictEqual(got[0][1].toString(), 'hello');
    // binary frames too
    const bin = crypto.randomBytes(64);
    ws.sendMasked(2, bin);
    let binOk = false;
    const d2 = Date.now() + 5000;
    while (Date.now() < d2 && !binOk) {
      await sleep(50);
      binOk = got.some((g) => g[0] === 2 && Buffer.compare(g[1], bin) === 0);
    }
    assert.ok(binOk, 'binary frame not echoed');
    ws.close();
  });

  // -- summary --------------------------------------------------------------
  const fails = results.filter((r) => r[0] === 'FAIL').length;
  console.log('\n' + (results.length - fails) + '/' + results.length + ' passed' + (fails ? ', ' + fails + ' FAILED' : ''));
  process.exit(fails ? 1 : 0);
}

main().catch((e) => { console.error('fatal:', e); process.exit(1); });
