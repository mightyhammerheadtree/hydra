// quick throughput check: 32MB through HYDRA v1 and WISP on the Rust core
'use strict';
const net = require('net');
const http = require('http');
const crypto = require('crypto');
const { spawn } = require('child_process');
const CORE = 8094, ORIGIN = 8090;
const BLOB = 32 * 1024 * 1024;

function wsConnect(port, wsPath) {
  return new Promise((resolve, reject) => {
    const key = crypto.randomBytes(16).toString('base64');
    const sock = net.connect(port, '127.0.0.1', () => {
      sock.write('GET ' + wsPath + ' HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ' + key + '\r\nSec-WebSocket-Version: 13\r\n\r\n');
    });
    sock.setNoDelay(true);
    let acc = Buffer.alloc(0);
    function onData(chunk) {
      acc = Buffer.concat([acc, chunk]);
      const idx = acc.indexOf('\r\n\r\n');
      if (idx === -1) return;
      sock.off('data', onData);
      const rest = acc.subarray(idx + 4);
      const ws = {
        onmessage: null,
        sendMasked(op, payload) {
          const mask = crypto.randomBytes(4);
          const header = Buffer.alloc(14); let hlen = 2;
          header[0] = 0x80 | (op & 0x0f);
          const len = payload.length;
          if (len < 126) header[1] = 0x80 | len;
          else if (len < 65536) { header[1] = 0x80 | 126; header.writeUInt16BE(len, 2); hlen = 4; }
          else { header[1] = 0x80 | 127; header.writeBigUInt64BE(BigInt(len), 2); hlen = 10; }
          const masked = Buffer.allocUnsafe(len);
          for (let i = 0; i < len; i++) masked[i] = payload[i] ^ mask[i & 3];
          sock.write(Buffer.concat([header.subarray(0, hlen), mask, masked]));
        },
        close() { sock.destroy(); },
      };
      let buf = rest;
      sock.on('data', (d) => {
        buf = Buffer.concat([buf, d]);
        for (;;) {
          if (buf.length < 2) return;
          let len = buf[1] & 0x7f, off = 2;
          if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
          else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
          if (buf.length < off + len) return;
          const p = Buffer.from(buf.subarray(off, off + len));
          buf = buf.subarray(off + len);
          if (ws.onmessage) ws.onmessage(2, p);
        }
      });
      resolve(ws);
    }
    sock.on('data', onData);
    sock.on('error', reject);
  });
}
function hConnect(sid, proto, prio, port, host) {
  const b = Buffer.alloc(5 + 6 + host.length);
  b[0] = 0x01; b.writeUInt32LE(sid, 1);
  b[5] = proto; b[6] = prio; b.writeUInt16LE(port, 7); b.writeUInt16LE(host.length, 9);
  b.write(host, 11, 'utf8');
  return b;
}
function hData(sid, data) {
  const b = Buffer.alloc(9 + data.length);
  b[0] = 0x02; b.writeUInt32LE(sid, 1); b.writeUInt32LE(data.length, 5); data.copy(b, 9);
  return b;
}
function hAck(sid, n) {
  const b = Buffer.alloc(9);
  b[0] = 0x03; b.writeUInt32LE(sid, 1); b.writeUInt32LE(n, 5);
  return b;
}
function wConnect(sid, port, host) {
  const b = Buffer.alloc(8 + host.length);
  b[0] = 0x01; b.writeUInt32LE(sid, 1); b[5] = 1; b.writeUInt16LE(port, 6); b.write(host, 8, 'utf8');
  return b;
}
function wData(sid, data) {
  const b = Buffer.alloc(5 + data.length);
  b[0] = 0x02; b.writeUInt32LE(sid, 1); data.copy(b, 5);
  return b;
}
function parseHydra(buf, out) {
  let off = 0;
  while (off + 5 <= buf.length) {
    const type = buf[off], sid = buf.readUInt32LE(off + 1);
    const rest = buf.subarray(off + 5);
    if (type === 0x02) {
      if (rest.length < 4) break;
      const dlen = rest.readUInt32LE(0);
      if (rest.length < 4 + dlen) break;
      out.push({ type, sid, data: rest.subarray(4, 4 + dlen) });
      off += 9 + dlen; continue;
    }
    if (type === 0x03) { out.push({ type, sid, data: rest.subarray(0, 4) }); off += 9; continue; }
    out.push({ type, sid, data: rest }); off += 5 + rest.length; break;
  }
  return off;
}
async function downloadOnce(port, path, mode) {
  const ws = await wsConnect(port, path);
  let received = 0, unacked = 0;
  const t0 = performance.now();
  ws.onmessage = (op, p) => {
    if (mode === 'hydra') {
      const frames = []; parseHydra(p, frames);
      for (const f of frames) {
        if (f.type === 0x02) {
          received += f.data.length;
          if ((unacked += f.data.length) >= 65536) { ws.sendMasked(2, hAck(1, unacked)); unacked = 0; }
        } else if (f.type === 0x09) {
          ws.sendMasked(2, hData(1, Buffer.from('GET /blob HTTP/1.0\r\n\r\n')));
        }
      }
    } else {
      if (p[0] === 0x02) {
        received += p.length - 5;
        if (received % (1024 * 1024) < 70000) { /* nothing: wisp has no acks */ }
      }
    }
  };
  if (mode === 'hydra') ws.sendMasked(2, hConnect(1, 1, 0, ORIGIN, '127.0.0.1'));
  else {
    ws.sendMasked(2, wConnect(1, ORIGIN, '127.0.0.1'));
    ws.sendMasked(2, wData(1, Buffer.from('GET /blob HTTP/1.0\r\n\r\n')));
  }
  const deadline = Date.now() + 60000;
  while (Date.now() < deadline && received < BLOB) await new Promise((r) => setTimeout(r, 25));
  ws.close();
  const secs = (performance.now() - t0) / 1000;
  if (received < BLOB) throw new Error('short: ' + received);
  return received / 1e6 / secs;
}
(async () => {
  const blob = crypto.randomBytes(BLOB);
  http.createServer((req, res) => {
    if (req.url.split('?')[0] === '/blob') { res.writeHead(200, { 'content-length': BLOB }); res.end(blob); return; }
    res.writeHead(404); res.end();
  }).listen(ORIGIN, '127.0.0.1');
  const core = spawn(__dirname + '/../core/target/release/hydra-core', ['--ports', String(CORE), '--workers', '4'], { stdio: 'ignore' });
  await new Promise((r) => setTimeout(r, 500));
  for (const mode of ['hydra', 'wisp', 'hydra', 'wisp', 'hydra', 'wisp']) {
    const mbps = await downloadOnce(CORE, mode === 'hydra' ? '/hydra' : '/wisp', mode);
    console.log(mode.toUpperCase().padEnd(5) + ' ' + mbps.toFixed(0) + ' MB/s');
  }
  core.kill();
  process.exit(0);
})();
