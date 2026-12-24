#!/usr/bin/env node
// Tiny UDP echo server for testing the wtwisp demo's UDP path.
//   node wtwisp/udp-echo.ts [port]   (default 9999, binds 127.0.0.1)
import dgram from 'node:dgram';

const port = Number(process.argv[2] || 9999);
const host = process.argv[3] || '127.0.0.1';
const sock = dgram.createSocket('udp4');
sock.on('message', (msg, rinfo) => {
  sock.send(msg, rinfo.port, rinfo.address);
});
sock.on('error', (e: Error) => { console.error('[udp-echo]', e.message); process.exit(1); });
sock.bind(port, host, () => console.log(`[udp-echo] listening on ${host}:${port}`));
process.on('SIGINT', () => { sock.close(() => process.exit(0)); });
