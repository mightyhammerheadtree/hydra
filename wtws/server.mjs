#!/usr/bin/env node
// WTWS Node server — WebTransport (TCP + UDP) relay with a demo page.
//
//   node wtws/server.mjs [--host 0.0.0.0] [--port 4433]
//                        [--demo-host 127.0.0.1] [--demo-port 8080]
//                        [--token SECRET] [--deny-private]
//                        [--key-file wtws-key.pem] [--cert-file wtws-cert.pem]
//
// Zero-compile install: the WebTransport stack ships as a prebuilt native
// addon (@webtransport-bun/webtransport). `npm install` is all users need —
// no Go/Rust toolchain. The Go scaffold in this folder is a later, faster
// backend with the same wire protocol and the same client files.
import http from 'node:http';
import { readFileSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { loadOrCreateCert } from './cert.mjs';
import { handleWtSession } from './session.mjs';

const CLIENT_DIR = fileURLToPath(new URL('./client/', import.meta.url));

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) { out._.push(a); continue; }
    const eq = a.indexOf('=');
    if (eq >= 0) { out[a.slice(2, eq)] = a.slice(eq + 1); continue; }
    const key = a.slice(2);
    const next = argv[i + 1];
    if (next !== undefined && !next.startsWith('--')) { out[key] = next; i++; }
    else out[key] = true;
  }
  return out;
}

const isLoopbackHost = (h) =>
  h === '127.0.0.1' || h === '::1' || h === 'localhost';

// Minimal HTTP server for the embeddable demo page + pinned cert hash.
// Exported so tests (and embedders) can run it without the native addon.
export function startDemoHttp({ host = '127.0.0.1', port = 8080, hashB64 = '', wtPort = 4433, token = '' } = {}) {
  const injectToken = token && isLoopbackHost(host);
  const server = http.createServer((req, res) => {
    try {
      const path = new URL(req.url || '/', 'http://localhost').pathname;
      if (path === '/' || path === '/demo.html') {
        let html = readFileSync(CLIENT_DIR + 'demo.html', 'utf8');
        html = html
          .replaceAll('__WTWS_CERT_HASH_B64__', hashB64)
          .replaceAll('__WTWS_PORT__', String(wtPort))
          .replaceAll('__WTWS_TOKEN__', injectToken ? token : '');
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        res.end(html);
      } else if (path === '/wtws.js') {
        res.writeHead(200, { 'content-type': 'text/javascript; charset=utf-8' });
        res.end(readFileSync(CLIENT_DIR + 'wtws.js'));
      } else if (path === '/wtws-hash.txt') {
        res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
        res.end(hashB64 + '\n');
      } else {
        res.writeHead(404, { 'content-type': 'text/plain' });
        res.end('not found\n');
      }
    } catch (e) {
      res.writeHead(500, { 'content-type': 'text/plain' });
      res.end('server error: ' + (e && e.message || e) + '\n');
    }
  });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => resolve(server));
  });
}

export async function startWtServer({ host, port, token, denyPrivate, cert }) {
  const wrapErr = (e) => {
    const msg = String(e && e.message || e);
    const hint = /GLIBC|Cannot find module|NODE_MODULE_VERSION|not loaded|native addon/i.test(msg)
      ? '\n  Hint: the prebuilt WebTransport addon failed to load. On Linux x64 it needs ' +
        'glibc >= 2.38 (Ubuntu 24.04+ / Debian 13+). On older Linux use the Go backend ' +
        '(wtws/*.go, needs Go >= 1.26) once available, or run on Windows/macOS.'
      : '';
    // Keep the first line of the lib's message (its candidate-load dump is noisy).
    return new Error(`failed to start WebTransport server: ${msg.split('\n')[0]}${hint}`);
  };
  let wt;
  try {
    wt = await import('@webtransport-bun/webtransport');
  } catch (e) {
    throw wrapErr(e);
  }
  try {
    return wt.createServer({
      host,
      port,
      tls: { certPem: cert.certPem, keyPem: cert.keyPem },
      onSession: (session) => {
        handleWtSession(session, { token, denyPrivate }).catch((e) => {
          console.error('[wtws] session error:', e && e.message || e);
        });
      },
    });
  } catch (e) {
    throw wrapErr(e);
  }
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const host = String(args.host || '0.0.0.0');
  const port = Number(args.port || 4433);
  const demoHost = String(args['demo-host'] || '127.0.0.1');
  const demoPort = Number(args['demo-port'] || 8080);
  const noDemo = args['no-demo'] === true;
  const token = String(args.token || process.env.WTWS_TOKEN || '');
  const denyPrivate = args['deny-private'] === true || process.env.WTWS_DENY_PRIVATE === '1';
  const keyFile = String(args['key-file'] || 'wtws-key.pem');
  const certFile = String(args['cert-file'] || 'wtws-cert.pem');

  const cert = loadOrCreateCert({ keyFile, certFile });

  let wtServer;
  try {
    wtServer = await startWtServer({ host, port, token, denyPrivate, cert });
  } catch (e) {
    console.error('[wtws] ' + (e && e.message || e));
    process.exit(1);
  }

  let demoServer = null;
  if (!noDemo) {
    demoServer = await startDemoHttp({ host: demoHost, port: demoPort, hashB64: cert.hashB64, wtPort: port, token });
    if (token && !isLoopbackHost(demoHost)) {
      console.error('[wtws] WARNING: demo binds a non-loopback address; the token is NOT injected into the page. ' +
        'Type it manually, or bind the demo to 127.0.0.1.');
    }
  }

  const localHost = isLoopbackHost(host) ? host : '127.0.0.1';
  console.log('WTWS (WebTransport WebSocket) server');
  console.log(`  WebTransport : https://${localHost}:${port}/wtws  (bind ${host}:${port})`);
  if (demoServer) console.log(`  Demo page    : http://${demoHost}:${demoPort}/`);
  console.log(`  Cert SHA-256 : ${cert.hashB64}  (pinned by clients via serverCertificateHashes)`);
  console.log(`  Auth         : ${token ? 'token required (in-band HELLO)' : 'open (no --token)'}`);
  console.log(`  SSRF guard   : --deny-private ${denyPrivate ? 'ON' : 'off'}`);
  console.log('  Press Ctrl+C to stop.');

  const shutdown = async () => {
    try { await wtServer.close(); } catch { /* ignore */ }
    try { demoServer?.close(); } catch { /* ignore */ }
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

const invokedAsScript = (() => {
  try {
    return process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
  } catch { return false; }
})();
if (invokedAsScript) {
  main().catch((e) => { console.error('[wtws]', e && e.message || e); process.exit(1); });
}
