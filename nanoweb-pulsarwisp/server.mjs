#!/usr/bin/env node
// nanoweb-pulsarwisp server: nanoweb (fetch helper + link rewriting, from
// ../nanoweb/server.mjs) reached over pulsar-wisp (../pulsar-wisp/server.mjs)
// instead of WTWS. One command starts all three pieces:
//
//   node nanoweb-pulsarwisp/server.mjs [--port 4393] [--host <candidate-ip>]
//                                      [--static-port 8082] [--app-port 18081]
//
// Browsers connect WebRTC directly to ip:port (no domain/DNS/signaling);
// the SW tunnels /p/<target> GETs as WISP streams to the loopback helper.
import http from 'node:http';
import { readFileSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import os from 'node:os';
import { loadOrCreateCert } from '../wtws/cert.mjs';
import { createPwServer } from '../pulsar-wisp/server.mjs';
import { createAppServer } from '../nanoweb/server.mjs';

const CLIENT_DIR = fileURLToPath(new URL('./client/', import.meta.url));
const isLoopbackHost = (h) => h === '127.0.0.1' || h === '::1' || h === 'localhost';

function startStaticServer({ host = '127.0.0.1', port = 8082, fingerprint = '', candidateHost = '127.0.0.1', candidatePort = 4393, appPort = 18081 } = {}) {
  const server = http.createServer((req, res) => {
    try {
      const path = new URL(req.url || '/', 'http://localhost').pathname;
      if (path === '/' || path === '/index.html') {
        let html = readFileSync(CLIENT_DIR + 'index.html', 'utf8');
        html = html
          .replaceAll('__PWN_FINGERPRINT__', fingerprint)
          .replaceAll('__PWN_HOST__', candidateHost)
          .replaceAll('__PWN_PORT__', String(candidatePort))
          .replaceAll('__PWN_APP_PORT__', String(appPort));
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        res.end(html);
      } else if (/^\/(wisp|codec|httputil|sw|app)\.js$/.test(path)) {
        res.writeHead(200, { 'content-type': 'text/javascript; charset=utf-8' });
        res.end(readFileSync(CLIENT_DIR + path.slice(1)));
      } else {
        res.writeHead(404, { 'content-type': 'text/plain' });
        res.end('not found\n');
      }
    } catch (e) {
      res.writeHead(500, { 'content-type': 'text/plain' });
      res.end('server error: ' + ((e && e.message) || e) + '\n');
    }
  });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => resolve(server));
  });
}

function detectCandidateHost() {
  const ifaces = os.networkInterfaces();
  for (const list of Object.values(ifaces)) {
    for (const i of list || []) {
      if (!i.internal && i.family === 'IPv4') return i.address;
    }
  }
  return '127.0.0.1';
}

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

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const port = Number(args.port || 4393);
  const candidateHost = String(args.host || detectCandidateHost());
  const staticHost = String(args['static-host'] || '127.0.0.1');
  const staticPort = Number(args['static-port'] || 8082);
  const appHost = '127.0.0.1';
  const appPort = Number(args['app-port'] || 18081);
  const denyPrivate = args['deny-private'] === true;
  const keyFile = String(args['key-file'] || 'wtws-key.pem');
  const certFile = String(args['cert-file'] || 'wtws-cert.pem');

  const cert = loadOrCreateCert({ keyFile, certFile });

  const appServer = createAppServer();
  await new Promise((resolve, reject) => {
    appServer.once('error', reject);
    appServer.listen(appPort, appHost, resolve);
  });

  const pwServer = await createPwServer({
    port, host: candidateHost, cert, denyPrivate,
    log: (...a) => console.log(...a),
  });

  const staticServer = await startStaticServer({
    host: staticHost, port: staticPort,
    fingerprint: pwServer.fingerprint, candidateHost, candidatePort: pwServer.port, appPort,
  });

  console.log('nanoweb-pulsarwisp server (nanoweb over pulsar-wisp)');
  console.log(`  Open this   : http://${staticHost}:${staticPort}/`);
  console.log(`  Endpoint    : ${candidateHost}:${pwServer.port}  (UDP — clients dial this IP directly)`);
  console.log(`  Fingerprint : ${pwServer.fingerprint}`);
  console.log(`  App helper  : http://${appHost}:${appPort}/fetch (loopback only, via tunnel)`);
  console.log('  Open relay warning: anyone who knows ip:port + fingerprint can tunnel through this server.');
  if (!isLoopbackHost(candidateHost)) {
    console.log('  Note: browsers must be able to reach the endpoint IP above (public IP or same LAN).');
  }
  console.log('  Press Ctrl+C to stop.');

  const shutdown = async () => {
    try { pwServer.close(); } catch { /* ignore */ }
    try { staticServer.close(); } catch { /* ignore */ }
    try { appServer.close(); } catch { /* ignore */ }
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
  main().catch((e) => { console.error('[nanoweb-pulsarwisp]', (e && e.message) || e); process.exit(1); });
}

export { startStaticServer };
