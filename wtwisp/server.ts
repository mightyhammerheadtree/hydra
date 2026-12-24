#!/usr/bin/env node
// wtwisp server — WISP v2.1 (TCP + UDP) carried over WebTransport, plus a demo page.
// The protocol on the wire is exactly WISP v2; a stock WISP v2+ client
// (or a v1 client, via server fallback) interoperates at the packet layer.
//
//   node wtwisp/server.ts [--host 0.0.0.0] [--port 4433] [--password SECRET]
//                         [--user NAME] [--pubkeys <b64-32byte[,…]>]
//                         [--auth-optional] [--motd TEXT] [--no-udp]
//                         [--deny-private] [--no-demo]
//                         [--key-file wtwisp-key.pem] [--cert-file wtwisp-cert.pem]
//   Password/pubkey auth use the spec INFO extensions (0x02/0x03).
//
// Zero required flags: `node wtwisp/server.ts` (or `npm start`) generates a
// persisted self-signed cert, serves the demo page on the same port
// (TCP; the tunnel itself is UDP on the same number), and prints the URL
// to open. The browser client auto-fetches the cert pin from
// /wtwisp-hash.txt when served from the same origin, so the demo works
// with no copy-paste.
//
// The WebTransport stack ships as a prebuilt native addon
// (@webtransport-bun/webtransport) — `npm install` is all users need,
// no compiler toolchain. Runs directly on Node ≥ 22.18 (built-in type
// stripping); `npm run typecheck` checks the types without emitting.
import http from 'node:http';
import { readFileSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { loadOrCreateCert, type LoadedCert } from './cert.ts';
import { handleWtSession, type WtAddon, type WispConfig } from './session.ts';
import { describeReachability } from './reach.ts';

const CLIENT_DIR = fileURLToPath(new URL('./client/', import.meta.url));

interface ParsedArgs {
  _: string[];
  [key: string]: string | boolean | string[];
}

function parseArgs(argv: string[]): ParsedArgs {
  const out: ParsedArgs = { _: [] };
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

const isLoopbackHost = (h: string): boolean =>
  h === '127.0.0.1' || h === '::1' || h === 'localhost';

/**
 * Minimal HTTP server for the embeddable demo page + pinned cert hash.
 * Exported so tests (and embedders) can run it without the native addon.
 */
export function startDemoHttp(opts: {
  host?: string;
  port?: number;
  hashB64?: string;
  wtPort?: number;
  password?: string;
} = {}): Promise<http.Server> {
  const { host = '127.0.0.1', port = 8080, hashB64 = '', wtPort = 4433, password = '' } = opts;
  const injectPassword = password && isLoopbackHost(host);
  const server = http.createServer((req, res) => {
    try {
      const path = new URL(req.url || '/', 'http://localhost').pathname;
      if (path === '/' || path === '/demo.html') {
        let html = readFileSync(CLIENT_DIR + 'demo.html', 'utf8');
        html = html
          .replaceAll('__WTWISP_CERT_HASH_B64__', hashB64)
          .replaceAll('__WTWISP_PORT__', String(wtPort))
          .replaceAll('__WTWISP_PASSWORD__', injectPassword ? password : '');
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        res.end(html);
      } else if (path === '/wtwisp.js') {
        res.writeHead(200, { 'content-type': 'text/javascript; charset=utf-8' });
        res.end(readFileSync(CLIENT_DIR + 'wtwisp.js'));
      } else if (path === '/wtwisp-hash.txt') {
        // Public by design (a pin is not a secret) — CORS lets cross-origin
        // pages auto-discover it for zero-config client setup.
        res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8', 'access-control-allow-origin': '*' });
        res.end(hashB64 + '\n');
      } else {
        res.writeHead(404, { 'content-type': 'text/plain' });
        res.end('not found\n');
      }
    } catch (e) {
      res.writeHead(500, { 'content-type': 'text/plain' });
      res.end('server error: ' + ((e as Error)?.message || e) + '\n');
    }
  });
  return new Promise<http.Server>((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => resolve(server));
  });
}

/**
 * Start the WebTransport tunnel server. Loads the native addon lazily so
 * importing this module (e.g. for startDemoHttp) needs no native deps.
 */
export async function startWtServer(opts: {
  host?: string;
  port?: number;
  cert: LoadedCert;
  cfg?: WispConfig;
}): Promise<{ close(): Promise<void> }> {
  const { host, port, cert, cfg } = opts;
  const wrapErr = (e: unknown): Error => {
    const msg = String((e as Error)?.message || e);
    const hint = /GLIBC|Cannot find module|NODE_MODULE_VERSION|not loaded|native addon/i.test(msg)
      ? '\n  Hint: the prebuilt WebTransport addon failed to load. On Linux x64 it needs ' +
        'glibc >= 2.38 (Ubuntu 24.04+ / Debian 13+); Windows and macOS are unaffected.'
      : '';
    // Keep the first line of the lib's message (its candidate-load dump is noisy).
    return new Error(`failed to start WebTransport server: ${msg.split('\n')[0]}${hint}`);
  };
  let wt: WtAddon;
  try {
    wt = (await import('@webtransport-bun/webtransport')) as unknown as WtAddon;
  } catch (e) {
    throw wrapErr(e);
  }
  try {
    return await wt.createServer({
      host,
      port,
      tls: { certPem: cert.certPem, keyPem: cert.keyPem },
      onSession: (session) => {
        handleWtSession(session, cfg || {}).catch((e: unknown) => {
          console.error('[wtwisp] session error:', (e as Error)?.message || e);
        });
      },
    });
  } catch (e) {
    throw wrapErr(e);
  }
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  const host = String(args.host || '0.0.0.0');
  const port = Number(args.port || 4433);
  // Demo shares the WT port number (TCP vs UDP — no conflict) and host.
  const demoHost = String(args['demo-host'] || host);
  const demoPort = Number(args['demo-port'] || port);
  const noDemo = args['no-demo'] === true;
  const password = String(args.password || args.token || process.env.WTWISP_PASSWORD || '');
  const username = String(args.user || process.env.WTWISP_USER || 'wtwisp');
  const authRequired = args['auth-optional'] !== true;
  const pubkeys = String(args.pubkeys || '')
    .split(',').map((s2) => s2.trim()).filter(Boolean)
    .map((s2) => Buffer.from(s2, 'base64'))
    .filter((b) => b.length === 32);
  const cfg: WispConfig = {
    denyPrivate: args['deny-private'] === true || process.env.WTWISP_DENY_PRIVATE === '1',
    passwordAuth: password ? { username, password, required: authRequired } : null,
    pubkeyAuth: pubkeys.length ? { keys: pubkeys, required: authRequired } : null,
    motd: args.motd ? String(args.motd) : undefined,
    allowUdp: args['no-udp'] !== true,
  };
  const keyFile = String(args['key-file'] || 'wtwisp-key.pem');
  const certFile = String(args['cert-file'] || 'wtwisp-cert.pem');

  const cert = loadOrCreateCert({ keyFile, certFile });

  let wtServer: { close(): Promise<void> };
  try {
    wtServer = await startWtServer({ host, port, cert, cfg });
  } catch (e) {
    console.error('[wtwisp] ' + ((e as Error)?.message || e));
    process.exit(1);
  }

  let demoServer: http.Server | null = null;
  if (!noDemo) {
    demoServer = await startDemoHttp({ host: demoHost, port: demoPort, hashB64: cert.hashB64, wtPort: port, password });
    if (password && !isLoopbackHost(demoHost)) {
      console.error('[wtwisp] WARNING: demo binds a non-loopback address; the password is NOT injected into the page. ' +
        'Type it manually, or bind the demo to 127.0.0.1 with --demo-host.');
    }
  }

  const localHost = isLoopbackHost(host) ? host : '127.0.0.1';
  console.log('wtwisp — WISP v2.1 (TCP + UDP) over WebTransport');
  if (demoServer) console.log(`  Demo page : http://${localHost}:${demoPort}/`);
  console.log(`  Tunnel    : https://${host}:${port}/wtwisp`);
  console.log(`  Cert pin  : ${cert.hashB64}  (same-origin clients auto-fetch /wtwisp-hash.txt)`);
  console.log(`  Auth      : ${password || pubkeys.length ? `INFO-extension auth (${password ? 'password' : ''}${password && pubkeys.length ? ' + ' : ''}${pubkeys.length ? 'pubkey' : ''}, required=${authRequired})` : 'open (no --password/--pubkeys)'}`);
  console.log('  Ctrl+C to stop');
  // Best-effort WAN hints (never blocks or fails startup).
  void describeReachability(port).then((reach) => {
    for (const lan of reach.lan) console.log(`  LAN       : ${lan}:${port}`);
    if (reach.publicIp) console.log(`  Public IP : ${reach.publicIp}:${port}  (direct-IP reachable if UDP/${port} is forwarded)`);
    if (reach.mapped) console.log('  UPnP      : UDP port mapping created on your router');
  }).catch(() => {});

  const shutdown = async (): Promise<void> => {
    try { await wtServer.close(); } catch { /* ignore */ }
    try { demoServer?.close(); } catch { /* ignore */ }
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

const invokedAsScript = ((): boolean => {
  try {
    return !!process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
  } catch { return false; }
})();

if (invokedAsScript) {
  main().catch((e: unknown) => { console.error('[wtwisp]', (e as Error)?.message || e); process.exit(1); });
}
