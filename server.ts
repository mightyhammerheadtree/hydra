#!/usr/bin/env node
// larpview static server — serves the framework-free browser client in web/.
//
//   node server.ts [--host 127.0.0.1] [--port 3100]
//
// Zero required flags. The page talks *directly* to your LarpCode server;
// LarpCode's server allows localhost origins, so no proxy is needed.
//
// Auto-connect: the LarpCode desktop app runs its own managed server
// instance and records {url, password, pid} in a registration file under its
// state directory. When bound to loopback, this server reads that file
// (see discoverLarpcodeService) and exposes it at GET /discovery so a
// first-run page can connect with no setup at all. Override the search with
// LARPVIEW_DISCOVERY_FILE=<path to a registration json>. This server
// otherwise only serves static files: index.html, app.js, api.js, style.css.
//
// Runs directly on Node ≥ 22.18 (built-in type stripping); no build step.
import http from 'node:http';
import { createReadStream } from 'node:fs';
import { readFile, readdir, stat } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const WEB_DIR = fileURLToPath(new URL('./web/', import.meta.url));

const MIME: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

export interface DiscoveredService {
  url: string;
  password: string;
  version?: string;
  pid?: number;
}

export function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as { code?: string })?.code === 'EPERM';
  }
}

/** Parse + validate one registration file's contents. Null when unusable/stale. */
export function parseRegistration(text: string): DiscoveredService | null {
  let raw: unknown;
  try { raw = JSON.parse(text); } catch { return null; }
  if (!raw || typeof raw !== 'object') return null;
  const r = raw as Record<string, unknown>;
  if (typeof r.url !== 'string' || !/^https?:\/\//.test(r.url)) return null;
  const pid = typeof r.pid === 'number' ? r.pid : undefined;
  if (pid !== undefined && !pidAlive(pid)) return null; // stale registration
  return {
    url: r.url.replace(/\/+$/, ''),
    password: typeof r.password === 'string' ? r.password : '',
    version: typeof r.version === 'string' ? r.version : undefined,
    pid,
  };
}

export async function readRegistrationFile(file: string): Promise<DiscoveredService | null> {
  try {
    return parseRegistration(await readFile(file, 'utf8'));
  } catch {
    return null;
  }
}

/** Candidate LarpCode state directories that may hold a service registration. */
export function discoveryDirs(extra: string[] = []): string[] {
  const dirs: string[] = [];
  const add = (d?: string): void => { if (d && !dirs.includes(d)) dirs.push(d); };
  for (const d of extra) add(d);
  const home = os.homedir();
  if (process.env.XDG_STATE_HOME) add(path.join(process.env.XDG_STATE_HOME, 'opencode'));
  add(path.join(home, '.local', 'state', 'opencode'));
  if (process.platform === 'win32') {
    const appdata = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
    const local = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
    add(path.join(appdata, 'ai.larpcode.desktop', 'xdg', 'state', 'opencode'));
    add(path.join(local, 'ai.larpcode.desktop', 'xdg', 'state', 'opencode'));
    add(path.join(appdata, 'opencode'));
  }
  if (process.platform === 'darwin') {
    const lib = path.join(home, 'Library', 'Application Support');
    add(path.join(lib, 'ai.larpcode.desktop', 'xdg', 'state', 'opencode'));
    add(path.join(lib, 'opencode'));
  }
  return dirs;
}

/** All currently-parseable registrations (env file first), de-duplicated. */
export async function collectRegistrations(dirs: string[] = discoveryDirs()): Promise<DiscoveredService[]> {
  const out: DiscoveredService[] = [];
  const seen = new Set<string>();
  const push = (svc: DiscoveredService | null): void => {
    if (!svc) return;
    const key = `${svc.url}
${svc.password}`;
    if (!seen.has(key)) { seen.add(key); out.push(svc); }
  };
  const envFile = process.env.LARPVIEW_DISCOVERY_FILE;
  if (envFile) push(await readRegistrationFile(envFile));
  for (const dir of dirs) {
    let names: string[];
    try { names = await readdir(dir); } catch { continue; }
    names.sort((a, b) => (a === 'service.json' ? -1 : b === 'service.json' ? 1 : a.localeCompare(b)));
    for (const name of names) {
      if (!/^service(-.*)?\.json$/.test(name)) continue;
      push(await readRegistrationFile(path.join(dir, name)));
    }
  }
  return out;
}

/**
 * True when the server accepts these credentials. Any reply other than
 * 401/403 counts (a booting server may answer 503 — right server, not ready).
 */
export async function probeService(svc: DiscoveredService, fetchImpl: typeof fetch = fetch): Promise<boolean> {
  try {
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (svc.password) {
      headers.Authorization = 'Basic ' + Buffer.from(`opencode:${svc.password}`).toString('base64');
    }
    const res = await fetchImpl(`${svc.url}/api/info`, { headers, signal: AbortSignal.timeout(2000) });
    return res.status !== 401 && res.status !== 403;
  } catch {
    return false;
  }
}

/**
 * The live desktop service: the first registration (env file, then state
 * dirs) whose credentials the server actually accepts. Registrations with
 * wrong/stale passwords or unreachable servers are skipped.
 */
export async function discoverLarpcodeService(
  dirs: string[] = discoveryDirs(),
  fetchImpl: typeof fetch = fetch,
): Promise<DiscoveredService | null> {
  for (const svc of await collectRegistrations(dirs)) {
    if (await probeService(svc, fetchImpl)) return svc;
  }
  return null;
}

const isLoopbackHost = (h: string): boolean => h === '127.0.0.1' || h === '::1' || h === 'localhost';

/** Serve the larpview web UI. Exported for tests/embedders. */
export function startStaticServer(opts: { host?: string; port?: number; discoveryDirs?: string[] } = {}): Promise<http.Server> {
  const { host = '127.0.0.1', port = 3100 } = opts;
  const loopback = isLoopbackHost(host);
  const server = http.createServer(async (req, res) => {
    try {
      const urlPath = decodeURIComponent(new URL(req.url || '/', 'http://localhost').pathname);
      if (urlPath === '/discovery') {
        // Loopback-only: this hands the desktop service password to the page,
        // which is fine on your own machine and never exposed beyond it.
        const found = loopback ? await discoverLarpcodeService(opts.discoveryDirs ?? discoveryDirs()) : null;
        res.writeHead(found ? 200 : 404, { 'content-type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify(found ?? { error: 'no larpcode service registration found' }) + '\n');
        return;
      }
      const rel = urlPath === '/' ? 'index.html' : urlPath.replace(/^\/+/, '');
      const filePath = path.normalize(path.join(WEB_DIR, rel));
      if (!filePath.startsWith(WEB_DIR)) {
        res.writeHead(403, { 'content-type': 'text/plain' });
        res.end('forbidden\n');
        return;
      }
      const st = await stat(filePath).catch(() => null);
      if (!st || !st.isFile()) {
        res.writeHead(404, { 'content-type': 'text/plain' });
        res.end('not found\n');
        return;
      }
      res.writeHead(200, { 'content-type': MIME[path.extname(filePath)] || 'application/octet-stream' });
      createReadStream(filePath).pipe(res);
    } catch {
      res.writeHead(500, { 'content-type': 'text/plain' });
      res.end('server error\n');
    }
  });
  return new Promise<http.Server>((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => resolve(server));
  });
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  const flag = (name: string): string | undefined => {
    const i = argv.indexOf(name);
    if (i >= 0 && argv[i + 1] && !argv[i + 1].startsWith('--')) return argv[i + 1];
    const eq = argv.find((a) => a.startsWith(name + '='));
    return eq ? eq.slice(name.length + 1) : undefined;
  };
  const host = flag('--host') || '127.0.0.1';
  const port = Number(flag('--port') || 3100);
  const server = await startStaticServer({ host, port });
  console.log('larpview — LarpCode client for the browser');
  console.log(`  UI        : http://${host}:${port}/`);
  console.log('  LarpCode  : auto-connects to the desktop app service when found; else `larpcode serve`');
  void discoverLarpcodeService().then((d) => {
    if (d) console.log(`  Desktop   : found running service at ${d.url} — the page will auto-connect`);
  }).catch(() => {});
  console.log(`  Page auth : ${host === '127.0.0.1' || host === 'localhost' ? 'open to local tabs' : 'WARNING: bound beyond loopback'}`);
  console.log('  Ctrl+C to stop');
  const shutdown = (): void => { server.close(() => process.exit(0)); };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

const invokedAsScript = ((): boolean => {
  try {
    return !!process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
  } catch { return false; }
})();

if (invokedAsScript) {
  main().catch((e: unknown) => { console.error('[larpview]', (e as Error)?.message || e); process.exit(1); });
}
