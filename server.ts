#!/usr/bin/env node
// larpview — open your LarpCode desktop client in a browser tab.
//
//   node server.ts [--host 127.0.0.1] [--port 3100]
//
// Zero required flags. The LarpCode server (the desktop app's managed
// service, or a manual `larpcode serve`) already embeds and serves the
// exact desktop frontend, so larpview doesn't re-implement any of it:
// its job is to find that server and hand the browser over to it.
// GET /open 302-redirects to the discovered service via a freshly
// minted pairing code (/auth/connect/<code>), so the tab arrives signed
// in instead of on the app's pairing screen; unknown paths (SPA deep
// links) redirect directly, and the landing page at / auto-opens /open.
// The browser ends up on LarpCode's own origin, so the desktop app and
// the browser tab are simply two clients of the same server, syncing
// live, with larpview itself spawning and storing nothing.
//
// Auto-discovery: the desktop app records {url, password, pid} in a
// registration file under its state directory. When bound to loopback,
// this server reads that file (see discoverLarpcodeService), verifies
// the endpoint really is LarpCode (probeService checks the LarpCode-only
// /_larpcode/settings route — OpenCode speaks the same /api/* protocol
// and must not win auto-discovery), and exposes it at GET /discovery.
// Override the search with LARPVIEW_DISCOVERY_FILE=<registration json>.
// Everything else is static files from web/ (just the landing page now)
// with ETag revalidation and gzip.
//
// Runs directly on Node ≥ 22.18 (built-in type stripping); no build step.
import http from 'node:http';
import { gzipSync } from 'node:zlib';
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

/**
 * Candidate LarpCode state directories that may hold a service
 * registration (`service[-<channel>].json`). Covers, per platform:
 * the desktop app (Electron userData = <appData>/ai.larpcode.desktop
 * [.beta|.dev], registration under its xdg/state/opencode), the
 * standalone CLI's default roots, and env overrides. Order only matters
 * when several live LarpCode services exist: env/explicit first, then
 * prod > beta > dev channels. (Strict identity probing in probeService
 * rejects anything that isn't actually LarpCode, so extra candidates
 * here are harmless.)
 */
export function discoveryDirs(extra: string[] = []): string[] {
  const dirs: string[] = [];
  const add = (d?: string): void => { if (d && !dirs.includes(d)) dirs.push(d); };
  for (const d of extra) add(d);
  const home = os.homedir();
  if (process.env.LARPCODE_DESKTOP_XDG_ROOT) {
    add(path.join(process.env.LARPCODE_DESKTOP_XDG_ROOT, 'state', 'opencode'));
  }
  if (process.env.XDG_STATE_HOME) add(path.join(process.env.XDG_STATE_HOME, 'opencode'));
  add(path.join(home, '.local', 'state', 'opencode'));

  // Electron appData root per platform (where userData lives).
  const appDataBases: string[] = [];
  if (process.platform === 'win32') {
    appDataBases.push(
      process.env.APPDATA || path.join(home, 'AppData', 'Roaming'),
      process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local'),
    );
  } else if (process.platform === 'darwin') {
    appDataBases.push(path.join(home, 'Library', 'Application Support'));
  } else {
    appDataBases.push(process.env.XDG_CONFIG_HOME || path.join(home, '.config'));
  }
  const channelIds = ['ai.larpcode.desktop', 'ai.larpcode.desktop.beta', 'ai.larpcode.desktop.dev'];
  for (const base of appDataBases) {
    for (const id of channelIds) add(path.join(base, id, 'xdg', 'state', 'opencode'));
  }
  // Last-resort legacy layouts (identity probing still gates these).
  if (process.platform === 'win32') {
    add(path.join(process.env.APPDATA || path.join(home, 'AppData', 'Roaming'), 'opencode'));
  }
  if (process.platform === 'darwin') {
    add(path.join(home, 'Library', 'Application Support', 'opencode'));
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
    const files = names.filter((n) => /^service(-.*)?\.json$/.test(n));
    // Read in parallel (order preserved) — usually just one file per dir.
    const found = await Promise.all(files.map((n) => readRegistrationFile(path.join(dir, n))));
    for (const svc of found) push(svc);
  }
  return out;
}

/**
 * True when this is a LarpCode server that accepts these credentials.
 * Identity matters, not just auth: a plain OpenCode server accepts the
 * same Basic credentials (shared protocol and session format), so
 * credentials alone would happily auto-connect larpview to the wrong
 * client's data. The marker is /_larpcode/settings — but the reply must
 * be its actual JSON payload, not just a passing status: OpenCode's
 * web-ui answers unknown paths with its SPA shell (200 text/html),
 * which false-positives any status-only check (LarpCode's web-ui had
 * to special-case /_larpcode/ delegation for exactly this reason).
 * 401/403 = wrong credentials; 404/HTML/non-object = not LarpCode.
 */
export async function probeService(svc: DiscoveredService, fetchImpl: typeof fetch = fetch): Promise<boolean> {
  try {
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (svc.password) {
      headers.Authorization = 'Basic ' + Buffer.from(`opencode:${svc.password}`).toString('base64');
    }
    const res = await fetchImpl(`${svc.url}/_larpcode/settings`, { headers, signal: AbortSignal.timeout(2000) });
    if (!res.ok) return false;
    if (!/application\/json/.test(res.headers.get('content-type') || '')) return false;
    const body = await res.json().catch(() => null) as unknown;
    return !!body && typeof body === 'object' && !Array.isArray(body);
  } catch {
    return false;
  }
}

/**
 * Mint a single-use pairing code from the LarpCode server, using the
 * registration password. Redeeming it in a browser (GET
 * /auth/connect/<code>) sets the app's session cookie and redirects
 * into the web UI — that's how a tab arrives already signed in,
 * instead of landing on the app's pairing screen (a plain cross-origin
 * redirect can't know the service password; the desktop shell injects
 * it out-of-band, a browser tab cannot).
 */
export async function mintPairingCode(svc: DiscoveredService, fetchImpl: typeof fetch = fetch): Promise<string | null> {
  try {
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (svc.password) {
      headers.Authorization = 'Basic ' + Buffer.from(`opencode:${svc.password}`).toString('base64');
    }
    const res = await fetchImpl(`${svc.url}/api/pair`, {
      method: 'POST',
      headers,
      signal: AbortSignal.timeout(2000),
    });
    if (!res.ok) return null;
    const data = await res.json().catch(() => null) as { code?: unknown } | null;
    return typeof data?.code === 'string' && data.code ? data.code : null;
  } catch {
    return null;
  }
}

/**
 * The live desktop service: the first registration (env file, then state
 * dirs) that verifies as LarpCode with its password. Registrations for
 * plain OpenCode, wrong/stale passwords, or unreachable servers are skipped.
 */
export async function discoverLarpcodeService(
  dirs: string[] = discoveryDirs(),
  fetchImpl: typeof fetch = fetch,
): Promise<DiscoveredService | null> {
  const candidates = await collectRegistrations(dirs);
  // Probe in parallel, but keep registration order: first accepted wins.
  const accepted = await Promise.all(candidates.map((svc) => probeService(svc, fetchImpl)));
  const i = accepted.findIndex(Boolean);
  return i >= 0 ? candidates[i] : null;
}

const isLoopbackHost = (h: string): boolean => h === '127.0.0.1' || h === '::1' || h === 'localhost';

// Static assets are few and small (just the landing page), so cache each
// file's bytes — plus a pre-gzipped copy — keyed by mtime/size. Repeat
// loads then cost a 304 revalidation instead of re-sending the body.
const COMPRESSIBLE = new Set(['.html', '.js', '.mjs', '.css', '.json', '.svg']);
const MAX_CACHED_BYTES = 8 * 1024 * 1024;

interface StaticEntry {
  etag: string;
  mtimeMs: number;
  size: number;
  raw?: Buffer;
  gz?: Buffer;
}

const staticCache = new Map<string, StaticEntry>();

async function staticEntry(filePath: string, mtimeMs: number, size: number): Promise<StaticEntry> {
  const hit = staticCache.get(filePath);
  if (hit && hit.mtimeMs === mtimeMs && hit.size === size) return hit;
  const entry: StaticEntry = {
    etag: `"${size.toString(36)}-${Math.floor(mtimeMs).toString(36)}"`,
    mtimeMs,
    size,
  };
  if (size <= MAX_CACHED_BYTES) {
    entry.raw = await readFile(filePath);
    if (entry.raw.length === size && COMPRESSIBLE.has(path.extname(filePath)) && size >= 1024) {
      entry.gz = gzipSync(entry.raw, { level: 6 });
    }
  }
  staticCache.set(filePath, entry);
  return entry;
}

/** Pre-compress known assets at startup so the first page hit is already fast. */
async function warmStaticCache(): Promise<void> {
  let names: string[];
  try { names = await readdir(WEB_DIR); } catch { return; }
  await Promise.all(names.map(async (name) => {
    const filePath = path.join(WEB_DIR, name);
    const st = await stat(filePath).catch(() => null);
    if (st?.isFile()) await staticEntry(filePath, st.mtimeMs, st.size).catch(() => {});
  }));
}

/** Serve the larpview web UI. Exported for tests/embedders. */
export function startStaticServer(opts: { host?: string; port?: number; discoveryDirs?: string[] } = {}): Promise<http.Server> {
  const { host = '127.0.0.1', port = 3100 } = opts;
  const loopback = isLoopbackHost(host);
  void warmStaticCache();

  // /discovery rescans registration files and probes the service; cache the
  // result briefly (and share one in-flight scan) so repeat hits are free.
  let discAt = 0;
  let discVal: DiscoveredService | null = null;
  let discInflight: Promise<DiscoveredService | null> | null = null;
  const discoveryCached = (): Promise<DiscoveredService | null> => {
    if (discInflight) return discInflight;
    if (Date.now() - discAt < 2000) return Promise.resolve(discVal);
    discInflight = discoverLarpcodeService(opts.discoveryDirs ?? discoveryDirs())
      .then((v) => { discVal = v; discAt = Date.now(); discInflight = null; return v; })
      .catch(() => { discInflight = null; return discVal; });
    return discInflight;
  };

  const server = http.createServer(async (req, res) => {
    try {
      let urlPath: string;
      let search = '';
      try {
        const u = new URL(req.url || '/', 'http://localhost');
        urlPath = decodeURIComponent(u.pathname);
        search = u.search;
      } catch {
        res.writeHead(400, { 'content-type': 'text/plain' });
        res.end('bad request\n');
        return;
      }
      // Hand the browser to the discovered LarpCode service's own UI.
      // Loopback-only, like /discovery: the target URL comes from a local
      // registration file and must never be served to remote callers.
      const redirectToService = async (suffix: string, pair = false): Promise<boolean> => {
        if (!loopback) return false;
        const found = await discoveryCached();
        if (!found) return false;
        let target = suffix;
        if (pair) {
          const code = await mintPairingCode(found);
          if (code) target = '/auth/connect/' + encodeURIComponent(code);
        }
        res.writeHead(302, { location: found.url + target, 'cache-control': 'no-store' });
        res.end();
        return true;
      };
      if (urlPath === '/discovery') {
        // Loopback-only: this hands the desktop service password to the page,
        // which is fine on your own machine and never exposed beyond it.
        const found = loopback ? await discoveryCached() : null;
        res.writeHead(found ? 200 : 404, {
          'content-type': 'application/json; charset=utf-8',
          'cache-control': 'no-store',
        });
        res.end(JSON.stringify(found ?? { error: 'no larpcode service registration found' }) + '\n');
        return;
      }
      if (urlPath === '/open') {
        if (await redirectToService('/', true)) return;
        res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
        res.end('No running LarpCode service found. Start the LarpCode desktop app (or run `larpcode serve`), then try again.\n');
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
        // Not a larpview file — likely an SPA deep link into the LarpCode
        // client (e.g. /session/<id>). Hand it to that client's own
        // router on its origin, path and query preserved.
        if (await redirectToService(urlPath + search)) return;
        res.writeHead(404, { 'content-type': 'text/plain' });
        res.end('not found\n');
        return;
      }
      const entry = await staticEntry(filePath, st.mtimeMs, st.size);
      const ext = path.extname(filePath);
      const headers: http.OutgoingHttpHeaders = {
        'content-type': MIME[ext] || 'application/octet-stream',
        etag: entry.etag,
        // Revalidate every load (cheap 304s); never heuristic-cache a page
        // or script that may have just been updated on disk.
        'cache-control': 'no-cache',
      };
      if (COMPRESSIBLE.has(ext)) headers.vary = 'Accept-Encoding';
      const inm = req.headers['if-none-match'];
      if (inm && inm.split(',').map((v) => v.trim()).includes(entry.etag)) {
        res.writeHead(304, headers);
        res.end();
        return;
      }
      const headOnly = req.method === 'HEAD';
      if (entry.raw) {
        const useGz = !!entry.gz && /\bgzip\b/.test(req.headers['accept-encoding'] || '');
        const body: Buffer = useGz ? (entry.gz as Buffer) : entry.raw;
        if (useGz) headers['content-encoding'] = 'gzip';
        headers['content-length'] = String(body.length);
        res.writeHead(200, headers);
        res.end(headOnly ? undefined : body);
        return;
      }
      res.writeHead(200, headers);
      if (headOnly) { res.end(); return; }
      createReadStream(filePath).pipe(res);
    } catch {
      if (!res.headersSent) res.writeHead(500, { 'content-type': 'text/plain' });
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
  console.log('larpview — your LarpCode desktop client, in a browser tab');
  console.log(`  Open      : http://${host}:${port}/  (hands you over to your running LarpCode server's own UI)`);
  console.log('  Bookmark  : http://' + host + ':' + port + '/open  (straight to the client)');
  void discoverLarpcodeService().then((d) => {
    if (d) console.log(`  Desktop   : found running LarpCode service at ${d.url} — the page will open it`);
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
