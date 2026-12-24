#!/usr/bin/env node
// larpview — open your LarpCode desktop client in a browser tab.
//
//   node server.ts [--host 127.0.0.1] [--port 3100]
//
// The LarpCode server (desktop service or `larpcode serve`) already
// serves the exact desktop frontend, so larpview only finds it and
// hands the browser over: GET / and /open 302 through a freshly minted
// pairing code (/auth/connect/<code>) so the tab arrives signed in;
// other paths (SPA deep links) redirect directly. The browser ends
// up on LarpCode's origin — desktop and tab are two clients of one
// server; larpview itself has no UI and stores nothing.
//
// Discovery (loopback bind only): reads the desktop's registration
// file, verifies the endpoint really is LarpCode (probeService
// requires the JSON payload of the LarpCode-only /_larpcode/settings
// route), exposes it at GET /discovery. Override the search with
// LARPVIEW_DISCOVERY_FILE.
//
// Runs directly on Node ≥ 22.18 (built-in type stripping); no build step.
import http from 'node:http';
import { readFile, readdir } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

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

function noService(res: http.ServerResponse): void {
  res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
  res.end('No running LarpCode service found. Start the LarpCode desktop app (or run `larpcode serve`), then try again.\n');
}

/** Start the larpview redirect server. Exported for tests/embedders. */
export function startStaticServer(opts: { host?: string; port?: number; discoveryDirs?: string[] } = {}): Promise<http.Server> {
  const { host = '127.0.0.1', port = 3100 } = opts;
  const loopback = isLoopbackHost(host);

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
      if (urlPath === '/' || urlPath === '/open') {
        if (await redirectToService('/', true)) return;
        return noService(res);
      }
      // SPA deep links into the LarpCode client (e.g. /session/<id>):
      // hand them to that client's own router, path/query preserved.
      if (await redirectToService(urlPath + search)) return;
      return noService(res);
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
