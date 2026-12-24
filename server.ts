#!/usr/bin/env node
// larpview static server — serves the framework-free browser client in web/.
//
//   node server.ts [--host 127.0.0.1] [--port 3100]
//
// Zero required flags. The page talks *directly* to your LarpCode server
// (default http://127.0.0.1:4096 — start it with `larpcode serve`); LarpCode's
// server allows localhost origins, so no proxy is needed. This server only
// serves static files: index.html, app.js, api.js, style.css.
//
// Runs directly on Node ≥ 22.18 (built-in type stripping); no build step.
import http from 'node:http';
import { createReadStream } from 'node:fs';
import { stat } from 'node:fs/promises';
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

/** Serve the larpview web UI. Exported for tests/embedders. */
export function startStaticServer(opts: { host?: string; port?: number } = {}): Promise<http.Server> {
  const { host = '127.0.0.1', port = 3100 } = opts;
  const server = http.createServer(async (req, res) => {
    try {
      const urlPath = decodeURIComponent(new URL(req.url || '/', 'http://localhost').pathname);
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
  console.log('  LarpCode  : start the backend with `larpcode serve` (default http://127.0.0.1:4096)');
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
