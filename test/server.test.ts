// larpview server tests — landing page, ETag/gzip static serving, traversal
// guard, and the /open + deep-link redirects to the discovered LarpCode
// service. No real LarpCode needed: a tiny fake stands in for it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { gunzipSync } from 'node:zlib';
import { mkdtemp, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { startStaticServer } from '../server.ts';

async function fakeLarpcode(opts: { pairCode?: string | null } = {}): Promise<{ url: string; close: () => void }> {
  const pairCode = opts.pairCode === undefined ? 'pair123' : opts.pairCode;
  const want = 'Basic ' + Buffer.from('opencode:pw').toString('base64');
  const server = http.createServer((req, res) => {
    if (req.method === 'POST' && req.url === '/api/pair') {
      if (pairCode && req.headers.authorization === want) {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ code: pairCode, expires_in: 300 }));
      } else {
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ message: 'unauthorized' }));
      }
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ version: '0.0.0', hostname: 'fake' }));
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const port = (server.address() as { port: number }).port;
  return { url: `http://127.0.0.1:${port}`, close: () => server.close() };
}

async function emptyDir(): Promise<string> {
  return mkdtemp(path.join(os.tmpdir(), 'larpview-server-'));
}

async function registrationDir(url: string): Promise<string> {
  const dir = await emptyDir();
  await writeFile(
    path.join(dir, 'service.json'),
    JSON.stringify({ url, pid: process.pid, password: 'pw', version: '9.9.9' }),
  );
  return dir;
}

function rawGet(port: number, pathName: string, headers: Record<string, string>): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: Buffer }> {
  return new Promise((resolve, reject) => {
    const req = http.get({ host: '127.0.0.1', port, path: pathName, headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (c) => chunks.push(c as Buffer));
      res.on('end', () => resolve({ status: res.statusCode || 0, headers: res.headers, body: Buffer.concat(chunks) }));
    });
    req.on('error', reject);
  });
}

test('landing page is served at / with ETag revalidation and gzip', async () => {
  const srv = await startStaticServer({ host: '127.0.0.1', port: 0, discoveryDirs: [await emptyDir()] });
  const port = (srv.address() as { port: number }).port;
  const base = `http://127.0.0.1:${port}`;
  try {
    const home = await fetch(base + '/');
    assert.equal(home.status, 200);
    assert.match(home.headers.get('content-type') || '', /text\/html/);
    const homeText = await home.text();
    assert.ok(homeText.includes('larpview'), 'landing page rendered');
    assert.ok(homeText.includes('/discovery'), 'landing auto-opens the discovered service');

    const etag = home.headers.get('etag');
    assert.ok(etag, 'static responses carry an ETag');
    const reval = await fetch(base + '/', { headers: { 'if-none-match': etag as string } });
    assert.equal(reval.status, 304, 'matching If-None-Match → 304 (zero-byte revalidation)');
    await reval.text();

    const gz = await rawGet(port, '/', { 'accept-encoding': 'gzip' });
    assert.equal(gz.status, 200);
    assert.equal(gz.headers['content-encoding'], 'gzip', 'landing served gzipped');
    assert.ok(gunzipSync(gz.body).toString('utf8').includes('larpview'), 'gzipped landing decompresses');
  } finally {
    srv.close();
  }
});

test('traversal blocked; misses 404 when no service is discovered', async () => {
  const srv = await startStaticServer({ host: '127.0.0.1', port: 0, discoveryDirs: [await emptyDir()] });
  const port = (srv.address() as { port: number }).port;
  try {
    const missing = await rawGet(port, '/nope.txt', {});
    assert.equal(missing.status, 404);

    const traversal = await rawGet(port, '/..%2Fserver.ts', {});
    assert.ok(traversal.status === 403 || traversal.status === 404, `traversal blocked (got ${traversal.status})`);

    const badEncoding = await rawGet(port, '/%E0%A4%A', {});
    assert.equal(badEncoding.status, 400, 'malformed percent-encoding → 400');
  } finally {
    srv.close();
  }
});

test('/open redirects to the discovered LarpCode service', async () => {
  const fake = await fakeLarpcode();
  const srv = await startStaticServer({ host: '127.0.0.1', port: 0, discoveryDirs: [await registrationDir(fake.url)] });
  const port = (srv.address() as { port: number }).port;
  try {
    const res = await fetch(`http://127.0.0.1:${port}/open`, { redirect: 'manual' });
    assert.equal(res.status, 302);
    assert.equal(res.headers.get('location'), fake.url + '/auth/connect/pair123', 'redirects through pairing so the tab arrives signed in');
    await res.text();
  } finally {
    srv.close();
    fake.close();
  }
});

test('/open falls back to the service root when pairing mint fails', async () => {
  const fake = await fakeLarpcode({ pairCode: null });
  const srv = await startStaticServer({ host: '127.0.0.1', port: 0, discoveryDirs: [await registrationDir(fake.url)] });
  const port = (srv.address() as { port: number }).port;
  try {
    const res = await fetch(`http://127.0.0.1:${port}/open`, { redirect: 'manual' });
    assert.equal(res.status, 302);
    assert.equal(res.headers.get('location'), fake.url + '/', 'unpaired redirect to the service root');
    await res.text();
  } finally {
    srv.close();
    fake.close();
  }
});

test('SPA deep links redirect preserving path and query', async () => {
  const fake = await fakeLarpcode();
  const srv = await startStaticServer({ host: '127.0.0.1', port: 0, discoveryDirs: [await registrationDir(fake.url)] });
  const port = (srv.address() as { port: number }).port;
  try {
    const res = await fetch(`http://127.0.0.1:${port}/session/ses_abc?tab=diff`, { redirect: 'manual' });
    assert.equal(res.status, 302);
    assert.equal(res.headers.get('location'), `${fake.url}/session/ses_abc?tab=diff`);
    await res.text();
  } finally {
    srv.close();
    fake.close();
  }
});

test('/open 404s (with guidance) when nothing is discovered', async () => {
  const srv = await startStaticServer({ host: '127.0.0.1', port: 0, discoveryDirs: [await emptyDir()] });
  const port = (srv.address() as { port: number }).port;
  try {
    const res = await fetch(`http://127.0.0.1:${port}/open`, { redirect: 'manual' });
    assert.equal(res.status, 404);
    assert.match(await res.text(), /No running LarpCode service found/);
    assert.equal(res.headers.get('cache-control'), 'no-store', 'redirect target is re-discovered every time');
  } finally {
    srv.close();
  }
});
