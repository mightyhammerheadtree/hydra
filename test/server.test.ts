// larpview server tests — the redirect server: root/open pairing handoff,
// deep-link redirects, and the no-service response. /discovery behavior is
// covered in discovery.test.ts. No real LarpCode needed: a tiny fake stands in.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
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

test('/ and /open redirect through pairing to the discovered service', async () => {
  const fake = await fakeLarpcode();
  const srv = await startStaticServer({ host: '127.0.0.1', port: 0, discoveryDirs: [await registrationDir(fake.url)] });
  const port = (srv.address() as { port: number }).port;
  try {
    for (const p of ['/', '/open']) {
      const res = await fetch(`http://127.0.0.1:${port}${p}`, { redirect: 'manual' });
      assert.equal(res.status, 302, `${p} redirects`);
      assert.equal(res.headers.get('location'), fake.url + '/auth/connect/pair123', `${p} pairs so the tab arrives signed in`);
      await res.text();
    }
  } finally {
    srv.close();
    fake.close();
  }
});

test('falls back to the service root when pairing mint fails', async () => {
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

test('no discovered service → 404 guidance for /, /open and deep links', async () => {
  const srv = await startStaticServer({ host: '127.0.0.1', port: 0, discoveryDirs: [await emptyDir()] });
  const port = (srv.address() as { port: number }).port;
  try {
    for (const p of ['/', '/open', '/session/ses_abc']) {
      const res = await fetch(`http://127.0.0.1:${port}${p}`, { redirect: 'manual' });
      assert.equal(res.status, 404, `${p} 404s`);
      assert.match(await res.text(), /No running LarpCode service found/);
      assert.equal(res.headers.get('cache-control'), 'no-store', 'target is re-discovered on every request');
    }
  } finally {
    srv.close();
  }
});
