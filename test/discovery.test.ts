// Desktop-service discovery tests: registration parsing/liveness, credential
// probing against a fake LarpCode server, and the loopback-only endpoint.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {
  parseRegistration,
  discoverLarpcodeService,
  startStaticServer,
  discoveryDirs,
} from '../server.ts';

async function deadPid(): Promise<number> {
  const child = spawn(process.execPath, ['-e', '']);
  const pid = child.pid!;
  await new Promise<void>((resolve) => child.once('exit', () => resolve()));
  return pid;
}

/** Minimal fake of the LarpCode API's auth behavior on /api/info. */
async function fakeLarpcode(expectedPassword: string): Promise<{ url: string; close: () => void }> {
  const want = 'Basic ' + Buffer.from(`opencode:${expectedPassword}`).toString('base64');
  const server = http.createServer((req, res) => {
    if (req.headers.authorization === want) {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ version: '0.0.0', hostname: 'fake' }));
    } else {
      res.writeHead(401, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ message: 'unauthorized' }));
    }
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const port = (server.address() as { port: number }).port;
  return { url: `http://127.0.0.1:${port}`, close: () => server.close() };
}

const reg = (url: string, password: string, pid: number = process.pid): string =>
  JSON.stringify({ url, pid, password, version: '9.9.9' });

test('parseRegistration accepts a live registration, rejects stale/garbage', async () => {
  const live = parseRegistration(reg('http://127.0.0.1:49152/', 'pw'));
  assert.deepEqual(live, { url: 'http://127.0.0.1:49152', password: 'pw', version: '9.9.9', pid: process.pid });

  const noPw = parseRegistration(JSON.stringify({ url: 'http://127.0.0.1:4096', pid: process.pid }));
  assert.equal(noPw?.password, '');

  assert.equal(parseRegistration('not json'), null);
  assert.equal(parseRegistration(JSON.stringify({ password: 'pw' })), null, 'url required');
  assert.equal(parseRegistration(JSON.stringify({ url: 'ftp://x', pid: process.pid })), null);

  const stale = parseRegistration(JSON.stringify({
    url: 'http://127.0.0.1:49152', pid: await deadPid(), password: 'pw',
  }));
  assert.equal(stale, null, 'dead pid → stale registration ignored');
});

test('discovery probes credentials and skips wrong-password registrations', async () => {
  const fake = await fakeLarpcode('right-password');
  const dir = await mkdtemp(path.join(os.tmpdir(), 'larpview-discovery-'));
  try {
    assert.equal(await discoverLarpcodeService([dir]), null, 'empty dir → null');

    // Wrong password only → nothing usable.
    await writeFile(path.join(dir, 'service.json'), reg(fake.url, 'wrong-password'));
    assert.equal(await discoverLarpcodeService([dir]), null, '401 credentials are skipped');

    // A second registration with the right password wins (service.json sorts
    // first, so this also proves probing falls through past a bad entry).
    await writeFile(path.join(dir, 'service-prod.json'), reg(fake.url, 'right-password'));
    const hit = await discoverLarpcodeService([dir]);
    assert.equal(hit?.url, fake.url);
    assert.equal(hit?.password, 'right-password');

    // Dead-pid plain registration must not shadow the live one either.
    await writeFile(path.join(dir, 'service.json'), reg('http://127.0.0.1:4096', 'old', await deadPid()));
    const hit2 = await discoverLarpcodeService([dir]);
    assert.equal(hit2?.password, 'right-password');
  } finally {
    fake.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('/discovery serves validated credentials on loopback, hides them off-loopback', async () => {
  const fake = await fakeLarpcode('pw');
  const dir = await mkdtemp(path.join(os.tmpdir(), 'larpview-discovery-'));
  await writeFile(path.join(dir, 'service.json'), reg(fake.url, 'pw'));
  const loop = await startStaticServer({ host: '127.0.0.1', port: 0, discoveryDirs: [dir] });
  const wide = await startStaticServer({ host: '0.0.0.0', port: 0, discoveryDirs: [dir] });
  try {
    const res = await fetch(`http://127.0.0.1:${(loop.address() as { port: number }).port}/discovery`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('cache-control'), 'no-store', 'discovery (password-bearing) is never cacheable');
    const body = await res.json() as { url: string; password: string };
    assert.equal(body.url, fake.url);
    assert.equal(body.password, 'pw');

    const res2 = await fetch(`http://127.0.0.1:${(wide.address() as { port: number }).port}/discovery`);
    assert.equal(res2.status, 404, 'non-loopback bind must not expose discovery');

    const page = await fetch(`http://127.0.0.1:${(loop.address() as { port: number }).port}/`, { redirect: 'manual' });
    assert.equal(page.status, 302, 'root redirects to the discovered service');
    assert.equal(page.headers.get('location'), fake.url + '/');
    await page.text();
  } finally {
    loop.close();
    wide.close();
    fake.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('discovery rejects a plain opencode server even with valid credentials', async () => {
  // Plain OpenCode accepts /api/info with the password, but has no
  // /_larpcode/* routes — identity, not just credentials, is required.
  const plain = http.createServer((req, res) => {
    if (req.url?.startsWith('/_larpcode/')) {
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ message: 'not found' }));
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ version: '9.9.9', hostname: 'fake-opencode' }));
  });
  await new Promise<void>((r) => plain.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${(plain.address() as { port: number }).port}`;
  const dir = await mkdtemp(path.join(os.tmpdir(), 'larpview-discovery-'));
  await writeFile(path.join(dir, 'service.json'), reg(url, 'pw'));
  const srv = await startStaticServer({ host: '127.0.0.1', port: 0, discoveryDirs: [dir] });
  try {
    const res = await fetch(`http://127.0.0.1:${(srv.address() as { port: number }).port}/discovery`);
    assert.equal(res.status, 404, 'non-LarpCode server must not be auto-discovered');
  } finally {
    srv.close();
    plain.close();
  }
});

test('discovery rejects opencode servers whose SPA fallback answers 200 HTML', async () => {
  // OpenCode's web-ui serves index.html for unknown paths, so
  // /_larpcode/settings returns 200 text/html there — a status-only
  // probe false-positives it as LarpCode. The JSON payload is required.
  const plain = http.createServer((req, res) => {
    if (req.url?.startsWith('/api/')) {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ version: '9.9.9', hostname: 'fake-opencode' }));
      return;
    }
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end('<!doctype html><title>opencode</title>');
  });
  await new Promise<void>((r) => plain.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${(plain.address() as { port: number }).port}`;
  const dir = await mkdtemp(path.join(os.tmpdir(), 'larpview-discovery-'));
  await writeFile(path.join(dir, 'service.json'), reg(url, 'pw'));
  const srv = await startStaticServer({ host: '127.0.0.1', port: 0, discoveryDirs: [dir] });
  try {
    const res = await fetch(`http://127.0.0.1:${(srv.address() as { port: number }).port}/discovery`);
    assert.equal(res.status, 404, 'SPA-fallback HTML must not pass as LarpCode identity');
  } finally {
    srv.close();
    plain.close();
  }
});

test('discoveryDirs covers env overrides and every channel id', () => {
  const saved = {
    root: process.env.LARPCODE_DESKTOP_XDG_ROOT,
    state: process.env.XDG_STATE_HOME,
  };
  try {
    process.env.LARPCODE_DESKTOP_XDG_ROOT = '/tmp/xroot';
    process.env.XDG_STATE_HOME = '/tmp/xstate';
    const dirs = discoveryDirs();
    assert.ok(dirs.includes(path.join('/tmp/xroot', 'state', 'opencode')), 'LARPCODE_DESKTOP_XDG_ROOT honored');
    assert.ok(dirs.includes(path.join('/tmp/xstate', 'opencode')), 'XDG_STATE_HOME honored');
    for (const id of ['ai.larpcode.desktop', 'ai.larpcode.desktop.beta', 'ai.larpcode.desktop.dev']) {
      assert.ok(dirs.some((d) => d.includes(id)), `channel dir present on this platform: ${id}`);
    }
    assert.equal(new Set(dirs).size, dirs.length, 'no duplicate dirs');
  } finally {
    for (const [k, v] of [['LARPCODE_DESKTOP_XDG_ROOT', saved.root], ['XDG_STATE_HOME', saved.state]] as const) {
      if (v === undefined) delete process.env[k]; else process.env[k] = v;
    }
  }
});
