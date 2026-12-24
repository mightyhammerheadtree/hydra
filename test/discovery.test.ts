// Desktop-service discovery tests: registration parsing/liveness, directory
// scan, and the loopback-only /discovery endpoint.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';
import {
  parseRegistration,
  discoverLarpcodeService,
  startStaticServer,
} from '../server.ts';

async function deadPid(): Promise<number> {
  const child = spawn(process.execPath, ['-e', '']);
  const pid = child.pid!;
  await new Promise<void>((resolve) => child.once('exit', () => resolve()));
  return pid;
}

test('parseRegistration accepts a live registration, rejects stale/garbage', async () => {
  const live = parseRegistration(JSON.stringify({
    id: 'x', version: '1.2.3', url: 'http://127.0.0.1:49152/', pid: process.pid, password: 'pw',
  }));
  assert.deepEqual(live, { url: 'http://127.0.0.1:49152', password: 'pw', version: '1.2.3', pid: process.pid });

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

test('discoverLarpcodeService scans state dirs for service[-channel].json', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'larpview-discovery-'));
  try {
    assert.equal(await discoverLarpcodeService([dir]), null, 'empty dir → null');

    await writeFile(path.join(dir, 'unrelated.json'), '{}');
    await writeFile(path.join(dir, 'service-prod.json'), JSON.stringify({
      url: 'http://127.0.0.1:49152', pid: process.pid, password: 's3cret', version: '9.9.9',
    }));
    const hit = await discoverLarpcodeService([dir]);
    assert.equal(hit?.url, 'http://127.0.0.1:49152');
    assert.equal(hit?.password, 's3cret');

    // A stale (dead-pid) plain service.json must not shadow a live channel file.
    await writeFile(path.join(dir, 'service.json'), JSON.stringify({
      url: 'http://127.0.0.1:4096', pid: await deadPid(), password: 'old',
    }));
    const hit2 = await discoverLarpcodeService([dir]);
    assert.equal(hit2?.password, 's3cret', 'live registration wins over stale one');
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('/discovery serves the registration on loopback and hides it off-loopback', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'larpview-discovery-'));
  await writeFile(path.join(dir, 'service.json'), JSON.stringify({
    url: 'http://127.0.0.1:49152', pid: process.pid, password: 'pw',
  }));
  const loop = await startStaticServer({ host: '127.0.0.1', port: 0, discoveryDirs: [dir] });
  const wide = await startStaticServer({ host: '0.0.0.0', port: 0, discoveryDirs: [dir] });
  try {
    const res = await fetch(`http://127.0.0.1:${(loop.address() as { port: number }).port}/discovery`);
    assert.equal(res.status, 200);
    const body = await res.json() as { url: string; password: string };
    assert.equal(body.url, 'http://127.0.0.1:49152');
    assert.equal(body.password, 'pw');

    const res2 = await fetch(`http://127.0.0.1:${(wide.address() as { port: number }).port}/discovery`);
    assert.equal(res2.status, 404, 'non-loopback bind must not expose discovery');

    const page = await fetch(`http://127.0.0.1:${(loop.address() as { port: number }).port}/`);
    assert.equal(page.status, 200, 'static serving unaffected');
  } finally {
    loop.close();
    wide.close();
    await rm(dir, { recursive: true, force: true });
  }
});
