// larpview tests — API client shaping, SSE parsing, markdown-lite, and the
// static file server. No real LarpCode server needed: fetch is stubbed.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { gunzipSync } from 'node:zlib';
import {
  LarpApi,
  LarpApiError,
  basicAuthHeader,
  buildPromptBody,
  createSseParser,
  modelRefOf,
} from '../web/api.js';
import { mdLite } from '../web/app.js';
import { startStaticServer } from '../server.ts';

// --- SSE parser --------------------------------------------------------------

test('SSE parser handles split chunks, comments, CRLF, multi-line data', () => {
  const events: unknown[] = [];
  const p = createSseParser((e: unknown) => events.push(e));
  p.push(': keepalive\n');
  p.push('data: {"type":"server.con');
  p.push('nected","data":{}}\r\n\r\n');
  p.push('event: ignored-field\ndata: {"type":"session.idle",\ndata: "sessionID":"s1"}\n\n');
  p.push('data: not-json\n\n');
  p.flush();
  assert.equal(events.length, 2);
  assert.deepEqual(events[0], { type: 'server.connected', data: {} });
  assert.deepEqual(events[1], { type: 'session.idle', sessionID: 's1' });
});

// --- small pure helpers -------------------------------------------------------

test('basicAuthHeader encodes opencode credentials', () => {
  const h = basicAuthHeader('opencode', 'pw');
  assert.ok(h.startsWith('Basic '));
  assert.equal(Buffer.from(h.slice(6), 'base64').toString('utf8'), 'opencode:pw');
});

test('buildPromptBody omits empty files', () => {
  assert.deepEqual(buildPromptBody({ text: 'hi' }), { text: 'hi' });
  const files = [{ data: 'AA==', mime: 'text/plain', source: { type: 'inline' } }];
  assert.deepEqual(buildPromptBody({ text: 'hi', files }), { text: 'hi', files });
});

test('modelRefOf builds {id, providerID} from list items', () => {
  assert.deepEqual(modelRefOf({ modelID: 'm1', providerID: 'p1' }), { id: 'm1', providerID: 'p1' });
  assert.deepEqual(modelRefOf({ id: 'm2', providerID: 'p2' }), { id: 'm2', providerID: 'p2' });
  assert.equal(modelRefOf({ id: 'm3' }), null);
  assert.equal(modelRefOf(null), null);
});

// --- request shaping (stub fetch) ----------------------------------------------

interface CapturedCall { url: string; init: { method?: string; headers?: Record<string, string>; body?: string } }

function stubApi(handler: (call: CapturedCall) => { status?: number; body?: unknown }) {
  const calls: CapturedCall[] = [];
  const fetchImpl = (async (url: string, init: CapturedCall['init']) => {
    const call = { url: String(url), init };
    calls.push(call);
    const r = handler(call);
    const status = r.status ?? 200;
    return {
      ok: status >= 200 && status < 300,
      status,
      text: async () => (typeof r.body === 'string' ? r.body : JSON.stringify(r.body ?? {})),
    };
  }) as unknown as typeof fetch;
  return { calls, fetchImpl };
}

test('prompt() posts spec body with auth + directory headers', async () => {
  const { calls, fetchImpl } = stubApi(() => ({ body: { data: { id: 'msg_1' } } }));
  const api = new LarpApi({
    baseUrl: 'http://127.0.0.1:4096/',
    password: 'secret',
    directory: '/home/me/proj',
    fetchImpl,
  });
  await api.prompt('ses_abc', { text: 'hello' });
  assert.equal(calls.length, 1);
  const c = calls[0];
  assert.equal(c.url, 'http://127.0.0.1:4096/api/session/ses_abc/prompt');
  assert.equal(c.init.method, 'POST');
  assert.equal(c.init.headers?.Authorization, basicAuthHeader('opencode', 'secret'));
  assert.equal(c.init.headers?.['x-opencode-directory'], encodeURIComponent('/home/me/proj'));
  assert.deepEqual(JSON.parse(c.init.body!), { text: 'hello' });
});

test('listMessages sends pagination query; createSession omits unset fields', async () => {
  const { calls, fetchImpl } = stubApi(() => ({ body: { data: [], cursor: {} } }));
  const api = new LarpApi({ baseUrl: 'http://h:4096', fetchImpl });
  await api.listMessages('ses_1', { limit: 100, order: 'desc' });
  assert.ok(calls[0].url.startsWith('http://h:4096/api/session/ses_1/message?'));
  assert.ok(calls[0].url.includes('limit=100'));
  assert.ok(calls[0].url.includes('order=desc'));
  assert.equal(calls[0].init.headers?.Authorization, undefined, 'no password → no auth header');

  await api.createSession({});
  const create = calls[1];
  assert.equal(create.url, 'http://h:4096/api/session');
  assert.deepEqual(JSON.parse(create.init.body!), {});
});

test('runCommand and permission reply payloads match the protocol', async () => {
  const { calls, fetchImpl } = stubApi(() => ({ body: {} }));
  const api = new LarpApi({ baseUrl: 'http://h:4096', fetchImpl });
  await api.runCommand('ses_1', 'compact', 'now');
  assert.equal(calls[0].url, 'http://h:4096/api/session/ses_1/command');
  assert.deepEqual(JSON.parse(calls[0].init.body!), { name: 'compact', text: 'now' });

  await api.replyPermission('ses_1', 'req_9', 'always');
  assert.equal(calls[1].url, 'http://h:4096/api/session/ses_1/permission/req_9/reply');
  assert.deepEqual(JSON.parse(calls[1].init.body!), { decision: 'always' });
});

test('HTTP errors surface as LarpApiError with server message', async () => {
  const { fetchImpl } = stubApi(() => ({ status: 401, body: { message: 'unauthorized' } }));
  const api = new LarpApi({ baseUrl: 'http://h:4096', fetchImpl });
  await assert.rejects(
    () => api.info(),
    (e: unknown) => e instanceof LarpApiError && (e as LarpApiError).status === 401 && (e as LarpApiError).message === 'unauthorized',
  );
});

test('subscribeEvents parses streamed SSE chunks', async () => {
  const stream = new ReadableStream<Uint8Array>({
    start(c) {
      const enc = new TextEncoder();
      c.enqueue(enc.encode('data: {"type":"server.connected"}\n\n'));
      c.enqueue(enc.encode('data: {"type":"session.idle"}\n\n'));
      // Intentionally left open: the test aborts mid-stream.
    },
  });
  const fetchImpl = (async () => ({ ok: true, status: 200, body: stream })) as unknown as typeof fetch;
  const api = new LarpApi({ baseUrl: 'http://h:4096', fetchImpl });
  const seen: string[] = [];
  const errors: unknown[] = [];
  const ctrl = api.subscribeEvents((e: { type: string }) => seen.push(e.type), {
    onError: (e: unknown) => errors.push(e),
  });
  await new Promise((r) => setTimeout(r, 50));
  ctrl.abort();
  assert.deepEqual(seen, ['server.connected', 'session.idle']);
  assert.equal(errors.length, 0, 'abort after clean end should not report an error');
});

// --- markdown-lite --------------------------------------------------------------

test('mdLite escapes HTML and renders code fences, bold, code, links', () => {
  const html = mdLite('hi <script>alert(1)</script> **bold** `x<y>`\n\n```\nconst a = 1 < 2;\n```\n\n[site](https://example.com)');
  assert.ok(!html.includes('<script>'), 'raw HTML escaped');
  assert.ok(html.includes('&lt;script&gt;'));
  assert.ok(html.includes('<strong>bold</strong>'));
  assert.ok(html.includes('<code>x&lt;y&gt;</code>'));
  assert.ok(html.includes('<pre><code>const a = 1 &lt; 2;'));
  assert.ok(html.includes('href="https://example.com"'));
});

// --- static server ---------------------------------------------------------------

test('static server serves the UI, blocks traversal, 404s misses', async () => {
  const srv = await startStaticServer({ host: '127.0.0.1', port: 0 });
  const port = (srv.address() as { port: number }).port;
  const base = `http://127.0.0.1:${port}`;
  try {
    const home = await fetch(base + '/');
    assert.equal(home.status, 200);
    const homeText = await home.text();
    assert.ok(homeText.includes('larpview'));
    assert.ok(homeText.includes('id="history"'));

    const js = await fetch(base + '/api.js');
    assert.equal(js.status, 200);
    assert.match(js.headers.get('content-type') || '', /javascript/);

    const m3 = await fetch(base + '/m3svelte.js');
    assert.equal(m3.status, 200, 'vendored m3svelte bundle is served');
    assert.match(m3.headers.get('content-type') || '', /javascript/);
    assert.ok((await m3.text()).includes('mount'), 'bundle exports mount()');

    // ETag revalidation: unchanged files answer 304 instead of re-sending.
    const etag = js.headers.get('etag');
    assert.ok(etag, 'static responses carry an ETag');
    const reval = await fetch(base + '/api.js', { headers: { 'if-none-match': etag as string } });
    assert.equal(reval.status, 304, 'matching If-None-Match → 304');
    await reval.text();

    // Gzip: text assets are served pre-compressed when the client accepts it.
    const gz = await new Promise<{ encoding: string; body: Buffer }>((resolve, reject) => {
      const req = http.get({ host: '127.0.0.1', port, path: '/m3svelte.js', headers: { 'accept-encoding': 'gzip' } }, (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c) => chunks.push(c as Buffer));
        res.on('end', () => resolve({ encoding: String(res.headers['content-encoding'] || ''), body: Buffer.concat(chunks) }));
      });
      req.on('error', reject);
    });
    assert.equal(gz.encoding, 'gzip', 'bundle served gzipped');
    assert.ok(gz.body[0] === 0x1f && gz.body[1] === 0x8b, 'gzip magic bytes');
    assert.ok(gunzipSync(gz.body).toString('utf8').includes('mount'), 'gzipped bundle decompresses to the bundle');
    assert.ok(gz.body.length < 400_000, `gzipped bundle far smaller than 1.3 MB (got ${gz.body.length})`);

    const missing = await fetch(base + '/nope.txt');
    assert.equal(missing.status, 404);

    const traversal = await new Promise<number>((resolve, reject) => {
      const req = http.get({ host: '127.0.0.1', port, path: '/..%2Fserver.ts' }, (res) => {
        res.resume();
        res.on('end', () => resolve(res.statusCode || 0));
      });
      req.on('error', reject);
    });
    assert.ok(traversal === 403 || traversal === 404, `traversal blocked (got ${traversal})`);
  } finally {
    srv.close();
  }
});
