// nanoweb-wtws tests. No network beyond loopback, no native addon needed.
// Run: node nanoweb/test.mjs   (also wired into `npm run test:nanoweb`)
import http from 'node:http';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { createAppServer, rewriteHtml, handleAppFetch } from './server.mjs';

function assert(cond, msg) {
  if (!cond) { console.error('FAIL:', msg); process.exit(1); }
}
const loadPlain = (file) => {
  const code = readFileSync(new URL(file, import.meta.url), 'utf8');
  vm.runInThisContext(code, { filename: file });
  return globalThis;
};

// --- codec roundtrip ---------------------------------------------------------------
{
  const g = loadPlain('./client/codec.js');
  const cases = [
    'https://example.com/',
    'https://example.com/path?q=a+b&x=%20#frag',
    'http://127.0.0.1:18080/fetch?u=https%3A%2F%2Fex.com%2Fa%3Fb%3D1',
    'https://exämple.com/üñïçødé?q=✓',
  ];
  for (const c of cases) {
    const enc = g.NWCodec.encode(c);
    assert(!/[+/=]/.test(enc), `codec output is base64url-safe: ${enc}`);
    assert(g.NWCodec.decode(enc) === c, `codec roundtrip: ${c}`);
  }
  console.log('ok: codec roundtrip + url-safety');
}

// --- HTTP response parser -------------------------------------------------------------
{
  const g = loadPlain('./client/httputil.js');
  const raw = Buffer.from(
    'HTTP/1.1 201 Created\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 9\r\nX-Test: Yes\r\n\r\nhello\r\n\r\nEXTRA'
  );
  const p = g.NWHttp.parseResponse(new Uint8Array(raw));
  assert(p.status === 201, `parser status (got ${p.status})`);
  assert(p.headers['content-type'] === 'text/html; charset=utf-8', 'parser content-type');
  assert(p.headers['x-test'] === 'Yes', 'parser lowercases header names');
  assert(new TextDecoder().decode(p.body) === 'hello\r\n\r\n', 'parser truncates body to content-length, keeps CRLFs inside');
  console.log('ok: HTTP response parser');
}

// --- HTML rewriting ---------------------------------------------------------------------
{
  const g = loadPlain('./client/codec.js');
  const dec = (route) => g.NWCodec.decode(route.replace('/p/', ''));
  const html = [
    '<a href="/abs">a</a>',
    "<a href='rel/page.html'>b</a>",
    '<img src="//cdn.example.com/i.png">',
    '<form action="../submit"></form>',
    '<a href="#anchor">k</a>',
    '<a href="javascript:void(0)">j</a>',
    '<img src="data:image/png;base64,AAAA">',
    '<style>.x{background:url(/img/bg.png)} .y{background:url("q.png")}</style>',
    '<video poster="p.jpg"></video>',
  ].join('\n');
  const out = rewriteHtml(html, 'https://example.com/dir/index.html');
  const routes = [...out.matchAll(/\/p\/([A-Za-z0-9_-]+)/g)].map((m) => dec('/p/' + m[1]));
  assert(routes.includes('https://example.com/abs'), 'rewrite: absolute path');
  assert(routes.includes('https://example.com/dir/rel/page.html'), 'rewrite: relative path');
  assert(routes.includes('https://cdn.example.com/i.png'), 'rewrite: protocol-relative');
  assert(routes.includes('https://example.com/submit'), 'rewrite: dotdot action');
  assert(routes.includes('https://example.com/img/bg.png'), 'rewrite: css url()');
  assert(routes.includes('https://example.com/dir/q.png'), 'rewrite: css url("")');
  assert(routes.includes('https://example.com/dir/p.jpg'), 'rewrite: poster');
  assert(out.includes('href="#anchor"'), 'rewrite: anchors untouched');
  assert(out.includes('javascript:void(0)'), 'rewrite: javascript: untouched');
  assert(out.includes('data:image/png;base64,AAAA'), 'rewrite: data: untouched');
  console.log('ok: HTML rewriting');
}

// --- <base> handling ----------------------------------------------------------------------
{
  const g = loadPlain('./client/codec.js');
  const out = rewriteHtml('<base href="/sub/"><a href="x.html">x</a>', 'https://example.com/dir/page');
  const m = out.match(/\/p\/([A-Za-z0-9_-]+)/);
  assert(m && g.NWCodec.decode(m[1]) === 'https://example.com/sub/x.html', 'rewrite: <base> honored');
  assert(!/<base/i.test(out), 'rewrite: <base> stripped');
  console.log('ok: <base> handling');
}

// --- app helper integration against a local target site -----------------------------------
async function main() {
  const target = http.createServer((req, res) => {
    const p = new URL(req.url, 'http://x').pathname;
    if (p === '/') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end('<a href="page2.html">two</a><img src="/i.png"><link href="s.css">');
    } else if (p === '/redir') {
      res.writeHead(302, { location: '/' });
      res.end();
    } else if (p === '/i.png') {
      res.writeHead(200, { 'content-type': 'image/png' });
      res.end(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0xff]));
    } else if (p === '/s.css') {
      res.writeHead(200, { 'content-type': 'text/css' });
      res.end('body{background:url(/i.png)}');
    } else {
      res.writeHead(404, { 'content-type': 'text/html' });
      res.end('<a href="/deep">missing</a>');
    }
  });
  await new Promise((r) => target.listen(0, '127.0.0.1', r));
  const tPort = target.address().port;
  const base = `http://127.0.0.1:${tPort}`;

  const app = createAppServer();
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  const aPort = app.address().port;
  const fetchVia = async (targetUrl) => {
    const r = await fetch(`http://127.0.0.1:${aPort}/fetch?u=${encodeURIComponent(targetUrl)}`);
    return { status: r.status, ct: r.headers.get('content-type'), final: r.headers.get('x-nw-final-url'), body: Buffer.from(await r.arrayBuffer()) };
  };

  const g = loadPlain('./client/codec.js');
  const routed = (html) => [...html.matchAll(/\/p\/([A-Za-z0-9_-]+)/g)].map((m) => g.NWCodec.decode(m[1]));

  const home = await fetchVia(base + '/');
  assert(home.status === 200 && /text\/html/.test(home.ct), 'app: home status/content-type');
  const homeRoutes = routed(home.body.toString('utf8'));
  assert(homeRoutes.includes(`${base}/page2.html`), 'app: relative link rewritten against target origin');
  assert(homeRoutes.includes(`${base}/i.png`), 'app: absolute img src rewritten');
  assert(homeRoutes.includes(`${base}/s.css`), 'app: stylesheet rewritten');
  console.log('ok: app helper rewrites home page');

  const redir = await fetchVia(base + '/redir');
  assert(redir.final === base + '/', `app: redirect followed, final URL reported (got ${redir.final})`);
  assert(routed(redir.body.toString('utf8')).includes(`${base}/page2.html`), 'app: links rewritten against FINAL url after redirect');
  console.log('ok: app helper follows redirects, rewrites against final URL');

  const img = await fetchVia(base + '/i.png');
  assert(img.status === 200 && img.ct === 'image/png', 'app: binary content-type passthrough');
  assert(img.body.equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0xff])), 'app: binary body byte-identical');
  console.log('ok: app helper passes binary through untouched');

  const missing = await fetchVia(base + '/nope');
  assert(missing.status === 404, `app: 404 passthrough (got ${missing.status})`);
  assert(routed(missing.body.toString('utf8')).includes(`${base}/deep`), 'app: 404 HTML still rewritten');
  console.log('ok: app helper passes status codes through');

  const bad = await handleAppFetch('ftp://example.com/x');
  assert(bad.status === 400, 'app: non-http(s) target rejected with 400');
  const bad2 = await handleAppFetch('::not a url::');
  assert(bad2.status === 400, 'app: unparseable target rejected with 400');
  const down = await handleAppFetch('http://127.0.0.1:1/');
  assert(down.status === 502, `app: unreachable target -> 502 (got ${down.status})`);
  console.log('ok: app helper error handling (400/502)');

  app.close();
  target.close();
  console.log('\nALL NANOWEB TESTS PASSED');
  process.exit(0);
}

main().catch((e) => { console.error('FAIL:', e); process.exit(1); });
