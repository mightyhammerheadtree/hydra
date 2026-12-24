/*
 * Local test site for Hydra end-to-end tests.
 * Serves a page that exercises everything a real site uses:
 * CSS, JS, ESM modules, WASM, fetch, XHR, cookies, localStorage,
 * WebSocket, forms, redirects, gzip, and binary payloads.
 */
'use strict';

const http = require('http');
const zlib = require('zlib');
const crypto = require('crypto');
const { attachWS, wsServerHandshake } = require('./hydra-server');

const WASM_ADD = [
  0, 97, 115, 109, 1, 0, 0, 0,        // magic + version
  1, 7, 1, 96, 2, 127, 127, 1, 127,   // type section: (i32,i32)->i32
  3, 2, 1, 0,                          // function section
  7, 7, 1, 3, 97, 100, 100, 0, 0,     // export "add"
  10, 9, 1, 7, 0, 32, 0, 32, 1, 106, 11, // code: local.get 0, local.get 1, i32.add
];

const BIN = crypto.randomBytes(1024);

function testPage() {
  return '<!DOCTYPE html><html><head><meta charset="utf-8">' +
    '<meta http-equiv="content-security-policy" content="default-src \'none\'">' +
    '<title>Hydra test page</title>' +
    '<link rel="stylesheet" href="/style.css">' +
    '<script src="/app.js"></script>' +
    '<script type="module" src="/esm.mjs"></script>' +
    '</head><body>' +
    '<h1>Hydra test page</h1>' +
    '<img src="/img.svg" width="80" height="40" alt="test img">' +
    '<ul>' +
    '<li id="r-fetch">fetch: pending</li>' +
    '<li id="r-xhr">xhr: pending</li>' +
    '<li id="r-cookie">cookie: pending</li>' +
    '<li id="r-ls">localStorage: pending</li>' +
    '<li id="r-wasm">wasm: pending</li>' +
    '<li id="r-ws">websocket: pending</li>' +
    '<li id="r-esm">esm: pending</li>' +
    '</ul>' +
    '<form method="POST" action="/submit"><input name="q" value="formtest"><button>submit</button></form>' +
    '<script>' +
    'fetch("/data.json").then(function(r){return r.json();}).then(function(j){' +
    'document.getElementById("r-fetch").textContent="fetch: "+j.hello;}).catch(function(e){' +
    'document.getElementById("r-fetch").textContent="fetch: FAIL "+e;});' +
    'var x=new XMLHttpRequest();x.onload=function(){' +
    'document.getElementById("r-xhr").textContent="xhr: "+x.responseText;};' +
    'x.onerror=function(){document.getElementById("r-xhr").textContent="xhr: FAIL";};' +
    'x.open("GET","/data.json");x.send();' +
    'document.getElementById("r-cookie").textContent="cookie: "+document.cookie;' +
    'try{localStorage.setItem("hydra-ls","ls-ok");' +
    'document.getElementById("r-ls").textContent="localStorage: "+localStorage.getItem("hydra-ls");' +
    '}catch(e){document.getElementById("r-ls").textContent="localStorage: FAIL "+e;}' +
    'WebAssembly.instantiate(new Uint8Array(' + JSON.stringify(WASM_ADD) + ')).then(function(w){' +
    'document.getElementById("r-wasm").textContent="wasm: "+w.instance.exports.add(1,2);' +
    '}).catch(function(e){document.getElementById("r-wasm").textContent="wasm: FAIL "+e;});' +
    'try{var w=new WebSocket("ws://127.0.0.1:8081/echo");' +
    'w.onopen=function(){w.send("ws-ok");};' +
    'w.onmessage=function(e){document.getElementById("r-ws").textContent="websocket: "+e.data;};' +
    'w.onerror=function(){document.getElementById("r-ws").textContent="websocket: FAIL";};' +
    '}catch(e){document.getElementById("r-ws").textContent="websocket: FAIL "+e;}' +
    '</script>' +
    '</body></html>';
}

function startTestSite(port) {
  const server = http.createServer((req, res) => {
    const path = (req.url || '/').split('?')[0];
    if (path === '/' ) {
      res.writeHead(200, {
        'content-type': 'text/html; charset=utf-8',
        'set-cookie': 'site=hydra; Path=/',
        'cache-control': 'no-store',
      });
      return res.end(testPage());
    }
    if (path === '/style.css') {
      res.writeHead(200, { 'content-type': 'text/css; charset=utf-8' });
      return res.end('body{font-family:monospace;background:#20242c;color:#eee}\n' +
        '.pic{background:url(/img.svg) no-repeat}\n');
    }
    if (path === '/app.js') {
      res.writeHead(200, { 'content-type': 'application/javascript; charset=utf-8' });
      return res.end('document.title = document.title + " +app.js";\n');
    }
    if (path === '/esm.mjs') {
      res.writeHead(200, { 'content-type': 'application/javascript; charset=utf-8' });
      return res.end('document.getElementById("r-esm").textContent = "esm: ok";\n' +
        'export const esm = "esm-ok";\n');
    }
    if (path === '/data.json') {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end('{"hello":"world"}');
    }
    if (path === '/img.svg') {
      res.writeHead(200, { 'content-type': 'image/svg+xml' });
      return res.end('<svg xmlns="http://www.w3.org/2000/svg" width="80" height="40">' +
        '<rect width="80" height="40" fill="#4cc2ff"/></svg>');
    }
    if (path === '/bin') {
      res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': BIN.length });
      return res.end(BIN);
    }
    if (path === '/read-cookies') {
      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
      return res.end('COOKIES:' + (req.headers.cookie || '(none)'));
    }
    if (path === '/echo-headers') {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({
        referer: req.headers.referer || null,
        origin: req.headers.origin || null,
        'accept-encoding': req.headers['accept-encoding'] || null,
      }));
    }
    if (path === '/submit') {
      const parts = [];
      req.on('data', (d) => parts.push(d));
      req.on('end', () => {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        res.end('<!DOCTYPE html><html><body><h1>SUBMITTED</h1><pre>' +
          Buffer.concat(parts).toString('utf8') + '</pre></body></html>');
      });
      return;
    }
    if (path === '/redirect') {
      res.writeHead(302, { location: '/' });
      return res.end();
    }
    if (path === '/set-cookie') {
      res.writeHead(200, { 'set-cookie': 'c2=val2; Path=/', 'content-type': 'text/plain' });
      return res.end('cookie set');
    }
    if (path === '/gzip') {
      const body = zlib.gzipSync('<!DOCTYPE html><html><head></head><body><h1>gzip page</h1>' +
        '<img src="/img.svg"></body></html>');
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'content-encoding': 'gzip' });
      return res.end(body);
    }
    if (path === '/ddg-like') {
      // mimics the patterns that broke on duckduckgo.com: root-relative
      // @font-face in an inline <style>, a preloaded font, an unquoted
      // <script src>, and a Permissions-Policy with interest-cohort
      res.writeHead(200, {
        'content-type': 'text/html; charset=utf-8',
        'permissions-policy': 'interest-cohort=(), camera=(), microphone=()',
      });
      return res.end('<!DOCTYPE html><html><head><title>DDG-like</title>' +
        '<link rel="preload" href="/static-assets/font/DuckSans.woff2" as="font">' +
        '<style>@font-face{font-family:Duck;src:url(/static-assets/font/DuckSans.woff2) format("woff2")}</style>' +
        '<script src=/s.js></script>' +
        '<script src="/app.js"></script>' +
        '</head><body>ddg-like</body></html>');
    }
    res.writeHead(404, { 'content-type': 'text/plain' });
    res.end('not found');
  });

  server.on('upgrade', (req, socket, head) => {
    const path = (req.url || '').split('?')[0];
    if (path === '/echo') {
      if (!wsServerHandshake(req, socket, '')) { socket.destroy(); return; }
      const ws = attachWS(socket, {
        onMessage: (op, payload) => ws.send(op, payload),
      });
      if (head && head.length) socket.unshift(head);
      return;
    }
    socket.destroy();
  });

  return new Promise((resolve) => {
    server.listen(port, '127.0.0.1', () => resolve(server));
  });
}

if (require.main === module) {
  startTestSite(8081).then(() => console.log('test-site listening on http://127.0.0.1:8081/'));
}

module.exports = { startTestSite, WASM_ADD, BIN, testPage };
