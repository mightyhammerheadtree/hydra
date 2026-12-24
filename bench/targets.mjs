// Simulated target sites for the nanoweb architecture bake-off.
// Outbound internet is unavailable in the sandbox, so each named site is a
// faithful local archetype: same reference anatomy (href/src/srcset/CSS,
// inline fetch()/EventSource/WebSocket, media files, cookies, POST forms)
// served from one loopback HTTP server. Coverage scoring compares the
// rewritten HTML against the inventories exported here.
import http from 'node:http';

const PATTERN_MB = 1024 * 1024;
function patternBuffer(bytes) {
  const b = Buffer.alloc(bytes);
  for (let i = 0; i < bytes; i++) b[i] = i % 251;
  return b;
}
const FILE20 = patternBuffer(20 * PATTERN_MB);
const MEDIA5 = patternBuffer(5 * PATTERN_MB);
const IMG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4]);

function htmlPage(title, head, body) {
  return `<!doctype html><html><head><title>${title}</title>${head}</head><body>${body}</body></html>`;
}

export const ARCHETYPES = {
  youtube: {
    label: 'youtube.com (sim)',
    index: '/yt/',
    refs: {
      nav: ['/watch?v=abc123', '/results?search_query=lofi'],
      imgSrc: ['/yt/thumb1.jpg'],
      imgSrcset: ['/yt/thumb1.jpg', '/yt/thumb2.jpg', '/yt/poster.jpg'],
      cssLink: ['/yt/style.css'],
      scriptSrc: ['/yt/app.js'],
      cssInline: ['/yt/bg.png'],
      cssExternal: ['/yt/sprite.png', '/yt/font.woff2'],
      videoPoster: ['/yt/poster.jpg'],
      videoSrc: ['/yt/video.mp4'],
      formAction: ['/results'],
      xhrFetch: ['/yt/api/search?q=lofi'],
      sse: ['/yt/events'],
      websocket: ['wss://ws.yt.invalid/socket'],
    },
  },
  invidious: {
    label: 'yewtu.be (sim invidious)',
    index: '/invidious/',
    refs: {
      nav: ['/watch?v=xyz', '/channel/UC123'],
      imgSrc: ['/invidious/thumb.jpg'],
      imgSrcset: ['/invidious/thumb.jpg', '/invidious/thumb2.jpg'],
      cssLink: ['/invidious/style.css'],
      scriptSrc: [],
      cssInline: [],
      cssExternal: ['/invidious/bg.png'],
      videoPoster: [],
      videoSrc: ['/invidious/video.mp4'],
      formAction: ['/search'],
      xhrFetch: ['/invidious/api/comments'],
      sse: [],
      websocket: [],
    },
  },
  bing: {
    label: 'bing.com (sim)',
    index: '/bing/',
    refs: {
      nav: ['/search?q=cats', '/images'],
      imgSrc: ['/bing/logo.png'],
      imgSrcset: [],
      cssLink: ['/bing/style.css'],
      scriptSrc: ['/bing/app.js'],
      cssInline: ['/bing/bg.png'],
      cssExternal: ['/bing/sprite.png'],
      videoPoster: [],
      videoSrc: [],
      formAction: ['/search'],
      xhrFetch: ['/bing/api/autocomplete?q=c'],
      sse: [],
      websocket: [],
    },
  },
  chatgpt: {
    label: 'chatgpt.com (sim)',
    index: '/chat/',
    refs: {
      nav: [],
      imgSrc: [],
      imgSrcset: [],
      cssLink: ['/chat/style.css'],
      scriptSrc: ['/chat/bundle.js'],
      cssInline: [],
      cssExternal: [],
      videoPoster: [],
      videoSrc: [],
      formAction: [],
      xhrFetch: ['/chat/api/conversations'],
      sse: ['/chat/api/stream'],
      websocket: ['wss://chat.invalid/ws'],
    },
  },
  discord: {
    label: 'discord.com (sim)',
    index: '/discord/',
    refs: {
      nav: ['/channels/@me'],
      imgSrc: [],
      imgSrcset: [],
      cssLink: ['/discord/style.css'],
      scriptSrc: ['/discord/app.js'],
      cssInline: [],
      cssExternal: ['/discord/bg.png'],
      videoPoster: [],
      videoSrc: [],
      formAction: [],
      xhrFetch: ['/discord/api/users/@me'],
      sse: [],
      websocket: ['wss://gateway.discord.invalid/?v=10'],
    },
  },
  nowgg: {
    label: 'now.gg (sim cloud gaming)',
    index: '/nowgg/',
    refs: {
      nav: [],
      imgSrc: [],
      imgSrcset: [],
      cssLink: [],
      scriptSrc: ['/nowgg/player.js'],
      cssInline: [],
      cssExternal: [],
      videoPoster: [],
      videoSrc: ['/nowgg/stream.m3u8'],
      formAction: [],
      xhrFetch: ['/nowgg/api/session'],
      sse: [],
      websocket: ['wss://signal.nowgg.invalid/'],
    },
  },
  example: {
    label: 'example.com (sim minimal)',
    index: '/example/',
    refs: {
      nav: [],
      imgSrc: [],
      imgSrcset: [],
      cssLink: ['/example/style.css'],
      scriptSrc: [],
      cssInline: [],
      cssExternal: [],
      videoPoster: [],
      videoSrc: [],
      formAction: [],
      xhrFetch: [],
      sse: [],
      websocket: [],
    },
  },
  wikipedia: {
    label: 'wikipedia.org (sim wiki)',
    index: '/wiki/',
    refs: {
      nav: ['/wiki/Article', '/wiki/Help:Contents'],
      imgSrc: ['/wiki/logo.png'],
      imgSrcset: ['/wiki/logo.png', '/wiki/logo2.png'],
      cssLink: ['/wiki/style.css'],
      scriptSrc: ['/wiki/app.js'],
      cssInline: [],
      cssExternal: ['/wiki/bg.png'],
      videoPoster: [],
      videoSrc: [],
      formAction: ['/w/index.php'],
      xhrFetch: ['/wiki/api.php?action=query'],
      sse: [],
      websocket: [],
    },
  },
};

function archetypeHtml(key) {
  const R = ARCHETYPES[key].refs;
  const links = R.nav.map((u) => `<a href="${u}">link</a>`).join('');
  const imgs = R.imgSrc.map((u) => `<img src="${u}">`).join('');
  const srcset = R.imgSrcset.length
    ? `<img src="${R.imgSrcset[0]}" srcset="${R.imgSrcset.map((u, i) => `${u} ${480 * (i + 1)}w`).join(', ')}">`
    : '';
  const cssLinks = R.cssLink.map((u) => `<link rel="stylesheet" href="${u}">`).join('');
  const scripts = R.scriptSrc.map((u) => `<script src="${u}"></script>`).join('');
  const inlineCss = R.cssInline.length
    ? `<style>.hero{background:url(${R.cssInline[0]})}</style>` : '';
  const video = (R.videoPoster.length || R.videoSrc.length)
    ? `<video ${R.videoPoster.length ? `poster="${R.videoPoster[0]}"` : ''} ${R.videoSrc.length ? `src="${R.videoSrc[0]}"` : ''}></video>` : '';
  const form = R.formAction.length
    ? `<form action="${R.formAction[0]}" method="GET"><input name="q"></form>` : '';
  const jsCalls = [
    ...R.xhrFetch.map((u) => `fetch('${u}')`),
    ...R.sse.map((u) => `new EventSource('${u}')`),
    ...R.websocket.map((u) => `new WebSocket('${u}')`),
  ].join(';');
  const inlineScript = jsCalls ? `<script>${jsCalls}</script>` : '';
  return htmlPage(key, cssLinks + inlineCss, links + imgs + srcset + video + form + scripts + inlineScript);
}

const CSS_BODIES = {
  '/yt/style.css': `.a{background:url(/yt/sprite.png)} @font-face{src:url(/yt/font.woff2)}`,
  '/invidious/style.css': `.a{background:url(bg.png)}`,
  '/bing/style.css': `.a{background:url(/bing/sprite.png)}`,
  '/chat/style.css': `.a{color:#111}`,
  '/discord/style.css': `.a{background:url(/discord/bg.png)}`,
  '/example/style.css': `.x{color:red}`,
  '/wiki/style.css': `.a{background:url(/wiki/bg.png)}`,
};

function withRange(req, res, buf, type) {
  const range = req.headers.range;
  if (range) {
    const m = /^bytes=(\d+)-(\d*)$/.exec(range);
    if (m) {
      const start = Number(m[1]);
      const end = m[2] ? Math.min(Number(m[2]), buf.length - 1) : buf.length - 1;
      res.writeHead(206, {
        'content-type': type,
        'content-range': `bytes ${start}-${end}/${buf.length}`,
        'accept-ranges': 'bytes',
        'content-length': end - start + 1,
      });
      res.end(buf.subarray(start, end + 1));
      return true;
    }
  }
  res.writeHead(200, { 'content-type': type, 'content-length': buf.length, 'accept-ranges': 'bytes' });
  res.end(buf);
  return true;
}

export async function startTargets() {
  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    const p = u.pathname;
    try {
      if (p === '/file20.bin') return withRange(req, res, FILE20, 'application/octet-stream');
      if (p.endsWith('video.mp4') || p.endsWith('stream.m3u8')) return withRange(req, res, MEDIA5, 'video/mp4');
      if (p === '/api/echo-post') {
        const chunks = [];
        for await (const c of req) chunks.push(c);
        const body = Buffer.concat(chunks);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ echo: body.toString('utf8'), ct: req.headers['content-type'] || '' }));
        return;
      }
      if (p === '/api/setcookie') {
        res.writeHead(200, { 'content-type': 'text/plain', 'set-cookie': 'session=abc123; Path=/' });
        res.end('cookie-set');
        return;
      }
      if (p === '/api/protected') {
        const has = (req.headers.cookie || '').includes('session=abc123');
        res.writeHead(has ? 200 : 401, { 'content-type': 'text/plain' });
        res.end(has ? 'protected-ok' : 'no-cookie');
        return;
      }
      if (p === '/slowdrip') {
        res.writeHead(200, { 'content-type': 'application/octet-stream' });
        const chunk = patternBuffer(10 * 1024);
        for (let i = 0; i < 20; i++) {
          res.write(chunk);
          await new Promise((r) => setTimeout(r, 100));
        }
        res.end();
        return;
      }
      if (p === '/redir') { res.writeHead(302, { location: '/yt/' }); res.end(); return; }
      if (CSS_BODIES[p]) {
        res.writeHead(200, { 'content-type': 'text/css' });
        res.end(CSS_BODIES[p]);
        return;
      }
      for (const [key, arch] of Object.entries(ARCHETYPES)) {
        if (p === arch.index) {
          res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
          res.end(archetypeHtml(key));
          return;
        }
      }
      if (p.endsWith('.js') || p.endsWith('.m3u8')) {
        res.writeHead(200, { 'content-type': 'text/javascript' });
        res.end('// simulated bundle\nconsole.log("app");\n');
        return;
      }
      if (p.endsWith('.jpg') || p.endsWith('.png') || p.endsWith('.woff2')) {
        res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': IMG.length });
        res.end(IMG);
        return;
      }
      if (p.startsWith('/yt/api/') || p.startsWith('/invidious/api/') || p.startsWith('/bing/api/') ||
          p.startsWith('/chat/api/') || p.startsWith('/discord/api/') || p.startsWith('/nowgg/api/')) {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true, path: p }));
        return;
      }
      res.writeHead(404, { 'content-type': 'text/plain' });
      res.end('not simulated');
    } catch (e) {
      res.writeHead(500);
      res.end(String(e && e.message || e));
    }
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;
  return {
    port,
    base: `http://127.0.0.1:${port}`,
    close: () => server.close(),
  };
}
