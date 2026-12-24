// nanoweb architecture bake-off harness: nanoweb-wtws vs nanoweb-pulsarwisp
// against simulated site archetypes (youtube/yewtu.be/bing/chatgpt/discord/
// now.gg anatomies) on loopback. See bench/RESULTS.md for reports.
//
//   node bench/run.mjs --gen 1 [--label "baseline"]
//
// Notes on fidelity (also in RESULTS.md):
// - No external internet in sandbox: targets are local simulators.
// - WTWS leg uses the real session handler over mock transports (the
//   native QUIC addon can't load here — glibc). pulsar-wisp leg is live
//   werift SCTP. Absolute numbers are loopback-class; compare relatively.
import http from 'node:http';
import { readFileSync, appendFileSync, existsSync } from 'node:fs';
import vm from 'node:vm';
import { startTargets, ARCHETYPES } from './targets.mjs';
import { createAppServer, handleAppFetch } from '../nanoweb/server.mjs';
import { createPwServer } from '../pulsar-wisp/server.mjs';
import { loadOrCreateCert } from '../wtws/cert.mjs';
import { connectMockWtws } from './wtclient.mjs';
import { connectPwClient } from './pwclient.mjs';

const GEN = (() => {
  const i = process.argv.indexOf('--gen');
  return i > 0 ? process.argv[i + 1] : '1';
})();
const LABEL = (() => {
  const i = process.argv.indexOf('--label');
  return i > 0 ? process.argv[i + 1] : '';
})();

const loadPlain = (rel) => {
  const code = readFileSync(new URL(rel, import.meta.url), 'utf8');
  vm.runInThisContext(code, { filename: rel });
  return globalThis;
};
loadPlain('../nanoweb/client/codec.js');
const codecWtws = globalThis.NWCodec;
loadPlain('../nanoweb-pulsarwisp/client/codec.js');
const codecPw = globalThis.NWCodec;
loadPlain('../nanoweb/client/httputil.js');
const httpLoaded = globalThis.NWHttp;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const median = (xs) => { const s = [...xs].sort((a, b) => a - b); return s[Math.floor(s.length / 2)]; };
const mbps = (bytes, ms) => Math.round((bytes / (1024 * 1024)) / (ms / 1000) * 10) / 10;

function collectRoutes(html, codec) {
  const out = new Set();
  for (const m of html.matchAll(/\/p\/([A-Za-z0-9_-]+)/g)) {
    try { out.add(codec.decode(m[1])); } catch { /* ignore */ }
  }
  return out;
}
function collectCssRoutes(cssText, codec) {
  const out = new Set();
  for (const m of cssText.matchAll(/url\(\s*(?:"([^"]*)"|'([^']*)'|([^)'"\s]+))\s*\)/g)) {
    const v = m[1] ?? m[2] ?? m[3] ?? '';
    if (v.startsWith('/p/')) { try { out.add(codec.decode(v.slice(3))); } catch { /* ignore */ } }
  }
  return out;
}

async function collectBody(body) {
  if (body == null) return Buffer.alloc(0);
  if (Buffer.isBuffer(body) || body instanceof Uint8Array) return Buffer.from(body);
  const chunks = [];
  if (body instanceof ReadableStream) {
    const reader = body.getReader();
    for (;;) { const { done, value } = await reader.read(); if (done) break; if (value) chunks.push(Buffer.from(value)); }
  } else if (typeof body[Symbol.asyncIterator] === 'function') {
    for await (const c of body) chunks.push(Buffer.from(c));
  }
  return Buffer.concat(chunks);
}

async function readAllTimed(readable, timeoutMs = 20000) {
  const reader = readable.getReader();
  const chunks = [];
  let ttfb = null;
  const t0 = performance.now();
  let timer = null;
  const deadline = new Promise((_, rej) => {
    timer = setTimeout(() => {
      reader.cancel().catch(() => {});
      rej(new Error(`tunnel read timeout after ${timeoutMs}ms (${chunks.reduce((a, c) => a + c.length, 0)} bytes received)`));
    }, timeoutMs);
  });
  deadline.catch(() => {}); // swallowed if the read wins the race
  try {
    for (;;) {
      const { done, value } = await Promise.race([reader.read(), deadline]);
      if (done) break;
      if (value && value.length) {
        if (ttfb === null) ttfb = performance.now() - t0;
        chunks.push(value);
      }
    }
  } finally {
    if (timer) clearTimeout(timer);
  }
  if (performance.now() - t0 >= timeoutMs) {
    throw new Error(`tunnel read timeout after ${timeoutMs}ms (${chunks.reduce((a, c) => a + c.length, 0)} bytes received)`);
  }
  const total = chunks.reduce((a, c) => a + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { out.set(c, off); off += c.length; }
  return { bytes: out, ttfbMs: ttfb ?? 0, totalMs: performance.now() - t0 };
}

async function tunnelRequest(client, helperPort, { method = 'GET', target, headers = {}, body = null }, timeoutMs = 20000) {
  const stream = client.openTCP ? await client.openTCP('127.0.0.1', helperPort) : null;
  const write = stream.write ? stream.write.bind(stream) : stream.send.bind(stream);
  const path = '/fetch?u=' + encodeURIComponent(target);
  let head = `${method} ${path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n`;
  for (const [k, v] of Object.entries(headers)) head += `${k}: ${v}\r\n`;
  if (body) head += `Content-Length: ${body.length}\r\n`;
  head += '\r\n';
  await write(head);
  if (body && body.length) await write(body);
  const { bytes, ttfbMs, totalMs } = await readAllTimed(stream.readable, timeoutMs);
  try { await stream.close(); } catch { /* ignore */ }
  const parsed = httpLoaded.parseResponse(bytes);
  return { status: parsed.status, headers: parsed.headers, body: parsed.body, ttfbMs, totalMs };
}

async function directGet(pwSession, targetPort, path, timeoutMs = 60000) {
  const stream = await pwSession.openTCP('127.0.0.1', targetPort);
  await stream.send(`GET ${path} HTTP/1.0\r\n\r\n`);
  const { bytes, ttfbMs, totalMs } = await readAllTimed(stream.readable, timeoutMs);
  try { stream.close(); } catch { /* ignore */ }
  const parsed = httpLoaded.parseResponse(bytes);
  return { status: parsed.status, headers: parsed.headers, body: parsed.body, ttfbMs, totalMs };
}

function swRouteDecision(codecNs, reqAbs, clientAbs, method = 'GET') {
  if (codecNs && typeof codecNs.decideRoute === 'function') {
    try { return codecNs.decideRoute(reqAbs, clientAbs, method); } catch { return null; }
  }
  // Baseline SW rule (both shipped sw.js): intercept only /p/ URLs on the
  // nanoweb origin; everything else falls through to the browser.
  try {
    const r = new URL(reqAbs);
    const c = new URL(clientAbs);
    if (r.origin !== c.origin) return null;
    const idx = r.pathname.indexOf('/p/');
    if (idx < 0) return null;
    return codecNs.decode(r.pathname.slice(idx + 3));
  } catch { return null; }
}

async function categoryScores(archKey, tBase, helperFetch, codecNs) {
  const inv = ARCHETYPES[archKey].refs;
  const indexAbs = new URL(ARCHETYPES[archKey].index, tBase).href;
  const indexRes = await helperFetch(indexAbs);
  const html = indexRes.body.toString('utf8');
  const routes = collectRoutes(html, codecNs);
  const abs = (ref) => new URL(ref, tBase).href;
  const cats = {};
  const score = (name, list, set) => {
    const total = list.length;
    const pass = list.filter((r) => set.has(abs(r))).length;
    cats[name] = { pass, total };
  };
  score('nav', inv.nav, routes);
  score('img', inv.imgSrc, routes);
  score('imgSrcset', inv.imgSrcset, routes);
  score('cssLink', inv.cssLink, routes);
  score('script', inv.scriptSrc, routes);
  score('cssInline', inv.cssInline, routes);
  score('videoPoster', inv.videoPoster, routes);
  score('videoSrc', inv.videoSrc, routes);
  score('formAction', inv.formAction, routes);
  // external CSS
  {
    let pass = 0;
    for (const cssRef of inv.cssLink) {
      const cssAbs = abs(cssRef);
      const cssRes = await helperFetch(cssAbs);
      const cssRoutes = collectCssRoutes(cssRes.body.toString('utf8'), codecNs);
      for (const expectRef of inv.cssExternal) {
        if (cssRoutes.has(new URL(expectRef, cssAbs).href)) pass++;
      }
    }
    cats.cssExternal = { pass, total: inv.cssExternal.length };
  }
  // SW routing (xhr/sse) via codec decision function
  const clientAbs = 'http://127.0.0.1:8080/p/' + codecNs.encode(indexAbs);
  const swScore = (list) => list.filter((r) => swRouteDecision(codecNs, abs(r), clientAbs) === abs(r)).length;
  cats.xhr = { pass: swScore(inv.xhrFetch), total: inv.xhrFetch.length };
  cats.sse = { pass: swScore(inv.sse), total: inv.sse.length };
  cats.websocket = { pass: 0, total: inv.websocket.length }; // SWs cannot intercept WS (both archs)
  let pass = 0, total = 0;
  for (const c of Object.values(cats)) { pass += c.pass; total += c.total; }
  return { cats, pass, total, pct: total ? Math.round(1000 * pass / total) / 10 : 100 };
}

async function graphLoad(client, helperPort, archKey, tBase, codecNs) {
  const indexAbs = new URL(ARCHETYPES[archKey].index, tBase).href;
  const times = [];
  for (let run = 0; run < 5; run++) {
    const t0 = performance.now();
    const idx = await tunnelRequest(client, helperPort, { target: indexAbs });
    const html = Buffer.from(idx.body).toString('utf8');
    const routes = [...collectRoutes(html, codecNs)]
      .filter((u) => /\.(css|js|jpg|png|woff2)(\?|$)/i.test(new URL(u).pathname))
      .filter((u) => u !== indexAbs);
    for (const sub of routes) {
      await tunnelRequest(client, helperPort, { target: sub });
    }
    times.push(performance.now() - t0);
    await sleep(30);
  }
  return median(times);
}

async function main() {
  const targets = await startTargets();
  const tBase = targets.base;

  const helperA = createAppServer();
  await new Promise((r) => helperA.listen(0, '127.0.0.1', r));
  const helperAPort = helperA.address().port;
  const helperB = createAppServer();
  await new Promise((r) => helperB.listen(0, '127.0.0.1', r));
  const helperBPort = helperB.address().port;

  const cert = loadOrCreateCert({ keyFile: '/tmp/pw-bench-key.pem', certFile: '/tmp/pw-bench-cert.pem' });
  const pwServer = await createPwServer({ port: 0, host: '127.0.0.1', cert });

  const wtClient = await connectMockWtws({});
  const pwSession = await connectPwClient('127.0.0.1', pwServer.port, pwServer.fingerprint);

  const helperFetchA = async (abs) => { const o = await handleAppFetch(abs); return { ...o, body: await collectBody(o.body) }; };
  const helperFetchB = async (abs) => { const o = await handleAppFetch(abs); return { ...o, body: await collectBody(o.body) }; };

  const resultsPath = new URL('./RESULTS.md', import.meta.url);
  if (!existsSync(resultsPath)) appendFileSync(resultsPath, '# nanoweb architecture bake-off\n\n');
  const out = (s = '') => { console.log(s); appendFileSync(resultsPath, s + '\n'); };

  out(`## Generation ${GEN}${LABEL ? ' — ' + LABEL : ''} (${new Date().toISOString()})`);
  out('');
  out('Environment: loopback only; simulated site anatomies (no external net in sandbox);');
  out('WTWS leg = real session handler over mock transports (native addon unavailable: glibc);');
  out('pulsar-wisp leg = live werift SCTP. Compare relatively, not absolutely.');
  out('');

  // ---- support scorecard ----
  out('### Support scorecard (coverage of tunnel-routable references, %)');
  out('');
  out('| archetype | wtws helper % | pulsar-wisp helper % | nav | img+srcset | css (link+inline+ext) | script | video | form | xhr/sse (SW) | ws |');
  out('|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|');
  const support = {};
  for (const key of Object.keys(ARCHETYPES)) {
    const a = await categoryScores(key, tBase, helperFetchA, codecWtws);
    const b = await categoryScores(key, tBase, helperFetchB, codecPw);
    support[key] = { a, b };
    const c = a.cats;
    const cell = (name) => (c[name] && c[name].total ? `${c[name].pass}/${c[name].total}` : '—');
    const cssCell = [cell('cssLink'), cell('cssInline'), cell('cssExternal')].join(' ');
    out(`| ${ARCHETYPES[key].label} | ${a.pct} | ${b.pct} | ${cell('nav')} | ${cell('img')} ${cell('imgSrcset')} | ${cssCell} | ${cell('script')} | ${cell('videoSrc')} ${cell('videoPoster')} | ${cell('formAction')} | xhr ${cell('xhr')} sse ${cell('sse')} | ${cell('websocket')} |`);
  }
  const avg = (k) => Object.values(support).reduce((s, v) => s + v[k].pct, 0) / Object.keys(support).length;
  out(`| **average** | **${avg('a').toFixed(1)}** | **${avg('b').toFixed(1)}** | | | | | | | | |`);
  out('');

  // ---- graph load ----
  out('### Simulated page graph load via helper tunnel (median of 5, ms)');
  out('');
  out('| archetype | nanoweb-wtws | nanoweb-pulsarwisp |');
  out('|---|---:|---:|');
  for (const key of Object.keys(ARCHETYPES)) {
    let ta = -1, tb = -1;
    try { ta = await graphLoad(wtClient, helperAPort, key, tBase, codecWtws); } catch { /* FAIL cell */ }
    try { tb = await graphLoad(pwSession, helperBPort, key, tBase, codecPw); } catch { /* FAIL cell */ }
    out(`| ${ARCHETYPES[key].label} | ${ta >= 0 ? ta.toFixed(0) : 'FAIL'} | ${tb >= 0 ? tb.toFixed(0) : 'FAIL'} |`);
  }
  out('');

  // ---- transfer ----
  out('### Transfer speed — 20 MiB file (loopback)');
  out('');
  const fileAbs = `${tBase}/file20.bin`;
  const timeFetch = async (fn) => {
    const t0 = performance.now();
    const r = await fn();
    return { ms: performance.now() - t0, bytes: r.body ? r.body.length : r.length };
  };
  const rows = [];
  const doRow = async (name, fn) => {
    try {
      const r = await fn();
      const speed = mbps(r.bytes, r.ms);
      rows.push([name, speed, r.ms]);
      out(`| ${name} | ${speed} | ${r.ms.toFixed(0)} |`);
    } catch (e) {
      rows.push([name, 'FAIL', 0]);
      out(`| ${name} | FAIL (${String((e && e.message) || e).slice(0, 90)}) | — |`);
    }
  };
  out('| path | MiB/s | total ms |');
  out('|---|---:|---:|');
  await doRow('helper-only (shared fetch+buffer)', async () => {
    const r = await timeFetch(async () => { const o = await handleAppFetch(fileAbs); return { body: await collectBody(o.body) }; });
    return { ms: r.ms, bytes: r.bytes };
  });
  await doRow('nanoweb-wtws end-to-end (mock QUIC leg)', async () => {
    const r = await tunnelRequest(wtClient, helperAPort, { target: fileAbs }, 60000);
    return { ms: r.totalMs, bytes: r.body.length };
  });
  await doRow('nanoweb-pulsarwisp end-to-end (helper)', async () => {
    const r = await tunnelRequest(pwSession, helperBPort, { target: fileAbs }, 60000);
    return { ms: r.totalMs, bytes: r.body.length };
  });
  await doRow('pulsar-wisp direct stream (no helper)', async () => {
    const r = await directGet(pwSession, targets.port, '/file20.bin', 60000);
    return { ms: r.totalMs, bytes: r.body.length };
  });
  out('');

  // ---- functional: range / POST / cookies (per arch, via tunnel) ----
  out('### Functional capabilities (via tunnel to helper)');
  out('');
  out('| capability | nanoweb-wtws | nanoweb-pulsarwisp |');
  out('|---|:-:|:-:|');
  const functional = async (client, helperPort) => {
    const res = {};
    try {
      const r = await tunnelRequest(client, helperPort, {
        target: `${tBase}/yt/video.mp4`, headers: { Range: 'bytes=100-199' },
      });
      res.range = r.status === 206 && r.body.length === 100 ? 'pass' : `fail (${r.status}, ${r.body.length}B)`;
    } catch (e) { res.range = 'fail (' + (e && e.message || e) + ')'; }
    try {
      const body = new TextEncoder().encode('hello-post');
      const r = await tunnelRequest(client, helperPort, {
        method: 'POST', target: `${tBase}/api/echo-post`,
        headers: { 'Content-Type': 'text/plain' }, body,
      });
      const txt = Buffer.from(r.body).toString('utf8');
      res.post = txt.includes('hello-post') ? 'pass' : `fail (${txt.slice(0, 40)})`;
    } catch (e) { res.post = 'fail (' + (e && e.message || e) + ')'; }
    try {
      const first = await tunnelRequest(client, helperPort, { target: `${tBase}/api/setcookie` });
      const sc = String(first.headers['set-cookie'] || '');
      const pair = sc.split(';')[0].trim();
      if (!pair) { res.cookie = 'fail (no set-cookie forwarded)'; }
      else {
        const r = await tunnelRequest(client, helperPort, { target: `${tBase}/api/protected`, headers: { Cookie: pair } });
        res.cookie = Buffer.from(r.body).toString('utf8').includes('protected-ok') ? 'pass' : 'fail';
      }
    } catch (e) { res.cookie = 'fail (' + (e && e.message || e) + ')'; }
    return res;
  };
  const fa = await functional(wtClient, helperAPort);
  const fb = await functional(pwSession, helperBPort);
  out(`| Range (media seek) | ${fa.range} | ${fb.range} |`);
  out(`| POST forwarding | ${fa.post} | ${fb.post} |`);
  out(`| Cookie session | ${fa.cookie} | ${fb.cookie} |`);
  out('');

  // ---- slow-drip TTFB (helper-level, direct HTTP to helper /fetch) ----
  const slowTtfb = async (helperPort) => {
    return new Promise((resolve) => {
      const t0 = performance.now();
      let first = null;
      const req = http.get(
        { host: '127.0.0.1', port: helperPort, path: '/fetch?u=' + encodeURIComponent(`${tBase}/slowdrip`) },
        (res) => {
          res.on('data', () => { if (first === null) first = performance.now() - t0; });
          res.on('end', () => resolve({ ttfb: first ?? -1, total: performance.now() - t0 }));
        },
      );
      req.on('error', () => resolve({ ttfb: -1, total: -1 }));
    });
  };
  const sA = await slowTtfb(helperAPort);
  const sB = await slowTtfb(helperBPort);
  out('### Streaming/TTFB — slow-drip 200 KiB over ~2 s');
  out('');
  out(`- helper TTFB: wtws-helper ${sA.ttfb.toFixed(0)} ms, pulsarwisp-helper ${sB.ttfb.toFixed(0)} ms (total ${sA.total.toFixed(0)} / ${sB.total.toFixed(0)} ms)`);
  const tdA = await tunnelRequest(wtClient, helperAPort, { target: `${tBase}/slowdrip` });
  const tdB = await tunnelRequest(pwSession, helperBPort, { target: `${tBase}/slowdrip` });
  out(`- tunnel TTFB (slow-drip first byte): nanoweb-wtws ${tdA.ttfbMs.toFixed(0)} ms, nanoweb-pulsarwisp ${tdB.ttfbMs.toFixed(0)} ms`);
  out('');

  out('(results appended live to bench/RESULTS.md)');

  try { wtClient.close(); } catch { /* ignore */ }
  try { await pwSession._pwClose(); } catch { /* ignore */ }
  pwServer.close();
  helperA.close();
  helperB.close();
  targets.close();
  process.exit(0);
}

main().catch((e) => { console.error('BENCH FAIL:', e); process.exit(1); });
