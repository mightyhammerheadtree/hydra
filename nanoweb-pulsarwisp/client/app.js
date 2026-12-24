// nanoweb-pulsarwisp page controller (twin of nanoweb/client/app.js,
// transport = pulsar-wisp instead of WTWS).
import { connect } from './wisp.js';

const $ = (id) => document.getElementById(id);
const injected = window.__PWN__ || {};
const looksInjected = !!(injected.fingerprint && !String(injected.fingerprint).startsWith('__'));

$('endpoint').value = looksInjected ? `${injected.host}:${injected.port}` : '127.0.0.1:4393';
$('fingerprint').value = looksInjected ? injected.fingerprint : '';
$('fingerprint').placeholder = 'DTLS fingerprint (AA:BB:…) — printed by your pulsar-wisp server';
const APP_HOST = '127.0.0.1';
const APP_PORT = looksInjected && /^\d+$/.test(String(injected.appPort || '')) ? Number(injected.appPort) : 18081;

let swReady = null;
async function ensureServiceWorker() {
  if (!('serviceWorker' in navigator)) throw new Error('service workers unsupported in this browser');
  if (!swReady) {
    swReady = (async () => {
      const reg = await navigator.serviceWorker.register('sw.js');
      await navigator.serviceWorker.ready;
      return reg;
    })();
  }
  return swReady;
}

async function pushConfigToSw() {
  const reg = await ensureServiceWorker();
  const cfg = {
    type: 'nw-config',
    endpoint: $('endpoint').value.trim(),
    fingerprint: $('fingerprint').value.trim(),
    appHost: APP_HOST,
    appPort: APP_PORT,
  };
  const target = reg.active || navigator.serviceWorker.controller;
  if (target) target.postMessage(cfg);
  return cfg;
}

async function testConnection() {
  const cfg = await pushConfigToSw();
  const el = $('status');
  el.textContent = 'connecting via pulsar-wisp…';
  el.className = '';
  try {
    const conn = await connect(cfg.endpoint, { fingerprint: cfg.fingerprint });
    el.textContent = 'pulsar-wisp connected ✓';
    el.className = 'ok';
    conn.close();
  } catch (e) {
    el.textContent = 'pulsar-wisp connect failed: ' + ((e && e.message) || e);
    el.className = 'err';
  }
}

function normalizeUrl(raw) {
  let s = (raw || '').trim();
  if (!s) return '';
  if (!/^[a-z][a-z0-9+.-]*:/i.test(s)) s = 'https://' + s;
  return new URL(s).href;
}

async function go() {
  const status = $('status');
  try {
    const href = normalizeUrl($('url').value);
    if (!href) return;
    await pushConfigToSw();
    $('view').src = '/p/' + NWCodec.encode(href);
    status.textContent = 'loading ' + href;
    status.className = '';
  } catch (e) {
    status.textContent = 'error: ' + ((e && e.message) || e);
    status.className = 'err';
  }
}

$('go').onclick = go;
$('url').addEventListener('keydown', (e) => { if (e.key === 'Enter') go(); });
$('testconn').onclick = testConnection;

ensureServiceWorker()
  .then(() => pushConfigToSw())
  .then(() => { $('status').textContent = 'ready — type a URL and press Go'; })
  .catch((e) => {
    $('status').textContent = 'service worker failed: ' + ((e && e.message) || e);
    $('status').className = 'err';
  });
