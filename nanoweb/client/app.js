// nanoweb-wtws page controller.
// Registers the service worker, hands it the WTWS config, and navigates the
// iframe through /p/<b64url(target)> routes the SW tunnels via WTWS.
import { connect } from './wtws.js';

const $ = (id) => document.getElementById(id);
const injected = window.__NW__ || {};
const looksInjected = !!(injected.hash && !String(injected.hash).startsWith('__'));

const wtPort = looksInjected && /^\d+$/.test(String(injected.port || '')) ? injected.port : '4433';
$('wturl').value = `https://${location.hostname}:${wtPort}/wtws`;
$('hash').value = looksInjected ? injected.hash : '';
$('token').value = looksInjected ? (injected.token || '') : '';
$('hash').placeholder = 'SHA-256 cert hash (b64) — from your server log or /wtws-hash.txt';
const APP_HOST = '127.0.0.1';
const APP_PORT = looksInjected && /^\d+$/.test(String(injected.appPort || '')) ? Number(injected.appPort) : 18080;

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
    url: $('wturl').value.trim(),
    hash: $('hash').value.trim(),
    token: $('token').value,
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
  el.textContent = 'connecting via WTWS…';
  el.className = '';
  try {
    const conn = await connect({ url: cfg.url, certHashB64: cfg.hash || undefined, token: cfg.token });
    el.textContent = 'WTWS connected ✓';
    el.className = 'ok';
    conn.close();
  } catch (e) {
    el.textContent = 'WTWS connect failed: ' + ((e && e.message) || e);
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

// Boot: register SW + publish config early so the first navigation is fast.
ensureServiceWorker()
  .then(() => pushConfigToSw())
  .then(() => { $('status').textContent = 'ready — type a URL and press Go'; })
  .catch((e) => {
    $('status').textContent = 'service worker failed: ' + ((e && e.message) || e);
    $('status').className = 'err';
  });
