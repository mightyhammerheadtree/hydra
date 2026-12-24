// larpview app — UI wiring for the LarpCode browser client.
//
// Layout (per spec): a left bar whose top strip carries the options
// (New chat, Settings) above the chat-history list, and the main chat
// pane beside it. Controls are mounted from the vendored m3svelte.js
// bundle (Material 3 / Svelte — see web/m3svelte.js) with native-element
// fallbacks if the bundle fails to load. All server traffic goes
// through LarpApi (api.js); live updates arrive over the SSE event
// stream and trigger targeted refetches (the stream is volatile by
// contract, so refetch-on-event is the robust minimal strategy).
import { LarpApi, LarpApiError, modelRefOf } from './api.js';

const $ = (sel) => document.querySelector(sel);
const SETTINGS_KEY = 'larpview.settings';
const LAST_SESSION_KEY = 'larpview.lastSession';
const PAGE_SIZE = 100;
const ROW_ACTIONS = [['rename', 'Rename'], ['fork', 'Fork'], ['archive', 'Archive'], ['delete', 'Delete']];

// The m3svelte bundle is browser-only (and ~1.3 MB), so it is NOT awaited:
// the shell wires up instantly with native fallbacks, the bundle downloads
// in parallel (see <link rel=modulepreload> in index.html), and controls
// upgrade in place when it arrives (upgradeControls). The DOM guard keeps
// pure helpers (mdLite) importable under Node tests.
let M3 = null;
let snackbarMounted = false;

// Inline Material Symbols (Iconify path data) — no runtime icon CDN needed.
const ICON = (body) => ({ width: 24, height: 24, body });
const ICONS = {
  add: ICON('<path fill="currentColor" d="M11 13H5v-2h6V5h2v6h6v2h-6v6h-2z"/>'),
  settings: ICON('<path fill="currentColor" d="m9.25 22l-.4-3.2q-.325-.125-.612-.3t-.563-.375L4.7 19.375l-2.75-4.75l2.575-1.95Q4.5 12.5 4.5 12.338v-.675q0-.163.025-.338L1.95 9.375l2.75-4.75l2.975 1.25q.275-.2.575-.375t.6-.3l.4-3.2h5.5l.4 3.2q.325.125.613.3t.562.375l2.975-1.25l2.75 4.75l-2.575 1.95q.025.175.025.338v.674q0 .163-.05.338l2.575 1.95l-2.75 4.75l-2.95-1.25q-.275.2-.575.375t-.6.3l-.4 3.2zm2.8-6.5q1.45 0 2.475-1.025T15.55 12t-1.025-2.475T12.05 8.5q-1.475 0-2.488 1.025T8.55 12t1.013 2.475T12.05 15.5"/>'),
  send: ICON('<path fill="currentColor" d="M3 20v-6l8-2l-8-2V4l19 8z"/>'),
  attachFile: ICON('<path fill="currentColor" d="M18 15.75q0 2.6-1.825 4.425T11.75 22t-4.425-1.825T5.5 15.75V6.5q0-1.875 1.313-3.187T10 2t3.188 1.313T14.5 6.5v8.75q0 1.15-.8 1.95t-1.95.8t-1.95-.8t-.8-1.95V6h2v9.25q0 .325.213.538t.537.212t.538-.213t.212-.537V6.5q-.025-1.05-.737-1.775T10 4t-1.775.725T7.5 6.5v9.25q-.025 1.775 1.225 3.013T11.75 20q1.75 0 2.975-1.237T16 15.75V6h2z"/>'),
  terminal: ICON('<path fill="currentColor" d="M4 20q-.825 0-1.412-.587T2 18V6q0-.825.588-1.412T4 4h16q.825 0 1.413.588T22 6v12q0 .825-.587 1.413T20 20zm0-2h16V8H4zm3.5-1l-1.4-1.4L8.675 13l-2.6-2.6L7.5 9l4 4zm4.5 0v-2h6v2z"/>'),
  stop: ICON('<path fill="currentColor" d="M6 18V6h12v12z"/>'),
  compress: ICON('<path fill="currentColor" d="M4 14v-2h16v2zm0-3V9h16v2zm7 11v-3.2l-1.6 1.6L8 19l4-4l4 4l-1.4 1.4l-1.6-1.55V22zm1-14L8 4l1.4-1.4L11 4.2V1h2v3.2l1.6-1.6L16 4z"/>'),
};

// ---------------------------------------------------------------------------
// tiny DOM + formatting helpers
// ---------------------------------------------------------------------------

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
}

function escapeHtml(s) {
  return String(s)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

/** Minimal markdown: fenced code, headings, lists, inline code/bold/italic/links. Input is escaped first. */
export function mdLite(src) {
  const lines = String(src ?? '').split('\n');
  const html = [];
  let para = [];
  let list = null; // 'ul' | 'ol'
  let inCode = false;
  let codeBuf = [];

  const inline = (text) => {
    const codes = [];
    let t = escapeHtml(text).replace(/`([^`]+)`/g, (_, c) => {
      codes.push(c);
      return `\u0000${codes.length - 1}\u0000`;
    });
    t = t
      .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
      .replace(/(^|[^*])\*([^*\n]+)\*/g, '$1<em>$2</em>')
      .replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>');
    return t.replace(/\u0000(\d+)\u0000/g, (_, i) => `<code>${codes[Number(i)]}</code>`);
  };
  const flushPara = () => {
    if (para.length) html.push(`<p>${para.map(inline).join('<br>')}</p>`);
    para = [];
  };
  const closeList = () => {
    if (list) html.push(`</${list}>`);
    list = null;
  };

  for (const line of lines) {
    if (line.startsWith('```')) {
      if (inCode) {
        html.push(`<pre><code>${escapeHtml(codeBuf.join('\n'))}</code></pre>`);
        codeBuf = [];
        inCode = false;
      } else {
        flushPara(); closeList(); inCode = true;
      }
      continue;
    }
    if (inCode) { codeBuf.push(line); continue; }
    const heading = /^(#{1,6})\s+(.*)$/.exec(line);
    if (heading) {
      flushPara(); closeList();
      const lvl = Math.min(heading[1].length + 2, 6);
      html.push(`<h${lvl}>${inline(heading[2])}</h${lvl}>`);
      continue;
    }
    const ul = /^\s*[-*]\s+(.*)$/.exec(line);
    const ol = /^\s*\d+[.)]\s+(.*)$/.exec(line);
    if (ul || ol) {
      flushPara();
      const kind = ul ? 'ul' : 'ol';
      if (list !== kind) { closeList(); html.push(`<${kind}>`); list = kind; }
      html.push(`<li>${inline((ul || ol)[1])}</li>`);
      continue;
    }
    if (line.trim() === '') { flushPara(); closeList(); continue; }
    closeList();
    para.push(line);
  }
  if (inCode) html.push(`<pre><code>${escapeHtml(codeBuf.join('\n'))}</code></pre>`);
  flushPara(); closeList();
  return html.join('\n');
}

function fmtWhen(ts) {
  if (!ts) return '';
  const d = new Date(ts);
  const diff = Date.now() - d.getTime();
  if (diff < 60_000) return 'now';
  if (diff < 3_600_000) return `${Math.floor(diff / 60_000)}m`;
  if (diff < 86_400_000) return `${Math.floor(diff / 3_600_000)}h`;
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}

function errText(e) {
  if (!e) return '';
  if (typeof e === 'string') return e;
  return e.data?.message || e.message || e.name || JSON.stringify(e);
}

function toolInputText(state) {
  const i = state?.input;
  if (i === undefined || i === null) return '';
  return typeof i === 'string' ? i : JSON.stringify(i, null, 2);
}

function toolOutputText(state) {
  if (!state) return '';
  if (Array.isArray(state.content) && state.content.length) {
    return state.content
      .map((c) => (typeof c === 'string' ? c : c?.text ?? JSON.stringify(c, null, 2)))
      .join('\n');
  }
  if (state.error) return errText(state.error);
  if (typeof state.output === 'string') return state.output;
  return '';
}

function fileToAttachment(file) {
  return file.arrayBuffer().then((buf) => {
    const bytes = new Uint8Array(buf);
    let bin = '';
    const CHUNK = 0x8000;
    for (let i = 0; i < bytes.length; i += CHUNK) {
      bin += String.fromCharCode(...bytes.subarray(i, i + CHUNK));
    }
    return {
      name: file.name,
      mime: file.type || 'application/octet-stream',
      source: { type: 'inline' },
      data: btoa(bin),
    };
  });
}

// ---------------------------------------------------------------------------
// m3svelte mounting helpers (with native fallbacks)
// ---------------------------------------------------------------------------

function labelSnip(s) {
  if (M3?.createRawSnippet) {
    return M3.createRawSnippet(() => ({ render: () => `<span>${escapeHtml(s)}</span>` }));
  }
  return (anchor) => anchor.before(document.createTextNode(s));
}
function htmlSnip(html) {
  if (M3?.createRawSnippet) return M3.createRawSnippet(() => ({ render: () => html }));
  return (anchor) => anchor.before(document.createTextNode(''));
}

const mountedSlots = new Map();
function mountSlot(slotId, Comp, props, fallback) {
  const slot = document.getElementById(slotId);
  if (!slot) return null;
  if (mountedSlots.has(slotId)) {
    try { M3?.unmount(mountedSlots.get(slotId)); } catch { /* ignore */ }
    mountedSlots.delete(slotId);
  }
  slot.replaceChildren();
  if (M3 && Comp && typeof M3.mount === 'function') {
    try {
      const inst = M3.mount(Comp, { target: slot, props });
      mountedSlots.set(slotId, inst);
      return inst;
    } catch { /* fall through to native fallback */ }
  }
  return fallback ? fallback(slot) : null;
}

const mountBags = new Map();
function bagClear(key) {
  for (const inst of mountBags.get(key) || []) { try { M3?.unmount(inst); } catch { /* ignore */ } }
  mountBags.set(key, []);
}
function bagMount(key, target, Comp, props) {
  if (!M3 || !Comp || typeof M3.mount !== 'function') return null;
  try {
    const inst = M3.mount(Comp, { target, props });
    if (!mountBags.has(key)) mountBags.set(key, []);
    mountBags.get(key).push(inst);
    return inst;
  } catch {
    return null;
  }
}

function m3Button(slotId, { variant = 'filled', label = '', icon = null, iconOnly = false, onclick = null, disabled = false, ariaLabel = null, style = null } = {}) {
  const fallback = (slot) => {
    const glyph = ariaLabel === 'Attach files' ? '+' : ariaLabel === 'Slash commands' ? '/' : '•';
    const b = el('button', `m3-fallback-btn ${variant === 'filled' ? 'filled' : variant === 'tonal' ? 'tonal' : ''}`, iconOnly ? glyph : label);
    b.type = 'button';
    b.disabled = disabled;
    if (ariaLabel) b.setAttribute('aria-label', ariaLabel);
    if (style) b.setAttribute('style', style);
    if (onclick) b.addEventListener('click', onclick);
    slot.appendChild(b);
    return b;
  };
  const props = {
    variant,
    disabled: !!disabled,
    iconType: icon ? (iconOnly ? 'full' : 'left') : 'none',
    children: labelSnip(label),
  };
  if (onclick) props.onclick = onclick;
  if (icon) props.icon = icon;
  if (ariaLabel) props['aria-label'] = ariaLabel;
  if (style) props.style = style;
  return mountSlot(slotId, M3?.Button, props, fallback);
}

function setSlotDisabled(slotId, disabled) {
  const slot = document.getElementById(slotId);
  if (!slot) return;
  const btn = slot.querySelector('button');
  if (btn) { btn.disabled = disabled; btn.toggleAttribute('disabled', disabled); }
  const sel = slot.querySelector('select');
  if (sel) sel.disabled = disabled;
}

function mountSelect(slotId, { label, options, value = '', disabled = false, onchange = null } = {}) {
  const fallback = (slot) => {
    const sel = el('select', 'm3-fallback-select');
    sel.setAttribute('aria-label', label);
    if (disabled) sel.disabled = true;
    for (const o of options) {
      const op = el('option', '', o.text);
      op.value = o.value;
      sel.appendChild(op);
    }
    sel.value = value;
    if (onchange) sel.addEventListener('change', () => onchange(sel.value));
    slot.appendChild(sel);
    return sel;
  };
  return mountSlot(slotId, M3?.SelectOutlined, {
    label,
    options,
    value,
    disabled: !!disabled,
    onchange: (e) => onchange?.(e?.target?.value ?? value),
  }, fallback);
}
function selectEl(slotId) { return document.getElementById(slotId)?.querySelector('select'); }
function setSelectValue(slotId, v) { const s = selectEl(slotId); if (s) s.value = v; }

function mountField(slotId, { label, value = '', type = null, multiline = false, enter = null } = {}) {
  const Comp = multiline ? M3?.TextFieldOutlinedMultiline : M3?.TextFieldOutlined;
  const fallback = (slot) => {
    let input;
    if (multiline) {
      input = el('textarea', 'm3-fallback-textarea');
      input.rows = 2;
    } else {
      input = el('input', 'm3-fallback-field');
      if (type) input.type = type;
    }
    input.setAttribute('aria-label', label);
    input.placeholder = label;
    input.value = value;
    slot.appendChild(input);
    return input;
  };
  const props = { label, value };
  if (type) props.type = type;
  if (multiline) {
    props.rows = 2;
    if (enter) props.enter = enter;
  }
  return mountSlot(slotId, Comp, props, fallback);
}
function fieldEl(slotId) { return document.getElementById(slotId)?.querySelector('input, textarea'); }
function getFieldValue(slotId) { return fieldEl(slotId)?.value ?? ''; }
function setFieldValue(slotId, v) { const f = fieldEl(slotId); if (f) f.value = v; }
function focusField(slotId) { fieldEl(slotId)?.focus(); }

function notify(message, isError = false) {
  if (M3?.snackbar) {
    try { M3.snackbar(message, undefined, true, isError ? 8000 : 4000); return; } catch { /* fall through */ }
  }
  setConnState(message, isError ? 'error' : '');
}

const FIELD_SLOTS = ['input-slot', 'set-url-slot', 'set-directory-slot', 'set-username-slot', 'set-password-slot'];

/** Swap the native fallbacks for real M3 components once the bundle lands. */
function upgradeControls() {
  try {
    const keep = {};
    for (const id of FIELD_SLOTS) keep[id] = getFieldValue(id);
    const activeId = FIELD_SLOTS.find((id) => document.getElementById(id)?.contains(document.activeElement));
    mountStaticControls();
    for (const id of FIELD_SLOTS) if (keep[id]) setFieldValue(id, keep[id]);
    renderModelSelect();
    renderAgentSelect();
    renderSessionBarButtons();
    historySig = '';
    useListItems = null;
    renderHistory();
    permsSig = null;
    renderPermissions();
    if (activeId) focusField(activeId);
  } catch { /* fallbacks stay; they are fully functional */ }
}

/** Import the vendored bundle in the background; upgrade controls on arrival. */
function loadM3() {
  import('./m3svelte.js')
    .then((mod) => { M3 = mod; upgradeControls(); })
    .catch(() => { /* bundle failed: native fallbacks remain in place */ });
}

// ---------------------------------------------------------------------------
// settings store + theme
// ---------------------------------------------------------------------------

function loadSettings() {
  try {
    const raw = localStorage.getItem(SETTINGS_KEY);
    if (raw) return { baseUrl: 'http://127.0.0.1:4096', username: 'opencode', password: '', directory: '', ...JSON.parse(raw) };
  } catch { /* ignore */ }
  return null;
}
function saveSettings(s) {
  try { localStorage.setItem(SETTINGS_KEY, JSON.stringify(s)); } catch { /* ignore */ }
}

function currentTheme() {
  return document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light';
}
function setTheme(t) {
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem('larpview.theme', t); } catch { /* ignore */ }
}

// ---------------------------------------------------------------------------
// state + api wiring
// ---------------------------------------------------------------------------

const state = {
  settings: null,
  api: null,
  wantConnected: false,
  sessions: [],
  currentID: null,
  current: null,
  messages: [],
  olderCursor: null,
  models: [],
  agents: [],
  commands: [],
  active: {},
  permissions: [],
  attachments: [],
  openDetails: new Set(),
  eventsAbort: null,
  reconnectTimer: null,
  refreshTimer: null,
  pollTimer: null,
  sending: false,
};

function setConnState(text, cls) {
  const n = $('#conn-state');
  if (!n) return;
  n.textContent = text;
  n.className = cls || '';
}

function statusError(e) {
  const msg = e instanceof LarpApiError && e.status === 401
    ? 'unauthorized — check the password in Settings'
    : (e?.message || String(e));
  setConnState(msg, 'error');
  notify(msg, true);
  return msg;
}

async function connect() {
  const s = state.settings;
  if (!s?.baseUrl) { openSettings('Enter your LarpCode server URL to connect.'); return; }
  disconnect(false);
  state.api = new LarpApi(s);
  state.wantConnected = true;
  setConnState('connecting…');
  try {
    const info = await state.api.info();
    state._discoveryRetry = false;
    setConnState(`connected · ${info.hostname || ''} v${info.version || ''}`.trim(), 'connected');
    // Identity: plain OpenCode speaks the same protocol, so /api/info alone
    // doesn't prove this is LarpCode. /_larpcode/settings exists only there.
    const isLarpcode = await state.api.larpcodeSettings().then(() => true).catch(() => false);
    if (!isLarpcode) {
      setConnState(`connected · NOT LarpCode · ${info.hostname || ''} v${info.version || ''}`.trim(), 'error');
      notify('Connected server does not look like LarpCode (no /_larpcode endpoints). Point Settings at your LarpCode desktop service or `larpcode serve`.', true);
    } else {
      setConnState(`connected · LarpCode · ${info.hostname || ''} v${info.version || ''}`.trim(), 'connected');
    }
    $('#server-label').textContent = s.baseUrl;
    await loadCatalogs();
    await loadSessions();
    startEvents();
    startPolls();
    loadLarpSettings();
    // Reopen the last chat when it still exists.
    const last = localStorage.getItem(LAST_SESSION_KEY);
    if (last && state.sessions.some((x) => x.id === last)) await openSession(last);
    else if (state.sessions.length) await openSession(state.sessions[0].id);
  } catch (e) {
    state.wantConnected = false;
    // Self-heal stale credentials (a password saved from an earlier manual
    // attempt, or rotated by a desktop restart): re-discover once and retry
    // before giving up and showing Settings.
    if (e instanceof LarpApiError && e.status === 401 && !state._discoveryRetry) {
      state._discoveryRetry = true;
      const fresh = await fetchDiscovery().catch(() => null);
      if (fresh && (fresh.baseUrl !== state.settings.baseUrl || fresh.password !== state.settings.password)) {
        state.settings = fresh;
        saveSettings(fresh);
        try { await connect(); return; } catch { /* fall through to the dialog */ }
      }
    }
    const msg = statusError(e);
    if (!$('#settings-dialog').open) openSettings(msg);
    throw e;
  }
}

function disconnect(resetWant = true) {
  if (resetWant) state.wantConnected = false;
  state.eventsAbort?.abort();
  state.eventsAbort = null;
  clearTimeout(state.reconnectTimer);
  clearTimeout(state.refreshTimer);
  clearInterval(state.pollTimer);
  state.pollTimer = null;
}

async function loadCatalogs() {
  const [models, agents, commands] = await Promise.allSettled([
    state.api.listModels(),
    state.api.listAgents(),
    state.api.listCommands(),
  ]);
  state.models = models.status === 'fulfilled' ? models.value : [];
  state.agents = agents.status === 'fulfilled' ? agents.value : [];
  state.commands = commands.status === 'fulfilled' ? commands.value : [];
  renderModelSelect();
  renderAgentSelect();
}

async function pollTick() {
  if (!state.wantConnected || document.hidden) return;
  try { state.active = await state.api.activeSessions(); renderHistory(); renderSessionBarButtons(); } catch { /* transient */ }
  if (state.currentID) loadPermissions().catch(() => {});
}

function startPolls() {
  clearInterval(state.pollTimer);
  state.pollTimer = setInterval(pollTick, 3000);
}

function startEvents() {
  disconnect(false);
  state.eventsAbort = state.api.subscribeEvents(onEvent, {
    onError: () => {
      if (!state.wantConnected) return;
      setConnState('event stream lost — reconnecting…', 'error');
      clearTimeout(state.reconnectTimer);
      state.reconnectTimer = setTimeout(() => { if (state.wantConnected) startEvents(); }, 2000);
    },
  });
}

function onEvent(ev) {
  if (!ev || typeof ev.type !== 'string') return;
  if (ev.type === 'server.connected') {
    const n = $('#conn-state');
    n?.classList.remove('error');
    n?.classList.add('connected');
    return;
  }
  // Debounced refetch: session-ish events refresh list + current chat.
  clearTimeout(state.refreshTimer);
  state.refreshTimer = setTimeout(() => {
    if (!state.wantConnected) return;
    loadSessions().catch(() => {});
    if (state.currentID) loadMessages(false).catch(() => {});
    loadPermissions(true).catch(() => {});
    state.api.activeSessions().then((a) => { state.active = a; renderHistory(); renderSessionBarButtons(); }).catch(() => {});
  }, 150);
}

// ---------------------------------------------------------------------------
// sessions sidebar
// ---------------------------------------------------------------------------

async function loadSessions() {
  const { sessions } = await state.api.listSessions({ limit: 100 });
  let list = sessions;
  const dir = state.settings?.directory;
  if (dir) {
    const norm = (p) => String(p || '').replace(/\/+$/, '');
    const filtered = sessions.filter((s) => norm(s.location?.directory) === norm(dir));
    if (filtered.length || !sessions.length) list = filtered;
  }
  state.sessions = list;
  renderHistory();
}

let historySig = '';
let useListItems = null; // decided on first ListItem mount attempt

function renderHistory() {
  const nav = $('#history');
  if (!nav) return;
  const sig = `${state.currentID || ''}|${state.sessions.map((s) => `${s.id}:${s.title || ''}:${s.time?.updated || ''}:${state.active[s.id]?.type || ''}`).join('|')}`;
  if (sig === historySig) return;
  historySig = sig;

  bagClear('history');
  nav.replaceChildren();
  if (!state.sessions.length) {
    nav.appendChild(el('div', 'muted empty-note', state.api ? 'No chats yet.' : 'Not connected.'));
    return;
  }

  const wantListItems = useListItems !== false && !!M3?.ListItem;
  if (wantListItems) {
    const ul = el('ul');
    nav.appendChild(ul);
    let ok = true;
    for (const s of state.sessions) {
      const running = state.active[s.id]?.type === 'running';
      const wrap = el('div', `history-item${s.id === state.currentID ? ' active' : ''}`);
      wrap.dataset.sessionID = s.id;
      ul.appendChild(wrap);
      const actions = ROW_ACTIONS
        .map(([a, label]) => `<button type="button" data-action="${a}" data-session-id="${escapeHtml(s.id)}">${label}</button>`)
        .join('');
      const inst = bagMount('history', wrap, M3.ListItem, {
        headline: s.title || 'Untitled chat',
        supporting: fmtWhen(s.time?.updated ?? s.time?.created),
        leading: htmlSnip(`<span class="run-dot${running ? ' on' : ''}"></span>`),
        trailing: htmlSnip(`<span class="row-actions">${actions}</span>`),
        onclick: () => openSession(s.id).catch((e) => statusError(e)),
      });
      if (!inst || !wrap.querySelector('li')) { ok = false; break; }
    }
    if (ok) { useListItems = true; return; }
    // Mounting ListItems failed (unexpected bundle API) — fall back permanently.
    useListItems = false;
    bagClear('history');
    nav.replaceChildren();
    historySig = '';
  }

  // Fallback rows (no M3 ListItem): plain token-styled DOM.
  for (const s of state.sessions) {
    const running = state.active[s.id]?.type === 'running';
    const item = el('div', `history-item fb${s.id === state.currentID ? ' active' : ''}`);
    item.dataset.sessionID = s.id;
    const dot = el('span', `run-dot${running ? ' on' : ''}`);
    const title = el('span', 'fb-title', s.title || 'Untitled chat');
    const when = el('span', 'muted', fmtWhen(s.time?.updated ?? s.time?.created));
    when.style.fontSize = '11.5px';
    item.append(dot, title, when);
    const acts = el('span', 'row-actions');
    for (const [action, label] of ROW_ACTIONS) {
      const b = el('button', '', label);
      b.type = 'button';
      b.dataset.action = action;
      b.dataset.sessionID = s.id;
      b.title = `${label} chat`;
      acts.appendChild(b);
    }
    item.appendChild(acts);
    nav.appendChild(item);
  }
}

async function openSession(sessionID) {
  state.currentID = sessionID;
  try { localStorage.setItem(LAST_SESSION_KEY, sessionID); } catch { /* ignore */ }
  state.current = await state.api.getSession(sessionID).catch(() => null)
    || state.sessions.find((s) => s.id === sessionID) || null;
  historySig = '';
  messagesSig = null;
  permsSig = null;
  state.openDetails.clear();
  renderHistory();
  renderSessionBar();
  await loadMessages(true).catch((e) => statusError(e));
  await loadPermissions(true).catch(() => {});
}

function clearCurrent() {
  state.currentID = null;
  state.current = null;
  state.messages = [];
  state.permissions = [];
  try { localStorage.removeItem(LAST_SESSION_KEY); } catch { /* ignore */ }
  historySig = '';
  messagesSig = null;
  permsSig = null;
  state.openDetails.clear();
  renderHistory();
  renderSessionBar();
  renderMessages();
  renderPermissions();
}

// ---------------------------------------------------------------------------
// session bar (title, model/agent pickers, compact/stop, running progress)
// ---------------------------------------------------------------------------

function modelValue() {
  const cur = state.current?.model;
  return cur ? JSON.stringify({ id: cur.id, providerID: cur.providerID }) : '';
}

/** Shared model/agent picker: mount the select, sync it to the session value. */
function renderPicker(slotId, label, options, disabled, currentValue, apply) {
  mountSelect(slotId, {
    label,
    options,
    value: '',
    disabled,
    onchange: async (value) => {
      if (!state.currentID || !value) return;
      try {
        await apply(value);
        state.current = await state.api.getSession(state.currentID).catch(() => state.current);
        renderSessionBar();
      } catch (err) { statusError(err); renderSessionBar(); }
    },
  });
  if (currentValue) setSelectValue(slotId, currentValue);
}

function renderModelSelect() {
  const options = state.models.length
    ? state.models.flatMap((m) => {
        const ref = modelRefOf(m);
        return ref ? [{ value: JSON.stringify(ref), text: `${m.providerID}/${m.name || m.modelID || m.id}` }] : [];
      })
    : [{ value: '', text: 'No models' }];
  renderPicker('model-select-slot', 'Model', options,
    !state.models.length || !state.currentID, modelValue(),
    (v) => state.api.switchModel(state.currentID, JSON.parse(v)));
}

function renderAgentSelect() {
  const options = state.agents.length
    ? state.agents.map((a) => ({ value: a.id, text: a.name || a.id }))
    : [{ value: '', text: 'No agents' }];
  renderPicker('agent-select-slot', 'Agent', options,
    !state.agents.length || !state.currentID, state.current?.agent || '',
    (v) => state.api.switchAgent(state.currentID, v));
}

let runningBarInst = null;
function renderRunningBar() {
  const slot = $('#running-bar-slot');
  if (!slot) return;
  const running = !!(state.currentID && state.active[state.currentID]?.type === 'running');
  if (running && !runningBarInst && M3?.LinearProgressEstimate) {
    try { runningBarInst = M3.mount(M3.LinearProgressEstimate, { target: slot, props: { sToLoad: 6 } }); }
    catch { runningBarInst = null; }
  } else if (!running && runningBarInst) {
    try { M3.unmount(runningBarInst); } catch { /* ignore */ }
    runningBarInst = null;
    slot.replaceChildren();
  }
}

function renderSessionBarButtons() {
  const running = state.currentID && state.active[state.currentID]?.type === 'running';
  setSlotDisabled('btn-stop-slot', !running);
  setSlotDisabled('btn-compact-slot', !state.currentID);
  setSlotDisabled('model-select-slot', !state.currentID || !state.models.length);
  setSlotDisabled('agent-select-slot', !state.currentID || !state.agents.length);
  renderRunningBar();
}

function renderSessionBar() {
  const s = state.current;
  $('#session-title').textContent = s ? (s.title || 'Untitled chat') : 'No chat selected';
  $('#session-title').title = s?.location?.directory || '';
  const mv = modelValue();
  if (mv) setSelectValue('model-select-slot', mv);
  if (state.current?.agent) setSelectValue('agent-select-slot', state.current.agent);
  renderSessionBarButtons();
}

// ---------------------------------------------------------------------------
// messages
// ---------------------------------------------------------------------------

async function loadMessages(reset) {
  if (!state.currentID) return;
  if (reset) state.messages = [];
  const { messages, cursor } = await state.api.listMessages(state.currentID, {
    limit: PAGE_SIZE,
    order: 'desc',
    cursor: reset ? undefined : state.olderCursor || undefined,
  });
  const asc = [...messages].reverse();
  state.messages = reset ? asc : [...asc, ...state.messages];
  state.olderCursor = cursor?.previous || null;
  updateOlderBtn();
  renderMessages();
}

function updateOlderBtn() {
  const slot = document.getElementById('btn-older-slot');
  if (slot) slot.style.display = state.olderCursor ? '' : 'none';
}

function messageHtml(m) {
  const type = m.type;
  if (type === 'user') {
    const files = (m.files || []).map((f) => `<span class="file-chip">${escapeHtml(f.name || f.mime || 'file')}</span>`).join('');
    return `<div class="msg user"><div class="who">You</div><div class="bubble">${escapeHtml(m.text || '')}${files ? `<div class="files">${files}</div>` : ''}</div></div>`;
  }
  if (type === 'assistant') {
    const parts = (m.content || []).map((p, i) => {
      const detailID = `detail-${m.id}-${i}`;
      const open = state.openDetails.has(detailID) ? ' open' : '';
      if (p.type === 'text') return `<div class="body">${mdLite(p.text || '')}</div>`;
      if (p.type === 'reasoning') {
        return `<details id="${detailID}"${open}><summary>Reasoning</summary><pre>${escapeHtml(p.text || '')}</pre></details>`;
      }
      if (p.type === 'tool') {
        const st = p.state || {};
        const status = st.status || '';
        const inp = toolInputText(st);
        const out = toolOutputText(st);
        const body = [
          inp ? `<div class="muted">input</div><pre>${escapeHtml(inp)}</pre>` : '',
          out ? `<div class="muted">output</div><pre>${escapeHtml(out)}</pre>` : '',
        ].join('');
        return `<details id="${detailID}"${open}><summary><span class="tool-name">${escapeHtml(p.name || 'tool')}</span> <span class="tool-status ${status}">${escapeHtml(status)}</span></summary>${body}</details>`;
      }
      return '';
    }).join('');
    const err = m.error ? `<div class="err-box">${escapeHtml(errText(m.error))}</div>` : '';
    const meta = [];
    if (typeof m.cost === 'number' && m.cost > 0) meta.push(`$${m.cost.toFixed(4)}`);
    if (m.tokens && (m.tokens.input || m.tokens.output)) meta.push(`${m.tokens.input || 0} in / ${m.tokens.output || 0} out tokens`);
    return `<div class="msg assistant"><div class="who">${escapeHtml(m.agent || 'assistant')}${m.model?.id ? ' · ' + escapeHtml(m.model.id) : ''}</div>${parts}${err}${meta.length ? `<div class="meta">${escapeHtml(meta.join(' · '))}</div>` : ''}</div>`;
  }
  if (type === 'system' || type === 'synthetic') {
    return `<div class="msg sys">${escapeHtml(m.description || m.text || type)}</div>`;
  }
  if (type === 'shell') {
    const detailID = `detail-${m.id}-0`;
    const open = state.openDetails.has(detailID) ? ' open' : '';
    const out = typeof m.output === 'string' ? m.output : (m.output ? JSON.stringify(m.output, null, 2) : '');
    return `<div class="msg"><details id="${detailID}"${open}><summary><span class="tool-name">$ ${escapeHtml(m.command || 'shell')}</span> <span class="tool-status">${escapeHtml(m.status || '')}</span></summary>${out ? `<pre>${escapeHtml(out)}</pre>` : ''}</details></div>`;
  }
  if (type === 'compaction') return `<div class="msg sys">Context compacted</div>`;
  if (type === 'agent-switched') return `<div class="msg sys">Agent → ${escapeHtml(m.agent || '')}</div>`;
  if (type === 'model-switched') return `<div class="msg sys">Model → ${escapeHtml(m.model?.providerID || '')}/${escapeHtml(m.model?.id || '')}</div>`;
  if (type === 'location-switched') return `<div class="msg sys">Directory → ${escapeHtml(m.location?.directory || '')}</div>`;
  if (type === 'idle') return '';
  return '';
}

let messagesSig = null;

/** Cheap change fingerprint: ids/timestamps plus per-part lengths/statuses.
 *  Lets unchanged refetches (polls, SSE bursts) skip the full DOM rebuild. */
function fingerprintMessages() {
  let s = '';
  for (const m of state.messages) {
    s += `${m.id}:${m.time?.updated ?? m.time?.created ?? ''}:${m.type}:`;
    if (m.type === 'user') {
      s += `${(m.text || '').length}:${(m.files || []).length}`;
    } else if (m.type === 'assistant') {
      for (const p of m.content || []) {
        const st = p.state || {};
        s += `${p.type}${p.text?.length || 0}${st.status || ''}${Array.isArray(st.content) ? st.content.length : 0}${st.output?.length || 0};`;
      }
      s += `${m.cost || 0}:${m.tokens?.input || 0}/${m.tokens?.output || 0}:${m.error ? errText(m.error).length : 0}`;
    } else if (m.type === 'shell') {
      s += `${m.status || ''}:${typeof m.output === 'string' ? m.output.length : m.output ? 1 : 0}`;
    } else {
      s += `${(m.text || m.description || '').length}${m.agent || ''}${m.model?.id || ''}${m.location?.directory || ''}`;
    }
    s += '|';
  }
  return s;
}

function renderMessages() {
  const box = $('#messages');
  if (!box) return;
  const sig = `${state.currentID || ''}#${fingerprintMessages()}`;
  if (sig === messagesSig) return;
  messagesSig = sig;
  const nearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 160;
  if (!state.currentID) {
    box.innerHTML = `<div class="empty-state">Select a chat on the left, or start a new one.</div>`;
    return;
  }
  if (!state.messages.length) {
    box.innerHTML = `<div class="empty-state">No messages yet — send one below.</div>`;
    return;
  }
  box.innerHTML = state.messages.map(messageHtml).join('');
  if (nearBottom) box.scrollTop = box.scrollHeight;
}

// ---------------------------------------------------------------------------
// permissions
// ---------------------------------------------------------------------------

let lastGlobalPermsAt = 0;

async function loadPermissions(force = false) {
  if (!state.currentID) { state.permissions = []; renderPermissions(); return; }
  let list = [];
  try { list = await state.api.listSessionPermissions(state.currentID); } catch { list = []; }
  // The global-list fallback doubles quiet-period polling cost, so polls run
  // it at most every 30s; SSE-triggered loads pass force=true.
  if (!list.length && (force || Date.now() - lastGlobalPermsAt > 30_000)) {
    lastGlobalPermsAt = Date.now();
    try {
      const all = await state.api.listPermissionRequests();
      list = all.filter((r) => !r.sessionID || r.sessionID === state.currentID);
    } catch { /* keep empty */ }
  }
  state.permissions = list;
  renderPermissions();
}

let permsSig = null;

function renderPermissions() {
  const box = $('#permissions');
  if (!box) return;
  // Skip unmount/remount churn when the request set is unchanged (the 3s
  // poll calls this constantly; each card mounts three M3 buttons).
  const sig = state.permissions.map((r) => `${r.id}:${r.action || ''}:${(r.resources || []).join(',')}:${JSON.stringify(r.metadata || null)}`).join('|');
  if (sig === permsSig) return;
  permsSig = sig;
  bagClear('permissions');
  box.replaceChildren();
  state.permissions.forEach((r, idx) => {
    const card = el('div', 'perm-card');
    const resources = Array.isArray(r.resources) ? r.resources.map((x) => String(x)).join(', ') : '';
    card.appendChild(el('div', '', `Permission requested: ${r.action || 'action'}${resources ? ' — ' + resources : ''}`));
    if (r.metadata && Object.keys(r.metadata).length) {
      card.appendChild(el('pre', '', JSON.stringify(r.metadata, null, 2)));
    }
    const row = el('div', 'row-btns');
    for (const [decision, label, variant] of [['once', 'Allow once', 'filled'], ['always', 'Always allow', 'tonal'], ['reject', 'Reject', 'outlined']]) {
      const slot = el('span', 'slot');
      slot.id = `perm-${idx}-${decision}-slot`;
      row.appendChild(slot);
      const inst = m3Button(slot.id, {
        variant,
        label,
        onclick: async () => {
          setSlotDisabled(slot.id, true);
          try {
            await state.api.replyPermission(state.currentID, r.id, decision);
            await loadPermissions();
          } catch (err) { statusError(err); setSlotDisabled(slot.id, false); }
        },
      });
      void inst;
    }
    card.appendChild(row);
    box.appendChild(card);
  });
}

// ---------------------------------------------------------------------------
// composer + sending
// ---------------------------------------------------------------------------

function renderAttachments() {
  const box = $('#attachments');
  box.replaceChildren();
  state.attachments.forEach((f, i) => {
    const chip = el('span', 'file-chip', `${f.name} ×`);
    chip.title = 'Remove attachment';
    chip.onclick = () => { state.attachments.splice(i, 1); renderAttachments(); };
    box.appendChild(chip);
  });
}

async function sendCurrent() {
  if (state.sending) return;
  const text = getFieldValue('input-slot').trim();
  if (!text && !state.attachments.length) return;
  if (!state.api) { openSettings('Connect to a LarpCode server first.'); return; }
  state.sending = true;
  try {
    if (!state.currentID) {
      const s = await state.api.createSession({});
      await loadSessions();
      await openSession(s.id);
    }
    const files = state.attachments.length ? state.attachments : undefined;
    if (text.startsWith('/') && !files) {
      const m = /^\/(\S+)\s*([\s\S]*)$/.exec(text);
      if (m) await state.api.runCommand(state.currentID, m[1], m[2]);
      else await state.api.prompt(state.currentID, { text });
    } else {
      await state.api.prompt(state.currentID, { text, files });
    }
    setFieldValue('input-slot', '');
    state.attachments = [];
    renderAttachments();
    await loadMessages(true).catch(() => {});
  } catch (e) {
    statusError(e);
  } finally {
    state.sending = false;
    focusField('input-slot');
  }
}

// ---------------------------------------------------------------------------
// settings dialog + LarpCode extras
// ---------------------------------------------------------------------------

function openSettings(status) {
  const s = state.settings || { baseUrl: 'http://127.0.0.1:4096', username: 'opencode', password: '', directory: '' };
  setFieldValue('set-url-slot', s.baseUrl || '');
  setFieldValue('set-directory-slot', s.directory || '');
  setFieldValue('set-username-slot', s.username || 'opencode');
  setFieldValue('set-password-slot', s.password || '');
  const st = $('#settings-status');
  st.textContent = status || '';
  st.className = '';
  const d = $('#settings-dialog');
  if (!d.open) d.showModal();
}

async function loadLarpSettings() {
  const box = $('#larp-settings');
  try {
    const r = await state.api.larpcodeSettings();
    let text;
    if (r && typeof r === 'object' && !Array.isArray(r)) {
      const entries = Object.entries(r).slice(0, 24);
      text = entries.length
        ? entries.map(([k, v]) => `${k}: ${typeof v === 'object' ? JSON.stringify(v) : String(v)}`).join('\n')
        : JSON.stringify(r, null, 2);
    } else {
      text = JSON.stringify(r, null, 2);
    }
    box.textContent = text;
    box.style.whiteSpace = 'pre-wrap';
  } catch {
    box.textContent = 'LarpCode settings endpoint not available on this server.';
  }
}

function larpOutput(v) {
  $('#larp-output').textContent = typeof v === 'string' ? v : JSON.stringify(v, null, 2);
}

// ---------------------------------------------------------------------------
// static control mounts (buttons, fields, switch, snackbar)
// ---------------------------------------------------------------------------

function mountStaticControls() {
  m3Button('btn-new-slot', {
    variant: 'filled', label: 'New chat', icon: ICONS.add,
    onclick: async () => {
      if (!state.api) { openSettings('Connect to a LarpCode server first.'); return; }
      try {
        const s = await state.api.createSession({});
        await loadSessions();
        await openSession(s.id);
        focusField('input-slot');
      } catch (e) { statusError(e); }
    },
  });
  m3Button('btn-settings-slot', {
    variant: 'tonal', label: 'Settings', icon: ICONS.settings,
    onclick: () => openSettings(),
  });
  m3Button('btn-compact-slot', {
    variant: 'outlined', label: 'Compact', icon: ICONS.compress, disabled: true,
    onclick: async () => {
      if (!state.currentID) return;
      try { await state.api.compactSession(state.currentID); }
      catch (e) { statusError(e); }
    },
  });
  m3Button('btn-stop-slot', {
    variant: 'outlined', label: 'Stop', icon: ICONS.stop, disabled: true,
    style: 'color: var(--m3c-error)',
    onclick: async () => {
      if (!state.currentID) return;
      try { await state.api.interruptSession(state.currentID); }
      catch (e) { statusError(e); }
    },
  });
  m3Button('btn-older-slot', {
    variant: 'tonal', label: 'Load older messages',
    onclick: () => loadMessages(false).catch((e) => statusError(e)),
  });
  updateOlderBtn();

  m3Button('btn-attach-slot', {
    variant: 'text', icon: ICONS.attachFile, iconOnly: true, ariaLabel: 'Attach files',
    onclick: () => $('#file-input').click(),
  });
  m3Button('btn-commands-slot', {
    variant: 'text', icon: ICONS.terminal, iconOnly: true, ariaLabel: 'Slash commands',
    onclick: openCommands,
  });
  m3Button('btn-send-slot', {
    variant: 'filled', label: 'Send', icon: ICONS.send,
    onclick: () => sendCurrent(),
  });

  // Settings dialog fields + buttons.
  mountField('set-url-slot', { label: 'LarpCode server URL' });
  mountField('set-directory-slot', { label: 'Directory (project folder on the server machine)' });
  mountField('set-username-slot', { label: 'Username' });
  mountField('set-password-slot', { label: 'Password (only if the server sets one)', type: 'password' });

  // Theme switch (inside its <label>, per m3-svelte convention).
  mountSlot('theme-switch-slot', M3?.Switch, {
    checked: currentTheme() === 'dark',
    icons: 'both',
    'aria-label': 'Dark mode',
    onchange: (e) => setTheme(e.target.checked ? 'dark' : 'light'),
  }, (slot) => {
    const cb = el('input');
    cb.type = 'checkbox';
    cb.checked = currentTheme() === 'dark';
    cb.setAttribute('aria-label', 'Dark mode');
    cb.addEventListener('change', () => setTheme(cb.checked ? 'dark' : 'light'));
    slot.appendChild(cb);
    return cb;
  });

  m3Button('set-disconnect-slot', {
    variant: 'text', label: 'Disconnect',
    onclick: () => {
      disconnect();
      state.api = null;
      clearCurrent();
      state.sessions = [];
      historySig = '';
      renderHistory();
      setConnState('disconnected');
      $('#server-label').textContent = '';
      $('#settings-dialog').close();
    },
  });
  m3Button('set-close-slot', {
    variant: 'text', label: 'Close',
    onclick: () => $('#settings-dialog').close(),
  });
  m3Button('set-save-slot', {
    variant: 'filled', label: 'Save & connect',
    onclick: async () => {
      const st = $('#settings-status');
      state.settings = {
        baseUrl: getFieldValue('set-url-slot').trim().replace(/\/+$/, ''),
        directory: getFieldValue('set-directory-slot').trim(),
        username: getFieldValue('set-username-slot').trim() || 'opencode',
        password: getFieldValue('set-password-slot'),
      };
      saveSettings(state.settings);
      state._discoveryRetry = false;
      try {
        await connect();
        st.textContent = 'Connected.';
        st.className = 'ok';
        setTimeout(() => { if ($('#settings-dialog').open) $('#settings-dialog').close(); }, 350);
      } catch (e) {
        st.textContent = statusError(e);
        st.className = 'error';
      }
    },
  });
  m3Button('larp-egress-slot', {
    variant: 'outlined', label: 'Egress status',
    onclick: async () => {
      try { larpOutput(await state.api.larpcodeEgress()); }
      catch (e) { larpOutput(`Egress unavailable: ${e.message}`); }
    },
  });
  m3Button('larp-backup-slot', {
    variant: 'outlined', label: 'Export backup',
    onclick: async () => {
      try {
        const res = await state.api.larpcodeBackupExport();
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = el('a');
        a.href = url;
        a.download = 'larpview-backup.json';
        a.click();
        setTimeout(() => URL.revokeObjectURL(url), 4000);
        larpOutput('Backup download started.');
      } catch (e) { larpOutput(`Backup export failed: ${e.message}`); }
    },
  });
  m3Button('larp-reset-slot', {
    variant: 'outlined', label: 'Reset limits',
    onclick: async () => {
      if (!confirm('Reset LarpCode usage limits (rotate)?')) return;
      try { larpOutput(await state.api.larpcodeResetLimits()); }
      catch (e) { larpOutput(`Reset limits failed: ${e.message}`); }
    },
  });
  m3Button('commands-close-slot', {
    variant: 'text', label: 'Close',
    onclick: () => $('#commands-dialog').close(),
  });

  // Composer text field (Enter sends; Shift+Enter newline — also enforced
  // by the capture-phase keydown in wire()).
  mountField('input-slot', {
    label: 'Message LarpCode…',
    multiline: true,
    enter: () => sendCurrent(),
  });

  // Snackbar host (imperative toasts via M3.snackbar()); mount once, even
  // though mountStaticControls runs again when the bundle upgrades the UI.
  if (!snackbarMounted && M3?.Snackbar && M3.mount) {
    try { M3.mount(M3.Snackbar, { target: $('#snackbar-root') }); snackbarMounted = true; } catch { /* notifications degrade to conn-state */ }
  }
}

function openCommands() {
  const list = $('#command-list');
  bagClear('commands');
  list.replaceChildren();
  const items = state.commands;
  if (!items.length) {
    list.appendChild(el('div', 'muted empty-note', 'No commands available.'));
  } else if (M3?.ListItem) {
    const ul = el('ul');
    list.appendChild(ul);
    let ok = true;
    for (const c of items) {
      const wrap = el('div');
      ul.appendChild(wrap);
      const inst = bagMount('commands', wrap, M3.ListItem, {
        headline: `/${c.name}`,
        ...(c.description ? { supporting: c.description } : {}),
        onclick: () => insertCommand(c.name),
      });
      if (!inst || !wrap.querySelector('li')) { ok = false; break; }
    }
    if (!ok) { bagClear('commands'); list.replaceChildren(); renderCommandRowsFallback(list, items); }
  } else {
    renderCommandRowsFallback(list, items);
  }
  $('#commands-dialog').showModal();
}

function renderCommandRowsFallback(list, items) {
  for (const c of items) {
    const item = el('div', 'command-item');
    item.appendChild(el('code', '', `/${c.name}`));
    if (c.description) item.appendChild(el('span', 'muted', ` — ${c.description}`));
    item.addEventListener('click', () => insertCommand(c.name));
    list.appendChild(item);
  }
}

function insertCommand(name) {
  $('#commands-dialog').close();
  setFieldValue('input-slot', `/${name} `);
  focusField('input-slot');
}

// ---------------------------------------------------------------------------
// wiring
// ---------------------------------------------------------------------------

function wire() {
  mountStaticControls();

  // Refresh immediately when the tab becomes visible again (polls pause
  // while hidden, so the sidebar may be up to one interval stale).
  document.addEventListener('visibilitychange', () => { if (!document.hidden) pollTick(); });

  // History row actions (capture phase so they run before ListItem onclick).
  const nav = $('#history');
  nav.addEventListener('click', async (e) => {
    const btn = e.target.closest('button[data-action]');
    if (!btn) return;
    e.preventDefault();
    e.stopPropagation();
    const id = btn.dataset.sessionID;
    const action = btn.dataset.action;
    try {
      if (action === 'rename') {
        const cur = state.sessions.find((s) => s.id === id);
        const title = prompt('Rename chat', cur?.title || '');
        if (title !== null && title.trim()) {
          await state.api.updateSession(id, { title: title.trim() });
          if (id === state.currentID && state.current) state.current.title = title.trim();
          historySig = '';
          await loadSessions(); renderSessionBar();
        }
      } else if (action === 'fork') {
        const s = await state.api.forkSession(id);
        await loadSessions();
        if (s?.id) await openSession(s.id);
      } else if (action === 'archive') {
        await state.api.updateSession(id, { archived: true });
        if (id === state.currentID) clearCurrent();
        await loadSessions();
      } else if (action === 'delete') {
        if (!confirm('Delete this chat permanently?')) return;
        await state.api.deleteSession(id);
        if (id === state.currentID) clearCurrent();
        await loadSessions();
      }
    } catch (err) { statusError(err); }
  }, true);
  // Fallback rows only: open on row click (ListItem handles its own clicks).
  nav.addEventListener('click', (e) => {
    if (useListItems) return;
    const item = e.target.closest('.history-item');
    if (item) openSession(item.dataset.sessionID).catch((err) => statusError(err));
  });

  // Track <details> open state across re-renders.
  $('#messages').addEventListener('toggle', (e) => {
    const id = e.target.id;
    if (!id) return;
    if (e.target.open) state.openDetails.add(id);
    else state.openDetails.delete(id);
  }, true);

  // Composer: Enter sends (also covers the m3 field's own enter callback via
  // the sending guard), and never let the form reload the page.
  $('#composer').addEventListener('submit', (e) => e.preventDefault());
  document.getElementById('input-slot').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      sendCurrent();
    }
  });

  $('#file-input').addEventListener('change', async (e) => {
    const files = [...e.target.files];
    e.target.value = '';
    for (const f of files) {
      try { state.attachments.push(await fileToAttachment(f)); }
      catch { /* unreadable file: skip */ }
    }
    renderAttachments();
    focusField('input-slot');
  });
}

/** Ask our static server for a discovered desktop service; returns settings or null. */
async function fetchDiscovery() {
  try {
    const res = await fetch('/discovery');
    if (!res.ok) return null;
    const d = await res.json();
    if (!d?.url) return null;
    return { baseUrl: d.url, username: 'opencode', password: d.password || '', directory: '' };
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// init
// ---------------------------------------------------------------------------

// Guarded so pure helpers (mdLite) can be imported under Node tests.
if (typeof document !== 'undefined') {
  wire();
  loadM3(); // background M3 upgrade (see upgradeControls)
  state.settings = loadSettings();
  renderHistory();
  renderSessionBar();
  renderMessages();
  renderPermissions();
  if (state.settings?.baseUrl) {
    connect().catch(() => { /* status already shown */ });
  } else {
    // No saved settings: ask our own static server whether a LarpCode desktop
    // service is already running on this machine (it reads the registration
    // file the desktop app maintains; loopback-only on the server side).
    (async () => {
      const found = await fetchDiscovery();
      if (found) {
        state.settings = found;
        saveSettings(found);
        setConnState('auto-connecting to desktop service…');
        await connect().catch(() => {});
        return;
      }
      openSettings('Enter your LarpCode server URL to connect — or start the desktop app / `larpcode serve` (default http://127.0.0.1:4096).');
    })();
  }
}
