// larpview app — framework-free UI for the LarpCode browser client.
//
// Layout (per spec): a left bar whose top strip carries the options
// (New chat, Settings) above the chat-history list, and the main chat
// pane beside it. All server traffic goes through LarpApi (api.js);
// live updates arrive over the SSE event stream and trigger targeted
// refetches (the stream is volatile by contract, so refetch-on-event
// is the robust minimal strategy).
import { LarpApi, LarpApiError, modelRefOf } from './api.js';

const $ = (sel) => document.querySelector(sel);
const SETTINGS_KEY = 'larpview.settings';
const LAST_SESSION_KEY = 'larpview.lastSession';
const PAGE_SIZE = 100;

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
// settings store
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
};

function setConnState(text, cls) {
  const n = $('#conn-state');
  n.textContent = text;
  n.className = cls || '';
}

function statusError(e) {
  const msg = e instanceof LarpApiError && e.status === 401
    ? 'unauthorized — check the password in Settings'
    : (e?.message || String(e));
  setConnState(msg, 'error');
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
    setConnState(`connected · ${info.hostname || ''} v${info.version || ''}`.trim(), 'connected');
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

function startPolls() {
  clearInterval(state.pollTimer);
  state.pollTimer = setInterval(async () => {
    if (!state.wantConnected || document.hidden) return;
    try { state.active = await state.api.activeSessions(); renderHistory(); renderSessionBarButtons(); } catch { /* transient */ }
    if (state.currentID) loadPermissions().catch(() => {});
  }, 3000);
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
    setConnState((c) => c, 'connected');
    return;
  }
  // Debounced refetch: session-ish events refresh list + current chat.
  clearTimeout(state.refreshTimer);
  state.refreshTimer = setTimeout(() => {
    if (!state.wantConnected) return;
    loadSessions().catch(() => {});
    if (state.currentID) loadMessages(false).catch(() => {});
    loadPermissions().catch(() => {});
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

function renderHistory() {
  const nav = $('#history');
  nav.innerHTML = '';
  if (!state.sessions.length) {
    nav.appendChild(el('div', 'muted', state.api ? 'No chats yet.' : 'Not connected.'));
    nav.firstChild.style.padding = '8px';
    return;
  }
  for (const s of state.sessions) {
    const running = state.active[s.id]?.type === 'running';
    const item = el('div', `history-item${s.id === state.currentID ? ' active' : ''}${running ? ' running' : ''}`);
    item.dataset.sessionID = s.id;
    item.appendChild(el('span', 'dot'));
    item.appendChild(el('span', 'title', s.title || 'Untitled chat'));
    item.appendChild(el('span', 'when', fmtWhen(s.time?.updated ?? s.time?.created)));
    for (const [action, label] of [['rename', 'Rename'], ['fork', 'Fork'], ['archive', 'Archive'], ['delete', 'Delete']]) {
      const b = el('button', 'mini', label);
      b.type = 'button';
      b.dataset.action = action;
      b.dataset.sessionID = s.id;
      b.title = `${label} chat`;
      item.appendChild(b);
    }
    nav.appendChild(item);
  }
}

async function openSession(sessionID) {
  state.currentID = sessionID;
  try { localStorage.setItem(LAST_SESSION_KEY, sessionID); } catch { /* ignore */ }
  state.current = await state.api.getSession(sessionID).catch(() => null)
    || state.sessions.find((s) => s.id === sessionID) || null;
  renderHistory();
  renderSessionBar();
  await loadMessages(true).catch((e) => statusError(e));
  await loadPermissions().catch(() => {});
}

function clearCurrent() {
  state.currentID = null;
  state.current = null;
  state.messages = [];
  state.permissions = [];
  try { localStorage.removeItem(LAST_SESSION_KEY); } catch { /* ignore */ }
  renderHistory();
  renderSessionBar();
  renderMessages();
  renderPermissions();
}

// ---------------------------------------------------------------------------
// session bar (title, model/agent pickers, compact/stop)
// ---------------------------------------------------------------------------

function renderModelSelect() {
  const sel = $('#model-select');
  sel.innerHTML = '';
  if (!state.models.length) {
    sel.appendChild(el('option', '', 'Model'));
    sel.disabled = true;
    return;
  }
  sel.disabled = !state.currentID;
  for (const m of state.models) {
    const ref = modelRefOf(m);
    if (!ref) continue;
    const opt = el('option', '', `${m.providerID}/${m.name || m.modelID || m.id}`);
    opt.value = JSON.stringify(ref);
    sel.appendChild(opt);
  }
  syncModelSelect();
}

function syncModelSelect() {
  const sel = $('#model-select');
  const cur = state.current?.model;
  if (!cur) return;
  for (const opt of sel.options) {
    try {
      const ref = JSON.parse(opt.value);
      if (ref.id === cur.id && ref.providerID === cur.providerID) { sel.value = opt.value; break; }
    } catch { /* ignore */ }
  }
}

function renderAgentSelect() {
  const sel = $('#agent-select');
  sel.innerHTML = '';
  if (!state.agents.length) {
    sel.appendChild(el('option', '', 'Agent'));
    sel.disabled = true;
    return;
  }
  sel.disabled = !state.currentID;
  for (const a of state.agents) {
    const opt = el('option', '', a.name || a.id);
    opt.value = a.id;
    sel.appendChild(opt);
  }
  syncAgentSelect();
}

function syncAgentSelect() {
  const sel = $('#agent-select');
  if (state.current?.agent) sel.value = state.current.agent;
}

function renderSessionBarButtons() {
  const running = state.currentID && state.active[state.currentID]?.type === 'running';
  $('#btn-stop').disabled = !running;
  $('#btn-compact').disabled = !state.currentID;
  $('#model-select').disabled = !state.currentID || !state.models.length;
  $('#agent-select').disabled = !state.currentID || !state.agents.length;
}

function renderSessionBar() {
  const s = state.current;
  $('#session-title').textContent = s ? (s.title || 'Untitled chat') : 'No chat selected';
  $('#session-title').title = s?.location?.directory || '';
  syncModelSelect();
  syncAgentSelect();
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
  $('#btn-older').hidden = !state.olderCursor;
  renderMessages();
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
    const err = m.error ? `<pre class="tool-status error">${escapeHtml(errText(m.error))}</pre>` : '';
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

function renderMessages() {
  const box = $('#messages');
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

async function loadPermissions() {
  if (!state.currentID) { state.permissions = []; renderPermissions(); return; }
  let list = [];
  try { list = await state.api.listSessionPermissions(state.currentID); } catch { list = []; }
  if (!list.length) {
    try {
      const all = await state.api.listPermissionRequests();
      list = all.filter((r) => !r.sessionID || r.sessionID === state.currentID);
    } catch { /* keep empty */ }
  }
  state.permissions = list;
  renderPermissions();
}

function renderPermissions() {
  const box = $('#permissions');
  box.innerHTML = '';
  for (const r of state.permissions) {
    const card = el('div', 'perm-card');
    const resources = Array.isArray(r.resources) ? r.resources.map((x) => String(x)).join(', ') : '';
    const title = el('div', '', `Permission requested: ${r.action || 'action'}${resources ? ' — ' + resources : ''}`);
    card.appendChild(title);
    if (r.metadata && Object.keys(r.metadata).length) {
      card.appendChild(el('pre', '', JSON.stringify(r.metadata, null, 2)));
    }
    const row = el('div', 'row-btns');
    for (const [decision, label] of [['once', 'Allow once'], ['always', 'Always allow'], ['reject', 'Reject']]) {
      const b = el('button', decision === 'reject' ? '' : 'primary', label);
      b.type = 'button';
      b.dataset.requestID = r.id;
      b.dataset.decision = decision;
      row.appendChild(b);
    }
    card.appendChild(row);
    box.appendChild(card);
  }
}

// ---------------------------------------------------------------------------
// composer + sending
// ---------------------------------------------------------------------------

function renderAttachments() {
  const box = $('#attachments');
  box.innerHTML = '';
  state.attachments.forEach((f, i) => {
    const chip = el('span', 'file-chip', `${f.name} ×`);
    chip.style.cursor = 'pointer';
    chip.title = 'Remove attachment';
    chip.onclick = () => { state.attachments.splice(i, 1); renderAttachments(); };
    box.appendChild(chip);
  });
}

async function sendCurrent() {
  const input = $('#input');
  const text = input.value.trim();
  if (!text && !state.attachments.length) return;
  if (!state.api) { openSettings('Connect to a LarpCode server first.'); return; }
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
    input.value = '';
    state.attachments = [];
    renderAttachments();
    await loadMessages(false).catch(() => {});
    await loadMessages(true).catch(() => {});
  } catch (e) {
    statusError(e);
  }
}

// ---------------------------------------------------------------------------
// settings dialog + LarpCode extras
// ---------------------------------------------------------------------------

function openSettings(status) {
  const s = state.settings || { baseUrl: 'http://127.0.0.1:4096', username: 'opencode', password: '', directory: '' };
  $('#set-url').value = s.baseUrl || '';
  $('#set-directory').value = s.directory || '';
  $('#set-username').value = s.username || 'opencode';
  $('#set-password').value = s.password || '';
  const st = $('#settings-status');
  st.textContent = status || '';
  st.className = status ? '' : '';
  const d = $('#settings-dialog');
  if (!d.open) d.showModal();
}

async function loadLarpSettings() {
  const box = $('#larp-settings');
  try {
    const r = await state.api.larpcodeSettings();
    if (r && typeof r === 'object' && !Array.isArray(r)) {
      const entries = Object.entries(r).slice(0, 24);
      box.textContent = entries.length
        ? entries.map(([k, v]) => `${k}: ${typeof v === 'object' ? JSON.stringify(v) : String(v)}`).join('\n')
        : JSON.stringify(r, null, 2);
      box.style.whiteSpace = 'pre-wrap';
    } else {
      box.textContent = JSON.stringify(r, null, 2);
      box.style.whiteSpace = 'pre-wrap';
    }
  } catch {
    box.textContent = 'LarpCode settings endpoint not available on this server.';
  }
}

function larpOutput(v) {
  $('#larp-output').textContent = typeof v === 'string' ? v : JSON.stringify(v, null, 2);
}

// ---------------------------------------------------------------------------
// wiring
// ---------------------------------------------------------------------------

function wire() {
  $('#btn-new').addEventListener('click', async () => {
    if (!state.api) { openSettings('Connect to a LarpCode server first.'); return; }
    try {
      const s = await state.api.createSession({});
      await loadSessions();
      await openSession(s.id);
      $('#input').focus();
    } catch (e) { statusError(e); }
  });

  $('#btn-settings').addEventListener('click', () => openSettings());
  $('#set-close').addEventListener('click', () => $('#settings-dialog').close());
  $('#set-disconnect').addEventListener('click', () => {
    disconnect();
    state.api = null;
    clearCurrent();
    state.sessions = [];
    renderHistory();
    setConnState('disconnected');
    $('#server-label').textContent = '';
    $('#settings-dialog').close();
  });
  $('#set-save').addEventListener('click', async () => {
    const st = $('#settings-status');
    state.settings = {
      baseUrl: $('#set-url').value.trim().replace(/\/+$/, ''),
      directory: $('#set-directory').value.trim(),
      username: $('#set-username').value.trim() || 'opencode',
      password: $('#set-password').value,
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
  });

  $('#larp-egress').addEventListener('click', async () => {
    try { larpOutput(await state.api.larpcodeEgress()); }
    catch (e) { larpOutput(`Egress unavailable: ${e.message}`); }
  });
  $('#larp-backup').addEventListener('click', async () => {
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
  });
  $('#larp-reset').addEventListener('click', async () => {
    if (!confirm('Reset LarpCode usage limits (rotate)?')) return;
    try { larpOutput(await state.api.larpcodeResetLimits()); }
    catch (e) { larpOutput(`Reset limits failed: ${e.message}`); }
  });

  // History: open + row actions (delegated).
  $('#history').addEventListener('click', async (e) => {
    const btn = e.target.closest('button[data-action]');
    const item = e.target.closest('.history-item');
    if (btn) {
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
      return;
    }
    if (item) openSession(item.dataset.sessionID).catch((e) => statusError(e));
  });

  // Track <details> open state across re-renders.
  $('#messages').addEventListener('toggle', (e) => {
    const id = e.target.id;
    if (!id) return;
    if (e.target.open) state.openDetails.add(id);
    else state.openDetails.delete(id);
  }, true);

  $('#btn-older').addEventListener('click', () => loadMessages(false).catch((e) => statusError(e)));

  $('#model-select').addEventListener('change', async (e) => {
    if (!state.currentID || !e.target.value) return;
    try {
      await state.api.switchModel(state.currentID, JSON.parse(e.target.value));
      state.current = await state.api.getSession(state.currentID).catch(() => state.current);
      renderSessionBar();
    } catch (err) { statusError(err); renderSessionBar(); }
  });
  $('#agent-select').addEventListener('change', async (e) => {
    if (!state.currentID || !e.target.value) return;
    try {
      await state.api.switchAgent(state.currentID, e.target.value);
      state.current = await state.api.getSession(state.currentID).catch(() => state.current);
      renderSessionBar();
    } catch (err) { statusError(err); renderSessionBar(); }
  });

  $('#btn-compact').addEventListener('click', async () => {
    if (!state.currentID) return;
    try { await state.api.compactSession(state.currentID); }
    catch (e) { statusError(e); }
  });
  $('#btn-stop').addEventListener('click', async () => {
    if (!state.currentID) return;
    try { await state.api.interruptSession(state.currentID); }
    catch (e) { statusError(e); }
  });

  // Permission buttons (delegated).
  $('#permissions').addEventListener('click', async (e) => {
    const btn = e.target.closest('button[data-decision]');
    if (!btn || !state.currentID) return;
    btn.disabled = true;
    try {
      await state.api.replyPermission(state.currentID, btn.dataset.requestID, btn.dataset.decision);
      await loadPermissions();
    } catch (err) { statusError(err); btn.disabled = false; }
  });

  // Composer.
  const input = $('#input');
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      $('#composer').requestSubmit();
    }
  });
  $('#composer').addEventListener('submit', (e) => {
    e.preventDefault();
    sendCurrent();
  });
  $('#btn-attach').addEventListener('click', () => $('#file-input').click());
  $('#file-input').addEventListener('change', async (e) => {
    const files = [...e.target.files];
    e.target.value = '';
    for (const f of files) {
      try { state.attachments.push(await fileToAttachment(f)); }
      catch { /* unreadable file: skip */ }
    }
    renderAttachments();
    input.focus();
  });

  $('#btn-commands').addEventListener('click', () => {
    const list = $('#command-list');
    list.innerHTML = '';
    if (!state.commands.length) {
      list.appendChild(el('div', 'muted', 'No commands available.'));
      list.firstChild.style.padding = '8px';
    } else {
      for (const c of state.commands) {
        const item = el('div', 'command-item');
        item.appendChild(el('code', '', `/${c.name}`));
        if (c.description) item.appendChild(el('span', 'desc', c.description));
        item.addEventListener('click', () => {
          $('#commands-dialog').close();
          input.value = `/${c.name} `;
          input.focus();
        });
        list.appendChild(item);
      }
    }
    $('#commands-dialog').showModal();
  });
  $('#commands-close').addEventListener('click', () => $('#commands-dialog').close());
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
