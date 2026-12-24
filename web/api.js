// LarpApi — minimal client for the LarpCode / OpenCode HTTP API.
//
// The server (start it with `larpcode serve`, default http://127.0.0.1:4096)
// exposes REST under /api plus an SSE event stream at /api/event, with
// LarpCode extras under /_larpcode/*. Auth is HTTP Basic (username
// "opencode", password from OPENCODE_SERVER_PASSWORD) when the server has a
// password set; the project directory is selected per-request with the
// `x-opencode-directory` header. This module is environment-light (fetch +
// btoa/TextEncoder only) so it runs in the browser and under Node tests.

export class LarpApiError extends Error {
  constructor(message, status, body) {
    super(message);
    this.name = 'LarpApiError';
    this.status = status;
    this.body = body;
  }
}

/** HTTP Basic credentials header value (UTF-8 safe). */
export function basicAuthHeader(username, password) {
  const raw = `${username}:${password}`;
  const bytes = new TextEncoder().encode(raw);
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return 'Basic ' + btoa(bin);
}

/**
 * Incremental SSE parser: feed decoded text chunks; complete events are
 * delivered as parsed JSON objects. Handles lines split across chunks,
 * CRLF, comment/keepalive lines (`: ...`), and multi-line `data:` fields.
 */
export function createSseParser(onEvent) {
  let buffer = '';
  let dataLines = [];
  const flushEvent = () => {
    if (!dataLines.length) return;
    const raw = dataLines.join('\n');
    dataLines = [];
    try {
      onEvent(JSON.parse(raw));
    } catch { /* non-JSON event payload: ignore */ }
  };
  const feedLine = (line) => {
    const l = line.endsWith('\r') ? line.slice(0, -1) : line;
    if (l === '') { flushEvent(); return; }
    if (l.startsWith(':')) return; // comment / keepalive
    if (l.startsWith('data:')) {
      let v = l.slice(5);
      if (v.startsWith(' ')) v = v.slice(1);
      dataLines.push(v);
    }
    // id:/event:/retry: lines are advisory for this client — ignored.
  };
  return {
    push(text) {
      buffer += text;
      let start = 0;
      let idx;
      while ((idx = buffer.indexOf('\n', start)) >= 0) {
        feedLine(buffer.slice(start, idx));
        start = idx + 1;
      }
      if (start) buffer = buffer.slice(start);
    },
    flush() {
      if (buffer) { feedLine(buffer); buffer = ''; }
      flushEvent();
    },
  };
}

/** Prompt body for POST /api/session/:id/prompt (and command text field). */
export function buildPromptBody({ text, files } = {}) {
  const body = { text: text ?? '' };
  if (files && files.length) body.files = files;
  return body;
}

/** Model.Ref ({id, providerID}) from a model-list item, defensively. */
export function modelRefOf(item) {
  if (!item) return null;
  const id = item.modelID || item.id;
  const providerID = item.providerID;
  return id && providerID ? { id, providerID } : null;
}

const unwrap = (r) => (r && typeof r === 'object' && 'data' in r ? r.data : r);
const unwrapArray = (r) => (Array.isArray(r) ? r : Array.isArray(r?.data) ? r.data : []);

function errorMessage(body, status) {
  if (body && typeof body === 'object') {
    if (typeof body.message === 'string') return body.message;
    if (typeof body.error === 'string') return body.error;
    if (typeof body.error?.message === 'string') return body.error.message;
    if (typeof body._tag === 'string') return body._tag;
  }
  if (typeof body === 'string' && body.trim()) return body.trim().slice(0, 300);
  return `HTTP ${status}`;
}

export class LarpApi {
  /**
   * @param {{ baseUrl?: string, username?: string, password?: string, directory?: string, fetchImpl?: typeof fetch }} [opts]
   */
  constructor({ baseUrl, username = 'opencode', password = '', directory = '', fetchImpl } = {}) {
    this.baseUrl = String(baseUrl || '').replace(/\/+$/, '');
    this.username = username || 'opencode';
    this.password = password || '';
    this.directory = directory || '';
    // Credentials never change on an instance, so encode them once instead
    // of re-running TextEncoder + base64 on every request.
    this._authHeader = this.password ? basicAuthHeader(this.username, this.password) : '';
    this.fetch = fetchImpl || ((...args) => fetch(...args));
  }

  setDirectory(directory) { this.directory = directory || ''; }

  _headers(extra = {}) {
    const h = { Accept: 'application/json', ...extra };
    if (this._authHeader) h.Authorization = this._authHeader;
    if (this.directory) h['x-opencode-directory'] = encodeURIComponent(this.directory);
    return h;
  }

  async request(method, pathName, { body, query } = {}) {
    let url = this.baseUrl + pathName;
    if (query) {
      const qs = new URLSearchParams();
      for (const [k, v] of Object.entries(query)) {
        if (v !== undefined && v !== null) qs.set(k, String(v));
      }
      const s = qs.toString();
      if (s) url += '?' + s;
    }
    const headers = this._headers(body !== undefined ? { 'Content-Type': 'application/json' } : {});
    const res = await this.fetch(url, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let parsed = null;
    if (text) { try { parsed = JSON.parse(text); } catch { parsed = text; } }
    if (!res.ok) throw new LarpApiError(errorMessage(parsed, res.status), res.status, parsed);
    return parsed;
  }

  // -- server ---------------------------------------------------------------
  info() { return this.request('GET', '/api/info'); }

  // -- sessions ---------------------------------------------------------------
  async listSessions({ limit, cursor } = {}) {
    const r = await this.request('GET', '/api/session', { query: { limit, cursor } });
    return { sessions: unwrapArray(r), cursor: r?.cursor || {} };
  }

  async createSession({ title, agent, model, parentID } = {}) {
    const body = {};
    if (title) body.title = title;
    if (agent) body.agent = agent;
    if (model) body.model = model;
    if (parentID) body.parentID = parentID;
    return unwrap(await this.request('POST', '/api/session', { body }));
  }

  async getSession(sessionID) {
    return unwrap(await this.request('GET', `/api/session/${encodeURIComponent(sessionID)}`));
  }

  updateSession(sessionID, patch) {
    return this.request('PATCH', `/api/session/${encodeURIComponent(sessionID)}`, { body: patch });
  }

  deleteSession(sessionID) {
    return this.request('DELETE', `/api/session/${encodeURIComponent(sessionID)}`);
  }

  async forkSession(sessionID, { before } = {}) {
    return unwrap(await this.request('POST', `/api/session/${encodeURIComponent(sessionID)}/fork`, {
      body: before ? { before } : {},
    }));
  }

  async activeSessions() {
    const r = await this.request('GET', '/api/session/active');
    return unwrap(r) || {};
  }

  async switchModel(sessionID, model) {
    return this.request('POST', `/api/session/${encodeURIComponent(sessionID)}/model`, { body: { model } });
  }

  async switchAgent(sessionID, agent) {
    return this.request('POST', `/api/session/${encodeURIComponent(sessionID)}/agent`, { body: { agent } });
  }

  interruptSession(sessionID) {
    return this.request('POST', `/api/session/${encodeURIComponent(sessionID)}/interrupt`);
  }

  compactSession(sessionID) {
    return this.request('POST', `/api/session/${encodeURIComponent(sessionID)}/compact`, { body: {} });
  }

  // -- messages ---------------------------------------------------------------
  async listMessages(sessionID, { limit, cursor, order } = {}) {
    const r = await this.request('GET', `/api/session/${encodeURIComponent(sessionID)}/message`, {
      query: { limit, cursor, order },
    });
    return { messages: unwrapArray(r), cursor: r?.cursor || {} };
  }

  prompt(sessionID, { text, files } = {}) {
    return this.request('POST', `/api/session/${encodeURIComponent(sessionID)}/prompt`, {
      body: buildPromptBody({ text, files }),
    });
  }

  runCommand(sessionID, name, argsText, { files } = {}) {
    const body = { name, text: argsText ?? '' };
    if (files && files.length) body.files = files;
    return this.request('POST', `/api/session/${encodeURIComponent(sessionID)}/command`, { body });
  }

  // -- catalogs ---------------------------------------------------------------
  async listModels() { return unwrapArray(await this.request('GET', '/api/model')); }
  async defaultModel() { return unwrap(await this.request('GET', '/api/model/default')); }
  async listAgents() { return unwrapArray(await this.request('GET', '/api/agent')); }
  async listCommands() { return unwrapArray(await this.request('GET', '/api/command')); }
  async getConfig() { return unwrapArray(await this.request('GET', '/api/config')); }

  // -- permissions --------------------------------------------------------------
  async listPermissionRequests() {
    return unwrapArray(await this.request('GET', '/api/permission/request'));
  }

  async listSessionPermissions(sessionID) {
    return unwrapArray(await this.request('GET', `/api/session/${encodeURIComponent(sessionID)}/permission`));
  }

  replyPermission(sessionID, requestID, decision, message) {
    const body = { decision };
    if (message) body.message = message;
    return this.request('POST', `/api/session/${encodeURIComponent(sessionID)}/permission/${encodeURIComponent(requestID)}/reply`, { body });
  }

  // -- events (SSE over fetch, so auth headers can be sent) ----------------------
  subscribeEvents(onEvent, { onError } = {}) {
    const controller = new AbortController();
    const headers = { ...this._headers(), Accept: 'text/event-stream' };
    (async () => {
      try {
        const res = await this.fetch(this.baseUrl + '/api/event', {
          method: 'GET',
          headers,
          signal: controller.signal,
        });
        if (!res.ok || !res.body) {
          throw new LarpApiError(`event stream failed: HTTP ${res.status}`, res.status, null);
        }
        const parser = createSseParser(onEvent);
        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value) parser.push(decoder.decode(value, { stream: true }));
        }
        parser.flush();
        if (!controller.signal.aborted) onError?.(new Error('event stream ended'));
      } catch (e) {
        if (!controller.signal.aborted) onError?.(e);
      }
    })();
    return controller;
  }

  // -- LarpCode extras (best-effort; absent on plain OpenCode servers) ------------ 
  larpcodeSettings() { return this.request('GET', '/_larpcode/settings'); }
  larpcodeEgress() { return this.request('GET', '/_larpcode/egress'); }
  larpcodeResetLimits() {
    return this.request('POST', '/_larpcode/reset-limits?mode=rotate', { body: {} });
  }

  /** Raw response (e.g. backup export download). */
  async larpcodeBackupExport() {
    const res = await this.fetch(this.baseUrl + '/_larpcode/backup/export', {
      method: 'GET',
      headers: this._headers(),
    });
    if (!res.ok) {
      const text = await res.text().catch(() => '');
      throw new LarpApiError(errorMessage(text, res.status), res.status, text);
    }
    return res;
  }
}
