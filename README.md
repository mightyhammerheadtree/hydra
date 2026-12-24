# larpview

**A LarpCode client for the browser.** Everything LarpCode (the OpenCode fork)
can do, in one browser tab: chats, streaming replies, tool calls, permissions,
models/agents, commands — with a deliberately minimal, framework-free UI.

```
┌──────────────────┬─────────────────────────────────────────┐
│ larpview         │  session title    [model] [agent] [Stop]│
│ [+ New] [Settings]│                                         │
├──────────────────┤  messages (text, reasoning, tool calls) │
│ ● chat one       │                                         │
│ ○ chat two       │  [permission prompts appear here]       │
│ ○ chat three     │                                         │
│                  │  [+][/]  message…              [Send]    │
└──────────────────┴─────────────────────────────────────────┘
```

- **Left bar**: top strip with options (New chat, Settings), chat history below it — click to open, hover for Rename / Fork / Archive / Delete. A dot marks running chats.
- **Main pane**: the conversation — markdown-lite assistant text, collapsible reasoning and tool calls (input/output), shell blocks, system/switch notices, permission cards (Allow once / Always / Reject), and the composer with file attachments and `/` slash commands.

TypeScript + JavaScript only. **No frameworks, no build step** — the browser code is plain ES modules served as-is; the tiny Node server just serves the static files.

## Quickstart

Terminal 1 — the backend (LarpCode's own server):

```sh
larpcode serve            # http://127.0.0.1:4096 by default
# with a password:  OPENCODE_SERVER_PASSWORD=secret larpcode serve
```

Terminal 2 — larpview:

```sh
npm install
npm start                 # http://127.0.0.1:3100/
```

Open the page. First run opens Settings: confirm the server URL
(`http://127.0.0.1:4096`), optionally set the **directory** (project folder on
the server machine — empty means the server's working directory) and the
server **password** if one is set, then *Save & connect*. Settings persist in
`localStorage`; you can point larpview at any LarpCode/OpenCode server,
including another machine (the server must allow your origin — localhost
origins are allowed by default).

## No `larpcode serve` needed (desktop auto-connect)

If the **LarpCode desktop app** is running, you don't need to start a server
yourself: the desktop app runs its own managed service instance and records
its address + password in a registration file (`service[-<channel>].json` in
its state directory). larpview's static server reads that file (loopback
only, PID-checked) and serves it at `/discovery`; on first run the page
auto-connects with zero setup — you can disconnect/reconnect or point it at a
different server any time in Settings.

So the whole flow can be just:

```sh
# desktop app open (or `larpcode serve` in another terminal)
npm start   # http://127.0.0.1:3100/ — auto-connects
```

Discovery is self-validating: larpview probes each candidate registration
against the server's `/api/info` and only accepts one whose password works
(wrong/stale credentials are skipped). If a previously saved password ever
goes stale (e.g. the desktop service restarted with a new one), the page
re-discovers and retries once on a 401 before showing Settings.

Notes: `larpcode serve` in the foreground binds the first free port from 4096
upward and, unless `OPENCODE_PASSWORD` is set, generates a random password
(printed next to the `server listening on …` line). Exotic installs can point
discovery at a specific file with `LARPVIEW_DISCOVERY_FILE=/path/to/service.json node server.ts`.

## Features

- **Sessions**: create, open, rename, fork, archive, delete; last-opened chat reopens on load; running state (Stop button, sidebar dots) from `/api/session/active` + live events.
- **Chat**: prompt with text + file attachments (base64), streaming updates via the SSE event stream (`/api/event`) with debounced refetch, older-message paging, cost/token meta line.
- **Models & agents**: header pickers backed by `/api/model` and `/api/agent`, switched per session (`switchModel` / `switchAgent`).
- **Permissions**: pending requests render inline with Once / Always / Reject (`decision` replies), polled + event-driven.
- **Slash commands**: `/` button (or just type `/name args`) via the command endpoint; catalog from `/api/command`.
- **Session controls**: Compact, Stop (interrupt).
- **Settings**: server URL, directory, Basic-auth username/password (user `opencode`), connection test; plus **LarpCode extras** — server settings readout (`/_larpcode/settings`), egress status (`/_larpcode/egress`), backup export download (`/_larpcode/backup/export`), reset limits (`/_larpcode/reset-limits`).

## How it talks to LarpCode

Directly, over the same HTTP API LarpCode's own app uses — no proxy:

- Auth: `Authorization: Basic opencode:<password>` per request (also on the fetch-stream SSE connection, which is why events use `fetch` streaming instead of `EventSource`).
- Project scope: `x-opencode-directory: <url-encoded path>` header when a directory is configured.
- Endpoints: `/api/info`, `/api/session*` (CRUD, fork, prompt, command, interrupt, compact, model/agent switch, active), `/api/session/:id/message` (paged), `/api/model`, `/api/agent`, `/api/command`, `/api/permission/request` + replies, `/api/event` (SSE), and the `/_larpcode/*` extras above. Anything the server doesn't offer (e.g. plain OpenCode without LarpCode extras) degrades quietly.

## Develop

```sh
npm test            # API shaping, SSE parsing, markdown-lite, static server
npm run typecheck   # tsc --noEmit (server + tests; web/*.js is plain JS)
```

## Layout

```
server.ts      zero-dependency static server for web/ (node:http)
web/
  index.html   the 3-section shell: sidebar options, history, chat pane
  app.js       UI wiring, rendering, settings store, event-driven refresh
  api.js       LarpApi — fetch client + SSE-over-fetch + endpoint methods
  style.css    minimal dark theme
test/          node:test suites (stubbed fetch, no backend needed)
```

## Limitations (initial version)

- No terminal (PTY) pane yet — the API has PTY endpoints, but a browser terminal is a separate piece of work.
- Live updates refetch rather than patch token-by-token (SSE is volatile by contract); locally this is instant, and open tool/reasoning panels stay open across refetches.
- One server + one directory at a time (switch in Settings).
