# larpview

Your [LarpCode](https://github.com/Tazmyan/LarpCode) desktop client, in a browser tab.

The [LarpCode](https://github.com/Tazmyan/LarpCode) server already serves the exact desktop UI. larpview finds
your running LarpCode server, verifies it really is LarpCode, and opens
it in your browser already signed in — same chats, same tools (files,
terminal, edits, everything server-side), because it is the same app on
the same server. The desktop app keeps running alongside; both sync live.

## Setup

Requires: [Node.js](https://nodejs.org) ≥ 22.18, and LarpCode running —
the desktop app, or `larpcode serve` in a terminal.

```sh
git clone https://github.com/mightyhammerheadtree/larpview.git
cd larpview
npm start
```

Then open <http://127.0.0.1:3100/> — it finds your LarpCode service and
redirects straight into it, signed in (`/open` does the same thing).

No `npm install` needed to run (zero runtime dependencies). If nothing
is found you'll get a short "no service found" message: start the
LarpCode desktop app (or `larpcode serve`) and reload. For a manually
started `larpcode serve`, just open its URL directly in your browser
(e.g. <http://127.0.0.1:4096>) and sign in there.

Options: `node server.ts --host 127.0.0.1 --port 3100` (defaults shown).

## Notes

- **Two clients, one server.** Desktop and tab sync live. Avoid prompting
  the same chat from both at the same moment — replies interleave.
- **Full power, minus OS chrome.** Everything the server does (files,
  terminal, tools, MCP) works in the tab. Only Electron-shell extras
  (open-in-other-app, reveal in Explorer/Finder, auto-update install)
  can't exist in a browser.
- **Desktop vs CLI data.** The desktop app and a hand-started
  `larpcode serve` use different data directories and may hold different
  sessions. Discovery always prefers the desktop service.
- **Security.** Discovery (which holds the service password) only works
  when bound to loopback. Keep the default bind.

## How it works

- `server.ts` — finds the desktop service registration
  (`service[-<channel>].json` under the platform app-data dirs, all
  channels; `$LARPVIEW_DISCOVERY_FILE` overrides), checks the pid is
  alive, and verifies LarpCode identity via its JSON settings payload
  (OpenCode shares the protocol and answers unknown paths with an HTML
  200, so status/credentials alone can't distinguish them).
- `/` and `/open` mint a single-use pairing code with the registration
  password and redirect through `/auth/connect/<code>` — the tab
  arrives signed in. Other paths (SPA deep links) redirect directly.
  After the redirect, the tab talks only to LarpCode.

Works on Windows, macOS and Linux.

## Development

```sh
npm install        # dev-only: TypeScript + Node types (tests/typecheck)
npm test
npm run typecheck
```

Runs directly on Node's built-in TypeScript stripping; no build step.
