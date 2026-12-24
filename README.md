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

Then open <http://127.0.0.1:3100/> — it redirects straight into LarpCode,
signed in. Bookmark <http://127.0.0.1:3100/open> to skip the landing page.

No `npm install` needed to run (zero runtime dependencies). If nothing is
found, the page says so: start the LarpCode desktop app (or
`larpcode serve`) and reload. You can also enter a server URL + password
on the landing page; it identity-checks the target before opening.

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
  when bound to loopback. Keep the default bind; the manual form still
  works for other setups.

## How it works

- `server.ts` — finds the desktop service registration
  (`service[-<channel>].json` under the platform app-data dirs, all
  channels; `$LARPVIEW_DISCOVERY_FILE` overrides), checks the pid is
  alive, and verifies LarpCode identity via its JSON settings payload
  (OpenCode shares the protocol and answers unknown paths with an HTML
  200, so status/credentials alone can't distinguish them).
- `/open` mints a single-use pairing code with the registration
  password and redirects through `/auth/connect/<code>` — the tab
  arrives signed in. Unknown paths (SPA deep links) redirect directly.
- `web/index.html` — the landing page: auto-opens the client, plus the
  manual server form. After the redirect, the tab talks only to LarpCode.

Works on Windows, macOS and Linux.

## Development

```sh
npm install        # dev-only: TypeScript + Node types (tests/typecheck)
npm test
npm run typecheck
```

Runs directly on Node's built-in TypeScript stripping; no build step.
