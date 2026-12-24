# larpview

**Your LarpCode desktop client, in a browser tab.**

The LarpCode server — whether it's the desktop app's managed service or a
manual `larpcode serve` — already embeds and serves the exact desktop
frontend. larpview doesn't re-implement any of that. It finds your running
LarpCode server on this machine, verifies it really is LarpCode, and hands
the browser tab over to the real client: every chat, every tool (file
edits, terminal, diffs, MCP, plugins), egress controls, themes — all of it,
identical to the desktop app, because it literally is the same app running
on the same server.

## Quickstart

```sh
npm start          # zero dependencies; Node ≥ 22.18
```

Open <http://127.0.0.1:3100/> — larpview looks for a running LarpCode
desktop service and opens it automatically. Or bookmark
<http://127.0.0.1:3100/open> to jump straight to the client.

No setup, no credentials to paste: discovery reads the registration file
the desktop app maintains, and the client signs itself in exactly as it
does inside the desktop app. Works on Windows, macOS and Linux — discovery covers each platform's desktop app-data directories across all channels, and `LARPVIEW_DISCOVERY_FILE` can point at a registration file anywhere else.

## Using the desktop app and larpview at the same time

They're two windows on one server, so they sync live: send from one,
the other updates. The desktop app is untouched — larpview spawns nothing
and stores nothing. The one thing to avoid is prompting the *same chat*
from both at the same moment; replies will interleave, which is confusing
rather than harmful.

## No desktop service running?

Start the LarpCode desktop app, or run `larpcode serve` yourself, then
reload the page. The landing page also has a manual form (URL + optional
password) that verifies the target really is LarpCode before opening —
plain OpenCode speaks the same API, so larpview warns if you point it at
the wrong server (you can still open it deliberately).

One data note: the desktop app keeps its sessions under its own
application data directory, while a hand-started `larpcode serve` uses
the CLI's default data directory. They can therefore hold different
session lists. Discovery always prefers the desktop service; on first
run the desktop app also offers to import sessions from an existing
OpenCode install.

## How it works

- **`server.ts`** — the whole backend (zero dependencies):
  - **Discovery**: finds the desktop service's registration file
    (`service.json` in the state dirs, or `$LARPVIEW_DISCOVERY_FILE`),
    checks the pid is alive, and *verifies identity* by probing the
    LarpCode-only `/_larpcode/settings` route with the registration
    password and requiring its actual JSON settings payload —
    credentials alone can't distinguish LarpCode from OpenCode (shared
    protocol), and neither can a status check (OpenCode's server
    answers unknown paths with an HTML 200 SPA fallback). Results are cached briefly.
  - **`/open`** 302-redirects to the discovered service via a freshly
    minted pairing code (`/auth/connect/<code>`, minted with the
    registration password), so the tab arrives already signed in
    instead of on the app's pairing screen. Unknown paths (SPA deep
    links like `/session/<id>`) redirect directly, path/query preserved.
  - **`/discovery`** returns the verified service for the landing page.
    Loopback-only and `no-store`: it carries the service password, so it
    is never exposed beyond your own machine and never cached.
  - Static serving for the landing page with ETag/304 revalidation and
    gzip.
- **`web/index.html`** — the landing page (single self-contained file):
  auto-opens the discovered client, and offers the manual server form
  with identity verification.

After the redirect, the tab talks only to your LarpCode server — the
same frontend, the same sign-in flow, the same updates as the desktop.

## Development

```sh
npm test           # discovery (incl. identity rejection) + server/redirect tests
npm run typecheck
```

`server.ts` runs directly on Node ≥ 22.18 type stripping; no build step.
