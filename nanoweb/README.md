# nanoweb-wtws

A version of [nanoweb](https://github.com/mightyhammerheadtree/nanoweb) (the
tiny static web-browser shell) rebuilt to use **WTWS instead of chemical.js** —
no chemical.js, no Ultraviolet, no baremux/epoxy/libcurl, no build step, no
public WISP server. Just the WTWS client, one small service worker, and one
tiny fetch helper on your server.

## Run it

```bash
npm install          # from the repo root, once
npm run start:nanoweb
# open the printed http://127.0.0.1:8080/ and type a URL
```

That one command starts all three pieces:

| Piece | Default bind | Job |
|---|---|---|
| Static client | `127.0.0.1:8080` | serves `client/` (page, SW, WTWS client) with the cert hash + token injected |
| WebTransport relay (WTWS) | `0.0.0.0:4433` UDP | the tunnel itself — browser ↔ server, encrypted, cert-pinned |
| Fetch helper ("app") | `127.0.0.1:18080` | loopback-only; fetches target pages server-side and rewrites their links to `/p/…` routes |

Then open the page, hit **Test WTWS connection** (or just press **Go**), and
browse. The service worker keeps one WTWS session open and runs every page +
subresource request through it as a TCP stream to the fetch helper.

Options: `--token SECRET` (strongly recommended — see below), `--port`,
`--static-port`, `--app-port`, `--host`, `--static-host`, `--app-host`,
`--key-file`, `--cert-file`. Token also via `WTWS_TOKEN` env.

## Why a fetch helper?

A browser cannot terminate TLS over a raw TCP stream your WebSocket-like code
controls — the original nanoweb solved this with libcurl-in-WASM doing TLS
client-side over a WISP websocket. Dropping libcurl means HTTPS targets are
fetched by the helper on *your* server machine instead. The browser↔your-server
hop is WebTransport/TLS either way; the helper only ever listens on loopback,
reachable only through an established WTWS session.

## How it works

1. You type `example.com` → page navigates the iframe to `/p/<base64url(https://example.com/)>`.
2. The service worker (`client/sw.js`) decodes the target, opens a WTWS TCP
   stream to `127.0.0.1:18080`, and asks the helper: `GET /fetch?u=<target>`.
3. The helper fetches the target (redirects followed), and for HTML rewrites
   `href`/`src`/`action`/`poster` URLs and CSS `url()`s into `/p/…` routes
   (resolved against the final URL after redirects; a target `<base>` is honored).
4. The SW returns the body to the iframe; subresources repeat steps 2–3, so
   links keep you inside the tunnel.

## GitHub Pages mode

`client/` is fully static — host it anywhere (including GitHub Pages, like the
original). Self-hosted mode auto-fills the WTWS URL/hash/token; on Pages you
fill the **WTWS server settings** fields by hand (URL, hash from your server
log or `/wtws-hash.txt`, token) and press **Test WTWS connection** once.
`client/wtws.js` is a copy of the WTWS core client — keep the two in sync if
you upgrade WTWS.

## Limitations (v1, by design)

- **Rewriting is regex-simple.** HTML `href/src/action/poster/srcset`,
  inline CSS `url()`, and stylesheet `url()`/`@import` are rewritten; JS-built
  URLs are not. In-page `fetch()`/XHR/EventSource still work via the service
  worker's route decision (`NWCodec.decideRoute`), which re-roots same-origin
  and same-target-origin requests onto the tunnel. WebSocket cannot be
  intercepted by a service worker and is not proxied.
- **Methods/Range/cookies ride along.** The helper forwards method, body,
  `Range`, conditional headers and `Cookie`; responses stream (no whole-body
  buffering), so SSE and media seeking work. Note `Set-Cookie` cannot be set
  by a service-worker-synthesized response (forbidden header), so cookie
  sessions depend on the forwarded `Cookie` request header.
- Chrome/Edge/Firefox with WebTransport; the SW uses dynamic `import()` for
  the WTWS client (module service workers are avoided for compatibility).

## Security notes

- This is an open relay if you let it be: **always run with `--token`** on any
  machine others can reach, and keep `wtws-key.pem` private (it's `0600` and
  gitignored).
- `denyPrivate` is intentionally OFF in nanoweb mode: your browser reaches the
  loopback helper through the tunnel, so loopback must be dialable. The
  helper port itself still binds loopback only.
- Proxied pages run scripts in this origin (same as any SW proxy). It's a
  self-hosted tool — don't browse untrusted stuff through a shared instance.

## Tests

```bash
npm run test:nanoweb   # codec, HTTP parser, HTML rewriting, helper vs local target site
npm test               # WTWS core smoke tests + nanoweb tests
```
