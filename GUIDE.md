# HYDRA — the domain-less proxy stack

One IP address, no domain, no TLS certificate on the frontend, no CDN. A
Hydra server accepts WebSocket connections from any browser by raw IP, and
out of those sockets it provides:

1. **Raw TCP and UDP streams** (the `HYDRA v1` protocol) — for games, app
   backends, anything that speaks sockets. Unity WebGL multiplayer, chat,
   real-time state sync.
2. **WISP v1 compatibility** — so existing wisp / epoxy / libcurl.js
   clients work unchanged.
3. **A full HTTP fetch proxy with HTML/CSS rewriting** (`/f/...`) and a
   single-file browser frontend (`hydra.html` + `inject.js`) — a working
   web proxy: sites load with cookies, localStorage, WASM, ESM modules,
   bleeding-edge CSS, and WebSocket tunneling.

Everything is reachable from `ws://YOUR-IP:PORT/hydra`, `ws://YOUR-IP:PORT/wisp`,
and `http://YOUR-IP:PORT/`. There is no domain to block.

---

## What is in this folder

| File | What it is | Runtime |
|---|---|---|
| `core/` | **The flagship server (Rust core).** A single ~656 KB binary, zero dependencies, written in Rust on a hand-rolled epoll reactor (no tokio, no crates). Also does its own RFC 6455 WebSocket, SHA-1, base64, HTTP/1.1, and TLS via the system OpenSSL (dlopen'd — https upstreams work; if libssl is missing it degrades with a clear error). Build it with `cargo build --release` (binary: `core/target/release/hydra-core`); prebuilt binaries are not committed. | Linux x64 only |
| `hydra-server.js` | The Node.js edge server. Same endpoints, full-featured reference implementation. Runs on Node ≥ 18. | node |
| `hydra-edge-bun.js` | The same edge server on **Bun's native primitives** (Bun.serve, native WebSocket, native fetch). | bun ≥ 1.0 |
| `hydra-client.js` | **Embeddable client SDK** (zero dependencies, ES module + CommonJS + global). TCP/UDP streams with automatic ACK flow control, batching, reconnect + MIGRATE, and automatic port hopping. | browser, node, bun |
| `hydra.html` | The single-file proxy frontend (iframe-based, no service worker). | served by any of the servers |
| `inject.js` | The client-side rewriter injected into proxied pages (hooks fetch/XHR/WebSocket/Worker, rewrites dynamic URLs, bridges document.cookie + localStorage). | served with hydra.html |
| `tests-core.js` | 14 protocol tests against the Rust core (endpoints, /f/ http+https, rewrite, cookies, wisp TCP/UDP/CONTINUE, HYDRA v1 credits/batching/migration/port-hop, wisp-js wire interop). Linux/Windows (Windows backend experimental) — prints `SKIPPED` and exits 0 where no built binary exists. | node (Linux) |
| `tests.js` | 22 tests for the Node edge (proxy paths, cookies, storage, CSP stripping, gzip, redirects, WS tunnel, wisp flow control). | node (all platforms) |
| `tests-hydra-edge.js` | 6 HYDRA v1 tests against the JS edge, including MIGRATE. | node (all platforms) |
| `tests-sdk.js` | SDK tests (TCP, 1 MB, UDP, migration, RTT) against the Rust core **and** the JS edge — including **socket death → auto MIGRATE to the next port with the stream surviving, RTT. On non-Linux the Rust suite is skipped and the JS-edge suite still runs. | node |
| `test-site.js` | Local test site exercising CSS/JS/ESM/WASM/fetch/XHR/cookies/localStorage/WebSocket/forms/redirects/gzip. | node |
| `bench/bench.js` | Throughput/RTT benchmark suite (direct TCP baseline, Hydra WISP, reference wisp-js, /f/ proxy, WebRTC DataChannels). Optional deps in `bench/package.json`. | node |
| `scripts-hydra-dbg/hydra-perf.js` | Parity/perf harness comparing HYDRA vs WISP on the Rust core. | node |
| `.vscode/` | VS Code launch/task configs — F5-to-run/debug the Node edge and run tests on Windows (see README). | VS Code |

The full source of the Rust core is in `core/src/` (reactor,
protocol, HTTP, rewrite, TLS, session, ws, sys, sha1, base64 — ~5,000 lines,
heavily commented). The frontend/rewriter are embedded in the binary via
`include_bytes!` from `hydra.html` / `inject.js` at the repo root, so keep
those files next to `core/`.

---

## Quick start

> **On Windows?** The Rust core is Linux-only (epoll reactor) and cannot
> run there. Use the Node edge instead — open this folder in VS Code and
> press F5 on **“Hydra Server (Node, port 8080)”**, or run
> `node hydra-server.js 8080`. Full step-by-step Windows/VS Code setup is
> in [README.md](README.md#quick-start--windows-with-vs-code-recommended-on-windows).

### Rust core (recommended on Linux: fastest, single file)

Build first (prebuilt binaries are not committed — see `.gitignore`):

```bash
cargo build --release --manifest-path core/Cargo.toml
./core/target/release/hydra-core --ports 8080,8081,8082-8085 --workers 4
# then open http://YOUR-IP:8080/  from any device
```

- `--ports` accepts a comma list with ranges — every port serves ALL
  endpoints, so a client blocked on one port hops to the next (streams
  survive via MIGRATE).
- `--auth SECRET` locks the server down (see Security below).
- `--assets DIR` overrides the embedded frontend with files on disk.
- The frontend and rewriter are **embedded in the binary**; no other files
  are needed to serve the UI.
- Needs libssl on the machine for https *upstreams* (http upstreams and
  all protocols work without it).

### Node edge (cross-platform — the Windows-friendly server)

```bash
node hydra-server.js 8080
# or: npm start
```

Zero npm dependencies (Node ≥ 18 builtins only), so there is no install
step. In VS Code, use the `.vscode/launch.json` / `.vscode/tasks.json`
configs checked into this repo (F5, or *Tasks: Run Task →
“Hydra: Start Node server (port 8080)”*).

### Bun edge (native speed)

```bash
bun hydra-edge-bun.js 8080
```

### From a browser

Open `http://YOUR-IP:8080/`, type a URL. `hydra.html` also works as a
local file: enter the backend address in the card, and the UI keeps
working from `file://`.

---

## Using Hydra as a game/app transport (the embeddable part)

`hydra-client.js` gives you TCP and UDP streams from any browser:

```js
import { HydraClient } from './hydra-client.js';

// several ports of the same server = automatic port hopping
const hydra = new HydraClient([
  'ws://203.0.113.7:8080/hydra',
  'ws://203.0.113.7:8081/hydra',
  'ws://203.0.113.7:8082/hydra',
], { auth: 'your-secret' });   // omit if the server runs without --auth
await hydra.connect();

// TCP stream to your game server
const sock = hydra.open('game.example.com', 7777, { prio: 0 });
sock.onmessage = (data) => { /* Uint8Array from your server */ };
sock.send(new TextEncoder().encode('hello'));

// UDP-style datagrams (fast game packets)
const udp = hydra.openUdp('game.example.com', 7778, { prio: 0 });
udp.onmessage = (data, from) => { /* data + {ip, port} */ };
udp.send('move 1 2');                  // to the CONNECT target
udp.sendTo('5.6.7.8', 9999, 'hello');  // per-packet addressing
```

What the SDK gives you for free:

- **Flow control.** Every byte the app consumes is ACKed to the server
  (batched at 32 KB / 100 ms), and the app's sends are credit-windowed.
  One slow stream can never balloon memory or starve the others.
- **Priorities.** Streams are `prio` 0 (game), 1 (normal), 2 (downloads).
  When the link congests, the server drains lane 0 first — your game
  packets beat asset downloads.
- **Migration.** If the socket dies, the SDK reconnects — cycling through
  every URL you gave it — and sends MIGRATE with the session token. The
  server parks streams for 30 s on disconnect, so **live TCP connections
  survive a port hop**. `onreconnect` fires so you can re-sync.
- **Batching.** Several small sends in one tick leave in a single
  WebSocket message.

### Unity WebGL

Expose the SDK to Unity's JS engine with a plugin bridge
(`Assets/Plugins/WebGL/hydra.jslib`):

```js
mergeInto(LibraryManager.library, {
  HydraConnect: function (urlPtr, port) {
    var url = Pointer_stringify(urlPtr);
    window.__hydra = new HydraClient([url]);
    window.__hydra.connect().then(function () { SendMessage('Net', 'OnHydraReady'); });
    window.__hydraSock = null;
  },
  HydraOpenTcp: function (hostPtr, port) {
    var host = Pointer_stringify(hostPtr);
    var s = window.__hydra.open(host, port, { prio: 0 });
    s.onmessage = function (d) { SendMessage('Net', 'OnHydraData', HydraBytesToString(d)); };
    s.onclose = function () { SendMessage('Net', 'OnHydraClose'); };
    window.__hydraSock = s;
  },
  HydraSend: function (msgPtr) {
    window.__hydraSock.send(Pointer_stringify(msgPtr));
  },
});
```

(C# side: `[DllImport("__Internal")] static extern void HydraConnect(string url, int port);`
— then `HydraConnect("ws://YOUR-IP:8080/hydra", 8080)` and read data via the
`OnHydraData` callback. Binary-fast variants can pass ArrayBuffers through
`HEAP8` the same way.)

---

## The HYDRA v1 wire protocol

All ints little-endian. Frames travel as WebSocket **binary** messages; one
message may contain several concatenated frames (batching).

```
client -> server
  0x01 CONNECT    [sid u32][proto u8: 1=TCP 2=UDP][prio u8: 0/1/2]
                  [port u16][hostLen u16][host]
  0x02 DATA       [sid u32][len u32][bytes]        UDP: [ip u32][port u16][dgram]
  0x03 ACK        [sid u32][consumed u32]          refill the server's tx window
  0x04 DISCONNECT [sid u32][reason u8]             1 EOf 2 error 3 goingAway 4 refused 5 unknown
  0x05 MIGRATE    [token 16]                       first frame on a new socket: adopt parked streams
  0x06 PING       [nonce u32]

server -> client
  0x02 DATA       [sid u32][len u32][bytes]
  0x03 ACK        [sid u32][consumed u32]           refill the client's tx window
  0x04 DISCONNECT [sid u32][reason u8]
  0x07 PONG       [nonce u32]
  0x08 RESUMED    [n u16]{[sid][proto][prio][port][hostLen][host][txCredits u32]}
  0x09 READY      [sid u32]
  0x0A TOKEN      [token 16]                       session migration token (sid 0)
```

UDP addresses use the wisp-compatible encoding: the IPv4 address as a
little-endian u32 of the network-order value, then a u16 port. `0.0.0.0:0`
means "the CONNECT target".

Why it is not just wisp: credit-based flow control in both directions, three
priority lanes with per-lane budgets when the socket backpressures, stream
migration across sockets and ports, frame batching inside single messages,
and multi-port listeners in one process. WISP v1 is still spoken unchanged
on `/wisp` for compatibility.

---

## Benchmark summary (loopback, 32 MB transfers; reproduce with `bench/bench.js`)

After the zero-copy fast path (whole-buffer handoff from the read buffer into
the priority lanes, WS frame headers written and patched directly in the
socket write buffer, TCP_NODELAY on every accepted socket) and the larger
credit windows (256 KiB initial, 4 MiB cap, 64 KiB ack batches), **HYDRA v1
runs at full WISP speed on the Rust core**:

| path | warm best MB/s |
|---|---|
| direct TCP (floor) | ~2,100–2,900 |
| WISP on Rust core | ~660–1,340 (load dependent) |
| **HYDRA v1 on Rust core** | **~650–660 (parity with WISP)** |
| WISP on Node edge | ~660 |
| HYDRA v1 (Node edge / Bun edge) | ~370–440 |
| /f/ HTTP proxy (Node edge) | ~680–950 |

The parity run (`scripts-hydra-dbg/hydra-perf.js`): HYDRA 663/652 vs WISP
658/669 MB/s across alternating warm runs. The JS edges remain slower than
the Rust core on the stream protocols (GC + event loop); the Rust core is
the server you want on a public box. RTT: direct TCP 0.014 ms vs hydra WISP
0.035 ms on loopback. The reference wisp-js server/client were unstable in
the build sandbox (broken `ws` install — it rejects its own reference
server's handshakes); interop is instead verified in tests-core.js using
wisp-js's official packet serializer.

---

## Test status (all green at ship time)

- `tests-core.js` — **14/14** (Rust core; includes wisp-js wire interop,
  MIGRATE across a different port, batching, UDP)
- `tests.js` — **22/22** (Node edge)
- `tests-hydra-edge.js` — **6/6** (HYDRA v1 on the JS edge, incl. MIGRATE)
- `tests-sdk.js` — **12/12** (SDK against Rust core AND Node edge; 4/4
  quick suite against the Bun edge: connect, TCP echo, 1 MB, migration)

Run them: `node tests.js`, `node tests-hydra-edge.js`, `node tests-sdk.js`
(all start their own servers; `npm test` runs the cross-platform set, and
VS Code tasks/launch configs cover the same suites). `node tests-core.js`
needs Linux plus a built `core/target/release/hydra-core`; on Windows/macOS
it prints `SKIPPED` and exits 0 — use the Node-edge suites above instead.
The Rust-core half of `tests-sdk.js` likewise skips off Linux.

## Security: your IP and strangers

Two separate concerns:

1. **"People can see my IP"** — anyone you give the address to can see it
   (that is inherent to any direct connection, wisp, pulsar, or Hydra), but
   *strangers cannot discover it*: there is no domain, no DNS entry, no
   listing. scanners do hit random IP:port pairs, which is why (2) matters.
   If you ever want obfuscation, put Caddy/nginx on a throwaway domain in
   front — the protocol doesn't care what transport carries the WebSocket.

2. **"People can use/tamper with my server"** — that is what `--auth` is
   for.
   For *public* servers also enable the destination guard
   (`--deny-private` on the Rust core, `HYDRA_DENY_PRIVATE=1` on the
   Node/Bun edge): it refuses client-requested connections to
   loopback/private/link-local/metadata addresses, so the open proxy
   above cannot be used to hit your own LAN or cloud metadata endpoint.
   And `--max-streams-per-conn` / `HYDRA_MAX_STREAMS_PER_CONN` caps how
   many streams one client connection may open (default 1024). Without it, any scanner that finds your port has an open proxy
   (same as an unauthenticated wisp server). With it:

   ```bash
   ./core/target/release/hydra-core --ports 8080,8081 --auth "a-long-random-secret"
   # node edge:  node hydra-server.js 8080 --auth "secret"   (or HYDRA_AUTH env)
   # bun edge:   bun hydra-edge-bun.js 8080 --auth "secret"
   ```

   - `/hydra` and `/wisp` WebSockets require `?key=<secret>` on the
     handshake URL (the SDK takes an `auth` option, the frontend has a key
     field).
   - `/api/session` requires the key, and `/f/` paths only work for
     sessions created with it — the 16-hex session id is a bearer token,
     so proxied URLs can't be forged.
   - The UI shell and `/healthz` stay open (harmless, and useful for
     checking the server is up).
   - The server itself executes nothing from clients: the worst a
     stranger without the key can do is open a TCP socket and get a 401.

   Verified on all three servers: no key → 401, wrong key → 401, forged
   `/f/` sid → 401.

## Known limitations

- The browser frontend is HTTP-only (a domain-less IP can't get a trusted
  TLS cert); the WS protocol paths are `ws://`. If you front it with
  Caddy on a throwaway domain you get `wss://` for free — the protocol
  doesn't care.
- The Rust core's HTML rewriter is a tag-scanning rewriter (deliberately
  regex-free); extremely malformed HTML may pass through unrewritten.
- Brotli/gzip HTML that arrives despite `Accept-Encoding: identity` is
  streamed unrewritten by the Rust core (the JS edges decode via
  node:zlib / Bun).
- Wisp streams with per-frame UDP addressing work on all three servers;
  IPv6 upstreams are resolved but UDP addressing is IPv4 (same as wisp).
