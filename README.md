# Hydra

**A domain-less proxy backend — successor to WISP / Pulsar-style protocols.**

Hydra serves everything from a single IP address and port, with no domain
name, no TLS certificate, and no CDN. A browser connects over WebSocket to
`ws://YOUR-IP:PORT/hydra` (Hydra v1) or `ws://YOUR-IP:PORT/wisp` (WISP v1
compatible), and from there Hydra provides:

1. **Raw TCP & UDP streams** (`HYDRA v1`) — for games, app backends, and
   anything that speaks sockets. Includes credit-based flow control,
   priority lanes, frame batching, and **stream migration**: if one port is
   blocked or the socket dies, live connections survive a hop to another
   port.
2. **WISP v1 compatibility** — existing wisp / epoxy / libcurl.js clients
   work unchanged on `/wisp`.
3. **A full HTTP fetch proxy with rewriting** (`/f/...`) plus a single-file
   browser frontend (`hydra.html` + `inject.js`) — a working web proxy with
   cookies, localStorage, WASM, ESM modules, and WebSocket tunnelling.

> 📖 **Deep dive:** architecture, the HYDRA v1 wire protocol, the SDK API,
> and security notes live in [GUIDE.md](GUIDE.md).

---

## Repository layout

All source is checked in directly in this repo (no archives to unpack):

| Path | What it is |
|---|---|
| `core/` | **Rust core** — the flagship server. Zero dependencies, hand-rolled epoll reactor, own WebSocket/SHA-1/base64/HTTP/TLS stack. Source in `core/src/`. **Linux + Windows** (epoll reactor on Linux; experimental WSAPoll backend on Windows — WSL2 also works). |
| `hydra-server.js` | **Node edge server** — same endpoints, pure Node builtins, zero `npm install`. Runs on Windows, macOS, and Linux. |
| `hydra-edge-bun.js` | Bun-native edge server (optional, needs [Bun](https://bun.sh)). |
| `hydra-client.js` | Embeddable client SDK for browsers, Node, and Bun (TCP/UDP, auto-reconnect + MIGRATE, port hopping). |
| `hydra.html` / `inject.js` | Browser frontend + the page rewriter injected into proxied sites. |
| `tests.js` | 22 tests for the Node edge — **cross-platform**. |
| `tests-hydra-edge.js` | 6 HYDRA v1 tests for the JS edge — **cross-platform**. |
| `tests-sdk.js` | SDK tests — JS-edge part is cross-platform; Rust-core part skips on non-Linux. |
| `tests-core.js` | 14 protocol tests for the Rust core — **Linux/Windows** (needs a built binary; Windows backend experimental). |
| `bench/bench.js` | Throughput/RTT benchmark suite (optional deps, see `bench/package.json`). |
| `test-site.js` | Local test site exercising CSS/JS/ESM/WASM/fetch/cookies/WebSocket. |
| `scripts-hydra-dbg/hydra-perf.js` | Parity/perf harness used during development. |
| `.vscode/` | Ready-made VS Code launch + task configs (see below). |

---

## Quick start — Windows with VS Code (recommended on Windows)

You don't need Rust, WSL, or Docker on Windows. The **Node edge** is the
Windows-supported server: it has zero npm dependencies.

### 1. Install prerequisites (once)

- **Node.js ≥ 18** — <https://nodejs.org> (pick the LTS installer; tick
  "Add to PATH").
- **VS Code** — <https://code.visualstudio.com>.

That's it. There is **no `npm install` step** for the server or the tests —
everything uses Node builtins only.

### 2. Open the repo in VS Code

```powershell
cd path\to\hydra
code .
```

If VS Code suggests extensions for this workspace (Rust helpers for the
Linux core), you can accept or ignore them — the Node server/tests need no
extensions at all.

### 3. Run the server

Pick whichever you like:

- **VS Code debugger (F5):** open the Run and Debug panel (`Ctrl+Shift+D`),
  choose **“Hydra Server (Node, port 8080)”**, press `F5`. Set breakpoints in
  `hydra-server.js` and they will hit.
- **VS Code task:** `Ctrl+Shift+P` → *Tasks: Run Task* →
  **“Hydra: Start Node server (port 8080)”**.
- **Integrated terminal** (`Ctrl+`` ` ``):
  ```powershell
  node hydra-server.js 8080
  # or equivalently:
  npm start
  ```

Then open <http://127.0.0.1:8080/> in your browser (the server also prints
your LAN address so other devices can use it). The Windows Firewall prompt
may appear the first time — allow access on private networks if you want
other devices/VMs to reach it; it's not needed for `127.0.0.1` alone.

> **Requires `--auth`?** Use the *“Hydra Server (Node, with --auth)”* launch
> config (it prompts for the secret), or run
> `node hydra-server.js 8080 --auth "a-long-random-secret"`.
> Clients then connect with `?key=<secret>` (the SDK takes an `auth` option).

### Rust core on Windows (native, experimental)

You can also build and run the Rust core itself on Windows — it has an
experimental WSAPoll backend (Linux/epoll remains the flagship target;
the Linux build under WSL2 also works).

```powershell
# once: install Rust (https://rustup.rs) plus the MSVC build tools it
# asks for (Visual Studio Build Tools -> "Desktop development with C++"),
# then reopen the terminal so `cargo` is on PATH

cargo build --release --manifest-path core\Cargo.toml

# run it (binds 0.0.0.0:8080 by default, so LAN devices can connect;
# allow the Windows Firewall prompt on private networks)
.\core\target\release\hydra-core.exe --auth "a-long-random-secret"

# validate the native build (stop the server above first if ports collide)
node tests-core.js
```

From any device on your LAN (same Wi-Fi/network as this PC):

- Browser UI: `http://<this-PC-LAN-IP>:8080/` (find the IP with
  `ipconfig`, or from the `UI :` / `HYDRA :` lines the server prints).
  If the UI asks for an access key (gear menu), enter the same secret.
- HYDRA websocket (SDK): `ws://<this-PC-LAN-IP>:8080/hydra?key=a-long-random-secret`
- WISP websocket: `ws://<this-PC-LAN-IP>:8080/wisp?key=a-long-random-secret`

Notes: `--auth` is also readable from the `HYDRA_AUTH` environment
variable. Incoming connections are plaintext `ws://`/`http://` — fine on
a trusted LAN; for internet access put it behind a TLS reverse proxy
(Caddy/nginx) or a VPN (e.g. Tailscale), keep `--auth` on, and consider
`--deny-private` so clients can't reach your LAN/cloud-metadata
addresses through the proxy. (If the native build fails to compile,
that's a bug in the experimental backend — the Node edge and the WSL2
Linux build both work on Windows today.)

### 4. Run the tests

- **VS Code tasks:** *Tasks: Run Task* → **“Hydra: Run all cross-platform
  tests”** (this is also the default `Ctrl+Shift+B` build task), or
- **Run and Debug panel:** choose e.g. *“Run Node Edge Tests (tests.js)”*
  for a breakpoint-friendly run, or
- **Terminal:**
  ```powershell
  npm test                 # tests.js + tests-hydra-edge.js + tests-sdk.js
  npm run test:node        # just tests.js (22 tests)
  npm run test:edge        # just tests-hydra-edge.js (6 tests)
  npm run test:sdk         # SDK tests (Rust part runs if the core binary is built)
  ```

Expected on Windows: all JS-edge tests pass. The Rust-core suites print
`SKIPPED ...` and exit 0 when no core binary has been built yet; after a
native Windows build (below) they run against it instead.

### Terminal equivalent (no VS Code needed)

```powershell
node hydra-server.js 8080   # server   -> http://127.0.0.1:8080/
npm test                    # all cross-platform tests
```

---

## Quick start — Linux (Rust core, fastest)

The Rust core is the recommended server for a public Linux box: one static
binary, zero dependencies, highest throughput.

```bash
# build (once) — needs a Rust toolchain: https://rustup.rs
cargo build --release --manifest-path core/Cargo.toml
# or: cd core && cargo build --release

# run — every port serves ALL endpoints, so clients can port-hop
./core/target/release/hydra-core --ports 8080,8081,8082-8085 --workers 4
# then open http://YOUR-IP:8080/

# with auth:
./core/target/release/hydra-core --ports 8080,8081 --auth "a-long-random-secret"
```

The frontend and rewriter are embedded in the binary, so no other files are
needed at runtime. HTTPS *upstreams* use the system OpenSSL (libssl) if
present and degrade with a clear error if not.

On Linux the full test suite also runs:

```bash
node tests-core.js   # Rust core (14 tests; binary must be built first)
npm test             # cross-platform JS suites
```

### Bun edge (optional, any OS with Bun installed)

```bash
bun hydra-edge-bun.js 8080
# or: npm run server:bun
```

---

## What runs where?

| | Node edge (`hydra-server.js`) | Bun edge | Rust core (`core/`) |
|---|---|---|---|
| Windows | ✅ | ✅ if Bun installed | ⚠️ experimental (WSAPoll backend) |
| macOS | ✅ | ✅ if Bun installed | ❌ (epoll/Unix APIs) |
| Linux | ✅ | ✅ if Bun installed | ✅ (build with cargo) |
| Needs install | Node ≥ 18 only | Bun ≥ 1.0 | Rust toolchain for building |

The Rust core uses a hand-rolled epoll reactor on Linux (the flagship
target). A `cfg(windows)` WSAPoll backend now presents the same reactor
API on Windows (experimental — see "Rust core on Windows (native)"
above); macOS still uses the Node/Bun edges. `tests-core.js` / the Rust
half of `tests-sdk.js` run wherever a built binary exists and skip
cleanly elsewhere instead of crashing.

---

## Endpoints (all servers)

| URL | What |
|---|---|
| `http://HOST:PORT/` | Browser frontend (`hydra.html`) |
| `ws://HOST:PORT/hydra` | HYDRA v1 protocol (SDK / TCP / UDP streams) |
| `ws://HOST:PORT/wisp` | WISP v1 protocol (legacy clients) |
| `http://HOST:PORT/f/...` | HTTP fetch proxy (rewriting) |
| `http://HOST:PORT/api/stats` | Server stats |
| `http://HOST:PORT/healthz` | Health check |

---

## Using the client SDK

`hydra-client.js` gives any browser app TCP/UDP streams through Hydra:

```js
import { HydraClient } from './hydra-client.js';

const hydra = new HydraClient([
  'ws://203.0.113.7:8080/hydra',
  'ws://203.0.113.7:8081/hydra',   // extra ports = automatic port hopping
], { auth: 'your-secret' });        // omit if server runs without --auth

await hydra.connect();
const sock = hydra.open('game.example.com', 7777, { prio: 0 });
sock.onmessage = (data) => { /* Uint8Array from your server */ };
sock.send(new TextEncoder().encode('hello'));
```

See [GUIDE.md](GUIDE.md) for flow control, priorities, migration, the full
wire protocol, Unity WebGL notes, and benchmarks.

---

## Security note

Without `--auth`, anyone who can reach your port has an open proxy (same as
an unauthenticated WISP server). For anything public, always run with
`--auth "a-long-random-secret"` — see "Security" in [GUIDE.md](GUIDE.md).

Hardening (all optional, off by default so local/LAN setups keep working):

| Server | Block private/loopback destinations | Cap streams per connection |
|---|---|---|
| Rust core | `--deny-private` | `--max-streams-per-conn N` (default 1024, 0 = unlimited) |
| Node/Bun edge | `HYDRA_DENY_PRIVATE=1` | `HYDRA_MAX_STREAMS_PER_CONN=N` (default 1024, 0 = unlimited) |

`--deny-private` / `HYDRA_DENY_PRIVATE=1` refuses outbound connections
(TCP, UDP, `/f/` fetch, WS tunnel) to loopback, RFC1918, CGNAT,
link-local (incl. the cloud metadata address `169.254.169.254`),
benchmarking, multicast/reserved and IPv6 ULA/link-local destinations —
SSRF protection for publicly reachable servers. Notes:

- The **Rust core verifies upstream TLS certificates** by default
  (system CA store + hostname check for `https://` upstreams); the Node
  edge uses Node's built-in verification.
- Frame/message size caps (16 MiB) and per-connection stream caps bound
  memory an established client can pin.
- Stream-migration tokens are OS-CSPRNG generated (`/dev/urandom`).
