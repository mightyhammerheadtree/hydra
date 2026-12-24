# Hydra architecture plan — accessible from any device, embeddable anywhere

Status: **plan for discussion** (no code changed by this document).
Written after a close look at [`abndnce/pulsar`](https://github.com/abndnce/pulsar)
and at how this project's own [`mightyhammerheadtree/read`](https://github.com/mightyhammerheadtree/read)
uses it, compared against Hydra today and against the WISP ecosystem.

Goal, in one sentence: keep everything Hydra is uniquely good at (Hydra v1
streams with credits/priorities/**MIGRATE**, the embedded browser UI that
works over plain `http://` LAN addresses, zero-dependency servers, `/f/`
fetch proxying, WISP compat, `--auth` + `--deny-private`), while making
Hydra reachable and embeddable the way Pulsar feels effortless — **open a
static page on any device (phone included), type/connect to a short
address or code, and it works, with no server co-hosted next to the page
and no domain required.**

---

## 1. What Pulsar actually does (and why it feels accessible)

Pulsar is a WebRTC transport for raw TCP. Its whole spec is one sentence:
init with an empty `keepalive` DataChannel, then send raw TCP bytes over
DataChannels labeled `socket/<hostname:443>` (`ordered: true`,
`binaryType: "arrayBuffer"`). Around that sentence sit five design choices
that together produce the "works from any device" feeling:

1. **Addressing by bare IP, no signaling (Direct mode).**
   The server listens on one UDP port (4393). The browser client creates
   an offer, then hand-crafts the *remote* SDP: fixed ICE credentials
   (`ufrag: "pulsar"`, a fixed `pwd`), a fixed server DTLS fingerprint,
   and the server IP/port baked in. No signaling server, no discovery, no
   account. You connect to `216.250.119.217` the way you dial a phone
   number. (There is also a Nostr-signaled mode; see 2.)
2. **Addressing by code when there is no public IP (Nostr mode).**
   The client/server can instead exchange ICE/DTLS signaling as encrypted
   events over public Nostr relays, addressed by a *tunnel code* derived
   from the server's public key. The server then needs no public IP or
   port-forward — ICE (with STUN gathering) does the hole-punching. The
   upstream `relay` app even uses this in reverse: a browser/device
   exposes a Pulsar endpoint whose uplink is a WISP client.
3. **The client is static and embeddable anywhere.**
   `@abndnce/pulsar-client` is a small npm package; in practice it also
   travels as a single vendored file. `mightyhammerheadtree/read` is the
   proof: a **GitHub Pages static site** (no server code at all) vendors
   `pulsar.js`, and its `net.js` network layer tries, in order,
   `direct → pulsar → wisp` (with per-backend cooldown) for every fetch.
   The frontend origin and the tunnel server are completely unrelated —
   the page can live on any HTTPS static host while the tunnel dials a
   bare IP.
4. **The transport impersonates a WebSocket.**
   Pulsar's `DataChannelSocket` presents a `WebSocket`-looking object
   (`wss://pulsar-tunnel.local/<destination>`, `readyState` constants,
   `EventTarget`) so it plugs straight into libcurl.js (WASM HTTP),
   `@mercuryworkshop/proxy-transports`, and the Scramjet service-worker
   demo (`packages/demo`: Scramjet SW + `libcurlTransport(pc)`). Client
   apps don't know or care that WebRTC is underneath.
5. **Server UX is one command and self-diagnosing.**
   `npx @abndnce/pulsar-server` or a single release binary (incl.
   Windows). On startup it checks whether its UDP port is actually
   public, and *tries UPnP to forward it* if not, before telling you the
   address to share. The server (Deno + werift) demultiplexes one UDP
   socket by peer address; each peer gets its own DTLS→SCTP→keepalive
   stack, and each `socket/<host:port>` channel becomes a `net.connect`.

### The honest caveat (important for Hydra)

Pulsar's fixed ICE credentials and its **publicly-known private key**
(`PULSAR_KEY_PEM` is in the repo) mean DTLS provides *no* server
authentication and no confidentiality against an active attacker — anyone
can impersonate a Pulsar server or decrypt the DTLS layer. The design is
sound **only** because the intended payload is inner-TLS HTTPS traffic
(TCP to `:443`, end-to-end TLS to the real site). It is not a general
authenticated tunnel, and Hydra must not copy that part: Hydra carries
arbitrary TCP/UDP and has real `--auth`, so any Pulsar-style transport
here needs **per-deployment keys, fingerprint pinning, and client
authentication** (design notes in Architecture C/D below).

Other limits to inherit knowingly: UDP/WebRTC is blocked on some
networks; symmetric NATs need TURN (not provided by the public server);
`RTCPeerConnection` requires a **secure context** (HTTPS or localhost),
which is fine for a GitHub Pages frontend but false for `http://192.168.x.x`
on a phone; Safari's WebRTC DataChannel quirks are real.

---

## 2. Hydra today, and where "any device" breaks

Current shape (Rust core / Node edge / Bun edge, same endpoints):

```
device browser ──http://LAN-IP:8080/──▶ hydra.html (embedded UI)
                     └─ iframe (sandboxed, opaque origin)
                          └─ /f/<sid>/<target>  HTTP rewriting proxy
                             (+ inlined inject.js shims: cookie/storage/fetch/XHR/WS)
device SDK/app ──ws://HOST:8080/hydra?key=──▶ Hydra v1 (credits, prios, MIGRATE, UDP)
legacy clients ──ws://HOST:8080/wisp?key=───▶ WISP v1 compat
```

Strengths to preserve in *every* option below:

- **Works over plain `http://` on a LAN IP.** No domain, no TLS, no
  secure context needed — the `/f/` + inject.js design is precisely the
  workaround for browsers denying service workers/WebRTC to insecure
  origins. This is Hydra's current superpower on phones at home.
- **MIGRATE**: streams survive socket/port-hop (multi-port = resilience
  nothing else here has).
- One-command servers (Rust binary ≈ Node file), zero dependencies,
  embedded UI, `--auth`, `--deny-private` SSRF guard, sessions/cookies.

Where it breaks the "any device" promise today:

| Gap | Consequence |
|---|---|
| TCP-only reachability: client must route to the server's `host:port` | Works on LAN and with public IP/port-forward; **fails behind CGNAT** (most mobile/home ISPs) and needs firewall surgery remotely. No NAT traversal, no signaling, no address-by-code. |
| No service-worker browsing mode | Real-site fidelity rests on inject.js DOM/fetch hooks — good, but workers, some subresource/WS edge cases, and heavy apps remain fragile vs. an SW proxy. |
| Frontend is server-hosted only | `hydra.html` can be opened as a file and pointed at a backend, but there's no supported *embed* story: no middleware mount, no documented cross-origin postMessage API, no static demo page. Contrast `read`: page anywhere, tunnel dialed from JS. |
| Secure-context features unavailable on LAN http | SW/WebRTC can't run from `http://192.168.x.x` on another device — only on `localhost`/HTTPS. No built-in TLS or guided mkcert/reverse-proxy path yet. |
| Addressing is IP-or-hostname you must already know | Banner prints LAN addresses (good), but no public-IP hint, no UPnP attempt, no shareable tunnel code. |

Decompose "accessible from any device" into the checklist used below:
**(a)** addressing (IP / code / domain), **(b)** NAT & firewall traversal,
**(c)** secure-context requirements of the chosen browser APIs,
**(d)** transport diversity (TCP-WS, UDP/WebRTC, plain HTTP fallback),
**(e)** embedding (server-hosted page vs. static page anywhere vs.
library/middleware), **(f)** deployment friction (one command? needs
domain/proxy?).

---

## 3. The four architectures

### A. Hydra Classic+ — evolution of the current code

*The same Hydra, packaged for effortless embedding and sharing.*

Keep everything: `/f/` rewriting proxy, inlined injector, Hydra WS +
WISP compat, embedded UI, MIGRATE. Change the *packaging and reachability
surface*:

- **Embed kit**: formalize `hydra.html`'s cross-origin use — a documented
  `postMessage` API (navigate, session, auth key) so any static page can
  host the UI in an iframe pointing at a backend (the file-mode overlay
  becomes a supported, tested path, not a dev trick). Ship a tiny static
  demo page ("host me anywhere, set backend URL + key") in the repo.
- **Server-as-library**: `mountHydra(app, { auth })` middleware for the
  Node/Bun edges (Express/Connect-style, plus a Bun-native mount), so
  Hydra endpoints can live inside an existing app on the same origin —
  no extra port/host to expose.
- **Addressing UX**: banner already prints LAN URLs; add a startup
  public-IP hint and a best-effort UPnP port-map attempt (Rust: reuse the
  `sys` FFI seam; Node: tiny UDP SSDP implementation or a documented
  manual step), so "share this address" works with one less manual step.
- **TLS guidance/tooling**: mkcert one-liner script for LAN HTTPS
  (unlocks secure-context features later) + Caddy/nginx examples;
  optional built-in TLS termination in the Rust core via the already
  dlopen'd OpenSSL (server context) as a later step.

Embedding story: iframe/embed or same-origin mount. Reachability:
unchanged physics — LAN ✓, public IP/forward ✓, CGNAT ✗ (docs steer
those users to a $5 VPS or Tailscale).

*Pros:* lowest risk; every existing test/feature intact; works on plain
http LAN today. *Cons:* doesn't solve CGNAT or SW fidelity. **Effort: S–M.**
Best if the real goal is "my server, my devices, zero fuss".

### B. WISP-native — join the ecosystem protocol

*Hydra becomes a first-class WISP server; the browser client becomes a
service worker.*

- **Primary browser transport = WISP over WebSocket** (v1 today; v2 as a
  later server upgrade). Ship an in-repo **service-worker client**
  (own minimal implementation — see license note) that intercepts fetches
  and carries them as WISP streams, the way Ultraviolet/Scramjet do.
  Keep `/f/` + inject.js as the no-SW fallback (insecure origins,
  curl-like clients), and keep `/hydra` for the SDK/MIGRATE niche.
- **Server** trends toward a pure splicer (the finalwisp direction:
  zero-copy plaintext relay on Linux) — the Node/Rust handlers already
  speak WISP v1; the work is the client, not the server.
- **Embedding**: any HTTPS static site drops in the SW + config
  (`wispServerUrl`, filters) — the standard WISP embed story, compatible
  with ecosystem clients (libcurl.js etc.) pointing at Hydra.

*License note:* MercuryWorkshop's Epoxy/Scramjet/Ultraviolet client code
is GPL — **do not vendor it into this MIT project**. The SW client must
be written fresh against the WISP protocol (the protocol and finalwisp's
public server work are the references), which is very doable but is the
bulk of this option's cost.

*Pros:* best real-site fidelity (SW sees workers/subresources/WS
upgrades uniformly); ecosystem gravity (any WISP client works against
any Hydra server); server stays simple. *Cons:* SW **requires a secure
context** — `https://` or `localhost` only, so the phone-on-LAN-http case
that works today does *not* work in this mode without TLS (hence keeping
A's fallback); transport is still TCP to a reachable host (CGNAT problem
unchanged); MIGRATE doesn't exist in WISP, so the browser path loses
Hydra's signature resilience. **Effort: L** (mostly the SW client).

### C. Pulsar-style — WebRTC transport, address by IP or code

*Steal Pulsar's reachability wholesale, with Hydra's security bolted on.*

- **New transport**: like Pulsar, one UDP listening socket (own port;
  optionally wire-compatible with Pulsar itself — it's MIT, and
  interop would let Hydra clients use public Pulsar servers and vice
  versa). Browser client uses WebRTC **Direct** addressing (crafted SDP,
  dial a bare IP) with a **Nostr-style signaling fallback** addressed by
  tunnel code for servers without a public IP. Each TCP stream = one
  ordered DataChannel; UDP similarly mapped.
- **Client**: single-file static JS (the `read/pulsar.js` pattern),
  exposing (i) a HydraClient-compatible stream API, (ii) a
  WebSocket-impersonating socket for libcurl.js/proxy-transports, and
  (iii) an optional SW browsing mode (needs HTTPS hosting, as in B).
  Auto-fallback chain in the SDK: `direct → webrtc → wisp → hydra-ws`
  (borrowed from `read/net.js`, cooldowns included).
- **Security, fixed properly** (where Hydra must *differ* from Pulsar):
  per-deployment P-256 keypair generated at first run; the ICE `pwd` and
  DTLS fingerprint derive from the deployment secret / are pinned by the
  client ("tunnel code" = fingerprint hash + rendezvous ID); client
  presents the Hydra `--auth` secret inside the encrypted channel before
  any `socket/…` channel is honored; server verifies client
  certificates or a challenge-response — no public fixed private key, no
  unauthenticated relaying, arbitrary TCP/UDP (not just :443) is then
  safe to allow.
- **Server implementation — the hard part.** A server-side DTLS+SCTP+ICE
  stack is not something to hand-roll casually. Realistic routes:
  (1) a Deno module using werift, exactly like Pulsar's server — fastest
  to correct, but adds a Deno-only server flavor and a dependency;
  (2) Node + werift — same dependency question, plus Node has no builtin
  WebRTC server API;
  (3) Rust with a DTLS/SCTP implementation — cleanest long-term,
  largest effort/risk, and breaks the zero-crate rule unless vendored.
  This decision is the whole ballgame for C.

*Pros:* the only option that truly solves CGNAT/addressing (bare IP or
code, no domain, no port-forward in signaling mode); frontend can live
on any static HTTPS host; UDP path often survives networks that block
odd TCP ports. *Cons:* secure-context requirement for `RTCPeerConnection`
(LAN-http phones excluded — static HTTPS hosting is the answer, as with
`read`); UDP may be blocked where WS is not (hence fallback chains);
SCTP perf/head-of-line per channel; Safari quirks; server stack cost
above. **Effort: XL** standalone.

### D. Hydra Anywhere — hybrid: one session layer, every transport (recommended)

*Don't pick a transport monoculture. Keep Hydra v1 semantics as the
session layer and treat transports as interchangeable carriers — then add
Pulsar's addressing and WISP's client model as transports, not
replacements.*

Core idea: Hydra frames already carry streams with credits, priorities
and MIGRATE. Generalize MIGRATE from "across ports" to **"across
transports"**: a stream can start on WebSocket, continue over WebRTC, and
never notice. Transports plug in behind one internal interface:

| Transport | When it wins | Status |
|---|---|---|
| Hydra WS (TCP) | LAN, known host, today | exists |
| WISP v1/v2 (TCP) | ecosystem clients (B) | v1 exists |
| WebRTC DataChannels (UDP) | CGNAT, no public IP, bare-IP/code addressing (C) | new, phase 3 |
| HTTP fetch (`/f/` streams) | hostile networks, insecure origins, curl | exists (evolves) |

- **Addressing plane**: server startup prints *all* ways to reach it —
  LAN/public URLs (today), plus (phase 3) a tunnel code for
  signaling-mediated connect. UPnP attempt + NAT hint move from Pulsar's
  UX into Hydra's banner in phase 1.
- **Frontend plane, three tiers**: (1) embedded UI (today);
  (2) static-anywhere embed kit (A) with secure-context detection —
  SW mode when HTTPS/localhost, inject mode otherwise;
  (3) library/middleware mount (A) + single-file client (C).
- **Client SDK**: one `HydraClient` API over auto-selected transports
  with cooldowns and mid-session transport migration — `read/net.js`
  generalized and upstreamed.
- **Security**: `--auth` semantics unified across transports (in-band
  after DTLS handshake for WebRTC, `?key=` for WS); per-deployment
  WebRTC keys (never Pulsar's public key); `--deny-private` applies to
  every transport's dial path.
- **Phasing** (each phase independently shippable):
  1. **A-items** (quick wins): middleware mount, embed kit + static demo,
     formalized UI postMessage API, banner/IP/UPnP hints, TLS docs
     (mkcert/Caddy), README "connect from any device" guide.
  2. **SW browsing mode**: own minimal SW client speaking **Hydra WS**
     (keeps MIGRATE/credits in the browser path) with WISP clients
     already compatible server-side; secure-context-aware UI switch
     between SW and inject modes.
  3. **WebRTC transport**: client (direct + code signaling, pinned
     fingerprints, libcurl adapter) + server module (evaluate
     Deno/werift module vs Rust stack with a time-boxed spike; ship the
     module as its own optional server flavor if needed).
  4. **Transport migration + polish**: MIGRATE across transports,
     optional TURN configuration, public demo hosting, Linux splice
     fast-path for plain WISP/WS relaying.

*Pros:* preserves every unique Hydra strength; steals Pulsar's
reachability and WISP's ecosystem without betting the project on either;
risk is phased (the expensive WebRTC server is last, behind a spike);
each phase leaves Hydra strictly more accessible. *Cons:* most total
scope; requires discipline to keep transports behind one interface and a
per-transport test matrix; the phase-3 server decision (Deno dep vs Rust
DTLS/SCTP) is genuinely open.

---

## 4. Comparison

| Criterion | A. Classic+ | B. WISP-native | C. Pulsar-style | D. Hydra Anywhere |
|---|---|---|---|---|
| Plain-`http://` LAN IP on a phone | ✅ (today) | ❌ for SW (inject fallback only) | ❌ WebRTC needs secure context | ✅ (inject tier remains) |
| CGNAT / no public IP | ❌ | ❌ | ✅ (code signaling) | ✅ (phase 3) |
| Needs domain/TLS | no | HTTPS for SW | HTTPS frontend (any static host) | optional, tiered |
| Static-hosted frontend embed | ⚠️ iframe kit | ✅ SW drop-in | ✅ single file | ✅ all tiers |
| Real-site fidelity (workers, WS, video) | medium (inject) | high (SW) | high w/ SW+libcurl | high when SW available, medium otherwise |
| Performance ceiling | high (Rust core) | high (splice path) | medium (SCTP) | high–medium by transport |
| MIGRATE / resilience | ✅ | ❌ browser path | adaptable | ✅ across transports |
| Implementation risk | low | medium (own SW client; GPL boundary) | high (DTLS/SCTP server) | phased; high only in phase 3 |
| New dependencies | none | none (own client) | werift/Deno or Rust DTLS | optional, per phase |
| Effort | S–M | L | XL | M → XL phased |

## 5. Recommendation

**Adopt D, starting with A.** Phase 1 is weeks of packaging work that
makes Hydra embeddable and shareable today; phase 2's SW client is
valuable under both B and D (and can speak Hydra's own protocol, keeping
MIGRATE in the browser); phase 3 buys Pulsar's addressing superpower as
*one more transport* once the server-stack decision has been spiked.
Pure B throws away http-LAN and MIGRATE in the browser; pure C bets the
project on the hardest server component and on UDP/WebRTC being
available everywhere — the hybrid gets both options' wins without either
bet.

## 6. Decisions needed from you

1. **Scope of "any device":** LAN-only convenience (→ A, maybe phase 2),
   or true internet-anywhere including CGNAT (→ phase 3 required)?
2. **Public demo server:** do you want a hosted Hydra/Pulsar-style
   endpoint people can just connect to (who hosts/pays?), or strictly
   self-hosted?
3. **Dependency appetite:** is a Deno+werift module acceptable *just* for
   the WebRTC server, or must every flavor stay zero-dependency
   Rust/Node (→ Rust DTLS/SCTP spike, slower)?
4. **License boundary:** confirm we write our own SW client (no
   MercuryWorkshop GPL code), reusing only MIT material (Pulsar itself
   is MIT) with attribution where adapted.
5. **First target device class:** phones on LAN http (protect the inject
   path at all costs) vs. phones on mobile data/CGNAT (prioritize the
   WebRTC phase)?

---

## 7. Simpler alternatives surveyed (late 2026) — and Architecture E

Question asked after §3: is there a bleeding-edge technology that gives
Pulsar-style embeddability *simply* — one thing, no transport zoo — for
Unity-in-browser multiplayer, Scramjet/0k-style browsing, and
filter-friendly tunneling, while staying secure for the host?

Findings (browser support as of late 2026):

- **WebTransport (HTTP/3 + QUIC)** — now Baseline: Chrome 97+, Edge,
  Firefox 114+, Safari 26.4+ (March 2026), ~92% of users. One connection
  carries many reliable streams *and* unreliable datagrams (UDP-style,
  ideal for game packets), with no cross-stream head-of-line blocking,
  TLS 1.3 built in, and QUIC **connection migration** (survives
  Wi-Fi→LTE handover — uniquely good for arbitrary devices). Caveats:
  secure context + publicly-trusted cert required (mkcert needs
  per-browser dev flags); UDP is blocked on many school/corporate
  networks, so a fallback is mandatory; the IETF drafts are still in
  Working Group Last Call, so wire revisions can break server libs;
  servers need a QUIC stack (quiche/quic-go/aioquic) — there is no
  zero-dependency Node/Rust builtin.
- **MASQUE (CONNECT-UDP et al., RFC 9298)** — the standardized
  "proxy UDP/TCP over ordinary HTTPS" suite; Cloudflare runs it at scale
  (WARP default since Dec 2024; Privacy Proxy product). But browsers do
  not expose MASQUE to web pages — for browser apps the API surface *is*
  WebTransport. MASQUE is where the protocols are heading (and a native
  Hydra client could speak it), not a browser transport today.
- **Fetch streaming (bidirectional `fetch` bodies)** — conceptually the
  simplest transport imaginable: plain HTTPS requests any CDN/worker can
  carry. Chrome ships it; Firefox enabled it by default in v162
  (Dec 2026); Safari support is still in preview (27.3). Not Baseline
  yet — a *future* universal fallback, not today's primary.
- **WebRTC Direct (Pulsar's trick)** — simplest *addressing* (bare IP or
  code, no domain/cert for the transport), NAT-friendly. But
  `RTCPeerConnection` needs a secure context, UDP is blockable, TURN is
  needed for symmetric NAT, and the server needs a DTLS/SCTP stack.
- **Plain WebSocket (`wss://` on 443)** — boring, universal (browsers,
  service workers, Unity WebGL, CDNs, reverse proxies), looks like
  ordinary HTTPS traffic, zero exotic server deps. Weaknesses: TCP
  head-of-line blocking (bad for game datagrams), needs a reachable
  TCP host:port (the CGNAT problem).

Conclusion: no single new technology wins everywhere yet — but the
*combination* can be much simpler than Architecture D's transport zoo,
because WebTransport (2026) covers the datagram cases that previously
forced WebRTC, and WebSocket covers everything else. WebRTC-Direct
demotes from co-primary to optional rescue transport.

### Architecture E — Boring core, smart edges (simplification of D)

- **Mandatory**: one endpoint, `wss://<host>/hydra` (443 behind any
  reverse proxy/CDN, or direct on a LAN), carrying Hydra frames.
  Everything else is an opportunistic upgrade.
- **Client**: one static JS file (the `read/pulsar.js` pattern) used by
  the demo page, embedders' sites, and Unity WebGL alike. Transport
  selection by feature-detection + racing with cooldowns:
  WebTransport (if present and UDP works) → WebSocket → (later,
  optionally) WebRTC code-addressed rescue. Browsing mode: optional
  service-worker module in the same file, transport-agnostic socket
  factory (the Scramjet/libcurl pattern); inject mode remains the
  insecure-origin fallback.
- **Optional modules, never load-bearing**: a WebTransport server
  (quiche-based Rust module or Node QUIC lib) for datagrams/migration;
  a WebRTC rescue server (werift/Deno module). The zero-dependency
  WS core always works without them.
- **Host-privacy kit** (the "secure and private for *me*" requirement):
  per-client revocable tokens (hashed at rest, bootstrapped in-band
  after the TLS handshake — not a shared `?key=` in URLs/logs);
  a `--public` preset bundling `--deny-private`, connection/stream
  caps, abuse-port blocks (SMTP etc.), rate limits, and
  **no destination logging by default**; run the relay on a cheap VPS
  so your home IP is never exposed to clients; TLS everywhere so
  tokens and destinations are hidden from network observers.

E is D with the phases reordered by simplicity: WebSocket + static
client + SW-optional first (today's tech), WebTransport as the first
upgrade (now Baseline), WebRTC only as the CGNAT rescue. If only one
thing gets built beyond the current server, it should be the static
single-file client + `wss` endpoint — that alone matches Pulsar's
embeddability for the majority of networks.
