# wtwisp

**WISP v2.1, wire-exact — carried over WebTransport instead of a WebSocket.**

The packets are 100% [WISP v2](https://github.com/MercuryWorkshop/wisp-protocol/tree/v2):
`CONNECT / DATA / CONTINUE / CLOSE / INFO`, the stream-0 INFO handshake,
spec extensions (UDP, password/pubkey auth, MOTD, stream-open confirmation),
per-stream packet-credit flow control, spec close reasons, even v1-client
fallback. What's behind the mask is different: instead of a WebSocket, one
WebTransport session carries everything — each WISP packet wrapped in a thin
`[u32BE length]` record (WebSockets give packet boundaries for free; WT
streams are byte streams). A stock WISP v2+ peer interoperates at the packet
layer; the transport is the only secret.

TypeScript, zero build, Node ≥ 22.18. One command to run, one file to embed.

## Quickstart

```sh
npm install
npm start            # wtwisp server + demo page
```

Open the printed demo URL (`http://127.0.0.1:4433/`). That's it — the server
generates a persisted self-signed cert, serves this machine's pin at
`/wtwisp-hash.txt`, and the demo client auto-fetches and pins it.

> The WebTransport stack is a prebuilt native addon
> (`@webtransport-bun/webtransport`). On Linux x64 it needs glibc ≥ 2.38
> (Ubuntu 24.04+, Debian 13+); Windows/macOS are unaffected.

## Reachable from anywhere (not just LAN)

wtwisp is **IP-direct**: no domain name required, ever. Certificates are
self-signed and clients pin the SHA-256 hash — exactly like the demo does.

```js
const client = new WtwispClient('https://203.0.113.7:4433/wtwisp');
// pin auto-fetched from https://203.0.113.7:4433/wtwisp-hash.txt (CORS-open)
```

To make a home server reachable across WiFis/WANs, the server prints LAN
addresses and its detected public IP at startup (STUN probe) and tries to
create a UDP port mapping on your router (UPnP IGD):

```
wtwisp — WISP v2.1 (TCP + UDP) over WebTransport
  Demo page : http://127.0.0.1:4433/
  Tunnel    : https://0.0.0.0:4433/wtwisp
  Cert pin  : …  (same-origin clients auto-fetch /wtwisp-hash.txt)
  LAN       : 192.168.1.20:4433
  Public IP : 203.0.113.7:4433  (direct-IP reachable if UDP/4433 is forwarded)
  UPnP      : UDP port mapping created on your router
  Ctrl+C to stop
```

If UPnP is disabled, forward UDP `<port>` to the server host once. (Behind
CGNAT without a public IPv4, direct-IP can't work — same caveat as any
self-hosted server; use a VPS or a domain with a normally-TLS'd setup.)

## Client (browser, single file)

Copy `wtwisp/client/wtwisp.js` into any page, or load it from a running
server at `/wtwisp.js`. Zero dependencies.

```js
const client = new WtwispClient('https://1.2.3.4:4433/wtwisp', {
  serverCertHashBase64: '…',            // optional: auto-fetch / IP-cert pin
  username: 'wtwisp', password: '…',    // password-auth extension (0x02)
  // pubkey: { username: 'me', privateKey: ed25519CryptoKey },  // extension (0x03)
  onMotd: (m) => console.log('server:', m),
});
await client.ready;

const tcp = await client.connectTCP('example.com', 443);
tcp.onData = (bytes) => console.log('got', bytes.length, 'bytes');
tcp.onClose = (reason) => console.log('closed, reason 0x' + reason.toString(16));
tcp.send(new TextEncoder().encode('GET / HTTP/1.0\r\n\r\n'));

const udp = await client.connectUDP('8.8.8.8', 53);
udp.send(new Uint8Array([0, 1, 2]));
```

`connectTCP` waits for the server's stream-open confirmation when negotiated
(rejects with the spec close reason if the dial fails). Streams also expose
Web Standard `stream.readable` / `stream.writable` for stream-pair
integrations. `connect_tcp` / `connect_udp` snake_case aliases included.

Pinning rules: if `serverCertHashBase64` is given, it's used; otherwise the
client tries `<origin>/wtwisp-hash.txt` and falls back to normal WebPKI
validation (domain-name deployments with real certs work unchanged).

## Server options

```
node wtwisp/server.ts [--host 0.0.0.0] [--port 4433]
  [--password SECRET] [--user NAME] [--pubkeys <b64-32byte[,…]>]
  [--auth-optional] [--motd TEXT] [--no-udp]
  [--deny-private] [--no-demo]
  [--key-file wtwisp-key.pem] [--cert-file wtwisp-cert.pem]
```

| Flag | Effect |
|---|---|
| `--password` / `--user` | Password-auth INFO extension (0x02, required by default). Env: `WTWISP_PASSWORD`, `WTWISP_USER` |
| `--pubkeys` | Comma-separated base64 Ed25519 public keys (raw 32 B) allowed by pubkey-auth extension (0x03) |
| `--auth-optional` | Advertise auth but don't require it |
| `--motd TEXT` | MOTD extension (0x04) sent to clients at handshake |
| `--no-udp` | Don't advertise the UDP extension (0x01) |
| `--deny-private` | Refuse loopback/private/link-local destinations — CLOSE `0x48`. Env: `WTWISP_DENY_PRIVATE=1` |
| `--no-demo` | Skip the demo HTTP page |
| `--key-file` / `--cert-file` | Persist/reuse TLS key+cert (keeps the pin stable across restarts) |

## Protocol (WISP v2.1, exactly)

Packet: `[type u8][streamID u32LE][payload]` — multi-byte fields little-endian.
On the WT stream each packet sits in a `[len u32BE]` record; packets
themselves are byte-identical to WISP-over-WebSocket.

| Type | Payload | Meaning |
|---|---|---|
| `0x01` CONNECT | `[streamType u8: 1=TCP, 2=UDP][port u16LE][hostname]` | open stream |
| `0x02` DATA | raw bytes | stream data (UDP: one packet = one datagram) |
| `0x03` CONTINUE | `[bufferRemaining u32LE]` | flow-control credit (packet count, resets; never for UDP) |
| `0x04` CLOSE | `[reason u8]` | close stream now (stream 0 = whole session) |
| `0x05` INFO | `[major u8][minor u8][extensions…]` | handshake on stream 0; each extension `[id u8][len u32LE][payload]` |

Handshake: server sends INFO → client replies INFO (with auth credentials if
authenticating) → server sends `CONTINUE(0, initialBuffer)` to accept, or
`CLOSE(0, reason)` and drops the transport. A client that opens with CONNECT
instead is v1: the server falls back (CONTINUE(0) + normal packets).

Extensions: `0x01` UDP · `0x02` password auth · `0x03` Ed25519 pubkey auth
(challenge/signature) · `0x04` MOTD · `0x05` stream-open confirmation
(server sends a per-stream CONTINUE on successful dial). Only mutually
supported extensions are used.

Close reasons follow the spec: `0x01` unspecified · `0x02` voluntary ·
`0x03` network error · `0x04` incompatible extensions · server `0x41` invalid
stream info / `0x42` unreachable / `0x43` create timeout / `0x44` refused /
`0x48` blocked by policy · auth `0xc0` bad password / `0xc1` bad signature /
`0xc2` auth required.

## Security notes

- **Cert pinning** is the IP-direct story: the persisted cert's SHA-256 hash
  is the trust anchor (`/wtwisp-hash.txt` is public — a pin isn't a secret).
  Keep `wtwisp-cert.pem`/`wtwisp-key.pem` private; re-minting changes the pin.
- **`--deny-private`** is the SSRF guard for public deployments.
- **Auth** (password/pubkey extensions) is enforced at INFO, before any
  stream opens; failures close stream 0 with the spec auth reasons.
- The demo page only injects `--password` when bound to loopback.

## Develop

```sh
npm test            # spec-level tests over in-memory transports (no addon needed)
npm run typecheck   # tsc --noEmit, zero build output
npm run udp-echo    # UDP echo helper for manual tunnel tests
```

## Layout

```
wtwisp/
  server.ts          CLI + demo HTTP + startup reachability hints
  session.ts         WISP v2.1 codec + session handler (transport-agnostic) + WT adapter
  reach.ts           STUN public-IP probe + UPnP UDP port mapping (best-effort)
  cert.ts            zero-config self-signed EC cert + SHA-256 pin
  client/wtwisp.js   embeddable single-file browser client
  client/demo.html   demo page
  test/wisp.test.ts  protocol tests
```
