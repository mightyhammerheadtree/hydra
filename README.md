# WTWS — WebTransport WebSocket

**TCP + UDP tunneling over a single [WebTransport](https://developer.mozilla.org/en-US/docs/Web/API/WebTransport)
(QUIC / HTTP/3) session.** One connection from the browser carries any number of
TCP connections (one stream each) plus UDP associations (QUIC datagrams) —
no WebSocket overhead, no extra handshake, multiplexed by the QUIC layer.

WTWS is built to be **incredibly embeddable** and to **actually work out of the
box**: the browser client is a single dependency-free ES module, and the Node
server runs with just `npm install` — no Go/Rust compiler required (prebuilt
native addon).

## Quickstart

```bash
npm install
npm start
```

Then open the demo page printed in the banner (default `http://127.0.0.1:8080/`),
hit **Connect**, and try the TCP test — by default it fetches the demo server
itself through the tunnel.

The server mints a self-signed certificate on first run (`wtws-cert.pem`,
key in `wtws-key.pem` — keep both private) and prints its SHA-256 hash. Browsers
pin it via `serverCertificateHashes`, so **no domain and no CA are needed**.
The hash is stable across restarts while the cert is fresh; the demo page and
`/wtws-hash.txt` serve it automatically.

## Embed the client

```html
<script type="module">
  import { connect } from './wtws.js';

  const conn = await connect({
    url: 'https://your-server:4433/wtws',
    certHashB64: '…printed by the server / served at /wtws-hash.txt…',
    token: '', // if the server was started with --token
  });

  // Raw TCP streams
  const tcp = await conn.openTCP('127.0.0.1', 8080);
  await tcp.write('GET / HTTP/1.0\r\n\r\n');
  const text = await new Response(tcp.readable).text();

  // WebSocket-flavored socket (send / onmessage / onopen…)
  const sock = conn.socket('127.0.0.1', 8080);
  sock.onmessage = (e) => console.log(new Uint8Array(e.data));
  sock.send('hello');

  // UDP associations over QUIC datagrams
  const udp = await conn.associateUDP('127.0.0.1', 9999);
  udp.onMessage = (bytes) => console.log('got', bytes);
  await udp.send('ping');
</script>
```

`wtws/client/wtws.js` is the whole client — copy that one file into any page.

## Server options

```
node wtws/server.mjs [flags]
  --host 0.0.0.0          WebTransport bind host
  --port 4433             WebTransport bind port (UDP)
  --demo-host 127.0.0.1   demo page bind host
  --demo-port 8080        demo page bind port
  --no-demo               don't serve the demo page
  --token SECRET          require this token (or env WTWS_TOKEN); checked in-band
  --deny-private          refuse loopback/private/link-local destinations (SSRF guard)
  --key-file wtws-key.pem persist/sign with this key
  --cert-file wtws-cert.pem
```

The same options exist in the Go implementation — either embed it
(`wtws.NewServer(wtws.Config{...})`, see `wtws/README.md`) or run the
standalone binary: `cd wtws && go run ./cmd/wtwsd --addr :4433 --token …`.
Transport benchmarks (WTWS/Go vs Pulsar Direct vs finalwisp's published
numbers): `bench/TRANSPORTS.md`.

## Wire protocol (WTWS/1)

One WebTransport session = one WTWS connection. The **first** bidirectional
stream is the control stream; every later stream is one TCP connection.

| Frame | Direction | Payload |
|---|---|---|
| `HELLO` `0x01` | client → server | `[u16 tokenLen][token]` |
| `HELLO_REPLY` `0x01` | server → client | `[status][u16 msgLen][msg?]` |
| `ASSOCIATE` `0x02` | client → server | `[assocId u8][hostPort]` |
| `ASSOC_REPLY` `0x02` | server → client | `[id][status][u16 msgLen][msg?]` |
| `RELEASE` `0x03` | client → server | `[id]` |
| `CONNECT` `0x10` | client → server (per-stream) | `[hostPort]`, then 1 status byte, then raw bytes |

`hostPort` = `[u16 hostLen][host][u16 port BE]`. UDP payloads ride QUIC
datagrams as `[assocId][payload]`. Stream closes are half-close aware (FIN
propagates). Reference implementations: `wtws/session.mjs` (Node, tested) and
the Go module in `wtws/*.go` (byte-compatible, `go test ./...` green;
embeddable via `wtws.NewServer` — see `wtws/README.md`).

## Security notes

- **Auth is in-band**: the token is sent inside the encrypted control stream
  after the TLS handshake, never in a URL. Use `--token` for anything
  reachable from the internet.
- **Pinning, not PKI**: the self-signed cert is pinned by SHA-256 hash.
  Anyone who can read `wtws-cert.pem`'s hash from your server log can connect
  — treat the hash like a (weak) shared secret, and the key file like gold.
- **`--deny-private`** blocks loopback/private/link-local/reserved targets
  (SSRF protection); turn it on for public relays.
- UDP is blocked on some school/work networks — WebTransport needs UDP/QUIC
  both ways. That is a known, accepted limitation of WTWS v1.

## Platform notes

- Node ≥ 18. `npm install` fetches a prebuilt addon
  (`@webtransport-bun/webtransport`): Windows x64, macOS arm64/x64, Linux x64.
- Linux builds need **glibc ≥ 2.38** (Ubuntu 24.04+, Debian 13+). On older
  Linux the addon fails to load with a clear message — use the Go backend
  (`wtws/*.go`, Go ≥ 1.23, pure Go over quic-go) instead; it speaks the
  identical wire protocol (`cd wtws && go run ./cmd/wtwsd`).
- Browsers need a secure context and WebTransport support (Chrome/Edge,
  Firefox, Safari 26.4+). With a real domain cert you can skip hash pinning.

## pulsar-wisp (alternative transport)

`pulsar-wisp/` is the same embeddable-relay idea with Pulsar's connecting
(trust-free direct WebRTC to a bare IP:port, crafted SDP, pinned DTLS
fingerprint — no signaling, no domain) carrying **WISP v1** framing instead
of WTWS/1. Use it when you want WISP semantics/ecosystem compatibility or
can't run the prebuilt WebTransport addon; WTWS remains the primary protocol.

```bash
npm run start:pulsar-wisp   # relay on UDP 4393 + demo page on :8081
npm run test:pulsar-wisp
```

See [`pulsar-wisp/README.md`](pulsar-wisp/README.md) for the architecture
and an honest WTWS/Pulsar/WISP/pulsar-wisp comparison.

## nanoweb over pulsar-wisp

`nanoweb-pulsarwisp/` runs the same nanoweb client/helper stack over
pulsar-wisp instead of WTWS (`npm run start:nanoweb-pulsarwisp`).

## Benchmark

`bench/` races the two nanoweb architectures (WTWS vs pulsar-wisp) against
simulated youtube/yewtu.be/bing/chatgpt/discord/now.gg archetypes over three
improvement generations: support coverage, graph-load speed, and bulk
transfer. Findings in [`bench/RESULTS.md`](bench/RESULTS.md) — including a
>4 MiB pulsar-wisp download deadlock found and fixed along the way.

## Tests

```bash
npm test   # mock-transport unit tests for the session handler (no native addon needed)
```

## Status

v0.1.0 — JS implementation first (zero compilers for users). Go/Rust faster
backends come later; the protocol and client files are shared. Everything
beyond core WTWS (WSS fallback, WebRTC, browsing modules…) is intentionally
**not** included — WTWS does one thing: streams + datagrams, well.

## License

MIT
