# WTWS — TCP + UDP tunnel over WebTransport

WTWS tunnels TCP connections and UDP datagrams through **one**
[WebTransport](https://developer.mozilla.org/en-US/docs/Web/API/WebTransport)
(QUIC) session. The browser client is a single file (`wtws/client/wtws.js`);
the server is small TypeScript on top of the battle-proven native
`@webtransport-bun/webtransport` addon — no compiler toolchain needed.

## Quickstart

```sh
npm install
npm start            # node wtws/server.ts
```

Open the printed URL (default `http://127.0.0.1:4433/`). That's it:
the demo page fetches the cert pin automatically ([`/wtws-hash.txt`](#options)),
so there is nothing to copy-paste or configure. First run creates
`wtws-key.pem` / `wtws-cert.pem` next to where you ran it — keep the key
private; the pin stays stable across restarts.

## Browser client

```html
<script type="module">
  import { connect } from './wtws.js';

  const conn = await connect({ url: 'https://your-server:4433/wtws' });
  const tcp = await conn.openTCP('127.0.0.1', 8080);   // TCP through the tunnel
  const udp = await conn.associateUDP('127.0.0.1', 9999); // UDP through the tunnel
  udp.onMessage = (bytes) => console.log('udp reply', bytes);
</script>
```

- `connect({ url })` is all you need when the page is served by the WTWS
  server itself (same origin): the cert pin is auto-fetched. From another
  origin, pass it explicitly: `connect({ url, certHashB64 })` — the value
  is printed at server startup and served at `/wtws-hash.txt`.
- Options: `token` (shared secret, if the server requires one).
- Prefer a WebSocket-shaped API? `conn.socket(host, port)` gives you
  `send()` / `onmessage` / `onopen` / `onclose` over a tunneled TCP stream.

## Server options

```
node wtws/server.ts [--host 0.0.0.0] [--port 4433] [--token SECRET]
                    [--deny-private] [--no-demo]
                    [--key-file wtws-key.pem] [--cert-file wtws-cert.pem]
```

Everything has a working default; the demo page shares the tunnel's port
number (TCP for the page, UDP for the tunnel — no conflict). Useful
endpoints on the demo port: `/` (demo), `/wtws.js` (client),
`/wtws-hash.txt` (cert pin). Env vars: `WTWS_TOKEN`, `WTWS_DENY_PRIVATE=1`.

Test the demo's UDP path with a local echo server: `npm run udp-echo`.

## Embedding in your own app

```ts
import { loadOrCreateCert } from './wtws/cert.ts';
import { startWtServer, startDemoHttp } from './wtws/server.ts';

const cert = loadOrCreateCert({ keyFile: 'wtws-key.pem', certFile: 'wtws-cert.pem' });
const tunnel = await startWtServer({ host: '0.0.0.0', port: 4433, token: '…', cert });
const demo = await startDemoHttp({ host: '0.0.0.0', port: 4433, hashB64: cert.hashB64, wtPort: 4433 });
// shutdown: await tunnel.close(); demo.close();
```

For custom transports, `handleWtSession(session, config)` in
`wtws/session.ts` speaks WTWS/1 over any session-shaped object.

## How it works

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
datagrams as `[assocId][payload]`. Stream closes are half-close aware
(FIN propagates in both directions independently).

## Security notes

- **Auth is in-band**: the token travels inside the encrypted control
  stream after the TLS handshake, never in a URL. Set `--token` for
  anything reachable from the internet.
- **Pinning, not PKI**: the self-signed cert is pinned by SHA-256 hash.
  Anyone who can read the hash can connect — treat it like a weak shared
  secret, and the key file like gold. With a real domain cert, clients
  skip pinning entirely.
- **`--deny-private`** refuses loopback/private/link-local destinations
  (SSRF guard); turn it on for public relays.
- UDP is blocked on some school/work networks — WebTransport needs
  UDP/QUIC both ways. Known, accepted limitation of WTWS v1.

## Performance

The QUIC transport itself is the native addon (the same stack production
WebTransport servers run on); the TypeScript layer only moves buffers —
the relay path passes chunks through with no copying, so bulk throughput
is bounded by the native transport (hundreds of MiB/s on loopback), not
by the glue code.

## Requirements

- **Node ≥ 22.18** — runs the TypeScript directly, no build step
  (`npm run typecheck` checks types without emitting).
- Linux x64 prebuilt addon needs **glibc ≥ 2.38** (Ubuntu 24.04+,
  Debian 13+); Windows and macOS are unaffected.
- Browsers with WebTransport (Chrome/Edge, Firefox, Safari 26.4+) in a
  secure context (https or localhost).

## Layout

```
wtws/server.ts    flags, demo HTTP, tunnel server        ← npm start
wtws/session.ts   WTWS/1 protocol handler (the core)
wtws/cert.ts      self-signed cert + pin hash (zero dependencies)
wtws/client/      wtws.js (copy this file) + demo.html
wtws/test/        protocol tests — npm test, no addon needed
wtws/udp-echo.ts  tiny UDP echo server for the demo
```
