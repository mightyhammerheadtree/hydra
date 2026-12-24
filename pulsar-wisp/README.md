# pulsar-wisp

**Pulsar's unblockable connecting + WISP's embeddable protocol.**
The browser opens a direct WebRTC session to a bare `IP:port` (Pulsar-style:
crafted SDP answer, fixed ICE credentials, pinned DTLS fingerprint — no
signaling server, no DNS, no domain for filters to match), and inside that
session speaks **WISP v1** — the same framing every WISP client already
understands, just carried over an ordered DataChannel instead of a websocket.

## Run it

```bash
npm install   # repo root, once (adds werift)
npm run start:pulsar-wisp
```

Prints an endpoint like `203.0.113.7:4393` and a fingerprint. Open the demo
page (`http://127.0.0.1:8081/` by default — pre-filled), hit **Connect**, then
try the TCP/UDP tests. To use it remotely: run this on a VPS, give clients the
public `IP:port` + fingerprint, and make sure UDP `<port>` is reachable.
Options: `--port 4393`, `--host <candidate-ip>` (the IP clients should dial;
auto-detected otherwise), `--demo-port 8081`, `--deny-private`,
`--key-file`, `--cert-file` (defaults reuse WTWS's `wtws-key.pem` /
`wtws-cert.pem`, so one identity can serve both servers).

## Embed it

```js
import { connect } from './wisp.js';

const session = await connect('203.0.113.7:4393', { fingerprint: 'AA:BB:…' });

// Raw WISP streams
const tcp = session.openTCP('127.0.0.1', 8080);
tcp.onData = (bytes) => console.log(bytes);
await tcp.send('GET / HTTP/1.0\r\n\r\n');

// WebSocket-flavored socket (send / onmessage / onopen / onclose)
const sock = session.socket('example.com', 80);
sock.onmessage = (e) => console.log(new Uint8Array(e.data));
sock.send('hello');

// UDP associations (WISP CONNECT streamType=UDP)
const udp = session.openUDP('127.0.0.1', 9999);
udp.onData = (bytes) => console.log('got', bytes);
await udp.send('ping');
```

`client/wisp.js` is the whole browser client (codec + session), no deps.

## How it works

1. **Connecting (Pulsar):** browser creates its own offer, then sets a crafted
   *answer* SDP (fixed server ufrag/pwd, server DTLS fingerprint,
   `a=setup:active`, server `IP:port` in the m-line) and trickles one host
   candidate. No signaling channel exists. The server answers STUN binding
   requests manually with the fixed credentials, then runs DTLS (client role,
   per-install cert from `wtws/cert.mjs`) and SCTP on manual werift transports.
2. **Framing (WISP v1):** one negotiated ordered DataChannel (`id 0`, label
   `wisp`) carries WISP packets: `[type u8][streamID u32 LE][payload]`.
   Server sends the stream-0 `CONTINUE` version handshake (initial buffer =
   32 packets) on channel open. `CONNECT` payload =
   `[streamType u8 (1 TCP / 2 UDP)][port u16 LE][hostname]`; packet-count
   `CONTINUE` flow control per TCP stream; `CLOSE` reasons per spec
   (`0x44` refused, `0x42` unreachable, `0x48` blocked by policy, …).
3. **Relay:** server dials the requested TCP/UDP target, shuttles bytes,
   honors `--deny-private` (SSRF guard, CLOSE `0x48`), chunks to 16 KiB
   frames, and pauses socket reads under DataChannel backpressure.

## vs. the alternatives

| | pulsar-wisp | WTWS (core) | Pulsar | WISP over ws(s) |
|---|---|---|---|---|
| Domain in the connection | **none (IP:port)** | none (IP + pinned cert) | none (IP:port) | **yes — blockable** |
| Signaling server | none | none | none (direct mode) | n/a (ws URL) |
| Browser API | WebRTC DataChannel | WebTransport | WebRTC DataChannel | WebSocket |
| Embeddable as | one ESM file | one ESM file | small client lib | `new WebSocket(url)` |
| Server stack | Node + werift (pinned, see below) | Node + prebuilt addon | Deno + werift / native | any ws server |
| UDP/TCP | both | both | TCP (+DTLS-wrapped inner traffic) | both |
| Server identity | per-install cert, fingerprint pinned | per-install cert, hash pinned | fixed public key/cert (no auth) | domain TLS |

pulsar-wisp's edge over Pulsar: real WISP semantics (multiplexed streams,
flow control, UDP), per-deployment server identity instead of a published
fixed private key. Its edge over WTWS: runs anywhere Node+UDP runs (no
native addon/glibc floor), and the page can be served from plain `http://`
origins since `RTCPeerConnection` isn't secure-context-gated the way
WebTransport is. WTWS keeps the stronger protocol (native QUIC streams +
datagrams, no SCTP/ICE machinery) — pulsar-wisp is the maximally-compatible
armored sibling, not a replacement.

## Security notes

- **Anyone who knows `IP:port` + fingerprint can tunnel** — that's the
  capability model (same as Pulsar). The fingerprint is printed at boot;
  treat the endpoint triple like a password. Use a VPS you control, keep
  `wtws-key.pem` private, and prefer `--deny-private` for public relays.
- The server blind-accepts the client's ephemeral DTLS cert (that's the
  Pulsar trick — client auth *is* fingerprint knowledge). Payloads that
  need confidentiality get it from inner TLS (e.g. browsing https sites)
  or the DTLS session itself.
- Open relay by design: don't expose it where you wouldn't run a proxy.

## Known limitations

- **werift is pinned to 0.22.9** (exact, via `--save-exact`): the manual
  transport wiring this design needs (stub ICE transport, blind client-cert
  accept) broke in werift ≥0.29, which routes DTLS through its real ICE
  Connection and enforces SDP fingerprint verification on both roles.
  `PeerTransport.feed()` already fires the newer event shape as
  forward-compat insurance, but unpinning requires reworking the DTLS
  feeding path. Pulsar pins the same version for the same reason.
- **Bulk throughput is werift-bound on the server side.** Downloads are
  credit-gated (client CONTINUE windows) and paced on DataChannel
  `bufferedAmount` — without pacing, bursty feeds fragment into thousands of
  1200B UDP datagrams, overflow socket buffers, and collapse werift's SCTP
  cwnd (~0.3 MiB/s measured in `bench/`). With pacing, a 20 MiB loopback
  transfer runs ~10 MiB/s in the bench (browser-native SCTP clients do far
  better; the bottleneck is the Node DTLS/SCTP stack, not WISP).
- The advertised candidate IP must be reachable by the browser (public VPS
  IP, LAN IP, or `127.0.0.1` for local testing). No STUN/TURN/NAT traversal
  beyond that — same constraint as Pulsar direct mode.
- Browser side is tested against the same crafted-SDP flow Pulsar ships;
  the in-repo integration test uses werift transports as the browser
  stand-in (this sandbox has no interface for ICE gathering).
- No auth/token dimension in WISP v1 (that's v2 territory); fingerprint
  knowledge is the gate. No BareMux transport wrapper yet — `session.socket()`
  is the WebSocket-shaped embed surface.

## Tests

```bash
npm run test:pulsar-wisp
```

WISP codec units, crafted-SDP shape, and a full loopback integration
(manual STUN → DTLS → SCTP → WISP TCP echo, HTTP GET, UDP echo, 300 KB
flow-controlled transfer, refused-dial `CLOSE 0x44`).
