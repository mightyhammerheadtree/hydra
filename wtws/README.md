# wtws — Go module

WTWS/1 tunnel server over **native WebTransport** (QUIC), byte-compatible
with the JavaScript reference implementation in this repository
(`../wtws/server.mjs`, `../wtws/session.mjs`, `../wtws/client/wtws.js`):
a browser client built for one works against the other unchanged.

```sh
go get github.com/mightyhammerheadtree/wtws/wtws@latest
```

Requires Go ≥ 1.23 (the module builds on `quic-go` v0.53 /
`webtransport-go` v0.9).

## Embed it (three lines)

```go
srv, err := wtws.NewServer(wtws.Config{
    Addr:  ":4433",                    // UDP/WebTransport listen address
    Token: os.Getenv("WTWS_TOKEN"),    // shared secret (empty = open)
})
if err != nil { log.Fatal(err) }
log.Fatal(srv.ListenAndServe())
```

That's a complete tunnel: browsers pin `srv.CertHashB64()` via
`serverCertificateHashes` and speak WTWS/1 — TCP streams, UDP datagram
associations, no signaling, no WebSocket hop.

## A WebSocket-shaped API over WebTransport

For application-level messaging (not just tunneling), every accepted
stream is a `wtws.StreamConn`: a `net.Conn` you can hand to any existing
protocol stack (`http2` over `h2c` semantics, your own framing, …), plus
an optional length-prefixed message framing:

```go
// server side, in Config.OnSession (runs before the HELLO/token check):
conn, err := wtws.AcceptStreamConn(ctx, sess)
go func() {
    for {
        msg, err := conn.RecvMessage()   // [u32 BE len][payload]
        if err != nil { return }
        _ = conn.SendMessage(append([]byte("echo: "), msg...))
    }
}()
```

`SendMessage`/`RecvMessage` cap frames at 16 MiB; the raw `net.Conn`
methods are there when you want your own framing.

## Configuration (`wtws.Config`)

| Field | Meaning |
|---|---|
| `Addr` | UDP listen address for `ListenAndServe` (e.g. `:4433`) |
| `TLSConfig` | Your TLS config (supplied cert hash is derived for pinning). Wins over the file/ephemeral options below |
| `KeyFile` / `CertFile` | Persisted self-signed pair (created on first run, `0600` key). The cert file is reused while it matches the key (≥2 days validity left) — that reuse is what keeps the pin stable, since ECDSA signing is randomized. PEM PKCS#8/SEC1 or a raw 32-byte seed file both accepted for the key |
| `Token` | Requires clients to present this token in HELLO (constant-time compare). Empty = open |
| `DenyPrivate` | Reject CONNECT/ASSOCIATE to private/loopback/link-local destinations (SSRF guard) |
| `DialTimeout` | Per-dial timeout (default 30s) |
| `DialTCP` / `DialUDP` | Override dialing (custom resolvers, proxies, tests) |
| `OnSession` | `func(ctx, *webtransport.Session) bool` — return true to own a session yourself (runs **before** HELLO/token auth) |
| `CheckOrigin` | Browser Origin gate (default: allow all — the tunnel use-case is cross-origin by design) |
| `FallbackHandler` | Handler for non-WebTransport requests (`/wtws.js`, `/healthz`, …) |
| `Logger` | `*log.Logger` (default: discard) |

Certificate pinning: `CertHashB64()` returns base64(SHA-256(DER cert)),
unpadded — the value browsers expect in `serverCertificateHashes`.
With `KeyFile` + `CertFile` set the pin is stable across restarts
(the cert file is reused while fresh — never rotate a pinned cert
silently). With no TLS material at all, an ephemeral self-signed cert
is generated per process — fine for local dev, useless for pinned
production clients; supply `KeyFile`+`CertFile` or `TLSConfig` there.

`ServePacketConn(conn net.PacketConn)` serves over your own UDP socket
(tests, socket activation). `Handler()` mounts the WTWS upgrade handler
into an existing `http3.Server` you manage yourself.

## Standalone binary

```sh
go build -o wtwsd ./cmd/wtwsd
./wtwsd --addr :4433 --token \"$WTWS_TOKEN\" --deny-private \
        --key-file ./wtws-key.pem --cert-out ./wtws-cert.pem \
        --demo-addr :8080   # serves the browser demo (demo.html + wtws.js)
```

Flags map 1:1 onto `Config`. Clean `SIGINT`/`SIGTERM` shutdown.

## Protocol

WTWS/1, one WebTransport session per client: first bidi stream =
control (HELLO auth, then UDP `ASSOCIATE`/`RELEASE`), every later bidi
stream = one TCP connection (`CONNECT` header, 1-byte status, raw
relay with FIN half-close), UDP payloads ride QUIC datagrams tagged
with an association id. Full framing spec: `protocol.go` header
comment. Tests: `go test ./...` (loopback WebTransport session,
half-close relay, bad-token, deny-private, stable cert pin).
