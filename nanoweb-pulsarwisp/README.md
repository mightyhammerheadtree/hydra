# nanoweb-pulsarwisp

The [nanoweb](../nanoweb/) browser (service-worker proxy with a loopback
fetch helper) carried over [pulsar-wisp](../pulsar-wisp/) — WISP v1 over
Pulsar-style direct WebRTC — instead of WTWS/WebTransport. Same helper,
same `/p/<b64url>` routing, same streaming/forwarding behavior; only the
tunnel carrier differs: clients connect to a raw `ip:port` endpoint with a
pinned DTLS fingerprint (no domain, no DNS, no signaling), which also works
in browsers/environments where WebTransport is unavailable.

## Run it

```sh
npm install
npm run start:nanoweb-pulsarwisp
# [--port 4393] [--host <candidate-ip>] [--static-port 8082] [--app-port 18081]
```

Then open `http://127.0.0.1:8082/`, type a URL, and press Go. The server
prints the endpoint + fingerprint to use (pre-filled into the page when the
static server injects them). Browser caveats match pulsar-wisp: the
endpoint IP must be reachable by the browser (public VPS IP, LAN IP, or
loopback for local testing).

Throughput note: bulk transfers are bounded by the Node werift SCTP/DTLS
stack on the server side (see `bench/RESULTS.md`); page loads, streaming,
Range/POST/cookie forwarding all behave identically to the WTWS variant.
