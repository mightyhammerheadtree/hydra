# Transport bake-off: WTWS (Go) vs Pulsar Direct vs finalwisp (WISP/Rust)

Generated 2026-12-24T11:37:35.091Z in the sandbox (2-core x86_64, loopback).
Modes mirror finalwisp's own bench vocabulary (upload/download/echo MiB/s, rr)
at smaller scale (20 MiB bulk, median of 3; 10x5 MiB concurrency).

## Live results (this sandbox, loopback, median of 3)

| metric | wtws (Go server) | pulsar-direct (node port) |
|---|---:|---:|
| handshake ms (median x5) | 3 | 123.2 |
| download MiB/s (20 MiB, 1 stream) | 217.5 | 12.1 |
| upload MiB/s (20 MiB, 1 stream) | 209.7 | 12.9 |
| echo MiB/s each way (20 MiB, 1 stream) | 139.3 | 6.6 |
| rr median ms (1 KiB, 200 reqs) | 0.244 | 0.136 |
| rr req/s | 4098 | 7362 |
| concurrency MiB/s (10 streams x 5 MiB) | 221.3 | 3.5 |


## finalwisp (published, not re-run here)

finalwisp is a Rust WISP-over-WebSocket server. Its prebuilt binary could not
be fetched in this sandbox (GitHub release-asset hosts are blocked) and there
is no Rust toolchain, so it is cited from its own benchmark suite
(github.com/theogbob/finalwisp, docs/benchmarks.md — "Historical 5-Server
Showdown v1.3.1" table and v2.0.0 paired results):

| finalwisp published | 2-core VPS loopback | 80-thread host |
|---|---:|---:|
| upload, 1 stream | 1,706 MiB/s | 2,230 MiB/s |
| upload, 10 conns x 2 streams (80-thread: 10x10) | 1,802 MiB/s | 4,800 MiB/s |
| download, 10x2 streams (80-thread: 10x10) | 2,233 MiB/s* | 5,965 MiB/s |
| echo, 1 stream (each way) | 938 MiB/s | 1,345 MiB/s |
| echo, 10x2 streams (80-thread: 10x10) (each way) | 1,039 MiB/s | 2,492 MiB/s |
| RSS after case, largest (median) | 4.5 MiB | 25.2 MiB |

\* 2-core download was under TCP memory pressure in 1 of 3 runs (3.8 GB VPS).
For scale: the other servers in that shootout used 77 MiB–2.3 GiB RSS after
the largest case where finalwisp used 4.5 MiB (2-core) / 25.2 MiB (80-thread).

Their methodology (wbench load generator, loopback, MiB/s each way for echo)
is the same vocabulary used above; hardware differs (EPYC VPS vs this sandbox),
so treat finalwisp's column as "expected class on comparable hardware", not a
same-machine measurement. A same-machine finalwisp run only needs its binary
plus a WISP-over-WebSocket client — see bench/transport-targets.mjs modes.

## Reading the three

- **wtws (Go)** — WebTransport/QUIC native: one session, TCP streams + UDP
  datagrams, browser client needs no WebSocket and no signaling. Server is
  embeddable Go (wtws.NewServer) and byte-compatible with the JS reference.
- **pulsar-direct** — WebRTC DataChannels per socket (destination in the
  channel label), fixed identity, no signaling either; upstream restricts
  it to HTTPS-to-443 policy-wise. Throughput here is bounded by the Node
  werift SCTP/DTLS stack (the sandbox has no browser-native SCTP);
  Gen3 in bench/RESULTS.md tells the same story for pulsar-wisp.
- **finalwisp** — the mature choice when a WebSocket WISP server is what you
  need: off-the-shelf clients (epoxy/bare-mux), extreme throughput headroom,
  but it is a WebSocket hop (TLS via wss for browsers) where wtws/pulsar are
  native to their transports.

