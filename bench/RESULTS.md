# nanoweb architecture bake-off

## Generation 1 — baseline (as-shipped) (2026-12-24T10:33:53.719Z)

Environment: loopback only; simulated site anatomies (no external net in sandbox);
WTWS leg = real session handler over mock transports (native addon unavailable: glibc);
pulsar-wisp leg = live werift SCTP. Compare relatively, not absolutely.

### Support scorecard (coverage of tunnel-routable references, %)

| archetype | wtws helper % | pulsar-wisp helper % | nav | img+srcset | css (link+inline+ext) | script | video | form | xhr/sse (SW) | ws |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| youtube.com (sim) | 64.7 | 64.7 | 2/2 | 1/1 2/3 | 1/1 1/1 0/2 | 1/1 | 1/1 1/1 | 1/1 | xhr 0/1 sse 0/1 | 0/1 |
| yewtu.be (sim invidious) | 70 | 70 | 2/2 | 1/1 1/2 | 1/1 — 0/1 | — | 1/1 — | 1/1 | xhr 0/1 sse — | — |
| bing.com (sim) | 77.8 | 77.8 | 2/2 | 1/1 — | 1/1 1/1 0/1 | 1/1 | — — | 1/1 | xhr 0/1 sse — | — |
| chatgpt.com (sim) | 40 | 40 | — | — — | 1/1 — — | 1/1 | — — | — | xhr 0/1 sse 0/1 | 0/1 |
| discord.com (sim) | 50 | 50 | 1/1 | — — | 1/1 — 0/1 | 1/1 | — — | — | xhr 0/1 sse — | 0/1 |
| now.gg (sim cloud gaming) | 50 | 50 | — | — — | — — — | 1/1 | 1/1 — | — | xhr 0/1 sse — | 0/1 |
| example.com (sim minimal) | 100 | 100 | — | — — | 1/1 — — | — | — — | — | xhr — sse — | — |
| wikipedia.org (sim wiki) | 70 | 70 | 2/2 | 1/1 1/2 | 1/1 — 0/1 | 1/1 | — — | 1/1 | xhr 0/1 sse — | — |
| **average** | **65.3** | **65.3** | | | | | | | | |

### Simulated page graph load via helper tunnel (median of 5, ms)

| archetype | nanoweb-wtws | nanoweb-pulsarwisp |
|---|---:|---:|
| youtube.com (sim) | 31 | 26 |
| yewtu.be (sim invidious) | 16 | 11 |
| bing.com (sim) | 24 | 15 |
| chatgpt.com (sim) | 14 | 8 |
| discord.com (sim) | 15 | 8 |
| now.gg (sim cloud gaming) | 9 | 6 |
| example.com (sim minimal) | 10 | 7 |
| wikipedia.org (sim wiki) | 20 | 12 |

### Transfer speed — 20 MiB file (loopback)

| path | MiB/s | total ms |
|---|---:|---:|
| helper-only (shared fetch+buffer) | 233.8 | 86 |
| nanoweb-wtws end-to-end (mock QUIC leg) | 175.9 | 114 |
| nanoweb-pulsarwisp end-to-end (helper) | 0.1 | 60007 |
| pulsar-wisp direct stream (no helper) | 0.1 | 60006 |

### Functional capabilities (via tunnel to helper)

| capability | nanoweb-wtws | nanoweb-pulsarwisp |
|---|:-:|:-:|
| Range (media seek) | fail (200, 5242880B) | fail (200, 4194126B) |
| POST forwarding | fail ({"echo":"","ct":""}) | fail ({"echo":"","ct":""}) |
| Cookie session | fail (no set-cookie forwarded) | fail (no set-cookie forwarded) |

### Streaming/TTFB — slow-drip 200 KiB over ~2 s

- helper TTFB: wtws-helper 2011 ms, pulsarwisp-helper 2011 ms (total 2011 / 2011 ms)
- tunnel TTFB (slow-drip first byte): nanoweb-wtws 2005 ms, nanoweb-pulsarwisp 2017 ms

(results appended live to bench/RESULTS.md)
## Generation 2 — streaming + forwarding + decideRoute + pw credit fix (2026-12-24T10:37:47.288Z)

Environment: loopback only; simulated site anatomies (no external net in sandbox);
WTWS leg = real session handler over mock transports (native addon unavailable: glibc);
pulsar-wisp leg = live werift SCTP. Compare relatively, not absolutely.

### Support scorecard (coverage of tunnel-routable references, %)

| archetype | wtws helper % | pulsar-wisp helper % | nav | img+srcset | css (link+inline+ext) | script | video | form | xhr/sse (SW) | ws |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| youtube.com (sim) | 94.1 | 94.1 | 2/2 | 1/1 3/3 | 1/1 1/1 2/2 | 1/1 | 1/1 1/1 | 1/1 | xhr 1/1 sse 1/1 | 0/1 |
| yewtu.be (sim invidious) | 100 | 100 | 2/2 | 1/1 2/2 | 1/1 — 1/1 | — | 1/1 — | 1/1 | xhr 1/1 sse — | — |
| bing.com (sim) | 100 | 100 | 2/2 | 1/1 — | 1/1 1/1 1/1 | 1/1 | — — | 1/1 | xhr 1/1 sse — | — |
| chatgpt.com (sim) | 80 | 80 | — | — — | 1/1 — — | 1/1 | — — | — | xhr 1/1 sse 1/1 | 0/1 |
| discord.com (sim) | 83.3 | 83.3 | 1/1 | — — | 1/1 — 1/1 | 1/1 | — — | — | xhr 1/1 sse — | 0/1 |
| now.gg (sim cloud gaming) | 75 | 75 | — | — — | — — — | 1/1 | 1/1 — | — | xhr 1/1 sse — | 0/1 |
| example.com (sim minimal) | 100 | 100 | — | — — | 1/1 — — | — | — — | — | xhr — sse — | — |
| wikipedia.org (sim wiki) | 100 | 100 | 2/2 | 1/1 2/2 | 1/1 — 1/1 | 1/1 | — — | 1/1 | xhr 1/1 sse — | — |
| **average** | **91.6** | **91.6** | | | | | | | | |

### Simulated page graph load via helper tunnel (median of 5, ms)

| archetype | nanoweb-wtws | nanoweb-pulsarwisp |
|---|---:|---:|
| youtube.com (sim) | 35 | 28 |
| yewtu.be (sim invidious) | 20 | 14 |
| bing.com (sim) | 27 | 19 |
| chatgpt.com (sim) | 15 | 9 |
| discord.com (sim) | 15 | 9 |
| now.gg (sim cloud gaming) | 10 | 7 |
| example.com (sim minimal) | 10 | 7 |
| wikipedia.org (sim wiki) | 26 | 18 |

### Transfer speed — 20 MiB file (loopback)

| path | MiB/s | total ms |
|---|---:|---:|
| helper-only (shared fetch+buffer) | 189.6 | 106 |
| nanoweb-wtws end-to-end (mock QUIC leg) | 210 | 95 |
| nanoweb-pulsarwisp end-to-end (helper) | 0.3 | 47082 |
| pulsar-wisp direct stream (no helper) | 0.3 | 40879 |

### Functional capabilities (via tunnel to helper)

| capability | nanoweb-wtws | nanoweb-pulsarwisp |
|---|:-:|:-:|
| Range (media seek) | pass | pass |
| POST forwarding | pass | pass |
| Cookie session | pass | pass |

### Streaming/TTFB — slow-drip 200 KiB over ~2 s

- helper TTFB: wtws-helper 3 ms, pulsarwisp-helper 2 ms (total 2010 / 2007 ms)
- tunnel TTFB (slow-drip first byte): nanoweb-wtws 3 ms, nanoweb-pulsarwisp 4 ms

(results appended live to bench/RESULTS.md)
## Generation 3 — pw SCTP pacing + WTWS parallel dial (2026-12-24T10:41:18.255Z)

Environment: loopback only; simulated site anatomies (no external net in sandbox);
WTWS leg = real session handler over mock transports (native addon unavailable: glibc);
pulsar-wisp leg = live werift SCTP. Compare relatively, not absolutely.

### Support scorecard (coverage of tunnel-routable references, %)

| archetype | wtws helper % | pulsar-wisp helper % | nav | img+srcset | css (link+inline+ext) | script | video | form | xhr/sse (SW) | ws |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| youtube.com (sim) | 94.1 | 94.1 | 2/2 | 1/1 3/3 | 1/1 1/1 2/2 | 1/1 | 1/1 1/1 | 1/1 | xhr 1/1 sse 1/1 | 0/1 |
| yewtu.be (sim invidious) | 100 | 100 | 2/2 | 1/1 2/2 | 1/1 — 1/1 | — | 1/1 — | 1/1 | xhr 1/1 sse — | — |
| bing.com (sim) | 100 | 100 | 2/2 | 1/1 — | 1/1 1/1 1/1 | 1/1 | — — | 1/1 | xhr 1/1 sse — | — |
| chatgpt.com (sim) | 80 | 80 | — | — — | 1/1 — — | 1/1 | — — | — | xhr 1/1 sse 1/1 | 0/1 |
| discord.com (sim) | 83.3 | 83.3 | 1/1 | — — | 1/1 — 1/1 | 1/1 | — — | — | xhr 1/1 sse — | 0/1 |
| now.gg (sim cloud gaming) | 75 | 75 | — | — — | — — — | 1/1 | 1/1 — | — | xhr 1/1 sse — | 0/1 |
| example.com (sim minimal) | 100 | 100 | — | — — | 1/1 — — | — | — — | — | xhr — sse — | — |
| wikipedia.org (sim wiki) | 100 | 100 | 2/2 | 1/1 2/2 | 1/1 — 1/1 | 1/1 | — — | 1/1 | xhr 1/1 sse — | — |
| **average** | **91.6** | **91.6** | | | | | | | | |

### Simulated page graph load via helper tunnel (median of 5, ms)

| archetype | nanoweb-wtws | nanoweb-pulsarwisp |
|---|---:|---:|
| youtube.com (sim) | 40 | 41 |
| yewtu.be (sim invidious) | 21 | 14 |
| bing.com (sim) | 24 | 17 |
| chatgpt.com (sim) | 15 | 13 |
| discord.com (sim) | 15 | 8 |
| now.gg (sim cloud gaming) | 10 | 6 |
| example.com (sim minimal) | 10 | 6 |
| wikipedia.org (sim wiki) | 27 | 18 |

### Transfer speed — 20 MiB file (loopback)

| path | MiB/s | total ms |
|---|---:|---:|
| helper-only (shared fetch+buffer) | 348.6 | 57 |
| nanoweb-wtws end-to-end (mock QUIC leg) | 210.7 | 95 |
| nanoweb-pulsarwisp end-to-end (helper) | 6.7 | 2998 |
| pulsar-wisp direct stream (no helper) | 10.8 | 1846 |

### Functional capabilities (via tunnel to helper)

| capability | nanoweb-wtws | nanoweb-pulsarwisp |
|---|:-:|:-:|
| Range (media seek) | pass | pass |
| POST forwarding | pass | pass |
| Cookie session | pass | pass |

### Streaming/TTFB — slow-drip 200 KiB over ~2 s

- helper TTFB: wtws-helper 4 ms, pulsarwisp-helper 2 ms (total 2010 / 2010 ms)
- tunnel TTFB (slow-drip first byte): nanoweb-wtws 3 ms, nanoweb-pulsarwisp 4 ms

(results appended live to bench/RESULTS.md)

---

## Cross-generation summary

Methodology/caveats (apply to every generation above):
- No outbound internet in the sandbox: the named sites are faithful local
  archetypes (`bench/targets.mjs`) with the same reference anatomy (nav,
  img/srcset, CSS link/inline/external, scripts, video poster/src, forms,
  XHR/fetch, SSE, WebSocket). Coverage = can the architecture route that
  reference through the tunnel?
- WTWS leg = real `wtws/session.mjs` handler over in-memory mock transports
  (the native QUIC addon needs a newer glibc than the sandbox has); the
  pulsar-wisp leg is live werift 0.22.9 SCTP. Graph-load medians are
  loopback-scale (single-digit to tens of ms) and noise-dominated — read
  them as "same class", not precise rankings. Bulk transfer is the
  discriminating metric.
- Both architectures share the nanoweb layer (helper, SW, codec), so
  support percentages track together; they diverge on transport behavior.

| metric | Gen 1 (baseline) | Gen 2 | Gen 3 |
|---|---|---|---|
| support coverage (avg, both) | 65.3% | 91.6% | 91.6% |
| XHR/fetch + SSE routed | 0% | 100% of refs | 100% |
| srcset / external CSS | fail | pass | pass |
| Range / POST / cookies | fail (both) | pass (both) | pass (both) |
| streaming TTFB (helper+tunnel) | ~2010 ms | 2–4 ms | 2–4 ms |
| 20 MiB transfer, nanoweb-wtws e2e | 175.9 MiB/s | 210 MiB/s | 210.7 MiB/s |
| 20 MiB transfer, nanoweb-pulsarwisp e2e | **FAIL (deadlock >4 MiB)** | 0.3 MiB/s | **6.7 MiB/s** |
| 20 MiB transfer, pulsar-wisp direct | **FAIL (deadlock >4 MiB)** | 0.3 MiB/s | **10.8 MiB/s** |
| helper-only ceiling | 233.8 MiB/s | 189.6 MiB/s | 348.6 MiB/s |

Per-archetype Gen 3 support: youtube 94.1%*, yewtu.be 100%, bing 100%,
chatgpt 80%, discord 83.3%, now.gg 75%, example 100%, wikipedia 100%
(*youtube's only miss is its WebSocket ref). The remaining misses are
WebSocket references on youtube/chatgpt/discord/now.gg — service workers
cannot intercept WebSocket in either architecture; that needs an in-page
shim, which is future work, not a transport difference.

What changed per generation:
- **Gen 1 → 2 (shared nanoweb layer + pulsar-wisp flow control):** helper
  forwards method/Range/Cookie/body and streams passthrough bodies (identity
  encoding); CSS `url()`/`@import` and `srcset` rewriting; `NWCodec.decideRoute`
  in both service workers (proxied-page fetch/XHR/EventSource now tunnel);
  SWs stream responses via incremental header parse + dechunking; pulsar-wisp
  client grants per-stream CONTINUE and the server gates downloads on those
  credits (fixing the >4 MiB deadlock — the Gen 1 pause had a no-op drain
  handler and never resumed).
- **Gen 2 → 3 (transport tuning):** pulsar-wisp server paces its SCTP feed on
  `bufferedAmount` (burst smoothing prevents werift cwnd collapse from
  socket-buffer-overflow timeouts: 0.3 → 10.8 MiB/s direct) and defers stream
  CLOSE until the paced queue drains (Gen 2 pacing initially truncated the
  tail — caught by probe, fixed before the Gen 3 run); WTWS dials all
  resolved IPs in parallel (happy-eyeballs race; bench-neutral on loopback,
  removes full-timeout stalls when the first address is dead). Window/chunk
  variants probed: larger windows/bursts (64/128 packets, 512KB–1MiB pacing)
  were slower (2.2s/3.0s vs 1.9s per 20 MiB direct); shipped values are the
  conservative window=32 packets, 256KB pacing high-water, 16KB chunks.

Verdict: on support and features the architectures are now identical (shared
layer). On bulk transfer over this loopback bench, WTWS (mock QUIC leg, real
dialing/helper) is ~30× the werift-based pulsar-wisp leg — but that gap is
mostly the Node SCTP/DTLS stack (1200B fragmentation), not WISP: in a real
deployment the pulsar-wisp client is a native browser SCTP stack. pulsar-wisp
buys connection establishment with no domain/DNS/signaling and no QUIC
requirement; WTWS buys raw throughput where WebTransport exists.
