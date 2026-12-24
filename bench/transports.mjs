// Three-way transport bake-off: WTWS (Go server) vs Pulsar Direct
// (protocol-faithful Node port — see bench/pulsar/server.mjs header for why
// and what was relaxed) vs finalwisp (Rust WISP-over-WebSocket; published
// numbers cited in bench/TRANSPORTS.md — its binary cannot be fetched or
// built in this sandbox: release downloads are blocked and there is no
// Rust toolchain).
//
//   WTWS_SERVER_BIN=/tmp/wtwsbin/wtwsd WTWS_BENCH_BIN=/tmp/wtwsbin/wtwsbench \
//     node bench/transports.mjs
//
// Writes bench/TRANSPORTS.md. The Go binaries are built with:
//   (cd wtws && go build -o /tmp/wtwsbin/wtwsd ./cmd/wtwsd && \
//    go build -o /tmp/wtwsbin/wtwsbench ./cmd/wtwsbench)
import { spawn } from 'node:child_process';
import dgram from 'node:dgram';
import { writeFileSync, existsSync } from 'node:fs';
import { startTransportTargets } from './transport-targets.mjs';
import { createPulsarBenchServer } from './pulsar/server.mjs';
import { runPulsarBench } from './pulsar/bench.mjs';

const SERVER_BIN = process.env.WTWS_SERVER_BIN || '/tmp/wtwsbin/wtwsd';
const BENCH_BIN = process.env.WTWS_BENCH_BIN || '/tmp/wtwsbin/wtwsbench';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function freeUDPPort() {
  const s = dgram.createSocket('udp4');
  await new Promise((r) => s.bind(0, '127.0.0.1', r));
  const port = s.address().port;
  s.close();
  return port;
}

function runWtwsd(bin, port) {
  return new Promise((resolve, reject) => {
    const child = spawn(bin, [
      '--addr', `127.0.0.1:${port}`,
      '--demo-addr', '',
      '--key-file', '/tmp/wtws-bench-key.pem',
      '--cert-out', '/tmp/wtws-bench-cert.pem',
    ], { stdio: ['ignore', 'pipe', 'pipe'] });
    let buf = '';
    const timer = setTimeout(() => reject(new Error('wtwsd banner timeout')), 15000);
    child.stdout.on('data', (d) => {
      buf += d;
      if (buf.includes('WTWS —')) {
        clearTimeout(timer);
        resolve(child);
      }
    });
    child.stderr.on('data', (d) => process.stderr.write(`[wtwsd] ${d}`));
    child.on('error', (e) => { clearTimeout(timer); reject(e); });
    child.on('exit', (code) => { clearTimeout(timer); reject(new Error(`wtwsd exited early (${code})`)); });
  });
}

function runWtwsBench(bin, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(bin, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    child.stdout.on('data', (d) => { out += d; });
    child.stderr.on('data', (d) => { err += d; });
    child.on('error', reject);
    child.on('close', (code) => {
      const line = out.trim().split('\n').filter(Boolean).pop();
      if (code !== 0 || !line) {
        reject(new Error(`wtwsbench failed (${code}): ${err.slice(0, 400)}`));
        return;
      }
      try {
        resolve(JSON.parse(line));
      } catch (e) {
        reject(new Error(`wtwsbench bad JSON: ${out.slice(0, 200)}`));
      }
    });
  });
}

async function main() {
  const targets = await startTransportTargets();
  const lines = [];
  const out = (s = '') => { lines.push(s); console.log(s); };

  out('# Transport bake-off: WTWS (Go) vs Pulsar Direct vs finalwisp (WISP/Rust)');
  out('');
  out(`Generated ${new Date().toISOString()} in the sandbox (2-core x86_64, loopback).`);
  out('Modes mirror finalwisp\'s own bench vocabulary (upload/download/echo MiB/s, rr)');
  out('at smaller scale (20 MiB bulk, median of 3; 10x5 MiB concurrency).');
  out('');

  // ---- Pulsar Direct (live, Node port) ----
  let pulsar = null;
  let pulsarErr = '';
  const pulsarServer = await createPulsarBenchServer({ port: 0 });
  try {
    pulsar = await runPulsarBench({ port: pulsarServer.port, targets });
  } catch (e) {
    pulsarErr = String((e && e.message) || e);
  } finally {
    pulsarServer.close();
  }

  // ---- WTWS Go (live, spawned binaries) ----
  let wtws = null;
  let wtwsErr = '';
  let wtwsd = null;
  if (!existsSync(SERVER_BIN) || !existsSync(BENCH_BIN)) {
    wtwsErr = `binaries not found (${SERVER_BIN}, ${BENCH_BIN}) — build with: (cd wtws && go build -o /tmp/wtwsbin/wtwsd ./cmd/wtwsd && go build -o /tmp/wtwsbin/wtwsbench ./cmd/wtwsbench)`;
  } else {
    try {
      const port = await freeUDPPort();
      wtwsd = await runWtwsd(SERVER_BIN, port);
      wtws = await runWtwsBench(BENCH_BIN, [
        '--addr', `127.0.0.1:${port}`,
        '--echo', `127.0.0.1:${targets.echoPort}`,
        '--sink', `127.0.0.1:${targets.sinkPort}`,
        '--source', `127.0.0.1:${targets.sourcePort}`,
      ]);
    } catch (e) {
      wtwsErr = String((e && e.message) || e);
    } finally {
      if (wtwsd) { try { wtwsd.kill('SIGTERM'); } catch { /* ignore */ } }
      await sleep(200);
    }
  }

  const cell = (obj, key) => (obj && obj[key] !== undefined ? obj[key] : '—');
  out('## Live results (this sandbox, loopback, median of 3)');
  out('');
  out('| metric | wtws (Go server) | pulsar-direct (node port) |');
  out('|---|---:|---:|');
  out(`| handshake ms (median x5) | ${cell(wtws, 'handshake_ms')} | ${cell(pulsar, 'handshake_ms')} |`);
  out(`| download MiB/s (20 MiB, 1 stream) | ${cell(wtws, 'download_mib_s')} | ${cell(pulsar, 'download_mib_s')} |`);
  out(`| upload MiB/s (20 MiB, 1 stream) | ${cell(wtws, 'upload_mib_s')} | ${cell(pulsar, 'upload_mib_s')} |`);
  out(`| echo MiB/s each way (20 MiB, 1 stream) | ${cell(wtws, 'echo_mib_s')} | ${cell(pulsar, 'echo_mib_s')} |`);
  out(`| rr median ms (1 KiB, 200 reqs) | ${cell(wtws, 'rr_median_ms')} | ${cell(pulsar, 'rr_median_ms')} |`);
  out(`| rr req/s | ${cell(wtws, 'rr_rps')} | ${cell(pulsar, 'rr_rps')} |`);
  out(`| concurrency MiB/s (10 streams x 5 MiB) | ${cell(wtws, 'concurrency_mib_s')} | ${cell(pulsar, 'concurrency_mib_s')} |`);
  out('');
  if (wtwsErr) out(`wtws-go: **unavailable** — ${wtwsErr}`);
  if (pulsarErr) out(`pulsar-direct: **failed** — ${pulsarErr}`);
  out('');

  out('## finalwisp (published, not re-run here)');
  out('');
  out('finalwisp is a Rust WISP-over-WebSocket server. Its prebuilt binary could not');
  out('be fetched in this sandbox (GitHub release-asset hosts are blocked) and there');
  out('is no Rust toolchain, so it is cited from its own benchmark suite');
  out('(github.com/theogbob/finalwisp, docs/benchmarks.md — "Historical 5-Server');
  out('Showdown v1.3.1" table and v2.0.0 paired results):');
  out('');
  out('| finalwisp published | 2-core VPS loopback | 80-thread host |');
  out('|---|---:|---:|');
  out('| upload, 1 stream | 1,706 MiB/s | 2,230 MiB/s |');
  out('| upload, 10 conns x 2 streams (80-thread: 10x10) | 1,802 MiB/s | 4,800 MiB/s |');
  out('| download, 10x2 streams (80-thread: 10x10) | 2,233 MiB/s* | 5,965 MiB/s |');
  out('| echo, 1 stream (each way) | 938 MiB/s | 1,345 MiB/s |');
  out('| echo, 10x2 streams (80-thread: 10x10) (each way) | 1,039 MiB/s | 2,492 MiB/s |');
  out('| RSS after case, largest (median) | 4.5 MiB | 25.2 MiB |');
  out('');
  out('\\* 2-core download was under TCP memory pressure in 1 of 3 runs (3.8 GB VPS).');
  out('For scale: the other servers in that shootout used 77 MiB–2.3 GiB RSS after');
  out('the largest case where finalwisp used 4.5 MiB (2-core) / 25.2 MiB (80-thread).');
  out('');
  out('Their methodology (wbench load generator, loopback, MiB/s each way for echo)');
  out('is the same vocabulary used above; hardware differs (EPYC VPS vs this sandbox),');
  out('so treat finalwisp\'s column as "expected class on comparable hardware", not a');
  out('same-machine measurement. A same-machine finalwisp run only needs its binary');
  out('plus a WISP-over-WebSocket client — see bench/transport-targets.mjs modes.');
  out('');

  out('## Reading the three');
  out('');
  out('- **wtws (Go)** — WebTransport/QUIC native: one session, TCP streams + UDP');
  out('  datagrams, browser client needs no WebSocket and no signaling. Server is');
  out('  embeddable Go (wtws.NewServer) and byte-compatible with the JS reference.');
  out('- **pulsar-direct** — WebRTC DataChannels per socket (destination in the');
  out('  channel label), fixed identity, no signaling either; upstream restricts');
  out('  it to HTTPS-to-443 policy-wise. Throughput here is bounded by the Node');
  out('  werift SCTP/DTLS stack (the sandbox has no browser-native SCTP);');
  out('  Gen3 in bench/RESULTS.md tells the same story for pulsar-wisp.');
  out('- **finalwisp** — the mature choice when a WebSocket WISP server is what you');
  out('  need: off-the-shelf clients (epoxy/bare-mux), extreme throughput headroom,');
  out('  but it is a WebSocket hop (TLS via wss for browsers) where wtws/pulsar are');
  out('  native to their transports.');
  out('');

  writeFileSync(new URL('./TRANSPORTS.md', import.meta.url), lines.join('\n') + '\n');
  targets.close();
  console.log('(wrote bench/TRANSPORTS.md)');
}

main().then(() => process.exit(0)).catch((e) => { console.error('TRANSPORT BENCH FAIL:', e); process.exit(1); });
