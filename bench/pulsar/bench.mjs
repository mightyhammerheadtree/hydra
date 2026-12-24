// Pulsar Direct bench metrics (same mode set as wtwsbench):
// handshake, download, upload, echo, rr (1KB request/response), concurrency.
//
// Each rep runs on a FRESH association: with werift 0.22.9, opening a
// second socket channel after closing one on the same SCTP association
// hangs (stream reset/open race — the first channel always opens
// cleanly). A fresh connect costs well under a second here and keeps
// reps independent; concurrency still exercises 10 simultaneous
// channels on one association.
import { connectPulsar } from './client.mjs';

const MiB = 1024 * 1024;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const median = (xs) => { const s = [...xs].sort((a, b) => a - b); return s[Math.floor(s.length / 2)]; };
const mibps = (bytes, ms) => Math.round((bytes / MiB) / (ms / 1000) * 10) / 10;

const PATTERN = new Uint8Array(64 * 1024);
for (let i = 0; i < PATTERN.length; i++) PATTERN[i] = i % 251;

function collectBytes(sock, want, timeoutMs = 90000) {
  return new Promise((resolve, reject) => {
    let got = 0;
    const timer = setTimeout(() => reject(new Error(`collect timeout: ${got}/${want} bytes`)), timeoutMs);
    sock.onData = (b) => {
      got += b.length;
      if (got >= want) {
        clearTimeout(timer);
        resolve(got);
      }
    };
    sock.onClose = () => {
      clearTimeout(timer);
      resolve(got);
    };
  });
}

async function sendBytes(sock, totalBytes) {
  let sent = 0;
  while (sent < totalBytes) {
    const piece = PATTERN.subarray(0, Math.min(PATTERN.length, totalBytes - sent));
    sock.send(piece);
    sent += piece.length;
    // SCTP has no Pulsar-level credits; pace on the channel buffer like any
    // real client must, to keep werift's unfragmented queue bounded.
    while (sock.bufferedAmount > 1024 * 1024) await sleep(1);
  }
}

// Run fn(client) on a fresh association; always close it afterwards.
async function withClient(host, port, fn) {
  const client = await connectPulsar(host, port);
  try {
    return await fn(client);
  } finally {
    await client.close();
  }
}

export async function runPulsarBench({ host = '127.0.0.1', port, targets, mib = 20, reps = 3 }) {
  const out = { tool: 'pulsar-direct (node port)' };
  const loopback = '127.0.0.1';
  const total = mib * MiB;

  // handshake: fresh connect (STUN+DTLS+SCTP+keepalive) median
  {
    const times = [];
    for (let i = 0; i < 5; i++) {
      const t0 = performance.now();
      const c = await connectPulsar(host, port);
      times.push(performance.now() - t0);
      await c.close();
      await sleep(50);
    }
    out.handshake_ms = Math.round(median(times) * 10) / 10;
  }
  console.error('[pulsarbench] handshake done');

  // download: server-first flood from the source target
  {
    const speeds = [];
    for (let r = 0; r < reps; r++) {
      const ms = await withClient(host, port, async (client) => {
        const sock = await client.openSocket(loopback, targets.sourcePort);
        const collected = collectBytes(sock, total);
        const t0 = performance.now();
        const got = await collected;
        const elapsed = performance.now() - t0;
        sock.close();
        if (got < total) throw new Error(`download short: ${got}/${total} bytes`);
        return elapsed;
      });
      speeds.push(mibps(total, ms));
      await sleep(30);
    }
    out.download_mib_s = median(speeds);
  }
  console.error('[pulsarbench] download done');

  // upload: client blast into the sink target
  {
    const speeds = [];
    for (let r = 0; r < reps; r++) {
      const ms = await withClient(host, port, async (client) => {
        const sock = await client.openSocket(loopback, targets.sinkPort);
        const t0 = performance.now();
        await sendBytes(sock, total);
        const elapsed = performance.now() - t0;
        sock.close();
        return elapsed;
      });
      speeds.push(mibps(total, ms));
      await sleep(30);
    }
    out.upload_mib_s = median(speeds);
  }
  console.error('[pulsarbench] upload done');

  // echo: overlapped send/recv
  {
    const speeds = [];
    for (let r = 0; r < reps; r++) {
      const ms = await withClient(host, port, async (client) => {
        const sock = await client.openSocket(loopback, targets.echoPort);
        const collected = collectBytes(sock, total);
        const t0 = performance.now();
        await sendBytes(sock, total);
        const got = await collected;
        const elapsed = performance.now() - t0;
        sock.close();
        if (got < total) throw new Error(`echo short: ${got}/${total} bytes`);
        return elapsed;
      });
      speeds.push(mibps(total, ms));
      await sleep(30);
    }
    out.echo_mib_s = median(speeds);
  }
  console.error('[pulsarbench] echo done');

  // rr: 200 sequential 1KiB request/response on one echo stream
  {
    await withClient(host, port, async (client) => {
      const sock = await client.openSocket(loopback, targets.echoPort);
      const lat = [];
      const oneK = new Uint8Array(1024);
      for (let i = 0; i < 200; i++) {
        let got = 0;
        const echoed = new Promise((res) => {
          sock.onData = (b) => { got += b.length; if (got >= 1024) res(); };
        });
        const t0 = performance.now();
        sock.send(oneK);
        await echoed;
        lat.push(performance.now() - t0);
      }
      const med = median(lat);
      out.rr_median_ms = Math.round(med * 1000) / 1000;
      out.rr_rps = Math.round(1000 / med);
      sock.close();
    });
  }
  console.error('[pulsarbench] rr done');

  // concurrency: 10 parallel downloads x 5MiB on one association
  {
    await withClient(host, port, async (client) => {
      const t0 = performance.now();
      const jobs = [];
      for (let i = 0; i < 10; i++) {
        jobs.push((async () => {
          const sock = await client.openSocket(loopback, targets.sourcePort);
          const got = await collectBytes(sock, 5 * MiB);
          sock.close();
          return got;
        })());
      }
      const gots = await Promise.all(jobs);
      const ms = performance.now() - t0;
      out.concurrency_mib_s = mibps(gots.reduce((a, b) => a + b, 0), ms);
    });
  }
  console.error('[pulsarbench] concurrency done');

  return out;
}
