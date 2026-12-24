#!/usr/bin/env node
// pulsar-wisp server: Pulsar-style direct WebRTC connecting (fixed ICE
// creds, manual STUN answers, blind-accept DTLS with a pinned per-install
// cert) carrying WISP v1 framing over one ordered DataChannel.
//
//   node pulsar-wisp/server.mjs [--port 4393] [--host <candidate-ip>]
//                               [--demo-host 127.0.0.1] [--demo-port 8081]
//                               [--deny-private] [--key-file ...] [--cert-file ...]
//
// The endpoint clients dial is just an IP:port — no domain, no DNS, no
// signaling. The server's DTLS fingerprint (printed at boot) is the
// capability clients pin, exactly like Pulsar's fixed fingerprint but
// generated per-install (reuse wtws-key.pem/wtws-cert.pem by default).
import { createHash } from 'node:crypto';
import dgram from 'node:dgram';
import net from 'node:net';
import dns from 'node:dns/promises';
import http from 'node:http';
import { readFileSync } from 'node:fs';
import os from 'node:os';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  Event,
  Message,
  RTCDataChannel,
  RTCDataChannelParameters,
  RTCCertificate,
  RTCDtlsFingerprint,
  RTCDtlsParameters,
  RTCDtlsTransport,
  RTCSctpTransport,
  classes,
  methods,
  parseMessage,
} from 'werift';
import { loadOrCreateCert } from '../wtws/cert.mjs';
import { isDeniedIp } from '../wtws/session.mjs';
import {
  WISP, CLOSE_REASON, TCP_CHUNK, MAX_FRAME_PAYLOAD,
  encodePacket, decodePacket, decodeConnect, encodeContinue, decodeContinue, encodeClose, encodeData,
  DEFAULT_UFRAG, DEFAULT_PWD, DEFAULT_SCTP_PORT,
} from './client/wisp.js';

export const INITIAL_BUFFER_PACKETS = 32; // WISP flow-control credit, in packets
const REGRANT_EVERY = 8;

export function fingerprintOfCert(der) {
  const hex = createHash('sha256').update(der).digest('hex').toUpperCase();
  return hex.match(/.{2}/g).join(':');
}

// --- peer transport stub (what werift's DTLS layer talks to) ----------------------
class PeerTransport {
  constructor(socket, rinfo) {
    this.socket = socket;
    this.rinfo = rinfo;
    this.onData = new Event();
    this.closed = false;
    this.type = 'ice';
    this.address = {};
    // Pinned werift@0.22.9 (same version Pulsar's direct server uses):
    // its DTLS layer reads connection.onData. Newer werift (>=0.29)
    // instead consumes an internalDatagramEvent with an authenticated-
    // pair context and verifies the client cert against SDP
    // fingerprints, which breaks blind-accept manual transports.
    // feed() below therefore fires onData (0.22 path) and also executes
    // internalDatagramEvent with a fabricated context so a future
    // version bump degrades gracefully instead of hanging silently.
    this.generation = 0;
    this._protocol = { type: 'udp' };
    this._pair = {
      protocol: this._protocol,
      remoteAddr: [rinfo.address, rinfo.port],
      nominated: true,
      state: 'succeeded',
      responsesReceived: 1,
      requestsReceived: 1,
    };
  }
  feed(buf) {
    if (this.closed) return;
    if (!(buf[0] > 19 && buf[0] < 64)) return; // DTLS record range
    this.onData.execute(buf);
    const ev = (this.internalDatagramEvent ??= new Event());
    ev.execute({
      bytes: buf,
      source: [this.rinfo.address, this.rinfo.port],
      protocol: this._protocol,
      pair: this._pair,
      generation: this.generation,
      authenticated: true,
      fromPreviousSelectedPair: false,
    });
  }
  send = (data) => {
    if (this.closed) return;
    if (process.env.PW_DEBUG) console.log(`[pulsar-wisp] send ${this.rinfo.address}:${this.rinfo.port} len=${data.length} byte0=${data[0]}`);
    try { this.socket.send(data, this.rinfo.port, this.rinfo.address); } catch { /* ignore */ }
  };
  canSendApplicationData() { return true; }
  close() { this.closed = true; }
}

function isStunBindingRequest(buf) {
  if (buf.length < 20) return false;
  try {
    const msg = parseMessage(buf);
    return !!msg && msg.messageMethod === methods.BINDING && msg.messageClass === classes.REQUEST;
  } catch { return false; }
}
function buildStunResponse(buf, rinfo, pwd) {
  try {
    const msg = parseMessage(buf);
    if (!msg) return null;
    const res = new Message(methods.BINDING, classes.RESPONSE, msg.transactionId);
    res.setAttribute('XOR-MAPPED-ADDRESS', [rinfo.address, rinfo.port]);
    res.addMessageIntegrity(pwd);
    res.addFingerprint();
    return res.bytes;
  } catch { return null; }
}

// --- WISP v1 endpoint (one per connected client) ---------------------------------------
class WispEndpoint {
  constructor(channel, opts = {}) {
    this.channel = channel;
    this.denyPrivate = !!opts.denyPrivate;
    this.log = opts.log || (() => {});
    this.streams = new Map();
    channel.onmessage = (e) => this._onMessage(e.data);
  }
  _bytesOf(data) {
    if (typeof data === 'string') return null;
    if (data instanceof ArrayBuffer) return new Uint8Array(data);
    if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
    return null;
  }
  _send(bytes) {
    if (this.channel.readyState === 'open') {
      try { this.channel.send(bytes); } catch { /* channel closing */ }
    }
  }
  _closeStream(id, reason, { notify = true } = {}) {
    const s = this.streams.get(id);
    if (!s) return;
    this.streams.delete(id);
    s.txQueue.length = 0;
    try { s.socket.destroy(); } catch { /* ignore */ }
    if (notify) this._send(encodeClose(id, reason));
  }
  async _destinationBlocked(host) {
    if (!this.denyPrivate) return false;
    if (net.isIP(host)) return isDeniedIp(host);
    try {
      const recs = await dns.lookup(host, { all: true });
      return recs.length > 0 && recs.every((r) => isDeniedIp(r.address));
    } catch { return false; }
  }
  _onMessage(data) {
    const bytes = this._bytesOf(data);
    if (!bytes) return;
    let pkt;
    try { pkt = decodePacket(bytes); } catch { return; }
    if (pkt.type === WISP.CONNECT) this._onConnect(pkt);
    else if (pkt.type === WISP.DATA) this._onData(pkt);
    else if (pkt.type === WISP.CONTINUE) this._onContinue(pkt);
    else if (pkt.type === WISP.CLOSE) this._closeStream(pkt.streamId, pkt.payload[0] ?? 0x01, { notify: false });
  }
  _onContinue(pkt) {
    const stream = this.streams.get(pkt.streamId);
    if (!stream || stream.kind === 'udp' || stream.dead) return;
    // Client (receiver) granted a fresh window: CONTINUE resets per spec.
    stream.txCredits = decodeContinue(pkt.payload);
    this._flushTx(stream);
  }
  _flushTx(stream) {
    // Paced pump: feed SCTP only while its send buffer is below a high-water
    // mark. Blasting hundreds of 16KB WISP packets at once fragments into
    // thousands of 1200B UDP datagrams; on bursty paths that overflows socket
    // buffers, triggers SCTP timeouts, and collapses werift's cwnd to a
    // single segment (measured ~0.3MiB/s before pacing). Pacing on
    // bufferedAmount keeps the flight smooth and the congestion window open.
    if (stream.pumping || stream.dead) return;
    stream.pumping = true;
    const step = () => {
      if (stream.dead || !this.streams.has(stream.id)) { stream.pumping = false; return; }
      while (stream.txQueue.length && stream.txCredits > 0 && this.channel.bufferedAmount < 262144) {
        stream.txCredits--;
        this._send(encodeData(stream.id, stream.txQueue.shift()));
      }
      if (stream.txQueue.length < 256 && stream.socket) {
        try { stream.socket.resume(); } catch { /* ignore */ }
      }
      if (stream.sourceEnded && stream.txQueue.length === 0) {
        // Target socket ended AND every queued piece is on the wire:
        // only now is it safe to CLOSE (closing earlier drops the paced tail).
        stream.pumping = false;
        this._closeStream(stream.id, CLOSE_REASON.VOLUNTARY);
        return;
      }
      if (stream.txQueue.length && stream.txCredits > 0) {
        setTimeout(step, 1); // SCTP send buffer full: retry as DTLS drains it
      } else {
        stream.pumping = false; // credit-bound or drained: next CONTINUE re-pumps
      }
    };
    step();
  }
  _onConnect(pkt) {
    const id = pkt.streamId;
    let dest;
    try { dest = decodeConnect(pkt.payload); } catch {
      this._send(encodeClose(id, CLOSE_REASON.INVALID_INFO));
      return;
    }
    if (!dest.host || !dest.port) {
      this._send(encodeClose(id, CLOSE_REASON.INVALID_INFO));
      return;
    }
    const stream = {
      id, kind: dest.kind, host: dest.host, port: dest.port,
      socket: null, connected: false, queue: [], returned: 0, dead: false,
      txCredits: INITIAL_BUFFER_PACKETS, txQueue: [], pumping: false, sourceEnded: false,
    };
    this.streams.set(id, stream);
    this._dial(stream);
  }
  async _dial(stream) {
    const reasonFor = (e) => {
      const code = e && e.code;
      if (code === 'ECONNREFUSED') return CLOSE_REASON.REFUSED;
      if (code === 'ENOTFOUND' || code === 'EAI_AGAIN' || code === 'ENETUNREACH') return CLOSE_REASON.UNREACHABLE_HOST;
      if (code === 'ETIMEDOUT') return CLOSE_REASON.TIMEOUT;
      return CLOSE_REASON.UNSPECIFIED;
    };
    if (await this._destinationBlocked(stream.host)) {
      this._closeStream(stream.id, CLOSE_REASON.BLOCKED);
      return;
    }
    if (stream.kind === 'udp') {
      const sock = dgram.createSocket({ type: net.isIP(stream.host) && net.isIP(stream.host) === 6 ? 'udp6' : 'udp4', reuseAddr: true });
      stream.socket = sock;
      sock.on('message', (msg) => {
        if (!stream.dead && this.streams.has(stream.id)) this._send(encodeData(stream.id, new Uint8Array(msg)));
      });
      sock.on('error', () => this._closeStream(stream.id, CLOSE_REASON.NETWORK_ERROR));
      try {
        await new Promise((resolve, reject) => {
          sock.connect(stream.port, stream.host, (err) => (err ? reject(err) : resolve()));
          sock.once('error', reject);
        });
      } catch (e) {
        this._closeStream(stream.id, reasonFor(e));
        return;
      }
      stream.connected = true;
      this._flushQueue(stream);
      return;
    }
    const sock = net.connect({ host: stream.host, port: stream.port });
    stream.socket = sock;
    sock.on('data', (chunk) => {
      if (stream.dead || !this.streams.has(stream.id)) return;
      const bytes = new Uint8Array(chunk);
      for (let off = 0; off < bytes.length; off += TCP_CHUNK) {
        // Credit-gated + paced: pieces queue here and _flushTx feeds SCTP
        // only within the client's CONTINUE window and below the SCTP
        // bufferedAmount high-water mark. The socket pauses when the queue
        // grows past 512 pieces (8MiB) and resumes as it drains.
        stream.txQueue.push(bytes.subarray(off, Math.min(off + TCP_CHUNK, bytes.length)));
      }
      if (stream.txQueue.length > 512) { try { sock.pause(); } catch { /* ignore */ } }
      this._flushTx(stream);
    });
    sock.on('end', () => { stream.sourceEnded = true; this._flushTx(stream); });
    sock.on('close', () => { if (stream.connected) { stream.sourceEnded = true; this._flushTx(stream); } });
    sock.on('error', (e) => this._closeStream(stream.id, stream.connected ? CLOSE_REASON.NETWORK_ERROR : reasonFor(e)));
    try {
      await new Promise((resolve, reject) => {
        sock.once('connect', resolve);
        sock.once('error', reject);
      });
    } catch (e) {
      this._closeStream(stream.id, reasonFor(e));
      return;
    }
    stream.connected = true;
    this._flushQueue(stream);
  }
  _onData(pkt) {
    const stream = this.streams.get(pkt.streamId);
    if (!stream) return;
    stream.queue.push(new Uint8Array(pkt.payload));
    this._flushQueue(stream);
  }
  _flushQueue(stream) {
    const sock = stream.socket;
    if (!sock || !stream.connected) return;
    while (stream.queue.length) {
      const chunk = stream.queue[0];
      let ok = true;
      try {
        if (stream.kind === 'udp') sock.send(chunk);
        else ok = sock.write(chunk);
      } catch { this._closeStream(stream.id, CLOSE_REASON.NETWORK_ERROR); return; }
      stream.queue.shift();
      if (stream.kind !== 'udp') {
        stream.returned++;
        if (stream.returned >= REGRANT_EVERY || stream.queue.length === 0) {
          const remaining = Math.max(0, INITIAL_BUFFER_PACKETS - stream.queue.length);
          this._send(encodeContinue(stream.id, remaining));
          stream.returned = 0;
        }
      }
      if (!ok) {
        sock.once('drain', () => this._flushQueue(stream));
        break;
      }
    }
  }
  close() {
    for (const id of [...this.streams.keys()]) this._closeStream(id, CLOSE_REASON.VOLUNTARY, { notify: false });
    this.streams.clear();
  }
}

// --- direct server ------------------------------------------------------------------------
export async function createPwServer(opts = {}) {
  const port = opts.port ?? 4393;
  const candidateHost = opts.host || '127.0.0.1';
  const pwd = opts.pwd || DEFAULT_PWD;
  const cert = opts.cert;
  if (!cert) throw new Error('createPwServer: cert {certPem, keyPem, der} required');
  const fingerprint = fingerprintOfCert(cert.der);
  const log = opts.log || (() => {});
  const certificate = new RTCCertificate(cert.keyPem, cert.certPem, { hash: 4, signature: 3 });

  const socket = dgram.createSocket({ type: 'udp4', reuseAddr: true });
  const sessions = new Map(); // "ip:port" -> {transport, endpoint, dtls, sctp, channel}

  const cleanup = (key) => {
    const s = sessions.get(key);
    if (!s) return;
    sessions.delete(key);
    try { s.endpoint?.close(); } catch { /* ignore */ }
    try { s.channel?.close(); } catch { /* ignore */ }
    try { s.sctp?.stop().catch(() => {}); } catch { /* ignore */ }
    try { s.dtls?.stop().catch(() => {}); } catch { /* ignore */ }
    s.transport.close();
  };

  const startSession = async (key, transport) => {
    // No ice role on purpose: undefined !== 'controlling' makes werift's
    // SCTP passive here — the browser (offerer) sends SCTP INIT, exactly
    // like Pulsar's direct server.
    const iceStub = { connection: transport };
    const dtls = new RTCDtlsTransport(
      { dtls: { keys: { certPem: cert.certPem, keyPem: cert.keyPem, signatureHash: { hash: 4, signature: 3 } } }, debug: {} },
      iceStub,
      certificate,
      [7, 1],
    );
    dtls.setRemoteParams(new RTCDtlsParameters([new RTCDtlsFingerprint('sha-256', fingerprint)], 'client'));
    dtls.role = 'client';
    const sctp = new RTCSctpTransport(DEFAULT_SCTP_PORT, 262144);
    sctp.setDtlsTransport(dtls);
    const record = { transport, dtls, sctp, channel: null, endpoint: null };
    sessions.set(key, record);
    try {
      const onDtState = (state) => log(`[pulsar-wisp] dtls state=${state} (${key})`);
      if (typeof dtls.onStateChange?.subscribe === 'function') dtls.onStateChange.subscribe(onDtState);
      else if (typeof dtls.onStateChange?.on === 'function') dtls.onStateChange.on(onDtState);
    } catch { /* logging only */ }
    dtls.addEventListener?.('statechange', () => {
      if (dtls.state === 'closed' || dtls.state === 'failed') cleanup(key);
    });

    await dtls.start();
    log(`[pulsar-wisp] DTLS started (${key})`);
    await sctp.start(DEFAULT_SCTP_PORT);

    const channel = new RTCDataChannel(sctp, new RTCDataChannelParameters({
      label: 'wisp', ordered: true, id: 0, negotiated: true,
    }));
    record.channel = channel;
    const endpoint = new WispEndpoint(channel, { denyPrivate: opts.denyPrivate, log });
    record.endpoint = endpoint;
    let helloSent = false;
    const onChannelOpen = () => {
      if (helloSent) return;
      helloSent = true;
      try { channel.send(encodeContinue(0, INITIAL_BUFFER_PACKETS)); } catch { /* ignore */ } // WISP v1 version handshake
      log(`[pulsar-wisp] client connected (${key})`);
      opts.onSession?.(record);
    };
    channel.addEventListener?.('open', onChannelOpen);
    channel.onopen = onChannelOpen;
    channel.onclose = () => cleanup(key);
    return record;
  };

  socket.on('message', (msg, rinfo) => {
    const key = `${rinfo.address}:${rinfo.port}`;
    if (isStunBindingRequest(msg)) {
      const res = buildStunResponse(msg, rinfo, pwd);
      log(`[pulsar-wisp] STUN binding ${key} -> ${res ? res.length + 'B' : 'FAILED'}`);
      if (res) socket.send(res, rinfo.port, rinfo.address);
      if (!sessions.has(key)) {
        const transport = new PeerTransport(socket, rinfo);
        startSession(key, transport).catch((e) => {
          log(`[pulsar-wisp] session ${key} failed: ${e && e.message || e}`);
          sessions.delete(key);
          transport.close();
        });
      }
      return;
    }
    const s = sessions.get(key);
    if (s) s.transport.feed(msg);
  });

  await new Promise((resolve, reject) => {
    socket.once('error', reject);
    socket.bind(port, opts.bindHost || '0.0.0.0', resolve);
  });
  const actualPort = socket.address().port;

  return {
    port: actualPort,
    fingerprint,
    candidateHost,
    close() {
      for (const key of [...sessions.keys()]) cleanup(key);
      try { socket.close(); } catch { /* ignore */ }
    },
  };
}

// --- demo HTTP server ------------------------------------------------------------------------
const CLIENT_DIR = fileURLToPath(new URL('./client/', import.meta.url));
const isLoopbackHost = (h) => h === '127.0.0.1' || h === '::1' || h === 'localhost';

export function startDemoHttp({ host = '127.0.0.1', port = 8081, fingerprint = '', candidateHost = '127.0.0.1', candidatePort = 4393 } = {}) {
  const server = http.createServer((req, res) => {
    try {
      const path = new URL(req.url || '/', 'http://localhost').pathname;
      if (path === '/' || path === '/demo.html') {
        let html = readFileSync(CLIENT_DIR + 'demo.html', 'utf8');
        html = html
          .replaceAll('__PW_FINGERPRINT__', fingerprint)
          .replaceAll('__PW_HOST__', candidateHost)
          .replaceAll('__PW_PORT__', String(candidatePort));
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        res.end(html);
      } else if (path === '/wisp.js') {
        res.writeHead(200, { 'content-type': 'text/javascript; charset=utf-8' });
        res.end(readFileSync(CLIENT_DIR + 'wisp.js'));
      } else {
        res.writeHead(404, { 'content-type': 'text/plain' });
        res.end('not found\n');
      }
    } catch (e) {
      res.writeHead(500, { 'content-type': 'text/plain' });
      res.end('server error: ' + ((e && e.message) || e) + '\n');
    }
  });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => resolve(server));
  });
}

function detectCandidateHost() {
  const ifaces = os.networkInterfaces();
  for (const list of Object.values(ifaces)) {
    for (const i of list || []) {
      if (!i.internal && i.family === 'IPv4') return i.address;
    }
  }
  return '127.0.0.1';
}

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) { out._.push(a); continue; }
    const eq = a.indexOf('=');
    if (eq >= 0) { out[a.slice(2, eq)] = a.slice(eq + 1); continue; }
    const key = a.slice(2);
    const next = argv[i + 1];
    if (next !== undefined && !next.startsWith('--')) { out[key] = next; i++; }
    else out[key] = true;
  }
  return out;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const port = Number(args.port || 4393);
  const candidateHost = String(args.host || detectCandidateHost());
  const demoHost = String(args['demo-host'] || '127.0.0.1');
  const demoPort = Number(args['demo-port'] || 8081);
  const noDemo = args['no-demo'] === true;
  const denyPrivate = args['deny-private'] === true || process.env.WTWS_DENY_PRIVATE === '1';
  const keyFile = String(args['key-file'] || 'wtws-key.pem');
  const certFile = String(args['cert-file'] || 'wtws-cert.pem');

  const cert = loadOrCreateCert({ keyFile, certFile });
  const server = await createPwServer({
    port, host: candidateHost, cert, denyPrivate,
    log: (...a) => console.log(...a),
  });

  let demoServer = null;
  if (!noDemo) {
    demoServer = await startDemoHttp({
      host: demoHost, port: demoPort,
      fingerprint: server.fingerprint, candidateHost, candidatePort: server.port,
    });
  }

  console.log('pulsar-wisp server (Pulsar connecting + WISP v1 framing)');
  console.log(`  Endpoint    : ${candidateHost}:${server.port}  (UDP — clients dial this IP directly)`);
  console.log(`  Fingerprint : ${server.fingerprint}`);
  if (demoServer) console.log(`  Demo page   : http://${demoHost}:${demoPort}/`);
  console.log(`  SSRF guard  : --deny-private ${denyPrivate ? 'ON' : 'off'}`);
  console.log('  Open relay warning: anyone who knows ip:port + fingerprint can tunnel through this server.');
  console.log('  Press Ctrl+C to stop.');

  const shutdown = async () => {
    try { server.close(); } catch { /* ignore */ }
    try { demoServer?.close(); } catch { /* ignore */ }
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

const invokedAsScript = (() => {
  try {
    return process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
  } catch { return false; }
})();
if (invokedAsScript) {
  main().catch((e) => { console.error('[pulsar-wisp]', (e && e.message) || e); process.exit(1); });
}
