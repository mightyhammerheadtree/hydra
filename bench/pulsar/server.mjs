// Faithful Node port of the native Pulsar Direct server
// (github.com/abndnce/pulsar, packages/server/lib/connection/direct.ts +
// lib/tunnel.ts), for benchmarking in this sandbox: Deno is unavailable
// here (no toolchain; release downloads blocked), and Pulsar pins the same
// werift 0.22.9 stack this repo uses, so the transport mechanics — STUN-
// triggered sessions, fixed ICE creds/cert, per-socket label channels,
// serialized writes, 16KB read chunks, no flow control beyond SCTP — are
// identical. Only the runtime differs (Node dgram/net vs Deno).
//
// Documented bench deviations (policy gates, not transport mechanics):
// upstream rejects destinations unless port==443, hostname is domain-shaped
// (or 1.1.1.1/8.8.8.8), the first client message is a TLS handshake, and
// the TCP dial only starts on that first message. Loopback bench targets
// are plain TCP on ephemeral ports (including server-first downloads), so
// those gates are relaxed here: the dial starts on channel open. One
// runtime adaptation: the TCP->channel pump paces on bufferedAmount
// (256KiB) — upstream's unpaced reader loop collapses werift SCTP cwnd
// in Node (measured ~0.17 MiB/s unpaced, ~2.2 at 4MiB, ~10.7 paced at
// 256KiB — the same bound the Gen3 pulsar-wisp bench converged on). Everything else mirrors upstream, including the fixed
// PULSAR_* constants (pulsar's published fixed identity), serialized
// writes, and 16KiB read chunks.
import dgram from 'node:dgram';
import net from 'node:net';
import {
  Event, Message, RTCDataChannel, RTCDataChannelParameters, RTCCertificate,
  RTCDtlsFingerprint, RTCDtlsParameters, RTCDtlsTransport, RTCSctpTransport,
  classes, methods, parseMessage,
} from 'werift';

// --- constants (upstream packages/core/constants.ts, verbatim) ---
export const SOCKET_PREFIX = 'socket/';
export const KEEPALIVE_LABEL = 'keepalive';
export const PULSAR_UFRAG = 'pulsar';
export const PULSAR_PWD = 'pulsarpulsarpulsarpuls';
export const PULSAR_FINGERPRINT =
  'F1:85:10:8F:36:FF:58:D8:D0:4B:52:D7:ED:DC:5C:28:AE:7D:DB:54:0E:2A:DD:C7:C3:94:EA:A1:27:D0:4E:78';
export const PULSAR_SIGNATURE_HASH = { hash: 4, signature: 3 };
export const PULSAR_KEY_PEM = `-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgkdA44UARw55aA4wy
Elp/vqaU3wXDh8DBYhAxM/7ZLRahRANCAASuVw5r45AERNd5Ti/DWgXHd7pOxgbr
rFNpgeRvAqI5t3yQ5jOgtHORVN8sg3G6uJWTXm2mHwFnRD+lp3BJI739
-----END PRIVATE KEY-----`;
export const PULSAR_CERT_PEM = `-----BEGIN CERTIFICATE-----
MIIBdzCCAR2gAwIBAgIUa60SsYmtqbUvTq6GMnD2hMh1AJIwCgYIKoZIzj0EAwIw
ETEPMA0GA1UEAwwGcHVsc2FyMB4XDTI2MDUxNjE4NTcyMFoXDTM2MDUxMzE4NTcy
MFowETEPMA0GA1UEAwwGcHVsc2FyMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE
rlcOa+OQBETXeU4vw1oFx3e6TsYG66xTaYHkbwKiObd8kOYzoLRzkVTfLINxuriV
k15tph8BZ0Q/padwSSO9/aNTMFEwHQYDVR0OBBYEFL/9f7vNbXwQxtvek42L+pJ/
jvuNMB8GA1UdIwQYMBaAFL/9f7vNbXwQxtvek42L+pJ/jvuNMA8GA1UdEwEB/wQF
MAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIgILT4sZfw9rjX0GPH+onIZneeevHwa6IG
rFlLfzYN+g4CIQCI/+nN1A3TyiUhT6rD7OzT59+l2X1VYHf+2GzrsD8M2Q==
-----END CERTIFICATE-----`;

// --- socket destination parsing (upstream packages/core/socket.ts) ---
export function parseSocketDestination(label) {
  if (!label.startsWith(SOCKET_PREFIX)) {
    throw new Error(`Unknown channel label "${label}" - expected prefix "${SOCKET_PREFIX}"`);
  }
  const dest = label.slice(SOCKET_PREFIX.length);
  if (!dest) throw new Error(`Socket destination missing from "${label}"`);
  if (dest.startsWith('[')) {
    const closeBracket = dest.indexOf(']');
    if (closeBracket === -1 || dest[closeBracket + 1] !== ':') {
      throw new Error(`Invalid IPv6 destination "${dest}"`);
    }
    const hostname = dest.slice(1, closeBracket);
    const port = Number(dest.slice(closeBracket + 2));
    if (!isValidDestination(hostname, port)) throw new Error(`Invalid IPv6 destination "${dest}"`);
    return { hostname, port };
  }
  const separator = dest.lastIndexOf(':');
  if (separator === -1) throw new Error(`Invalid destination "${dest}" - missing port`);
  const hostname = dest.slice(0, separator);
  const port = Number(dest.slice(separator + 1));
  if (!isValidDestination(hostname, port)) throw new Error(`Invalid destination "${dest}"`);
  return { hostname, port };
}
function isValidDestination(hostname, port) {
  return !!hostname && Number.isInteger(port) && port >= 1 && port <= 65535;
}

// --- STUN (upstream direct.ts) ---
function isStunBindingRequest(data) {
  if (data.length < 20) return false;
  try {
    const msg = parseMessage(data);
    return msg !== undefined && msg.messageMethod === methods.BINDING && msg.messageClass === classes.REQUEST;
  } catch {
    return false;
  }
}
function buildStunResponse(data, rinfo) {
  try {
    const msg = parseMessage(data);
    if (!msg) return null;
    const res = new Message(methods.BINDING, classes.RESPONSE, msg.transactionId);
    res.setAttribute('XOR-MAPPED-ADDRESS', [rinfo.address, rinfo.port]);
    res.addMessageIntegrity(PULSAR_PWD);
    res.addFingerprint();
    return res.bytes;
  } catch {
    return null;
  }
}

// --- PeerTransport (upstream direct.ts; Node dgram instead of Deno) ---
class PeerTransport {
  constructor(socket, rinfo) {
    this.socket = socket;
    this.rinfo = rinfo;
    this.onData = new Event();
    this.closed = false;
  }
  feed(buf) {
    if (this.closed) return;
    if (buf[0] > 19 && buf[0] < 64) {
      this.onData.execute(buf instanceof Buffer ? buf : Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength));
    }
  }
  send = (data) => {
    if (!this.closed) this.socket.send(data, this.rinfo.port, this.rinfo.address, () => {});
  };
  close() { this.closed = true; }
}

// --- tunnel bridge (upstream tunnel.ts handleSocketChannel, bench-relaxed gates) ---
function writeAllNet(socket, data) {
  return new Promise((resolve, reject) => {
    socket.write(data, (err) => (err ? reject(err) : resolve()));
  });
}

function handleSocketChannel(channel, trackSocket) {
  const { hostname, port } = parseSocketDestination(channel.label);
  let socket = null;
  let closed = false;
  let tcpStarted = false;
  const pendingWrites = [];
  let writeChain = Promise.resolve();

  const closeSocket = () => {
    if (closed) return;
    closed = true;
    try { socket?.destroy(); } catch { /* ignore */ }
  };
  const closeChannel = () => {
    if (channel.readyState === 'open' || channel.readyState === 'connecting') {
      try { channel.close(); } catch { /* ignore */ }
    }
  };

  const queueWrite = (chunk) => {
    if (!socket) {
      pendingWrites.push(chunk);
      return;
    }
    writeChain = writeChain
      .then(async () => {
        if (!closed && socket) await writeAllNet(socket, chunk);
      })
      .catch(() => {
        closeSocket();
        closeChannel();
      });
  };

  // TCP->channel reads that land before the channel finishes opening are
  // buffered and flushed on open (upstream's Deno streams make send-before-
  // open impossible to observe; Node needs the explicit gate).
  const pendingReads = [];
  let channelOpen = channel.readyState === 'open';
  const sendChunk = (chunk) => {
    try { channel.send(Buffer.from(chunk)); } catch { /* channel closing */ }
  };
  channel.onopen = () => {
    channelOpen = true;
    for (const chunk of pendingReads.splice(0)) sendChunk(chunk);
  };

  const startTcp = () => {
    if (tcpStarted || closed) return;
    tcpStarted = true;
    socket = net.connect({ host: hostname, port });
    trackSocket?.(socket);
    socket.on('connect', () => {
      for (const chunk of pendingWrites.splice(0)) queueWrite(chunk);
      // TCP -> channel pump in upstream's 16KiB messages, with one bench-
      // runtime adaptation: backpressure on channel.bufferedAmount.
      // Upstream's Deno reader loop is unpaced; in this Node/werift
      // runtime an unpaced blast collapses SCTP congestion control
      // (measured ~0.17 MiB/s vs ~10 MiB/s paced on the same stack), so
      // the pump pauses TCP reads while >256KiB is queued in SCTP — the
      // same thing TCP backpressure does in any real deployment. Wire
      // mechanics (16KiB messages, label routing) are unchanged.
      const MAX_BUFFERED = 256 * 1024;
      socket.on('data', async (chunk) => {
        socket.pause();
        try {
          while (channelOpen && (channel.bufferedAmount ?? 0) > MAX_BUFFERED) {
            await new Promise((r) => setTimeout(r, 1));
            if (closed) return;
          }
          for (let off = 0; off < chunk.length; off += 16 * 1024) {
            const piece = chunk.subarray(off, off + 16 * 1024);
            if (channelOpen && channel.readyState === 'open') sendChunk(piece);
            else pendingReads.push(Buffer.from(piece));
          }
        } finally {
          if (!closed) socket.resume();
        }
      });
    });
    socket.on('end', () => { closeSocket(); closeChannel(); });
    socket.on('error', () => { closeSocket(); closeChannel(); });
  };

  // BENCH RELAXATION: upstream rejects non-443 ports, non-domain hosts, and
  // non-TLS first messages here, and only starts the TCP dial on that first
  // client message. With the TLS gate relaxed for plain-TCP bench targets,
  // the dial starts on channel open instead — a server-first protocol
  // (download) could never trigger the upstream path. All other mechanics
  // (serialized writes, 16KiB reads, label routing) are upstream's.
  startTcp();
  channel.onmessage = (event) => {
    const data = event.data;
    const bytes = data instanceof ArrayBuffer
      ? new Uint8Array(data)
      : data instanceof Uint8Array
        ? data
        : typeof data === 'string'
          ? new TextEncoder().encode(data)
          : new Uint8Array(data);
    queueWrite(bytes);
  };
  channel.onclose = () => closeSocket();
  channel.onerror = () => closeSocket();
}

function handleDataChannel(channel, trackSocket) {
  try { channel.binaryType = 'arraybuffer'; } catch { /* werift */ }
  if (channel.label === KEEPALIVE_LABEL) return; // duplicate keepalive: ignore (upstream)
  try {
    handleSocketChannel(channel, trackSocket);
  } catch {
    try { channel.close(); } catch { /* ignore */ }
  }
}

function wireTunnel(conn) {
  const { sctpTransport, dtlsTransport } = conn;
  if (sctpTransport.onDataChannel && typeof sctpTransport.onDataChannel.subscribe === 'function') {
    sctpTransport.onDataChannel.subscribe((channel) => handleDataChannel(channel, (s) => conn.tcpSockets.add(s)));
  }
  try {
    dtlsTransport.onStateChange?.subscribe?.((state) => {
      if (state === 'failed' || state === 'closed') conn.close().catch(() => {});
    });
  } catch { /* logging only */ }
}

// --- session bootstrap (upstream direct.ts startSession) ---
async function startSession(transport) {
  const certificate = new RTCCertificate(PULSAR_KEY_PEM, PULSAR_CERT_PEM, PULSAR_SIGNATURE_HASH);
  const dtlsTransport = new RTCDtlsTransport(
    { dtls: { keys: { certPem: PULSAR_CERT_PEM, keyPem: PULSAR_KEY_PEM, signatureHash: PULSAR_SIGNATURE_HASH } }, debug: {} },
    { connection: transport },
    certificate,
    [7, 1],
  );
  const dummyFingerprint = new RTCDtlsFingerprint('sha-256', PULSAR_FINGERPRINT);
  dtlsTransport.setRemoteParams(new RTCDtlsParameters([dummyFingerprint], 'client'));
  dtlsTransport.role = 'client';

  const sctpTransport = new RTCSctpTransport(5000);
  sctpTransport.setDtlsTransport(dtlsTransport);

  await dtlsTransport.start();
  await sctpTransport.start(5000);

  const keepalive = new RTCDataChannel(sctpTransport, new RTCDataChannelParameters({
    label: KEEPALIVE_LABEL, ordered: true, id: 0, negotiated: true,
  }));

  const conn = {
    dtlsTransport,
    sctpTransport,
    keepalive,
    tcpSockets: new Set(),
    async close() {
      for (const sock of this.tcpSockets) { try { sock.destroy(); } catch { /* ignore */ } }
      this.tcpSockets.clear();
      try { keepalive.close(); } catch { /* ignore */ }
      try { await sctpTransport.stop(); } catch { /* ignore */ }
      try { await dtlsTransport.stop(); } catch { /* ignore */ }
      transport.close();
    },
  };
  wireTunnel(conn);
  return conn;
}

// --- server (upstream PulsarDirectServer) ---
export async function createPulsarBenchServer({ port = 0, host = '127.0.0.1' } = {}) {
  const socket = dgram.createSocket({ type: 'udp4', reuseAddr: true });
  const sessions = new Map(); // "ip:port" -> {transport, conn}
  let closed = false;

  socket.on('message', (msg, rinfo) => {
    const key = `${rinfo.address}:${rinfo.port}`;
    if (isStunBindingRequest(msg)) {
      const res = buildStunResponse(msg, rinfo);
      if (res) socket.send(res, rinfo.port, rinfo.address);
      if (!sessions.has(key)) {
        const transport = new PeerTransport(socket, rinfo);
        const record = { transport, conn: null };
        sessions.set(key, record);
        startSession(transport)
          .then((conn) => { record.conn = conn; })
          .catch(() => {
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
    socket.bind(port, host, resolve);
  });
  const actualPort = socket.address().port;

  return {
    port: actualPort,
    host,
    close() {
      closed = true;
      for (const s of sessions.values()) {
        s.conn?.close().catch(() => {});
        s.transport.close();
      }
      sessions.clear();
      try { socket.close(); } catch { /* ignore */ }
      void closed;
    },
  };
}
