// wtwisp browser client — WISP v2.1 over a single WebTransport session.
//
// The wire protocol is exactly WISP v2 (MercuryWorkshop/wisp-protocol):
// [type u8][streamID u32LE][payload] packets — CONNECT / DATA /
// CONTINUE / CLOSE / INFO — with the INFO handshake on stream 0,
// spec extensions (UDP, password/pubkey auth, MOTD, stream-open
// confirmation) and per-stream packet-count flow control. Behind the
// mask there is no WebSocket: packets ride one WebTransport bidi
// stream, each wrapped in a [u32BE length] record. UDP streams ride
// the same bidi stream as DATA packets, exactly like WISP over
// WebSocket. Net effect: the server is a WebTransport backend wearing
// a WebSocket/WISP protocol's clothes — drop-in at the packet layer.
//
// Single file, zero dependencies. Copy into any page/app, or load from
// the server's /wtwisp.js. Usage:
//
//   const client = new WtwispClient('https://1.2.3.4:4433/wtwisp', {
//     serverCertHashBase64: '…',          // optional if same-origin (auto-fetch) or domain cert
//     username: 'wtwisp', password: '…',  // password-auth extension (0x02)
//     // pubkey: { username: 'me', privateKey: ed25519CryptoKey }, // extension (0x03)
//     onMotd: (msg) => console.log('server:', msg),
//   });
//   const tcp = await client.connectTCP('example.com', 443);
//   tcp.onData = (bytes) => console.log('got', bytes.length, 'bytes');
//   tcp.onClose = (reason) => console.log('closed', reason.toString(16));
//   tcp.send(new TextEncoder().encode('GET / HTTP/1.0\r\n\r\n'));
//   const udp = await client.connectUDP('8.8.8.8', 53);
//   udp.send(new Uint8Array([0, 1, 2]));
//
// Streams also expose Web Standard readable/writable streams
// (stream.readable / stream.writable) for integration with code that
// expects stream pairs. Cert pinning: when serverCertHashBase64 is
// omitted, the client tries to auto-fetch <origin>/wtwisp-hash.txt
// (the wtwisp server serves it with CORS *) and pins it — that is what
// makes IP-direct (no domain) use work with one line of code.

const WISP = { CONNECT: 0x01, DATA: 0x02, CONTINUE: 0x03, CLOSE: 0x04, INFO: 0x05 };
const EXT = { UDP: 0x01, PASSWORD_AUTH: 0x02, PUBKEY_AUTH: 0x03, MOTD: 0x04, STREAM_OPEN_CONFIRM: 0x05 };
const CLOSE_REASON = {
  UNSPECIFIED: 0x01, VOLUNTARY: 0x02, NETWORK_ERROR: 0x03, INCOMPATIBLE_EXTENSIONS: 0x04,
  INVALID_INFO: 0x41, UNREACHABLE: 0x42, CREATE_TIMEOUT: 0x43, REFUSED: 0x44,
  BLOCKED: 0x48, AUTH_PASSWORD: 0xc0, AUTH_SIGNATURE: 0xc1, AUTH_REQUIRED: 0xc2,
};
const MAX_TCP_DATA = 65536;

function u32le(n) {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, true);
  return b;
}
function encodeRecord(type, streamID, payload) {
  const pkt = new Uint8Array(5 + payload.length);
  pkt[0] = type;
  new DataView(pkt.buffer).setUint32(1, streamID, true);
  pkt.set(payload, 5);
  const out = new Uint8Array(4 + pkt.length);
  new DataView(out.buffer).setUint32(0, pkt.length, false);
  out.set(pkt, 4);
  return out;
}
function concatBytes(parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}
function buildInfo(extensions) {
  const parts = [Uint8Array.of(2, 1)]; // WISP v2.1
  for (const [id, payload] of extensions) parts.push(Uint8Array.of(id), u32le(payload.length), payload);
  return concatBytes(parts);
}
function parseExtensions(data) {
  const out = new Map();
  let off = 0;
  while (off < data.length) {
    if (off + 5 > data.length) throw new Error('truncated INFO extension');
    const id = data[off];
    const len = new DataView(data.buffer, data.byteOffset, data.byteLength).getUint32(off + 1, true);
    off += 5;
    if (off + len > data.length) throw new Error('truncated INFO extension payload');
    out.set(id, data.subarray(off, off + len));
    off += len;
  }
  return out;
}
function b64ToBytes(b64) {
  const bin = atob(String(b64).trim());
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

class WtwispStream {
  constructor(client, id, kind) {
    this._client = client;
    this.id = id;
    this.kind = kind; // 'tcp' | 'udp'
    this.closed = false;
    this.closeReason = null;
    this.onData = null;   // (Uint8Array) => void
    this.onClose = null;  // (reason:number) => void
    this._pending = [];           // DATA waiting for a readable consumer
    this._controller = null;
    this._unread = 0;             // chunks enqueued to readable, not yet pulled
    this._receivedSinceGrant = 0;
    this._lastGrantSent = client._bufferSize;
    this._sendCredit = client._bufferSize; // packets the server currently allows
    this._sendQueue = [];                  // TCP pieces waiting for credit
    this.readable = new ReadableStream({
      start: (controller) => {
        this._controller = controller;
        while (this._pending.length) {
          controller.enqueue(this._pending.shift());
          this._unread++;
        }
        this._maybeGrant();
      },
      pull: () => {
        if (this._unread > 0) this._unread--;
        this._maybeGrant();
      },
      cancel: () => this.close(),
    });
    this.writable = new WritableStream({
      write: (chunk) => this._write(new Uint8Array(chunk), false),
      close: () => this.close(),
    });
  }

  send(bytes) {
    if (this.closed) return;
    this._write(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes), this.kind === 'udp');
  }

  _write(bytes, datagram) {
    if (datagram) {
      this._client._sendPacket(WISP.DATA, this.id, bytes);
      return;
    }
    for (let off = 0; off < bytes.length; off += MAX_TCP_DATA) {
      this._sendQueue.push(bytes.subarray(off, Math.min(off + MAX_TCP_DATA, bytes.length)));
    }
    this._flushSend();
  }

  _flushSend() {
    if (this.kind !== 'tcp') return;
    while (this._sendQueue.length && this._sendCredit > 0 && !this.closed) {
      const piece = this._sendQueue.shift();
      this._sendCredit--;
      this._client._sendPacket(WISP.DATA, this.id, piece);
    }
  }

  _deliver(chunk) {
    if (this.closed) return;
    this._receivedSinceGrant++;
    if (this.onData) {
      this.onData(chunk);
    } else if (this._controller) {
      try { this._controller.enqueue(chunk); this._unread++; } catch { this._pending.push(chunk); }
    } else {
      this._pending.push(chunk);
    }
    this._maybeGrant();
  }

  _maybeGrant() {
    if (this.kind !== 'tcp' || this.closed) return;
    const half = Math.max(1, this._client._bufferSize >> 1);
    const inFlight = this._pending.length + this._unread;
    const remaining = Math.max(0, this._client._bufferSize - inFlight);
    if (this._receivedSinceGrant >= half || (inFlight === 0 && remaining !== this._lastGrantSent)) {
      this._receivedSinceGrant = 0;
      if (remaining !== this._lastGrantSent) {
        this._lastGrantSent = remaining;
        this._client._sendPacket(WISP.CONTINUE, this.id, u32le(remaining));
      }
    }
  }

  _handleContinue(remaining) {
    if (this.kind !== 'tcp') return;
    this._sendCredit = remaining; // CONTINUE resets the allowance
    this._flushSend();
  }

  _handleClose(reason) {
    if (this.closed) return;
    this.closed = true;
    this.closeReason = reason;
    this._sendQueue.length = 0;
    try { this._controller?.close(); } catch { /* ignore */ }
    if (this.onClose) { try { this.onClose(reason); } catch { /* ignore */ } }
  }

  close() {
    if (this.closed) return;
    this._client._sendPacket(WISP.CLOSE, this.id, Uint8Array.of(CLOSE_REASON.VOLUNTARY));
    this._handleClose(CLOSE_REASON.VOLUNTARY);
  }
}

class WtwispClient {
  constructor(url, opts = {}) {
    this._url = String(url);
    this._opts = opts;
    this._bufferSize = opts.bufferSize || 32;
    this._streams = new Map();
    this._pendingConnects = new Map();
    this._nextStreamID = 1; // client streams are odd-numbered by convention
    this._ready = false;
    this._openConfirm = false;
    this._udpSupported = false;
    this._transport = null;
    this._writer = null;
    this._failed = null;
    this._readyPromise = this._open();
    // Consumers may ignore the promise until first use; avoid unhandled rejections.
    this._readyPromise.catch(() => {});
  }

  get ready() { return this._readyPromise; }

  async _resolveHash() {
    const opt = this._opts.serverCertHashBase64 || this._opts.serverCertificateHashBase64 || '';
    if (opt) return b64ToBytes(opt);
    if (this._opts.autoHash === false) return null;
    try {
      const origin = new URL(this._url).origin;
      const res = await fetch(origin + '/wtwisp-hash.txt', { credentials: 'omit' });
      if (!res.ok) return null;
      const text = (await res.text()).trim();
      return text ? b64ToBytes(text) : null;
    } catch {
      return null;
    }
  }

  async _open() {
    const hash = await this._resolveHash();
    const wtOpts = hash ? { serverCertificateHashes: [{ algorithm: 'sha-256', value: hash }] } : {};
    const transport = new WebTransport(this._url, wtOpts);
    this._transport = transport;
    transport.closed.then(() => {
      if (!this._failed) this._fail(new Error('WebTransport session closed'));
    }).catch(() => {});
    await transport.ready;
    const stream = await transport.createBidirectionalStream();
    this._reader = stream.readable.getReader();
    this._writer = stream.writable.getWriter();
    this._recvBuffer = new Uint8Array(0);

    // Handshake: server speaks first (INFO). A server that instead opens
    // with CONTINUE(0) is v1 — accept that too, per spec interop.
    const first = await this._readPacket();
    if (!first) throw new Error('transport ended during handshake');
    if (first.type === WISP.CONTINUE && first.streamID === 0) {
      this._ready = true;
      this._packetLoop();
      return;
    }
    if (first.type !== WISP.INFO || first.streamID !== 0 || first.payload.length < 2) {
      throw new Error(`unexpected first packet type ${first.type}`);
    }
    const serverMajor = first.payload[0];
    if (serverMajor !== 2) throw new Error(`unsupported WISP major version ${serverMajor}`);
    const serverExts = parseExtensions(first.payload.subarray(2));
    const motd = serverExts.get(EXT.MOTD);
    if (motd && this._opts.onMotd) {
      try { this._opts.onMotd(new TextDecoder().decode(motd)); } catch { /* ignore */ }
    }
    this._udpSupported = serverExts.has(EXT.UDP);
    this._openConfirm = serverExts.has(EXT.STREAM_OPEN_CONFIRM) && this._opts.openConfirm !== false;

    const clientExts = [];
    if (this._udpSupported) clientExts.push([EXT.UDP, new Uint8Array(0)]);
    if (serverExts.has(EXT.PASSWORD_AUTH) && (this._opts.username || this._opts.password)) {
      const user = new TextEncoder().encode(this._opts.username || '');
      const pass = new TextEncoder().encode(this._opts.password || '');
      clientExts.push([EXT.PASSWORD_AUTH, concatBytes([Uint8Array.of(user.length), user, pass])]);
    }
    const pubkeyChallenge = serverExts.get(EXT.PUBKEY_AUTH);
    if (pubkeyChallenge && pubkeyChallenge.length >= 2 && this._opts.pubkey?.privateKey) {
      const challenge = pubkeyChallenge.subarray(2);
      const { username, privateKey } = this._opts.pubkey;
      const user = new TextEncoder().encode(username || '');
      const pubRaw = new Uint8Array(await privateKey.publicKey.exportKey('raw'));
      const pubHash = new Uint8Array(await crypto.subtle.digest('SHA-256', pubRaw));
      const sig = new Uint8Array(await crypto.subtle.sign(null, challenge, privateKey));
      clientExts.push([
        EXT.PUBKEY_AUTH,
        concatBytes([Uint8Array.of(user.length), user, Uint8Array.of(0x01), pubHash, sig]),
      ]);
    }
    if (this._openConfirm) clientExts.push([EXT.STREAM_OPEN_CONFIRM, new Uint8Array(0)]);
    this._sendPacket(WISP.INFO, 0, buildInfo(clientExts));

    const reply = await this._readPacket();
    if (!reply) throw new Error('transport ended during handshake');
    if (reply.type === WISP.CLOSE && reply.streamID === 0) {
      const reason = reply.payload[0] ?? CLOSE_REASON.UNSPECIFIED;
      const err = new Error(`server closed stream 0 during handshake (reason 0x${reason.toString(16)})`);
      err.closeReason = reason;
      throw err;
    }
    if (reply.type !== WISP.CONTINUE || reply.streamID !== 0) {
      throw new Error(`expected CONTINUE(0) handshake acceptance, got type ${reply.type}`);
    }
    this._ready = true;
    this._packetLoop();
  }

  _fail(err) {
    if (this._failed) return;
    this._failed = err;
    this._ready = false;
    for (const [id, pending] of this._pendingConnects) {
      pending.reject(err);
      this._streams.get(id)?._handleClose(CLOSE_REASON.NETWORK_ERROR);
    }
    this._pendingConnects.clear();
    for (const st of this._streams.values()) st._handleClose(CLOSE_REASON.NETWORK_ERROR);
    this._streams.clear();
  }

  _sendPacket(type, streamID, payload) {
    if (!this._writer || this._failed) return;
    const record = encodeRecord(type, streamID, payload);
    this._writer.write(record).catch(() => {
      this._fail(new Error('WebTransport stream write failed'));
    });
  }

  async _readExact(n) {
    while (this._recvBuffer.length < n) {
      const { done, value } = await this._reader.read();
      if (done) return null;
      const merged = new Uint8Array(this._recvBuffer.length + value.length);
      merged.set(this._recvBuffer, 0);
      merged.set(value, this._recvBuffer.length);
      this._recvBuffer = merged;
    }
    const out = this._recvBuffer.subarray(0, n);
    this._recvBuffer = this._recvBuffer.subarray(n);
    return out;
  }

  async _readPacket() {
    const head = await this._readExact(4);
    if (!head) return null;
    const len = new DataView(head.buffer, head.byteOffset, head.byteLength).getUint32(0, false);
    const raw = await this._readExact(len);
    if (!raw) return null;
    const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
    return { type: raw[0], streamID: view.getUint32(1, true), payload: raw.subarray(5) };
  }

  async _packetLoop() {
    try {
      for (;;) {
        const pkt = await this._readPacket();
        if (!pkt) break;
        this._handlePacket(pkt);
      }
    } catch { /* fall through to fail */ }
    this._fail(new Error('WebTransport stream ended'));
  }

  _handlePacket(pkt) {
    const { type, streamID, payload } = pkt;
    if (type === WISP.DATA) {
      this._streams.get(streamID)?._deliver(payload);
    } else if (type === WISP.CONTINUE) {
      if (streamID === 0) return;
      const remaining = payload.length >= 4
        ? new DataView(payload.buffer, payload.byteOffset, payload.byteLength).getUint32(0, true)
        : this._bufferSize;
      const pending = this._pendingConnects.get(streamID);
      if (pending) {
        this._pendingConnects.delete(streamID);
        pending.resolve(pending.stream);
      }
      this._streams.get(streamID)?._handleContinue(remaining);
    } else if (type === WISP.CLOSE) {
      const reason = payload[0] ?? CLOSE_REASON.UNSPECIFIED;
      if (streamID === 0) {
        const err = new Error(`server closed the session (reason 0x${reason.toString(16)})`);
        err.closeReason = reason;
        this._fail(err);
        return;
      }
      const pending = this._pendingConnects.get(streamID);
      if (pending) {
        this._pendingConnects.delete(streamID);
        const err = new Error(`stream ${streamID} closed before open (reason 0x${reason.toString(16)})`);
        err.closeReason = reason;
        pending.reject(err);
      }
      const st = this._streams.get(streamID);
      if (st) {
        st._handleClose(reason);
        this._streams.delete(streamID);
      }
    }
    // INFO after handshake and unknown types: ignore.
  }

  async connectTCP(host, port) {
    await this._readyPromise;
    return this._connect('tcp', String(host), port | 0);
  }

  async connectUDP(host, port) {
    await this._readyPromise;
    return this._connect('udp', String(host), port | 0);
  }

  // wisp-js style snake_case aliases.
  connect_tcp(host, port) { return this.connectTCP(host, port); }
  connect_udp(host, port) { return this.connectUDP(host, port); }

  async _connect(kind, host, port) {
    if (this._failed) throw this._failed;
    if (kind === 'udp' && !this._udpSupported) {
      // Server did not advertise UDP. Some servers still accept CONNECT
      // udp; send it and let a CLOSE tell us — but only if user insists
      // via opts.allowUnadvertisedUdp. Default: fail fast.
      if (!this._opts.allowUnadvertisedUdp) {
        const err = new Error('server does not advertise the UDP extension');
        err.closeReason = CLOSE_REASON.INVALID_INFO;
        throw err;
      }
    }
    const id = this._nextStreamID;
    this._nextStreamID += 2;
    const streamType = kind === 'tcp' ? 0x01 : 0x02;
    const hostBytes = new TextEncoder().encode(host);
    const payload = concatBytes([Uint8Array.of(streamType, port & 0xff, (port >> 8) & 0xff), hostBytes]);
    const stream = new WtwispStream(this, id, kind);
    this._streams.set(id, stream);
    this._sendPacket(WISP.CONNECT, id, payload);
    // Grant the server its per-stream send credit.
    this._sendPacket(WISP.CONTINUE, id, u32le(this._bufferSize));
    if (kind === 'tcp' && this._openConfirm) {
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          this._pendingConnects.delete(id);
          reject(new Error(`timed out waiting for stream-open confirmation (stream ${id})`));
        }, this._opts.openConfirmTimeoutMs || 15000);
        this._pendingConnects.set(id, {
          stream,
          resolve: (v) => { clearTimeout(timer); resolve(v); },
          reject: (e) => { clearTimeout(timer); reject(e); },
        });
      });
    }
    return stream;
  }

  close() {
    if (this._failed) return;
    this._sendPacket(WISP.CLOSE, 0, Uint8Array.of(CLOSE_REASON.VOLUNTARY));
    try { this._transport?.close(); } catch { /* ignore */ }
    this._fail(new Error('client closed'));
  }
}

if (typeof globalThis !== 'undefined') {
  globalThis.WtwispClient = WtwispClient;
  globalThis.WtwispStream = WtwispStream;
}
