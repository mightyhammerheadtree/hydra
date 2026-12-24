// Bench client for the Pulsar Direct protocol — a manual-transport port of
// upstream's browser client (packages/client/lib/connection/direct.ts):
// STUN binding request, crafted server SDP equivalents (fixed Pulsar creds
// + fingerprint), keepalive channel, then per-socket label channels.
// Browsers run this over RTCPeerConnection; in Node we drive werift
// transports directly (same pattern as pulsar-wisp/test.mjs), which is the
// same SCTP/DTLS stack either way.
import dgram from 'node:dgram';
import { randomBytes } from 'node:crypto';
import {
  Event, Message, RTCDataChannel, RTCDataChannelParameters, RTCCertificate,
  RTCDtlsFingerprint, RTCDtlsParameters, RTCDtlsTransport, RTCSctpTransport,
  classes, methods,
} from 'werift';
import { loadOrCreateCert } from '../../wtws/cert.mjs';
import { PULSAR_FINGERPRINT, PULSAR_PWD, PULSAR_UFRAG, KEEPALIVE_LABEL, SOCKET_PREFIX } from './server.mjs';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

class ClientTransport {
  constructor(socket, peerPort) {
    this.socket = socket;
    this.peerPort = peerPort;
    this.onData = new Event();
    this.closed = false;
  }
  onPacket(buf) {
    if (this.closed) return;
    if (buf[0] > 19 && buf[0] < 64) this.onData.execute(buf);
  }
  send = (data) => {
    if (!this.closed) this.socket.send(data, this.peerPort, '127.0.0.1');
  };
  close() { this.closed = true; }
}

async function waitChannelOpen(channel, label = 'channel', timeoutMs = 10000) {
  const deadline = Date.now() + timeoutMs;
  while (channel.readyState !== 'open') {
    if (Date.now() > deadline) throw new Error('pulsarbench: ' + label + ' open timeout');
    await sleep(10);
  }
}

export async function connectPulsar(host, port) {
  const socket = dgram.createSocket({ type: 'udp4', reuseAddr: true });
  await new Promise((res, rej) => { socket.once('error', rej); socket.bind(0, '127.0.0.1', res); });
  const transport = new ClientTransport(socket, port);
  let sawStun = false;
  const waiters = [];
  socket.on('message', (msg) => {
    if (msg[0] > 19 && msg[0] < 64) transport.onPacket(msg);
    else if (!sawStun) { sawStun = true; for (const w of waiters.splice(0)) w(); }
  });

  const req = new Message(methods.BINDING, classes.REQUEST, randomBytes(12));
  req.setAttribute('USERNAME', `bench:${PULSAR_UFRAG}`);
  req.addMessageIntegrity(PULSAR_PWD);
  req.addFingerprint();
  socket.send(req.bytes, port, host);
  await Promise.race([
    new Promise((res) => waiters.push(res)),
    sleep(5000).then(() => { if (!sawStun) throw new Error('pulsarbench: no STUN response'); }),
  ]);

  const clientCert = loadOrCreateCert({ keyFile: '/tmp/pulsar-bench-client-key.pem', certFile: '/tmp/pulsar-bench-client-cert.pem' });
  const certificate = new RTCCertificate(clientCert.keyPem, clientCert.certPem, { hash: 4, signature: 3 });
  const dtls = new RTCDtlsTransport(
    { dtls: { keys: { certPem: clientCert.certPem, keyPem: clientCert.keyPem, signatureHash: { hash: 4, signature: 3 } } }, debug: {} },
    { connection: transport, role: 'controlling' },
    certificate,
    [7, 1],
  );
  dtls.setRemoteParams(new RTCDtlsParameters([new RTCDtlsFingerprint('sha-256', PULSAR_FINGERPRINT)], 'server'));
  dtls.role = 'server';
  const sctp = new RTCSctpTransport(5000);
  sctp.setDtlsTransport(dtls);
  await dtls.start();
  await sctp.start(5000);

  // Keepalive channel (browser: createDataChannel('keepalive'), DCEP).
  const keepalive = new RTCDataChannel(sctp, new RTCDataChannelParameters({
    label: KEEPALIVE_LABEL, ordered: true,
  }));
  await waitChannelOpen(keepalive, 'keepalive');

  let closed = false;
  return {
    keepalive,
    async openSocket(targetHost, targetPort) {
      const channel = new RTCDataChannel(sctp, new RTCDataChannelParameters({
        label: `${SOCKET_PREFIX}${targetHost}:${targetPort}`, ordered: true,
      }));
      const wrapper = {
        channel,
        onData: null,
        onClose: null,
        send(data) { channel.send(data); },
        get bufferedAmount() { return channel.bufferedAmount ?? 0; },
        close() { try { channel.close(); } catch { /* ignore */ } },
      };
      channel.onmessage = (e) => {
        let bytes = e.data;
        if (bytes instanceof ArrayBuffer) bytes = new Uint8Array(bytes);
        else if (ArrayBuffer.isView(bytes)) bytes = new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);
        if (wrapper.onData) wrapper.onData(bytes);
      };
      channel.onclose = () => { if (wrapper.onClose) wrapper.onClose(); };
      await waitChannelOpen(channel, 'socket ' + channel.label);
      return wrapper;
    },
    async close() {
      if (closed) return;
      closed = true;
      try { keepalive.close(); } catch { /* ignore */ }
      try { await sctp.stop(); } catch { /* ignore */ }
      try { await dtls.stop(); } catch { /* ignore */ }
      transport.close();
      try { socket.close(); } catch { /* ignore */ }
    },
  };
}
