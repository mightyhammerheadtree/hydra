// Manual-transport pulsar-wisp client for benching (same approach as
// pulsar-wisp/test.mjs: raw werift transports, browser-passive DTLS role,
// SCTP initiated by this side via ice role 'controlling').
import dgram from 'node:dgram';
import { randomBytes } from 'node:crypto';
import {
  Event, Message, RTCDataChannel, RTCDataChannelParameters, RTCCertificate,
  RTCDtlsFingerprint, RTCDtlsParameters, RTCDtlsTransport, RTCSctpTransport,
  classes, methods,
} from 'werift';
import { loadOrCreateCert } from '../wtws/cert.mjs';
import { WispSession, DEFAULT_UFRAG, DEFAULT_PWD, DEFAULT_SCTP_PORT } from '../pulsar-wisp/client/wisp.js';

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

export async function connectPwClient(host, port, fingerprint) {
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
  req.setAttribute('USERNAME', `clientx:${DEFAULT_UFRAG}`);
  req.addMessageIntegrity(DEFAULT_PWD);
  req.addFingerprint();
  socket.send(req.bytes, port, host);
  await Promise.race([
    new Promise((res) => waiters.push(res)),
    sleep(5000).then(() => { if (!sawStun) throw new Error('pwclient: no STUN response'); }),
  ]);

  const clientCert = loadOrCreateCert({ keyFile: '/tmp/pw-bench-client-key.pem', certFile: '/tmp/pw-bench-client-cert.pem' });
  const certificate = new RTCCertificate(clientCert.keyPem, clientCert.certPem, { hash: 4, signature: 3 });
  const dtls = new RTCDtlsTransport(
    { dtls: { keys: { certPem: clientCert.certPem, keyPem: clientCert.keyPem, signatureHash: { hash: 4, signature: 3 } } }, debug: {} },
    { connection: transport, role: 'controlling' },
    certificate,
    [7, 1],
  );
  dtls.setRemoteParams(new RTCDtlsParameters([new RTCDtlsFingerprint('sha-256', fingerprint)], 'server'));
  dtls.role = 'server';
  const sctp = new RTCSctpTransport(DEFAULT_SCTP_PORT);
  sctp.setDtlsTransport(dtls);
  await dtls.start();
  await sctp.start(DEFAULT_SCTP_PORT);

  const channel = new RTCDataChannel(sctp, new RTCDataChannelParameters({
    label: 'wisp', ordered: true, id: 0, negotiated: true,
  }));
  const session = new WispSession({ close() {} }, channel);
  channel.onmessage = (e) => session._handleMessage(e.data);
  const deadline = Date.now() + 10000;
  while ((channel.readyState !== 'open' || session.initialBuffer <= 0) && Date.now() < deadline) {
    await sleep(20);
  }
  if (channel.readyState !== 'open' || session.initialBuffer <= 0) {
    throw new Error('pwclient: handshake incomplete');
  }
  session._pwClose = async () => {
    try { channel.close(); } catch { /* ignore */ }
    try { await sctp.stop(); } catch { /* ignore */ }
    try { await dtls.stop(); } catch { /* ignore */ }
    transport.close();
    try { socket.close(); } catch { /* ignore */ }
  };
  return session;
}
