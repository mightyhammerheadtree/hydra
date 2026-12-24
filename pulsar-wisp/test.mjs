// pulsar-wisp tests: WISP codec units + full loopback integration.
//
// The integration client uses werift *transports* directly (manual STUN
// request + DTLS/SCTP wiring, browser-passive role) instead of
// RTCPeerConnection: this sandbox has no non-loopback interface for ICE
// gathering (browsers do). Everything server-side is exercised for real;
// the browser-only part (accepting the crafted SDP answer) is Pulsar's
// proven-in-production trick and is covered by shape assertions below.
// Run: node pulsar-wisp/test.mjs
import net from 'node:net';
import http from 'node:http';
import dgram from 'node:dgram';
import { randomBytes, createHash } from 'node:crypto';
import {
  Event, Message, RTCDataChannel, RTCDataChannelParameters,
  RTCCertificate, RTCDtlsFingerprint, RTCDtlsParameters, RTCDtlsTransport, RTCSctpTransport,
  classes, methods,
} from 'werift';
import { loadOrCreateCert } from '../wtws/cert.mjs';
import { createPwServer } from './server.mjs';
import {
  WISP, encodePacket, decodePacket, encodeConnect, decodeConnect,
  encodeContinue, decodeContinue, encodeClose, craftAnswerSdp,
  WispSession, DEFAULT_UFRAG, DEFAULT_PWD, DEFAULT_SCTP_PORT,
} from './client/wisp.js';

function assert(cond, msg) {
  if (!cond) { console.error('FAIL:', msg); process.exit(1); }
}
const sha256 = (b) => createHash('sha256').update(b).digest('hex');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// --- codec units ---------------------------------------------------------------------
{
  const c = encodeConnect(0x01020304, 'tcp', 'example.com', 8080);
  assert(c[0] === WISP.CONNECT, 'codec: CONNECT type byte');
  assert(c[1] === 0x04 && c[2] === 0x03 && c[3] === 0x02 && c[4] === 0x01, 'codec: streamID little-endian');
  const d = decodeConnect(decodePacket(c).payload);
  assert(d.kind === 'tcp' && d.port === 8080 && d.host === 'example.com', 'codec: CONNECT roundtrip');

  const u = decodeConnect(decodePacket(encodeConnect(7, 'udp', '::1', 9999)).payload);
  assert(u.kind === 'udp' && u.port === 9999 && u.host === '::1', 'codec: CONNECT udp roundtrip');

  const cont = encodeContinue(0, 32);
  assert(decodePacket(cont).streamId === 0, 'codec: stream-0 CONTINUE');
  assert(decodeContinue(decodePacket(cont).payload) === 32, 'codec: CONTINUE value LE roundtrip');

  const data = encodePacket(WISP.DATA, 9, new TextEncoder().encode('hi'));
  const dp = decodePacket(data);
  assert(dp.type === WISP.DATA && dp.streamId === 9 && new TextDecoder().decode(dp.payload) === 'hi', 'codec: DATA roundtrip');

  const cl = encodeClose(3, 0x44);
  const cp = decodePacket(cl);
  assert(cp.type === WISP.CLOSE && cp.payload[0] === 0x44, 'codec: CLOSE reason');
  console.log('ok: wisp codec');
}

// --- crafted SDP shape (browser acceptance is Pulsar-proven; guard the shape) -------
{
  const sdp = craftAnswerSdp({ host: '203.0.113.7', port: 4393, fingerprint: 'AA:BB' });
  for (const needle of [
    'm=application 4393 UDP/DTLS/SCTP webrtc-datachannel',
    'c=IN IP4 203.0.113.7',
    `a=ice-ufrag:${DEFAULT_UFRAG}`,
    `a=ice-pwd:${DEFAULT_PWD}`,
    'a=fingerprint:sha-256 AA:BB',
    'a=setup:active',
    `a=sctp-port:${DEFAULT_SCTP_PORT}`,
  ]) {
    assert(sdp.includes(needle), `crafted SDP contains: ${needle}`);
  }
  assert(sdp.endsWith('\r\n'), 'crafted SDP ends with CRLF (Chrome GetLine quirk)');
  console.log('ok: crafted answer SDP shape');
}

// --- manual-transport client (browser stand-in) ---------------------------------------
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

async function connectManual(host, port, fingerprint) {
  const socket = dgram.createSocket({ type: 'udp4', reuseAddr: true });
  await new Promise((res, rej) => { socket.once('error', rej); socket.bind(0, '127.0.0.1', res); });
  const transport = new ClientTransport(socket, port);
  let sawStunResponse = false;
  const stunWaiters = [];
  socket.on('message', (msg) => {
    if (msg[0] > 19 && msg[0] < 64) transport.onPacket(msg);
    else if (!sawStunResponse) { sawStunResponse = true; for (const w of stunWaiters.splice(0)) w(); }
  });

  // STUN binding request (username/integrity ignored by server, sent for realism)
  const req = new Message(methods.BINDING, classes.REQUEST, randomBytes(12));
  req.setAttribute('USERNAME', `clientx:${DEFAULT_UFRAG}`);
  req.addMessageIntegrity(DEFAULT_PWD);
  req.addFingerprint();
  socket.send(req.bytes, port, host);
  await Promise.race([
    new Promise((res) => stunWaiters.push(res)),
    sleep(5000).then(() => { if (!sawStunResponse) throw new Error('no STUN response from server'); }),
  ]);

  const clientCert = loadOrCreateCert({ keyFile: '/tmp/pw-client-key.pem', certFile: '/tmp/pw-client-cert.pem' });
  const certificate = new RTCCertificate(clientCert.keyPem, clientCert.certPem, { hash: 4, signature: 3 });
  const dtls = new RTCDtlsTransport(
    { dtls: { keys: { certPem: clientCert.certPem, keyPem: clientCert.keyPem, signatureHash: { hash: 4, signature: 3 } } }, debug: {} },
    // role 'controlling' makes werift's SCTP layer the INIT initiator,
    // mirroring a real browser (which initiates SCTP in the Pulsar flow).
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
    await sleep(25);
  }
  if (channel.readyState !== 'open' || session.initialBuffer <= 0) {
    throw new Error(`manual client handshake incomplete (channel=${channel.readyState}, initialBuffer=${session.initialBuffer})`);
  }
  const close = async () => {
    try { channel.close(); } catch { /* ignore */ }
    try { await sctp.stop(); } catch { /* ignore */ }
    try { await dtls.stop(); } catch { /* ignore */ }
    transport.close();
    try { socket.close(); } catch { /* ignore */ }
  };
  return { session, close };
}

// --- integration ---------------------------------------------------------------------
async function main() {
  const guard = setTimeout(() => { console.error('FAIL: global timeout'); process.exit(1); }, 60000);

  const tcpEcho = net.createServer((s) => s.pipe(s));
  await new Promise((r) => tcpEcho.listen(0, '127.0.0.1', r));
  const tcpPort = tcpEcho.address().port;

  const httpSrv = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('hello-http');
  });
  await new Promise((r) => httpSrv.listen(0, '127.0.0.1', r));
  const httpPort = httpSrv.address().port;

  const udpEcho = dgram.createSocket('udp4');
  udpEcho.on('message', (m, ri) => udpEcho.send(m, ri.port, ri.address));
  await new Promise((r) => udpEcho.bind(0, '127.0.0.1', r));
  const udpPort = udpEcho.address().port;

  const cert = loadOrCreateCert({ keyFile: '/tmp/pw-test-key.pem', certFile: '/tmp/pw-test-cert.pem' });
  const server = await createPwServer({ port: 0, host: '127.0.0.1', cert });
  console.log(`ok: server listening 127.0.0.1:${server.port} fingerprint ${server.fingerprint.slice(0, 17)}…`);

  const { session, close } = await connectManual('127.0.0.1', server.port, server.fingerprint);
  assert(session.initialBuffer > 0, 'handshake: stream-0 CONTINUE received');
  console.log('ok: STUN + DTLS + SCTP + wisp version handshake');

  {
    const s = session.openTCP('127.0.0.1', tcpPort);
    const got = new Promise((res) => { s.onData = res; });
    await s.send('hello-wisp');
    const bytes = await got;
    assert(new TextDecoder().decode(bytes) === 'hello-wisp', 'tcp echo payload');
    s.close();
    console.log('ok: TCP echo through WISP stream');
  }

  {
    const s = session.openTCP('127.0.0.1', httpPort);
    const chunks = [];
    const closed = new Promise((res) => { s.onClose = res; });
    s.onData = (b) => chunks.push(b);
    await s.send('GET / HTTP/1.0\r\n\r\n');
    await Promise.race([closed, new Promise((_, rej) => setTimeout(() => rej(new Error('http close timeout')), 10000))]);
    const text = new TextDecoder().decode(Buffer.concat(chunks.map((c) => Buffer.from(c))));
    assert(text.includes('200') && text.includes('hello-http'), `http GET roundtrip (got: ${text.slice(0, 60)})`);
    console.log('ok: HTTP GET through WISP TCP');
  }

  {
    const s = session.openUDP('127.0.0.1', udpPort);
    const got = new Promise((res, rej) => {
      s.onData = res;
      s.onClose = (r) => rej(new Error('udp stream closed reason 0x' + r.toString(16)));
      setTimeout(() => rej(new Error('udp timeout')), 8000);
    });
    await s.send('ping-udp');
    const bytes = await got;
    assert(new TextDecoder().decode(bytes) === 'ping-udp', 'udp echo payload');
    s.close();
    console.log('ok: UDP echo through WISP stream');
  }

  {
    const big = Buffer.alloc(300_000);
    for (let i = 0; i < big.length; i++) big[i] = i % 251;
    const s = session.openTCP('127.0.0.1', tcpPort);
    const chunks = [];
    let total = 0;
    const done = new Promise((res) => {
      s.onData = (b) => { chunks.push(Buffer.from(b)); total += b.length; if (total >= big.length) res(); };
    });
    await s.send(new Uint8Array(big));
    await Promise.race([done, new Promise((_, rej) => setTimeout(() => rej(new Error('big transfer timeout')), 30000))]);
    const received = Buffer.concat(chunks);
    assert(received.length === big.length && sha256(received) === sha256(big), 'large payload byte-identical (300KB)');
    s.close();
    console.log('ok: 300KB TCP transfer (chunking + CONTINUE credits)');
  }

  {
    const s = session.openTCP('127.0.0.1', 1);
    const reason = await new Promise((res, rej) => {
      s.onClose = res;
      setTimeout(() => rej(new Error('refused close timeout')), 10000);
    });
    assert(reason === 0x44, `refused stream CLOSE reason 0x44 (got 0x${reason.toString(16)})`);
    console.log('ok: refused dial -> WISP CLOSE 0x44');
  }

  await close();
  server.close();
  tcpEcho.close();
  httpSrv.close();
  udpEcho.close();
  clearTimeout(guard);
  console.log('\nALL PULSAR-WISP TESTS PASSED');
  process.exit(0);
}

main().catch((e) => { console.error('FAIL:', e); process.exit(1); });
