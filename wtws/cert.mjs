// Self-signed certificate generation for WTWS (zero dependencies).
//
// Browsers accept a WebTransport server with an untrusted certificate
// only via `serverCertificateHashes` pinning, which requires the cert
// to be valid now and expire within ~two weeks. We therefore mint a
// short-lived cert aligned to whole weeks (+13 days, stable hash for a
// week at a time — same trick as upstream webtransport-go's example),
// backed by a persisted EC P-256 key (wtws-key.pem, 0600) so the hash
// survives restarts within the week. If you serve a real certificate
// (--cert/--key), clients don't need pinning at all.
import { generateKeyPairSync, createPrivateKey, createPublicKey, createHash, sign as cryptoSign } from 'node:crypto';
import { readFileSync, writeFileSync, existsSync, statSync } from 'node:fs';

// --- minimal DER encoder ----------------------------------------------------
function derLen(n) {
  if (n < 128) return Buffer.from([n]);
  const bytes = [];
  for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function tlv(tag, content) {
  return Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
}
const seq = (...parts) => tlv(0x30, Buffer.concat(parts));
const set = (...parts) => tlv(0x31, Buffer.concat(parts));
const oid = (arcs) => {
  const out = [40 * arcs[0] + arcs[1]];
  for (const arc of arcs.slice(2)) {
    const enc = [arc & 0x7f];
    for (let v = arc >> 7; v > 0; v >>= 7) enc.unshift((v & 0x7f) | 0x80);
    out.push(...enc);
  }
  return tlv(0x06, Buffer.from(out));
};
const integer = (buf) => {
  let b = Buffer.from(buf);
  while (b.length > 1 && b[0] === 0x00 && (b[1] & 0x80) === 0) b = b.subarray(1);
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0x00]), b]);
  return tlv(0x02, b);
};
const intVal = (n) => integer(Buffer.from([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]));
const utf8 = (s) => tlv(0x0c, Buffer.from(s, 'utf8'));
const utcTime = (d) => {
  const p = (x) => String(x).padStart(2, '0');
  const s = `${p(d.getUTCFullYear() % 100)}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`;
  return tlv(0x17, Buffer.from(s, 'ascii'));
};
const bitString = (content) => tlv(0x03, Buffer.concat([Buffer.from([0x00]), content]));
const octetString = (content) => tlv(0x04, content);
const boolTrue = tlv(0x01, Buffer.from([0xff]));
const ctx = (n, content, constructed = true) => tlv(0xa0 | n, content);

const OID = {
  cn: [2, 5, 4, 3],
  ecPublicKey: [1, 2, 840, 10045, 2, 1],
  prime256v1: [1, 2, 840, 10045, 3, 1, 7],
  ecdsaSha256: [1, 2, 840, 10045, 4, 3, 2],
  basicConstraints: [2, 5, 29, 19],
  keyUsage: [2, 5, 29, 15],
  extKeyUsage: [2, 5, 29, 37],
  subjectAltName: [2, 5, 29, 17],
  serverAuth: [1, 3, 6, 1, 5, 5, 7, 3, 1],
};

function nameCN(cn) {
  return seq(set(seq(oid(OID.cn), utf8(cn))));
}
function algIdEcdsaSha256() {
  return seq(oid(OID.ecdsaSha256));
}
function extension(oidArcs, critical, valueDer) {
  const parts = [oid(oidArcs)];
  if (critical) parts.push(boolTrue);
  parts.push(octetString(valueDer));
  return seq(...parts);
}
function weekWindow(now = new Date()) {
  const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
  const dow = (d.getUTCDay() + 6) % 7; // Monday = 0
  d.setUTCDate(d.getUTCDate() - dow - 1); // start Sunday-ish with a day of clock-skew slack
  const until = new Date(d.getTime() + 14 * 24 * 3600 * 1000);
  return { from: d, until };
}

/**
 * Build a self-signed DER certificate for `privateKey` (EC P-256).
 * `spkiDer` is the subjectPublicKeyInfo DER (from key export).
 */
export function buildSelfSignedCert({ privateKey, spkiDer, commonName = 'localhost', sanDns = ['localhost'], sanIps = ['127.0.0.1', '::1'], now = new Date() }) {
  const { from, until } = weekWindow(now);
  const algId = algIdEcdsaSha256();
  const name = nameCN(commonName);

  const sanParts = [];
  for (const h of sanDns) sanParts.push(tlv(0x82, Buffer.from(h, 'ascii'))); // dNSName [2]
  for (const ip of sanIps) {
    const bytes = ip.includes(':') ? ipv6ToBytes(ip) : Buffer.from(ip.split('.').map(Number));
    sanParts.push(tlv(0x87, bytes)); // iPAddress [7]
  }
  const extensions = seq(
    extension(OID.basicConstraints, true, seq()), // CA:false (empty SEQUENCE)
    extension(OID.keyUsage, true, tlv(0x03, Buffer.from([0x07, 0x80]))), // digitalSignature only
    extension(OID.extKeyUsage, false, seq(oid(OID.serverAuth))),
    extension(OID.subjectAltName, false, seq(...sanParts)),
  );

  const tbs = seq(
    ctx(0, integer(Buffer.from([2]))), // version v3
    intVal(Math.floor(from.getTime() / 1000)),
    algId,
    name,
    seq(utcTime(from), utcTime(until)),
    name,
    spkiDer,
    ctx(3, extensions),
  );
  const signature = cryptoSign('sha256', tbs, privateKey); // DER ECDSA-Sig-Value
  return seq(tbs, algId, bitString(signature));
}

function ipv6ToBytes(ip) {
  const [head, tail] = ip.split('::');
  const headParts = head ? head.split(':').filter(Boolean) : [];
  const tailParts = tail ? tail.split(':').filter(Boolean) : [];
  const missing = 8 - headParts.length - tailParts.length;
  const groups = [...headParts, ...Array(Math.max(0, missing)).fill('0'), ...tailParts];
  const out = Buffer.alloc(16);
  groups.slice(0, 8).forEach((g, i) => out.writeUInt16BE(parseInt(g, 16) || 0, i * 2));
  return out;
}

function pemEncode(label, der) {
  const b64 = der.toString('base64');
  const lines = b64.match(/.{1,64}/g).join('\n');
  return `-----BEGIN ${label}-----\n${lines}\n-----END ${label}-----\n`;
}

export function certHashB64(der) {
  return createHash('sha256').update(der).digest('base64').replace(/=+$/, '');
}

/**
 * Load the persisted key (or create one) and mint/return the current
 * self-signed cert. Returns { certPem, keyPem, hashB64, der }.
 */
export function loadOrCreateCert({ keyFile = 'wtws-key.pem', certFile = 'wtws-cert.pem', certOut = true } = {}) {
  let privateKey;
  let keyPem;
  if (existsSync(keyFile)) {
    keyPem = readFileSync(keyFile, 'utf8');
    privateKey = createPrivateKey(keyPem);
  } else {
    const pair = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    privateKey = pair.privateKey;
    keyPem = privateKey.export({ format: 'pem', type: 'pkcs8' });
    writeFileSync(keyFile, keyPem, { mode: 0o600 });
  }
  const spkiDer = createPublicKey(privateKey).export({ format: 'der', type: 'spki' });
  // Reuse the persisted cert while it is fresh (<5 days old; minted
  // certs live ~13 days, so ≥8 remain — inside browsers' <14-day
  // pinning window). Node's ECDSA signing is randomized, so re-minting
  // would change the hash on every restart; reuse keeps it stable.
  if (certFile && existsSync(certFile)) {
    try {
      const ageMs = Date.now() - statSync(certFile).mtimeMs;
      if (ageMs < 5 * 24 * 3600 * 1000) {
        const pem = readFileSync(certFile, 'utf8');
        const b64 = pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
        const der = Buffer.from(b64, 'base64');
        if (der.length > 0) return { certPem: pem, keyPem, hashB64: certHashB64(der), der };
      }
    } catch { /* fall through to mint */ }
  }
  const der = buildSelfSignedCert({ privateKey, spkiDer });
  const certPem = pemEncode('CERTIFICATE', der);
  if (certOut && certFile) {
    try { writeFileSync(certFile, certPem, { mode: 0o644 }); } catch { /* best effort */ }
  }
  return { certPem, keyPem, hashB64: certHashB64(der), der };
}
