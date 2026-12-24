// WAN reachability helpers — Pulsar-style "just works across WiFis":
// detect the public IP (STUN) and ask the router for a UDP port mapping
// (UPnP IGD). Everything here is best-effort: functions resolve to
// null/false on any failure and never throw, so the server can print
// reachability hints at startup without ever failing to start.
import dgram from 'node:dgram';
import http from 'node:http';
import os from 'node:os';

export interface StunResult { ip: string; port: number }
export interface ReachInfo { lan: string[]; publicIp: string | null; mapped: boolean }

const STUN_SERVERS = ['stun.l.google.com', 'stun1.l.google.com'];

// --- STUN (RFC 5389 Binding) public-IP detection -------------------------

function stunQuery(server: string, port = 19302, ms = 1500): Promise<StunResult | null> {
  return new Promise((resolve) => {
    const sock = dgram.createSocket('udp4');
    const txn = Buffer.from(Array.from({ length: 12 }, () => Math.floor(Math.random() * 256)));
    const req = Buffer.alloc(20);
    req.writeUInt32BE(0x00010000, 0); // Binding request
    req.writeUInt32BE(0x2112a442, 4); // magic cookie
    txn.copy(req, 8);
    let done = false;
    const finish = (v: StunResult | null): void => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { sock.close(); } catch { /* ignore */ }
      resolve(v);
    };
    const timer = setTimeout(() => finish(null), ms);
    sock.once('error', () => finish(null));
    sock.once('message', (msg) => {
      try {
        if (msg.length < 20 || msg.readUInt16BE(0) !== 0x0101) return finish(null);
        if (!msg.subarray(8, 20).equals(txn)) return finish(null);
        let off = 20;
        while (off + 4 <= msg.length) {
          const type = msg.readUInt16BE(off);
          const len = msg.readUInt16BE(off + 2);
          const val = msg.subarray(off + 4, off + 4 + len);
          if (type === 0x0020 && len >= 8) { // XOR-MAPPED-ADDRESS
            const p = val.readUInt16BE(2) ^ 0x2112;
            const ip = [0, 1, 2, 3].map((i) => val[4 + i] ^ [0x21, 0x12, 0xa4, 0x42][i]).join('.');
            return finish({ ip, port: p });
          }
          if (type === 0x0001 && len >= 8) { // MAPPED-ADDRESS (classic)
            return finish({ ip: [4, 5, 6, 7].map((i) => val[i]).join('.'), port: val.readUInt16BE(2) });
          }
          off += 4 + len + (len % 2);
        }
        finish(null);
      } catch { finish(null); }
    });
    sock.send(req, port, server, () => {});
  });
}

/** Best-effort public (WAN) IP detection via STUN. Null if unreachable. */
export async function publicIp(): Promise<StunResult | null> {
  for (const s of STUN_SERVERS) {
    const r = await stunQuery(s).catch(() => null);
    if (r) return r;
  }
  return null;
}

/** Non-internal IPv4 addresses of this host (LAN interfaces). */
export function localAddresses(): string[] {
  const out: string[] = [];
  for (const list of Object.values(os.networkInterfaces())) {
    for (const ni of list || []) {
      if (ni.family === 'IPv4' && !ni.internal) out.push(ni.address);
    }
  }
  return out;
}

// --- UPnP IGD: SSDP discovery + AddPortMapping ---------------------------

function httpRequestText(
  method: string,
  urlStr: string,
  body: string | null,
  headers: Record<string, string>,
  ms = 2000,
): Promise<{ status: number; text: string }> {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const req = http.request(
      { method, hostname: u.hostname, port: u.port || 80, path: u.pathname + u.search, headers },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => resolve({ status: res.statusCode || 0, text: Buffer.concat(chunks).toString('utf8') }));
      },
    );
    req.setTimeout(ms, () => { req.destroy(new Error('timeout')); });
    req.once('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

/** SSDP M-SEARCH for an InternetGatewayDevice; returns its description URL. */
function ssdpDiscover(ms = 1500): Promise<string | null> {
  return new Promise((resolve) => {
    const sock = dgram.createSocket('udp4');
    const msg = [
      'M-SEARCH * HTTP/1.1',
      'HOST: 239.255.255.250:1900',
      'MAN: "ssdp:discover"',
      'MX: 1',
      'ST: upnp:rootdevice',
      '', '',
    ].join('\r\n');
    let done = false;
    const finish = (v: string | null): void => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { sock.close(); } catch { /* ignore */ }
      resolve(v);
    };
    const timer = setTimeout(() => finish(null), ms);
    sock.once('error', () => finish(null));
    sock.once('message', (data) => {
      const m = /^LOCATION:\s*(.+)$/im.exec(data.toString('utf8'));
      if (m) finish(m[1].trim());
    });
    sock.send(msg, 1900, '239.255.255.250', () => {});
  });
}

function soapEnvelope(serviceType: string, action: string, inner: string): string {
  return `<?xml version="1.0" encoding="utf-8"?>` +
    `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap-envelope/" ` +
    `s:encodingStyle="http://schemas.xmlsoap.org/soap-encoding/">` +
    `<s:Body><u:${action} xmlns:u="urn:schemas-upnp-org:service:${serviceType}">${inner}</u:${action}>` +
    `</s:Body></s:Envelope>`;
}

/**
 * Ask the LAN router (UPnP IGD) to map UDP `port` on the WAN to this host.
 * Returns the external IP on success, null on any failure. Never throws.
 */
export async function upnpMap(port: number): Promise<{ ip: string } | null> {
  try {
    const location = await ssdpDiscover();
    if (!location) return null;
    const desc = await httpRequestText('GET', location, null, {});
    // Find the WANIPConnection / WANPPPConnection service's control URL.
    let serviceType: string | null = null;
    let controlURL: string | null = null;
    for (const block of desc.text.match(/<service>([\s\S]*?)<\/service>/g) || []) {
      const st = /<serviceType>([^<]*?(?:WANIPConnection|WANPPPConnection):\d+)<\/serviceType>/.exec(block);
      const cu = /<controlURL>([^<]+)<\/controlURL>/.exec(block);
      if (st && cu) { serviceType = st[1].trim(); controlURL = cu[1].trim(); break; }
    }
    if (!serviceType || !controlURL) return null;
    const controlUrl = new URL(controlURL, location).href;
    const internal = localAddresses()[0];
    if (!internal) return null;
    const esc = (v: string): string => v.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    const add = soapEnvelope(serviceType, 'AddPortMapping',
      `<NewRemoteHost></NewRemoteHost>` +
      `<NewExternalPort>${port}</NewExternalPort>` +
      `<NewProtocol>UDP</NewProtocol>` +
      `<NewInternalPort>${port}</NewInternalPort>` +
      `<NewInternalClient>${esc(internal)}</NewInternalClient>` +
      `<NewEnabled>1</NewEnabled>` +
      `<NewPortMappingDescription>wtwisp</NewPortMappingDescription>` +
      `<NewLeaseDuration>0</NewLeaseDuration>`);
    const r = await httpRequestText('POST', controlUrl, add, {
      'content-type': 'text/xml; charset="utf-8"',
      'content-length': String(Buffer.byteLength(add)),
      soapaction: `"urn:schemas-upnp-org:service:${serviceType}#AddPortMapping"`,
    });
    if (r.status < 200 || r.status >= 300) return null;
    const ext = soapEnvelope(serviceType, 'GetExternalIPAddress', '');
    const r2 = await httpRequestText('POST', controlUrl, ext, {
      'content-type': 'text/xml; charset="utf-8"',
      'content-length': String(Buffer.byteLength(ext)),
      soapaction: `"urn:schemas-upnp-org:service:${serviceType}#GetExternalIPAddress"`,
    });
    const m = /<NewExternalIPAddress>([^<]+)<\/NewExternalIPAddress>/.exec(r2.text);
    return { ip: m ? m[1].trim() : '' };
  } catch {
    return null;
  }
}

/** Startup summary: LAN addresses, detected public IP, UPnP mapping result. */
export async function describeReachability(port: number): Promise<ReachInfo> {
  const lan = localAddresses();
  const pub = await publicIp().catch(() => null);
  const mapped = pub ? !!(await upnpMap(port).catch(() => null)) : false;
  return { lan, publicIp: pub?.ip ?? null, mapped };
}
