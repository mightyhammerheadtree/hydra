// Raw-TCP target servers for the transport bake-off (bench/transports.mjs):
//   echo   — echoes everything back (latency + echo throughput)
//   sink   — discards everything (upload throughput)
//   source — streams a pattern then closes (download throughput)
// All three are plain TCP on loopback; every transport under test reaches
// them through its tunnel CONNECT equivalent, so the target side is identical.
import net from 'node:net';

const PATTERN = Buffer.alloc(1024 * 1024);
for (let i = 0; i < PATTERN.length; i++) PATTERN[i] = i % 251;
const SOURCE_TOTAL = 64 * 1024 * 1024;

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

export async function startTransportTargets() {
  const servers = [];

  const echo = net.createServer((sock) => {
    sock.pipe(sock);
  });
  servers.push(echo);

  const sink = net.createServer((sock) => {
    sock.on('data', () => {});
    sock.on('error', () => {});
  });
  servers.push(sink);

  const source = net.createServer((sock) => {
    let sent = 0;
    const pump = () => {
      while (sent < SOURCE_TOTAL) {
        const piece = PATTERN.subarray(0, Math.min(PATTERN.length, SOURCE_TOTAL - sent));
        sent += piece.length;
        if (!sock.write(piece)) {
          sock.once('drain', pump);
          return;
        }
      }
      sock.end();
    };
    sock.on('error', () => {});
    pump();
  });
  servers.push(source);

  const [echoPort, sinkPort, sourcePort] = await Promise.all(servers.map(listen));
  return {
    echoPort,
    sinkPort,
    sourcePort,
    totalBytes: SOURCE_TOTAL,
    close() {
      for (const s of servers) {
        try { s.close(); } catch { /* ignore */ }
      }
    },
  };
}
