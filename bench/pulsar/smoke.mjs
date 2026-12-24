// Quick smoke for the Pulsar bench pair (not part of the repo test suite):
// connect, open a socket channel to the echo target, round-trip a payload.
import { startTransportTargets } from '../transport-targets.mjs';
import { createPulsarBenchServer } from './server.mjs';
import { connectPulsar } from './client.mjs';

const targets = await startTransportTargets();
const server = await createPulsarBenchServer({ port: 0 });
const client = await connectPulsar('127.0.0.1', server.port);
const sock = await client.openSocket('127.0.0.1', targets.echoPort);
const payload = new Uint8Array(1000);
for (let i = 0; i < payload.length; i++) payload[i] = i % 251;
const got = [];
sock.onData = (b) => got.push(b);
sock.send(payload);
await new Promise((r) => setTimeout(r, 3000));
const total = got.reduce((a, b) => a + b.length, 0);
console.log('PULSAR-SMOKE bytes:', total, total === 1000 ? 'OK' : 'MISMATCH');
await client.close();
server.close();
targets.close();
process.exit(total === 1000 ? 0 : 1);
