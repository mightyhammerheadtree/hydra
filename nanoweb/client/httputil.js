// nanoweb HTTP helpers for talking to the loopback app helper over a tunnel
// stream. The helper may answer identity+content-length (buffered rewritten
// HTML/CSS) or chunked (streamed passthrough); both are handled here, plus
// an incremental parser so service workers can stream bodies (SSE, slow
// downloads) instead of buffering whole responses.
// Plain script: attaches globalThis.NWHttp (page-testable, SW-friendly).
globalThis.NWHttp = (() => {
  const dec = new TextDecoder('iso-8859-1');

  function findHeadEnd(bytes) {
    for (let i = 0; i + 3 < bytes.length; i++) {
      if (bytes[i] === 13 && bytes[i + 1] === 10 && bytes[i + 2] === 13 && bytes[i + 3] === 10) return i;
    }
    return -1;
  }

  function parseHead(headBytes) {
    const lines = dec.decode(headBytes).split('\r\n');
    const status = parseInt((lines[0] || '').split(' ')[1] || '0', 10);
    const headers = {};
    for (let i = 1; i < lines.length; i++) {
      const colon = lines[i].indexOf(':');
      if (colon < 0) continue;
      const key = lines[i].slice(0, colon).trim().toLowerCase();
      const val = lines[i].slice(colon + 1).trim();
      if (key === 'set-cookie') {
        // keep every Set-Cookie line (array) instead of last-wins
        (headers[key] ||= []).push(val);
      } else {
        headers[key] = val;
      }
    }
    return { status, headers };
  }

  function concatParts(parts) {
    const total = parts.reduce((a, p) => a + p.length, 0);
    const out = new Uint8Array(total);
    let off = 0;
    for (const p of parts) { out.set(p, off); off += p.length; }
    return out;
  }

  function dechunk(bytes) {
    const parts = [];
    let off = 0;
    while (off < bytes.length) {
      let lineEnd = -1;
      for (let i = off; i + 1 < bytes.length; i++) {
        if (bytes[i] === 13 && bytes[i + 1] === 10) { lineEnd = i; break; }
      }
      if (lineEnd < 0) break;
      const size = parseInt(dec.decode(bytes.subarray(off, lineEnd)).split(';')[0].trim(), 16);
      if (Number.isNaN(size)) break;
      off = lineEnd + 2;
      if (size === 0) break;
      parts.push(bytes.subarray(off, Math.min(off + size, bytes.length)));
      off += size + 2; // chunk data + trailing CRLF
    }
    return concatParts(parts);
  }

  function parseResponse(bytes) {
    const headEnd = findHeadEnd(bytes);
    if (headEnd < 0) throw new Error('bad HTTP response: header terminator not found');
    const { status, headers } = parseHead(bytes.subarray(0, headEnd));
    let body = bytes.slice(headEnd + 4);
    if (/chunked/i.test(headers['transfer-encoding'] || '')) {
      body = dechunk(body);
    } else {
      const len = headers['content-length'];
      if (len !== undefined) {
        const n = parseInt(len, 10);
        if (!Number.isNaN(n) && body.length > n) body = body.slice(0, n);
      }
    }
    return { status, headers, body };
  }

  function parseResponseHead(bytes) {
    const headEnd = findHeadEnd(bytes);
    if (headEnd < 0) return null;
    const { status, headers } = parseHead(bytes.subarray(0, headEnd));
    return { status, headers, rest: bytes.slice(headEnd + 4) };
  }

  // Incremental body stream over a tunnel reader: dechunks on the fly when
  // the helper used chunked framing (streamed passthrough), identity
  // otherwise. `initial` is any body bytes already read past the headers.
  function makeBodyStream(reader, headers, initial) {
    const chunked = /chunked/i.test(headers['transfer-encoding'] || '');
    let buffer = initial && initial.length ? initial.slice() : new Uint8Array(0);
    let state = 'size'; // size -> data -> crlf -> size ... (chunked only)
    let remaining = 0;
    let finished = false;

    function drainChunked(out) {
      for (;;) {
        if (state === 'size') {
          let lineEnd = -1;
          for (let i = 0; i + 1 < buffer.length; i++) {
            if (buffer[i] === 13 && buffer[i + 1] === 10) { lineEnd = i; break; }
          }
          if (lineEnd < 0) return;
          const size = parseInt(dec.decode(buffer.subarray(0, lineEnd)).split(';')[0].trim(), 16);
          buffer = buffer.subarray(lineEnd + 2);
          if (Number.isNaN(size)) { finished = true; return; }
          if (size === 0) { finished = true; return; }
          remaining = size;
          state = 'data';
        } else if (state === 'data') {
          if (buffer.length === 0) return;
          const take = Math.min(buffer.length, remaining);
          out.push(buffer.subarray(0, take));
          buffer = buffer.subarray(take);
          remaining -= take;
          if (remaining === 0) state = 'crlf';
        } else { // crlf after chunk data
          if (buffer.length >= 2) { buffer = buffer.subarray(2); state = 'size'; }
          else if (buffer.length === 1 && buffer[0] !== 13) { state = 'size'; }
          else return;
        }
      }
    }

    return new ReadableStream({
      async pull(controller) {
        try {
          const out = [];
          if (chunked) drainChunked(out);
          else if (buffer.length) { out.push(buffer); buffer = new Uint8Array(0); }
          for (const c of out) controller.enqueue(c);
          if (finished) { controller.close(); return; }
          const { done, value } = await reader.read();
          if (done) { controller.close(); return; }
          if (value && value.length) buffer = concatParts([buffer, value]);
          const more = [];
          if (chunked) drainChunked(more);
          else if (buffer.length) { more.push(buffer); buffer = new Uint8Array(0); }
          for (const c of more) controller.enqueue(c);
          if (finished) controller.close();
        } catch (e) {
          try { controller.error(e); } catch { /* already closed */ }
        }
      },
      cancel(reason) {
        return reader.cancel(reason).catch(() => {});
      },
    });
  }

  return { parseResponse, parseResponseHead, makeBodyStream };
})();
