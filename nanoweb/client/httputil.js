// nanoweb HTTP response parser for the loopback app helper.
// The app always sends a single identity-encoded response with an explicit
// content-length and closes the connection; this parser splits the header
// block from the body and honors content-length when present.
// Plain script: attaches globalThis.NWHttp (page-testable, SW-friendly).
globalThis.NWHttp = (() => {
  function parseResponse(bytes) {
    let headEnd = -1;
    for (let i = 0; i + 3 < bytes.length; i++) {
      if (bytes[i] === 13 && bytes[i + 1] === 10 && bytes[i + 2] === 13 && bytes[i + 3] === 10) {
        headEnd = i;
        break;
      }
    }
    if (headEnd < 0) throw new Error('bad HTTP response: header terminator not found');
    const headText = new TextDecoder('iso-8859-1').decode(bytes.subarray(0, headEnd));
    const lines = headText.split('\r\n');
    const status = parseInt((lines[0] || '').split(' ')[1] || '0', 10);
    const headers = {};
    for (let i = 1; i < lines.length; i++) {
      const colon = lines[i].indexOf(':');
      if (colon < 0) continue;
      headers[lines[i].slice(0, colon).trim().toLowerCase()] = lines[i].slice(colon + 1).trim();
    }
    let body = bytes.slice(headEnd + 4);
    const len = headers['content-length'];
    if (len !== undefined) {
      const n = parseInt(len, 10);
      if (!Number.isNaN(n) && body.length > n) body = body.slice(0, n);
    }
    return { status, headers, body };
  }
  return { parseResponse };
})();
