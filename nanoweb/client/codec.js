// nanoweb URL codec: target URL <-> base64url path segment.
// Plain script (no exports) so it loads via <script> in the page and
// importScripts() in the classic service worker. Attaches globalThis.NWCodec.
globalThis.NWCodec = (() => {
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  function encode(str) {
    const bytes = enc.encode(String(str));
    let bin = '';
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  function decode(s) {
    let b64 = String(s).replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4) b64 += '=';
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return dec.decode(bytes);
  }
  return { encode, decode };
})();
