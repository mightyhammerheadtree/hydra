// nanoweb URL codec: target URL <-> base64url path segment, plus the
// service-worker routing decision shared by both transports.
// Plain script (no exports) so it loads via <script> in the page and
// importScripts() in the classic service worker. Attaches globalThis.NWCodec.
//
// decideRoute(requestUrl, clientUrl, method) -> target URL string | null
//   Encapsulates what the SW routes through the tunnel:
//   1. Any /p/<b64url> URL on the nanoweb origin decodes to its target.
//   2. From a proxied page (clientUrl is itself a /p/ URL), same-origin
//      requests (fetch/XHR/EventSource to root-relative paths like
//      /api/search, which the browser resolved against the nanoweb origin)
//      are re-rooted onto the page's target origin.
//   3. Absolute requests to the proxied page's own target origin (e.g.
//      fetch('https://chatgpt.com/api/...')) are tunneled as-is.
//   Everything else (nanoweb's own assets, third-party origins, non-http)
//   returns null -> browser default. This is what makes in-page
//   fetch()/EventSource calls work without JS rewriting; WebSocket cannot
//   be intercepted by a service worker at all (documented limitation).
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

  // nanoweb's own static assets: never tunnel these (they must load from the
  // static server even when requested from inside a proxied page).
  const ASSET_PATHS = new Set([
    '/codec.js', '/httputil.js', '/wtws.js', '/wisp.js', '/sw.js',
    '/app.js', '/index.html', '/favicon.ico',
  ]);

  function decodePPath(pathname) {
    const idx = pathname.indexOf('/p/');
    if (idx < 0) return null;
    try { return decode(pathname.slice(idx + 3)); } catch { return null; }
  }

  function decideRoute(requestUrl, clientUrl, method) {
    void method; // routing is method-agnostic; handle() forwards any method
    try {
      const r = new URL(requestUrl);
      if (r.protocol !== 'http:' && r.protocol !== 'https:') return null;
      let c = null;
      try { c = clientUrl ? new URL(clientUrl) : null; } catch { c = null; }

      // 1. Direct /p/ route (navigations, rewritten subresources).
      const direct = decodePPath(r.pathname);
      if (direct !== null && (!c || r.origin === c.origin)) return direct;
      if (!c) return null;

      const clientTarget = decodePPath(c.pathname);
      if (clientTarget === null) return null; // client is not a proxied page
      let pageTarget;
      try { pageTarget = new URL(clientTarget); } catch { return null; }

      // 3. Absolute request to the proxied page's own target origin.
      if (r.origin === pageTarget.origin) return r.href;
      // Third-party cross-origin: leave to the browser (CORS applies there).
      if (r.origin !== c.origin) return null;

      // 2. Same-origin (nanoweb) request issued by proxied-page JS:
      // re-root its absolute path+query onto the target origin.
      if (ASSET_PATHS.has(r.pathname)) return null;
      return new URL(r.pathname + r.search, pageTarget.origin).href;
    } catch {
      return null;
    }
  }

  return { encode, decode, decideRoute };
})();
