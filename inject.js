/*
 * Hydra inject.js — client-side rewriter for sandboxed-iframe pages.
 * Served by hydra-server into every proxied HTML document and installed
 * before any page script runs. Rewrites URLs, hooks fetch/XHR/WebSocket/
 * Workers, bridges document.cookie + localStorage to the Hydra session,
 * and reports navigation back to the parent UI.
 *
 * This file must be valid standalone browser JavaScript (no modules).
 */
(function () {
  'use strict';
  if (window.__HYDRA_INJECTED__) return;
  window.__HYDRA_INJECTED__ = true;

  // ------------------------------------------------------------------
  // locate ourselves: /f/<sid>/<target-url>
  // ------------------------------------------------------------------
  var loc = window.location;
  var SID = '';
  var PREFIX = '';
  var m = /^\/f\/([a-f0-9]{16})\//.exec(loc.pathname);
  if (m) { SID = m[1]; PREFIX = '/f/' + SID + '/'; }
  var BACKEND = loc.origin;                       // http://ip:port
  var BACKEND_WS = BACKEND.replace(/^http/, 'ws'); // ws://ip:port
  var PBASE_REL = PREFIX;                          // /f/<sid>/
  var TARGET_PATH = PREFIX ? loc.pathname.slice(PREFIX.length) : loc.pathname;
  var TARGET = TARGET_PATH + loc.search;           // current page, target-space
  var TURL = null;
  try { TURL = new URL(TARGET); } catch (e) { TURL = null; }
  var TORIGIN = TURL ? TURL.origin : TARGET;

  function esc(s) {
    return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  // ------------------------------------------------------------------
  // parent messaging
  // ------------------------------------------------------------------
  function postToParent(msg) {
    try {
      msg.__hydra = true;
      (window.parent === window ? window.opener || window : window.parent).postMessage(msg, '*');
    } catch (e) { /* ignore */ }
  }
  function postNav(url) { postToParent({ type: 'nav', url: url }); }
  function reportLocation() {
    postToParent({ type: 'location', url: targetHref() });
  }
  function targetHref() {
    var t = PREFIX ? loc.pathname.slice(PREFIX.length) + loc.search : loc.href;
    return decodeURIish(t) + loc.hash;
  }
  function decodeURIish(s) { return s; } // keep encoded form; round-trip safe

  // ------------------------------------------------------------------
  // URL rewriting
  // ------------------------------------------------------------------
  function alreadyProxied(u) {
    return u.indexOf(PBASE_REL) === 0 ||
      u.indexOf(BACKEND + PBASE_REL) === 0 ||
      u.indexOf(BACKEND + '/inject.js') === 0;
  }

  function toProxy(url) {
    try {
      if (url == null) return url;
      url = String(url).trim();
      if (!url) return url;
      if (/^(data:|blob:|about:|javascript:|mailto:|tel:|sms:|#)/i.test(url)) return url;
      if (alreadyProxied(url)) return url;
      if (url.indexOf('//') === 0) {
        return PBASE_REL + (TURL ? TURL.protocol : 'https:') + url;
      }
      if (url.charAt(0) === '/') {
        // root-relative (/x): the browser would resolve it against the
        // BACKEND origin — rewrite it to the target's root instead
        try {
          var abs = new URL(url, TARGET);
          return PBASE_REL + abs.href;
        } catch (e) { return url; }
      }
      if (/^https?:\/\//i.test(url)) {
        return PBASE_REL + url;
      }
      if (/^wss?:\/\//i.test(url)) {
        // WebSocket URLs are handled by the WebSocket hook
        return url;
      }
      // relative — resolves against the proxy document URL already
      return url;
    } catch (e) { return url; }
  }

  function toProxyAbsolute(url) {
    // like toProxy, but always returns an absolute proxy URL
    try {
      var p = toProxy(url);
      if (p === url) {
        // relative or pass-through: resolve against the document first
        var abs = new URL(url, loc.href);
        if (alreadyProxied(abs.href)) return abs.href;
        var tabs = new URL(url, TARGET);
        return BACKEND + PBASE_REL + tabs.href;
      }
      if (p.indexOf(PBASE_REL) === 0) return BACKEND + p;
      return p;
    } catch (e) { return url; }
  }

  function toWsTunnel(url) {
    try {
      var abs = new URL(String(url), TARGET);
      return BACKEND_WS + PBASE_REL + 'ws/' + encodeURIComponent(abs.href);
    } catch (e) { return url; }
  }

  function rewriteSrcset(v) {
    try {
      return String(v).split(',').map(function (part) {
        var t = part.trim().split(/\s+/);
        if (t[0]) t[0] = toProxy(t[0]);
        return t.join(' ');
      }).join(', ');
    } catch (e) { return v; }
  }

  function rewriteCssUrls(css) {
    try {
      return String(css).replace(/url\(\s*(['"]?)([^'")]*)\1\s*\)/gi, function (mm, q, u) {
        try {
          if (/^(data:|blob:|#)/i.test(u)) return mm;
          var abs = new URL(u, TARGET);
          if (abs.protocol === 'http:' || abs.protocol === 'https:') {
            return 'url(' + q + PBASE_REL + abs.href + q + ')';
          }
        } catch (e) { /* keep */ }
        return mm;
      });
    } catch (e) { return css; }
  }

  // ------------------------------------------------------------------
  // DOM rewriting
  // ------------------------------------------------------------------
  var URL_ATTRS = ['src', 'href', 'action', 'formaction', 'data', 'poster', 'background', 'code', 'archive'];

  var _setAttribute = Element.prototype.setAttribute;
  Element.prototype.setAttribute = function (name, value) {
    try {
      if (typeof value === 'string' && value) {
        var ln = name.toLowerCase();
        if (URL_ATTRS.indexOf(ln) !== -1) value = toProxy(value);
        else if (ln === 'srcset') value = rewriteSrcset(value);
        else if (ln === 'style' && value.indexOf('url(') !== -1) value = rewriteCssUrls(value);
        else if (ln === 'xlink:href') value = toProxy(value);
      }
    } catch (e) { /* ignore */ }
    return _setAttribute.call(this, name, value);
  };

  function rewriteElement(el) {
    try {
      if (!el || el.nodeType !== 1) return;
      var tag = el.tagName;
      if (tag === 'META') {
        var he = (el.getAttribute('http-equiv') || '').toLowerCase();
        if (he === 'content-security-policy') { el.remove(); return; }
        if (he === 'refresh') {
          var c = el.getAttribute('content');
          if (c) {
            var rm = /^(\s*\d+\s*;\s*url\s*=\s*)(.+)$/i.exec(c);
            if (rm) {
              try {
                var abs = new URL(rm[2].replace(/^['"]|['"]$/g, ''), TARGET);
                _setAttribute.call(el, 'content', rm[1] + PBASE_REL + abs.href);
              } catch (e) { /* keep */ }
            }
          }
        }
        return;
      }
      for (var i = 0; i < URL_ATTRS.length; i++) {
        var a = URL_ATTRS[i];
        var v = el.getAttribute && el.getAttribute(a);
        if (typeof v === 'string' && v) {
          var nv = toProxy(v);
          if (nv !== v) _setAttribute.call(el, a, nv);
        }
      }
      var ss = el.getAttribute && el.getAttribute('srcset');
      if (typeof ss === 'string' && ss) {
        var nss = rewriteSrcset(ss);
        if (nss !== ss) _setAttribute.call(el, 'srcset', nss);
      }
      if (tag === 'STYLE') {
        var txt = el.textContent;
        if (txt && txt.indexOf('url(') !== -1) {
          el.textContent = rewriteCssUrls(txt);
        }
        return;
      }
      var st = el.getAttribute && el.getAttribute('style');
      if (typeof st === 'string' && st.indexOf('url(') !== -1) {
        _setAttribute.call(el, 'style', rewriteCssUrls(st));
      }
      // srcdoc iframes: inject our rewriter into the inner document too
      if (tag === 'IFRAME') {
        var sd = el.getAttribute('srcdoc');
        if (typeof sd === 'string' && sd && sd.indexOf('__HYDRA_INJECTED__') === -1) {
          var injectTag = '<script src="/inject.js"><\/script>';
          if (/<head[^>]*>/i.test(sd)) {
            sd = sd.replace(/<head[^>]*>/i, function (mm) { return mm + injectTag; });
          } else if (/<html[^>]*>/i.test(sd)) {
            sd = sd.replace(/<html[^>]*>/i, function (mm) { return mm + '<head>' + injectTag + '</head>'; });
          } else {
            sd = injectTag + sd;
          }
          _setAttribute.call(el, 'srcdoc', sd);
        }
      }
    } catch (e) { /* ignore */ }
  }

  var pending = new Set();
  var scheduled = false;
  function queueRewrite(node) {
    try {
      if (!node || node.nodeType !== 1) return;
      pending.add(node);
      if (!scheduled) {
        scheduled = true;
        Promise.resolve().then(function () {
          scheduled = false;
          var list = Array.from(pending);
          pending.clear();
          for (var i = 0; i < list.length; i++) {
            rewriteElement(list[i]);
            if (list[i].querySelectorAll) {
              var els = list[i].querySelectorAll('*');
              for (var j = 0; j < els.length; j++) rewriteElement(els[j]);
            }
          }
        });
      }
    } catch (e) { /* ignore */ }
  }

  function rewriteDoc() {
    try {
      if (document.documentElement) {
        queueRewrite(document.documentElement);
      }
    } catch (e) { /* ignore */ }
  }

  var MO = window.MutationObserver;
  if (MO) {
    var mo = new MO(function (muts) {
      for (var i = 0; i < muts.length; i++) {
        var mu = muts[i];
        if (mu.type === 'childList') {
          for (var j = 0; j < mu.addedNodes.length; j++) queueRewrite(mu.addedNodes[j]);
        } else if (mu.type === 'attributes') {
          queueRewrite(mu.target);
        }
      }
    });
    mo.observe(document.documentElement || document, {
      childList: true, subtree: true, attributes: true,
      attributeFilter: URL_ATTRS.concat(['srcset', 'style', 'content', 'srcdoc']),
    });
  }

  // ------------------------------------------------------------------
  // property setter patches (JS-driven assignments)
  // ------------------------------------------------------------------
  var PROP_PATCHES = [
    [window.HTMLImageElement, 'src'], [window.HTMLScriptElement, 'src'],
    [window.HTMLMediaElement, 'src'], [window.HTMLSourceElement, 'src'],
    [window.HTMLTrackElement, 'src'], [window.HTMLIFrameElement, 'src'],
    [window.HTMLFrameElement, 'src'], [window.HTMLEmbedElement, 'src'],
    [window.HTMLLinkElement, 'href'], [window.HTMLAnchorElement, 'href'],
    [window.HTMLAreaElement, 'href'], [window.HTMLBaseElement, 'href'],
    [window.HTMLFormElement, 'action'], [window.HTMLObjectElement, 'data'],
    [window.HTMLButtonElement, 'formaction'], [window.HTMLInputElement, 'formaction'],
  ];
  for (var pi = 0; pi < PROP_PATCHES.length; pi++) {
    try {
      var ctor = PROP_PATCHES[pi][0], prop = PROP_PATCHES[pi][1];
      if (!ctor) continue;
      var d = Object.getOwnPropertyDescriptor(ctor.prototype, prop);
      if (!d || !d.set) continue;
      (function (d) {
        Object.defineProperty(ctor.prototype, prop, {
          get: d.get,
          set: function (v) {
            try { v = toProxy(v); } catch (e) { /* ignore */ }
            d.set.call(this, v);
          },
          configurable: true, enumerable: true,
        });
      })(d);
    } catch (e) { /* ignore */ }
  }

  // ------------------------------------------------------------------
  // fetch / XHR / WebSocket / Worker / beacon hooks
  // ------------------------------------------------------------------
  var _fetch = window.fetch;
  if (_fetch) {
    window.fetch = function (input, init) {
      try {
        if (typeof input === 'string' || input instanceof URL) {
          input = toProxy(String(input));
        } else if (input && typeof input === 'object' && input.url) {
          var pu = toProxy(input.url);
          if (pu !== input.url) input = new Request(pu, input);
        }
      } catch (e) { /* ignore */ }
      return _fetch.call(window, input, init);
    };
  }

  if (window.XMLHttpRequest) {
    var _open = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function (method, url) {
      try { url = toProxy(String(url)); } catch (e) { /* ignore */ }
      arguments[1] = url;
      return _open.apply(this, arguments);
    };
  }

  if (window.WebSocket) {
    var _WS = window.WebSocket;
    function HydraWebSocket(url, protocols) {
      var tunnel = toWsTunnel(url);
      if (protocols !== undefined) return new _WS(tunnel, protocols);
      return new _WS(tunnel);
    }
    try {
      HydraWebSocket.prototype = _WS.prototype;
      Object.defineProperty(HydraWebSocket, 'name', { value: 'WebSocket' });
      HydraWebSocket.CONNECTING = 0; HydraWebSocket.OPEN = 1;
      HydraWebSocket.CLOSING = 2; HydraWebSocket.CLOSED = 3;
    } catch (e) { /* ignore */ }
    window.WebSocket = HydraWebSocket;
  }

  if (window.Worker) {
    var _Worker = window.Worker;
    function HydraWorker(url, opts) {
      try {
        var abs = toProxyAbsolute(url);
        var code = 'importScripts(' + JSON.stringify(abs) + ');';
        var blob = new Blob([code], { type: 'application/javascript' });
        return new _Worker(URL.createObjectURL(blob), opts);
      } catch (e) {
        return new _Worker(url, opts);
      }
    }
    try { HydraWorker.prototype = _Worker.prototype; } catch (e) { /* ignore */ }
    window.Worker = HydraWorker;
  }

  if (navigator.sendBeacon) {
    var _sb = navigator.sendBeacon.bind(navigator);
    navigator.sendBeacon = function (url, data) {
      try { url = toProxyAbsolute(url); } catch (e) { /* ignore */ }
      return _sb(url, data);
    };
  }

  // ------------------------------------------------------------------
  // window.open + navigation reporting
  // ------------------------------------------------------------------
  window.open = function (url, name, features) {
    if (url) {
      try {
        var raw = String(url);
        if (!/^(javascript:|about:|data:|#)/i.test(raw)) {
          postNav(new URL(raw, TARGET).href);
          return null;
        }
      } catch (e) { /* ignore */ }
    }
    return null;
  };

  document.addEventListener('click', function (e) {
    try {
      var t = e.target;
      var a = t && t.closest ? t.closest('a[href]') : null;
      if (a && a.target && a.target !== '_self' && a.getAttribute('href')) {
        var raw = a.getAttribute('href');
        if (!/^(javascript:|about:|data:|#)/i.test(raw)) {
          e.preventDefault();
          e.stopPropagation();
          postNav(new URL(raw, TARGET).href);
        }
      }
    } catch (er) { /* ignore */ }
  }, true);

  document.addEventListener('submit', function (e) {
    try {
      var f = e.target;
      if (f && f.tagName === 'FORM' && f.getAttribute) {
        var action = f.getAttribute('action');
        if (action && !/^(javascript:|#)/i.test(action)) {
          f.action = toProxy(action); // patched setter applies rewrite
        }
      }
    } catch (er) { /* ignore */ }
  }, true);

  // history (opaque origins throw on pushState with URLs — swallow + notify)
  try {
    var _push = history.pushState;
    history.pushState = function (st, title, url) {
      try { _push.call(history, st, title, url ? toProxy(url) : url); } catch (e) { /* opaque origin */ }
      if (url) reportLocation();
    };
    var _replace = history.replaceState;
    history.replaceState = function (st, title, url) {
      try { _replace.call(history, st, title, url ? toProxy(url) : url); } catch (e) { /* opaque origin */ }
      if (url) reportLocation();
    };
  } catch (e) { /* ignore */ }

  try {
    var _assign = Location.prototype.assign;
    Location.prototype.assign = function (url) {
      try { return _assign.call(this, toProxy(String(url))); } catch (e) { return _assign.call(this, url); }
    };
    var _replace2 = Location.prototype.replace;
    Location.prototype.replace = function (url) {
      try { return _replace2.call(this, toProxy(String(url))); } catch (e) { return _replace2.call(this, url); }
    };
  } catch (e) { /* ignore */ }

  window.addEventListener('hashchange', reportLocation);
  window.addEventListener('popstate', reportLocation);
  window.addEventListener('load', function () {
    rewriteDoc();
    reportLocation();
  });
  window.addEventListener('error', function (e) {
    postToParent({ type: 'pageerror', message: String((e && e.message) || 'error') });
  });

  // service workers: unavailable in opaque origins; keep registration quiet
  try {
    if (navigator.serviceWorker && navigator.serviceWorker.register) {
      navigator.serviceWorker.register = function () {
        return Promise.reject(new Error('hydra: service workers are not available'));
      };
    }
  } catch (e) { /* ignore */ }

  // ------------------------------------------------------------------
  // document.cookie bridge
  // ------------------------------------------------------------------
  var cookieStr = '';
  try { cookieStr = window.__HYDRA_COOKIES || ''; } catch (e) { /* ignore */ }

  var cookieQueue = [];
  var cookieTimer = null;
  function flushCookies() {
    cookieTimer = null;
    if (!cookieQueue.length) return;
    var body = JSON.stringify({
      sid: SID, url: TURL ? TURL.href : TARGET, cookie: cookieQueue.join('; '),
    });
    cookieQueue.length = 0;
    try {
      _fetch.call(window, BACKEND + '/api/cookies', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: body,
        keepalive: true,
      }).catch(function () { /* ignore */ });
    } catch (e) { /* ignore */ }
  }
  function queueCookie(v) {
    cookieQueue.push(String(v));
    if (!cookieTimer) cookieTimer = setTimeout(flushCookies, 250);
  }

  function hydraCookieDescriptor() {
    return {
      get: function () { return cookieStr; },
      set: function (v) {
          try {
            var pair = String(v).split(';')[0];
            var eq = pair.indexOf('=');
            if (eq > 0) {
              var name = pair.slice(0, eq).trim();
              var value = pair.slice(eq + 1).trim();
              var re = new RegExp('(^|;\\s*)' + esc(name) + '=[^;]*');
              if (re.test(cookieStr)) {
                cookieStr = cookieStr.replace(re, function (mm, p1) { return p1 + name + '=' + value; });
              } else {
                cookieStr = cookieStr ? cookieStr + '; ' + name + '=' + value : name + '=' + value;
              }
            }
          } catch (e) { /* ignore */ }
          queueCookie(v);
      },
      configurable: true,
    };
  }
  // Install on Document.prototype (normal case). If an engine refuses
  // that — or a page script still hits the native accessor and throws
  // the opaque-origin SecurityError — fall back to defining the
  // property on the document instance itself, so site code reading
  // document.cookie never throws.
  try {
    var cd = Object.getOwnPropertyDescriptor(Document.prototype, 'cookie') ||
      Object.getOwnPropertyDescriptor(HTMLDocument.prototype, 'cookie');
    if (cd && cd.set) {
      Object.defineProperty(Document.prototype, 'cookie', hydraCookieDescriptor());
    }
  } catch (e) { /* fall through to the instance install */ }
  try {
    var stillThrows = false;
    try { void document.cookie; } catch (e) { stillThrows = true; }
    if (stillThrows) {
      Object.defineProperty(document, 'cookie', hydraCookieDescriptor());
    }
  } catch (e) { /* ignore */ }

  // ------------------------------------------------------------------
  // localStorage / sessionStorage shims (opaque origins throw on access)
  // ------------------------------------------------------------------
  function makeStorage(persist) {
    var data = new Map();
    var dirty = new Set();
    var flushTimer = null;

    function flush() {
      flushTimer = null;
      if (!dirty.size) return;
      var keys = Array.from(dirty);
      dirty.clear();
      var done = 0;
      keys.forEach(function (k) {
        var v = data.has(k) ? data.get(k) : null;
        try {
          _fetch.call(window, BACKEND + '/api/storage', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ sid: SID, origin: TORIGIN, key: k, value: v }),
          }).catch(function () { /* ignore */ }).then(function () {
            done++;
          });
        } catch (e) { /* ignore */ }
      });
    }
    function schedule() {
      if (!persist) return;
      if (!flushTimer) flushTimer = setTimeout(flush, 700);
    }
    if (persist) {
      try {
        _fetch.call(window, BACKEND + '/api/storage?sid=' + SID + '&origin=' + encodeURIComponent(TORIGIN))
          .then(function (r) { return r.json(); })
          .then(function (obj) {
            if (obj && typeof obj === 'object') {
              for (var k in obj) if (!data.has(k)) data.set(k, obj[k]);
            }
          }).catch(function () { /* ignore */ });
      } catch (e) { /* ignore */ }
    }

    return {
      get length() { return data.size; },
      key: function (i) { return Array.from(data.keys())[i] || null; },
      getItem: function (k) { return data.has(String(k)) ? data.get(String(k)) : null; },
      setItem: function (k, v) { data.set(String(k), String(v)); dirty.add(String(k)); schedule(); },
      removeItem: function (k) { data.delete(String(k)); dirty.add(String(k)); schedule(); },
      clear: function () { data.clear(); schedule(); },
    };
  }

  (function installStorage() {
    var realLS = null;
    try { realLS = window.localStorage; realLS.getItem('__t'); } catch (e) { realLS = null; }
    if (!realLS) {
      try { Object.defineProperty(window, 'localStorage', { value: makeStorage(true), configurable: true }); } catch (e) { /* ignore */ }
    }
    var realSS = null;
    try { realSS = window.sessionStorage; realSS.getItem('__t'); } catch (e) { realSS = null; }
    if (!realSS) {
      try { Object.defineProperty(window, 'sessionStorage', { value: makeStorage(false), configurable: true }); } catch (e) { /* ignore */ }
    }
  })();

  // ------------------------------------------------------------------
  // go
  // ------------------------------------------------------------------
  rewriteDoc();
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', rewriteDoc);
  }
})();
