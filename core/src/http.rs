//! HTTP layer: assets, /api endpoints, the /f/ fetch proxy (with HTML/CSS
//! rewriting), and the WebSocket upgrade paths (/hydra, /wisp,
//! /f/<sid>/ws/...). Mirrors the JS reference server byte-for-byte where it
//! matters (header sets, cookie semantics, inject.js payload).

use crate::proto::rand_token;
use crate::reactor::*;
use crate::rewrite::*;
use crate::session::{cookies_for, parse_set_cookie, store_cookie};
use crate::sys::EPOLLIN;
use crate::ws;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_REQ_HEAD: usize = 32 * 1024;
const MAX_REQ_BODY: usize = 8 * 1024 * 1024;
const MAX_REWRITE: usize = 32 * 1024 * 1024;
const PAUSE_WB: usize = 2 * 1024 * 1024;

fn is_stripped_req(h: &str) -> bool {
    matches!(
        h,
        "connection" | "keep-alive" | "proxy-authenticate" | "proxy-authorization" | "te"
            | "trailer" | "transfer-encoding" | "upgrade" | "host" | "cookie"
            | "accept-encoding" | "origin" | "referer" | "sec-websocket-key"
            | "sec-websocket-version" | "sec-websocket-extensions" | "sec-websocket-protocol"
    )
}

fn is_stripped_res(h: &str) -> bool {
    matches!(
        h,
        "connection" | "keep-alive" | "transfer-encoding" | "upgrade"
            | "content-security-policy" | "content-security-policy-report-only"
            | "x-frame-options" | "strict-transport-security" | "set-cookie"
            | "cross-origin-opener-policy" | "cross-origin-embedder-policy"
            | "cross-origin-resource-policy" | "clear-site-data" | "report-to" | "nel"
    )
}

fn status_text(code: u16) -> &'static str {
    match code {
        200 => "OK",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        411 => "Length Required",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        _ => "Hydra",
    }
}

fn find_sub(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() || from >= hay.len() {
        return None;
    }
    hay[from..].windows(needle.len()).position(|w| w == needle).map(|p| p + from)
}

impl Reactor {
    // -----------------------------------------------------------------------
    // request parsing + routing
    // -----------------------------------------------------------------------

    pub fn on_client_http_readable(&mut self, idx: usize, errored: bool) {
        let (_n, eof) = self.do_read(idx);
        if self.conns.get(idx).and_then(|c| c.as_ref()).is_none() {
            return;
        }
        self.parse_http_requests(idx);
        if self.conns.get(idx).and_then(|c| c.as_ref()).is_none() {
            return;
        }
        if eof || errored {
            // half-closed: let the response finish if any, else drop
            let busy = self
                .conns
                .get(idx)
                .and_then(|c| c.as_ref())
                .map(|c| match &c.kind {
                    Kind::ClientHttp(r) => r.routed && !r.served,
                    _ => false,
                })
                .unwrap_or(false);
            if !busy {
                self.drop_conn(idx);
            } else {
                // wait for the in-flight response, then close
                if let Some(c) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) {
                    if let Kind::ClientHttp(r) = &mut c.kind {
                        r.close_after = true;
                    }
                }
            }
        }
    }

    /// Parse as many complete requests off the read buffer as possible
    /// (keep-alive pipelining). One in-flight request at a time.
    pub fn parse_http_requests(&mut self, idx: usize) {
        loop {
            if self.conns.get(idx).and_then(|c| c.as_ref()).is_none() {
                return;
            }
            let (routed, served, head_done) = {
                let Some(conn) = self.conns.get(idx).and_then(|c| c.as_ref()) else { return };
                match &conn.kind {
                    Kind::ClientHttp(r) => (r.routed, r.served, r.head_done),
                    _ => return, // upgraded away (hydra/wisp/tunnel)
                }
            };
            if routed && !served {
                return; // fetch in flight; new bytes wait in rb
            }
            if !head_done {
                // find the end of the head
                let end = {
                    let Some(conn) = self.conns.get(idx).and_then(|c| c.as_ref()) else { return };
                    find_sub(&conn.rb, b"\r\n\r\n", 0)
                };
                let Some(end) = end else {
                    let too_big = self.conns.get(idx).and_then(|c| c.as_ref()).map(|c| c.rb.len()).unwrap_or(0) > MAX_REQ_HEAD;
                    if too_big {
                        self.respond_simple(idx, 431, "text/plain", b"request head too large", true);
                    }
                    return;
                };
                // parse
                let head: Vec<u8> = {
                    let Some(conn) = self.conns.get(idx).and_then(|c| c.as_ref()) else { return };
                    conn.rb[..end].to_vec()
                };
                let head_str = String::from_utf8_lossy(&head).into_owned();
                let mut lines = head_str.split("\r\n");
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split(' ');
                let method = parts.next().unwrap_or("GET").to_string();
                let target = parts.next().unwrap_or("/").to_string();
                let version = parts.next().unwrap_or("HTTP/1.1").to_string();
                if !version.starts_with("HTTP/1.") {
                    self.respond_simple(idx, 505, "text/plain", b"HTTP/1.1 only", true);
                    return;
                }
                let mut headers: Vec<(String, String)> = Vec::new();
                for line in lines {
                    if line.is_empty() {
                        continue;
                    }
                    if let Some(colon) = line.find(':') {
                        headers.push((line[..colon].to_string(), line[colon + 1..].trim().to_string()));
                    }
                }
                let chunked = headers
                    .iter()
                    .any(|(k, v)| k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked"));
                let body_len: Option<usize> = headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, v)| v.trim().parse::<usize>().ok());
                if chunked {
                    self.respond_simple(idx, 501, "text/plain", b"chunked request bodies are not supported", true);
                    return;
                }
                if body_len.unwrap_or(0) > MAX_REQ_BODY {
                    self.respond_simple(idx, 413, "text/plain", b"request body too large", true);
                    return;
                }
                {
                    let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) else { return };
                    conn.rb.drain(..end + 4);
                    if let Kind::ClientHttp(r) = &mut conn.kind {
                        r.method = method;
                        r.path = target;
                        r.headers = headers;
                        r.body_len = body_len;
                        r.head_done = true;
                        let conn_close = r.header("connection").map(|v| v.to_ascii_lowercase().contains("close")).unwrap_or(false);
                        r.close_after = conn_close;
                    }
                }
            }
            // body
            let done_body = {
                let Some(conn) = self.conns.get(idx).and_then(|c| c.as_ref()) else { return };
                match &conn.kind {
                    Kind::ClientHttp(r) => r.body_len.map(|n| conn.rb.len() >= n).unwrap_or(true),
                    _ => return,
                }
            };
            if !done_body {
                return; // wait for the rest of the body
            }
            {
                let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) else { return };
                if let Kind::ClientHttp(r) = &mut conn.kind {
                    if let Some(n) = r.body_len {
                        r.body = conn.rb.drain(..n).collect();
                    }
                }
            }
            self.route(idx);
            // one request at a time: the next request is parsed after this
            // response has flushed (http_client_flushed resets the state)
            return;
        }
    }

    fn route(&mut self, idx: usize) {
        {
            let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) else { return };
            if let Kind::ClientHttp(r) = &mut conn.kind {
                r.routed = true;
            }
        }
        let (method, path, headers) = {
            let Some(conn) = self.conns.get(idx).and_then(|c| c.as_ref()) else { return };
            match &conn.kind {
                Kind::ClientHttp(r) => (r.method.clone(), r.path.clone(), r.headers.clone()),
                _ => return,
            }
        };
        self.stats.http_reqs += 1;
        let path_only: String = path.split('?').next().unwrap_or("").to_string();
        let query: String = match path.find('?') {
            Some(q) => path[q + 1..].to_string(),
            None => String::new(),
        };

        if method == "OPTIONS" {
            self.respond_simple(idx, 204, "text/plain", b"", false);
            return;
        }

        // -- WebSocket upgrades -------------------------------------------------
        let wants_upgrade = headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("upgrade") && v.to_ascii_lowercase().contains("websocket"));
        if wants_upgrade {
            if path_only == "/hydra" || path_only == "/hydra/" {
                self.upgrade_hydra(idx, &path);
                return;
            }
            if path_only == "/wisp" || path_only == "/wisp/" {
                self.upgrade_wisp(idx, &path);
                return;
            }
            // /f/<sid>/ws/<enc-url>
            if let Some((sid, enc)) = parse_f_ws(&path_only) {
                self.start_tunnel(idx, &sid, &enc);
                return;
            }
        }

        // -- static + api ------------------------------------------------------
        match path_only.as_str() {
            "/" | "/index.html" => {
                if self.assets_html.is_empty() {
                    self.respond_simple(idx, 200, "text/html; charset=utf-8",
                        b"<h1>Hydra server running</h1><p>Put hydra.html next to hydra-core and restart.</p>", false);
                } else {
                    let body = self.assets_html.clone();
                    self.respond_simple(idx, 200, "text/html; charset=utf-8", &body, false);
                }
                return;
            }
            "/inject.js" => {
                if self.assets_inject.is_empty() {
                    self.respond_simple(idx, 404, "text/plain", b"inject.js missing", false);
                } else {
                    let body = self.assets_inject.clone();
                    self.respond_simple(idx, 200, "application/javascript; charset=utf-8", &body, false);
                }
                return;
            }
            "/favicon.ico" => {
                self.respond_simple(idx, 204, "text/plain", b"", false);
                return;
            }
            "/healthz" => {
                let body = format!("{{\"ok\":true,\"version\":\"{}\"}}", VERSION);
                self.respond_simple(idx, 200, "application/json", body.as_bytes(), false);
                return;
            }
            "/api/stats" => {
                let s = &self.stats;
                let body = format!(
                    "{{\"started\":0,\"http\":{{\"requests\":{}}},\"wisp\":{{\"connections\":0,\"streams\":{}}},\"hydra\":{{\"connections\":{},\"streams\":{},\"resumed\":{}}},\"ws\":{{\"tunnels\":{}}},\"bytesIn\":{},\"bytesOut\":{},\"sessions\":{},\"version\":\"{}\"}}",
                    s.http_reqs, s.wisp_streams, s.hydra_conns, s.hydra_streams, s.hydra_resumed,
                    s.ws_tunnels, s.bytes_in, s.bytes_out, self.sessions.len(), VERSION
                );
                self.respond_simple(idx, 200, "application/json", body.as_bytes(), false);
                return;
            }
            "/api/session" => {
                if !auth_ok(self.auth_key.as_ref(), &path) {
                    self.respond_simple(idx, 401, "application/json", b"{\"error\":\"auth required\"}", true);
                    return;
                }
                let sid = self.sessions.create();
                let body = format!("{{\"sid\":\"{}\"}}", sid);
                self.respond_simple(idx, 200, "application/json", body.as_bytes(), false);
                return;
            }
            _ => {}
        }

        if path_only == "/api/cookies" {
            self.api_cookies(idx, &method, &query);
            return;
        }
        if path_only == "/api/storage" {
            self.api_storage(idx, &method, &query);
            return;
        }

        // -- /f/<sid>/<target> --------------------------------------------------
        if let Some((sid, target)) = parse_f(&path, &path_only) {
            self.proxy_fetch(idx, &sid, &target, &headers, &method);
            return;
        }

        self.respond_simple(idx, 404, "text/plain", b"404 - hydra", false);
    }

    // -----------------------------------------------------------------------
    // upgrades
    // -----------------------------------------------------------------------

    fn upgrade_hydra(&mut self, idx: usize, req_path: &str) {
        let key = {
            let Some(conn) = self.conns.get(idx).and_then(|c| c.as_ref()) else { return };
            match &conn.kind {
                Kind::ClientHttp(r) => r.header("sec-websocket-key").map(|s| s.to_string()),
                _ => None,
            }
        };
        let Some(key) = key else {
            self.respond_simple(idx, 400, "text/plain", b"missing sec-websocket-key", true);
            return;
        };
        if !auth_ok(self.auth_key.as_ref(), &req_path) {
            self.respond_simple(idx, 401, "text/plain", b"auth required (?key=...)", true);
            return;
        }
        let resp = ws::handshake_response(&key, "");
        self.queue_write(idx, &resp);
        let token = rand_token();
        if let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) {
            conn.kind = Kind::ClientHydra(HydraState {
                token,
                streams: Default::default(),
                frag: None,
                lanes: Default::default(),
                lane_credits: [0; PRIO_LANES],
            });
        }
        self.stats.hydra_conns += 1;
        // welcome: the session token used for migration ([0x0A][sid=0][token])
        let mut msg = Vec::with_capacity(21);
        msg.push(0x0A);
        msg.extend_from_slice(&0u32.to_le_bytes());
        msg.extend_from_slice(&token);
        self.send_ws_frame(idx, 0x2, &msg);
        self.try_flush(idx);
        // parse any frames already buffered
        self.parse_ws_client(idx, crate::proto::Proto::Hydra);
    }

    fn upgrade_wisp(&mut self, idx: usize, req_path: &str) {
        let key = {
            let Some(conn) = self.conns.get(idx).and_then(|c| c.as_ref()) else { return };
            match &conn.kind {
                Kind::ClientHttp(r) => r.header("sec-websocket-key").map(|s| s.to_string()),
                _ => None,
            }
        };
        let Some(key) = key else {
            self.respond_simple(idx, 400, "text/plain", b"missing sec-websocket-key", true);
            return;
        };
        if !auth_ok(self.auth_key.as_ref(), &req_path) {
            self.respond_simple(idx, 401, "text/plain", b"auth required (?key=...)", true);
            return;
        }
        let resp = ws::handshake_response(&key, "");
        self.queue_write(idx, &resp);
        if let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) {
            conn.kind = Kind::ClientWisp(WispState { streams: Default::default(), frag: None });
        }
        self.stats.wisp_conns += 1;
        // wisp v1 handshake: CONTINUE(stream_id 0, 256 KiB initial window)
        // tells the client the connection is ready (wisp-js waits for this)
        let mut cont = Vec::with_capacity(9);
        cont.push(0x03);
        cont.extend_from_slice(&0u32.to_le_bytes());
        cont.extend_from_slice(&(256 * 1024u32).to_le_bytes());
        self.send_ws_frame(idx, 0x2, &cont);
        self.try_flush(idx);
        self.parse_ws_client(idx, crate::proto::Proto::Wisp);
    }

    // -----------------------------------------------------------------------
    // api endpoints
    // -----------------------------------------------------------------------

    fn api_cookies(&mut self, idx: usize, method: &str, query: &str) {
        let q = parse_query(query);
        let get = |k: &str| -> Option<String> {
            q.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone())
        };
        let sid = get("sid").unwrap_or_default();
        let url = get("url").unwrap_or_default();
        if method == "GET" {
            let mut out = String::new();
            if let Some(u) = Url::parse(&url) {
                let session = self.sessions.get(&sid);
                if let Some(s) = session {
                    if let Some(c) = cookies_for(s, &u.hostname, &u.path, u.secure) {
                        out = c;
                    }
                }
            }
            self.respond_simple(idx, 200, "text/plain", out.as_bytes(), false);
            return;
        }
        if method == "POST" {
            // body: {sid, url, cookie}
            let body: Vec<u8> = {
                let Some(conn) = self.conns.get(idx).and_then(|c| c.as_ref()) else { return };
                match &conn.kind {
                    Kind::ClientHttp(r) => r.body.clone(),
                    _ => Vec::new(),
                }
            };
            let j = crate::session::parse_flat_object(&String::from_utf8_lossy(&body));
            let sid = j.get("sid").cloned().or(get("sid")).unwrap_or_default();
            if let (Some(url), Some(cookie)) = (j.get("url"), j.get("cookie")) {
                if let Some(u) = Url::parse(url) {
                    // document.cookie merge (same semantics as the JS server)
                    for pair in cookie.split(';') {
                        let eq = match pair.find('=') {
                            Some(e) if e > 0 => e,
                            _ => continue,
                        };
                        let name = pair[..eq].trim();
                        if name.is_empty() {
                            continue;
                        }
                        if matches!(
                            name.to_ascii_lowercase().as_str(),
                            "domain" | "path" | "expires" | "max-age" | "secure" | "httponly" | "samesite"
                        ) {
                            continue;
                        }
                        let value = pair[eq + 1..].trim();
                        if let Some(c) = parse_set_cookie(&format!("{}={}", name, value), &u.hostname) {
                            if let Some(s) = self.sessions.get(&sid) {
                                store_cookie(s, c);
                            }
                        }
                    }
                }
            }
            self.respond_simple(idx, 200, "application/json", b"{}", false);
            return;
        }
        self.respond_simple(idx, 405, "text/plain", b"", false);
    }

    fn api_storage(&mut self, idx: usize, method: &str, query: &str) {
        let q = parse_query(query);
        let get = |k: &str| -> Option<String> {
            q.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone())
        };
        let sid = get("sid").unwrap_or_default();
        let origin = get("origin").unwrap_or_default();
        let key = get("key");

        if method == "GET" {
            let mut out = String::from("{");
            let mut first = true;
            if !sid.is_empty() && !origin.is_empty() {
                if let Some(s) = self.sessions.get(&sid) {
                    if let Some(store) = s.storage.get(&origin) {
                        for (k, v) in store {
                            let include = match &key {
                                Some(want) => k == want,
                                None => true,
                            };
                            if include {
                                if !first {
                                    out.push(',');
                                }
                                out.push_str(&format!("\"{}\":", crate::session::json_escape(k)));
                                out.push_str(&format!("\"{}\"", crate::session::json_escape(v)));
                                first = false;
                                if key.is_some() {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            out.push('}');
            self.respond_simple(idx, 200, "application/json", out.as_bytes(), false);
            return;
        }
        if method == "POST" {
            let body: Vec<u8> = {
                let Some(conn) = self.conns.get(idx).and_then(|c| c.as_ref()) else { return };
                match &conn.kind {
                    Kind::ClientHttp(r) => r.body.clone(),
                    _ => Vec::new(),
                }
            };
            let j = crate::session::parse_flat_object(&String::from_utf8_lossy(&body));
            let sid = j.get("sid").cloned().unwrap_or(sid);
            if let (Some(org), Some(k)) = (j.get("origin"), j.get("key")) {
                let v = j.get("value").cloned().unwrap_or_default();
                if let Some(s) = self.sessions.get(&sid) {
                    s.storage.entry(org.clone()).or_default().insert(k.clone(), v);
                }
            }
            self.respond_simple(idx, 200, "application/json", b"{}", false);
            return;
        }
        if method == "DELETE" {
            if !sid.is_empty() && !origin.is_empty() {
                if let Some(s) = self.sessions.get(&sid) {
                    match &key {
                        Some(k) => {
                            if let Some(store) = s.storage.get_mut(&origin) {
                                store.remove(k);
                            }
                        }
                        None => {
                            s.storage.remove(&origin);
                        }
                    }
                }
            }
            self.respond_simple(idx, 200, "application/json", b"{}", false);
            return;
        }
        self.respond_simple(idx, 405, "text/plain", b"", false);
    }

    // -----------------------------------------------------------------------
    // /f/ fetch proxy
    // -----------------------------------------------------------------------

    fn proxy_fetch(&mut self, idx: usize, sid: &str, target_str: &str, req_headers: &[(String, String)], method: &str) {
        let Some(target) = Url::parse(target_str) else {
            self.send_http_error(idx, 400, &format!("Invalid target URL: {}", target_str));
            return;
        };
        // get-or-create session (auto-session like the JS server). With
        // --auth on, sessions only exist if /api/session was called with the
        // key, so unknown sids are rejected — /f/ URLs can't be forged.
        if !is_valid_sid(sid) {
            self.send_http_error(idx, 400, "bad session id");
            return;
        }
        if self.auth_key.is_some() && self.sessions.get(sid).is_none() {
            self.send_http_error(idx, 401, "unknown session (auth enabled)");
            return;
        }
        self.sessions.ensure(sid);
        let session_cookies = {
            self.sessions
                .get(sid)
                .and_then(|s| cookies_for(s, &target.hostname, &target.path, target.secure))
        };

        // build the upstream request
        let mut head = String::with_capacity(512);
        head.push_str(&format!("{} {} HTTP/1.1\r\n", method, target.path_and_search()));
        head.push_str(&format!("Host: {}\r\n", target.host_header()));
        for (k, v) in req_headers {
            let lk = k.to_ascii_lowercase();
            if is_stripped_req(&lk) {
                continue;
            }
            if lk == "content-length" {
                continue; // recomputed below
            }
            head.push_str(&format!("{}: {}\r\n", k, v));
        }
        head.push_str("Accept-Encoding: identity\r\n");
        if let Some((_, v)) = req_headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("origin")) {
            let _ = v;
            head.push_str(&format!("Origin: {}\r\n", target.origin()));
        }
        if let Some((_, v)) = req_headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("referer")) {
            if let Some(inner) = extract_target_from_proxy_url(v) {
                if let Some(u) = Url::parse(&inner).or_else(|| target.resolve(&inner)) {
                    head.push_str(&format!("Referer: {}\r\n", u.href()));
                }
            }
        }
        if let Some(c) = session_cookies {
            head.push_str(&format!("Cookie: {}\r\n", c));
        }

        let body: Vec<u8> = {
            let Some(conn) = self.conns.get(idx).and_then(|c| c.as_ref()) else { return };
            match &conn.kind {
                Kind::ClientHttp(r) => r.body.clone(),
                _ => Vec::new(),
            }
        };
        if !body.is_empty() {
            head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        head.push_str("\r\n");

        let mut req = Vec::with_capacity(head.len() + body.len());
        req.extend_from_slice(head.as_bytes());
        req.extend_from_slice(&body);

        if target.secure && self.tls.is_none() {
            self.send_http_error(idx, 502, "https upstreams need libssl (not found on this machine)");
            return;
        }

        let mut state = HttpFetch::new(
            idx,
            self.conns.get(idx).and_then(|c| c.as_ref()).map(|c| c.gen).unwrap_or(0),
            sid.to_string(),
            target.secure,
            target.hostname.clone(),
            target.href(),
            method.to_string(),
        );
        state.req = req;
        state.is_head = method == "HEAD";
        let gen = state.gen;
        self.pending_fetch.insert((idx, gen), state);
        self.submit_job(Purpose::HttpFetch {
            owner: idx,
            gen,
            sid: sid.to_string(),
            host: target.hostname.clone(),
            port: target.port,
        });
    }

    // -----------------------------------------------------------------------
    // upstream fetch state machine
    // -----------------------------------------------------------------------

    pub fn on_upstream_http_writable(&mut self, u: usize) {
        // TLS handshake first
        let (phase_secure, established) = {
            let Some(conn) = self.conns.get(u).and_then(|c| c.as_ref()) else { return };
            match &conn.kind {
                Kind::UpstreamHttp(st) => (st.secure, st.phase != HttpUpPhase::TlsHandshake),
                _ => (false, true),
            }
        };
        if phase_secure && !established {
            let done = {
                let Some(conn) = self.conns.get_mut(u).and_then(|c| c.as_mut()) else { return };
                match &mut conn.sock {
                    Sock::Tls(t) => t.handshake_step().unwrap_or(false),
                    _ => true,
                }
            };
            if !done {
                return; // keep waiting for IO
            }
            {
                let Some(conn) = self.conns.get_mut(u).and_then(|c| c.as_mut()) else { return };
                if let Kind::UpstreamHttp(st) = &mut conn.kind {
                    st.phase = HttpUpPhase::WritingRequest;
                }
                self.set_interest(u, EPOLLIN); // drop EPOLLOUT until we have data
            }
        }
        // send the request
        let needs_write = {
            let Some(conn) = self.conns.get(u).and_then(|c| c.as_ref()) else { return };
            match &conn.kind {
                Kind::UpstreamHttp(st) => matches!(st.phase, HttpUpPhase::WritingRequest),
                _ => false,
            }
        };
        if needs_write {
            let req: Vec<u8> = {
                let Some(conn) = self.conns.get_mut(u).and_then(|c| c.as_mut()) else { return };
                match &mut conn.kind {
                    Kind::UpstreamHttp(st) => std::mem::take(&mut st.req),
                    _ => Vec::new(),
                }
            };
            if !req.is_empty() {
                self.queue_write(u, &req);
            }
            self.try_flush(u);
            let drained = self
                .conns
                .get(u)
                .and_then(|c| c.as_ref())
                .map(|c| c.wb.is_empty())
                .unwrap_or(false);
            if drained {
                self.http_request_sent(u);
            }
        } else {
            self.try_flush(u);
        }
    }

    pub fn http_request_sent(&mut self, u: usize) {
        let Some(conn) = self.conns.get_mut(u).and_then(|c| c.as_mut()) else { return };
        match &mut conn.kind {
            Kind::UpstreamHttp(st) => {
                st.phase = HttpUpPhase::ReadingHead;
                st.req_off = usize::MAX; // marker: request fully sent
            }
            _ => {}
        }
        // the request is gone; stop watching writability or epoll will spin
        self.set_interest(u, EPOLLIN);
    }

    pub fn on_upstream_http_readable(&mut self, u: usize) {
        let (_n, eof) = self.do_read(u);
        if self.conns.get(u).and_then(|c| c.as_ref()).is_none() {
            return;
        }
        // TLS handshake may have completed on this read event
        let phase = {
            let Some(conn) = self.conns.get(u).and_then(|c| c.as_ref()) else { return };
            match &conn.kind {
                Kind::UpstreamHttp(st) => match st.phase {
                    HttpUpPhase::TlsHandshake => 0,
                    HttpUpPhase::WritingRequest => 1,
                    HttpUpPhase::ReadingHead => 2,
                    HttpUpPhase::Streaming => 3,
                },
                _ => return,
            }
        };
        if phase == 0 {
            self.on_upstream_http_writable(u);
            return;
        }
        if phase == 1 {
            // still writing the request; readable during that is fine (TLS)
            return;
        }
        if phase == 2 {
            if !self.http_parse_response_head(u) {
                if eof {
                    self.drop_conn(u); // 502 fires via drop_conn's notify
                }
                return;
            }
        }
        // Streaming
        self.http_stream_body(u);
        if eof {
            // EOF mid-stream: finish the response from what we have
            self.http_upstream_eof(u);
        }
    }

    /// Parse the upstream response head. Returns false when more bytes are needed.
    fn http_parse_response_head(&mut self, u: usize) -> bool {
        let parsed = {
            let Some(conn) = self.conns.get(u).and_then(|c| c.as_ref()) else { return false };
            let rb = &conn.rb;
            if rb.len() > 96 * 1024 {
                return false; // cap; will be treated as error by caller on EOF
            }
            find_sub(rb, b"\r\n\r\n", 0).map(|end| {
                let head = String::from_utf8_lossy(&rb[..end]).into_owned();
                (end + 4, head)
            })
        };
        let Some((consumed, head)) = parsed else { return false };
        {
            let Some(conn) = self.conns.get_mut(u).and_then(|c| c.as_mut()) else { return false };
            conn.rb.drain(..consumed);
        }
        let mut lines = head.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let status: u16 = status_line
            .split(' ')
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(502);
        let mut headers: Vec<(String, String)> = Vec::new();
        for line in lines {
            if let Some(colon) = line.find(':') {
                headers.push((line[..colon].to_string(), line[colon + 1..].trim().to_string()));
            }
        }
        let header = |name: &str| -> Option<String> {
            headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.clone())
        };
        let content_type = header("content-type").unwrap_or_default().to_ascii_lowercase();
        let encoding = header("content-encoding").unwrap_or_default().trim().to_ascii_lowercase();
        let content_length: Option<u64> = header("content-length").and_then(|v| v.trim().parse().ok());
        let chunked = header("transfer-encoding")
            .map(|v| v.to_ascii_lowercase().contains("chunked"))
            .unwrap_or(false);

        // session cookie storage
        {
            let (sid, host) = {
                let Some(conn) = self.conns.get(u).and_then(|c| c.as_ref()) else { return false };
                match &conn.kind {
                    Kind::UpstreamHttp(st) => (st.sid.clone(), st.host.clone()),
                    _ => return false,
                }
            };
            let host_l = host.to_ascii_lowercase();
            for (k, v) in &headers {
                if k.eq_ignore_ascii_case("set-cookie") {
                    if let Some(c) = parse_set_cookie(v, &host_l) {
                        if let Some(s) = self.sessions.get(&sid) {
                            store_cookie(s, c);
                        }
                    }
                }
            }
        }

        // rewrite decision (identity encoding only; we asked for it)
        let is_html = content_type.contains("text/html") || content_type.contains("application/xhtml");
        let is_css = content_type.contains("text/css");
        let no_body = status == 204 || status == 304;
        let rewrite: u8 = if (is_html || is_css)
            && !no_body
            && (encoding.is_empty() || encoding == "identity")
        {
            if is_html { 1 } else { 2 }
        } else {
            0
        };

        // build the client response head
        let (sid, target_str, is_head) = {
            let Some(conn) = self.conns.get(u).and_then(|c| c.as_ref()) else { return false };
            match &conn.kind {
                Kind::UpstreamHttp(st) => (st.sid.clone(), st.target_str.clone(), st.is_head),
                _ => return false,
            }
        };
        let target = Url::parse(&target_str);
        let mut out = String::with_capacity(head.len() + 256);
        out.push_str(&format!("HTTP/1.1 {} {}\r\n", status, status_text(status)));
        let mut out_chunked = false;
        let mut kept_content_length: Option<u64> = None;
        for (k, v) in &headers {
            let lk = k.to_ascii_lowercase();
            if is_stripped_res(&lk) {
                continue;
            }
            if lk == "permissions-policy" {
                // Chromium dropped interest-cohort (FLoC); passing it
                // through makes Edge log an unrecognized-feature error
                // on every proxied page. Strip just that directive.
                let clean: Vec<&str> = v
                    .split(',')
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty() && !s.to_ascii_lowercase().starts_with("interest-cohort"))
                    .collect();
                if !clean.is_empty() {
                    out.push_str(&format!("{}: {}\r\n", k, clean.join(", ")));
                }
                continue;
            }
            if rewrite != 0 && (lk == "content-length" || lk == "content-encoding") {
                continue;
            }
            if lk == "content-length" {
                // we re-chunk when the upstream is chunked; keep CL only when
                // we pass the body through untouched
                if chunked {
                    continue;
                }
                kept_content_length = v.trim().parse().ok();
                continue;
            }
            if lk == "transfer-encoding" {
                continue; // re-emitted below if needed
            }
            if lk == "location" && (300..400).contains(&status) {
                if let Some(t) = &target {
                    if let Some(abs) = t.resolve(v.trim()).or_else(|| Url::parse(v.trim())) {
                        out.push_str(&format!("Location: {}\r\n", proxy_path(&sid, &abs)));
                    } else {
                        out.push_str(&format!("{}: {}\r\n", k, v));
                    }
                } else {
                    out.push_str(&format!("{}: {}\r\n", k, v));
                }
                continue;
            }
            if lk == "refresh" {
                if let Some(t) = &target {
                    match rewrite_refresh_value(v, t, &sid) {
                        Some(nv) => out.push_str(&format!("Refresh: {}\r\n", nv)),
                        None => out.push_str(&format!("{}: {}\r\n", k, v)),
                    }
                } else {
                    out.push_str(&format!("{}: {}\r\n", k, v));
                }
                continue;
            }
            out.push_str(&format!("{}: {}\r\n", k, v));
        }
        out.push_str("Access-Control-Allow-Origin: *\r\n");
        out.push_str("Access-Control-Expose-Headers: *\r\n");
        out.push_str("Access-Control-Allow-Headers: *\r\n");
        out.push_str(&format!("X-Hydra-Proxy: {}\r\n", VERSION));

        // body framing toward the client
        let head_only = is_head || no_body;
        if head_only {
            // no body, no framing headers
        } else if rewrite != 0 {
            // length computed after the rewrite
        } else if !chunked {
            if let Some(cl) = kept_content_length {
                out.push_str(&format!("Content-Length: {}\r\n", cl));
            }
            if kept_content_length.is_none() {
                out.push_str("Transfer-Encoding: chunked\r\n");
                out_chunked = true;
            }
        } else {
            out.push_str("Transfer-Encoding: chunked\r\n");
            out_chunked = true;
        }
        // connection policy: keep the client socket unless it asked to close
        let close_after = {
            let Some(conn) = self.conns.get(u).and_then(|c| c.as_ref()) else { return false };
            let owner = match &conn.kind { Kind::UpstreamHttp(st) => st.owner, _ => return false };
            self.conns.get(owner).and_then(|c| c.as_ref())
                .and_then(|c| match &c.kind { Kind::ClientHttp(r) => Some(r.close_after), _ => None })
                .unwrap_or(false)
        };
        out.push_str(if close_after { "Connection: close\r\n" } else { "Connection: keep-alive\r\n" });
        out.push_str("\r\n");

        {
            let Some(conn) = self.conns.get_mut(u).and_then(|c| c.as_mut()) else { return false };
            if let Kind::UpstreamHttp(st) = &mut conn.kind {
                st.status = status;
                st.resp_head_sent = true;
                st.up_chunked = chunked;
                st.up_remaining = if chunked { None } else { content_length };
                st.chunk_state = if chunked { 0 } else { 1 };
                st.chunk_rem = if chunked { 0 } else { content_length.unwrap_or(u64::MAX) };
                st.rewrite = rewrite;
                st.no_body = no_body;
                st.phase = HttpUpPhase::Streaming;
            }
        }
        let owner = {
            let Some(conn) = self.conns.get(u).and_then(|c| c.as_ref()) else { return false };
            match &conn.kind { Kind::UpstreamHttp(st) => st.owner, _ => return false }
        };
        self.queue_write(owner, out.as_bytes());
        self.try_flush(owner);
        if head_only {
            // response complete
            self.finish_client_response(owner, close_after);
            self.drop_conn(u);
            return true;
        }
        true
    }

    /// Stream upstream body bytes toward the client. Three shapes:
    ///  - rewrite + fixed/EOF body: buffer raw, finalize on EOF
    ///  - chunked (any): decode framing; rewrite buffers decoded data and
    ///    finalizes on the terminating chunk, passthrough re-emits chunks
    ///  - passthrough fixed length: raw copy until content-length is hit
    fn http_stream_body(&mut self, u: usize) {
        loop {
            let owner_ok = {
                let Some(conn) = self.conns.get(u).and_then(|c| c.as_ref()) else { return };
                match &conn.kind {
                    Kind::UpstreamHttp(st) => {
                        st.owner < usize::MAX && matches!(st.phase, HttpUpPhase::Streaming)
                    }
                    _ => false,
                }
            };
            if !owner_ok {
                return;
            }
            // client backpressure
            let (owner, gen) = {
                let Some(conn) = self.conns.get(u).and_then(|c| c.as_ref()) else { return };
                match &conn.kind {
                    Kind::UpstreamHttp(st) => (st.owner, st.gen),
                    _ => return,
                }
            };
            let client_alive = self
                .conns
                .get(owner)
                .and_then(|c| c.as_ref())
                .map(|c| c.gen == gen && matches!(c.kind, Kind::ClientHttp(_)))
                .unwrap_or(false);
            if !client_alive {
                self.drop_conn(u);
                return;
            }
            let client_wb = self.conns.get(owner).and_then(|c| c.as_ref()).map(|c| c.wb.len()).unwrap_or(0);
            if client_wb > PAUSE_WB {
                self.pause_reads(u);
                return;
            }
            let rb_len = self.conns.get(u).and_then(|c| c.as_ref()).map(|c| c.rb.len()).unwrap_or(0);
            if rb_len == 0 {
                return;
            }
            let (rewrite, up_chunked, up_remaining, chunk_state, chunk_rem, no_body) = {
                let Some(conn) = self.conns.get(u).and_then(|c| c.as_ref()) else { return };
                match &conn.kind {
                    Kind::UpstreamHttp(st) => (
                        st.rewrite,
                        st.up_chunked,
                        st.up_remaining,
                        st.chunk_state,
                        st.chunk_rem,
                        st.no_body,
                    ),
                    _ => return,
                }
            };
            let _ = no_body;
            if rewrite != 0 && !up_chunked {
                // buffer raw body bytes until EOF, then rewrite once
                let take: Vec<u8> = {
                    let Some(conn) = self.conns.get_mut(u).and_then(|c| c.as_mut()) else { return };
                    conn.rb.drain(..).collect()
                };
                let too_big = {
                    let Some(conn) = self.conns.get_mut(u).and_then(|c| c.as_mut()) else { return };
                    match &mut conn.kind {
                        Kind::UpstreamHttp(st) => {
                            st.body_buf.extend_from_slice(&take);
                            st.body_buf.len() > MAX_REWRITE
                        }
                        _ => false,
                    }
                };
                if too_big {
                    self.send_http_error(owner, 502, "resource too large to rewrite");
                    self.drop_conn(u);
                    return;
                }
                return; // wait for EOF
            }
            if up_chunked {
                // decode chunk framing
                let mut out: Vec<u8> = Vec::with_capacity(rb_len + 64);
                let mut finished = false;
                let mut consumed = 0usize;
                {
                    let Some(conn) = self.conns.get(u).and_then(|c| c.as_ref()) else { return };
                    let rb = &conn.rb;
                    let (mut c_state, mut c_rem) = (chunk_state, chunk_rem);
                    loop {
                        match c_state {
                            0 => {
                                // chunk size line
                                match find_sub(rb, b"\r\n", consumed) {
                                    Some(e) => {
                                        let line = String::from_utf8_lossy(&rb[consumed..e]).into_owned();
                                        let size_str = line.split(';').next().unwrap_or("").trim();
                                        let size = u64::from_str_radix(size_str, 16).unwrap_or(0);
                                        consumed = e + 2;
                                        if size == 0 {
                                            // terminating chunk: skip trailers up to
                                            // the blank line
                                            if rb.len() >= consumed + 2 && &rb[consumed..consumed + 2] == b"\r\n" {
                                                consumed += 2;
                                                finished = true;
                                                break;
                                            } else if let Some(e4) = find_sub(rb, b"\r\n\r\n", consumed) {
                                                consumed = e4 + 4;
                                                finished = true;
                                                break;
                                            } else {
                                                break; // wait for trailers
                                            }
                                        } else {
                                            c_rem = size;
                                            c_state = 1;
                                        }
                                    }
                                    None => break,
                                }
                            }
                            1 => {
                                let avail = (rb.len() - consumed).min(c_rem as usize);
                                if avail == 0 {
                                    break;
                                }
                                if rewrite != 0 {
                                    // decoded bytes go into the rewrite buffer
                                    out.extend_from_slice(&rb[consumed..consumed + avail]);
                                } else {
                                    out.extend_from_slice(format!("{:x}\r\n", avail).as_bytes());
                                    out.extend_from_slice(&rb[consumed..consumed + avail]);
                                    out.extend_from_slice(b"\r\n");
                                }
                                consumed += avail;
                                c_rem -= avail as u64;
                                if c_rem == 0 {
                                    c_state = 2;
                                }
                            }
                            2 => {
                                if rb.len() - consumed >= 2 {
                                    consumed += 2; // CRLF after chunk data
                                    c_state = 0;
                                } else {
                                    break;
                                }
                            }
                            _ => break,
                        }
                    }
                    let state = (c_state, c_rem);
                    let Some(conn) = self.conns.get_mut(u).and_then(|c| c.as_mut()) else { return };
                    conn.rb.drain(..consumed);
                    if let Kind::UpstreamHttp(st) = &mut conn.kind {
                        st.chunk_state = state.0;
                        st.chunk_rem = state.1;
                    }
                }
                if rewrite != 0 {
                    // append decoded bytes to the rewrite buffer
                    if !out.is_empty() {
                        let too_big = {
                            let Some(conn) = self.conns.get_mut(u).and_then(|c| c.as_mut()) else { return };
                            match &mut conn.kind {
                                Kind::UpstreamHttp(st) => {
                                    st.body_buf.extend_from_slice(&out);
                                    st.body_buf.len() > MAX_REWRITE
                                }
                                _ => false,
                            }
                        };
                        if too_big {
                            self.send_http_error(owner, 502, "resource too large to rewrite");
                            self.drop_conn(u);
                            return;
                        }
                    }
                    if finished {
                        self.http_finish_rewrite(u, owner);
                        return;
                    }
                    return;
                }
                if !out.is_empty() {
                    self.stats.bytes_out += out.len() as u64;
                    self.queue_write(owner, &out);
                    self.try_flush(owner);
                }
                if finished {
                    self.queue_write(owner, b"0\r\n\r\n");
                    self.try_flush(owner);
                    self.finish_client_response(owner, self.client_close_after(owner));
                    self.drop_conn(u);
                    return;
                }
                return;
            }
            // fixed-length (or EOF-delimited) passthrough
            let allowed = up_remaining.unwrap_or(u64::MAX).min(rb_len as u64) as usize;
            let take: Vec<u8> = {
                let Some(conn) = self.conns.get_mut(u).and_then(|c| c.as_mut()) else { return };
                conn.rb.drain(..allowed).collect()
            };
            let done = {
                let Some(conn) = self.conns.get_mut(u).and_then(|c| c.as_mut()) else { return };
                match &mut conn.kind {
                    Kind::UpstreamHttp(st) => {
                        if let Some(r) = st.up_remaining.as_mut() {
                            *r -= take.len() as u64;
                            *r == 0
                        } else {
                            false
                        }
                    }
                    _ => false,
                }
            };
            self.stats.bytes_out += take.len() as u64;
            self.queue_write(owner, &take);
            self.try_flush(owner);
            if done {
                self.finish_client_response(owner, self.client_close_after(owner));
                self.drop_conn(u);
                return;
            }
            continue;
        }
    }

    /// Upstream closed mid-stream: finalize whatever framing we promised.
    fn http_upstream_eof(&mut self, u: usize) {
        let (rewrite, owner, gen, up_chunked) = {
            let Some(conn) = self.conns.get(u).and_then(|c| c.as_ref()) else { return };
            match &conn.kind {
                Kind::UpstreamHttp(st) => (st.rewrite, st.owner, st.gen, st.up_chunked),
                _ => return,
            }
        };
        let client_alive = self
            .conns
            .get(owner)
            .and_then(|c| c.as_ref())
            .map(|c| c.gen == gen && matches!(c.kind, Kind::ClientHttp(_)))
            .unwrap_or(false);
        if !client_alive {
            self.drop_conn(u);
            return;
        }
        // deliver anything left in rb first
        self.http_stream_body(u);
        if self.conns.get(u).and_then(|c| c.as_ref()).is_none() {
            return; // streaming already finished it
        }
        if rewrite != 0 {
            self.http_finish_rewrite(u, owner);
            return;
        }
        if up_chunked {
            // unterminated chunked stream: close out with a terminal chunk
            self.queue_write(owner, b"0\r\n\r\n");
            self.try_flush(owner);
            self.finish_client_response(owner, self.client_close_after(owner));
            self.drop_conn(u);
        } else {
            // fixed length ran short or EOF-delimited body
            let remaining = {
                let Some(conn) = self.conns.get(u).and_then(|c| c.as_ref()) else { return };
                match &conn.kind { Kind::UpstreamHttp(st) => st.up_remaining, _ => None }
            };
            if remaining == Some(0) {
                self.finish_client_response(owner, self.client_close_after(owner));
            } else {
                // short body: can't reuse the connection safely
                self.finish_client_response(owner, true);
            }
            self.drop_conn(u);
        }
    }

    /// Buffering complete: rewrite the body and emit with a content-length.
    fn http_finish_rewrite(&mut self, u: usize, owner: usize) {
        let (sid, target_str, rewrite, body_buf) = {
            let Some(conn) = self.conns.get_mut(u).and_then(|c| c.as_mut()) else { return };
            match &mut conn.kind {
                Kind::UpstreamHttp(st) => {
                    (st.sid.clone(), st.target_str.clone(), st.rewrite, std::mem::take(&mut st.body_buf))
                }
                _ => return,
            }
        };
        let Some(target) = Url::parse(&target_str) else {
            self.send_http_error(owner, 502, "rewrite failed: bad target");
            self.drop_conn(u);
            return;
        };
        // cookies for inject.js
        let cookie_str = self
            .sessions
            .get(&sid)
            .and_then(|s| cookies_for(s, &target.hostname, &target.path, target.secure))
            .unwrap_or_default();
        let out_bytes: Vec<u8> = if rewrite == 1 {
            rewrite_html(&body_buf, &target, &sid, &js_json_string(&cookie_str), &self.assets_inject)
        } else {
            rewrite_css(&body_buf, &target, &sid)
        };
        let mut head = String::with_capacity(128);
        head.push_str(&format!("Content-Length: {}\r\n", out_bytes.len()));
        head.push_str("\r\n");
        self.queue_write(owner, head.as_bytes());
        self.queue_write(owner, &out_bytes);
        self.stats.bytes_out += out_bytes.len() as u64;
        self.try_flush(owner);
        self.finish_client_response(owner, self.client_close_after(owner));
        self.drop_conn(u);
    }

    fn client_close_after(&self, owner: usize) -> bool {
        self.conns
            .get(owner)
            .and_then(|c| c.as_ref())
            .and_then(|c| match &c.kind { Kind::ClientHttp(r) => Some(r.close_after), _ => None })
            .unwrap_or(false)
    }

    /// Mark the client response complete; recycle or close on flush.
    fn finish_client_response(&mut self, owner: usize, close_after: bool) {
        let Some(conn) = self.conns.get_mut(owner).and_then(|c| c.as_mut()) else { return };
        match &mut conn.kind {
            Kind::ClientHttp(r) => {
                r.served = true;
                r.close_after = r.close_after || close_after;
            }
            _ => {}
        }
    }

    /// Called from on_flushed when a client socket drains: recycle or close,
    /// and resume a paused upstream fetch.
    pub fn http_client_flushed(&mut self, idx: usize) {
        let (served, close_after, upstream, upstream_gen) = {
            let Some(conn) = self.conns.get(idx).and_then(|c| c.as_ref()) else { return };
            match &conn.kind {
                Kind::ClientHttp(r) => (r.served, r.close_after, r.upstream, r.upstream_gen),
                _ => return,
            }
        };
        // resume the upstream if it was paused on our backpressure
        if let Some(up) = upstream {
            if let Some(c) = self.conns.get(up).and_then(|c| c.as_ref()) {
                if c.gen == upstream_gen && c.paused {
                    self.resume_reads(up);
                    self.on_upstream_http_readable(up);
                    if self.conns.get(up).and_then(|c| c.as_ref()).is_none() {
                        return;
                    }
                }
            }
        }
        if served {
            if close_after {
                self.drop_conn(idx);
            } else {
                // keep-alive: ready for the next request
                if let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) {
                    if let Kind::ClientHttp(r) = &mut conn.kind {
                        r.reset();
                    }
                }
                self.parse_http_requests(idx);
            }
        }
    }

    // -----------------------------------------------------------------------
    // responses
    // -----------------------------------------------------------------------

    fn respond_simple(&mut self, idx: usize, status: u16, ctype: &str, body: &[u8], close: bool) {
        let mut head = String::with_capacity(160);
        head.push_str(&format!("HTTP/1.1 {} {}\r\n", status, status_text(status)));
        head.push_str(&format!("Content-Type: {}\r\n", ctype));
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        head.push_str("Access-Control-Allow-Origin: *\r\n");
        head.push_str("Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS\r\n");
        head.push_str("Access-Control-Allow-Headers: *\r\n");
        head.push_str("Cache-Control: no-store\r\n");
        if status == 204 {
            // no content-length for 204 (spec: no body)
            head = head.replace(&format!("Content-Length: {}\r\n", body.len()), "");
        }
        head.push_str(if close { "Connection: close\r\n" } else { "Connection: keep-alive\r\n" });
        head.push_str("\r\n");
        self.queue_write(idx, head.as_bytes());
        if status != 204 {
            self.queue_write(idx, body);
        }
        {
            let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) else { return };
            if let Kind::ClientHttp(r) = &mut conn.kind {
                r.routed = true;
                r.served = true;
                r.close_after = close;
            }
        }
        self.try_flush(idx);
    }

    pub fn send_http_error(&mut self, idx: usize, code: u16, message: &str) {
        let body = format!(
            "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Hydra error</title><style>body{{font-family:system-ui,sans-serif;background:#0d1117;color:#e6edf3;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}}.box{{max-width:640px;padding:32px;background:#161b22;border:1px solid #30363d;border-radius:12px}}h1{{color:#f85149;font-size:20px;margin:0 0 12px}}code{{color:#79c0ff;word-break:break-all}}p{{color:#8b949e;line-height:1.5}}</style></head><body><div class=\"box\"><h1>&#9888;&#65039; Hydra proxy error {}</h1><p>{}</p><p>The proxy could not reach or process this page. Check that the host is reachable from the Hydra server.</p><script>try{{parent.postMessage({{__hydra:true,type:\"error\",code:{},message:{}}},\"*\")}}catch(e){{}}</script></div></body></html>",
            code,
            crate::session::json_escape(message),
            code,
            crate::session::json_escape(message),
        );
        self.respond_simple(idx, code, "text/html; charset=utf-8", body.as_bytes(), true);
    }

    // -----------------------------------------------------------------------
    // /f/<sid>/ws/... tunnels
    // -----------------------------------------------------------------------

    fn start_tunnel(&mut self, idx: usize, sid: &str, enc_target: &str) {
        if self.auth_key.is_some() && self.sessions.get(sid).is_none() {
            self.respond_simple(idx, 401, "text/plain", b"unknown session", true);
            return;
        }
        let target_str = percent_decode(enc_target);
        let Some(target) = Url::parse(&target_str) else {
            self.respond_simple(idx, 400, "text/plain", b"invalid tunnel target", true);
            return;
        };
        let (key, subproto, ua) = {
            let Some(conn) = self.conns.get(idx).and_then(|c| c.as_ref()) else { return };
            match &conn.kind {
                Kind::ClientHttp(r) => {
                    let key = r.header("sec-websocket-key").map(|s| s.to_string()).unwrap_or_default();
                    let sp = r.header("sec-websocket-protocol").map(|s| s.to_string());
                    let ua = r.header("user-agent").map(|s| s.to_string()).unwrap_or_default();
                    (key, sp, ua)
                }
                _ => return,
            }
        };
        // session cookies for the remote handshake
        let cookie_str = self
            .sessions
            .get(sid)
            .and_then(|s| cookies_for(s, &target.hostname, &target.path, target.secure))
            .unwrap_or_default();

        // build the upstream websocket handshake (we are the client there)
        let up_key = crate::base64::b64_encode(&rand_token());
        let mut req = String::with_capacity(320);
        req.push_str(&format!("GET {} HTTP/1.1\r\n", target.path_and_search()));
        req.push_str(&format!("Host: {}\r\n", target.host_header()));
        req.push_str("Upgrade: websocket\r\n");
        req.push_str("Connection: Upgrade\r\n");
        req.push_str(&format!("Sec-WebSocket-Key: {}\r\n", up_key));
        req.push_str("Sec-WebSocket-Version: 13\r\n");
        if let Some(sp) = &subproto {
            req.push_str(&format!("Sec-WebSocket-Protocol: {}\r\n", sp));
        }
        req.push_str(&format!("Origin: {}\r\n", target.origin()));
        if !cookie_str.is_empty() {
            req.push_str(&format!("Cookie: {}\r\n", cookie_str));
        }
        if !ua.is_empty() {
            req.push_str(&format!("User-Agent: {}\r\n", ua));
        }
        req.push_str("\r\n");

        if target.secure && self.tls.is_none() {
            self.respond_simple(idx, 502, "text/plain", b"tls unavailable", true);
            return;
        }
        let gen = self.conns.get(idx).and_then(|c| c.as_ref()).map(|c| c.gen).unwrap_or(0);
        self.pending_tunnel.insert(
            (idx, gen),
            TunnelPending {
                owner: idx,
                gen,
                secure: target.secure,
                host: target.hostname.clone(),
                req: req.into_bytes(),
                client_key: key,
                subproto,
            },
        );
        self.submit_job(Purpose::TunnelConnect {
            owner: idx,
            gen,
            host: target.hostname.clone(),
            port: target.port,
        });
    }
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

/// Constant-time byte equality (no early exit on the first differing
/// byte; a length difference is folded into the accumulator).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff: u8 = if a.len() == b.len() { 0 } else { 1 };
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = if i < a.len() { a[i] } else { 0 };
        let y = if i < b.len() { b[i] } else { 0 };
        diff |= x ^ y;
    }
    diff == 0
}

/// Query-string auth gate: when the server was started with --auth, the
/// request must carry ?key=<secret>.
fn auth_ok(key: Option<&String>, req_path: &str) -> bool {
    let Some(k) = key else { return true };
    let query = match req_path.split_once('?') {
        Some((_, q)) => q,
        None => return false,
    };
    for (a, b) in parse_query(query) {
        if a == "key" && ct_eq(b.as_bytes(), k.as_bytes()) {
            return true;
        }
    }
    false
}

fn is_valid_sid(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Match /f/<sid>/ws/<enc> on the path-only string.
fn parse_f_ws(path_only: &str) -> Option<(String, String)> {
    let rest = path_only.strip_prefix("/f/")?;
    if rest.len() < 16 + 4 {
        return None;
    }
    let sid = &rest[..16];
    if !is_valid_sid(sid) {
        return None;
    }
    let after = &rest[16..];
    let enc = after.strip_prefix("/ws/")?;
    Some((sid.to_string(), enc.to_string()))
}

/// Match /f/<sid>/<target> — returns (sid, target incl. query).
fn parse_f(path: &str, _path_only: &str) -> Option<(String, String)> {
    let rest = path.strip_prefix("/f/")?;
    if rest.len() < 17 {
        return None;
    }
    let sid = &rest[..16];
    if !is_valid_sid(sid) {
        return None;
    }
    let target = rest[16..].strip_prefix('/')?;
    if target.is_empty() {
        return None;
    }
    Some((sid.to_string(), target.to_string()))
}

/// Pull the real target URL out of a proxied Referer header value.
fn extract_target_from_proxy_url(referer: &str) -> Option<String> {
    // "/f/<sid>/<abs>" or a full proxy origin + path
    let p = referer.find("/f/")?;
    let rest = &referer[p + 3..];
    if rest.len() <= 16 {
        return None;
    }
    Some(rest[16..].to_string())
}

impl Url {
    pub fn host_header(&self) -> String {
        let default_port = if self.secure { 443 } else { 80 };
        if self.port != default_port && self.port != 0 {
            format!("{}:{}", self.hostname, self.port)
        } else {
            self.hostname.clone()
        }
    }
}
