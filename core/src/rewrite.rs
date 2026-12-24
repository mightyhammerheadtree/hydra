//! URL parsing/resolution and the HTML/CSS rewriter, hand-rolled without any
//! regex engine. The HTML path is a real tag scanner (quote-aware), which is
//! stricter than regex-based rewriters: it never touches URLs that live in
//! script text, only real attributes.

use crate::session::json_escape;

// ---------------------------------------------------------------------------
// URL model (http/https only — that is all we proxy)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Url {
    pub secure: bool,
    pub hostname: String,
    pub port: u16,
    pub path: String,   // pathname, starts with '/'
    pub search: String, // includes leading '?' when present
}

impl Url {
    pub fn parse(input: &str) -> Option<Url> {
        let s = input.trim();
        let (secure, rest) = if let Some(r) = s.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = s.strip_prefix("http://") {
            (false, r)
        } else {
            return None;
        };
        // split authority from path
        let auth_end = rest
            .find(|c| c == '/' || c == '?' || c == '#')
            .unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        let mut tail = &rest[auth_end..];
        // strip fragment
        if let Some(h) = tail.find('#') {
            tail = &tail[..h];
        }
        let (host_part, port) = split_authority(authority, if secure { 443 } else { 80 })?;
        if host_part.is_empty() {
            return None;
        }
        let (path, search) = match tail.find('?') {
            Some(q) => (&tail[..q], tail[q..].to_string()),
            None => (tail, String::new()),
        };
        let path = if path.is_empty() { "/".to_string() } else { path.to_string() };
        Some(Url { secure, hostname: host_part, port, path, search })
    }

    pub fn href(&self) -> String {
        let mut out = String::with_capacity(64);
        out.push_str(if self.secure { "https://" } else { "http://" });
        out.push_str(&self.hostname);
        let default_port = if self.secure { 443 } else { 80 };
        if self.port != default_port && self.port != 0 {
            out.push(':');
            out.push_str(&self.port.to_string());
        }
        out.push_str(&self.path);
        out.push_str(&self.search);
        out
    }

    /// Resolve `href` against `self` (no fragment handling: fragments never
    /// reach the server).
    pub fn resolve(&self, href: &str) -> Option<Url> {
        let h = href.trim();
        if h.is_empty() {
            return Some(self.clone());
        }
        if let Some(u) = Url::parse(h) {
            return Some(u);
        }
        if let Some(rest) = h.strip_prefix("//") {
            let scheme = if self.secure { "https://" } else { "http://" };
            return Url::parse(&format!("{}{}", scheme, rest));
        }
        if h.starts_with('#') {
            return None;
        }
        if h.starts_with('?') {
            return Some(Url { search: h.to_string(), ..self.clone() });
        }
        if h.starts_with('/') {
            return Some(Url { path: h.to_string(), search: String::new(), ..self.clone() });
        }
        // relative path: merge with the base's directory
        let dir = match self.path.rfind('/') {
            Some(i) => &self.path[..=i],
            None => "/",
        };
        let merged = normalize_path(&format!("{}{}", dir, h));
        Some(Url { path: merged, search: String::new(), ..self.clone() })
    }

    pub fn origin(&self) -> String {
        let mut out = String::with_capacity(32);
        out.push_str(if self.secure { "https://" } else { "http://" });
        out.push_str(&self.hostname);
        let default_port = if self.secure { 443 } else { 80 };
        if self.port != default_port && self.port != 0 {
            out.push(':');
            out.push_str(&self.port.to_string());
        }
        out
    }

    /// path + search
    pub fn path_and_search(&self) -> String {
        format!("{}{}", self.path, self.search)
    }
}

fn split_authority(authority: &str, default_port: u16) -> Option<(String, u16)> {
    // strip userinfo
    let a = match authority.rfind('@') {
        Some(at) => &authority[at + 1..],
        None => authority,
    };
    if a.starts_with('[') {
        // ipv6 literal
        let close = a.find(']')?;
        let host = a[..=close].to_ascii_lowercase();
        let port = match a[close + 1..].strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None => default_port,
        };
        return Some((host, port));
    }
    match a.rfind(':') {
        Some(c) => {
            let host = a[..c].to_ascii_lowercase();
            let port = a[c + 1..].parse().unwrap_or(default_port);
            Some((host, port))
        }
        None => Some((a.to_ascii_lowercase(), default_port)),
    }
}

fn normalize_path(p: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let trailing = p.ends_with('/') || p.ends_with("/.") || p.ends_with("/..");
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    let mut s = String::from("/");
    s.push_str(&out.join("/"));
    if trailing && !s.ends_with('/') {
        s.push('/');
    }
    s
}

/// Percent-decode (best effort, '+' untouched).
pub fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("");
            if let Ok(v) = u8::from_str_radix(hex, 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse a query string into (key, value) pairs (percent-decoded).
pub fn parse_query(q: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.find('=') {
            Some(eq) => (&pair[..eq], &pair[eq + 1..]),
            None => (pair, ""),
        };
        out.push((percent_decode(k), percent_decode(v)));
    }
    out
}

pub fn proxy_path(sid: &str, url: &Url) -> String {
    format!("/f/{}/{}", sid, url.href())
}

// ---------------------------------------------------------------------------
// attribute value rewriting (same semantics as the JS reference server)
// ---------------------------------------------------------------------------

fn is_special(v: &str) -> bool {
    let l = v.to_ascii_lowercase();
    l.starts_with("data:")
        || l.starts_with("blob:")
        || l.starts_with("javascript:")
        || l.starts_with("about:")
        || l.starts_with("mailto:")
        || l.starts_with("tel:")
        || l.starts_with("sms:")
        || l.starts_with('#')
}

/// Returns Some(new_value) when the attribute must be rewritten.
pub fn rewrite_attr_value(val: &str, target: &Url, sid: &str) -> Option<String> {
    let v = val.trim();
    if v.is_empty() || is_special(v) {
        return None;
    }
    if v.starts_with(&format!("/f/{}/", sid)) {
        return None; // already proxied
    }
    if v.starts_with("//") {
        return target.resolve(v).map(|u| proxy_path(sid, &u));
    }
    let lv = v.to_ascii_lowercase();
    if lv.starts_with("http://") || lv.starts_with("https://") {
        return Url::parse(v).map(|u| proxy_path(sid, &u));
    }
    if v.starts_with('/') {
        return target.resolve(v).map(|u| proxy_path(sid, &u));
    }
    None // relative: resolves correctly against the proxy document URL
}

pub fn rewrite_srcset_value(val: &str, target: &Url, sid: &str) -> Option<String> {
    let mut changed = false;
    let parts: Vec<String> = val
        .split(',')
        .map(|part| {
            let mut it = part.trim().split_whitespace();
            let first = it.next().unwrap_or("");
            let mut out = first.to_string();
            if !first.is_empty() {
                if let Some(nv) = rewrite_attr_value(first, target, sid) {
                    out = nv;
                    changed = true;
                }
            }
            for rest in it {
                out.push(' ');
                out.push_str(rest);
            }
            out
        })
        .collect();
    if changed {
        Some(parts.join(", "))
    } else {
        None
    }
}

/// Rewrite a `meta refresh` content value ("5; url=/x").
pub fn rewrite_refresh_value(val: &str, target: &Url, sid: &str) -> Option<String> {
    let v = val.trim();
    let semi = v.find(';')?;
    let secs = v[..semi].trim().to_string();
    let rest = v[semi + 1..].trim();
    let rest = rest.strip_prefix("url=").or_else(|| rest.strip_prefix("URL="))?;
    let url = rest.trim_matches(|c| c == '"' || c == '\'').trim();
    let u = target.resolve(url)?;
    Some(format!("{}; url={}", secs, proxy_path(sid, &u)))
}

// ---------------------------------------------------------------------------
// HTML rewriting: a real, quote-aware tag scanner
// ---------------------------------------------------------------------------

fn eq_ignore_case(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.eq_ignore_ascii_case(y))
}

const REWRITE_ATTRS: [&[u8]; 8] = [
    b"src", b"href", b"action", b"formaction", b"poster", b"background", b"data", b"cite",
];

struct Attr {
    name: Vec<u8>,
    quote: u8,   // 0 = bare/absent value, otherwise ' or "
    value: Vec<u8>,
    raw: Vec<u8>, // exact original bytes of the whole attribute
}

fn scan_attr(b: &[u8], mut i: usize) -> (Option<Attr>, usize, bool /* hit tag end */) {
    let start = i;
    // name
    while i < b.len() && !matches!(b[i], b' ' | b'\t' | b'\n' | b'\r' | b'=' | b'>' | b'/') {
        i += 1;
    }
    if i == start {
        // stray char, skip
        return (None, i + 1, b.get(i) == Some(&b'>'));
    }
    let name = b[start..i].to_vec();
    let mut j = i;
    while j < b.len() && matches!(b[j], b' ' | b'\t' | b'\n' | b'\r') {
        j += 1;
    }
    if j < b.len() && b[j] == b'=' {
        j += 1;
        while j < b.len() && matches!(b[j], b' ' | b'\t' | b'\n' | b'\r') {
            j += 1;
        }
        if j < b.len() && (b[j] == b'"' || b[j] == b'\'') {
            let q = b[j];
            let vs = j + 1;
            let mut ve = vs;
            while ve < b.len() && b[ve] != q {
                ve += 1;
            }
            let value = b[vs..ve.min(b.len())].to_vec();
            let raw = b[start..(ve + 1).min(b.len())].to_vec();
            return (Some(Attr { name, quote: q, value, raw }), (ve + 1).min(b.len()), false);
        }
        // bare value
        let vs = j;
        let mut ve = vs;
        while ve < b.len() && !matches!(b[ve], b' ' | b'\t' | b'\n' | b'\r' | b'>') {
            ve += 1;
        }
        let value = b[vs..ve].to_vec();
        let raw = b[start..ve].to_vec();
        let ended = b.get(ve) == Some(&b'>');
        return (Some(Attr { name, quote: 0, value, raw }), ve, ended);
    }
    let raw = b[start..i].to_vec();
    (Some(Attr { name, quote: 0, value: Vec::new(), raw }), i, b.get(i) == Some(&b'>'))
}

fn contains_close_script(hay: &[u8]) -> bool {
    let needle: &[u8] = b"</script";
    hay.windows(needle.len()).any(|w| eq_ignore_case(w, needle))
}

/// Rewrite HTML. `cookies_json` is the JSON-encoded cookie header string
/// injected for inject.js. `inject_js` is inlined into the page when
/// non-empty (and free of `</script`), so the rewriter is installed
/// before any page script runs without a separate request; otherwise
/// the external `/inject.js` tag is emitted as a fallback.
pub fn rewrite_html(input: &[u8], target: &Url, sid: &str, cookies_json: &str, inject_js: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(input.len() + 256);
    let inject: Vec<u8> = {
        let cookie = format!("<script>window.__HYDRA_COOKIES={};</script>", cookies_json);
        if inject_js.is_empty() || contains_close_script(inject_js) {
            format!("{}<script src=\"/inject.js\"></script>", cookie).into_bytes()
        } else {
            let mut v = cookie.into_bytes();
            v.extend_from_slice(b"<script>");
            v.extend_from_slice(inject_js);
            v.extend_from_slice(b"</script>");
            v
        }
    };
    let mut injected = false;
    let mut html_out_pos: Option<usize> = None;
    let mut b = input;
    let mut pos = 0usize;

    macro_rules! inject_here {
        () => {
            if !injected {
                out.extend_from_slice(&inject);
                injected = true;
            }
        };
    }

    while pos < b.len() {
        let lt = match b[pos..].iter().position(|&c| c == b'<') {
            Some(p) => pos + p,
            None => {
                out.extend_from_slice(&b[pos..]);
                break;
            }
        };
        out.extend_from_slice(&b[pos..lt]);
        // comment / bogus comment / closing tag: pass through untouched
        let rest = &b[lt..];
        if rest.starts_with(b"<!--") {
            let end = b[lt..]
                .windows(3)
                .position(|w| w == b"-->")
                .map(|p| lt + p + 3)
                .unwrap_or(b.len());
            out.extend_from_slice(&b[lt..end]);
            pos = end;
            continue;
        }
        if rest.starts_with(b"<!") || rest.starts_with(b"<?") || rest.starts_with(b"</") {
            let end = b[lt..].iter().position(|&c| c == b'>').map(|p| lt + p + 1).unwrap_or(b.len());
            out.extend_from_slice(&b[lt..end]);
            pos = end;
            continue;
        }
        // open tag: parse name + attributes
        let mut i = lt + 1;
        let name_start = i;
        while i < b.len() && !matches!(b[i], b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'/') {
            i += 1;
        }
        let tag_name = b[name_start..i].to_vec();
        let is_meta = eq_ignore_case(&tag_name, b"meta");
        let is_base = eq_ignore_case(&tag_name, b"base");
        let is_head = eq_ignore_case(&tag_name, b"head");
        let is_html = eq_ignore_case(&tag_name, b"html");
        let is_raw_text =
            eq_ignore_case(&tag_name, b"script") || eq_ignore_case(&tag_name, b"style");

        // collect attributes, remembering raw slices so we can rebuild the tag
        struct ParsedAttr {
            name: Vec<u8>,
            quote: u8,
            value: Vec<u8>,
            raw: Vec<u8>,
        }
        let mut attrs: Vec<ParsedAttr> = Vec::new();
        let mut self_closing = false;
        loop {
            while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r') {
                i += 1;
            }
            if i >= b.len() {
                break;
            }
            if b[i] == b'>' {
                i += 1;
                break;
            }
            if b[i] == b'/' {
                self_closing = true;
                i += 1;
                continue;
            }
            let before = i;
            let (attr, ni, ended) = scan_attr(b, i);
            i = ni;
            if let Some(a) = attr {
                attrs.push(ParsedAttr { name: a.name, quote: a.quote, value: a.value, raw: a.raw });
            }
            if ended {
                break;
            }
            if i == before {
                break; // safety: no progress
            }
        }
        let tag_end = i;

        // decide what this tag becomes
        let attr_value = |name: &[u8]| -> Option<String> {
            attrs
                .iter()
                .find(|a| eq_ignore_case(&a.name, name))
                .map(|a| String::from_utf8_lossy(&a.value).into_owned())
        };
        let drop_tag = is_meta
            && attr_value(b"http-equiv")
                .map(|v| v.trim().to_ascii_lowercase().starts_with("content-security-policy"))
                .unwrap_or(false);

        if drop_tag {
            // strip CSP meta tags entirely (they would block /inject.js)
            pos = tag_end;
            continue;
        }

        let had_close = tag_end > lt && b[tag_end - 1] == b'>';
        out.push(b'<');
        out.extend_from_slice(&tag_name);

        for a in &attrs {
            let name_l = a.name.to_ascii_lowercase();
            let val_str = String::from_utf8_lossy(&a.value).into_owned();
            let new_val: Option<String> = if is_meta
                && name_l == b"content"
                && attr_value(b"http-equiv").map(|v| v.trim().eq_ignore_ascii_case("refresh")).unwrap_or(false)
            {
                rewrite_refresh_value(&val_str, target, sid)
            } else if name_l == b"srcset" {
                rewrite_srcset_value(&val_str, target, sid)
            } else if REWRITE_ATTRS.iter().any(|n| *n == name_l.as_slice())
                || (is_base && name_l == b"href")
            {
                rewrite_attr_value(&val_str, target, sid)
            } else {
                None
            };
            out.push(b' ');
            match new_val {
                Some(nv) => {
                    out.extend_from_slice(&a.name);
                    out.push(b'=');
                    out.push(b'"');
                    out.extend_from_slice(nv.replace('"', "&quot;").as_bytes());
                    out.push(b'"');
                }
                None => {
                    out.extend_from_slice(&a.raw);
                }
            }
        }
        if self_closing {
            out.push(b'/');
        }
        if had_close {
            out.push(b'>');
        }

        if is_head && !injected {
            // inject right after <head ...>
            inject_here!();
        } else if is_html && !injected {
            // remember where <html> ended; if no <head> appears later we
            // synthesize one there
            html_out_pos = Some(out.len());
        }

        pos = tag_end;

        // raw-text elements: copy verbatim until the matching close tag
        if is_raw_text && !self_closing {
            let close: &[u8] = if eq_ignore_case(&tag_name, b"script") { b"</script" } else { b"</style" };
            let mut k = pos;
            let mut found = None;
            while k + close.len() <= b.len() {
                if b[k..].len() >= close.len()
                    && eq_ignore_case(&b[k..k + close.len()], close)
                {
                    found = Some(k);
                    break;
                }
                k += 1;
            }
            let end = found.unwrap_or(b.len());
            if eq_ignore_case(&tag_name, b"style") {
                // Inline <style>: rewrite url()/@import like external
                // CSS, otherwise root-relative fonts/images resolve
                // against the backend origin and 404.
                out.extend_from_slice(&rewrite_css(&b[pos..end], target, sid));
            } else {
                out.extend_from_slice(&b[pos..end]);
            }
            pos = end;
        }
    }

    if !injected {
        if let Some(p) = html_out_pos {
            // <html> seen but no <head>: synthesize one right after <html>
            let mut with = Vec::with_capacity(out.len() + inject.len() + 13);
            with.extend_from_slice(&out[..p]);
            with.extend_from_slice(b"<head>");
            with.extend_from_slice(&inject);
            with.extend_from_slice(b"</head>");
            with.extend_from_slice(&out[p..]);
            return with;
        }
        let mut with = Vec::with_capacity(inject.len() + out.len());
        with.extend_from_slice(&inject);
        with.extend_from_slice(&out);
        return with;
    }
    out
}

// ---------------------------------------------------------------------------
// CSS rewriting
// ---------------------------------------------------------------------------

pub fn rewrite_css(input: &[u8], target: &Url, sid: &str) -> Vec<u8> {
    let s = String::from_utf8_lossy(input);
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len() + 128);
    let mut i = 0usize;

    fn rewrite_url_token(u: &str, target: &Url, sid: &str) -> Option<String> {
        let v = u.trim();
        if v.is_empty() || is_special(v) {
            return None;
        }
        let target_url = target.resolve(v)?;
        if target_url.secure || target_url.hostname.contains('.') {
            return Some(proxy_path(sid, &target_url));
        }
        None
    }

    while i < b.len() {
        // url( ... )
        if i + 4 <= b.len()
            && eq_ignore_case(&b[i..i + 4], b"url(")
            && (i == 0 || !is_ident_byte(b[i - 1]))
        {
            let mut j = i + 4;
            while j < b.len() && matches!(b[j], b' ' | b'\t' | b'\n' | b'\r') {
                j += 1;
            }
            if j < b.len() && (b[j] == b'"' || b[j] == b'\'') {
                let q = b[j];
                let vs = j + 1;
                let mut ve = vs;
                while ve < b.len() && b[ve] != q {
                    ve += 1;
                }
                let inner = &s[vs..ve.min(b.len())];
                let close = ve + 1; // past quote
                let mut k = close;
                while k < b.len() && matches!(b[k], b' ' | b'\t' | b'\n' | b'\r') {
                    k += 1;
                }
                if k < b.len() && b[k] == b')' {
                    if let Some(nv) = rewrite_url_token(inner, target, sid) {
                        out.extend_from_slice(b"url(");
                        out.push(q);
                        out.extend_from_slice(nv.as_bytes());
                        out.push(q);
                        out.push(b')');
                        i = k + 1;
                        continue;
                    }
                }
                out.extend_from_slice(&b[i..k.min(b.len())]);
                i = k;
                continue;
            }
            // unquoted
            let vs = j;
            let mut ve = vs;
            while ve < b.len() && b[ve] != b')' {
                ve += 1;
            }
            let inner = &s[vs..ve];
            if let Some(nv) = rewrite_url_token(inner, target, sid) {
                out.extend_from_slice(b"url(");
                out.extend_from_slice(nv.as_bytes());
                out.push(b')');
                i = ve + 1;
                continue;
            }
            out.extend_from_slice(&b[i..(ve + 1).min(b.len())]);
            i = ve + 1;
            continue;
        }
        // @import "..." or @import '...'
        if i + 7 <= b.len() && eq_ignore_case(&b[i..i + 7], b"@import") {
            let mut j = i + 7;
            while j < b.len() && matches!(b[j], b' ' | b'\t' | b'\n' | b'\r') {
                j += 1;
            }
            if j < b.len() && (b[j] == b'"' || b[j] == b'\'') {
                let q = b[j];
                let vs = j + 1;
                let mut ve = vs;
                while ve < b.len() && b[ve] != q {
                    ve += 1;
                }
                let inner = &s[vs..ve.min(b.len())];
                if let Some(nv) = rewrite_url_token(inner, target, sid) {
                    out.extend_from_slice(b"@import ");
                    out.push(q);
                    out.extend_from_slice(nv.as_bytes());
                    out.push(q);
                    i = ve + 1;
                    continue;
                }
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

fn is_ident_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'-' || c == b'_'
}

/// JSON-string escape for a JS string literal (cookies injection).
pub fn js_json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    out.push_str(&json_escape(s));
    out.push('"');
    out
}
