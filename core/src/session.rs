//! Sessions, cookie jar, storage shim and a tiny JSON encoder/decoder.
//! The core-mode frontend (hydra.html + inject.js) talks to these endpoints
//! exactly like it does against the Bun edge server.

use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SESSION_TTL: Duration = Duration::from_secs(6 * 3600);

#[derive(Clone, Debug)]
pub struct Cookie {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub host_only: bool,
    pub path: String,
    pub expires: Option<f64>, // unix ms
    pub secure: bool,
}

pub struct Session {
    pub cookies: Vec<Cookie>,
    pub storage: HashMap<String, HashMap<String, String>>,
    pub last: Instant,
}

impl Default for Session {
    fn default() -> Self {
        Session { cookies: Vec::new(), storage: HashMap::new(), last: Instant::now() }
    }
}

pub struct Sessions {
    map: HashMap<String, Session>,
}

fn now_ms() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as f64)
        .unwrap_or(0.0)
}

fn rand_sid() -> String {
    // 16 hex chars (8 bytes from the OS CSPRNG via proto::rand_token).
    // The sid is a bearer token for the cookie/storage jar behind /f/, so
    // it must be unguessable — the old version was a deterministic function
    // of the current nanosecond timestamp and effectively predictable.
    let tok = crate::proto::rand_token();
    let mut s = String::with_capacity(16);
    for b in &tok[..8] {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

impl Sessions {
    pub fn new() -> Self {
        Sessions { map: HashMap::new() }
    }

    pub fn create(&mut self) -> String {
        let sid = rand_sid();
        self.map.insert(
            sid.clone(),
            Session { last: Instant::now(), ..Default::default() },
        );
        sid
    }

    /// Get or create the session with this exact sid (used by /f/ paths so the
    /// frontend's session id is authoritative, like the JS server).
    pub fn ensure(&mut self, sid: &str) {
        if !self.map.contains_key(sid) {
            self.map.insert(
                sid.to_string(),
                Session { last: Instant::now(), ..Default::default() },
            );
        }
    }

    pub fn get(&mut self, sid: &str) -> Option<&mut Session> {
        let s = self.map.get_mut(sid)?;
        s.last = Instant::now();
        Some(s)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn sweep(&mut self) {
        self.map.retain(|_, s| s.last.elapsed() < SESSION_TTL);
    }
}

/// Parse a Set-Cookie header into a Cookie, relative to `host`.
/// No regex: plain splits, same semantics as the JS reference server.
pub fn parse_set_cookie(sc: &str, host: &str) -> Option<Cookie> {
    let mut parts = sc.split(';');
    let first = parts.next()?;
    let eq = first.find('=')?;
    let name = first[..eq].trim().to_string();
    if name.is_empty() {
        return None;
    }
    let value = first[eq + 1..].trim().to_string();
    let host_l = host.to_ascii_lowercase();
    let mut c = Cookie {
        name,
        value,
        domain: host_l.clone(),
        host_only: true,
        path: "/".to_string(),
        expires: None,
        secure: false,
    };
    for p in parts {
        let p = p.trim();
        let pl = p.to_ascii_lowercase();
        if let Some(d) = pl.strip_prefix("domain=") {
            let d = d.trim_start_matches('.');
            if !d.is_empty() {
                c.domain = d.to_string();
                c.host_only = false;
            }
        } else if let Some(v) = p.strip_prefix("path=") {
            // case-sensitive value
            if let Some(v) = p.strip_prefix("path=") {
                if !v.is_empty() {
                    c.path = v.to_string();
                }
            }
        } else if let Some(v) = pl.strip_prefix("expires=") {
            let _ = v;
            if let Some(v) = p.strip_prefix("expires=") {
                if let Some(t) = parse_http_date(v) {
                    c.expires = Some(t);
                }
            }
        } else if let Some(v) = pl.strip_prefix("max-age=") {
            if let Ok(n) = v.trim().parse::<f64>() {
                c.expires = Some(now_ms() + n * 1000.0);
            }
        } else if pl == "secure" {
            c.secure = true;
        }
    }
    Some(c)
}

/// Minimal HTTP-date parser: RFC 1123 (and best-effort RFC 850 / asctime).
fn parse_http_date(s: &str) -> Option<f64> {
    // "Sun, 06 Nov 1994 08:49:37 GMT"
    let s = s.trim().trim_matches('"');
    let mut it = s.split_whitespace();
    let _day_name = it.next()?; // "Sun," / "Sun"
    let day: u32 = it.next()?.trim_matches(',').parse().ok()?;
    let mon = it.next()?;
    let year: i64 = it.next()?.parse().ok()?;
    let time = it.next()?;
    let mut t = time.split(':');
    let hh: f64 = t.next()?.parse().ok()?;
    let mm: f64 = t.next()?.parse().ok()?;
    let ss: f64 = t.next()?.parse().ok()?;
    let mon_n = match mon {
        "Jan" => 0, "Feb" => 1, "Mar" => 2, "Apr" => 3, "May" => 4, "Jun" => 5,
        "Jul" => 6, "Aug" => 7, "Sep" => 8, "Oct" => 9, "Nov" => 10, "Dec" => 11,
        _ => return None,
    };
    // days since epoch (civil algorithm)
    let y = if mon_n < 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if mon_n > 1 { mon_n - 2 } else { mon_n + 10 }) + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some((days as f64) * 86400.0 + hh * 3600.0 + mm * 60.0 + ss)
}

pub fn domain_matches(host: &str, domain: &str) -> bool {
    let h = host.to_ascii_lowercase();
    h == domain || h.ends_with(&format!(".{}", domain))
}

pub fn store_cookie(s: &mut Session, c: Cookie) {
    for old in s.cookies.iter_mut() {
        if old.name == c.name && old.domain == c.domain && old.path == c.path {
            *old = c;
            return;
        }
    }
    s.cookies.push(c);
}

pub fn cookies_for(s: &Session, host: &str, path: &str, secure: bool) -> Option<String> {
    let now = now_ms();
    let host_l = host.to_ascii_lowercase();
    let mut out: Vec<String> = Vec::new();
    for c in &s.cookies {
        if let Some(exp) = c.expires {
            if exp < now {
                continue;
            }
        }
        let dom_ok = if c.host_only {
            host_l == c.domain
        } else {
            domain_matches(&host_l, &c.domain)
        };
        if !dom_ok {
            continue;
        }
        if !path.starts_with(&c.path) {
            continue;
        }
        if c.secure && !secure {
            continue;
        }
        out.push(format!("{}={}", c.name, c.value));
    }
    if out.is_empty() {
        None
    } else {
        Some(out.join("; "))
    }
}

// ---------------------------------------------------------------------------
// tiny JSON
// ---------------------------------------------------------------------------

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Parse a flat JSON object of string keys to string/null/number values.
/// Enough for /api/cookies and /api/storage POST bodies.
pub fn parse_flat_object(src: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let b = src.as_bytes();
    let mut i = 0usize;
    fn skip_ws(b: &[u8], i: &mut usize) {
        while *i < b.len() && (b[*i] == b' ' || b[*i] == b'\n' || b[*i] == b'\r' || b[*i] == b'\t') {
            *i += 1;
        }
    }
    skip_ws(b, &mut i);
    if i >= b.len() || b[i] != b'{' {
        return out;
    }
    i += 1;
    loop {
        skip_ws(b, &mut i);
        if i >= b.len() {
            break;
        }
        if b[i] == b'}' {
            break;
        }
        if b[i] == b',' {
            i += 1;
            continue;
        }
        if b[i] != b'"' {
            break; // malformed
        }
        let key = match parse_string(b, &mut i) {
            Some(k) => k,
            None => break,
        };
        skip_ws(b, &mut i);
        if i >= b.len() || b[i] != b':' {
            break;
        }
        i += 1;
        skip_ws(b, &mut i);
        let val = if i < b.len() && b[i] == b'"' {
            parse_string(b, &mut i).unwrap_or_default()
        } else {
            // number / true / false / null: take the token raw
            let start = i;
            while i < b.len()
                && b[i] != b','
                && b[i] != b'}'
                && b[i] != b' '
            {
                i += 1;
            }
            let raw = &src[start..i];
            if raw == "null" {
                String::new()
            } else {
                raw.to_string()
            }
        };
        out.insert(key, val);
    }
    out
}

fn parse_string(b: &[u8], i: &mut usize) -> Option<String> {
    if *i >= b.len() || b[*i] != b'"' {
        return None;
    }
    *i += 1;
    let mut out: Vec<u8> = Vec::new();
    while *i < b.len() {
        let c = b[*i];
        if c == b'"' {
            *i += 1;
            return Some(String::from_utf8_lossy(&out).into_owned());
        }
        if c == b'\\' && *i + 1 < b.len() {
            let e = b[*i + 1];
            *i += 2;
            match e {
                b'n' => out.push(b'\n'),
                b't' => out.push(b'\t'),
                b'r' => out.push(b'\r'),
                b'u' => {
                    // \uXXXX (ASCII range only; enough for our API)
                    if *i + 4 <= b.len() {
                        let hex = std::str::from_utf8(&b[*i..*i + 4]).ok()?;
                        if let Ok(cp) = u32::from_str_radix(hex, 16) {
                            if let Some(ch) = char::from_u32(cp) {
                                let mut buf = [0u8; 4];
                                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                            }
                        }
                        *i += 4;
                    }
                }
                other => out.push(other),
            }
        } else {
            out.push(c);
            *i += 1;
        }
    }
    None
}
