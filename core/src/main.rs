//! hydra-core: the single-binary, zero-dependency Hydra server.
//!
//!   hydra-core [--host 0.0.0.0] [--ports 8080,8081,8082-8089] [--workers 4]
//!              [--assets DIR] [--help] [--version]
//!
//! Every port serves the same endpoints (HTTP frontend + /hydra + /wisp +
//! /f/...), so a client that gets blocked on one port hops to the next with a
//! MIGRATE token and its streams survive. The frontend (hydra.html) and the
//! client rewriter (inject.js) are embedded in the binary at build time and
//! can be overridden from disk next to the executable or with --assets.

mod base64;
mod http;
mod proto;
mod reactor;
mod rewrite;
mod session;
mod sha1;
mod sys;
mod tls;
mod ws;

use reactor::Reactor;
use std::sync::atomic::Ordering;
use std::io::Read;
use std::net::TcpStream;
use std::path::PathBuf;

const VERSION: &str = env!("CARGO_PKG_VERSION");

static EMBEDDED_HTML: &[u8] = include_bytes!("../../hydra.html");
static EMBEDDED_INJECT: &[u8] = include_bytes!("../../inject.js");

// --auth state (also readable from HYDRA_AUTH)
use std::sync::atomic::AtomicBool;
use std::sync::Mutex;
static AUTH: (AtomicBool, Mutex<Option<String>>) = (AtomicBool::new(false), Mutex::new(None));

struct Args {
    host: String,
    ports: Vec<u16>,
    workers: usize,
    assets_dir: Option<PathBuf>,
}

fn usage() {
    println!(
        "hydra-core v{} — domain-less proxy stream engine

USAGE:
  hydra-core [OPTIONS]

OPTIONS:
      --host <ADDR>    bind address (default 0.0.0.0)
      --ports <LIST>   comma-separated ports and ranges, e.g. 8080 or 8080,8081,9090-9094
                       (default 8080; every port serves all endpoints)
  -w, --workers <N>    DNS/connect worker threads (default 4)
      --assets <DIR>   load hydra.html / inject.js from DIR (default: next to
                       the executable, falling back to the embedded copies)
      --auth <SECRET>  require ?key=<SECRET> on /hydra, /wisp, /api/session, /f/
      --deny-private   refuse outbound connections to loopback/private/
                       link-local/CGNAT/multicast/reserved destinations
                       (SSRF guard; recommended for public servers)
  --max-streams-per-conn <N>
                       max concurrent streams per client connection
                       (default 1024, 0 = unlimited)
  -h, --help           this help
  -V, --version        print the version",
        VERSION
    );
}

fn parse_ports(spec: &str) -> Result<Vec<u16>, String> {
    let mut out = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((a, b)) = part.split_once('-') {
            let a: u16 = a.trim().parse().map_err(|_| format!("bad port range: {}", part))?;
            let b: u16 = b.trim().parse().map_err(|_| format!("bad port range: {}", part))?;
            if b < a {
                return Err(format!("reversed port range: {}", part));
            }
            for p in a..=b {
                out.push(p);
            }
        } else {
            let p: u16 = part.parse().map_err(|_| format!("bad port: {}", part))?;
            out.push(p);
        }
    }
    if out.is_empty() {
        return Err("no ports given".to_string());
    }
    if out.len() > 64 {
        return Err("too many ports (max 64)".to_string());
    }
    Ok(out)
}

fn load_assets(assets_dir: Option<&PathBuf>) -> (Vec<u8>, Vec<u8>) {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(d) = assets_dir {
        dirs.push(d.clone());
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(d) = exe.parent() {
            dirs.push(d.to_path_buf());
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd);
    }
    let mut html: Option<Vec<u8>> = None;
    let mut inject: Option<Vec<u8>> = None;
    for d in &dirs {
        if html.is_none() {
            if let Ok(mut f) = std::fs::File::open(d.join("hydra.html")) {
                let mut b = Vec::new();
                if f.read_to_end(&mut b).is_ok() {
                    html = Some(b);
                }
            }
        }
        if inject.is_none() {
            if let Ok(mut f) = std::fs::File::open(d.join("inject.js")) {
                let mut b = Vec::new();
                if f.read_to_end(&mut b).is_ok() {
                    inject = Some(b);
                }
            }
        }
    }
    (
        html.unwrap_or_else(|| EMBEDDED_HTML.to_vec()),
        inject.unwrap_or_else(|| EMBEDDED_INJECT.to_vec()),
    )
}

/// Best-effort LAN address without external crates: a UDP connect() picks
/// the default route's source address without sending anything.
fn lan_ip() -> Option<String> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:53").ok()?;
    let addr = sock.local_addr().ok()?;
    Some(addr.ip().to_string())
}

fn main() {
    sys::ignore_sigpipe();

    // -- args --------------------------------------------------------------
    let mut args = Args {
        host: "0.0.0.0".to_string(),
        ports: vec![8080],
        workers: 4,
        assets_dir: None,
    };
    let mut max_streams: usize = 1024;
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--host" => {
                args.host = it.next().unwrap_or_else(|| "0.0.0.0".into());
            }
            "--ports" | "--port" => {
                match it.next().map(|s| parse_ports(&s)) {
                    Some(Ok(ports)) => args.ports = ports,
                    Some(Err(e)) => {
                        eprintln!("error: {}", e);
                        std::process::exit(2);
                    }
                    None => {}
                }
            }
            "-w" | "--workers" => {
                if let Some(n) = it.next().and_then(|s| s.parse::<usize>().ok()) {
                    args.workers = n.clamp(1, 64);
                }
            }
            "--assets" => {
                args.assets_dir = it.next().map(PathBuf::from);
            }
            "--auth" => {
                AUTH.0.store(true, Ordering::Relaxed);
                if let Some(k) = it.next() {
                    AUTH.1.lock().unwrap().replace(k);
                }
            }
            "--deny-private" => {
                reactor::DENY_PRIVATE.store(true, Ordering::Relaxed);
            }
            "--max-streams-per-conn" => {
                if let Some(n) = it.next().and_then(|s| s.parse::<usize>().ok()) {
                    max_streams = n;
                }
            }
            "-h" | "--help" => {
                usage();
                return;
            }
            "-V" | "--version" => {
                println!("hydra-core {}", VERSION);
                return;
            }
            other => {
                // positional: a port list
                if other.chars().all(|c| c.is_ascii_digit() || c == ',' || c == '-') {
                    match parse_ports(&other) {
                        Ok(ports) => args.ports = ports,
                        Err(_) => {
                            eprintln!("error: unexpected argument: {}", other);
                            std::process::exit(2);
                        }
                    }
                } else {
                    eprintln!("error: unexpected argument: {}", other);
                    std::process::exit(2);
                }
            }
        }
    }

    // -- assets -------------------------------------------------------------
    let (html, inject) = load_assets(args.assets_dir.as_ref());
    if html.is_empty() {
        eprintln!("warning: hydra.html not found; / will serve a placeholder");
    }

    // -- auth token (optional; gates everything except the UI shell) ----------
    let auth: Option<String> = {
        let mut a = AUTH.1.lock().unwrap().clone();
        if a.is_none() {
            a = std::env::var("HYDRA_AUTH").ok().filter(|v| !v.is_empty());
        }
        a
    };

    // -- TLS (system OpenSSL via dlopen; optional) ---------------------------
    let tls = tls::TlsApi::load();

    // -- banner ---------------------------------------------------------------
    let lan = lan_ip().unwrap_or_else(|| "127.0.0.1".to_string());
    let ports_str = args
        .ports
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",");
    println!();
    println!("  HYDRA core v{} — domain-less proxy stream engine", VERSION);
    println!("  ------------------------------------------------------");
    println!("  host   :  {} (ports {})", args.host, ports_str);
    for p in &args.ports {
        println!("  UI     :  http://{}:{}/", lan, p);
    }
    println!("  HYDRA  :  ws://{}:{}/hydra   (Hydra v1: credits, priorities, migration)", lan, args.ports[0]);
    println!("  WISP   :  ws://{}:{}/wisp    (WISP v1 compat: wisp/epoxy/libcurl.js)", lan, args.ports[0]);
    println!("  TLS    :  {}", if tls.is_some() { "system OpenSSL (https upstreams enabled)" } else { "not available (https upstreams disabled)" });
    println!("  auth   :  {}", if auth.is_some() { "ENABLED (?key=... gates /hydra /wisp /api/session /f/)" } else { "disabled (run with --auth <secret> to lock the server down)" });
    println!("  deny   :  {}", if reactor::DENY_PRIVATE.load(Ordering::Relaxed) { "private/loopback/link-local destinations refused (--deny-private)" } else { "off (loopback/LAN targets allowed; enable --deny-private for public servers)" });
    println!("  streams:  max {} per connection", if max_streams == 0 { "unlimited".to_string() } else { max_streams.to_string() });
  println!("  workers:  {}", args.workers);
    println!("  embed  :  frontend {} bytes, rewriter {} bytes", html.len(), inject.len());
    println!();
    println!("  Open the UI from any device; hydra.html also works as a local file.");
    println!("  Port-hop: connect to any listed port, MIGRATE carries streams over.");
    println!();

    // -- run ------------------------------------------------------------------
    let mut reactor = match Reactor::new(args.ports, &args.host, html, inject, tls) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: cannot bind {}:{} — {}", args.host, ports_str, e);
            std::process::exit(1);
        }
    };
    reactor.auth_key = auth;
    reactor.max_streams_per_conn = max_streams;
    reactor.spawn_workers(args.workers);
    if let Err(e) = reactor.run() {
        eprintln!("reactor error: {}", e);
        std::process::exit(1);
    }
}

// TcpStream import kept for the doc-level contract of the worker pool
#[allow(dead_code)]
fn _assert_send<T: Send>() {}
#[allow(dead_code)]
fn _t() {
    _assert_send::<TcpStream>();
}
