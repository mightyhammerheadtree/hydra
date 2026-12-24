//! The hand-rolled epoll reactor: one thread, one epoll fd, a slab of
//! connections, and a small DNS/connect worker pool that reports back
//! through a wake pipe. No async runtime, no crates.

use crate::sys::*;
use crate::session::Sessions;
use crate::tls::{TlsApi, TlsStream};
use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket, ToSocketAddrs};
#[cfg(unix)]
use std::os::fd::FromRawFd;
#[cfg(windows)]
use std::os::windows::io::FromRawSocket;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

pub const PRIO_LANES: usize = 3;
pub const INIT_CREDITS: u32 = 256 * 1024; // initial tx window; larger = fewer
pub const CREDIT_REFILL: u32 = 32768;    // ack round trips for streaming data
pub const READ_CHUNK: usize = 1 << 16;
pub const MAX_FRAME: u64 = 1 << 20;
pub const MIGRATION_GRACE: Duration = Duration::from_secs(30);
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(600);

/// Opt-in SSRF guard (set by --deny-private in main.rs; consulted by the
/// DNS/connect workers after resolution and by the per-frame UDP paths).
/// Off by default for compatibility (loopback/LAN targets are a legitimate
/// Hydra use); strongly recommended for publicly reachable servers.
pub static DENY_PRIVATE: AtomicBool = AtomicBool::new(false);

// ---------------------------------------------------------------------------
// stats (reactor thread only)
// ---------------------------------------------------------------------------

pub struct Stats {
    pub started: Instant,
    pub hydra_conns: u64,
    pub hydra_streams: u64,
    pub hydra_resumed: u64,
    pub wisp_conns: u64,
    pub wisp_streams: u64,
    pub http_reqs: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub ws_tunnels: u64,
}

impl Default for Stats {
    fn default() -> Self {
        Stats { started: Instant::now(), hydra_conns: 0, hydra_streams: 0, hydra_resumed: 0,
                wisp_conns: 0, wisp_streams: 0, http_reqs: 0, bytes_in: 0, bytes_out: 0, ws_tunnels: 0 }
    }
}

// ---------------------------------------------------------------------------
// connection model
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Owner {
    Live(usize),
    Saved([u8; 16]),
    Dead,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KindTag {
    Listener,
    Wake,
    ClientHttp,
    ClientHydra,
    ClientWisp,
    ClientTunnel,
    UpstreamTcp,
    UpstreamUdp,
    UpstreamHttp,
    UpstreamTunnel,
}

pub enum Sock {
    Tcp(TcpStream),
    Udp(UdpSocket),
    Listener(TcpListener),
    Unix(WakeStream),
    Tls(TlsStream),
}

impl Sock {
    pub fn fd(&self) -> Fd {
        match self {
            Sock::Tcp(s) => tcp_fd(s),
            Sock::Udp(s) => udp_fd(s),
            Sock::Listener(s) => listener_fd(s),
            Sock::Unix(s) => wake_fd(s),
            Sock::Tls(s) => s.fd,
        }
    }
}

pub struct LaneItem {
    pub sid: u32,
    pub data: Vec<u8>,
    pub prio: u8,
}

pub struct HydraStream {
    pub proto: u8, // 1 = TCP, 2 = UDP
    pub prio: u8,  // 0 interactive, 1 normal, 2 background
    pub up: Option<usize>,
    pub udp: Option<usize>,
    pub tx_credits: u32,
    pub rx_unacked: u32,
    pub lane_bytes: u32, // bytes currently queued in this stream's priority lane
    pub host: String,
    pub port: u16,
    pub pending: Vec<u8>, // client data that arrived while connecting
}

pub struct HydraState {
    pub token: [u8; 16],
    pub streams: HashMap<u32, HydraStream>,
    pub frag: Option<(u8, Vec<u8>)>,
    pub lanes: [VecDeque<LaneItem>; PRIO_LANES],
    pub lane_credits: [u32; PRIO_LANES], // round-robin scheduler counters
}

pub struct WispStream {
    pub up: Option<usize>,
    pub udp: Option<usize>,
    pub udp_ready: bool,
    pub paused: bool,
    pub pending_continue: bool,
    pub pending: Vec<u8>, // client data that arrived while connecting
}

pub struct WispState {
    pub streams: HashMap<u32, WispStream>,
    pub frag: Option<(u8, Vec<u8>)>,
}

/// A parsed-but-maybe-incomplete client HTTP request.
pub struct HttpReq {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub body_len: Option<usize>,
    pub head_done: bool,
    pub served: bool, // response finished; conn reusable (we always close for /f/)
    pub routed: bool,  // request dispatched (fetch/tunnel submitted)
    pub upstream: Option<usize>,   // linked UpstreamHttp conn (fetch in flight)
    pub upstream_gen: u32,
    pub close_after: bool,         // Connection: close requested
}

impl HttpReq {
    pub fn empty() -> HttpReq {
        HttpReq {
            method: String::new(),
            path: String::new(),
            headers: Vec::new(),
            body: Vec::new(),
            body_len: None,
            head_done: false,
            served: false,
            routed: false,
            upstream: None,
            upstream_gen: 0,
            close_after: false,
        }
    }
    pub fn reset(&mut self) {
        *self = HttpReq::empty();
    }
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum HttpUpPhase {
    TlsHandshake,
    WritingRequest,
    ReadingHead,
    Streaming,
}

/// Full state machine for one /f/ fetch (client request -> upstream response).
pub struct HttpFetch {
    pub owner: usize, // client conn idx
    pub gen: u32,     // client conn gen
    pub sid: String,
    pub secure: bool,
    pub host: String,
    pub target_str: String,
    pub method: String,
    pub phase: HttpUpPhase,
    pub req: Vec<u8>,  // serialized upstream request (head+body)
    pub req_off: usize,
    pub head: Vec<u8>, // buffered bytes: response head while parsing
    pub resp_head_sent: bool,
    pub status: u16,
    pub up_chunked: bool,
    pub up_remaining: Option<u64>,
    pub chunk_rem: u64,
    pub chunk_state: u8, // 0 = size line, 1 = data, 2 = crlf after data, 3 = done
    pub rewrite: u8,     // 0 none, 1 html, 2 css
    pub body_buf: Vec<u8>,
    pub is_head: bool,
    pub no_body: bool,
}

impl HttpFetch {
    pub fn new(owner: usize, gen: u32, sid: String, secure: bool, host: String, target_str: String, method: String) -> Self {
        HttpFetch {
            owner,
            gen,
            sid,
            secure,
            host,
            target_str,
            method,
            phase: HttpUpPhase::WritingRequest,
            req: Vec::new(),
            req_off: 0,
            head: Vec::new(),
            resp_head_sent: false,
            status: 0,
            up_chunked: false,
            up_remaining: None,
            chunk_rem: 0,
            chunk_state: 0,
            rewrite: 0,
            body_buf: Vec::new(),
            is_head: false,
            no_body: false,
        }
    }
}

/// State for a /f/<sid>/ws/... tunnel while the upstream handshake is pending.
pub struct TunnelPending {
    pub owner: usize,
    pub gen: u32,
    pub secure: bool,
    pub host: String,
    pub req: Vec<u8>, // serialized WS upgrade request for the remote server
    pub client_key: String, // Sec-WebSocket-Key the browser sent (echo on accept)
    pub subproto: Option<String>,
}

pub enum Kind {
    Listener { port: u16 },
    Wake,
    ClientHttp(HttpReq),
    ClientHydra(HydraState),
    ClientWisp(WispState),
    /// Browser-side of a proxied WebSocket (/f/<sid>/ws/...): WS server role.
    ClientTunnel { upstream: Option<usize>, upstream_gen: u32 },
    UpstreamTcp { owner: Owner, gen: u32, sid: u32 },
    UpstreamUdp { owner: usize, gen: u32, sid: u32, target: Option<SocketAddr>, wisp_style: bool },
    UpstreamHttp(HttpFetch),
    /// Remote side of a proxied WebSocket: WS client role (frames we send are
    /// masked). Handshake is parsed from `head` before piping starts.
    UpstreamTunnel { owner: usize, gen: u32, head: Vec<u8>, handshake_done: bool, secure: bool, tls_established: bool },
}

pub struct Conn {
    pub sock: Sock,
    pub kind: Kind,
    pub gen: u32,
    pub rb: Vec<u8>,
    pub wb: Vec<u8>,
    pub woff: usize,
    pub last: Instant,
    pub registered: u32, // current epoll interest
    pub paused: bool,    // EPOLLIN disabled due to peer backpressure
    pub eof_pending: bool, // peer closed; close after buffered bytes are delivered
}

impl Conn {
    pub fn tag(&self) -> KindTag {
        match &self.kind {
            Kind::Listener { .. } => KindTag::Listener,
            Kind::Wake => KindTag::Wake,
            Kind::ClientHttp(_) => KindTag::ClientHttp,
            Kind::ClientHydra(_) => KindTag::ClientHydra,
            Kind::ClientWisp(_) => KindTag::ClientWisp,
            Kind::ClientTunnel { .. } => KindTag::ClientTunnel,
            Kind::UpstreamTcp { .. } => KindTag::UpstreamTcp,
            Kind::UpstreamUdp { .. } => KindTag::UpstreamUdp,
            Kind::UpstreamHttp(_) => KindTag::UpstreamHttp,
            Kind::UpstreamTunnel { .. } => KindTag::UpstreamTunnel,
        }
    }
}

// ---------------------------------------------------------------------------
// DNS/connect worker pool
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub enum Purpose {
    HydraTcp { owner: usize, gen: u32, sid: u32, host: String, port: u16 },
    HydraUdpResolve { owner: usize, gen: u32, sid: u32, host: String, port: u16 },
    WispTcp { owner: usize, gen: u32, sid: u32, host: String, port: u16 },
    WispUdpResolve { owner: usize, gen: u32, sid: u32, host: String, port: u16 },
    HttpFetch { owner: usize, gen: u32, sid: String, host: String, port: u16 },
    TunnelConnect { owner: usize, gen: u32, host: String, port: u16 },
}

pub enum ThreadResult {
    Connected { purpose: Purpose, stream: TcpStream },
    Resolved { purpose: Purpose, addr: SocketAddr },
    Failed { purpose: Purpose, reason: u8 },
}

struct Shared {
    jobs: Mutex<VecDeque<Purpose>>,
    cv: Condvar,
}

pub struct Reactor {
    pub epfd: Fd,
    pub conns: Vec<Option<Conn>>,
    pub free: Vec<usize>,
    pub gen_counter: u32,
    pub saved: HashMap<[u8; 16], SavedSession>,
    pub sessions: Sessions,
    pub stats: Stats,
    pub tls: Option<TlsApi>,
    pub auth_key: Option<String>, // when set, ?key=SECRET gates /hydra /wisp /api/session and /f/
    pub max_streams_per_conn: usize, // 0 = unlimited (default 1024)
    pub assets_html: Vec<u8>,
    pub assets_inject: Vec<u8>,
    pub pending_fetch: HashMap<(usize, u32), HttpFetch>,
    pub pending_tunnel: HashMap<(usize, u32), TunnelPending>,
    shared: Arc<Shared>,
    results: Arc<Mutex<Vec<ThreadResult>>>,
    wake_w: WakeStream,
    wake_idx: usize,
    ports: Vec<u16>,
    events: Vec<EpollEvent>,
    last_sweep: Instant,
}

pub struct SavedSession {
    pub expires: Instant,
    pub streams: HashMap<u32, SavedStream>,
}

pub struct SavedStream {
    pub proto: u8,
    pub prio: u8,
    pub host: String,
    pub port: u16,
    pub tx_credits: u32,
    pub up: Option<usize>,
    pub udp: Option<usize>,
}

impl Reactor {
    pub fn new(
        ports: Vec<u16>,
        host: &str,
        assets_html: Vec<u8>,
        assets_inject: Vec<u8>,
        tls: Option<TlsApi>,
    ) -> std::io::Result<Self> {
        let epfd = epoll_new()?;
        let (wake_r, wake_w) = wake_pair()?;
        wake_r.set_nonblocking(true)?;
        let shared = Arc::new(Shared { jobs: Mutex::new(VecDeque::new()), cv: Condvar::new() });
        let results: Arc<Mutex<Vec<ThreadResult>>> = Arc::new(Mutex::new(Vec::new()));

        let mut reactor = Reactor {
            epfd,
            conns: Vec::new(),
            free: Vec::new(),
            gen_counter: 1,
            saved: HashMap::new(),
            sessions: Sessions::new(),
            stats: Stats { started: Instant::now(), ..Default::default() },
            tls,
            auth_key: None,
            max_streams_per_conn: 1024,
            assets_html,
            assets_inject,
            pending_fetch: HashMap::new(),
            pending_tunnel: HashMap::new(),
            shared,
            results,
            wake_w,
            wake_idx: 0,
            ports,
            events: vec![EpollEvent::new(0, 0); 512],
            last_sweep: Instant::now(),
        };

        for &p in &reactor.ports.clone() {
            let listener = TcpListener::bind((host, p))?;
            listener.set_nonblocking(true)?;
            reactor.add_listener(listener, p)?;
        }
        // wake channel: worker threads write a byte here when jobs finish
        // (alloc() already registers the fd with EPOLLIN)
        let idx = reactor.alloc(Conn {
            sock: Sock::Unix(wake_r),
            kind: Kind::Wake,
            gen: 0,
            rb: Vec::new(),
            wb: Vec::new(),
            woff: 0,
            last: Instant::now(),
            registered: 0,
            paused: false,
            eof_pending: false,
        });
        reactor.wake_idx = idx;
        Ok(reactor)
    }

    // -- slab ---------------------------------------------------------------

    pub fn alloc(&mut self, conn: Conn) -> usize {
        let events = EPOLLIN;
        let fd = conn.sock.fd();
        let gen = conn.gen;
        if let Some(idx) = self.free.pop() {
            self.conns[idx] = Some(conn);
            if let Err(e) = epoll_add(self.epfd, fd, events, tag_of(idx, gen)) {
                eprintln!("T={} epoll_add FAILED fd={} idx={} tag={} err={}", std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0),
                    fd, idx, tag_of(idx, gen), e);
            }
            idx
        } else {
            let idx = self.conns.len();
            self.conns.push(Some(conn));
            if let Err(e) = epoll_add(self.epfd, fd, events, tag_of(idx, gen)) {
                eprintln!("T={} epoll_add FAILED fd={} idx={} tag={} err={}", std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0),
                    fd, idx, tag_of(idx, gen), e);
            }
            idx
        }
    }

    fn add_listener(&mut self, l: TcpListener, port: u16) -> std::io::Result<()> {
        let fd = listener_fd(&l);
        let idx = if let Some(i) = self.free.pop() {
            self.conns[i] = Some(Conn {
                sock: Sock::Listener(l),
                kind: Kind::Listener { port },
                gen: 0,
                rb: Vec::new(),
                wb: Vec::new(),
                woff: 0,
                last: Instant::now(),
                registered: EPOLLIN,
                paused: false,
                eof_pending: false,
            });
            i
        } else {
            let idx = self.conns.len();
            self.conns.push(Some(Conn {
                sock: Sock::Listener(l),
                kind: Kind::Listener { port },
                gen: 0,
                rb: Vec::new(),
                wb: Vec::new(),
                woff: 0,
                last: Instant::now(),
                registered: EPOLLIN,
                paused: false,
                eof_pending: false,
            }));
            idx
        };
        epoll_add(self.epfd, fd, EPOLLIN, tag_of(idx, 0))
    }

    pub fn gen_of(&self, idx: usize) -> u32 {
        self.conns[idx].as_ref().map(|c| c.gen).unwrap_or(0)
    }

    pub fn set_interest(&mut self, idx: usize, events: u32) {
        let Some(conn) = self.conns[idx].as_mut() else { return };
        if conn.registered == events {
            return;
        }
        let fd = conn.sock.fd();
        let gen = conn.gen;
        if epoll_mod(self.epfd, fd, events, tag_of(idx, gen)).is_ok() {
            conn.registered = events;
        }
    }

    pub fn drop_conn(&mut self, idx: usize) {
        let Some(conn) = self.conns[idx].take() else { return };
        epoll_del(self.epfd, conn.sock.fd());
        self.free.push(idx);
        // detach dependents
        match conn.kind {
            Kind::ClientHydra(hs) => {
                // park live streams for migration instead of killing them
                let token = hs.token;
                let mut saved_streams: HashMap<u32, SavedStream> = HashMap::new();
                let mut live_ups: Vec<usize> = Vec::new();
                for (sid, st) in hs.streams {
                    let up = st.up.filter(|&u| self.conns[u].is_some());
                    let udp = st.udp.filter(|&u| self.conns[u].is_some());
                    if up.is_none() && udp.is_none() {
                        continue; // dead stream, forget it
                    }
                    for u in up.iter().chain(udp.iter()) {
                        live_ups.push(*u);
                    }
                    saved_streams.insert(
                        sid,
                        SavedStream {
                            proto: st.proto,
                            prio: st.prio,
                            host: st.host,
                            port: st.port,
                            tx_credits: st.tx_credits,
                            up,
                            udp,
                        },
                    );
                }
                if !saved_streams.is_empty() {
                    self.saved.insert(
                        token,
                        SavedSession { expires: Instant::now() + MIGRATION_GRACE, streams: saved_streams },
                    );
                    for u in live_ups {
                        if let Some(c) = self.conns[u].as_mut() {
                            match &mut c.kind {
                                Kind::UpstreamTcp { owner, .. } => {
                                    *owner = Owner::Saved(token);
                                    // stop reading while orphaned
                                    self.set_interest(u, 0);
                                }
                                Kind::UpstreamUdp { owner, .. } => {
                                    *owner = usize::MAX; // dropped owner
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            Kind::ClientWisp(ws) => {
                for (_, st) in ws.streams {
                    if let Some(u) = st.up {
                        if self.conns[u].is_some() {
                            self.drop_conn(u);
                        }
                    }
                    if let Some(u) = st.udp {
                        if self.conns[u].is_some() {
                            self.drop_conn(u);
                        }
                    }
                }
            }
            Kind::ClientHttp(req) => {
                // kill the linked upstream fetch, if any
                if let Some(u) = req.upstream {
                    if let Some(uc) = self.conns.get(u).and_then(|c| c.as_ref()) {
                        if uc.gen == req.upstream_gen {
                            self.drop_conn(u);
                        }
                    }
                }
            }
            Kind::ClientTunnel { upstream, upstream_gen } => {
                if let Some(u) = upstream {
                    if let Some(uc) = self.conns.get(u).and_then(|c| c.as_ref()) {
                        if uc.gen == upstream_gen {
                            self.drop_conn(u);
                        }
                    }
                }
            }
            Kind::UpstreamHttp(st) => {
                // notify the client that its fetch died
                if let Some(oc) = self.conns.get_mut(st.owner).and_then(|c| c.as_mut()) {
                    if oc.gen == st.gen {
                        self.send_http_error(st.owner, 502, "upstream connection closed");
                    }
                }
            }
            Kind::UpstreamTunnel { owner, gen, .. } => {
                if let Some(oc) = self.conns.get_mut(owner).and_then(|c| c.as_mut()) {
                    if oc.gen == gen {
                        // close the browser side too: the remote WS is gone
                        self.drop_conn(owner);
                    }
                }
            }
            Kind::UpstreamTcp { owner, .. } => {
                if let Owner::Live(o) = owner {
                    // protocol layers notice via their stream tables on next read
                    let _ = o;
                }
                let _ = idx;
            }
            Kind::UpstreamUdp { owner, .. } => {
                let _ = owner;
                let _ = idx;
            }
            _ => {}
        }
    }

    // -- io plumbing --------------------------------------------------------

    /// Begin a binary WS message directly in the conn's write buffer.
    /// Returns the header offset; finish_ws_binary patches the length in.
    pub fn begin_ws_binary(&mut self, idx: usize) -> usize {
        let start = self
            .conns
            .get(idx)
            .and_then(|c| c.as_ref())
            .map(|c| c.wb.len())
            .unwrap_or(0);
        if let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) {
            conn.wb.extend_from_slice(&[0u8; 10]); // 0x82 0x7F <u64 len> placeholder
        }
        start
    }

    /// Patch the placeholder written by begin_ws_binary.
    pub fn finish_ws_binary(&mut self, idx: usize, start: usize) {
        if let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) {
            let len = conn.wb.len() - start - 10;
            conn.wb[start] = 0x82;
            conn.wb[start + 1] = 0x7f;
            conn.wb[start + 2..start + 10].copy_from_slice(&(len as u64).to_be_bytes());
        }
    }

    pub fn queue_write(&mut self, idx: usize, bytes: &[u8]) {
        let Some(conn) = self.conns[idx].as_mut() else { return };
        if conn.wb.len() > 4 * READ_CHUNK {
            // pressure: let epoll notify when drained instead of buffering forever
        }
        conn.wb.extend_from_slice(bytes);
    }

    pub fn try_flush(&mut self, idx: usize) {
        enum FRes { Done, Partial, Block, Dead }
        let res = {
            let Some(conn) = self.conns[idx].as_mut() else { return };
            if conn.wb.is_empty() || conn.wb.len() == conn.woff {
                conn.wb.clear();
                conn.woff = 0;
                FRes::Done
            } else {
                let mut slice = &conn.wb[conn.woff..];
                let mut dead = false;
                let mut blocked = false;
                let mut progressed = false;
                while !slice.is_empty() {
                    match conn.sock.write_all_buf(&mut slice) {
                        Ok(()) => { progressed = true; break; }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            // write as much as it took
                            let wrote = conn.wb.len() - conn.woff - slice.len();
                            conn.woff += wrote;
                            blocked = true;
                            break;
                        }
                        Err(_) => { dead = true; break; }
                    }
                }
                if !slice.is_empty() && progressed {
                    let wrote = conn.wb.len() - conn.woff - slice.len();
                    conn.woff += wrote;
                } else if slice.is_empty() {
                    conn.wb.clear();
                    conn.woff = 0;
                }
                if dead { FRes::Dead } else if blocked { FRes::Block } else { FRes::Done }
            }
        };
        let Some(conn) = self.conns[idx].as_mut() else { return };
        let cur = conn.registered;
        match res {
            FRes::Done => {
                if cur & EPOLLOUT != 0 {
                    self.set_interest(idx, cur & !EPOLLOUT);
                }
                // fully flushed: ack flow control / resume paused peers / recycle
                self.on_flushed(idx);
            }
            FRes::Block => {
                if cur & EPOLLOUT == 0 {
                    self.set_interest(idx, cur | EPOLLOUT);
                }
            }
            FRes::Dead => {
                self.drop_conn(idx);
            }
            FRes::Partial => {}
        }
    }

    /// Read available bytes into conn.rb. Returns total bytes read this call
    /// (0 with eof=true when the peer closed).
    pub fn do_read(&mut self, idx: usize) -> (usize, bool) {
        let mut buf = [0u8; READ_CHUNK];
        let mut total = 0usize;
        let mut eof = false;
        let mut dead = false;
        let mut want_more = true;
        while want_more {
            want_more = false;
            let Some(conn) = self.conns[idx].as_mut() else { return (total, eof) };
            let res = match &mut conn.sock {
                Sock::Tcp(s) => s.read(&mut buf),
                Sock::Unix(s) => s.read(&mut buf),
                Sock::Tls(s) => {
                    if !s.established() {
                        // drive the handshake; no bytes yet
                        match s.handshake_step() {
                            Ok(true) => {
                                conn.last = Instant::now();
                                s.read(&mut buf)
                            }
                            Ok(false) => Err(std::io::Error::new(
                                std::io::ErrorKind::WouldBlock,
                                "handshake in progress",
                            )),
                            Err(e) => Err(e),
                        }
                    } else {
                        s.read(&mut buf)
                    }
                }
                _ => {
                    // udp handled elsewhere
                    return (total, eof)
                }
            };
            match res {
                Ok(0) => {
                    eof = true;
                    break;
                }
                Ok(n) => {
                    total += n;
                    conn.rb.extend_from_slice(&buf[..n]);
                    if conn.rb.len() > 8 * READ_CHUNK {
                        break; // let the consumer catch up
                    }
                    // Keep reading until WouldBlock: one epoll wakeup should
                    // drain the socket (TLS records may also remain buffered
                    // inside OpenSSL), instead of one 64 KiB read per event.
                    want_more = true;
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {
                    want_more = true;
                }
                Err(_) => {
                    dead = true;
                    break;
                }
            }
        }
        if total > 0 {
            // Touch `last` once per do_read batch, not per read chunk.
            if let Some(conn) = self.conns[idx].as_mut() {
                conn.last = Instant::now();
            }
        }
        if dead {
            self.drop_conn(idx);
        }
        (total, eof)
    }

    pub fn recv_udp(&mut self, idx: usize, out: &mut Vec<u8>) -> Option<SocketAddr> {
        let Some(conn) = self.conns[idx].as_mut() else { return None };
        let Sock::Udp(s) = &conn.sock else { return None };
        let mut buf = [0u8; 65536];
        match s.recv_from(&mut buf) {
            Ok((n, addr)) => {
                out.extend_from_slice(&buf[..n]);
                conn.last = Instant::now();
                Some(addr)
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => None,
            Err(_) => None,
        }
    }

    pub fn send_udp(&mut self, idx: usize, data: &[u8], addr: SocketAddr) -> bool {
        let Some(conn) = self.conns[idx].as_mut() else { return false };
        let Sock::Udp(s) = &conn.sock else { return false };
        match s.send_to(data, addr) {
            Ok(_) => true,
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => true, // kernel queues most
            Err(_) => false,
        }
    }

    // -- worker pool --------------------------------------------------------

    pub fn spawn_workers(&self, n: usize) {
        for _ in 0..n {
            let shared = self.shared.clone();
            let results = self.results.clone();
            let mut wake = self.wake_w.try_clone().expect("wake clone");
            std::thread::spawn(move || loop {
                let job = {
                    let mut guard = shared.jobs.lock().unwrap();
                    loop {
                        if let Some(j) = guard.pop_front() {
                            break Some(j);
                        }
                        if guard.is_empty() && !Self::shared_more(&shared) {
                            guard = shared.cv.wait(guard).unwrap();
                            continue;
                        }
                    }
                };
                let Some(purpose) = job else { continue };
                let result = run_job(purpose);
                let mut r = results.lock().unwrap();
                r.push(result);
                drop(r);
                let _ = wake.write_all(&[1u8]);
            });
        }
    }

    fn shared_more(_s: &Arc<Shared>) -> bool {
        false
    }

    pub fn submit_job(&self, purpose: Purpose) {
        let mut guard = self.shared.jobs.lock().unwrap();
        guard.push_back(purpose);
        drop(guard);
        self.shared.cv.notify_one();
    }

    fn drain_results(&mut self) {
        let batch: Vec<ThreadResult> = {
            let mut r = self.results.lock().unwrap();
            std::mem::take(&mut *r)
        };
        for res in batch {
            match res {
                ThreadResult::Connected { purpose, stream } => {
                    self.on_worker_connected(purpose, stream);
                }
                ThreadResult::Resolved { purpose, addr } => {
                    self.on_worker_resolved(purpose, addr);
                }
                ThreadResult::Failed { purpose, reason } => {
                    self.on_worker_failed(purpose, reason);
                }
            }
        }
    }

    fn wake(&mut self) {
        // drain wake bytes from the read end stored in conns
        let idx = self.wake_idx;
        let mut b = [0u8; 256];
        loop {
            let Some(conn) = self.conns[idx].as_mut() else { break };
            let r = match &mut conn.sock {
                Sock::Unix(s) => s.read(&mut b),
                _ => break,
            };
            match r {
                Ok(0) | Err(_) => break,
                Ok(_) => continue,
            }
        }
        self.drain_results();
    }

    // -- main loop ----------------------------------------------------------

    pub fn run(&mut self) -> std::io::Result<()> {
        loop {
            let n = epoll_poll(self.epfd, &mut self.events, 2000)?;
            for i in 0..n {
                let ev = self.events[i].events;
                let tag = self.events[i].tag();
                let idx = (tag & 0xFFFFF) as usize;
                let gen = (tag >> 32) as u32;
                if idx == 0 || idx > self.conns.len() {
                    continue;
                }
                let idx = idx - 1;
                let Some(conn) = self.conns[idx].as_ref() else { continue };
                if conn.gen != gen {
                    continue;
                }
                let tag = conn.tag();
                let readable = ev & (EPOLLIN | EPOLLERR | EPOLLHUP | EPOLLRDHUP) != 0;
                let writable = ev & EPOLLOUT != 0;
                let errored = ev & (EPOLLERR | EPOLLHUP) != 0;
                match tag {
                    KindTag::Listener => {
                        if readable || errored {
                            self.accept_all(idx);
                        }
                    }
                    KindTag::Wake => {
                        if readable {
                            self.wake();
                        }
                    }
                    KindTag::ClientHttp => {
                        if readable {
                            self.on_client_http_readable(idx, errored);
                        }
                        if writable {
                            self.try_flush(idx);
                        }
                    }
                    KindTag::ClientHydra => {
                        if readable {
                            self.on_hydra_readable(idx, errored);
                        }
                        if writable {
                            self.try_flush(idx);
                            self.pump_lanes(idx);
                        }
                    }
                    KindTag::ClientWisp => {
                        if readable {
                            self.on_wisp_readable(idx, errored);
                        }
                        if writable {
                            self.try_flush(idx);
                        }
                    }
                    KindTag::ClientTunnel => {
                        if readable {
                            self.on_client_tunnel_readable(idx, errored);
                        }
                        if writable {
                            self.try_flush(idx);
                        }
                    }
                    KindTag::UpstreamTcp => {
                        if readable {
                            self.on_upstream_tcp_readable(idx);
                        }
                        if writable {
                            self.try_flush(idx);
                        }
                    }
                    KindTag::UpstreamUdp => {
                        if readable {
                            self.on_upstream_udp_readable(idx);
                        }
                    }
                    KindTag::UpstreamHttp => {
                        if readable {
                            self.on_upstream_http_readable(idx);
                        }
                        if writable {
                            self.on_upstream_http_writable(idx);
                        }
                    }
                    KindTag::UpstreamTunnel => {
                        if readable {
                            self.on_upstream_tunnel_readable(idx);
                        }
                        if writable {
                            self.on_upstream_tunnel_writable(idx);
                        }
                    }
                }
            }
            if self.last_sweep.elapsed() > Duration::from_secs(2) {
                self.last_sweep = Instant::now();
                self.sweep();
            }
        }
    }

    fn accept_all(&mut self, lidx: usize) {
        loop {
            let Some(conn) = self.conns[lidx].as_mut() else { return };
            let Sock::Listener(l) = &conn.sock else { return };
            let accepted = l.accept();
            match accepted {
                Ok((stream, _peer)) => {
                    let _ = stream.set_nodelay(true);
                    if let Err(_) = set_nonblocking(tcp_fd(&stream)) {
                        continue;
                    }
                    let _ = crate::sys::set_sock_bufs(tcp_fd(&stream));
                    let gen = self.next_gen();
                    let c = Conn {
                        sock: Sock::Tcp(stream),
                        kind: Kind::ClientHttp(HttpReq::empty()),
                        gen,
                        rb: Vec::new(),
                        wb: Vec::new(),
                        woff: 0,
                        last: Instant::now(),
                        registered: EPOLLIN,
                        paused: false,
                        eof_pending: false,
                    };
                    self.alloc_existing(c);
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
    }

    pub fn next_gen(&mut self) -> u32 {
        self.gen_counter = self.gen_counter.wrapping_add(1);
        if self.gen_counter == 0 {
            self.gen_counter = 1;
        }
        self.gen_counter
    }

    fn alloc_existing(&mut self, conn: Conn) -> usize {
        let fd = conn.sock.fd();
        let gen = conn.gen;
        if let Some(idx) = self.free.pop() {
            let idx2 = idx;
            self.conns[idx] = Some(conn);
            let _ = epoll_add(self.epfd, fd, EPOLLIN, tag_of(idx2, gen));
            idx
        } else {
            let idx = self.conns.len();
            self.conns.push(Some(conn));
            let _ = epoll_add(self.epfd, fd, EPOLLIN, tag_of(idx, gen));
            idx
        }
    }

    fn sweep(&mut self) {
        // saved sessions expiry
        let expired: Vec<[u8; 16]> = self
            .saved
            .iter()
            .filter(|(_, s)| s.expires < Instant::now())
            .map(|(t, _)| *t)
            .collect();
        for token in expired {
            if let Some(sess) = self.saved.remove(&token) {
                for (_, st) in sess.streams {
                    if let Some(u) = st.up {
                        if self.conns[u].is_some() {
                            self.drop_conn(u);
                        }
                    }
                    if let Some(u) = st.udp {
                        if self.conns[u].is_some() {
                            self.drop_conn(u);
                        }
                    }
                }
            }
        }
        // idle connections
        let idle: Vec<usize> = self
            .conns
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                c.as_ref()
                    .map(|c| c.last.elapsed() > IDLE_TIMEOUT && !matches!(c.kind, Kind::Listener { .. } | Kind::Wake))
                    .unwrap_or(false)
            })
            .map(|(i, _)| i)
            .collect();
        for i in idle {
            self.drop_conn(i);
        }
        self.sessions.sweep();
    }

    // -- helpers used by protocol modules ------------------------------------

    pub fn send_ws_frame(&mut self, idx: usize, opcode: u8, payload: &[u8]) {
        let Some(conn) = self.conns[idx].as_mut() else { return };
        let start = conn.wb.len();
        crate::ws::push_frame(&mut conn.wb, opcode, payload);
        let _ = start;
        conn.last = Instant::now();
    }

    pub fn note_activity(&mut self, idx: usize) {
        if let Some(c) = self.conns[idx].as_mut() {
            c.last = Instant::now();
        }
    }
}

fn tag_of(idx: usize, gen: u32) -> u64 {
    ((gen as u64) << 32) | ((idx + 1) as u64 & 0xFFFFF)
}

// Sock::write_all_buf helper: partial-write aware
trait WriteSlice {
    fn write_all_buf(&mut self, buf: &mut &[u8]) -> std::io::Result<()>;
}

impl WriteSlice for Sock {
    fn write_all_buf(&mut self, buf: &mut &[u8]) -> std::io::Result<()> {
        let mut b = *buf;
        let r = match self {
            Sock::Tcp(s) => s.write(&b),
            Sock::Unix(s) => s.write(&b),
            Sock::Tls(s) => {
                // OpenSSL: WANT_WRITE writes NOTHING, so retry must present
                // the same buffer — reporting 0 written achieves exactly that.
                s.write(&b)
            }
            _ => return Err(std::io::Error::new(std::io::ErrorKind::Other, "not writable")),
        };
        match r {
            Ok(n) => {
                b = &b[n..];
                *buf = b;
                if b.is_empty() {
                    Ok(())
                } else {
                    // partial: signal WouldBlock so caller keeps remainder
                    Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "partial"))
                }
            }
            Err(e) => Err(e),
        }
    }
}

// run a DNS/connect job on a worker thread
fn run_job(purpose: Purpose) -> ThreadResult {
    // extract host/port without consuming the purpose on the failure path
    let (host, port, resolve_only) = match &purpose {
        Purpose::HydraTcp { host, port, .. }
        | Purpose::WispTcp { host, port, .. }
        | Purpose::HttpFetch { host, port, .. }
        | Purpose::TunnelConnect { host, port, .. } => (host.clone(), *port, false),
        Purpose::HydraUdpResolve { host, port, .. } | Purpose::WispUdpResolve { host, port, .. } => {
            (host.clone(), *port, true)
        }
    };
    if resolve_only {
        // UDP streams resolve the CONNECT host (with its real port) and then
        // bind a local socket; datagrams can still override the target per frame
        return match resolve_one(&host, port) {
            Some(addr) if DENY_PRIVATE.load(Ordering::Relaxed) && dst_denied(&addr) => {
                ThreadResult::Failed { purpose, reason: 4 }
            }
            Some(addr) => ThreadResult::Resolved { purpose, addr },
            None => ThreadResult::Failed { purpose, reason: 4 },
        };
    }
    match resolve_one(&host, port) {
        Some(addr) if DENY_PRIVATE.load(Ordering::Relaxed) && dst_denied(&addr) => {
            ThreadResult::Failed { purpose, reason: 4 }
        }
        Some(addr) => match TcpStream::connect_timeout(&addr, Duration::from_secs(8)) {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                let _ = crate::sys::set_sock_bufs(tcp_fd(&s));
                let _ = set_nonblocking(tcp_fd(&s));
                ThreadResult::Connected { purpose, stream: s }
            }
            Err(_) => ThreadResult::Failed { purpose, reason: 4 },
        },
        None => ThreadResult::Failed { purpose, reason: 4 },
    }
}

/// True for addresses a public server should never dial on a client's
/// behalf: loopback, private/RFC1918, CGNAT, link-local (including the
/// cloud-metadata address 169.254.169.254), benchmarking, multicast/
/// reserved, unspecified, IPv6 ULA/link-local/multicast, and IPv4-mapped
/// forms that hide a blocked IPv4 address. Only consulted when the
/// operator passed --deny-private.
pub fn dst_denied(addr: &SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 0
                || o[0] == 10
                || o[0] == 127
                || o[0] >= 224
                || (o[0] == 100 && (o[1] & 0xC0) == 0x40)
                || (o[0] == 169 && o[1] == 254)
                || (o[0] == 172 && (o[1] & 0xF0) == 16)
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 198 && (o[1] & 0xFE) == 18)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return dst_denied(&SocketAddr::new(IpAddr::V4(v4), addr.port()));
            }
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || (s[0] & 0xFFC0) == 0xFE80
                || (s[0] & 0xFE00) == 0xFC00
                || (s[0] & 0xFF00) == 0xFF00
        }
    }
}

fn resolve_one(host: &str, port: u16) -> Option<SocketAddr> {
    // One lookup, collected once (the old code resolved a second time when
    // no IPv4 answer was present). Prefer IPv4 like before; otherwise take
    // the first answer (e.g. IPv6-only hosts).
    let addr_str = format!("{}:{}", host, port);
    let addrs: Vec<SocketAddr> = addr_str.to_socket_addrs().ok()?.collect();
    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .copied()
        .or_else(|| addrs.into_iter().next())
}

// imports used by http.rs / proto.rs impls
pub use crate::http::*;
pub use crate::proto::*;

// allow constructing TcpStream from raw fd (unused but kept for completeness)
#[allow(dead_code)]
fn from_raw(fd: Fd) -> TcpStream {
    #[cfg(unix)]
    return unsafe { TcpStream::from_raw_fd(fd) };
    #[cfg(windows)]
    return unsafe { TcpStream::from_raw_socket(fd as std::os::windows::io::RawSocket) };
}
