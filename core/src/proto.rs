//! Hydra v1 and WISP v1 protocol servers, implemented directly on the epoll
//! reactor. This is the new wire protocol:
//!
//! HYDRA v1 (all ints little-endian, frames travel as WebSocket binary
//! messages, and one message may contain several concatenated frames):
//!
//!   client -> server
//!     0x01 CONNECT    [sid u32][proto u8: 1=TCP 2=UDP][prio u8: 0/1/2]
//!                     [port u16][hostLen u16][host]
//!     0x02 DATA       [sid u32][bytes...]          (UDP: [ip u32][port u16][dgram])
//!     0x03 ACK        [sid u32][consumed u32]      (refills the server's tx window)
//!     0x04 DISCONNECT [sid u32][reason u8]
//!     0x05 MIGRATE    [token 16]                   (first frame on a NEW socket:
//!                                                   adopt the parked streams)
//!     0x06 PING       [nonce u32]
//!
//!   server -> client
//!     0x02 DATA       [sid u32][bytes...]          (same UDP framing)
//!     0x03 ACK        [sid u32][consumed u32]      (refills the client's tx window)
//!     0x04 DISCONNECT [sid u32][reason u8]         (1 EOF 2 error 3 going-away
//!                                                    4 refused 5 unknown)
//!     0x07 PONG       [nonce u32]
//!     0x08 RESUMED    [n u16] { [sid u32][proto u8][prio u8][port u16]
//!                                 [hostLen u16][host][txCredits u32] }
//!     0x09 READY      [sid u32]                    (upstream connected)
//!     0x0A TOKEN      [token 16]                   (session migration token,
//!                                                   sent right after 101)
//!
//! What makes it different from WISP: credit-based flow control both ways
//! (one slow stream can never balloon server memory), 3-lane priority
//! scheduling when the socket backpressures (games before pages before
//! downloads), stream migration across disconnects and port hops, frame
//! batching inside single WS messages, and multi-port listeners in one
//! process. WISP v1 is also spoken unchanged for compatibility with
//! wisp/epoxy/libcurl.js clients.

use crate::reactor::*;
use crate::sys::{EPOLLIN, EPOLLOUT};
use crate::ws::{self, MAX_PAYLOAD, OP_BINARY, OP_CLOSE, OP_CONT, OP_PING, OP_PONG, OP_TEXT};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

// frame types
pub const H_CONNECT: u8 = 0x01;
pub const H_DATA: u8 = 0x02;
pub const H_ACK: u8 = 0x03;
pub const H_DISCONNECT: u8 = 0x04;
pub const H_MIGRATE: u8 = 0x05;
pub const H_PING: u8 = 0x06;
pub const H_PONG: u8 = 0x07;
pub const H_RESUMED: u8 = 0x08;
pub const H_READY: u8 = 0x09;
pub const H_TOKEN: u8 = 0x0A;

const MAX_BATCH: usize = 512 * 1024;
const MAX_BATCH_ITEMS: usize = 96;
const LANE_BUDGET_ITEMS: usize = 48;
const PAUSE_WB: usize = 2 * 1024 * 1024;
const MAX_LANE_BYTES: usize = 4 * 1024 * 1024;

static RNG: AtomicU64 = AtomicU64::new(0);

/// Fill from the OS CSPRNG (/dev/urandom). The MIGRATE token adopts parked
/// streams on a new socket, so it is a bearer credential and must be
/// unguessable — a time-seeded xorshift is not.
fn fill_random(buf: &mut [u8]) -> bool {
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        return f.read_exact(buf).is_ok();
    }
    false
}

fn rand_u64() -> u64 {
    let mut seed = RNG.load(Ordering::Relaxed);
    if seed == 0 {
        let mut b = [0u8; 8];
        if fill_random(&mut b) {
            seed = u64::from_le_bytes(b);
        } else {
            let t = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0x9e3779b97f4a7c15);
            seed = t ^ (&t as *const u64 as u64);
        }
    }
    // xorshift64*
    seed ^= seed >> 12;
    seed ^= seed << 25;
    seed ^= seed >> 27;
    RNG.store(seed, Ordering::Relaxed);
    seed.wrapping_mul(0x2545F4914F6CDD1D)
}

pub fn rand_token() -> [u8; 16] {
    let mut t = [0u8; 16];
    if fill_random(&mut t) {
        return t;
    }
    let a = rand_u64().to_le_bytes();
    let b = rand_u64().to_le_bytes();
    t[..8].copy_from_slice(&a);
    t[8..].copy_from_slice(&b);
    t
}

/// Destination host sanity for CONNECT frames: non-empty, <=255 bytes, no
/// controls/space/DEL (keeps CR/LF and friends out of DNS, SNI and any
/// request line built from the host).
pub fn valid_host(h: &str) -> bool {
    !h.is_empty() && h.len() <= 255 && h.bytes().all(|b| b > b' ' && b != 0x7f)
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn le16(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

/// Append a Hydra frame to a message buffer.
fn push_hydra(out: &mut Vec<u8>, ftype: u8, sid: u32, payload: &[u8]) {
    out.reserve(5 + payload.len());
    out.push(ftype);
    out.extend_from_slice(&sid.to_le_bytes());
    out.extend_from_slice(payload);
}

/// DATA frames carry an explicit length prefix so many of them can be
/// batched inside a single WebSocket message.
fn push_hydra_data(out: &mut Vec<u8>, sid: u32, data: &[u8]) {
    out.reserve(9 + data.len());
    out.push(H_DATA);
    out.extend_from_slice(&sid.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
}

fn send_hydra(self_: &mut Reactor, idx: usize, ftype: u8, sid: u32, payload: &[u8]) {
    let mut msg = Vec::with_capacity(5 + payload.len());
    push_hydra(&mut msg, ftype, sid, payload);
    self_.send_ws_frame(idx, OP_BINARY, &msg);
    self_.try_flush(idx);
}

fn send_wisp(self_: &mut Reactor, idx: usize, ftype: u8, sid: u32, payload: &[u8]) {
    let mut msg = Vec::with_capacity(5 + payload.len());
    msg.push(ftype);
    msg.extend_from_slice(&sid.to_le_bytes());
    msg.extend_from_slice(payload);
    self_.send_ws_frame(idx, OP_BINARY, &msg);
    self_.try_flush(idx);
}

/// Masked frame (we are the WebSocket *client* to the remote server).
fn forward_masked(self_: &mut Reactor, idx: usize, opcode: u8, payload: &[u8]) {
    let key = (rand_u64() as u32).to_le_bytes();
    let mut framed = Vec::with_capacity(payload.len() + 14);
    ws::push_frame_masked(&mut framed, opcode, payload, key);
    self_.queue_write(idx, &framed);
}

impl Reactor {
    // -----------------------------------------------------------------------
    // Hydra: WS-level reading
    // -----------------------------------------------------------------------

    pub fn on_hydra_readable(&mut self, idx: usize, errored: bool) {
        let (_n, eof) = self.do_read(idx);
        if self.conns[idx].is_none() {
            return;
        }
        self.parse_ws_client(idx, Proto::Hydra);
        if self.conns[idx].is_none() {
            return;
        }
        if eof {
            // EOF: drop_conn parks live streams for migration
            self.drop_conn(idx);
            return;
        }
        if errored && self.conns[idx].is_some() {
            self.drop_conn(idx);
        }
    }

    pub fn on_wisp_readable(&mut self, idx: usize, errored: bool) {
        let (_n, eof) = self.do_read(idx);
        if self.conns[idx].is_none() {
            return;
        }
        self.parse_ws_client(idx, Proto::Wisp);
        if self.conns[idx].is_none() {
            return;
        }
        if eof || errored {
            self.drop_conn(idx);
        }
    }

    pub fn on_client_tunnel_readable(&mut self, idx: usize, errored: bool) {
        let (_n, eof) = self.do_read(idx);
        if self.conns[idx].is_none() {
            return;
        }
        self.parse_ws_client(idx, Proto::Tunnel);
        if self.conns[idx].is_none() {
            return;
        }
        if eof || errored {
            self.drop_conn(idx);
        }
    }

    /// Parse complete WS frames off a client conn's read buffer and dispatch
    /// them per protocol. Handles ping/pong/close and fragmentation.
    pub fn parse_ws_client(&mut self, idx: usize, proto: Proto) {
        // Bytes of rb consumed by complete frames in this batch. Drained
        // once at the end (per-frame drain(..) memmoves the remainder of
        // the buffer on every frame — O(n^2) on batched input).
        let mut consumed = 0usize;
        loop {
            // upstream backpressure: stop reading until the sink drains
            if proto == Proto::Tunnel {
                if let Some(up) = self.tunnel_peer(idx) {
                    if let Some(c) = self.conns.get(up).and_then(|c| c.as_ref()) {
                        if c.wb.len() > PAUSE_WB {
                            if consumed > 0 {
                                if let Some(conn) = self.conns[idx].as_mut() {
                                    conn.rb.drain(..consumed.min(conn.rb.len()));
                                }
                            }
                            self.pause_reads(idx);
                            return;
                        }
                    }
                }
            }
            let parsed = {
                let Some(conn) = self.conns[idx].as_ref() else { return };
                if consumed >= conn.rb.len() {
                    None
                } else {
                    ws::try_parse(&conn.rb[consumed..])
                }
            };
            let Some((frame, total)) = parsed else { break };
            if total == 0 {
                // oversized frame: protocol error
                self.drop_conn(idx);
                return;
            }
            consumed += total;
            match frame.opcode {
                OP_PING => {
                    self.send_ws_frame(idx, OP_PONG, &frame.payload);
                }
                OP_PONG => {}
                OP_CLOSE => {
                    // propagate close for tunnels
                    if proto == Proto::Tunnel {
                        if let Some(up) = self.tunnel_peer(idx) {
                            forward_masked(self, up, OP_CLOSE, &[]);
                        }
                    }
                    self.drop_conn(idx);
                    return;
                }
                OP_TEXT | OP_BINARY => {
                    if proto == Proto::Tunnel {
                        // tunnels forward frames verbatim (fragmentation included)
                        self.deliver_client_message(idx, proto, frame.opcode, frame.payload);
                    } else if frame.fin {
                        self.deliver_client_message(idx, proto, frame.opcode, frame.payload);
                    } else {
                        self.set_frag(idx, proto, frame.opcode, frame.payload);
                    }
                }
                OP_CONT => {
                    if proto == Proto::Tunnel {
                        self.deliver_client_message(idx, proto, OP_CONT, frame.payload);
                        continue;
                    }
                    let frag_len = {
                        let Some(conn) = self.conns[idx].as_ref() else { return };
                        match &conn.kind {
                            Kind::ClientHydra(hs) => hs.frag.as_ref().map(|(_, b)| b.len()).unwrap_or(0),
                            Kind::ClientWisp(ws) => ws.frag.as_ref().map(|(_, b)| b.len()).unwrap_or(0),
                            _ => 0,
                        }
                    };
                    if frag_len + frame.payload.len() > MAX_PAYLOAD as usize {
                        // reassembled-message cap (same bound as one frame)
                        self.drop_conn(idx);
                        return;
                    }
                    let done = {
                        let Some(conn) = self.conns[idx].as_mut() else { return };
                        let frag = match &mut conn.kind {
                            Kind::ClientHydra(hs) => &mut hs.frag,
                            Kind::ClientWisp(ws) => &mut ws.frag,
                            _ => return,
                        };
                        if let Some((op, buf)) = frag.as_mut() {
                            buf.extend_from_slice(&frame.payload);
                            if frame.fin {
                                let (op, buf) = frag.take().unwrap();
                                Some((op, buf))
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    };
                    if let Some((op, buf)) = done {
                        self.deliver_client_message(idx, proto, op, buf);
                    }
                }
                _ => {}
            }
            if self.conns[idx].is_none() {
                return;
            }
        }
        // Drain the parsed prefix once for the whole batch.
        if consumed > 0 {
            if let Some(conn) = self.conns[idx].as_mut() {
                let n = consumed.min(conn.rb.len());
                conn.rb.drain(..n);
                conn.last = Instant::now();
            }
        }
    }

    fn set_frag(&mut self, idx: usize, proto: Proto, opcode: u8, payload: Vec<u8>) {
        let Some(conn) = self.conns[idx].as_mut() else { return };
        let frag = match &mut conn.kind {
            Kind::ClientHydra(hs) => &mut hs.frag,
            Kind::ClientWisp(ws) => &mut ws.frag,
            _ => return,
        };
        *frag = Some((opcode, payload));
        let _ = proto;
    }

    fn deliver_client_message(&mut self, idx: usize, proto: Proto, opcode: u8, payload: Vec<u8>) {
        match proto {
            Proto::Hydra => {
                if opcode == OP_BINARY || opcode == OP_TEXT {
                    self.handle_hydra_message(idx, &payload);
                }
            }
            Proto::Wisp => {
                if opcode == OP_BINARY && payload.len() >= 5 {
                    self.handle_wisp_frame(idx, &payload);
                }
            }
            Proto::Tunnel => {
                // forward every data frame to the remote WS (masked, we are the client)
                if let Some(up) = self.tunnel_peer(idx) {
                    self.stats.bytes_in += payload.len() as u64;
                    forward_masked(self, up, opcode, &payload);
                    self.try_flush(up);
                }
            }
        }
    }

    fn tunnel_peer(&self, idx: usize) -> Option<usize> {
        match self.conns.get(idx)?.as_ref()?.kind {
            Kind::ClientTunnel { upstream, upstream_gen } => {
                let u = upstream?;
                let up = self.conns.get(u).and_then(|c| c.as_ref())?;
                if up.gen == upstream_gen {
                    Some(u)
                } else {
                    None
                }
            }
            Kind::UpstreamTunnel { owner, gen, .. } => {
                let cl = self.conns.get(owner).and_then(|c| c.as_ref())?;
                if cl.gen == gen {
                    Some(owner)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    pub fn pause_reads(&mut self, idx: usize) {
        if let Some(c) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) {
            c.paused = true;
        }
        self.set_interest(idx, 0);
    }

    /// Resume a conn paused by backpressure (called when its sink drained).
    pub fn resume_reads(&mut self, idx: usize) {
        let paused = self
            .conns
            .get(idx)
            .and_then(|c| c.as_ref())
            .map(|c| c.paused)
            .unwrap_or(false);
        if paused {
            if let Some(c) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) {
                c.paused = false;
            }
            if self.conns.get(idx).and_then(|c| c.as_ref()).map(|c| !matches!(c.kind, Kind::Listener { .. } | Kind::Wake)).unwrap_or(false) {
                self.set_interest(idx, EPOLLIN);
            }
        }
    }

    // -----------------------------------------------------------------------
    // Hydra: frame handling
    // -----------------------------------------------------------------------

    fn handle_hydra_message(&mut self, idx: usize, payload: &[u8]) {
        let mut p = payload;
        while p.len() >= 5 {
            let ftype = p[0];
            let sid = le32(&p[1..5]);
            let rest = &p[5..];
            match ftype {
                H_CONNECT => {
                    if rest.len() < 6 {
                        p = &[];
                        break;
                    }
                    let proto = rest[0];
                    let prio = rest[1].min(2);
                    let port = le16(&rest[2..4]);
                    let hlen = le16(&rest[4..6]) as usize;
                    if rest.len() < 6 + hlen {
                        p = &[];
                        break;
                    }
                    let host = String::from_utf8_lossy(&rest[6..6 + hlen]).into_owned();
                    let adv = 5 + 6 + hlen;
                    self.hydra_connect(idx, sid, proto, prio, port, host);
                    p = &p[adv..];
                }
                H_DATA => {
                    if rest.len() < 4 {
                        p = &[];
                        break;
                    }
                    let dlen = le32(&rest) as usize;
                    if rest.len() < 4 + dlen {
                        p = &[];
                        break;
                    }
                    let data = rest[4..4 + dlen].to_vec();
                    p = &p[9 + dlen..];
                    self.hydra_client_data(idx, sid, data);
                }
                H_ACK => {
                    if rest.len() < 4 {
                        p = &[];
                        break;
                    }
                    let n = le32(&rest);
                    p = &p[9..];
                    self.hydra_ack(idx, sid, n);
                }
                H_DISCONNECT => {
                    let reason = rest.first().copied().unwrap_or(0);
                    p = &p[6..];
                    self.hydra_disconnect(idx, sid, reason);
                }
                H_MIGRATE => {
                    if rest.len() < 16 {
                        p = &[];
                        break;
                    }
                    let mut token = [0u8; 16];
                    token.copy_from_slice(&rest[..16]);
                    p = &p[21..];
                    self.hydra_migrate(idx, token);
                }
                H_PING => {
                    let nonce = if rest.len() >= 4 { le32(&rest) } else { 0 };
                    let mut pl = Vec::with_capacity(4);
                    pl.extend_from_slice(&nonce.to_le_bytes());
                    send_hydra(self, idx, H_PONG, 0, &pl);
                    p = &p[9..];
                }
                _ => {
                    // unknown frame type: skip (forward compatibility)
                    p = &[];
                    break;
                }
            }
        }
    }

    /// True when this client already holds --max-streams-per-conn streams
    /// (0 = unlimited). Bounds fds/memory an established connection can pin.
    fn streams_full(&self, idx: usize) -> bool {
        if self.max_streams_per_conn == 0 {
            return false;
        }
        let Some(conn) = self.conns.get(idx).and_then(|c| c.as_ref()) else { return false };
        match &conn.kind {
            Kind::ClientHydra(hs) => hs.streams.len() >= self.max_streams_per_conn,
            Kind::ClientWisp(ws) => ws.streams.len() >= self.max_streams_per_conn,
            _ => false,
        }
    }

    fn hydra_connect(&mut self, idx: usize, sid: u32, proto: u8, prio: u8, port: u16, host: String) {
        if proto != 1 && proto != 2 {
            send_hydra(self, idx, H_DISCONNECT, sid, &[0x03]);
            return;
        }
        if !valid_host(&host) || self.streams_full(idx) {
            send_hydra(self, idx, H_DISCONNECT, sid, &[0x04]);
            return;
        }
        let gen = self.conns[idx].as_ref().map(|c| c.gen).unwrap_or(0);
        let st = HydraStream {
            proto,
            prio,
            up: None,
            udp: None,
            tx_credits: INIT_CREDITS,
            rx_unacked: 0, // reused as: client->server bytes awaiting flush ACK
            lane_bytes: 0,
            host: host.clone(),
            port,
            pending: Vec::new(),
        };
        {
            let Some(conn) = self.conns[idx].as_mut() else { return };
            match &mut conn.kind {
                Kind::ClientHydra(hs) => {
                    hs.streams.insert(sid, st);
                }
                _ => return,
            }
        }
        self.stats.hydra_streams += 1;
        match proto {
            1 => self.submit_job(Purpose::HydraTcp { owner: idx, gen, sid, host, port }),
            _ => self.submit_job(Purpose::HydraUdpResolve { owner: idx, gen, sid, host, port }),
        }
    }

    fn hydra_client_data(&mut self, idx: usize, sid: u32, data: Vec<u8>) {
        self.stats.bytes_in += data.len() as u64;
        let (up, udp, target) = {
            let Some(conn) = self.conns[idx].as_ref() else { return };
            match &conn.kind {
                Kind::ClientHydra(hs) => hs.streams.get(&sid).map(|s| (s.up, s.udp, s.proto)),
                _ => None,
            }
        }
        .unwrap_or((None, None, 0));
        let _ = target;
        if let Some(u) = up {
            // record pending ack bytes on the stream
            {
                let Some(conn) = self.conns[idx].as_mut() else { return };
                if let Kind::ClientHydra(hs) = &mut conn.kind {
                    if let Some(s) = hs.streams.get_mut(&sid) {
                        s.rx_unacked = s.rx_unacked.saturating_add(data.len() as u32);
                    }
                }
            }
            self.queue_write(u, &data);
            self.try_flush(u); // flush Done -> ACK via on_flushed
        } else if up.is_none() && udp.is_none() {
            // still connecting: buffer until the upstream exists (like the
            // wisp reference server, which leans on net.connect's buffer)
            let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) else { return };
            if let Kind::ClientHydra(hs) = &mut conn.kind {
                if let Some(st) = hs.streams.get_mut(&sid) {
                    if st.pending.len() + data.len() <= 256 * 1024 {
                        st.pending.extend_from_slice(&data);
                    }
                }
            }
        } else if let Some(u) = udp {
            // UDP data: [ip u32][port u16][dgram]; 0.0.0.0:0 = CONNECT target
            if data.len() >= 6 {
                let ip = le32(&data);
                let port = le16(&data[4..6]);
                let dst = if ip == 0 {
                    self.conns[u]
                        .as_ref()
                        .and_then(|c| match &c.kind { Kind::UpstreamUdp { target, .. } => *target, _ => None })
                } else {
                    Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip.to_be_bytes())), port))
                };
                if let Some(addr) = dst {
                    if !(DENY_PRIVATE.load(Ordering::Relaxed) && dst_denied(&addr)) {
                        self.send_udp(u, &data[6..], addr);
                    }
                }
            }
        }
    }

    fn hydra_ack(&mut self, idx: usize, sid: u32, n: u32) {
        {
            let Some(conn) = self.conns[idx].as_mut() else { return };
            if let Kind::ClientHydra(hs) = &mut conn.kind {
                if let Some(s) = hs.streams.get_mut(&sid) {
                    s.tx_credits = s.tx_credits.saturating_add(n).min(4 << 20);
                }
            }
        }
        // new window: drain the parked upstream of THIS stream and send
        let up = {
            let Some(conn) = self.conns[idx].as_ref() else { return };
            match &conn.kind {
                Kind::ClientHydra(hs) => hs.streams.get(&sid).and_then(|s| s.up),
                _ => None,
            }
        };
        // new window: send what the lanes hold, then top the lanes back up
        self.pump_lanes(idx);
        if let Some(u) = up {
            self.maybe_resume_upstream(idx, u, sid);
            self.pump_lanes(idx);
            self.maybe_finish_upstream(idx, u, sid);
        }
    }

    fn hydra_disconnect(&mut self, idx: usize, sid: u32, _reason: u8) {
        let ups: Vec<usize> = {
            let Some(conn) = self.conns[idx].as_mut() else { return };
            match &mut conn.kind {
                Kind::ClientHydra(hs) => match hs.streams.remove(&sid) {
                    Some(st) => st.up.into_iter().chain(st.udp).collect(),
                    None => Vec::new(),
                },
                _ => Vec::new(),
            }
        };
        for u in ups {
            self.drop_conn(u);
        }
    }

    fn hydra_migrate(&mut self, idx: usize, token: [u8; 16]) {
        let saved = self.saved.remove(&token);
        match saved {
            Some(sess) => {
                let mut live: Vec<(u32, SavedStream)> = Vec::new();
                for (sid, st) in sess.streams {
                    // re-attach upstreams that are still alive and parked
                    let up = st.up.filter(|&u| {
                        self.conns
                            .get(u)
                            .and_then(|c| c.as_ref())
                            .map(|c| {
                                matches!(&c.kind, Kind::UpstreamTcp { owner: Owner::Saved(t), .. } if *t == token)
                            })
                            .unwrap_or(false)
                    });
                    let udp = st.udp.filter(|&u| {
                        self.conns
                            .get(u)
                            .and_then(|c| c.as_ref())
                            .map(|c| matches!(&c.kind, Kind::UpstreamUdp { owner, .. } if *owner == usize::MAX))
                            .unwrap_or(false)
                    });
                    if up.is_none() && udp.is_none() {
                        continue; // died while parked; client re-CONNECTs
                    }
                    live.push((sid, SavedStream { up, udp, ..st }));
                }
                {
                    let Some(conn) = self.conns[idx].as_mut() else { return };
                    if let Kind::ClientHydra(hs) = &mut conn.kind {
                        hs.token = token;
                        for (sid, st) in &live {
                            hs.streams.insert(
                                *sid,
                                HydraStream {
                                    proto: st.proto,
                                    prio: st.prio,
                                    up: st.up,
                                    udp: st.udp,
                                    tx_credits: st.tx_credits,
                                    rx_unacked: 0,
                                    lane_bytes: 0,
                                    host: st.host.clone(),
                                    port: st.port,
                                    pending: Vec::new(),
                                },
                            );
                        }
                    }
                }
                // wake parked upstreams
                for (sid, st) in &live {
                    if let Some(u) = st.up {
                        if let Some(c) = self.conns.get_mut(u).and_then(|c| c.as_mut()) {
                            if let Kind::UpstreamTcp { owner, .. } = &mut c.kind {
                                *owner = Owner::Live(idx);
                            }
                            c.last = Instant::now();
                        }
                        self.set_interest(u, EPOLLIN);
                        // drain whatever accumulated while parked
                        self.hydra_pump_upstream(idx, u, *sid);
                        if self.conns.get(u).and_then(|c| c.as_ref()).is_none() {
                            continue; // upstream died on resume
                        }
                    }
                    if let Some(ug) = st.udp {
                        if let Some(c) = self.conns.get_mut(ug).and_then(|c| c.as_mut()) {
                            if let Kind::UpstreamUdp { owner, .. } = &mut c.kind {
                                *owner = idx;
                            }
                            c.last = Instant::now();
                        }
                        self.set_interest(ug, EPOLLIN);
                    }
                }
                self.stats.hydra_resumed += 1;
                // build RESUMED payload
                let mut pl = Vec::with_capacity(live.len() * 32);
                pl.extend_from_slice(&(live.len() as u16).to_le_bytes());
                for (sid, st) in &live {
                    pl.extend_from_slice(&sid.to_le_bytes());
                    pl.push(st.proto);
                    pl.push(st.prio);
                    pl.extend_from_slice(&st.port.to_le_bytes());
                    let hb = st.host.as_bytes();
                    pl.extend_from_slice(&(hb.len() as u16).to_le_bytes());
                    pl.extend_from_slice(hb);
                    pl.extend_from_slice(&st.tx_credits.to_le_bytes());
                }
                send_hydra(self, idx, H_RESUMED, 0, &pl);
                self.pump_lanes(idx);
            }
            None => {
                // unknown/expired token
                send_hydra(self, idx, H_DISCONNECT, 0, &[0x05]);
            }
        }
    }

    /// Move upstream TCP bytes into the priority lane queue. Credits are
    /// spent when bytes are SENT (pump_lanes), not when they are queued —
    /// the lanes are a bounded staging buffer, so a closed client window
    /// back-pressures the upstream via the lane cap instead of deadlocking.
    fn hydra_pump_upstream(&mut self, owner: usize, u: usize, sid: u32) {
        loop {
            let rb_len = self.conns.get(u).and_then(|c| c.as_ref()).map(|c| c.rb.len()).unwrap_or(0);
            if rb_len == 0 {
                return;
            }
            // lane-cap backpressure (per stream)
            let prio = {
                let Some(cl) = self.conns.get(owner).and_then(|c| c.as_ref()) else { return };
                match &cl.kind {
                    Kind::ClientHydra(hs) => match hs.streams.get(&sid) {
                        Some(st) => {
                            let q = st.lane_bytes as usize;
                            if q > MAX_LANE_BYTES {
                                // lane cap: park the upstream until ACKs drain the lanes
                                self.pause_reads(u);
                                return;
                            }
                            st.prio
                        }
                        None => return, // stream gone: bytes dropped on sweep
                    },
                    _ => return,
                }
            };
            let data: Vec<u8> = {
                let Some(up) = self.conns.get_mut(u).and_then(|c| c.as_mut()) else { return };
                if rb_len == up.rb.len() {
                    // whole-buffer handoff: the lane item OWNS the read buffer
                    // (no byte copy on the fast path)
                    std::mem::take(&mut up.rb)
                } else {
                    up.rb.drain(..rb_len).collect()
                }
            };
            {
                let Some(cl) = self.conns.get_mut(owner).and_then(|c| c.as_mut()) else { return };
                if let Kind::ClientHydra(hs) = &mut cl.kind {
                    let dlen = data.len() as u32;
                    hs.lanes[prio as usize].push_back(LaneItem { sid, data, prio });
                    if let Some(st) = hs.streams.get_mut(&sid) {
                        st.lane_bytes = st.lane_bytes.saturating_add(dlen);
                    }
                }
            }
        }
    }

    /// Lane bytes queued for a stream (0 if gone). O(1): the counter lives
    /// on the stream (incremented on enqueue, decremented as pump_lanes
    /// sends) instead of rescanning the lane queues on every chunk.
    fn lane_bytes(&self, owner: usize, sid: u32) -> usize {
        let Some(cl) = self.conns.get(owner).and_then(|c| c.as_ref()) else { return 0 };
        match &cl.kind {
            Kind::ClientHydra(hs) => hs.streams.get(&sid).map(|st| st.lane_bytes as usize).unwrap_or(0),
            _ => 0,
        }
    }

    /// Resume an upstream paused by the lane cap once the lanes drained.
    fn maybe_resume_upstream(&mut self, owner: usize, u: usize, sid: u32) {
        if self.lane_bytes(owner, sid) < MAX_LANE_BYTES {
            self.resume_reads(u);
            self.hydra_pump_upstream(owner, u, sid);
        }
    }

    /// Drain lane queues into ONE batched WS binary message, strict lane
    /// priority with a per-lane budget so lower lanes never fully starve.
    pub fn pump_lanes(&mut self, idx: usize) {
        // the batch IS the outgoing WS message: a 10-byte placeholder header
        // is written first and patched in place, so frames go lane -> socket
        // buffer with a single userspace copy and no intermediate batch Vec
        let start = self.begin_ws_binary(idx);
        let mut total = 0usize;
        let mut items = 0usize;
        for lane in 0..PRIO_LANES {
            let mut lane_items = 0;
            while lane_items < LANE_BUDGET_ITEMS && total < MAX_BATCH && items < MAX_BATCH_ITEMS {
                // peek the head item
                let head = {
                    let Some(conn) = self.conns.get(idx).and_then(|c| c.as_ref()) else { return };
                    match &conn.kind {
                        Kind::ClientHydra(hs) => hs.lanes[lane].front().map(|it| (it.sid, it.data.len())),
                        _ => None,
                    }
                };
                let Some((sid, dlen)) = head else { break };
                let credits = {
                    let Some(conn) = self.conns.get(idx).and_then(|c| c.as_ref()) else { return };
                    match &conn.kind {
                        Kind::ClientHydra(hs) => hs.streams.get(&sid).map(|s| s.tx_credits).unwrap_or(0),
                        _ => 0,
                    }
                };
                if credits == 0 {
                    break; // head-of-line: wait for the client's ACK
                }
                let allowed = (dlen as u32).min(credits) as usize;
                // take the bytes out of the queue item (whole-item handoff is
                // zero copy; partial drains only happen under flow control)
                let data: Vec<u8> = {
                    let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) else { return };
                    match &mut conn.kind {
                        Kind::ClientHydra(hs) => {
                            let it = hs.lanes[lane].front_mut().expect("front");
                            if it.data.len() == allowed {
                                hs.lanes[lane].pop_front().expect("front").data
                            } else {
                                it.data.drain(..allowed).collect()
                            }
                        }
                        _ => return,
                    }
                };
                {
                    let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) else { return };
                    if let Kind::ClientHydra(hs) = &mut conn.kind {
                        if let Some(st) = hs.streams.get_mut(&sid) {
                            // credits are spent as bytes LEAVE toward the client
                            st.tx_credits -= allowed as u32;
                            st.lane_bytes = st.lane_bytes.saturating_sub(allowed as u32);
                        }
                    }
                }
                // append [0x02][sid][len][bytes] straight into the write buffer
                let mut head = [0u8; 9];
                head[0] = H_DATA;
                head[1..5].copy_from_slice(&sid.to_le_bytes());
                head[5..9].copy_from_slice(&(allowed as u32).to_le_bytes());
                self.queue_write(idx, &head);
                self.queue_write(idx, &data);
                total += allowed;
                items += 1;
                lane_items += 1;
            }
            if total >= MAX_BATCH || items >= MAX_BATCH_ITEMS {
                break;
            }
        }
        if total == 0 {
            // nothing appended: roll the placeholder header back
            if let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) {
                conn.wb.truncate(start);
            }
            return;
        }
        self.finish_ws_binary(idx, start);
        self.try_flush(idx);
    }

    // -----------------------------------------------------------------------
    // WISP v1
    // -----------------------------------------------------------------------

    fn handle_wisp_frame(&mut self, idx: usize, payload: &[u8]) {
        let ftype = payload[0];
        let sid = le32(&payload[1..5]);
        match ftype {
            0x01 => {
                // CONNECT: [streamType u8][port u16][host]
                if payload.len() < 8 {
                    return;
                }
                let stream_type = payload[5];
                let port = le16(&payload[6..8]);
                let host = String::from_utf8_lossy(&payload[8..]).into_owned();
                if !valid_host(&host) || self.streams_full(idx) {
                    send_wisp(self, idx, 0x04, sid, &[0x03]);
                    return;
                }
                let gen = self.conns[idx].as_ref().map(|c| c.gen).unwrap_or(0);
                if stream_type == 0x02 {
                    // UDP stream
                    let st = WispStream { up: None, udp: None, udp_ready: false, paused: false, pending_continue: false, pending: Vec::new() };
                    {
                        let Some(conn) = self.conns[idx].as_mut() else { return };
                        if let Kind::ClientWisp(ws) = &mut conn.kind {
                            ws.streams.insert(sid, st);
                        } else {
                            return;
                        }
                    }
                    self.stats.wisp_streams += 1;
                    self.submit_job(Purpose::WispUdpResolve { owner: idx, gen, sid, host, port });
                    return;
                }
                if stream_type != 0x01 {
                    send_wisp(self, idx, 0x04, sid, &[0x03]);
                    return;
                }
                let st = WispStream { up: None, udp: None, udp_ready: false, paused: false, pending_continue: false, pending: Vec::new() };
                {
                    let Some(conn) = self.conns[idx].as_mut() else { return };
                    if let Kind::ClientWisp(ws) = &mut conn.kind {
                        ws.streams.insert(sid, st);
                    } else {
                        return;
                    }
                }
                self.stats.wisp_streams += 1;
                self.submit_job(Purpose::WispTcp { owner: idx, gen, sid, host, port });
            }
            0x02 => {
                // DATA
                let data = &payload[5..];
                self.stats.bytes_in += data.len() as u64;
                let (up, udp) = {
                    let Some(conn) = self.conns[idx].as_ref() else { return };
                    match &conn.kind {
                        Kind::ClientWisp(ws) => ws.streams.get(&sid).map(|s| (s.up, s.udp)),
                        _ => None,
                    }
                }
                .unwrap_or((None, None));
                if let Some(u) = up {
                    {
                        let Some(conn) = self.conns[idx].as_mut() else { return };
                        if let Kind::ClientWisp(ws) = &mut conn.kind {
                            if let Some(s) = ws.streams.get_mut(&sid) {
                                s.pending_continue = true;
                            }
                        }
                    }
                    self.queue_write(u, data);
                    self.try_flush(u); // CONTINUE sent on flush Done
                } else if up.is_none() && udp.is_none() {
                    // still connecting: buffer until the upstream exists
                    let Some(conn) = self.conns.get_mut(idx).and_then(|c| c.as_mut()) else { return };
                    if let Kind::ClientWisp(ws) = &mut conn.kind {
                        if let Some(st) = ws.streams.get_mut(&sid) {
                            if st.pending.len() + data.len() <= 256 * 1024 {
                                st.pending.extend_from_slice(data);
                            }
                        }
                    }
                } else if let Some(u) = udp {
                    if data.len() >= 6 {
                        let ip = le32(&data);
                        let port = le16(&data[4..6]);
                        let dst = if ip == 0 {
                            self.conns[u]
                                .as_ref()
                                .and_then(|c| match &c.kind { Kind::UpstreamUdp { target, .. } => *target, _ => None })
                        } else {
                            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip.to_be_bytes())), port))
                        };
                        if let Some(addr) = dst {
                            if !(DENY_PRIVATE.load(Ordering::Relaxed) && dst_denied(&addr)) {
                                self.send_udp(u, &data[6..], addr);
                            }
                        }
                    }
                }
            }
            0x04 => {
                // CLOSE
                let ups: Vec<usize> = {
                    let Some(conn) = self.conns[idx].as_mut() else { return };
                    match &mut conn.kind {
                        Kind::ClientWisp(ws) => match ws.streams.remove(&sid) {
                            Some(st) => st.up.into_iter().chain(st.udp).collect(),
                            None => Vec::new(),
                        },
                        _ => Vec::new(),
                    }
                };
                for u in ups {
                    self.drop_conn(u);
                }
            }
            _ => {}
        }
    }

    // -----------------------------------------------------------------------
    // upstream handlers
    // -----------------------------------------------------------------------

    pub fn on_upstream_tcp_readable(&mut self, u: usize) {
        let (_n, eof) = self.do_read(u);
        if self.conns.get(u).and_then(|c| c.as_ref()).is_none() {
            return;
        }
        let (owner, sid) = {
            let Some(conn) = self.conns[u].as_ref() else { return };
            match &conn.kind {
                Kind::UpstreamTcp { owner, sid, .. } => (*owner, *sid),
                _ => return,
            }
        };
        if eof {
            if let Some(c) = self.conns.get_mut(u).and_then(|c| c.as_mut()) {
                c.eof_pending = true;
            }
        }
        match owner {
            Owner::Live(o) => {
                let proto_kind = self
                    .conns
                    .get(o)
                    .and_then(|c| c.as_ref())
                    .map(|c| c.tag())
                    .unwrap_or(KindTag::UpstreamTcp);
                match proto_kind {
                    KindTag::ClientHydra => {
                        self.hydra_pump_upstream(o, u, sid);
                        self.pump_lanes(o);
                    }
                    KindTag::ClientWisp => {
                        self.wisp_pump_upstream(o, u, sid);
                    }
                    _ => {}
                }
                // deliver + close when EOF and everything was forwarded
                self.maybe_finish_upstream(o, u, sid);
            }
            Owner::Saved(_) => {
                // parked for migration: drop the data, re-read after MIGRATE
                if let Some(c) = self.conns.get_mut(u).and_then(|c| c.as_mut()) {
                    c.rb.clear();
                    if c.eof_pending {
                        // remote closed while parked: let the grace sweep clean up
                        self.drop_conn(u);
                    }
                }
            }
            Owner::Dead => {
                self.drop_conn(u);
            }
        }
    }

    /// After a pump, close an EOF'd upstream once EVERYTHING is delivered —
    /// including bytes still staged in the priority lanes. Closing earlier
    /// would strand the lane tail when the socket hits EOF under load.
    fn maybe_finish_upstream(&mut self, o: usize, u: usize, sid: u32) {
        let (eof, rb_len) = self
            .conns
            .get(u)
            .and_then(|c| c.as_ref())
            .map(|c| (c.eof_pending, c.rb.len()))
            .unwrap_or((false, 0));
        let lanes = self.lane_bytes(o, sid);
        if eof && rb_len == 0 && lanes == 0 && self.conns.get(u).and_then(|c| c.as_ref()).is_some() {
            self.upstream_eof(o, u, sid);
        }
    }

    fn upstream_eof(&mut self, owner: usize, u: usize, sid: u32) {
        // remove the stream and drop the upstream BEFORE notifying: the send
        // below flushes, and the flush hook (on_flushed -> maybe_finish) must
        // find the stream gone or this recurses forever
        match self.conns.get(owner).and_then(|c| c.as_ref()).map(|c| c.tag()) {
            Some(KindTag::ClientHydra) => {
                if let Some(conn) = self.conns.get_mut(owner).and_then(|c| c.as_mut()) {
                    if let Kind::ClientHydra(hs) = &mut conn.kind {
                        hs.streams.remove(&sid);
                    }
                }
                if let Some(conn) = self.conns.get(owner).and_then(|c| c.as_ref()) {
                    let _ = conn;
                }
                self.drop_conn(u);
                send_hydra(self, owner, H_DISCONNECT, sid, &[0x01]);
            }
            Some(KindTag::ClientWisp) => {
                if let Some(conn) = self.conns.get_mut(owner).and_then(|c| c.as_mut()) {
                    if let Kind::ClientWisp(ws) = &mut conn.kind {
                        ws.streams.remove(&sid);
                    }
                }
                self.drop_conn(u);
                send_wisp(self, owner, 0x04, sid, &[0x01]);
            }
            _ => {
                self.drop_conn(u);
            }
        }
    }

    fn wisp_pump_upstream(&mut self, o: usize, u: usize, sid: u32) {
        loop {
            // backpressure: pause the upstream while the client socket is full
            let client_wb = self.conns.get(o).and_then(|c| c.as_ref()).map(|c| c.wb.len()).unwrap_or(0);
            if client_wb > PAUSE_WB {
                if let Some(c) = self.conns.get_mut(o).and_then(|c| c.as_mut()) {
                    if let Kind::ClientWisp(ws) = &mut c.kind {
                        if let Some(s) = ws.streams.get_mut(&sid) {
                            s.paused = true;
                        }
                    }
                }
                self.pause_reads(u);
                return;
            }
            let rb_len = self.conns.get(u).and_then(|c| c.as_ref()).map(|c| c.rb.len()).unwrap_or(0);
            if rb_len == 0 {
                return;
            }
            let take = rb_len.min(READ_CHUNK);
            let data: Vec<u8> = {
                let Some(up) = self.conns.get_mut(u).and_then(|c| c.as_mut()) else { return };
                if take == up.rb.len() {
                    // whole-buffer handoff (like hydra_pump_upstream)
                    std::mem::take(&mut up.rb)
                } else {
                    up.rb.drain(..take).collect()
                }
            };
            self.stats.bytes_out += data.len() as u64;
            // One copy: WS header + wisp header are written straight into
            // the socket write buffer (the old path copied the payload
            // three times: drain -> wisp msg -> ws frame).
            let start = self.begin_ws_binary(o);
            self.queue_write(o, &[0x02]);
            self.queue_write(o, &sid.to_le_bytes());
            self.queue_write(o, &data);
            self.finish_ws_binary(o, start);
            self.try_flush(o);
        }
    }

    pub fn on_upstream_udp_readable(&mut self, u: usize) {
        let (owner, sid, wisp_style) = {
            let Some(conn) = self.conns[u].as_ref() else { return };
            match &conn.kind {
                Kind::UpstreamUdp { owner, sid, wisp_style, .. } => (*owner, *sid, *wisp_style),
                _ => return,
            }
        };
        let _ = wisp_style;
        // drain all pending datagrams
        loop {
            let mut buf = Vec::with_capacity(2048);
            let from = self.recv_udp(u, &mut buf);
            let Some(addr) = from else { break };
            // wire format (wisp-compatible): ipv4 as u32 little-endian of the
            // network-order value, then port u16 LE, then the datagram
            let mut msg = Vec::with_capacity(6 + buf.len());
            let ip = match addr.ip() {
                IpAddr::V4(v) => u32::from_be_bytes(v.octets()),
                IpAddr::V6(_) => 0u32,
            };
            msg.extend_from_slice(&ip.to_le_bytes());
            msg.extend_from_slice(&addr.port().to_le_bytes());
            msg.extend_from_slice(&buf);
            self.stats.bytes_out += msg.len() as u64;
            match self.conns.get(owner).and_then(|c| c.as_ref()).map(|c| c.tag()) {
                Some(KindTag::ClientHydra) => {
                    let prio = {
                        let Some(conn) = self.conns.get(owner).and_then(|c| c.as_ref()) else { break };
                        match &conn.kind {
                            Kind::ClientHydra(hs) => hs.streams.get(&sid).map(|s| s.prio).unwrap_or(1),
                            _ => 1,
                        }
                    };
                    let queued = {
                        let Some(conn) = self.conns.get_mut(owner).and_then(|c| c.as_mut()) else { break };
                        match &mut conn.kind {
                            Kind::ClientHydra(hs) => {
                                if hs.streams.contains_key(&sid) {
                                    let mlen = msg.len() as u32;
                                    hs.lanes[prio as usize].push_back(LaneItem { sid, data: msg, prio });
                                    if let Some(st) = hs.streams.get_mut(&sid) {
                                        st.lane_bytes = st.lane_bytes.saturating_add(mlen);
                                    }
                                    true
                                } else {
                                    false
                                }
                            }
                            _ => false,
                        }
                    };
                    if !queued {
                        break;
                    }
                    self.pump_lanes(owner);
                }
                Some(KindTag::ClientWisp) => {
                    send_wisp(self, owner, 0x02, sid, &msg);
                    self.try_flush(owner);
                }
                _ => {}
            }
        }
    }

    // -----------------------------------------------------------------------
    // proxied WebSocket tunnel: upstream side
    // -----------------------------------------------------------------------

    pub fn on_upstream_tunnel_readable(&mut self, u: usize) {
        let (_n, eof) = self.do_read(u);
        if self.conns.get(u).and_then(|c| c.as_ref()).is_none() {
            return;
        }
        let (owner, handshake_done) = {
            let Some(conn) = self.conns[u].as_ref() else { return };
            match &conn.kind {
                Kind::UpstreamTunnel { owner, handshake_done, .. } => (*owner, *handshake_done),
                _ => return,
            }
        };
        if !handshake_done {
            // parse the 101 response head
            let parsed: Option<(usize, bool, Option<String>)> = {
                let Some(conn) = self.conns.get(u).and_then(|c| c.as_ref()) else { return };
                let rb = &conn.rb;
                match find_sub(rb, b"\r\n\r\n") {
                    Some(end) => {
                        let head = String::from_utf8_lossy(&rb[..end]).into_owned();
                        let status_ok = head
                            .split("\r\n")
                            .next()
                            .map(|l| l.starts_with("HTTP/1.0 101") || l.starts_with("HTTP/1.1 101"))
                            .unwrap_or(false);
                        let mut sub = None;
                        for line in head.split("\r\n").skip(1) {
                            if line.len() > 21 && line[..21].eq_ignore_ascii_case("sec-websocket-protocol:") {
                                sub = Some(line[21..].trim().to_string());
                            }
                        }
                        Some((end + 4, status_ok, sub))
                    }
                    None => None,
                }
            };
            let Some((consumed, ok, subproto)) = parsed else {
                // still waiting for the head
                if eof {
                    self.drop_conn(u); // client gets 502 via drop_conn
                }
                return;
            };
            // consume head bytes
            {
                let Some(conn) = self.conns.get_mut(u).and_then(|c| c.as_mut()) else { return };
                conn.rb.drain(..consumed);
                if let Kind::UpstreamTunnel { handshake_done, .. } = &mut conn.kind {
                    *handshake_done = true;
                }
            }
            if !ok {
                // not a 101: fail with 502 on the client side (if still ClientHttp)
                let client_ok = self
                    .conns
                    .get(owner)
                    .and_then(|c| c.as_ref())
                    .map(|c| matches!(c.kind, Kind::ClientHttp(_)))
                    .unwrap_or(false);
                if client_ok {
                    self.send_http_error(owner, 502, "remote server refused the websocket upgrade");
                    self.drop_conn(owner);
                }
                self.drop_conn(u);
                return;
            }
            // accept the browser side: 101 + subprotocol
            {
                let key = self
                    .conns
                    .get(owner)
                    .and_then(|c| c.as_ref())
                    .and_then(|c| match &c.kind {
                        Kind::ClientHttp(r) => r.header("sec-websocket-key").map(|s| s.to_string()),
                        _ => None,
                    });
                let Some(key) = key else {
                    self.drop_conn(u);
                    self.drop_conn(owner);
                    return;
                };
                let extra = match subproto {
                    Some(p) if !p.is_empty() => format!("Sec-WebSocket-Protocol: {}\r\n", p),
                    _ => String::new(),
                };
                let resp = ws::handshake_response(&key, &extra);
                self.queue_write(owner, &resp);
                // flip the client into tunnel mode, linked to the upstream's gen
                let up_gen = self
                    .conns
                    .get(u)
                    .and_then(|c| c.as_ref())
                    .map(|c| c.gen)
                    .unwrap_or(0);
                if let Some(conn) = self.conns.get_mut(owner).and_then(|c| c.as_mut()) {
                    conn.kind = Kind::ClientTunnel { upstream: Some(u), upstream_gen: up_gen };
                }
            }
            // link upstream -> owner (already linked via ClientTunnel); the
            // Kind's owner field was set at creation
            self.stats.ws_tunnels += 1;
            self.try_flush(owner);
            // any client WS frames that already arrived are in the client rb;
            // parse them now
            self.parse_ws_client(owner, Proto::Tunnel);
            return;
        }
        // piping phase: parse WS frames and forward unmasked to the browser
        loop {
            if let Some(cl) = self.tunnel_peer(u) {
                if let Some(c) = self.conns.get(cl).and_then(|c| c.as_ref()) {
                    if c.wb.len() > PAUSE_WB {
                        self.pause_reads(u);
                        return;
                    }
                }
            }
            let parsed = {
                let Some(conn) = self.conns.get(u).and_then(|c| c.as_ref()) else { return };
                ws::try_parse(&conn.rb)
            };
            let Some((frame, total)) = parsed else { break };
            if total == 0 {
                self.drop_conn(u);
                return;
            }
            {
                let Some(conn) = self.conns.get_mut(u).and_then(|c| c.as_mut()) else { return };
                conn.rb.drain(..total);
                conn.last = Instant::now();
            }
            match frame.opcode {
                OP_PING => {
                    // auto-pong toward the remote server
                    self.send_ws_frame_masked_local(u, OP_PONG, &frame.payload);
                }
                OP_PONG => {}
                OP_CLOSE => {
                    if let Some(cl) = self.tunnel_peer(u) {
                        self.send_ws_frame(cl, OP_CLOSE, &[]);
                        self.drop_conn(cl);
                    }
                    self.drop_conn(u);
                    return;
                }
                op => {
                    if let Some(cl) = self.tunnel_peer(u) {
                        self.stats.bytes_out += frame.payload.len() as u64;
                        self.send_ws_frame(cl, op, &frame.payload);
                        self.try_flush(cl);
                    }
                }
            }
            if self.conns.get(u).and_then(|c| c.as_ref()).is_none() {
                return;
            }
        }
        if eof {
            if let Some(cl) = self.tunnel_peer(u) {
                self.send_ws_frame(cl, OP_CLOSE, &[]);
                self.drop_conn(cl);
            }
            self.drop_conn(u);
        }
    }

    pub fn on_upstream_tunnel_writable(&mut self, u: usize) {
        // TLS handshake first if needed
        let (secure, established) = {
            let Some(conn) = self.conns.get(u).and_then(|c| c.as_ref()) else { return };
            match &conn.kind {
                Kind::UpstreamTunnel { secure, tls_established, .. } => (*secure, *tls_established),
                _ => (false, true),
            }
        };
        if secure && !established {
            let done = {
                let Some(conn) = self.conns.get_mut(u).and_then(|c| c.as_mut()) else { return };
                match &mut conn.sock {
                    Sock::Tls(t) => t.handshake_step().unwrap_or(false),
                    _ => true,
                }
            };
            if done {
                if let Some(conn) = self.conns.get_mut(u).and_then(|c| c.as_mut()) {
                    if let Kind::UpstreamTunnel { tls_established, .. } = &mut conn.kind {
                        *tls_established = true;
                    }
                }
                // the pending handshake request is already in wb
            } else {
                return; // still handshaking (wants more IO)
            }
        }
        self.try_flush(u);
    }

    fn send_ws_frame_masked_local(&mut self, u: usize, opcode: u8, payload: &[u8]) {
        forward_masked(self, u, opcode, payload);
        self.try_flush(u);
    }

    // -----------------------------------------------------------------------
    // flush completion hook: flow control + resumes + recycling
    // -----------------------------------------------------------------------

    pub fn on_flushed(&mut self, idx: usize) {
        let kind_tag = self.conns.get(idx).and_then(|c| c.as_ref()).map(|c| c.tag());
        let Some(tag) = kind_tag else { return };
        match tag {
            KindTag::UpstreamTcp => {
                let (owner, sid) = {
                    let Some(conn) = self.conns.get(idx).and_then(|c| c.as_ref()) else { return };
                    match &conn.kind {
                        Kind::UpstreamTcp { owner, sid, .. } => (*owner, *sid),
                        _ => return,
                    }
                };
                if let Owner::Live(o) = owner {
                    match self.conns.get(o).and_then(|c| c.as_ref()).map(|c| c.tag()) {
                        Some(KindTag::ClientHydra) => {
                            // ACK the client's data so its window refills
                            let pending = {
                                let Some(conn) = self.conns.get(o).and_then(|c| c.as_ref()) else { return };
                                match &conn.kind {
                                    Kind::ClientHydra(hs) => hs.streams.get(&sid).map(|s| s.rx_unacked).unwrap_or(0),
                                    _ => 0,
                                }
                            };
                            if pending > 0 {
                                {
                                    let Some(conn) = self.conns.get_mut(o).and_then(|c| c.as_mut()) else { return };
                                    if let Kind::ClientHydra(hs) = &mut conn.kind {
                                        if let Some(s) = hs.streams.get_mut(&sid) {
                                            s.rx_unacked = 0;
                                        }
                                    }
                                }
                                send_hydra(self, o, H_ACK, sid, &pending.to_le_bytes());
                                self.try_flush(o);
                            }
                        }
                        Some(KindTag::ClientWisp) => {
                            // CONTINUE flow control
                            let pending = {
                                let Some(conn) = self.conns.get(o).and_then(|c| c.as_ref()) else { return };
                                match &conn.kind {
                                    Kind::ClientWisp(ws) => ws.streams.get(&sid).map(|s| s.pending_continue).unwrap_or(false),
                                    _ => false,
                                }
                            };
                            if pending {
                                {
                                    let Some(conn) = self.conns.get_mut(o).and_then(|c| c.as_mut()) else { return };
                                    if let Kind::ClientWisp(ws) = &mut conn.kind {
                                        if let Some(s) = ws.streams.get_mut(&sid) {
                                            s.pending_continue = false;
                                        }
                                    }
                                }
                                send_wisp(self, o, 0x03, sid, &[]);
                                self.try_flush(o);
                            }
                        }
                        _ => {}
                    }
                }
            }
            KindTag::ClientHydra => {
                // the socket drained: try to push more lane data
                self.pump_lanes(idx);
                // resume upstreams paused on our backpressure
                let ups: Vec<(usize, u32)> = {
                    let Some(conn) = self.conns.get(idx).and_then(|c| c.as_ref()) else { return };
                    match &conn.kind {
                        Kind::ClientHydra(hs) => hs
                            .streams
                            .iter()
                            .filter_map(|(sid, s)| s.up.map(|u| (u, *sid)))
                            .collect(),
                        _ => Vec::new(),
                    }
                };
                for (u, sid) in ups {
                    if self.conns.get(idx).and_then(|c| c.as_ref()).is_none() {
                        return;
                    }
                    self.maybe_resume_upstream(idx, u, sid);
                    self.maybe_finish_upstream(idx, u, sid);
                }
            }
            KindTag::ClientWisp => {
                let ups: Vec<usize> = {
                    let Some(conn) = self.conns.get(idx).and_then(|c| c.as_ref()) else { return };
                    match &conn.kind {
                        Kind::ClientWisp(ws) => ws.streams.values().filter_map(|s| s.up).collect(),
                        _ => Vec::new(),
                    }
                };
                for u in ups {
                    self.resume_reads(u);
                }
            }
            KindTag::ClientTunnel | KindTag::UpstreamTunnel => {
                if let Some(peer) = self.tunnel_peer(idx) {
                    self.resume_reads(peer);
                }
            }
            KindTag::ClientHttp => {
                // response finished and socket drained: keep-alive recycle
                self.http_client_flushed(idx);
            }
            KindTag::UpstreamHttp => {
                // request bytes fully sent: switch to reading the response
                let writing = {
                    let Some(conn) = self.conns.get(idx).and_then(|c| c.as_ref()) else { return };
                    match &conn.kind {
                        Kind::UpstreamHttp(st) => matches!(st.phase, HttpUpPhase::WritingRequest),
                        _ => false,
                    }
                };
                if writing {
                    self.http_request_sent(idx);
                    // response bytes may already be waiting in rb
                    self.on_upstream_http_readable(idx);
                }
            }
            _ => {}
        }
    }

    // -----------------------------------------------------------------------
    // worker results
    // -----------------------------------------------------------------------

    pub fn on_worker_connected(&mut self, purpose: Purpose, stream: std::net::TcpStream) {
        match purpose {
            Purpose::HydraTcp { owner, gen, sid, .. } => {
                let client_ok = self
                    .conns
                    .get(owner)
                    .and_then(|c| c.as_ref())
                    .map(|c| c.gen == gen && matches!(c.kind, Kind::ClientHydra(_)))
                    .unwrap_or(false);
                if !client_ok {
                    return; // client gone; stream was dropped with it
                }
                let up_gen = self.next_gen();
                let conn = Conn {
                    sock: Sock::Tcp(stream),
                    kind: Kind::UpstreamTcp { owner: Owner::Live(owner), gen, sid },
                    gen: up_gen,
                    rb: Vec::new(),
                    wb: Vec::new(),
                    woff: 0,
                    last: Instant::now(),
                    registered: EPOLLIN,
                    paused: false,
                    eof_pending: false,
                };
                let u = self.alloc(conn);
                let pending: Vec<u8> = {
                    let Some(c) = self.conns.get_mut(owner).and_then(|c| c.as_mut()) else { return };
                    match &mut c.kind {
                        Kind::ClientHydra(hs) => hs.streams.get_mut(&sid).map(|s| {
                            s.up = Some(u);
                            let p = std::mem::take(&mut s.pending);
                            // account early data so the client gets its ACK back
                            s.rx_unacked = s.rx_unacked.saturating_add(p.len() as u32);
                            p
                        }).unwrap_or_default(),
                        _ => Vec::new(),
                    }
                };
                if !pending.is_empty() {
                    self.queue_write(u, &pending);
                    self.try_flush(u);
                }
                send_hydra(self, owner, H_READY, sid, &[]);
            }
            Purpose::WispTcp { owner, gen, sid, .. } => {
                let client_ok = self
                    .conns
                    .get(owner)
                    .and_then(|c| c.as_ref())
                    .map(|c| c.gen == gen && matches!(c.kind, Kind::ClientWisp(_)))
                    .unwrap_or(false);
                if !client_ok {
                    return;
                }
                let up_gen = self.next_gen();
                let conn = Conn {
                    sock: Sock::Tcp(stream),
                    kind: Kind::UpstreamTcp { owner: Owner::Live(owner), gen, sid },
                    gen: up_gen,
                    rb: Vec::new(),
                    wb: Vec::new(),
                    woff: 0,
                    last: Instant::now(),
                    registered: EPOLLIN,
                    paused: false,
                    eof_pending: false,
                };
                let u = self.alloc(conn);
                let pending: Vec<u8> = {
                    let Some(c) = self.conns.get_mut(owner).and_then(|c| c.as_mut()) else { return };
                    match &mut c.kind {
                        Kind::ClientWisp(ws) => ws.streams.get_mut(&sid).map(|s| {
                            s.up = Some(u);
                            let p = std::mem::take(&mut s.pending);
                            // early data still deserves a CONTINUE once written
                            if !p.is_empty() {
                                s.pending_continue = true;
                            }
                            p
                        }).unwrap_or_default(),
                        _ => Vec::new(),
                    }
                };
                if !pending.is_empty() {
                    self.queue_write(u, &pending);
                    self.try_flush(u);
                }
            }
            Purpose::HttpFetch { owner, gen, sid, host, .. } => {
                let state = self.pending_fetch.remove(&(owner, gen));
                let Some(mut state) = state else { return };
                let client_ok = self
                    .conns
                    .get(owner)
                    .and_then(|c| c.as_ref())
                    .map(|c| c.gen == gen && matches!(c.kind, Kind::ClientHttp(_)))
                    .unwrap_or(false);
                if !client_ok {
                    return;
                }
                let up_gen = self.next_gen();
                let (sock, phase) = if state.secure {
                    match self.tls.as_ref().map(|api| api.wrap(stream, &host)) {
                        Some(Ok(tls)) => (Sock::Tls(tls), HttpUpPhase::TlsHandshake),
                        Some(Err(_)) => {
                            self.send_http_error(owner, 502, "TLS setup failed");
                            return;
                        }
                        None => {
                            self.send_http_error(owner, 502, "https upstream needs libssl (not found on this system)");
                            return;
                        }
                    }
                } else {
                    (Sock::Tcp(stream), HttpUpPhase::WritingRequest)
                };
                if state.secure {
                    state.phase = HttpUpPhase::TlsHandshake;
                }
                let conn = Conn {
                    sock,
                    kind: Kind::UpstreamHttp(state),
                    gen: up_gen,
                    rb: Vec::new(),
                    wb: Vec::new(),
                    woff: 0,
                    last: Instant::now(),
                    registered: EPOLLIN | EPOLLOUT,
                    paused: false,
                    eof_pending: false,
                };
                let u = self.alloc(conn);
                let _ = phase;
                // link the client request
                if let Some(c) = self.conns.get_mut(owner).and_then(|c| c.as_mut()) {
                    if let Kind::ClientHttp(req) = &mut c.kind {
                        req.upstream = Some(u);
                        req.upstream_gen = up_gen;
                    }
                }
                self.on_upstream_http_writable(u);
            }
            Purpose::TunnelConnect { owner, gen, host, .. } => {
                let pending = self.pending_tunnel.remove(&(owner, gen));
                let Some(pending) = pending else { return };
                let client_ok = self
                    .conns
                    .get(owner)
                    .and_then(|c| c.as_ref())
                    .map(|c| c.gen == gen && matches!(c.kind, Kind::ClientHttp(_)))
                    .unwrap_or(false);
                if !client_ok {
                    return;
                }
                let up_gen = self.next_gen();
                let (sock, established) = if pending.secure {
                    match self.tls.as_ref().map(|api| api.wrap(stream, &host)) {
                        Some(Ok(tls)) => (Sock::Tls(tls), false),
                        Some(Err(_)) | None => {
                            self.send_http_error(owner, 502, "TLS setup failed or libssl missing");
                            self.drop_conn(owner);
                            return;
                        }
                    }
                } else {
                    (Sock::Tcp(stream), true)
                };
                let conn = Conn {
                    sock,
                    kind: Kind::UpstreamTunnel {
                        owner,
                        gen: up_gen,
                        head: Vec::new(),
                        handshake_done: false,
                        secure: pending.secure,
                        tls_established: established,
                    },
                    gen: up_gen,
                    rb: Vec::new(),
                    wb: pending.req,
                    woff: 0,
                    last: Instant::now(),
                    registered: EPOLLIN | EPOLLOUT,
                    paused: false,
                    eof_pending: false,
                };
                let u = self.alloc(conn);
                if let Some(c) = self.conns.get_mut(owner).and_then(|c| c.as_mut()) {
                    if let Kind::ClientHttp(req) = &mut c.kind {
                        req.upstream = Some(u);
                        req.upstream_gen = up_gen;
                    }
                }
                self.on_upstream_tunnel_writable(u);
            }
            other => {
                // unreachable (resolve-only purposes report Resolved)
                let _ = other;
            }
        }
    }

    pub fn on_worker_resolved(&mut self, purpose: Purpose, addr: SocketAddr) {
        match purpose {
            Purpose::HydraUdpResolve { owner, gen, sid, .. } => {
                let client_ok = self
                    .conns
                    .get(owner)
                    .and_then(|c| c.as_ref())
                    .map(|c| c.gen == gen && matches!(c.kind, Kind::ClientHydra(_)))
                    .unwrap_or(false);
                if !client_ok {
                    return;
                }
                let sock = match std::net::UdpSocket::bind("0.0.0.0:0") {
                    Ok(s) => s,
                    Err(_) => {
                        send_hydra(self, owner, H_DISCONNECT, sid, &[0x04]);
                        return;
                    }
                };
                let _ = sock.set_nonblocking(true);
                let up_gen = self.next_gen();
                let conn = Conn {
                    sock: Sock::Udp(sock),
                    kind: Kind::UpstreamUdp { owner, gen, sid, target: Some(addr), wisp_style: false },
                    gen: up_gen,
                    rb: Vec::new(),
                    wb: Vec::new(),
                    woff: 0,
                    last: Instant::now(),
                    registered: EPOLLIN,
                    paused: false,
                    eof_pending: false,
                };
                let u = self.alloc(conn);
                if let Some(c) = self.conns.get_mut(owner).and_then(|c| c.as_mut()) {
                    if let Kind::ClientHydra(hs) = &mut c.kind {
                        if let Some(s) = hs.streams.get_mut(&sid) {
                            s.udp = Some(u);
                        }
                    }
                }
                send_hydra(self, owner, H_READY, sid, &[]);
            }
            Purpose::WispUdpResolve { owner, gen, sid, .. } => {
                let client_ok = self
                    .conns
                    .get(owner)
                    .and_then(|c| c.as_ref())
                    .map(|c| c.gen == gen && matches!(c.kind, Kind::ClientWisp(_)))
                    .unwrap_or(false);
                if !client_ok {
                    return;
                }
                let sock = match std::net::UdpSocket::bind("0.0.0.0:0") {
                    Ok(s) => s,
                    Err(_) => {
                        send_wisp(self, owner, 0x04, sid, &[0x04]);
                        return;
                    }
                };
                let _ = sock.set_nonblocking(true);
                let up_gen = self.next_gen();
                let conn = Conn {
                    sock: Sock::Udp(sock),
                    kind: Kind::UpstreamUdp { owner, gen, sid, target: Some(addr), wisp_style: true },
                    gen: up_gen,
                    rb: Vec::new(),
                    wb: Vec::new(),
                    woff: 0,
                    last: Instant::now(),
                    registered: EPOLLIN,
                    paused: false,
                    eof_pending: false,
                };
                let u = self.alloc(conn);
                if let Some(c) = self.conns.get_mut(owner).and_then(|c| c.as_mut()) {
                    if let Kind::ClientWisp(ws) = &mut c.kind {
                        if let Some(s) = ws.streams.get_mut(&sid) {
                            s.udp = Some(u);
                        }
                    }
                }
            }
            other => {
                let _ = other;
            }
        }
    }

    pub fn on_worker_failed(&mut self, purpose: Purpose, reason: u8) {
        let owner_and_sid = match &purpose {
            Purpose::HydraTcp { owner, gen, sid, .. } => Some((*owner, *gen, *sid, Proto::Hydra)),
            Purpose::WispTcp { owner, gen, sid, .. } => Some((*owner, *gen, *sid, Proto::Wisp)),
            Purpose::HydraUdpResolve { owner, gen, sid, .. } => Some((*owner, *gen, *sid, Proto::Hydra)),
            Purpose::WispUdpResolve { owner, gen, sid, .. } => Some((*owner, *gen, *sid, Proto::Wisp)),
            Purpose::HttpFetch { owner, gen, .. } => {
                self.pending_fetch.remove(&(*owner, *gen));
                let client_ok = self
                    .conns
                    .get(*owner)
                    .and_then(|c| c.as_ref())
                    .map(|c| c.gen == *gen && matches!(c.kind, Kind::ClientHttp(_)))
                    .unwrap_or(false);
                if client_ok {
                    self.send_http_error(*owner, 502, &format!("connect failed (reason {})", reason));
                }
                return;
            }
            Purpose::TunnelConnect { owner, gen, .. } => {
                self.pending_tunnel.remove(&(*owner, *gen));
                let client_ok = self
                    .conns
                    .get(*owner)
                    .and_then(|c| c.as_ref())
                    .map(|c| c.gen == *gen && matches!(c.kind, Kind::ClientHttp(_)))
                    .unwrap_or(false);
                if client_ok {
                    self.send_http_error(*owner, 502, &format!("tunnel connect failed (reason {})", reason));
                    self.drop_conn(*owner);
                }
                return;
            }
        };
        if let Some((owner, gen, sid, proto)) = owner_and_sid {
            let client_ok = self
                .conns
                .get(owner)
                .and_then(|c| c.as_ref())
                .map(|c| {
                    c.gen == gen
                        && matches!(
                            (proto, &c.kind),
                            (Proto::Hydra, Kind::ClientHydra(_)) | (Proto::Wisp, Kind::ClientWisp(_))
                        )
                })
                .unwrap_or(false);
            if !client_ok {
                return;
            }
            match proto {
                Proto::Hydra => {
                    send_hydra(self, owner, H_DISCONNECT, sid, &[0x04]);
                    if let Some(c) = self.conns.get_mut(owner).and_then(|c| c.as_mut()) {
                        if let Kind::ClientHydra(hs) = &mut c.kind {
                            hs.streams.remove(&sid);
                        }
                    }
                }
                Proto::Wisp => {
                    send_wisp(self, owner, 0x04, sid, &[0x04]);
                    if let Some(c) = self.conns.get_mut(owner).and_then(|c| c.as_mut()) {
                        if let Kind::ClientWisp(ws) = &mut c.kind {
                            ws.streams.remove(&sid);
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
/// protocol selector shared with the http layer
pub enum Proto {
    Hydra,
    Wisp,
    Tunnel,
}

fn find_sub(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}
