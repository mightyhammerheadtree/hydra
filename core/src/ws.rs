//! RFC 6455 WebSocket codec, hand-rolled. Server role: unmask incoming
//! frames, write unmasked outgoing frames. Incremental parser driven from
//! a connection's read buffer; no allocations beyond the payload itself.

pub const OP_CONT: u8 = 0x0;
pub const OP_TEXT: u8 = 0x1;
pub const OP_BINARY: u8 = 0x2;
pub const OP_CLOSE: u8 = 0x8;
pub const OP_PING: u8 = 0x9;
pub const OP_PONG: u8 = 0xA;

pub const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B42";

/// Hard cap on one WebSocket frame payload (and on a reassembled fragmented
/// message). Without a bound a client could claim a gigantic frame and make
/// the reactor buffer it unboundedly; 16 MiB is far above anything the
/// Hydra/WISP clients legitimately send in one message (they batch/data-
/// frame far below this) and keeps a single conn's memory bounded.
pub const MAX_PAYLOAD: u64 = 16 << 20;

#[derive(Debug, PartialEq)]
pub struct Frame {
    pub fin: bool,
    pub opcode: u8,
    pub payload: Vec<u8>,
}

/// How many bytes of `buf` are needed to complete the next frame header+body.
/// Returns None when more data is required.
pub fn try_parse(buf: &[u8]) -> Option<(Frame, usize)> {
    if buf.len() < 2 {
        return None;
    }
    let b0 = buf[0];
    let b1 = buf[1];
    let fin = (b0 & 0x80) != 0;
    let opcode = b0 & 0x0f;
    let masked = (b1 & 0x80) != 0;
    let mut len = (b1 & 0x7f) as u64;
    let mut off = 2usize;
    if len == 126 {
        if buf.len() < 4 {
            return None;
        }
        len = u16::from_be_bytes([buf[2], buf[3]]) as u64;
        off = 4;
    } else if len == 127 {
        if buf.len() < 10 {
            return None;
        }
        let mut b = [0u8; 8];
        b.copy_from_slice(&buf[2..10]);
        len = u64::from_be_bytes(b);
        off = 10;
    }
    if len > MAX_PAYLOAD {
        return Some((Frame { fin, opcode, payload: Vec::new() }, 0)); // caller closes
    }
    let mask_len = if masked { 4 } else { 0 };
    let total = off + mask_len + len as usize;
    if buf.len() < total {
        return None;
    }
    let mut payload = Vec::with_capacity(len as usize);
    payload.extend_from_slice(&buf[off + mask_len..total]);
    if masked {
        let mask = [buf[off], buf[off + 1], buf[off + 2], buf[off + 3]];
        unmask(&mut payload, &mask);
    }
    Some((Frame { fin, opcode, payload }, total))
}

/// XOR-unmask in place, 8 bytes at a time.
pub fn unmask(p: &mut [u8], mask: &[u8; 4]) {
    if p.len() < 16 {
        for (i, b) in p.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
        return;
    }
    let m = u32::from_le_bytes([mask[0], mask[1], mask[2], mask[3]]);
    let mp = m.to_le_bytes();
    let mut key64 = [0u8; 8];
    key64[..4].copy_from_slice(&mp);
    key64[4..].copy_from_slice(&mp);
    let key = u64::from_le_bytes(key64);
    let chunks = p.chunks_exact_mut(8);
    for c in chunks {
        let v = u64::from_le_bytes(c.try_into().unwrap());
        let x = (v ^ key).to_le_bytes();
        c.copy_from_slice(&x);
    }
    let rem_start = p.len() & !7;
    for (i, b) in p[rem_start..].iter_mut().enumerate() {
        *b ^= mask[i & 3];
    }
}

/// Append a complete server->client (unmasked) frame for `opcode`+`payload`
/// to `out`.
pub fn push_frame(out: &mut Vec<u8>, opcode: u8, payload: &[u8]) {
    let len = payload.len();
    out.push(0x80 | (opcode & 0x0f));
    if len < 126 {
        out.push(len as u8);
    } else if len < 65536 {
        out.push(126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
}

/// Append a *masked* client->server frame (used for proxied websockets where
/// we are the client of the remote server).
pub fn push_frame_masked(out: &mut Vec<u8>, opcode: u8, payload: &[u8], mask: [u8; 4]) {
    let len = payload.len();
    out.push(0x80 | (opcode & 0x0f));
    if len < 126 {
        out.push(0x80 | len as u8);
    } else if len < 65536 {
        out.push(0x80 | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(&mask);
    let mut m = payload.to_vec();
    unmask(&mut m, &mask);
    out.extend_from_slice(&m);
}

/// Build the 101 handshake response for a request's Sec-WebSocket-Key.
pub fn handshake_response(key: &str, extra_headers: &str) -> Vec<u8> {
    let mut h = crate::sha1::Sha1::new();
    h.update(key.as_bytes());
    h.update(GUID.as_bytes());
    let accept = crate::base64::b64_encode(&h.finish());
    let mut out = Vec::with_capacity(160 + extra_headers.len());
    out.extend_from_slice(
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n",
    );
    out.extend_from_slice(b"Sec-WebSocket-Accept: ");
    out.extend_from_slice(accept.as_bytes());
    out.extend_from_slice(b"\r\n");
    if !extra_headers.is_empty() {
        out.extend_from_slice(extra_headers.as_bytes());
        if !extra_headers.ends_with("\r\n") {
            out.extend_from_slice(b"\r\n");
        }
    }
    out.extend_from_slice(b"\r\n");
    out
}
