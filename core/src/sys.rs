//! Minimal libc FFI surface for the hand-rolled epoll reactor.
//! No crates: we declare the handful of C symbols we need and link against
//! the libc that is already linked into every Rust binary.

use std::ffi::{c_char, c_void};
use std::io;

pub type Fd = i32;

// epoll ctl operations
pub const EPOLL_CTL_ADD: i32 = 1;
pub const EPOLL_CTL_DEL: i32 = 2;
pub const EPOLL_CTL_MOD: i32 = 3;

// event flags (bitmask)
pub const EPOLLIN: u32 = 0x001;
pub const EPOLLOUT: u32 = 0x004;
pub const EPOLLERR: u32 = 0x008;
pub const EPOLLHUP: u32 = 0x010;
pub const EPOLLRDHUP: u32 = 0x2000;

// epoll_create1 flags
pub const EPOLL_CLOEXEC: i32 = 0x80000;

// fcntl
const F_GETFL: i32 = 3;
const F_SETFL: i32 = 4;
const O_NONBLOCK: i32 = 0o4000;

// signals
const SIGPIPE: i32 = 13;
const SIG_IGN: usize = 1;

/// Byte-exact mirror of the kernel's epoll_event, which is __attribute__
/// ((packed)) on x86-64: u32 events, then u64 data at offset 4 (12 bytes
/// total). Splitting the u64 into halves keeps normal alignment rules.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EpollEvent {
    pub events: u32,
    pub data_lo: u32, // low 32 bits of the 64-bit data word (little-endian)
    pub data_hi: u32,
}

impl EpollEvent {
    pub fn new(events: u32, tag: u64) -> EpollEvent {
        EpollEvent {
            events,
            data_lo: tag as u32,
            data_hi: (tag >> 32) as u32,
        }
    }
    pub fn tag(&self) -> u64 {
        ((self.data_hi as u64) << 32) | self.data_lo as u64
    }
}

extern "C" {
    fn epoll_create1(flags: i32) -> i32;
    fn epoll_ctl(epfd: i32, op: i32, fd: i32, event: *mut EpollEvent) -> i32;
    fn epoll_wait(epfd: i32, events: *mut EpollEvent, maxevents: i32, timeout: i32) -> i32;
    fn fcntl(fd: i32, cmd: i32, arg: i64) -> i32;
    fn signal(signum: i32, handler: usize) -> usize;
    fn read(fd: i32, buf: *mut u8, count: usize) -> isize;
    fn write(fd: i32, buf: *const u8, count: usize) -> isize;
    fn close(fd: i32) -> i32;
}

// RTLD_NOW for dlopen
pub const RTLD_NOW: i32 = 2;

pub fn ignore_sigpipe() {
    unsafe { signal(SIGPIPE, SIG_IGN); }
}

pub fn epoll_new() -> io::Result<Fd> {
    let fd = unsafe { epoll_create1(EPOLL_CLOEXEC) };
    if fd < 0 { Err(io::Error::last_os_error()) } else { Ok(fd) }
}

/// Register interest. `events` is the EPOLL* bitmask; `tag` is the reactor
/// slot key stored in the event data (0 = never used; we store idx+1).
pub fn epoll_add(epfd: Fd, fd: Fd, events: u32, tag: u64) -> io::Result<()> {
    // events == 0 means "watch nothing" (fully parked): must not OR in
    // EPOLLRDHUP or a half-closed peer would busy-loop the reactor.
    let mut ev = EpollEvent::new(if events == 0 { 0 } else { events | EPOLLRDHUP }, tag);
    let r = unsafe { epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &mut ev) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

pub fn epoll_mod(epfd: Fd, fd: Fd, events: u32, tag: u64) -> io::Result<()> {
    let mut ev = EpollEvent::new(if events == 0 { 0 } else { events | EPOLLRDHUP }, tag);
    let r = unsafe { epoll_ctl(epfd, EPOLL_CTL_MOD, fd, &mut ev) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

pub fn epoll_del(epfd: Fd, fd: Fd) {
    let mut ev = EpollEvent::new(0, 0);
    unsafe { epoll_ctl(epfd, EPOLL_CTL_DEL, fd, &mut ev) };
}

/// Returns how many events were filled. Blocks at most `timeout_ms`.
pub fn epoll_poll(epfd: Fd, out: &mut [EpollEvent], timeout_ms: i32) -> io::Result<usize> {
    let n = unsafe {
        epoll_wait(epfd, out.as_mut_ptr(), out.len() as i32, timeout_ms)
    };
    if n < 0 {
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::Interrupted { Ok(0) } else { Err(e) }
    } else {
        Ok(n as usize)
    }
}

pub fn set_nonblocking(fd: Fd) -> io::Result<()> {
    let r = unsafe { fcntl(fd, F_GETFL, 0) };
    if r < 0 { return Err(io::Error::last_os_error()); }
    let r = unsafe { fcntl(fd, F_SETFL, (r as i64) | (O_NONBLOCK as i64)) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

// setsockopt level/options
const SOL_SOCKET: i32 = 1;
const SO_RCVBUF: i32 = 8;
const SO_SNDBUF: i32 = 7;

extern "C" {
    fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const i32, optlen: u32) -> i32;
}

/// Enlarge the kernel socket buffers on a fresh fd (256 KiB).
pub fn set_sock_bufs(fd: Fd) -> io::Result<()> {
    let sz: i32 = 256 * 1024;
    let r = unsafe { setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, 4) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    let r = unsafe { setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, 4) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// Blocking pipe read used by the cross-thread wake channel.
pub fn pipe_read(fd: Fd, buf: &mut [u8]) -> isize {
    unsafe { read(fd, buf.as_mut_ptr(), buf.len()) }
}

/// Blocking pipe write used by the cross-thread wake channel.
pub fn pipe_write(fd: Fd, buf: &[u8]) -> isize {
    unsafe { write(fd, buf.as_ptr(), buf.len()) }
}

pub fn raw_close(fd: Fd) {
    unsafe { close(fd) };
}
