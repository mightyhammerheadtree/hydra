//! Minimal platform FFI surface for the hand-rolled reactor.
//! No crates: we declare the handful of C symbols we need and link the
//! system libraries that are already linked into every Rust binary
//! (libc on Unix, ws2_32/kernel32 on Windows).
//!
//! Unix backend: epoll + fcntl (the original).
//! Windows backend: WSAPoll readiness polling presented through the
//! same epoll_* API (a tiny registry of poll sets; the reactor only
//! ever creates one). The reactor-visible event vocabulary
//! (EPOLLIN/EPOLLOUT/...) and the EpollEvent tag word are identical on
//! both platforms, so reactor/protocol code above this layer is
//! platform-neutral.

use std::ffi::{c_char, c_void, CString};
use std::io;
use std::net::{TcpListener, TcpStream, UdpSocket};
#[cfg(unix)]
use std::os::fd::{AsRawFd, IntoRawFd};

/// Opaque OS handle for a socket. On Windows this is the SOCKET value;
/// the "epoll" fd there is a poll-set index (the reactor treats it as
/// an opaque token either way).
#[cfg(unix)]
pub type Fd = i32;
#[cfg(windows)]
pub type Fd = usize;

/// Wake-channel stream type: a Unix socketpair on Unix, a loopback TCP
/// pair on Windows (see wake_pair).
#[cfg(unix)]
pub type WakeStream = std::os::unix::net::UnixStream;
#[cfg(windows)]
pub type WakeStream = TcpStream;

// epoll ctl operations (Unix backend)
pub const EPOLL_CTL_ADD: i32 = 1;
pub const EPOLL_CTL_DEL: i32 = 2;
pub const EPOLL_CTL_MOD: i32 = 3;

// event flags (bitmask) — reactor vocabulary on both platforms
pub const EPOLLIN: u32 = 0x001;
pub const EPOLLOUT: u32 = 0x004;
pub const EPOLLERR: u32 = 0x008;
pub const EPOLLHUP: u32 = 0x010;
pub const EPOLLRDHUP: u32 = 0x2000;

// epoll_create1 flags (Unix)
pub const EPOLL_CLOEXEC: i32 = 0x80000;

// fcntl (Unix)
#[cfg(unix)]
const F_GETFL: i32 = 3;
#[cfg(unix)]
const F_SETFL: i32 = 4;
#[cfg(unix)]
const O_NONBLOCK: i32 = 0o4000;

// signals (Unix)
#[cfg(unix)]
const SIGPIPE: i32 = 13;
#[cfg(unix)]
const SIG_IGN: usize = 1;

/// Byte-exact mirror of the kernel's epoll_event, which is __attribute__
/// ((packed)) on x86-64: u32 events, then u64 data at offset 4 (12 bytes
/// total). Splitting the u64 into halves keeps normal alignment rules.
/// On Windows this is simply the reactor's internal event record.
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

// ---------------------------------------------------------------------------
// fd extraction helpers (so the reactor never names platform traits)
// ---------------------------------------------------------------------------

#[cfg(unix)]
pub fn tcp_fd(s: &TcpStream) -> Fd {
    s.as_raw_fd()
}
#[cfg(windows)]
pub fn tcp_fd(s: &TcpStream) -> Fd {
    use std::os::windows::io::AsRawSocket;
    s.as_raw_socket() as Fd
}

#[cfg(unix)]
pub fn udp_fd(s: &UdpSocket) -> Fd {
    s.as_raw_fd()
}
#[cfg(windows)]
pub fn udp_fd(s: &UdpSocket) -> Fd {
    use std::os::windows::io::AsRawSocket;
    s.as_raw_socket() as Fd
}

#[cfg(unix)]
pub fn listener_fd(s: &TcpListener) -> Fd {
    s.as_raw_fd()
}
#[cfg(windows)]
pub fn listener_fd(s: &TcpListener) -> Fd {
    use std::os::windows::io::AsRawSocket;
    s.as_raw_socket() as Fd
}

#[cfg(unix)]
pub fn wake_fd(s: &WakeStream) -> Fd {
    s.as_raw_fd()
}
#[cfg(windows)]
pub fn wake_fd(s: &WakeStream) -> Fd {
    use std::os::windows::io::AsRawSocket;
    s.as_raw_socket() as Fd
}

/// Detach a TcpStream into a raw fd (ownership passes to the caller,
/// e.g. the TLS layer). On Windows the TcpStream is forgotten so the
/// socket handle stays open under its new owner, mirroring
/// into_raw_fd() semantics.
#[cfg(unix)]
pub fn tcp_detach_fd(s: TcpStream) -> Fd {
    s.into_raw_fd()
}
#[cfg(windows)]
pub fn tcp_detach_fd(s: TcpStream) -> Fd {
    use std::os::windows::io::AsRawSocket;
    let fd = s.as_raw_socket() as Fd;
    std::mem::forget(s);
    fd
}

/// Connected wake pair: worker threads write a byte on the second end,
/// the reactor drains the first.
#[cfg(unix)]
pub fn wake_pair() -> io::Result<(WakeStream, WakeStream)> {
    std::os::unix::net::UnixStream::pair()
}
#[cfg(windows)]
pub fn wake_pair() -> io::Result<(WakeStream, WakeStream)> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let addr = listener.local_addr()?;
    let writer = TcpStream::connect(addr)?;
    let (reader, _) = listener.accept()?;
    Ok((reader, writer))
}

// ---------------------------------------------------------------------------
// dynamic loading (the TLS layer resolves OpenSSL symbols at runtime)
// ---------------------------------------------------------------------------

#[cfg(unix)]
pub const RTLD_NOW: i32 = 2;
#[cfg(windows)]
pub const RTLD_NOW: i32 = 0; // unused on Windows (LoadLibraryA)

#[cfg(unix)]
extern "C" {
    fn dlopen(filename: *const c_char, flag: i32) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
}
#[cfg(windows)]
#[link(name = "kernel32")]
extern "C" {
    fn LoadLibraryA(filename: *const c_char) -> *mut c_void;
    fn GetProcAddress(handle: *mut c_void, name: *const c_char) -> *mut c_void;
}

/// Load a shared library by name/soname; null_mut on failure.
pub fn lib_open(name: &str) -> *mut c_void {
    let cname = match CString::new(name) {
        Ok(c) => c,
        Err(_) => return std::ptr::null_mut(),
    };
    #[cfg(unix)]
    return unsafe { dlopen(cname.as_ptr(), RTLD_NOW) };
    #[cfg(windows)]
    return unsafe { LoadLibraryA(cname.as_ptr()) };
}

/// Resolve one symbol from a lib_open() handle; null_mut on failure.
pub fn lib_sym(handle: *mut c_void, name: &str) -> *mut c_void {
    let cname = match CString::new(name) {
        Ok(c) => c,
        Err(_) => return std::ptr::null_mut(),
    };
    #[cfg(unix)]
    return unsafe { dlsym(handle, cname.as_ptr()) };
    #[cfg(windows)]
    return unsafe { GetProcAddress(handle, cname.as_ptr()) };
}

// ---------------------------------------------------------------------------
// signals
// ---------------------------------------------------------------------------

#[cfg(unix)]
extern "C" {
    fn signal(signum: i32, handler: usize) -> usize;
}

#[cfg(unix)]
pub fn ignore_sigpipe() {
    unsafe { signal(SIGPIPE, SIG_IGN); }
}
#[cfg(windows)]
pub fn ignore_sigpipe() {
    // No SIGPIPE on Windows: writes to a closed socket just return errors.
}

// ---------------------------------------------------------------------------
// Unix backend (epoll)
// ---------------------------------------------------------------------------

#[cfg(unix)]
extern "C" {
    fn epoll_create1(flags: i32) -> i32;
    fn epoll_ctl(epfd: i32, op: i32, fd: i32, event: *mut EpollEvent) -> i32;
    fn epoll_wait(epfd: i32, events: *mut EpollEvent, maxevents: i32, timeout: i32) -> i32;
    fn fcntl(fd: i32, cmd: i32, arg: i64) -> i32;
    fn read(fd: i32, buf: *mut u8, count: usize) -> isize;
    fn write(fd: i32, buf: *const u8, count: usize) -> isize;
    fn close(fd: i32) -> i32;
}

#[cfg(unix)]
pub fn epoll_new() -> io::Result<Fd> {
    let fd = unsafe { epoll_create1(EPOLL_CLOEXEC) };
    if fd < 0 { Err(io::Error::last_os_error()) } else { Ok(fd) }
}

/// Register interest. `events` is the EPOLL* bitmask; `tag` is the reactor
/// slot key stored in the event data (0 = never used; we store idx+1).
#[cfg(unix)]
pub fn epoll_add(epfd: Fd, fd: Fd, events: u32, tag: u64) -> io::Result<()> {
    // events == 0 means "watch nothing" (fully parked): must not OR in
    // EPOLLRDHUP or a half-closed peer would busy-loop the reactor.
    let mut ev = EpollEvent::new(if events == 0 { 0 } else { events | EPOLLRDHUP }, tag);
    let r = unsafe { epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &mut ev) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

#[cfg(unix)]
pub fn epoll_mod(epfd: Fd, fd: Fd, events: u32, tag: u64) -> io::Result<()> {
    let mut ev = EpollEvent::new(if events == 0 { 0 } else { events | EPOLLRDHUP }, tag);
    let r = unsafe { epoll_ctl(epfd, EPOLL_CTL_MOD, fd, &mut ev) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

#[cfg(unix)]
pub fn epoll_del(epfd: Fd, fd: Fd) {
    let mut ev = EpollEvent::new(0, 0);
    unsafe { epoll_ctl(epfd, EPOLL_CTL_DEL, fd, &mut ev) };
}

/// Returns how many events were filled. Blocks at most `timeout_ms`.
#[cfg(unix)]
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

#[cfg(unix)]
pub fn set_nonblocking(fd: Fd) -> io::Result<()> {
    let r = unsafe { fcntl(fd, F_GETFL, 0) };
    if r < 0 { return Err(io::Error::last_os_error()); }
    let r = unsafe { fcntl(fd, F_SETFL, (r as i64) | (O_NONBLOCK as i64)) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

// setsockopt level/options (Unix)
#[cfg(unix)]
const SOL_SOCKET: i32 = 1;
#[cfg(unix)]
const SO_RCVBUF: i32 = 8;
#[cfg(unix)]
const SO_SNDBUF: i32 = 7;

#[cfg(unix)]
extern "C" {
    fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const i32, optlen: u32) -> i32;
}

/// Enlarge the kernel socket buffers on a fresh fd (256 KiB).
#[cfg(unix)]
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
#[cfg(unix)]
pub fn pipe_read(fd: Fd, buf: &mut [u8]) -> isize {
    unsafe { read(fd, buf.as_mut_ptr(), buf.len()) }
}

/// Blocking pipe write used by the cross-thread wake channel.
#[cfg(unix)]
pub fn pipe_write(fd: Fd, buf: &[u8]) -> isize {
    unsafe { write(fd, buf.as_ptr(), buf.len()) }
}

#[cfg(unix)]
pub fn raw_close(fd: Fd) {
    unsafe { close(fd) };
}

// ---------------------------------------------------------------------------
// Windows backend (WSAPoll presented as the epoll_* API)
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod win_poll {
    use super::{EpollEvent, Fd, EPOLLIN, EPOLLOUT, EPOLLERR, EPOLLHUP, EPOLLRDHUP};
    use std::ffi::c_char;
    use std::io;
    use std::sync::{Mutex, Once, OnceLock};
    use std::time::Duration;

    #[repr(C)]
    struct WsaPollFd {
        fd: usize,
        events: i16,
        revents: i16,
    }

    // Winsock poll constants. POLLHUP == POLLWRNORM (0x0010) on Windows,
    // so hangup has no distinct bit of its own: a peer close surfaces as
    // POLLRDNORM (reads return 0) or POLLERR, both of which the reactor
    // already handles as readable/errored.
    const POLLRDNORM: i16 = 0x0100;
    const POLLWRNORM: i16 = 0x0010;
    const POLLERR: i16 = 0x0008;
    const FIONBIO: i32 = 0x8004_667E_u32 as i32;
    const SOL_SOCKET: i32 = 0xFFFF;
    const SO_SNDBUF: i32 = 0x1001;
    const SO_RCVBUF: i32 = 0x1002;

    #[link(name = "ws2_32")]
    extern "C" {
        fn WSAStartup(version: u16, data: *mut u8) -> i32;
        fn WSAPoll(fds: *mut WsaPollFd, nfds: u32, timeout: i32) -> i32;
        fn ioctlsocket(s: usize, cmd: i32, argp: *mut u32) -> i32;
        fn closesocket(s: usize) -> i32;
        fn recv(s: usize, buf: *mut c_char, len: i32, flags: i32) -> i32;
        fn send(s: usize, buf: *const c_char, len: i32, flags: i32) -> i32;
        fn setsockopt(s: usize, level: i32, optname: i32, optval: *const c_char, optlen: i32) -> i32;
    }

    pub(super) fn ensure_winsock() {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| unsafe {
            let mut buf = [0u8; 512]; // WSADATA is ~400 bytes
            WSAStartup(0x0202, buf.as_mut_ptr());
        });
    }

    #[derive(Clone)]
    struct Entry {
        sock: usize,
        events: u32,
        tag: u64,
    }

    fn registry() -> &'static Mutex<Vec<Vec<Entry>>> {
        static REG: OnceLock<Mutex<Vec<Vec<Entry>>>> = OnceLock::new();
        REG.get_or_init(|| Mutex::new(Vec::new()))
    }

    pub(super) fn new_poller() -> io::Result<Fd> {
        ensure_winsock();
        let mut reg = registry().lock().unwrap();
        reg.push(Vec::new());
        Ok(reg.len() - 1)
    }

    fn set_entry(epfd: Fd, fd: Fd, events: u32, tag: u64) {
        let mut reg = registry().lock().unwrap();
        let Some(list) = reg.get_mut(epfd) else { return };
        match list.iter_mut().find(|e| e.sock == fd) {
            Some(e) => {
                e.events = events;
                e.tag = tag;
            }
            None => list.push(Entry { sock: fd, events, tag }),
        }
    }

    pub(super) fn add(epfd: Fd, fd: Fd, events: u32, tag: u64) -> io::Result<()> {
        set_entry(epfd, fd, events, tag);
        Ok(())
    }

    pub(super) fn modify(epfd: Fd, fd: Fd, events: u32, tag: u64) -> io::Result<()> {
        set_entry(epfd, fd, events, tag);
        Ok(())
    }

    pub(super) fn del(epfd: Fd, fd: Fd) {
        let mut reg = registry().lock().unwrap();
        if let Some(list) = reg.get_mut(epfd) {
            list.retain(|e| e.sock != fd);
        }
    }

    fn to_poll_events(events: u32) -> i16 {
        if events == 0 {
            return 0; // parked: watch nothing (avoid busy-loop)
        }
        let mut ev: i16 = POLLERR; // errors are always reported
        if events & EPOLLIN != 0 {
            ev |= POLLRDNORM;
        }
        if events & EPOLLOUT != 0 {
            ev |= POLLWRNORM;
        }
        ev
    }

    pub(super) fn poll(epfd: Fd, out: &mut [EpollEvent], timeout_ms: i32) -> io::Result<usize> {
        ensure_winsock();
        let snapshot: Vec<Entry> = {
            let reg = registry().lock().unwrap();
            match reg.get(epfd) {
                Some(list) => list.clone(),
                None => Vec::new(),
            }
        };
        if snapshot.is_empty() {
            let ms = if timeout_ms < 0 { 2000 } else { timeout_ms };
            std::thread::sleep(Duration::from_millis(ms as u64));
            return Ok(0);
        }
        let mut fds: Vec<WsaPollFd> = snapshot
            .iter()
            .map(|e| WsaPollFd { fd: e.sock, events: to_poll_events(e.events), revents: 0 })
            .collect();
        let n = unsafe { WSAPoll(fds.as_mut_ptr(), fds.len() as u32, timeout_ms) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                return Ok(0);
            }
            return Err(e);
        }
        if n == 0 {
            return Ok(0);
        }
        let mut filled = 0usize;
        for (entry, fd) in snapshot.iter().zip(fds.iter()) {
            if fd.revents == 0 {
                continue;
            }
            if filled >= out.len() {
                break;
            }
            let mut ev = 0u32;
            if fd.revents & POLLRDNORM != 0 {
                ev |= EPOLLIN;
            }
            if fd.revents & POLLWRNORM != 0 {
                ev |= EPOLLOUT;
            }
            if fd.revents & POLLERR != 0 {
                ev |= EPOLLERR | EPOLLHUP | EPOLLRDHUP;
            }
            out[filled] = EpollEvent::new(ev, entry.tag);
            filled += 1;
        }
        Ok(filled)
    }

    pub(super) fn set_nonblocking(fd: Fd) -> io::Result<()> {
        let mut arg: u32 = 1; // enable non-blocking
        let r = unsafe { ioctlsocket(fd, FIONBIO, &mut arg) };
        if r != 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    pub(super) fn set_sock_bufs(fd: Fd) -> io::Result<()> {
        let sz: i32 = 256 * 1024;
        let ptr = &sz as *const i32 as *const c_char;
        let r = unsafe { setsockopt(fd, SOL_SOCKET, SO_RCVBUF, ptr, 4) };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        let r = unsafe { setsockopt(fd, SOL_SOCKET, SO_SNDBUF, ptr, 4) };
        if r != 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    pub(super) fn pipe_read(fd: Fd, buf: &mut [u8]) -> isize {
        let len = buf.len().min(i32::MAX as usize) as i32;
        unsafe { recv(fd, buf.as_mut_ptr() as *mut c_char, len, 0) as isize }
    }

    pub(super) fn pipe_write(fd: Fd, buf: &[u8]) -> isize {
        let len = buf.len().min(i32::MAX as usize) as i32;
        unsafe { send(fd, buf.as_ptr() as *const c_char, len, 0) as isize }
    }

    pub(super) fn close_socket(fd: Fd) {
        unsafe { closesocket(fd) };
    }
}

#[cfg(windows)]
pub fn epoll_new() -> io::Result<Fd> {
    win_poll::new_poller()
}

#[cfg(windows)]
pub fn epoll_add(epfd: Fd, fd: Fd, events: u32, tag: u64) -> io::Result<()> {
    win_poll::add(epfd, fd, events, tag)
}

#[cfg(windows)]
pub fn epoll_mod(epfd: Fd, fd: Fd, events: u32, tag: u64) -> io::Result<()> {
    win_poll::modify(epfd, fd, events, tag)
}

#[cfg(windows)]
pub fn epoll_del(epfd: Fd, fd: Fd) {
    win_poll::del(epfd, fd);
}

/// Returns how many events were filled. Blocks at most `timeout_ms`.
#[cfg(windows)]
pub fn epoll_poll(epfd: Fd, out: &mut [EpollEvent], timeout_ms: i32) -> io::Result<usize> {
    win_poll::poll(epfd, out, timeout_ms)
}

#[cfg(windows)]
pub fn set_nonblocking(fd: Fd) -> io::Result<()> {
    win_poll::set_nonblocking(fd)
}

/// Enlarge the kernel socket buffers on a fresh fd (256 KiB).
#[cfg(windows)]
pub fn set_sock_bufs(fd: Fd) -> io::Result<()> {
    win_poll::set_sock_bufs(fd)
}

/// Blocking read used by the cross-thread wake channel.
#[cfg(windows)]
pub fn pipe_read(fd: Fd, buf: &mut [u8]) -> isize {
    win_poll::pipe_read(fd, buf)
}

/// Blocking write used by the cross-thread wake channel.
#[cfg(windows)]
pub fn pipe_write(fd: Fd, buf: &[u8]) -> isize {
    win_poll::pipe_write(fd, buf)
}

#[cfg(windows)]
pub fn raw_close(fd: Fd) {
    win_poll::close_socket(fd);
}
