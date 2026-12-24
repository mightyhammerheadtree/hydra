//! TLS client via the system OpenSSL, loaded at runtime.
//! Zero crates: we declare the tiny ABI surface we need and resolve it with
//! the platform dynamic loader (dlopen/dlsym on Unix, LoadLibraryA /
//! GetProcAddress on Windows — see sys::lib_open/lib_sym). If no libssl
//! is present the server still runs, it just
//! refuses https:// upstreams with a clear error.
//!
//! The streams are fully non-blocking: SSL_connect/SSL_read/SSL_write return
//! WANT_READ / WANT_WRITE and the reactor re-arms epoll interest. Note that
//! OpenSSL requires an SSL_write retry to present the *same* buffer; our
//! WriteSlice integration therefore only advances the slice by the number of
//! bytes actually written.

use crate::sys::Fd;
use std::ffi::{c_char, c_int, c_long, c_void, CString};
use std::io;

pub const SSL_ERROR_NONE: c_int = 0;
pub const SSL_ERROR_SSL: c_int = 1;
pub const SSL_ERROR_WANT_READ: c_int = 2;
pub const SSL_ERROR_WANT_WRITE: c_int = 3;
pub const SSL_ERROR_SYSCALL: c_int = 5;
pub const SSL_ERROR_ZERO_RETURN: c_int = 6;

type SslCtx = *mut c_void;
type Ssl = *mut c_void;
type SslMethod = *const c_void;

// SSL_ctrl commands (from OpenSSL headers; stable across 1.1/3.x)
const SSL_CTRL_SET_TLSEXT_HOSTNAME: c_int = 55;
const SSL_VERIFY_PEER: c_int = 0x01;

#[allow(non_snake_case)]
pub struct TlsApi {
    _lib: *mut c_void,
    ctx: SslCtx,
    f_tls_client_method: unsafe extern "C" fn() -> SslMethod,
    f_ctx_new: unsafe extern "C" fn(SslMethod) -> SslCtx,
    f_ctx_free: unsafe extern "C" fn(SslCtx),
    f_new: unsafe extern "C" fn(SslCtx) -> Ssl,
    f_free: unsafe extern "C" fn(Ssl),
    f_set_fd: unsafe extern "C" fn(Ssl, c_int) -> c_int,
    f_ctrl: unsafe extern "C" fn(Ssl, c_int, c_long, *mut c_void) -> c_long,
    f_connect: unsafe extern "C" fn(Ssl) -> c_int,
    f_read: unsafe extern "C" fn(Ssl, *mut u8, c_int) -> c_int,
    f_write: unsafe extern "C" fn(Ssl, *const u8, c_int) -> c_int,
    f_pending: unsafe extern "C" fn(Ssl) -> c_int,
    f_get_error: unsafe extern "C" fn(Ssl, c_int) -> c_int,
    f_shutdown: unsafe extern "C" fn(Ssl) -> c_int,
    // Optional (present in OpenSSL 1.1+): peer verification for https
    // upstreams. When a symbol is missing verification stays off (the old
    // behaviour) rather than failing the whole TLS load.
    f_ctx_set_verify: Option<unsafe extern "C" fn(SslCtx, c_int, *mut c_void)>,
    f_ctx_default_verify_paths: Option<unsafe extern "C" fn(SslCtx) -> c_int>,
    f_set1_host: Option<unsafe extern "C" fn(Ssl, *const c_char) -> c_int>,
}

fn sym<T>(lib: *mut c_void, name: &str) -> Option<T> {
    let p = crate::sys::lib_sym(lib, name);
    if p.is_null() {
        None
    } else {
        Some(unsafe { std::mem::transmute_copy(&p) })
    }
}

impl TlsApi {
    /// Try to load a usable OpenSSL from the usual sonames.
    pub fn load() -> Option<TlsApi> {
        #[cfg(unix)]
        let names = ["libssl.so.3", "libssl.so.1.1", "libssl.so"];
        #[cfg(windows)]
        let names = ["libssl-3-x64.dll", "libssl-3.dll", "libssl-1_1-x64.dll", "libssl-1_1.dll"];
        for so in names {
            let lib = crate::sys::lib_open(so);
            if lib.is_null() {
                continue;
            }
            // libssl pulls libcrypto automatically as a dependency.
            // Every symbol we need exists in 1.1+; if one is missing, try the
            // next soname instead of failing half-initialized.
            unsafe {
                let tls_client_method: unsafe extern "C" fn() -> SslMethod =
                    sym(lib, "TLS_client_method").or_else(|| sym(lib, "SSLv23_client_method"))?;
                let ctx_new: unsafe extern "C" fn(SslMethod) -> SslCtx = sym(lib, "SSL_CTX_new")?;
                let ctx_free: unsafe extern "C" fn(SslCtx) = sym(lib, "SSL_CTX_free")?;
                let f_new: unsafe extern "C" fn(SslCtx) -> Ssl = sym(lib, "SSL_new")?;
                let f_free: unsafe extern "C" fn(Ssl) = sym(lib, "SSL_free")?;
                let set_fd: unsafe extern "C" fn(Ssl, c_int) -> c_int = sym(lib, "SSL_set_fd")?;
                let ctrl: unsafe extern "C" fn(Ssl, c_int, c_long, *mut c_void) -> c_long =
                    sym(lib, "SSL_ctrl")?;
                let connect: unsafe extern "C" fn(Ssl) -> c_int = sym(lib, "SSL_connect")?;
                let read: unsafe extern "C" fn(Ssl, *mut u8, c_int) -> c_int = sym(lib, "SSL_read")?;
                let write: unsafe extern "C" fn(Ssl, *const u8, c_int) -> c_int =
                    sym(lib, "SSL_write")?;
                let pending: unsafe extern "C" fn(Ssl) -> c_int = sym(lib, "SSL_pending")?;
                let get_error: unsafe extern "C" fn(Ssl, c_int) -> c_int = sym(lib, "SSL_get_error")?;
                let shutdown: unsafe extern "C" fn(Ssl) -> c_int = sym(lib, "SSL_shutdown")?;
                let ctx_set_verify: Option<unsafe extern "C" fn(SslCtx, c_int, *mut c_void)> =
                    sym(lib, "SSL_CTX_set_verify");
                let ctx_default_verify_paths: Option<unsafe extern "C" fn(SslCtx) -> c_int> =
                    sym(lib, "SSL_CTX_set_default_verify_paths");
                let set1_host: Option<unsafe extern "C" fn(Ssl, *const c_char) -> c_int> =
                    sym(lib, "SSL_set1_host");

                let ctx = ctx_new(tls_client_method());
                if ctx.is_null() {
                    return None;
                }
                // Verify upstream certificates against the system CA store
                // by default (previously any certificate was accepted).
                if let Some(f) = ctx_set_verify {
                    f(ctx, SSL_VERIFY_PEER, std::ptr::null_mut());
                }
                if let Some(f) = ctx_default_verify_paths {
                    f(ctx);
                }
                return Some(TlsApi {
                    _lib: lib,
                    ctx,
                    f_tls_client_method: tls_client_method,
                    f_ctx_new: ctx_new,
                    f_ctx_free: ctx_free,
                    f_new,
                    f_free,
                    f_set_fd: set_fd,
                    f_ctrl: ctrl,
                    f_connect: connect,
                    f_read: read,
                    f_write: write,
                    f_pending: pending,
                    f_get_error: get_error,
                    f_shutdown: shutdown,
                    f_ctx_set_verify: ctx_set_verify,
                    f_ctx_default_verify_paths: ctx_default_verify_paths,
                    f_set1_host: set1_host,
                });
            }
        }
        None
    }

    fn ctx_free(&self) {
        unsafe { (self.f_ctx_free)(self.ctx) };
    }

    pub fn stream(&self, fd: Fd, hostname: &str) -> io::Result<TlsStream> {
        let ssl = unsafe { (self.f_new)(self.ctx) };
        if ssl.is_null() {
            return Err(io::Error::new(io::ErrorKind::Other, "SSL_new failed"));
        }
        // SSL_set_fd takes a C int; on Windows the SOCKET handle is
        // truncated to int here (OpenSSL's own Windows BIO does the same).
        if unsafe { (self.f_set_fd)(ssl, fd as c_int) } != 1 {
            unsafe { (self.f_free)(ssl) };
            return Err(io::Error::new(io::ErrorKind::Other, "SSL_set_fd failed"));
        }
        if !hostname.is_empty() && hostname.parse::<std::net::IpAddr>().is_err() {
            // SNI + hostname verification (skip both for raw IPs, as
            // browsers do; verification only if the symbol was loaded)
            if let Ok(cname) = CString::new(hostname) {
                unsafe {
                    (self.f_ctrl)(ssl, SSL_CTRL_SET_TLSEXT_HOSTNAME, 0, cname.as_ptr() as *mut c_void);
                    if let Some(f) = self.f_set1_host {
                        f(ssl, cname.as_ptr());
                    }
                }
            }
        }
        Ok(TlsStream { api: self as *const TlsApi, ssl, fd, established: false, owns_fd: false })
    }

    /// Take ownership of a connected non-blocking TcpStream and start a TLS
    /// handshake on it (driven by the reactor).
    pub fn wrap(&self, stream: std::net::TcpStream, hostname: &str) -> io::Result<TlsStream> {
        let fd = crate::sys::tcp_detach_fd(stream);
        let mut tls = self.stream(fd, hostname)?;
        tls.owns_fd = true;
        Ok(tls)
    }
}

// The reactor keeps TlsApi alive forever (it lives in the Reactor struct), so
// raw pointer back-references are sound for the process lifetime.
unsafe impl Send for TlsStream {}

pub struct TlsStream {
    api: *const TlsApi,
    ssl: Ssl,
    pub fd: Fd,
    established: bool,
    owns_fd: bool,
}

impl TlsStream {
    fn api(&self) -> &TlsApi {
        unsafe { &*self.api }
    }

    pub fn established(&self) -> bool {
        self.established
    }

    /// Drive SSL_connect. Ok(true) = handshake complete.
    pub fn handshake_step(&mut self) -> io::Result<bool> {
        if self.established {
            return Ok(true);
        }
        let api = self.api();
        let r = unsafe { (api.f_connect)(self.ssl) };
        if r == 1 {
            self.established = true;
            return Ok(true);
        }
        let err = unsafe { (api.f_get_error)(self.ssl, r) };
        if err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE {
            Ok(false)
        } else {
            Err(io::Error::new(io::ErrorKind::Other, format!("tls handshake failed ({err})")))
        }
    }

    /// Non-blocking read. WouldBlock means "no decrypted bytes yet"; Ok(0)
    /// ONLY for a clean TLS shutdown (ZERO_RETURN), matching socket semantics.
    pub fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let api = self.api();
        if !self.established {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "handshake in progress"));
        }
        let n = unsafe { (api.f_read)(self.ssl, buf.as_mut_ptr(), buf.len() as c_int) };
        if n > 0 {
            return Ok(n as usize);
        }
        let err = unsafe { (api.f_get_error)(self.ssl, n) };
        match err {
            SSL_ERROR_WANT_READ | SSL_ERROR_WANT_WRITE => {
                Err(io::Error::new(io::ErrorKind::WouldBlock, "want read/write"))
            }
            SSL_ERROR_ZERO_RETURN => Ok(0),
            SSL_ERROR_SYSCALL => {
                let e = io::Error::last_os_error();
                if e.raw_os_error() == Some(0) || e.raw_os_error() == Some(11) {
                    // errno 0: peer closed without close_notify; EAGAIN: race
                    if e.raw_os_error() == Some(0) {
                        Ok(0)
                    } else {
                        Err(io::Error::new(io::ErrorKind::WouldBlock, "eagain"))
                    }
                } else {
                    Err(e)
                }
            }
            _ => Err(io::Error::new(io::ErrorKind::Other, format!("tls read error ({err})"))),
        }
    }

    pub fn has_pending(&self) -> bool {
        let api = self.api();
        unsafe { (api.f_pending)(self.ssl) > 0 }
    }

    /// Non-blocking write. OpenSSL writes all-or-nothing per call for blocking
    /// semantics; on WANT_WRITE NOTHING was written, so we report 0 and the
    /// caller must retry with the identical buffer.
    pub fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let api = self.api();
        if !self.established {
            return Err(io::Error::new(io::ErrorKind::Other, "tls not established"));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let n = unsafe { (api.f_write)(self.ssl, buf.as_ptr(), buf.len() as c_int) };
        if n > 0 {
            return Ok(n as usize);
        }
        let err = unsafe { (api.f_get_error)(self.ssl, n) };
        match err {
            SSL_ERROR_WANT_READ | SSL_ERROR_WANT_WRITE => Ok(0),
            SSL_ERROR_SYSCALL => {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::WouldBlock || e.raw_os_error() == Some(0) {
                    Ok(0)
                } else {
                    Err(e)
                }
            }
            _ => Err(io::Error::new(io::ErrorKind::Other, format!("tls write error ({err})"))),
        }
    }

    /// True when a read() should be attempted again before waiting on epoll
    /// (OpenSSL may hold decrypted bytes internally).
    pub fn want_read_again(&self) -> bool {
        self.established() && self.has_pending()
    }
}

impl Drop for TlsStream {
    fn drop(&mut self) {
        let api = self.api();
        let _ = unsafe { (api.f_shutdown)(self.ssl) };
        unsafe { (api.f_free)(self.ssl) };
        if self.owns_fd {
            crate::sys::raw_close(self.fd);
        }
    }
}

// Keep the CTX alive as long as any stream could exist: the Reactor owns the
// TlsApi for the process lifetime, and drops every stream before exit. This
// Drop impl for the API only runs at process teardown.
impl Drop for TlsApi {
    fn drop(&mut self) {
        self.ctx_free();
    }
}
