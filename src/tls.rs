// SPDX-License-Identifier: AGPL-3.0-only
//! Verified and inventory TLS built on the system OpenSSL library.
use std::{
    io::{self, Read, Write},
    net::{TcpStream, UdpSocket},
    os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd},
};

#[derive(Debug)]
pub enum TlsError {
    Certificate,
    CertificateVerification(i64),
    TrustStore,
    Handshake,
    Io(io::Error),
}

const SSL_VERIFY_NONE: i32 = 0;
const SSL_VERIFY_PEER: i32 = 1;
const SSL_ERROR_ZERO_RETURN: i32 = 6;

#[repr(C)]
struct SslCtx {
    _private: [u8; 0],
}
#[repr(C)]
struct Ssl {
    _private: [u8; 0],
}
#[repr(C)]
struct SslSession {
    _private: [u8; 0],
}
#[repr(C)]
struct SslMethod {
    _private: [u8; 0],
}

unsafe extern "C" {
    fn TLS_client_method() -> *const SslMethod;
    fn DTLS_client_method() -> *const SslMethod;
    fn BIO_new_dgram(fd: i32, close_flag: i32) -> *mut Bio;
    fn getpeername(fd: i32, address: *mut (), length: *mut u32) -> i32;
    fn SSL_CTX_new(method: *const SslMethod) -> *mut SslCtx;
    fn SSL_CTX_free(ctx: *mut SslCtx);
    fn SSL_CTX_ctrl(ctx: *mut SslCtx, command: i32, argument: i64, pointer: *mut ()) -> i64;
    fn SSL_CTX_set_cipher_list(ctx: *mut SslCtx, ciphers: *const i8) -> i32;
    fn SSL_CTX_set_ciphersuites(ctx: *mut SslCtx, ciphers: *const i8) -> i32;
    fn SSL_CTX_set_security_level(ctx: *mut SslCtx, level: i32);
    fn SSL_CTX_set_verify(ctx: *mut SslCtx, mode: i32, callback: *const ());
    fn SSL_CTX_set_default_verify_paths(ctx: *mut SslCtx) -> i32;
    fn SSL_new(ctx: *mut SslCtx) -> *mut Ssl;
    fn SSL_free(ssl: *mut Ssl);
    fn SSL_set_fd(ssl: *mut Ssl, fd: i32) -> i32;
    fn SSL_ctrl(ssl: *mut Ssl, cmd: i32, larg: i64, parg: *mut ()) -> i64;
    fn SSL_set1_host(ssl: *mut Ssl, hostname: *const i8) -> i32;
    fn SSL_connect(ssl: *mut Ssl) -> i32;
    fn SSL_set_alpn_protos(ssl: *mut Ssl, protocols: *const u8, length: u32) -> i32;
    fn SSL_get0_alpn_selected(ssl: *const Ssl, data: *mut *const u8, length: *mut u32);
    fn SSL_CTX_set_next_proto_select_cb(
        ctx: *mut SslCtx,
        callback: unsafe extern "C" fn(
            *mut Ssl,
            *mut *mut u8,
            *mut u8,
            *const u8,
            u32,
            *mut (),
        ) -> i32,
        argument: *mut (),
    );
    fn SSL_read(ssl: *mut Ssl, buf: *mut u8, num: i32) -> i32;
    fn SSL_write(ssl: *mut Ssl, buf: *const u8, num: i32) -> i32;
    fn SSL_get_error(ssl: *const Ssl, ret: i32) -> i32;
    fn SSL_get_verify_result(ssl: *const Ssl) -> i64;
    fn SSL_get0_param(ssl: *mut Ssl) -> *mut ();
    fn SSL_get1_session(ssl: *const Ssl) -> *mut SslSession;
    fn SSL_SESSION_free(session: *mut SslSession);
    fn SSL_SESSION_get0_ticket(
        session: *const SslSession,
        ticket: *mut *const u8,
        length: *mut usize,
    );
    fn X509_VERIFY_PARAM_set1_ip_asc(param: *mut (), ip: *const i8) -> i32;
    fn SSL_CTX_get_cert_store(ctx: *const SslCtx) -> *mut ();
    fn X509_STORE_add_cert(store: *mut (), cert: *mut X509) -> i32;
    fn X509_check_ca(cert: *mut X509) -> i32;
    fn BIO_new_mem_buf(buf: *const u8, len: i32) -> *mut Bio;
    fn BIO_free(bio: *mut Bio) -> i32;
    fn PEM_read_bio_X509(
        bio: *mut Bio,
        cert: *mut *mut X509,
        callback: *const (),
        userdata: *mut (),
    ) -> *mut X509;
}

/// Adds only bounded public CA certificates to this connection's trust store.
fn add_ca_certificates(ctx: *mut SslCtx, pem: &str) -> Result<(), TlsError> {
    if pem.len() > 65536 {
        return Err(TlsError::TrustStore);
    }
    let mut rest = pem.trim();
    let mut count = 0;
    while !rest.is_empty() {
        count += 1;
        if count > 8 || !rest.starts_with("-----BEGIN CERTIFICATE-----") {
            return Err(TlsError::TrustStore);
        }
        let end = rest
            .find("-----END CERTIFICATE-----")
            .ok_or(TlsError::TrustStore)?
            + "-----END CERTIFICATE-----".len();
        let block = &rest[..end];
        let accepted = unsafe {
            let bio = BIO_new_mem_buf(block.as_ptr(), block.len() as i32);
            if bio.is_null() {
                return Err(TlsError::TrustStore);
            }
            let cert = PEM_read_bio_X509(
                bio,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null_mut(),
            );
            BIO_free(bio);
            if cert.is_null() {
                return Err(TlsError::TrustStore);
            }
            let ok = X509_check_ca(cert) > 0
                && X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), cert) == 1;
            X509_free(cert);
            ok
        };
        if !accepted {
            return Err(TlsError::TrustStore);
        }
        rest = rest[end..].trim();
    }
    Ok(())
}
pub fn validate_ca_certificates(pem: &str) -> Result<(), TlsError> {
    let ctx = unsafe { SSL_CTX_new(TLS_client_method()) };
    if ctx.is_null() {
        return Err(TlsError::TrustStore);
    }
    let result = add_ca_certificates(ctx, pem);
    unsafe { SSL_CTX_free(ctx) };
    result
}
pub fn certificate_diagnostic(code: i64) -> &'static str {
    match code {
        9 => "TLS certificate is not yet valid; check certificate dates and local clock",
        10 => "TLS certificate has expired",
        18..=21 => "TLS certificate chain is not trusted; provide the enterprise CA certificate",
        62 | 64 => "TLS certificate identity does not match the expected hostname or IP",
        23 => "TLS certificate has been revoked",
        _ => "TLS certificate verification failed",
    }
}

pub struct TlsStream {
    _npn: Option<Box<NpnState>>,
    _fd: OwnedFd,
    ssl: *mut Ssl,
    ctx: *mut SslCtx,
}

#[derive(Default)]
struct NpnState {
    wire: Vec<u8>,
    protocols: Vec<String>,
    seen: bool,
}
enum Negotiation<'a> {
    None,
    Alpn(&'a [u8]),
    Npn(Box<NpnState>),
}
fn npn_protocols(bytes: &[u8]) -> Result<Vec<String>, TlsError> {
    if bytes.is_empty() || bytes.len() > 4096 {
        return Err(TlsError::Handshake);
    }
    let mut result = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        if result.len() == 32 {
            return Err(TlsError::Handshake);
        }
        let length = bytes[at] as usize;
        at += 1;
        let value = bytes
            .get(at..at + length)
            .filter(|v| !v.is_empty())
            .ok_or(TlsError::Handshake)?;
        if !value.iter().all(u8::is_ascii_graphic) {
            return Err(TlsError::Handshake);
        }
        let value = std::str::from_utf8(value)
            .map_err(|_| TlsError::Handshake)?
            .to_owned();
        if result.contains(&value) {
            return Err(TlsError::Handshake);
        }
        result.push(value);
        at += length;
    }
    Ok(result)
}
unsafe extern "C" fn npn_select(
    _ssl: *mut Ssl,
    out: *mut *mut u8,
    length: *mut u8,
    input: *const u8,
    size: u32,
    argument: *mut (),
) -> i32 {
    if out.is_null()
        || length.is_null()
        || input.is_null()
        || argument.is_null()
        || size == 0
        || size > 4096
    {
        return 2;
    }
    // The boxed callback state stays owned by TlsStream until after SSL_free.
    let state = unsafe { &mut *argument.cast::<NpnState>() };
    if state.seen {
        return 2;
    }
    let bytes = unsafe { std::slice::from_raw_parts(input, size as usize) };
    let Ok(protocols) = npn_protocols(bytes) else {
        return 2;
    };
    state.wire = bytes.to_vec();
    state.protocols = protocols;
    state.seen = true;
    unsafe {
        *out = state.wire.as_mut_ptr().add(1);
        *length = state.wire[0];
    }
    0
}

unsafe impl Send for TlsStream {}
fn alpn_wire(protocols: &[&str]) -> Result<Vec<u8>, TlsError> {
    if protocols.len() > 64 {
        return Err(TlsError::Handshake);
    }
    let mut bytes = Vec::new();
    for protocol in protocols {
        if protocol.is_empty() || protocol.len() > 255 || protocol.chars().any(char::is_control) {
            return Err(TlsError::Handshake);
        }
        bytes.push(protocol.len() as u8);
        bytes.extend(protocol.as_bytes());
    }
    if bytes.len() > 16384 {
        return Err(TlsError::Handshake);
    }
    Ok(bytes)
}

impl TlsStream {
    /// Inventory-only DTLS on an already connected UDP socket; certificate trust is separate.
    pub fn wrap_datagram_cancellable(
        socket: UdpSocket,
        host: &str,
        deadline: std::time::Instant,
        active: &mut dyn FnMut() -> bool,
    ) -> Result<Self, TlsError> {
        if !active() || std::time::Instant::now() >= deadline {
            return Err(TlsError::Handshake);
        }
        let name = std::ffi::CString::new(host).map_err(|_| TlsError::Handshake)?;
        socket.set_nonblocking(true).map_err(TlsError::Io)?;
        let owned = unsafe { OwnedFd::from_raw_fd(socket.into_raw_fd()) };
        #[repr(C, align(16))]
        struct PeerAddress {
            bytes: [u8; 128],
        }
        let mut peer = PeerAddress { bytes: [0; 128] };
        let mut length = 128_u32;
        if unsafe {
            getpeername(
                owned.as_raw_fd(),
                &mut peer as *mut PeerAddress as *mut (),
                &mut length,
            )
        } != 0
            || !(16..=128).contains(&length)
        {
            return Err(TlsError::Handshake);
        }
        let ctx = unsafe { SSL_CTX_new(DTLS_client_method()) };
        if ctx.is_null() {
            return Err(TlsError::Handshake);
        }
        unsafe {
            SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, std::ptr::null());
        }
        // OpenSSL control 123 sets the minimum protocol; 0xfefd is DTLS 1.2.
        if unsafe { SSL_CTX_ctrl(ctx, 123, 0xfefd, std::ptr::null_mut()) } != 1 {
            unsafe { SSL_CTX_free(ctx) };
            return Err(TlsError::Handshake);
        }
        let ssl = unsafe { SSL_new(ctx) };
        if ssl.is_null() {
            unsafe { SSL_CTX_free(ctx) };
            return Err(TlsError::Handshake);
        }
        let stream = Self {
            _npn: None,
            _fd: owned,
            ssl,
            ctx,
        };
        let bio = unsafe { BIO_new_dgram(stream._fd.as_raw_fd(), 0) };
        if bio.is_null() {
            return Err(TlsError::Handshake);
        }
        // BIO_CTRL_DGRAM_SET_CONNECTED prevents any received datagram from retargeting writes.
        if unsafe { BIO_ctrl(bio, 32, 0, &mut peer as *mut PeerAddress as *mut ()) } != 1 {
            unsafe { BIO_free(bio) };
            return Err(TlsError::Handshake);
        }
        unsafe { SSL_set_bio(ssl, bio, bio) };
        if !set_hostname(ssl, name.as_ptr()) {
            return Err(TlsError::Handshake);
        }
        loop {
            if !active() || std::time::Instant::now() >= deadline {
                return Err(TlsError::Handshake);
            }
            let result = unsafe { SSL_connect(ssl) };
            if result == 1 {
                return Ok(stream);
            }
            if !matches!(unsafe { SSL_get_error(ssl, result) }, 2 | 3) {
                return Err(TlsError::Handshake);
            }
            // DTLS_CTRL_HANDLE_TIMEOUT services only pending retransmission timers.
            if unsafe { SSL_ctrl(ssl, 74, 0, std::ptr::null_mut()) } < 0 {
                return Err(TlsError::Handshake);
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
    pub fn wrap_socket(
        stream: TcpStream,
        host: &str,
        verify: bool,
        prefix: &[u8],
    ) -> Result<Self, TlsError> {
        let fd = if prefix.is_empty() {
            stream.into_raw_fd()
        } else {
            prepend(stream, prefix).map_err(TlsError::Io)?
        };
        Self::wrap_fd(fd, host, verify, "")
    }

    pub fn wrap_socket_with_ca(
        stream: TcpStream,
        host: &str,
        ca_pem: &str,
    ) -> Result<Self, TlsError> {
        Self::wrap_fd(stream.into_raw_fd(), host, true, ca_pem)
    }

    /// Verified credential transport with bounded handshake and scoped public roots.
    pub fn wrap_socket_with_ca_cancellable(
        stream: TcpStream,
        host: &str,
        ca_pem: &str,
        deadline: std::time::Instant,
        mut active: impl FnMut() -> bool,
    ) -> Result<Self, TlsError> {
        stream.set_nonblocking(true).map_err(TlsError::Io)?;
        let control = stream.try_clone().map_err(TlsError::Io)?;
        let result = Self::wrap_fd_profile(
            stream.into_raw_fd(),
            host,
            true,
            ca_pem,
            None,
            Some((deadline, &mut active)),
            Negotiation::None,
        );
        control.set_nonblocking(false).map_err(TlsError::Io)?;
        result
    }
    pub fn wrap_socket_profile(
        stream: TcpStream,
        host: &str,
        version: u16,
        cipher: Option<&str>,
    ) -> Result<Self, TlsError> {
        if !(0x0301..=0x0304).contains(&version) {
            return Err(TlsError::Handshake);
        }
        Self::wrap_fd_profile(
            stream.into_raw_fd(),
            host,
            false,
            "",
            Some((version, cipher)),
            None,
            Negotiation::None,
        )
    }
    pub fn wrap_socket_profile_cancellable(
        stream: TcpStream,
        host: &str,
        version: u16,
        cipher: &str,
        deadline: std::time::Instant,
        mut active: impl FnMut() -> bool,
    ) -> Result<Self, TlsError> {
        if !(0x0301..=0x0304).contains(&version) {
            return Err(TlsError::Handshake);
        }
        stream.set_nonblocking(true).map_err(TlsError::Io)?;
        Self::wrap_fd_profile(
            stream.into_raw_fd(),
            host,
            false,
            "",
            Some((version, Some(cipher))),
            Some((deadline, &mut active)),
            Negotiation::None,
        )
    }
    /// Inventory handshake with an absolute deadline and cooperative cancellation.
    pub fn wrap_socket_cancellable(
        stream: TcpStream,
        host: &str,
        deadline: std::time::Instant,
        active: impl FnMut() -> bool,
    ) -> Result<Self, TlsError> {
        Self::wrap_socket_alpn_cancellable(stream, host, &[], deadline, active)
    }
    pub fn wrap_socket_alpn_cancellable(
        stream: TcpStream,
        host: &str,
        protocols: &[&str],
        deadline: std::time::Instant,
        mut active: impl FnMut() -> bool,
    ) -> Result<Self, TlsError> {
        let alpn = alpn_wire(protocols)?;
        stream.set_nonblocking(true).map_err(TlsError::Io)?;
        let control = stream.try_clone().map_err(TlsError::Io)?;
        let result = Self::wrap_fd_profile(
            stream.into_raw_fd(),
            host,
            false,
            "",
            None,
            Some((deadline, &mut active)),
            Negotiation::Alpn(&alpn),
        );
        control.set_nonblocking(false).map_err(TlsError::Io)?;
        result
    }
    pub fn wrap_socket_npn_cancellable(
        stream: TcpStream,
        host: &str,
        deadline: std::time::Instant,
        mut active: impl FnMut() -> bool,
    ) -> Result<Self, TlsError> {
        stream.set_nonblocking(true).map_err(TlsError::Io)?;
        let control = stream.try_clone().map_err(TlsError::Io)?;
        let result = Self::wrap_fd_profile(
            stream.into_raw_fd(),
            host,
            false,
            "",
            None,
            Some((deadline, &mut active)),
            Negotiation::Npn(Box::default()),
        );
        control.set_nonblocking(false).map_err(TlsError::Io)?;
        result
    }
    pub fn advertised_npn(&self) -> Option<Vec<String>> {
        self._npn
            .as_ref()
            .filter(|state| state.seen)
            .map(|state| state.protocols.clone())
    }
    fn wrap_fd(fd: i32, host: &str, verify: bool, ca_pem: &str) -> Result<Self, TlsError> {
        Self::wrap_fd_profile(fd, host, verify, ca_pem, None, None, Negotiation::None)
    }
    fn wrap_fd_profile(
        fd: i32,
        host: &str,
        verify: bool,
        ca_pem: &str,
        profile: Option<(u16, Option<&str>)>,
        mut budget: Option<(std::time::Instant, &mut dyn FnMut() -> bool)>,
        negotiation: Negotiation<'_>,
    ) -> Result<Self, TlsError> {
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        let c_host = std::ffi::CString::new(host).map_err(|_| TlsError::Handshake)?;
        let ctx = unsafe { SSL_CTX_new(TLS_client_method()) };
        if ctx.is_null() {
            return Err(TlsError::Handshake);
        }
        unsafe {
            SSL_CTX_set_verify(
                ctx,
                if verify {
                    SSL_VERIFY_PEER
                } else {
                    SSL_VERIFY_NONE
                },
                std::ptr::null(),
            );
            if verify {
                SSL_CTX_set_default_verify_paths(ctx);
            }
        }
        if let Some((version, cipher)) = profile {
            let configured = unsafe {
                SSL_CTX_set_security_level(ctx, 0);
                SSL_CTX_ctrl(ctx, 123, i64::from(version), std::ptr::null_mut()) == 1
                    && SSL_CTX_ctrl(ctx, 124, i64::from(version), std::ptr::null_mut()) == 1
            };
            let selected = match std::ffi::CString::new(cipher.unwrap_or("DEFAULT:@SECLEVEL=0")) {
                Ok(value) => value,
                Err(_) => {
                    unsafe { SSL_CTX_free(ctx) };
                    return Err(TlsError::Handshake);
                }
            };
            let ciphers = unsafe {
                if version == 0x0304 && cipher.is_some() {
                    SSL_CTX_set_ciphersuites(ctx, selected.as_ptr())
                } else {
                    SSL_CTX_set_cipher_list(ctx, selected.as_ptr())
                }
            };
            if !configured || ciphers != 1 {
                unsafe {
                    SSL_CTX_free(ctx);
                }
                return Err(TlsError::Handshake);
            }
        }
        if let Err(error) = add_ca_certificates(ctx, ca_pem) {
            unsafe { SSL_CTX_free(ctx) };
            return Err(error);
        }
        let (mut npn, alpn): (Option<Box<NpnState>>, &[u8]) = match negotiation {
            Negotiation::None => (None, &[]),
            Negotiation::Alpn(bytes) => (None, bytes),
            Negotiation::Npn(state) => (Some(state), &[]),
        };
        if let Some(state) = npn.as_mut() {
            // NPN predates TLS 1.3. Restrict only the maximum version; keep the
            // default cipher/security policy and never send application data.
            if unsafe { SSL_CTX_ctrl(ctx, 124, 0x0303, std::ptr::null_mut()) } != 1 {
                unsafe { SSL_CTX_free(ctx) };
                return Err(TlsError::Handshake);
            }
            unsafe {
                SSL_CTX_set_next_proto_select_cb(
                    ctx,
                    npn_select,
                    (&mut **state as *mut NpnState).cast(),
                );
            }
        }
        let ssl = unsafe { SSL_new(ctx) };
        if ssl.is_null() {
            unsafe { SSL_CTX_free(ctx) };
            return Err(TlsError::Handshake);
        }
        let configured = unsafe {
            SSL_set_fd(ssl, owned.as_raw_fd()) == 1
                && (alpn.is_empty()
                    || SSL_set_alpn_protos(ssl, alpn.as_ptr(), alpn.len() as u32) == 0)
                && set_hostname(ssl, c_host.as_ptr())
                && (!verify
                    || if host.parse::<std::net::IpAddr>().is_ok() {
                        X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), c_host.as_ptr()) == 1
                    } else {
                        SSL_set1_host(ssl, c_host.as_ptr()) == 1
                    })
        };
        let connected = configured
            && loop {
                if let Some((deadline, active)) = budget.as_mut()
                    && (std::time::Instant::now() >= *deadline || !active())
                {
                    break false;
                }
                let result = unsafe { SSL_connect(ssl) };
                if result == 1 {
                    break true;
                }
                let error = unsafe { SSL_get_error(ssl, result) };
                if budget.is_none() || !matches!(error, 2 | 3) {
                    break false;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            };
        if !connected {
            let certificate = unsafe { SSL_get_verify_result(ssl) };
            unsafe {
                SSL_free(ssl);
                SSL_CTX_free(ctx);
            }
            return Err(if verify && certificate != 0 {
                TlsError::CertificateVerification(certificate)
            } else {
                TlsError::Handshake
            });
        }
        Ok(Self {
            _npn: npn,
            _fd: owned,
            ssl,
            ctx,
        })
    }
}

impl Read for TlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let size = buf.len().min(i32::MAX as usize) as i32;
        let read = unsafe { SSL_read(self.ssl, buf.as_mut_ptr(), size) };
        if read > 0 {
            return Ok(read as usize);
        }
        let error = unsafe { SSL_get_error(self.ssl, read) };
        if error == SSL_ERROR_ZERO_RETURN {
            return Ok(0);
        }
        if matches!(error, 2 | 3) {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        Err(io::Error::other(format!("TLS read failed ({error})")))
    }
}

impl Write for TlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let size = buf.len().min(i32::MAX as usize) as i32;
        let written = unsafe { SSL_write(self.ssl, buf.as_ptr(), size) };
        if written > 0 {
            return Ok(written as usize);
        }
        if matches!(unsafe { SSL_get_error(self.ssl, written) }, 2 | 3) {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        Err(io::Error::other("TLS write failed"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for TlsStream {
    fn drop(&mut self) {
        unsafe {
            SSL_free(self.ssl);
            SSL_CTX_free(self.ctx);
        }
    }
}

#[repr(C)]
struct Bio {
    _private: [u8; 0],
}
#[repr(C)]
struct SslCipher {
    _private: [u8; 0],
}
#[repr(C)]
struct X509 {
    _private: [u8; 0],
}
#[repr(C)]
struct X509Name {
    _private: [u8; 0],
}

unsafe extern "C" {
    fn BIO_new(method: *const ()) -> *mut Bio;
    fn BIO_s_mem() -> *const ();
    fn BIO_read(bio: *mut Bio, data: *mut u8, len: i32) -> i32;
    fn BIO_write(bio: *mut Bio, data: *const u8, len: i32) -> i32;
    fn BIO_ctrl(bio: *mut Bio, cmd: i32, larg: i64, parg: *mut ()) -> i64;
    fn SSL_set_bio(ssl: *mut Ssl, read: *mut Bio, write: *mut Bio);
    fn SSL_set_connect_state(ssl: *mut Ssl);
    fn SSL_do_handshake(ssl: *mut Ssl) -> i32;
    fn SSL_get_version(ssl: *const Ssl) -> *const i8;
    fn SSL_get_server_random(ssl: *const Ssl, out: *mut u8, length: usize) -> usize;
    fn SSL_get_current_cipher(ssl: *const Ssl) -> *const SslCipher;
    fn SSL_CIPHER_get_name(cipher: *const SslCipher) -> *const i8;
    fn SSL_get1_peer_certificate(ssl: *const Ssl) -> *mut X509;
    fn i2d_X509(cert: *mut X509, out: *mut *mut u8) -> i32;
    fn X509_free(cert: *mut X509);
    fn X509_get0_notBefore(cert: *const X509) -> *const ();
    fn X509_get0_notAfter(cert: *const X509) -> *const ();
    fn ASN1_TIME_set(value: *mut (), timestamp: i64) -> *mut ();
    fn ASN1_TIME_free(value: *mut ());
    fn ASN1_TIME_diff(days: *mut i32, seconds: *mut i32, from: *const (), to: *const ()) -> i32;
    fn X509_check_host(
        cert: *mut X509,
        name: *const i8,
        length: usize,
        flags: u32,
        peername: *mut *mut i8,
    ) -> i32;
    fn X509_check_ip_asc(cert: *mut X509, ip: *const i8, flags: u32) -> i32;
    fn X509_get_subject_name(cert: *const X509) -> *mut X509Name;
    fn X509_get_issuer_name(cert: *const X509) -> *mut X509Name;
    fn X509_NAME_oneline(name: *const X509Name, buf: *mut i8, size: i32) -> *mut i8;
}

const SSL_ERROR_WANT_READ: i32 = 2;
const BIO_CTRL_PENDING: i32 = 10;

impl TlsStream {
    pub fn negotiated_alpn(&self) -> Result<Option<String>, TlsError> {
        let mut data = std::ptr::null();
        let mut length = 0;
        unsafe { SSL_get0_alpn_selected(self.ssl, &mut data, &mut length) };
        if length == 0 {
            return Ok(None);
        }
        if length > 255 || data.is_null() {
            return Err(TlsError::Handshake);
        }
        let bytes = unsafe { std::slice::from_raw_parts(data, length as usize) };
        let value = std::str::from_utf8(bytes).map_err(|_| TlsError::Handshake)?;
        if value.chars().any(char::is_control) {
            return Err(TlsError::Handshake);
        }
        Ok(Some(value.to_owned()))
    }
    /// Copies a server-issued RFC 5077 session ticket from the live session.
    /// Empty when the peer did not issue a ticket (common for TLS 1.3-only or
    /// ticket-disabled peers). Ticket bytes are never logged by this helper.
    pub fn session_ticket(&self) -> Option<Vec<u8>> {
        unsafe {
            let session = SSL_get1_session(self.ssl);
            if session.is_null() {
                return None;
            }
            let mut pointer = std::ptr::null();
            let mut length = 0usize;
            SSL_SESSION_get0_ticket(session, &mut pointer, &mut length);
            let ticket = if length > 0 && length <= 8192 && !pointer.is_null() {
                Some(std::slice::from_raw_parts(pointer, length).to_vec())
            } else {
                None
            };
            SSL_SESSION_free(session);
            ticket.filter(|bytes| !bytes.is_empty())
        }
    }

    pub fn random_time_check(&self) -> crate::protocol_checks::ResultRow {
        let protocol = self.description().0;
        let mut random = [0u8; 32];
        // Reads only the public handshake random owned by this live SSL object;
        // no SSL_SESSION secret API, I/O, allocation or provider error-queue change.
        let length = unsafe { SSL_get_server_random(self.ssl, random.as_mut_ptr(), random.len()) };
        crate::native_tls_clock::assess(
            &protocol,
            (length == random.len()).then_some(random.as_slice()),
            crate::store::now(),
        )
    }
    pub fn key_exchange_check(&self) -> crate::protocol_checks::ResultRow {
        let protocol = self.description().0;
        // self owns the live SSL object and inspection never performs I/O or retains it.
        unsafe {
            crate::native_tls_params::inspect(
                || {
                    let mut key = std::ptr::null_mut::<std::ffi::c_void>();
                    let success = SSL_ctrl(
                        self.ssl,
                        109,
                        0,
                        (&mut key as *mut *mut std::ffi::c_void).cast(),
                    ) == 1;
                    (success, key)
                },
                &protocol,
            )
        }
    }
    pub fn description(&self) -> (String, String) {
        let protocol = unsafe { c_string(SSL_get_version(self.ssl)) };
        let cipher = unsafe {
            let cipher = SSL_get_current_cipher(self.ssl);
            if cipher.is_null() {
                String::new()
            } else {
                c_string(SSL_CIPHER_get_name(cipher))
            }
        };
        (protocol, cipher)
    }

    pub fn peer_certificate(&self, host: &str) -> Option<PeerCertificate> {
        let cert = unsafe { SSL_get1_peer_certificate(self.ssl) };
        if cert.is_null() {
            return None;
        }
        let der = unsafe {
            let length = i2d_X509(cert, std::ptr::null_mut());
            if length <= 0 || length > 65536 {
                X509_free(cert);
                return None;
            }
            let mut bytes = vec![0u8; length as usize];
            let mut pointer = bytes.as_mut_ptr();
            if i2d_X509(cert, &mut pointer) != length {
                X509_free(cert);
                return None;
            }
            bytes
        };
        let subject = unsafe { name_oneline(X509_get_subject_name(cert)) };
        let issuer = unsafe { name_oneline(X509_get_issuer_name(cert)) };
        let not_before = asn1_timestamp(unsafe { X509_get0_notBefore(cert) });
        let not_after = asn1_timestamp(unsafe { X509_get0_notAfter(cert) });
        let name_match = std::ffi::CString::new(host).ok().and_then(|name| {
            let result = unsafe {
                if host.parse::<std::net::IpAddr>().is_ok() {
                    X509_check_ip_asc(cert, name.as_ptr(), 0)
                } else {
                    X509_check_host(cert, name.as_ptr(), host.len(), 0, std::ptr::null_mut())
                }
            };
            if result < 0 { None } else { Some(result == 1) }
        });
        unsafe { X509_free(cert) };
        Some(PeerCertificate {
            der,
            subject,
            issuer,
            not_before,
            not_after,
            name_match,
        })
    }
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct CertificateInfo {
    pub sha256: String,
    /// Legacy certificate fingerprint for explicit operator-list compatibility.
    pub sha1: String,
    /// SHA-256 of the full DER SubjectPublicKeyInfo, independent of certificate renewal.
    pub public_key_sha256: String,
    pub subject: String,
    pub issuer: String,
    pub not_before: Option<i64>,
    pub not_after: Option<i64>,
    pub name_match: Option<bool>,
    pub serial_number_hex: String,
    pub signature_algorithm: String,
    pub public_key_algorithm: String,
    pub public_key_bits: Option<u32>,
    pub extensions: Vec<CertificateExtension>,
    pub metadata_complete: bool,
}
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct CertificateExtension {
    pub oid: String,
    pub critical: bool,
    pub value: String,
    /// Complete public extnValue octets, including unknown extension formats.
    pub der_hex: String,
}
impl CertificateInfo {
    pub fn valid_metadata(&self) -> bool {
        let display = |value: &str, limit: usize| {
            value.len() <= limit && !value.chars().any(char::is_control)
        };
        let hex = |value: &str| {
            value.len().is_multiple_of(2) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
        };
        let digest = self.sha256.is_empty()
            || self.sha256.len() == 64 && hex(&self.sha256)
            || self.sha256.len() == 95
                && self.sha256.split(':').count() == 32
                && self
                    .sha256
                    .split(':')
                    .all(|part| part.len() == 2 && hex(part));
        let mut encoded = self.sha256.len()
            + self.sha1.len()
            + self.public_key_sha256.len()
            + self.subject.len()
            + self.issuer.len()
            + self.serial_number_hex.len()
            + self.signature_algorithm.len()
            + self.public_key_algorithm.len();
        let mut extension_octets = 0usize;
        let mut rendered = 0usize;
        digest
            && (self.sha1.is_empty() || self.sha1.len() == 40 && hex(&self.sha1))
            && (self.public_key_sha256.is_empty()
                || self.public_key_sha256.len() == 64 && hex(&self.public_key_sha256))
            && display(&self.subject, 8192)
            && display(&self.issuer, 8192)
            && self.serial_number_hex.len() <= 256
            && hex(&self.serial_number_hex)
            && display(&self.signature_algorithm, 256)
            && display(&self.public_key_algorithm, 256)
            && self
                .public_key_bits
                .is_none_or(|bits| (1..=131072).contains(&bits))
            && self.extensions.len() <= 128
            && self.extensions.iter().all(|extension| {
                encoded += extension.oid.len() + extension.value.len() + extension.der_hex.len();
                extension_octets += extension.der_hex.len();
                rendered += extension.value.len();
                !extension.oid.is_empty()
                    && extension.oid.len() <= 255
                    && extension.oid.contains('.')
                    && extension.oid.split('.').all(|part| {
                        !part.is_empty()
                            && part.len() <= 20
                            && part.bytes().all(|byte| byte.is_ascii_digit())
                    })
                    && extension.value.len() <= 65536
                    && !extension.value.chars().any(|character| {
                        character.is_control() && character != '\n' && character != '\t'
                    })
                    && extension.der_hex.len() <= 131072
                    && hex(&extension.der_hex)
            })
            && encoded <= 262144
            && extension_octets <= 131072
            && rendered <= 65536
            && (!self.metadata_complete
                || !self.serial_number_hex.is_empty()
                    && !self.signature_algorithm.is_empty()
                    && !self.public_key_algorithm.is_empty()
                    && self.public_key_bits.is_some())
    }
}
#[path = "tls_certificate_details.rs"]
mod certificate_details;
#[path = "tls_cipher_catalog.rs"]
mod cipher_catalog;
pub use cipher_catalog::{CipherProfile, cipher_profiles};
fn asn1_timestamp(value: *const ()) -> Option<i64> {
    if value.is_null() {
        return None;
    }
    unsafe {
        let epoch = ASN1_TIME_set(std::ptr::null_mut(), 0);
        if epoch.is_null() {
            return None;
        }
        let (mut days, mut seconds) = (0, 0);
        let valid = ASN1_TIME_diff(&mut days, &mut seconds, epoch, value);
        ASN1_TIME_free(epoch);
        (valid == 1).then_some(i64::from(days) * 86400 + i64::from(seconds))
    }
}
pub struct PeerCertificate {
    pub not_before: Option<i64>,
    pub not_after: Option<i64>,
    pub name_match: Option<bool>,
    pub der: Vec<u8>,
    pub subject: String,
    pub issuer: String,
}
impl PeerCertificate {
    pub fn inventory(&self) -> CertificateInfo {
        let mut info = CertificateInfo {
            sha1: crate::digest::sha1(&self.der)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
            sha256: crate::digest::sha256(&self.der)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
            subject: self.subject.clone(),
            issuer: self.issuer.clone(),
            not_before: self.not_before,
            not_after: self.not_after,
            name_match: self.name_match,
            ..Default::default()
        };
        certificate_details::fill(&self.der, &mut info);
        info
    }
}

fn c_string(pointer: *const i8) -> String {
    if pointer.is_null() {
        return String::new();
    }
    unsafe {
        std::ffi::CStr::from_ptr(pointer)
            .to_string_lossy()
            .into_owned()
    }
}

fn name_oneline(name: *const X509Name) -> String {
    if name.is_null() {
        return String::new();
    }
    let mut buffer = [0i8; 512];
    let written = unsafe { X509_NAME_oneline(name, buffer.as_mut_ptr(), buffer.len() as i32) };
    if written.is_null() {
        return String::new();
    }
    c_string(buffer.as_ptr())
}

/// TDS prelogin carries the handshake; application data is raw TLS afterwards.
pub struct TdsTls {
    ssl: *mut Ssl,
    ctx: *mut SslCtx,
    incoming: *mut Bio,
    outgoing: *mut Bio,
    stream: TcpStream,
    pending: Vec<u8>,
    pending_at: usize,
}

unsafe impl Send for TdsTls {}

impl TdsTls {
    pub fn handshake(
        stream: TcpStream,
        host: &str,
        ca_pem: &str,
        deadline: std::time::Instant,
        active: &mut dyn FnMut() -> bool,
    ) -> Result<Self, TlsError> {
        let c_host = std::ffi::CString::new(host).map_err(|_| TlsError::Handshake)?;
        let control = stream.try_clone().map_err(TlsError::Io)?;
        let ctx = unsafe { SSL_CTX_new(TLS_client_method()) };
        if ctx.is_null() {
            return Err(TlsError::Handshake);
        }
        unsafe {
            SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, std::ptr::null());
            SSL_CTX_set_default_verify_paths(ctx);
        }
        if let Err(error) = add_ca_certificates(ctx, ca_pem) {
            unsafe { SSL_CTX_free(ctx) };
            return Err(error);
        }
        let ssl = unsafe { SSL_new(ctx) };
        if ssl.is_null() {
            unsafe { SSL_CTX_free(ctx) };
            return Err(TlsError::Handshake);
        }
        let incoming = unsafe { BIO_new(BIO_s_mem()) };
        let outgoing = unsafe { BIO_new(BIO_s_mem()) };
        if incoming.is_null() || outgoing.is_null() {
            unsafe {
                if !incoming.is_null() {
                    BIO_free(incoming);
                }
                if !outgoing.is_null() {
                    BIO_free(outgoing);
                }
                SSL_free(ssl);
                SSL_CTX_free(ctx);
            }
            return Err(TlsError::Handshake);
        }
        unsafe {
            SSL_set_bio(ssl, incoming, outgoing);
            SSL_set_connect_state(ssl);
        }
        // Own all OpenSSL resources before any remaining fallible operation.
        let mut secured = Self {
            ssl,
            ctx,
            incoming,
            outgoing,
            stream,
            pending: Vec::new(),
            pending_at: 0,
        };
        let configured = unsafe {
            if host.parse::<std::net::IpAddr>().is_ok() {
                X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), c_host.as_ptr()) == 1
            } else {
                set_hostname(ssl, c_host.as_ptr()) && SSL_set1_host(ssl, c_host.as_ptr()) == 1
            }
        };
        if !configured {
            return Err(TlsError::Handshake);
        }
        {
            let mut channel = crate::native_audit_io::Stream::new(
                &mut secured.stream,
                &control,
                deadline,
                active,
            );
            let mut budget = 65536usize;
            let mut complete = false;
            for _ in 0..64 {
                let result = unsafe { SSL_do_handshake(ssl) };
                // SSL_get_error must precede every intervening OpenSSL/BIO call.
                let handshake_error = if result == 1 {
                    0
                } else {
                    unsafe { SSL_get_error(ssl, result) }
                };
                let pending = drain_bio(outgoing).map_err(TlsError::Io)?;
                if !pending.is_empty() {
                    for (index, chunk) in pending.chunks(4088).enumerate() {
                        let length = chunk.len() + 8;
                        budget = budget.checked_sub(length).ok_or(TlsError::Handshake)?;
                        let mut packet = vec![
                            0x12,
                            0,
                            (length >> 8) as u8,
                            length as u8,
                            0,
                            0,
                            (index + 1) as u8,
                            0,
                        ];
                        packet[1] = u8::from((index + 1) * 4088 >= pending.len());
                        packet.extend_from_slice(chunk);
                        channel.send(&packet).map_err(|_| TlsError::Handshake)?;
                    }
                }
                if result == 1 {
                    complete = true;
                    break;
                }
                if handshake_error != SSL_ERROR_WANT_READ {
                    return Err(if unsafe { SSL_get_verify_result(ssl) } != 0 {
                        TlsError::Certificate
                    } else {
                        TlsError::Handshake
                    });
                }
                let mut spid = None;
                let mut ended = false;
                for _ in 0..16 {
                    let mut header = [0u8; 8];
                    channel
                        .exact(&mut header)
                        .map_err(|_| TlsError::Handshake)?;
                    let length = u16::from_be_bytes([header[2], header[3]]) as usize;
                    let current_spid = [header[4], header[5]];
                    if header[0] != 0x12
                        || header[1] > 1
                        || !(9..=16384).contains(&length)
                        || spid.is_some_and(|id| id != current_spid)
                    {
                        return Err(TlsError::Handshake);
                    }
                    spid = Some(current_spid);
                    budget = budget.checked_sub(length).ok_or(TlsError::Handshake)?;
                    let mut body = vec![0; length - 8];
                    channel.exact(&mut body).map_err(|_| TlsError::Handshake)?;
                    if unsafe { BIO_write(incoming, body.as_ptr(), body.len() as i32) }
                        != body.len() as i32
                    {
                        return Err(TlsError::Handshake);
                    }
                    if header[1] == 1 {
                        ended = true;
                        break;
                    }
                }
                if !ended {
                    return Err(TlsError::Handshake);
                }
            }
            if !complete {
                return Err(TlsError::Handshake);
            }
        }
        Ok(secured)
    }

    // Ciphertext survives short writes/timeouts. Plaintext accepted by SSL_write
    // must never be submitted again merely because the underlying socket stalled.
    fn flush_pending_step(&mut self) -> io::Result<()> {
        flush_ciphertext_step(&mut self.stream, &mut self.pending, &mut self.pending_at)
    }
    fn collect_outgoing(&mut self) -> io::Result<()> {
        let pending = drain_bio(self.outgoing)?;
        if self.pending.len() + pending.len() > 65536 {
            return Err(io::Error::other("TLS output budget exceeded"));
        }
        self.pending.extend_from_slice(&pending);
        Ok(())
    }
}

impl Read for TdsTls {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.flush_pending_step()?;
        // At most one transport read per call so the caller can recheck its
        // absolute deadline and cancellation even during slow TLS records.
        for attempt in 0..2 {
            let read = unsafe { SSL_read(self.ssl, buf.as_mut_ptr(), buf.len().min(16384) as i32) };
            let error = if read <= 0 {
                unsafe { SSL_get_error(self.ssl, read) }
            } else {
                0
            };
            self.collect_outgoing()?;
            if read > 0 {
                return Ok(read as usize);
            }
            if error == SSL_ERROR_ZERO_RETURN {
                return Ok(0);
            }
            if error != SSL_ERROR_WANT_READ {
                return Err(io::Error::other("TLS read failed"));
            }
            self.flush_pending_step()?;
            if attempt == 1 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let mut chunk = [0u8; 16384];
            let count = self.stream.read(&mut chunk)?;
            if count == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            if unsafe { BIO_write(self.incoming, chunk.as_ptr(), count as i32) } != count as i32 {
                return Err(io::Error::other("TLS buffer write failed"));
            }
        }
        Err(io::ErrorKind::WouldBlock.into())
    }
}

impl Write for TdsTls {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.flush_pending_step()?;
        let written = unsafe { SSL_write(self.ssl, buf.as_ptr(), buf.len().min(16384) as i32) };
        if written <= 0 {
            return Err(io::Error::other("TLS write failed"));
        }
        self.collect_outgoing()?;
        Ok(written as usize)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.flush_pending_step()?;
        self.stream.flush()
    }
}

impl Drop for TdsTls {
    fn drop(&mut self) {
        unsafe {
            SSL_free(self.ssl);
            SSL_CTX_free(self.ctx);
        }
    }
}

fn flush_ciphertext_step(
    stream: &mut impl Write,
    pending: &mut Vec<u8>,
    at: &mut usize,
) -> io::Result<()> {
    if *at < pending.len() {
        let count = stream.write(&pending[*at..])?;
        if count == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        *at += count;
        if *at < pending.len() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        pending.clear();
        *at = 0;
    }
    Ok(())
}

fn drain_bio(bio: *mut Bio) -> io::Result<Vec<u8>> {
    let pending = unsafe { BIO_ctrl(bio, BIO_CTRL_PENDING, 0, std::ptr::null_mut()) };
    if pending <= 0 {
        return Ok(Vec::new());
    }
    if pending > 65536 {
        return Err(io::Error::other("TLS output budget exceeded"));
    }
    let mut bytes = vec![0u8; pending as usize];
    let read = unsafe { BIO_read(bio, bytes.as_mut_ptr(), pending as i32) };
    if read != pending as i32 {
        return Err(io::Error::other("TLS buffer read failed"));
    }
    Ok(bytes)
}

fn set_hostname(ssl: *mut Ssl, name: *const i8) -> bool {
    // SSL_set_tlsext_host_name is a macro over SSL_ctrl in OpenSSL headers.
    const SSL_CTRL_SET_TLSEXT_HOSTNAME: i32 = 55;
    unsafe { SSL_ctrl(ssl, SSL_CTRL_SET_TLSEXT_HOSTNAME, 0, name as *mut ()) == 1 }
}

fn prepend(mut stream: TcpStream, prefix: &[u8]) -> io::Result<i32> {
    use std::os::unix::net::UnixStream;
    let (local, mut remote) = UnixStream::pair()?;
    let _ = local.set_read_timeout(stream.read_timeout()?);
    let _ = local.set_write_timeout(stream.write_timeout()?);
    let prefix = prefix.to_vec();
    let mut tcp_reader = stream.try_clone()?;
    let mut socket_reader = remote.try_clone()?;
    std::thread::spawn(move || {
        let _ = remote.write_all(&prefix);
        let _ = io::copy(&mut tcp_reader, &mut remote);
    });
    std::thread::spawn(move || {
        let _ = io::copy(&mut socket_reader, &mut stream);
    });
    Ok(local.into_raw_fd())
}

#[cfg(test)]
mod inventory_tests {
    use super::*;
    #[test]
    fn tds_ciphertext_survives_partial_writes_and_timeouts_without_duplicate_bytes() {
        struct Writer {
            bytes: Vec<u8>,
            calls: usize,
        }
        impl Write for Writer {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.calls += 1;
                if self.calls == 2 {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                let count = bytes.len().min(2);
                self.bytes.extend_from_slice(&bytes[..count]);
                Ok(count)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut writer = Writer {
            bytes: vec![],
            calls: 0,
        };
        let mut pending = vec![1, 2, 3, 4, 5];
        let mut at = 0;
        assert_eq!(
            flush_ciphertext_step(&mut writer, &mut pending, &mut at)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(at, 2);
        assert_eq!(
            flush_ciphertext_step(&mut writer, &mut pending, &mut at)
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(at, 2);
        assert_eq!(pending, [1, 2, 3, 4, 5]);
        assert_eq!(
            flush_ciphertext_step(&mut writer, &mut pending, &mut at)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(at, 4);
        flush_ciphertext_step(&mut writer, &mut pending, &mut at).unwrap();
        assert_eq!(writer.bytes, [1, 2, 3, 4, 5]);
        assert!(pending.is_empty());
        assert_eq!(at, 0);
    }
    #[test]
    fn npn_callback_owns_bounded_protocol_names_and_rejects_malformed_or_repeated_lists() {
        let wire = b"\x02h2\x08http/1.1";
        assert_eq!(npn_protocols(wire).unwrap(), ["h2", "http/1.1"]);
        for invalid in [
            vec![],
            vec![0],
            b"\x02h".to_vec(),
            b"\x02h2\x02h2".to_vec(),
            b"\x03a\0b".to_vec(),
        ] {
            assert!(npn_protocols(&invalid).is_err());
        }
        let mut repeated = Vec::new();
        for _ in 0..33 {
            repeated.extend([1, b'x']);
        }
        assert!(npn_protocols(&repeated).is_err());
        let mut state = Box::<NpnState>::default();
        let mut selected = std::ptr::null_mut();
        let mut length = 0;
        let input = wire.to_vec();
        let status = unsafe {
            npn_select(
                std::ptr::null_mut(),
                &mut selected,
                &mut length,
                input.as_ptr(),
                input.len() as u32,
                (&mut *state as *mut NpnState).cast(),
            )
        };
        assert_eq!(status, 0);
        drop(input);
        assert_eq!(length, 2);
        assert_eq!(
            unsafe { std::slice::from_raw_parts(selected, length as usize) },
            b"h2"
        );
        assert_eq!(state.protocols, ["h2", "http/1.1"]);
        assert_eq!(
            unsafe {
                npn_select(
                    std::ptr::null_mut(),
                    &mut selected,
                    &mut length,
                    wire.as_ptr(),
                    wire.len() as u32,
                    (&mut *state as *mut NpnState).cast(),
                )
            },
            2
        );
    }
    #[test]
    fn alpn_offers_use_bounded_length_prefixed_names_and_reject_invalid_inputs() {
        assert_eq!(
            alpn_wire(&["h2", "http/1.1"]).unwrap(),
            b"\x02h2\x08http/1.1"
        );
        assert!(alpn_wire(&[]).unwrap().is_empty());
        for protocols in [vec![""], vec!["bad\0name"], vec!["protocol"; 65]] {
            assert!(alpn_wire(&protocols).is_err());
        }
        let long = "x".repeat(256);
        assert!(alpn_wire(&[&long]).is_err());
        let maximum = "x".repeat(255);
        assert_eq!(alpn_wire(&vec![maximum.as_str(); 64]).unwrap().len(), 16384);
    }
    #[test]
    fn asn1_validity_timestamps_preserve_epoch_and_pre_epoch_dates() {
        assert_eq!(asn1_timestamp(std::ptr::null()), None);
        for expected in [-86400, 0, 1_800_000_000, 4_102_444_800] {
            let value = unsafe { ASN1_TIME_set(std::ptr::null_mut(), expected) };
            assert!(!value.is_null());
            assert_eq!(asn1_timestamp(value), Some(expected));
            unsafe { ASN1_TIME_free(value) };
        }
    }
}

#[cfg(test)]
mod trust_tests {
    use super::*;
    #[test]
    #[ignore = "requires openssl, python3 and loopback TLS sockets"]
    fn tls_unexpected_transport_eof_is_an_error_instead_of_a_clean_message_boundary() {
        use std::{
            io::BufRead,
            process::{Command, Stdio},
            time::Duration,
        };
        let directory = std::env::temp_dir().join(crate::operations::id("cumo-tls-eof"));
        std::fs::create_dir_all(&directory).unwrap();
        let generated = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-keyout",
                "key.pem",
                "-out",
                "cert.pem",
            ])
            .current_dir(&directory)
            .output()
            .unwrap();
        assert!(generated.status.success());
        let program = r#"
import os,socket,ssl
c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);c.load_cert_chain('cert.pem','key.pem')
s=socket.socket();s.bind(('127.0.0.1',0));s.listen(1);s.settimeout(5)
print(s.getsockname()[1],flush=True)
x,_=s.accept();x.settimeout(3)
t=c.wrap_socket(x,server_side=True);t.sendall(b'fixture')
os.close(t.detach())
"#;
        let mut child = Command::new("python3")
            .args(["-c", program])
            .current_dir(&directory)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut port = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut port)
            .unwrap();
        let socket = TcpStream::connect(format!("127.0.0.1:{}", port.trim())).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut tls = TlsStream::wrap_socket(socket, "localhost", false, &[]).unwrap();
        let mut body = [0; 7];
        tls.read_exact(&mut body).unwrap();
        let boundary = tls.read(&mut [0]);
        assert!(child.wait().unwrap().success());
        std::fs::remove_dir_all(directory).unwrap();
        assert_eq!(&body, b"fixture");
        assert!(
            boundary.is_err(),
            "an unexpected TLS EOF must not be accepted as a clean message end"
        );
    }
    #[test]
    fn inventory_handshake_honors_cancellation_on_a_silent_peer() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .unwrap();
            let mut bytes = [0; 4096];
            while let Ok(n) = socket.read(&mut bytes) {
                if n == 0 {
                    break;
                }
            }
        });
        let socket = TcpStream::connect(address).unwrap();
        let mut calls = 0;
        let result = TlsStream::wrap_socket_cancellable(
            socket,
            "localhost",
            std::time::Instant::now() + std::time::Duration::from_secs(1),
            || {
                calls += 1;
                calls < 3
            },
        );
        assert!(result.is_err());
        assert_eq!(calls, 3);
        server.join().unwrap();
    }
    #[test]
    fn ca_input_rejects_keys_malformed_and_oversized_pem() {
        for pem in [
            "-----BEGIN PRIVATE KEY-----",
            "-----BEGIN CERTIFICATE-----\nbad\n-----END CERTIFICATE-----",
            &"x".repeat(65537),
        ] {
            assert!(validate_ca_certificates(pem).is_err());
        }
        assert!(validate_ca_certificates("").is_ok());
    }
    #[test]
    #[ignore = "requires openssl, python3 and loopback sockets"]
    fn assessment_ca_verifies_dns_and_ip_without_changing_system_trust() {
        use std::io::BufRead;
        use std::process::{Command, Stdio};
        let dir = std::env::temp_dir().join(format!("cumo-ca-fixture-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let generated = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=dc.example.test",
                "-addext",
                "subjectAltName=DNS:dc.example.test,IP:127.0.0.1",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-keyout",
                "key.pem",
                "-out",
                "cert.pem",
            ])
            .current_dir(&dir)
            .output()
            .unwrap();
        assert!(generated.status.success());
        let ca = std::fs::read_to_string(dir.join("cert.pem")).unwrap();
        validate_ca_certificates(&ca).unwrap();
        let script = r#"
import socket,ssl
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('cert.pem','key.pem')
s=socket.socket();s.bind(('127.0.0.1',0));s.listen(4);s.settimeout(10)
print(s.getsockname()[1],flush=True)
for _ in range(4):
 c,_=s.accept()
 try:
  with ctx.wrap_socket(c,server_side=True) as t: t.recv(1)
 except ssl.SSLError: c.close()
"#;
        let mut child = Command::new("python3")
            .args(["-c", script])
            .current_dir(&dir)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut port = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut port)
            .unwrap();
        let port: u16 = port.trim().parse().unwrap();
        for (host, trust, success) in [
            ("dc.example.test", ca.as_str(), true),
            ("wrong.example.test", ca.as_str(), false),
            ("dc.example.test", "", false),
            ("127.0.0.1", ca.as_str(), true),
        ] {
            let stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .unwrap();
            stream
                .set_write_timeout(Some(std::time::Duration::from_secs(2)))
                .unwrap();
            let result = TlsStream::wrap_socket_with_ca(stream, host, trust);
            assert_eq!(result.is_ok(), success, "host={host}");
            if let Ok(mut tls) = result {
                tls.write_all(b"x").unwrap();
            }
        }
        assert!(child.wait().unwrap().success());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
