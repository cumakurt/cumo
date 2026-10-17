// SPDX-License-Identifier: AGPL-3.0-only
//! Verified and inventory TLS built on the system OpenSSL library.
use std::{
    io::{self, Read, Write},
    net::TcpStream,
    os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd},
};

#[derive(Debug)]
pub enum TlsError {
    Certificate,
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
struct SslMethod {
    _private: [u8; 0],
}

unsafe extern "C" {
    fn TLS_client_method() -> *const SslMethod;
    fn SSL_CTX_new(method: *const SslMethod) -> *mut SslCtx;
    fn SSL_CTX_free(ctx: *mut SslCtx);
    fn SSL_CTX_set_verify(ctx: *mut SslCtx, mode: i32, callback: *const ());
    fn SSL_CTX_set_default_verify_paths(ctx: *mut SslCtx) -> i32;
    fn SSL_new(ctx: *mut SslCtx) -> *mut Ssl;
    fn SSL_free(ssl: *mut Ssl);
    fn SSL_set_fd(ssl: *mut Ssl, fd: i32) -> i32;
    fn SSL_ctrl(ssl: *mut Ssl, cmd: i32, larg: i64, parg: *mut ()) -> i64;
    fn SSL_set1_host(ssl: *mut Ssl, hostname: *const i8) -> i32;
    fn SSL_connect(ssl: *mut Ssl) -> i32;
    fn SSL_read(ssl: *mut Ssl, buf: *mut u8, num: i32) -> i32;
    fn SSL_write(ssl: *mut Ssl, buf: *const u8, num: i32) -> i32;
    fn SSL_get_error(ssl: *const Ssl, ret: i32) -> i32;
    fn SSL_get_verify_result(ssl: *const Ssl) -> i64;
}

pub struct TlsStream {
    _fd: OwnedFd,
    ssl: *mut Ssl,
    ctx: *mut SslCtx,
}

unsafe impl Send for TlsStream {}

impl TlsStream {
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
        Self::wrap_fd(fd, host, verify)
    }

    fn wrap_fd(fd: i32, host: &str, verify: bool) -> Result<Self, TlsError> {
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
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
        let ssl = unsafe { SSL_new(ctx) };
        if ssl.is_null() {
            unsafe { SSL_CTX_free(ctx) };
            return Err(TlsError::Handshake);
        }
        let c_host = std::ffi::CString::new(host).map_err(|_| TlsError::Handshake)?;
        let connected = unsafe {
            SSL_set_fd(ssl, owned.as_raw_fd()) == 1
                && set_hostname(ssl, c_host.as_ptr())
                && (!verify || SSL_set1_host(ssl, c_host.as_ptr()) == 1)
                && SSL_connect(ssl) == 1
        };
        if !connected {
            let certificate = unsafe { verify && SSL_get_verify_result(ssl) != 0 };
            unsafe {
                SSL_free(ssl);
                SSL_CTX_free(ctx);
            }
            return Err(if certificate {
                TlsError::Certificate
            } else {
                TlsError::Handshake
            });
        }
        Ok(Self {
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
        if error == SSL_ERROR_ZERO_RETURN || read == 0 {
            return Ok(0);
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
        let _ = unsafe { SSL_get_error(self.ssl, written) };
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
            if length <= 0 {
                X509_free(cert);
                return None;
            }
            let mut bytes = vec![0u8; length as usize];
            let mut pointer = bytes.as_mut_ptr();
            i2d_X509(cert, &mut pointer);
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
    pub subject: String,
    pub issuer: String,
    pub not_before: Option<i64>,
    pub not_after: Option<i64>,
    pub name_match: Option<bool>,
}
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
}

unsafe impl Send for TdsTls {}

impl TdsTls {
    pub fn handshake(mut stream: TcpStream, host: &str) -> Result<Self, TlsError> {
        let ctx = unsafe { SSL_CTX_new(TLS_client_method()) };
        if ctx.is_null() {
            return Err(TlsError::Handshake);
        }
        unsafe {
            SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, std::ptr::null());
            SSL_CTX_set_default_verify_paths(ctx);
        }
        let ssl = unsafe { SSL_new(ctx) };
        if ssl.is_null() {
            unsafe { SSL_CTX_free(ctx) };
            return Err(TlsError::Handshake);
        }
        let incoming = unsafe { BIO_new(BIO_s_mem()) };
        let outgoing = unsafe { BIO_new(BIO_s_mem()) };
        if incoming.is_null() || outgoing.is_null() {
            unsafe { SSL_free(ssl) };
            unsafe { SSL_CTX_free(ctx) };
            return Err(TlsError::Handshake);
        }
        let c_host = std::ffi::CString::new(host).map_err(|_| TlsError::Handshake)?;
        unsafe {
            SSL_set_bio(ssl, incoming, outgoing);
            SSL_set_connect_state(ssl);
            set_hostname(ssl, c_host.as_ptr());
            SSL_set1_host(ssl, c_host.as_ptr());
        }
        loop {
            let result = unsafe { SSL_do_handshake(ssl) };
            if result == 1 {
                let pending = drain_bio(outgoing).map_err(TlsError::Io)?;
                if !pending.is_empty() {
                    write_tds(&mut stream, 0x12, &pending).map_err(TlsError::Io)?;
                }
                break;
            }
            let error = unsafe { SSL_get_error(ssl, result) };
            if error != SSL_ERROR_WANT_READ {
                let certificate = unsafe { SSL_get_verify_result(ssl) != 0 };
                unsafe { SSL_free(ssl) };
                unsafe { SSL_CTX_free(ctx) };
                return Err(if certificate {
                    TlsError::Certificate
                } else {
                    TlsError::Handshake
                });
            }
            let pending = drain_bio(outgoing).map_err(TlsError::Io)?;
            if !pending.is_empty() {
                write_tds(&mut stream, 0x12, &pending).map_err(TlsError::Io)?;
            }
            let header = read_exact(&mut stream, 8).map_err(TlsError::Io)?;
            let length = u16::from_be_bytes([header[2], header[3]]) as usize;
            if !(8..=65536).contains(&length) {
                unsafe { SSL_free(ssl) };
                unsafe { SSL_CTX_free(ctx) };
                return Err(TlsError::Handshake);
            }
            let body = read_exact(&mut stream, length - 8).map_err(TlsError::Io)?;
            let written = unsafe { BIO_write(incoming, body.as_ptr(), body.len() as i32) };
            if written <= 0 {
                unsafe { SSL_free(ssl) };
                unsafe { SSL_CTX_free(ctx) };
                return Err(TlsError::Handshake);
            }
        }
        Ok(Self {
            ssl,
            ctx,
            incoming,
            outgoing,
            stream,
        })
    }
}

impl Read for TdsTls {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let size = buf.len().min(i32::MAX as usize) as i32;
            let read = unsafe { SSL_read(self.ssl, buf.as_mut_ptr(), size) };
            if read > 0 {
                return Ok(read as usize);
            }
            let error = unsafe { SSL_get_error(self.ssl, read) };
            if error == SSL_ERROR_WANT_READ {
                let mut chunk = [0u8; 16384];
                let count = self.stream.read(&mut chunk)?;
                if count == 0 {
                    return Ok(0);
                }
                let written = unsafe { BIO_write(self.incoming, chunk.as_ptr(), count as i32) };
                if written <= 0 {
                    return Err(io::Error::other("TLS buffer write failed"));
                }
                continue;
            }
            if error == SSL_ERROR_ZERO_RETURN {
                return Ok(0);
            }
            return Err(io::Error::other("TLS read failed"));
        }
    }
}

impl Write for TdsTls {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let size = buf.len().min(i32::MAX as usize) as i32;
        let written = unsafe { SSL_write(self.ssl, buf.as_ptr(), size) };
        if written <= 0 {
            return Err(io::Error::other("TLS write failed"));
        }
        let pending = drain_bio(self.outgoing)?;
        if !pending.is_empty() {
            self.stream.write_all(&pending)?;
        }
        Ok(written as usize)
    }

    fn flush(&mut self) -> io::Result<()> {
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

fn drain_bio(bio: *mut Bio) -> io::Result<Vec<u8>> {
    let pending = unsafe { BIO_ctrl(bio, BIO_CTRL_PENDING, 0, std::ptr::null_mut()) };
    if pending <= 0 {
        return Ok(Vec::new());
    }
    let mut bytes = vec![0u8; pending as usize];
    let read = unsafe { BIO_read(bio, bytes.as_mut_ptr(), pending as i32) };
    if read < 0 {
        return Err(io::Error::other("TLS buffer read failed"));
    }
    bytes.truncate(read as usize);
    Ok(bytes)
}

fn write_tds(stream: &mut TcpStream, packet_type: u8, payload: &[u8]) -> io::Result<()> {
    let length = 8 + payload.len();
    let mut header = [0u8; 8];
    header[0] = packet_type;
    header[1] = 1;
    header[2..4].copy_from_slice(&(length as u16).to_be_bytes());
    header[6] = 1;
    stream.write_all(&header)?;
    stream.write_all(payload)
}

fn read_exact(stream: &mut TcpStream, size: usize) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0u8; size];
    stream.read_exact(&mut bytes)?;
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
