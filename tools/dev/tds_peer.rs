// SPDX-License-Identifier: AGPL-3.0-only
//! Independent TDS wire fixture with actual TLS records and a fixed read-only SQL allowlist.
use crate::tls_peer::Context;
use std::{
    ffi::{c_int, c_void},
    io::{self, BufRead, Read, Write},
    net::{TcpListener, TcpStream},
    ptr,
    time::Duration,
};
unsafe extern "C" {
    fn BIO_s_mem() -> *const c_void;
    fn BIO_new(method: *const c_void) -> *mut c_void;
    fn BIO_ctrl(bio: *mut c_void, command: c_int, value: isize, arg: *mut c_void) -> isize;
    fn BIO_read(bio: *mut c_void, output: *mut c_void, len: c_int) -> c_int;
    fn BIO_write(bio: *mut c_void, input: *const c_void, len: c_int) -> c_int;
    fn SSL_new(ctx: *mut c_void) -> *mut c_void;
    fn SSL_set_bio(ssl: *mut c_void, input: *mut c_void, output: *mut c_void);
    fn SSL_set_accept_state(ssl: *mut c_void);
    fn SSL_do_handshake(ssl: *mut c_void) -> c_int;
    fn SSL_get_error(ssl: *const c_void, result: c_int) -> c_int;
    fn SSL_free(ssl: *mut c_void);
    fn SSL_read(ssl: *mut c_void, buf: *mut c_void, len: c_int) -> c_int;
    fn SSL_write(ssl: *mut c_void, buf: *const c_void, len: c_int) -> c_int;
}
fn exact(peer: &mut impl Read, size: usize) -> io::Result<Vec<u8>> {
    let mut out = vec![0; size];
    peer.read_exact(&mut out)?;
    Ok(out)
}
fn message(peer: &mut impl Read, kind: u8) -> io::Result<Vec<u8>> {
    let h = exact(peer, 8)?;
    assert_eq!(h[0], kind);
    assert_eq!(h[1], 1);
    let size = u16::from_be_bytes([h[2], h[3]]) as usize;
    assert!((8..=4096).contains(&size));
    exact(peer, size - 8)
}
fn packet(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind, 1];
    out.extend(((body.len() + 8) as u16).to_be_bytes());
    out.extend([0, 37, 1, 0]);
    out.extend(body);
    out
}
struct Tls {
    ssl: *mut c_void,
    input: *mut c_void,
    output: *mut c_void,
    peer: TcpStream,
}
impl Drop for Tls {
    fn drop(&mut self) {
        unsafe {
            SSL_free(self.ssl);
        }
    }
}
impl Tls {
    fn new(ctx: &Context, peer: TcpStream) -> Self {
        unsafe {
            let ssl = SSL_new(ctx.ctx);
            let input = BIO_new(BIO_s_mem());
            let output = BIO_new(BIO_s_mem());
            assert!(!ssl.is_null() && !input.is_null() && !output.is_null());
            SSL_set_bio(ssl, input, output);
            SSL_set_accept_state(ssl);
            Self {
                ssl,
                input,
                output,
                peer,
            }
        }
    }
    fn pending(&mut self, wrapped: bool) -> io::Result<()> {
        while unsafe { BIO_ctrl(self.output, 10, 0, ptr::null_mut()) } > 0 {
            let mut bytes = [0; 16384];
            let n =
                unsafe { BIO_read(self.output, bytes.as_mut_ptr().cast(), bytes.len() as c_int) };
            assert!(n > 0);
            if wrapped {
                self.peer.write_all(&packet(0x12, &bytes[..n as usize]))?;
            } else {
                self.peer.write_all(&bytes[..n as usize])?;
            }
        }
        Ok(())
    }
    fn feed(&mut self, wrapped: bool) -> io::Result<()> {
        let bytes = if wrapped {
            message(&mut self.peer, 0x12)?
        } else {
            let mut bytes = vec![0; 16384];
            let n = self.peer.read(&mut bytes)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Truncated TLS fixture",
                ));
            }
            bytes.truncate(n);
            bytes
        };
        assert_eq!(
            unsafe { BIO_write(self.input, bytes.as_ptr().cast(), bytes.len() as c_int) },
            bytes.len() as c_int
        );
        Ok(())
    }
    fn handshake(&mut self) -> io::Result<()> {
        loop {
            let n = unsafe { SSL_do_handshake(self.ssl) };
            self.pending(true)?;
            if n == 1 {
                return Ok(());
            }
            if unsafe { SSL_get_error(self.ssl, n) } != 2 {
                return Err(io::Error::other("TLS fixture handshake rejected"));
            }
            self.feed(true)?;
        }
    }
}
impl Read for Tls {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let n = unsafe { SSL_read(self.ssl, buf.as_mut_ptr().cast(), buf.len() as c_int) };
            self.pending(false)?;
            if n > 0 {
                return Ok(n as usize);
            }
            if unsafe { SSL_get_error(self.ssl, n) } != 2 {
                return Err(io::Error::other("TLS fixture record rejected"));
            }
            self.feed(false)?;
        }
    }
}
impl Write for Tls {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = unsafe { SSL_write(self.ssl, buf.as_ptr().cast(), buf.len() as c_int) };
        if n <= 0 {
            return Err(io::Error::other("TLS fixture send failed"));
        }
        self.pending(false)?;
        Ok(n as usize)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.pending(false)
    }
}
fn done(status: u16, count: u64) -> Vec<u8> {
    let mut out = vec![0xfd];
    out.extend(status.to_le_bytes());
    out.extend([0; 2]);
    out.extend(count.to_le_bytes());
    out
}
fn utf16(value: &str) -> Vec<u8> {
    value.encode_utf16().flat_map(u16::to_le_bytes).collect()
}
fn decode(bytes: &[u8]) -> String {
    String::from_utf16(
        &bytes
            .chunks_exact(2)
            .map(|v| u16::from_le_bytes([v[0], v[1]]))
            .collect::<Vec<_>>(),
    )
    .unwrap()
}
fn reply(columns: &[serde_json::Value], values: &[serde_json::Value]) -> Vec<u8> {
    let mut out = vec![0x81];
    out.extend((columns.len() as u16).to_le_bytes());
    for alias in columns {
        let alias = alias.as_str().unwrap();
        out.extend([0, 0, 0, 0, 1, 0, 0xe7, 0, 1, 9, 4, 0xd0, 0, 0]);
        out.push(alias.len() as u8);
        out.extend(utf16(alias));
    }
    out.push(0xd2);
    out.push(
        values
            .iter()
            .enumerate()
            .filter(|(_, v)| v.is_null())
            .fold(0, |bits, (i, _)| bits | (1 << i)),
    );
    for value in values {
        if let Some(value) = value.as_str() {
            let bytes = utf16(value);
            out.extend((bytes.len() as u16).to_le_bytes());
            out.extend(bytes);
        }
    }
    out.extend(done(0x10, 1));
    out
}
pub fn run() -> Result<(), String> {
    let mut config = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut config)
        .map_err(|e| e.to_string())?;
    let config: serde_json::Value = serde_json::from_str(&config).map_err(|e| e.to_string())?;
    let mut ctx = Context::new("cert.pem", "key.pem").map_err(|e| e.to_string())?;
    ctx.version(0x303);
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    println!(
        "{}",
        listener.local_addr().map_err(|e| e.to_string())?.port()
    );
    std::io::stdout().flush().map_err(|e| e.to_string())?;
    let queries: serde_json::Value =
        serde_json::from_str(include_str!("../../resources/tds-fixture-queries.json"))
            .map_err(|e| e.to_string())?;
    for mode in ["metadata", "untrusted", "unsupported"] {
        let (mut peer, _) = listener.accept().map_err(|e| e.to_string())?;
        peer.set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|e| e.to_string())?;
        peer.set_write_timeout(Some(Duration::from_secs(5)))
            .map_err(|e| e.to_string())?;
        let prelogin = message(&mut peer, 0x12).map_err(|e| e.to_string())?;
        assert_eq!(prelogin[0], 0);
        assert_eq!(prelogin.last(), Some(&1));
        peer.write_all(&packet(4, &[1, 0, 6, 0, 1, 0xff, 1]))
            .map_err(|e| e.to_string())?;
        let mut secured = Tls::new(&ctx, peer);
        if let Err(error) = secured.handshake() {
            assert_eq!(mode, "untrusted", "{error}");
            continue;
        }
        assert_ne!(mode, "untrusted");
        let login = message(&mut secured, 0x10).map_err(|e| e.to_string())?;
        assert_eq!(
            u32::from_le_bytes(login[..4].try_into().unwrap()) as usize,
            login.len()
        );
        let offset = u16::from_le_bytes(login[40..42].try_into().unwrap()) as usize;
        let units = u16::from_le_bytes(login[42..44].try_into().unwrap()) as usize;
        assert_eq!(
            decode(&login[offset..offset + units * 2]),
            config["username"].as_str().unwrap()
        );
        assert_eq!(&login[46..48], &[0; 2]);
        let mut ack = vec![1];
        ack.extend(if mode == "metadata" {
            [0x74, 0, 0, 4]
        } else {
            [0x73, 10, 0, 3]
        });
        ack.extend([0, 0x10, 0, 0, 0]);
        let mut response = vec![0xad];
        response.extend((ack.len() as u16).to_le_bytes());
        response.extend(ack);
        response.extend(done(0, 0));
        secured
            .write_all(&packet(4, &response))
            .map_err(|e| e.to_string())?;
        if mode == "metadata" {
            for row in queries.as_array().unwrap() {
                let query = message(&mut secured, 1).map_err(|e| e.to_string())?;
                let mut prefix = Vec::new();
                prefix.extend(22u32.to_le_bytes());
                prefix.extend(18u32.to_le_bytes());
                prefix.extend(2u16.to_le_bytes());
                prefix.extend(0u64.to_le_bytes());
                prefix.extend(1u32.to_le_bytes());
                assert_eq!(&query[..22], prefix);
                assert_eq!(decode(&query[22..]), row[0].as_str().unwrap());
                secured
                    .write_all(&packet(
                        4,
                        &reply(row[1].as_array().unwrap(), row[2].as_array().unwrap()),
                    ))
                    .map_err(|e| e.to_string())?;
            }
        }
        let mut extra = [0; 16384];
        assert_eq!(
            secured.peer.read(&mut extra).map_err(|e| e.to_string())?,
            0,
            "Unexpected additional SQL/authentication"
        );
    }
    println!("TDS_FIXTURE_OK");
    Ok(())
}
