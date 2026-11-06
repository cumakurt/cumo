// SPDX-License-Identifier: AGPL-3.0-only
//! Independent OpenSSL server fixtures. These run only through cumo-dev.
use std::{
    ffi::{CString, c_char, c_int, c_long, c_uint, c_void},
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    os::fd::AsRawFd,
    ptr,
    time::{Duration, Instant},
};
#[link(name = "ssl")]
unsafe extern "C" {
    fn TLS_server_method() -> *const c_void;
    fn SSL_CTX_new(method: *const c_void) -> *mut c_void;
    fn SSL_CTX_free(ctx: *mut c_void);
    fn SSL_CTX_use_certificate_chain_file(ctx: *mut c_void, file: *const c_char) -> c_int;
    fn SSL_CTX_use_PrivateKey_file(ctx: *mut c_void, file: *const c_char, kind: c_int) -> c_int;
    fn SSL_CTX_ctrl(ctx: *mut c_void, cmd: c_int, num: c_long, arg: *mut c_void) -> c_long;
    fn SSL_CTX_set_cipher_list(ctx: *mut c_void, list: *const c_char) -> c_int;
    fn SSL_CTX_set_num_tickets(ctx: *mut c_void, count: usize) -> c_int;
    fn SSL_CTX_set_alpn_select_cb(
        ctx: *mut c_void,
        cb: Option<
            unsafe extern "C" fn(
                *mut c_void,
                *mut *const u8,
                *mut u8,
                *const u8,
                c_uint,
                *mut c_void,
            ) -> c_int,
        >,
        arg: *mut c_void,
    );
    fn SSL_get0_alpn_selected(ssl: *const c_void, data: *mut *const u8, len: *mut c_uint);
    fn SSL_new(ctx: *mut c_void) -> *mut c_void;
    fn SSL_free(ssl: *mut c_void);
    fn SSL_set_fd(ssl: *mut c_void, fd: c_int) -> c_int;
    fn SSL_accept(ssl: *mut c_void) -> c_int;
    fn SSL_read(ssl: *mut c_void, buf: *mut c_void, len: c_int) -> c_int;
    fn SSL_write(ssl: *mut c_void, buf: *const c_void, len: c_int) -> c_int;
    fn SSL_get_error(ssl: *const c_void, result: c_int) -> c_int;
    fn SSL_shutdown(ssl: *mut c_void) -> c_int;
    fn BIO_new_file(path: *const c_char, mode: *const c_char) -> *mut c_void;
    fn BIO_free(bio: *mut c_void) -> c_int;
    fn PEM_read_bio_Parameters(bio: *mut c_void, key: *mut *mut c_void) -> *mut c_void;
    fn SSL_CTX_set0_tmp_dh_pkey(ctx: *mut c_void, key: *mut c_void) -> c_int;
}
#[derive(Default)]
struct AlpnProtocols {
    entries: Vec<Vec<u8>>,
}
pub struct Context {
    pub(crate) ctx: *mut c_void,
    // OpenSSL retains this callback pointer when Context moves.
    alpn: Box<AlpnProtocols>,
}
unsafe extern "C" fn select_alpn(
    _: *mut c_void,
    out: *mut *const u8,
    len: *mut u8,
    input: *const u8,
    size: c_uint,
    arg: *mut c_void,
) -> c_int {
    let offered = unsafe { std::slice::from_raw_parts(input, size as usize) };
    let protocols = unsafe { &*arg.cast::<AlpnProtocols>() };
    for protocol in &protocols.entries {
        let mut offset = 0;
        while offset < offered.len() {
            let n = offered[offset] as usize;
            offset += 1;
            if offset + n > offered.len() {
                return 3;
            }
            if &offered[offset..offset + n] == protocol {
                unsafe {
                    *out = input.add(offset);
                    *len = n as u8;
                }
                return 0;
            }
            offset += n;
        }
    }
    3
}
impl Context {
    pub fn new(cert: &str, key: &str) -> io::Result<Self> {
        let cert = CString::new(cert)?;
        let key = CString::new(key)?;
        let ctx = unsafe { SSL_CTX_new(TLS_server_method()) };
        if ctx.is_null() {
            return Err(io::Error::other("TLS server context unavailable"));
        }
        let value = Self {
            ctx,
            alpn: Box::default(),
        };
        if unsafe { SSL_CTX_use_certificate_chain_file(ctx, cert.as_ptr()) } != 1
            || unsafe { SSL_CTX_use_PrivateKey_file(ctx, key.as_ptr(), 1) } != 1
        {
            return Err(io::Error::other("Cannot load fixture certificate/key"));
        }
        unsafe {
            SSL_CTX_set_num_tickets(ctx, 0);
        }
        Ok(value)
    }
    pub(crate) fn version(&mut self, version: i64) {
        assert_eq!(
            unsafe { SSL_CTX_ctrl(self.ctx, 123, version as c_long, ptr::null_mut()) },
            1
        );
        assert_eq!(
            unsafe { SSL_CTX_ctrl(self.ctx, 124, version as c_long, ptr::null_mut()) },
            1
        );
    }
    fn ciphers(&mut self, ciphers: &str) {
        assert_eq!(
            unsafe { SSL_CTX_set_cipher_list(self.ctx, CString::new(ciphers).unwrap().as_ptr()) },
            1
        );
    }
    fn groups(&mut self, groups: &str) {
        assert_eq!(
            unsafe {
                SSL_CTX_ctrl(
                    self.ctx,
                    92,
                    0,
                    CString::new(groups).unwrap().as_ptr().cast_mut().cast(),
                )
            },
            1
        );
    }
    fn dh(&mut self) {
        unsafe {
            let bio = BIO_new_file(c"dh.pem".as_ptr(), c"r".as_ptr());
            assert!(!bio.is_null());
            let key = PEM_read_bio_Parameters(bio, ptr::null_mut());
            BIO_free(bio);
            assert!(!key.is_null());
            assert_eq!(SSL_CTX_set0_tmp_dh_pkey(self.ctx, key), 1);
        }
    }
    fn alpn(&mut self, protocols: &[&str]) {
        self.alpn.entries = protocols.iter().map(|v| v.as_bytes().to_vec()).collect();
        unsafe {
            SSL_CTX_set_alpn_select_cb(
                self.ctx,
                Some(select_alpn),
                (&mut *self.alpn as *mut AlpnProtocols).cast(),
            );
        }
    }
    pub fn accept(&self, socket: TcpStream) -> io::Result<Peer> {
        let ssl = unsafe { SSL_new(self.ctx) };
        if ssl.is_null() {
            return Err(io::Error::other("Cannot create TLS fixture"));
        }
        let peer = Peer { ssl, socket };
        if unsafe { SSL_set_fd(ssl, peer.socket.as_raw_fd()) } != 1
            || unsafe { SSL_accept(ssl) } != 1
        {
            return Err(io::Error::other("Fixture TLS handshake rejected"));
        }
        Ok(peer)
    }
}
impl Drop for Context {
    fn drop(&mut self) {
        unsafe {
            SSL_CTX_free(self.ctx);
        }
    }
}
pub struct Peer {
    ssl: *mut c_void,
    socket: TcpStream,
}
impl Peer {
    fn alpn(&self) -> Vec<u8> {
        let mut data = ptr::null();
        let mut len = 0;
        unsafe {
            SSL_get0_alpn_selected(self.ssl, &mut data, &mut len);
            if len == 0 {
                vec![]
            } else {
                std::slice::from_raw_parts(data, len as usize).to_vec()
            }
        }
    }
}
impl Read for Peer {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = unsafe {
            SSL_read(
                self.ssl,
                buf.as_mut_ptr().cast(),
                buf.len().min(c_int::MAX as usize) as c_int,
            )
        };
        if n > 0 {
            Ok(n as usize)
        } else {
            let error = unsafe { SSL_get_error(self.ssl, n) };
            if error == 6 {
                Ok(0)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    format!("TLS read error {error}"),
                ))
            }
        }
    }
}
impl Write for Peer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = unsafe {
            SSL_write(
                self.ssl,
                buf.as_ptr().cast(),
                buf.len().min(c_int::MAX as usize) as c_int,
            )
        };
        if n > 0 {
            Ok(n as usize)
        } else {
            Err(io::Error::other("TLS fixture write failed"))
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl Drop for Peer {
    fn drop(&mut self) {
        unsafe {
            SSL_free(self.ssl);
        }
    }
}
fn close(mut peer: Peer) {
    unsafe {
        SSL_shutdown(peer.ssl);
    }
    let _ = peer.flush();
}
fn accept(listener: &TcpListener) -> io::Result<TcpStream> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match listener.accept() {
            Ok((socket, _)) => {
                socket.set_read_timeout(Some(Duration::from_secs(3)))?;
                socket.set_write_timeout(Some(Duration::from_secs(3)))?;
                return Ok(socket);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "Fixture accept timed out",
                    ));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(e),
        }
    }
}
fn no_more(listener: &TcpListener) -> io::Result<()> {
    std::thread::sleep(Duration::from_millis(100));
    match listener.accept() {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
        Err(e) => Err(e),
        Ok(_) => Err(io::Error::other("Unexpected additional fixture connection")),
    }
}
fn until(peer: &mut impl Read, end: &[u8], limit: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    while !out.ends_with(end) {
        let mut byte = [0];
        peer.read_exact(&mut byte)?;
        out.push(byte[0]);
        if out.len() > limit {
            return Err(io::Error::other("Oversized fixture request"));
        }
    }
    Ok(out)
}
fn exact(peer: &mut impl Read, n: usize) -> io::Result<Vec<u8>> {
    let mut out = vec![0; n];
    peer.read_exact(&mut out)?;
    Ok(out)
}
fn expect(peer: &mut impl Read, value: &[u8]) -> io::Result<()> {
    assert_eq!(exact(peer, value.len())?, value);
    Ok(())
}
fn no_data(peer: &mut impl Read) {
    let mut byte = [0];
    match peer.read(&mut byte) {
        Ok(0) => {}
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
            ) => {}
        result => panic!("Unexpected application data or non-closure: {result:?}"),
    }
}
fn request(peer: &mut impl Read) -> io::Result<String> {
    String::from_utf8(until(peer, b"\r\n\r\n", 16384)?).map_err(io::Error::other)
}
fn safe_request(request: &str) {
    assert!(!request.contains("Authorization:") && !request.contains("Cookie:"));
}
fn header<'a>(request: &'a str, name: &str) -> Option<&'a str> {
    request.split("\r\n").skip(1).find_map(|line| {
        line.split_once(": ")
            .filter(|(key, _)| *key == name)
            .map(|(_, value)| value)
    })
}
fn http(peer: &mut impl Write, media: &str, body: &[u8]) -> io::Result<()> {
    peer.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: {media}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).as_bytes())?;
    peer.write_all(body)
}
fn packet(peer: &mut impl Read) -> io::Result<(u8, Vec<u8>)> {
    let h = exact(peer, 2)?;
    assert!(h[1] < 128);
    Ok((h[0], exact(peer, h[1] as usize)?))
}
fn command(peer: &mut (impl Read + Write), expected: &[u8], response: &[u8]) -> io::Result<()> {
    assert_eq!(until(peer, b"\r\n", 12000)?, expected);
    peer.write_all(response)
}
fn opening(peer: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut value = until(peer, b">", 2048)?;
    while !value.windows(14).any(|v| v == b"<stream:stream") {
        value.extend(until(peer, b">", 2048)?);
        assert!(value.len() <= 2048);
    }
    let s = String::from_utf8_lossy(&value);
    assert!(
        s.contains("to='localhost'") && s.contains("xmlns='jabber:client'") && !s.contains("from=")
    );
    Ok(value)
}
fn hex(value: &str) -> Vec<u8> {
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
        .collect()
}
fn der_one(value: &[u8], tag: u8) -> (&[u8], &[u8]) {
    assert_eq!(value[0], tag);
    let mut size = value[1] as usize;
    let mut offset = 2;
    if size & 128 != 0 {
        let count = size & 127;
        size = 0;
        for byte in &value[2..2 + count] {
            size = (size << 8) | *byte as usize;
        }
        offset += count;
    }
    assert!(value.len() >= offset + size);
    (&value[offset..offset + size], &value[offset + size..])
}
pub fn run(mode: &str, args: &[String]) -> io::Result<()> {
    let temporary = if ["rdp", "memcached"].contains(&mode) {
        let directory = std::env::temp_dir().join(format!("cumo-rust-peer-{}", std::process::id()));
        std::fs::create_dir(&directory)?;
        let output = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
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
            .output()?;
        assert!(output.status.success());
        Some(directory)
    } else {
        None
    };
    let cert = if let Some(d) = &temporary {
        d.join("cert.pem").to_string_lossy().into_owned()
    } else if [
        "https-redirect",
        "iphttps",
        "vpn-init",
        "nntp",
        "ftp",
        "xmpp",
        "sstp",
    ]
    .contains(&mode)
    {
        args[0].clone()
    } else {
        "cert.pem".into()
    };
    let key = if let Some(d) = &temporary {
        d.join("key.pem").to_string_lossy().into_owned()
    } else if cert != "cert.pem" {
        args[1].clone()
    } else {
        "key.pem".into()
    };
    let result = serve(mode, args, &cert, &key);
    if let Some(d) = temporary {
        std::fs::remove_dir_all(d)?;
    }
    result
}
fn serve(mode: &str, args: &[String], cert: &str, key: &str) -> io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    println!("{port}");
    io::stdout().flush()?;
    let mut ctx = Context::new(cert, key)?;
    match mode {
        "http2" | "alpn" => {
            let versions = if mode == "alpn" {
                vec![0x303, 0x304]
            } else {
                vec![0]
            };
            for version in versions {
                if version != 0 {
                    ctx.version(version);
                }
                let expected = if mode == "alpn" {
                    vec!["h2", "http/1.1", ""]
                } else {
                    vec!["h2", "http/1.1"]
                };
                for selected in expected {
                    ctx.alpn(if mode == "alpn" {
                        &["h2", "http/1.1"]
                    } else if selected == "h2" {
                        &["h2"]
                    } else {
                        &["http/1.1"]
                    });
                    let mut peer = ctx.accept(accept(&listener)?)?;
                    assert_eq!(peer.alpn(), selected.as_bytes());
                    no_data(&mut peer);
                    close(peer);
                }
            }
        }
        "cipher" | "tls-profile" | "trust" => {
            let count = if mode == "cipher" {
                ctx.version(0x303);
                ctx.ciphers("AES128-SHA:AES256-SHA:@SECLEVEL=0");
                3
            } else if mode == "tls-profile" {
                ctx.version(0x303);
                2
            } else {
                4
            };
            for _ in 0..count {
                if let Ok(mut peer) = ctx.accept(accept(&listener)?) {
                    if mode == "trust" {
                        let _ = peer.read(&mut [0]);
                    } else {
                        no_data(&mut peer);
                    }
                    close(peer);
                }
            }
        }
        "tls-params" => {
            for index in 0..3 {
                let mut ctx = Context::new(cert, key)?;
                ctx.version(if index == 2 { 0x304 } else { 0x303 });
                if index == 0 {
                    ctx.dh();
                    ctx.ciphers("DHE-RSA-AES128-GCM-SHA256");
                } else {
                    ctx.groups(if index == 1 { "prime256v1" } else { "X25519" });
                    if index == 1 {
                        ctx.ciphers("ECDHE-RSA-AES128-GCM-SHA256");
                    }
                }
                let mut peer = ctx.accept(accept(&listener)?)?;
                peer.write_all(b"OK")?;
                no_data(&mut peer);
                close(peer);
            }
        }
        "certificate" => {
            let mut peer = ctx.accept(accept(&listener)?)?;
            no_data(&mut peer);
            close(peer);
            no_more(&listener)?;
        }
        "eof" => {
            let mut peer = ctx.accept(accept(&listener)?)?;
            peer.write_all(b"fixture")?;
            drop(peer);
        }
        "web" | "etcd" | "selection" => {
            let paths: Vec<&str> = match mode {
                "web" => vec!["GET /app/ HTTP/1.1", "GET /app/child HTTP/1.1"],
                "etcd" => vec!["GET /version HTTP/1.1"],
                _ => vec!["HEAD / HTTP/1.1", "HEAD /selected?fixture=1 HTTP/1.1"],
            };
            for expected in paths {
                let mut peer = loop {
                    match ctx.accept(accept(&listener)?) {
                        Ok(p) => break p,
                        Err(e) if mode == "selection" => {
                            eprintln!("Expected rejected selection preflight: {e}");
                        }
                        Err(e) => return Err(e),
                    }
                };
                let received = request(&mut peer)?;
                assert_eq!(received.lines().next().unwrap(), expected);
                let body: &[u8] = if mode == "etcd" {
                    br#"{"etcdserver":"3.5.17","etcdcluster":"3.5.0"}"#
                } else if expected == "GET /app/ HTTP/1.1" {
                    b"<a href='child'>child</a><script src='http://outside.invalid/private.js'></script><link rel='stylesheet' href='http://outside.invalid/private.css'>"
                } else if mode == "web" {
                    b"child"
                } else {
                    b""
                };
                http(&mut peer, "text/html", body)?;
                close(peer);
            }
        }
        "sessions" => {
            let deadline = Instant::now() + Duration::from_secs(30);
            while Instant::now() < deadline {
                let socket = match listener.accept() {
                    Ok((s, _)) => s,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    Err(e) => return Err(e),
                };
                socket.set_read_timeout(Some(Duration::from_secs(2)))?;
                socket.set_write_timeout(Some(Duration::from_secs(2)))?;
                if let Ok(mut peer) = ctx.accept(socket)
                    && let Ok(received) = request(&mut peer)
                {
                    let mut log = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open("requests.jsonl")?;
                    writeln!(log, "{}", serde_json::to_string(&received)?)?;
                    let asset = received.starts_with("GET /app/asset.js?");
                    let body = if asset {
                        vec![b'X'; 100000]
                    } else {
                        b"identity:admin".to_vec()
                    };
                    let _ = http(
                        &mut peer,
                        if asset {
                            "application/javascript"
                        } else {
                            "application/json"
                        },
                        &body,
                    );
                }
            }
        }
        "memcached" => {
            let mut peer = ctx.accept(accept(&listener)?)?;
            expect(&mut peer, b"stats\r\n")?;
            peer.write_all(b"STAT version 1.6.33\r\nEND\r")?;
            peer.write_all(b"\n")?;
            expect(&mut peer, b"stats settings\r\n")?;
            peer.write_all(b"STAT auth_enabled_sasl yes\r\nEND\r\n")?;
            no_data(&mut peer);
            close(peer);
        }
        "mqtt" => {
            let mut peer = ctx.accept(accept(&listener)?)?;
            let (h, b) = packet(&mut peer)?;
            assert_eq!(h, 16);
            assert_eq!(&b[..10], &[0, 4, 77, 81, 84, 84, 4, 2, 0, 3]);
            peer.write_all(&[32, 2, 0, 0])?;
            let topic = b"$SYS/broker/version";
            let mut field = (topic.len() as u16).to_be_bytes().to_vec();
            field.extend(topic);
            let mut expected = vec![0, 17];
            expected.extend(&field);
            expected.push(0);
            assert_eq!(packet(&mut peer)?, (130, expected));
            let mut publish = field.clone();
            publish.extend(b"Broker version 1.2.3");
            peer.write_all(&[144, 3, 0, 17, 0, 49, publish.len() as u8])?;
            peer.write_all(&publish)?;
            let mut expected = vec![0, 18];
            expected.extend(&field);
            assert_eq!(packet(&mut peer)?, (162, expected));
            peer.write_all(&[176, 2, 0, 18])?;
            assert_eq!(packet(&mut peer)?, (224, vec![]));
            no_data(&mut peer);
            close(peer);
        }
        "omp" => {
            if let Ok(mut peer) = ctx.accept(accept(&listener)?) {
                no_data(&mut peer);
            }
            println!("UNTRUSTED_REJECTED");
            io::stdout().flush()?;
            let mut peer = ctx.accept(accept(&listener)?)?;
            assert_eq!(until(&mut peer,b"</authenticate>",16384)?,b"<authenticate><credentials><username>fixture&lt;&amp;user</username><password>fixture&lt;&amp;password</password></credentials></authenticate>");
            peer.write_all(b"<authenticate_response status=\"200\"/>")?;
            assert_eq!(until(&mut peer, b"/>", 16384)?, b"<get_targets/>");
            peer.write_all(b"<get_targets_response status=\"200\"><target><name>fixture&lt;&amp;password</name><hosts>203.0.113.254</hosts></target></get_targets_response>")?;
            no_data(&mut peer);
            close(peer);
            println!("FIXTURE_OK");
        }
        "starttls" => {
            type Upgrade = (
                &'static [u8],
                &'static [u8],
                &'static [u8],
                &'static [u8],
                &'static [u8],
            );
            let cases: [Upgrade; 4] = [
                (
                    b"220 fixture ESMTP\r\n",
                    b"EHLO cumo.invalid\r\n",
                    b"250-fixture\r\n250 STARTTLS\r\n",
                    b"STARTTLS\r\n",
                    b"220 ready\r\n",
                ),
                (
                    b"* OK IMAP fixture\r\n",
                    b"c001 CAPABILITY\r\n",
                    b"* CAPABILITY IMAP4rev1 STARTTLS\r\nc001 OK done\r\n",
                    b"c002 STARTTLS\r\n",
                    b"c002 OK ready\r\n",
                ),
                (
                    b"+OK POP3 fixture\r\n",
                    b"CAPA\r\n",
                    b"+OK capabilities\r\nSTLS\r\n.\r\n",
                    b"STLS\r\n",
                    b"+OK ready\r\n",
                ),
                (
                    b"220 FTP fixture\r\n",
                    b"FEAT\r\n",
                    b"211-Features\r\n AUTH TLS\r\n211 End\r\n",
                    b"AUTH TLS\r\n",
                    b"234 ready\r\n",
                ),
            ];
            for (greeting, first, caps, upgrade, ack) in cases {
                let mut socket = accept(&listener)?;
                socket.write_all(greeting)?;
                command(&mut socket, first, caps)?;
                command(&mut socket, upgrade, ack)?;
                let mut peer = ctx.accept(socket)?;
                no_data(&mut peer);
                close(peer);
            }
            let mut peer = ctx.accept(accept(&listener)?)?;
            peer.write_all(b"SSH-2.0-OpenSSH_9.9\r\n")?;
            no_data(&mut peer);
            close(peer);
        }
        "ftp" => {
            for implicit in [false, true] {
                let mut socket = accept(&listener)?;
                if !implicit {
                    socket.write_all(b"220 Fixture FTP\r\n")?;
                    command(&mut socket, b"SYST\r\n", b"530 Login required\r\n")?;
                    command(&mut socket, b"AUTH TLS\r\n", b"234 Continue TLS\r\n")?;
                }
                let mut peer = ctx.accept(socket)?;
                if implicit {
                    peer.write_all(b"220 Fixture FTP\r\n")?;
                    command(&mut peer, b"SYST\r\n", b"530 Login required\r\n")?;
                }
                for (expected, response) in [
                    (
                        b"USER anonymous\r\n".as_slice(),
                        b"331 Public email required\r\n".as_slice(),
                    ),
                    (b"PASS cumo@cumo.invalid\r\n", b"230 Anonymous accepted\r\n"),
                    (b"SYST\r\n", b"215 UNIX Type: L8\r\n"),
                    (
                        b"STAT\r\n",
                        b"211-Server status\r\n211 Anonymous control profile\r\n",
                    ),
                    (b"QUIT\r\n", b"221 Goodbye\r\n"),
                ] {
                    command(&mut peer, expected, response)?;
                }
                no_data(&mut peer);
                close(peer);
            }
            no_more(&listener)?;
        }
        "nntp" => {
            for mode in ["starttls", "restricted", "snews", "nntps"] {
                let mut socket = accept(&listener)?;
                if ["starttls", "restricted"].contains(&mode) {
                    socket.write_all(b"200 Ready\r\n")?;
                    command(
                        &mut socket,
                        b"CAPABILITIES\r\n",
                        b"101 Capabilities\r\nSTARTTLS\r\nAUTHINFO SASL\r\nSASL NTLM\r\n.\r\n",
                    )?;
                    command(&mut socket, b"STARTTLS\r\n", b"382 Begin TLS\r\n")?;
                }
                let mut peer = ctx.accept(socket)?;
                if ["snews", "nntps"].contains(&mode) {
                    peer.write_all(b"200 Ready\r\n")?;
                }
                expect(&mut peer, b"CAPABILITIES\r\n")?;
                peer.write_all(if mode == "restricted" {
                    b"101 Capabilities\r\nAUTHINFO\r\nSASL NTLM\r\n.\r\n"
                } else {
                    b"101 Capabilities\r\nAUTHINFO SASL\r\nSASL NTLM\r\n.\r\n"
                })?;
                if mode != "restricted" {
                    expect(
                        &mut peer,
                        format!("AUTHINFO SASL NTLM {}\r\n", args[2]).as_bytes(),
                    )?;
                    peer.write_all(format!("383 {}\r\n", args[3]).as_bytes())?;
                }
                no_data(&mut peer);
                close(peer);
            }
        }
        "xmpp" => {
            let stream=b"<s:stream xmlns:s='http://etherx.jabber.org/streams' xmlns='jabber:client' version='1.0' id='PRIVATE-ID' from='PRIVATE.invalid'>";
            for implicit in [false, true] {
                let mut socket = accept(&listener)?;
                let mut before = vec![];
                if !implicit {
                    before = opening(&mut socket)?;
                    socket.write_all(stream)?;
                    socket.write_all(b"<s:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms></s:features>")?;
                    expect(
                        &mut socket,
                        b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>",
                    )?;
                    socket.write_all(b"<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")?;
                }
                let mut peer = ctx.accept(socket)?;
                let after = opening(&mut peer)?;
                if !implicit {
                    assert_eq!(after, before);
                }
                peer.write_all(stream)?;
                peer.write_all(b"<s:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>SCRAM-SHA-256</mechanism></mechanisms><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/></s:features>")?;
                expect(&mut peer, b"</stream:stream>")?;
                no_data(&mut peer);
                close(peer);
            }
        }
        "rdp" => {
            let mut socket = accept(&listener)?;
            expect(&mut socket, &hex("030000130ee00000000000010008000b000000"))?;
            let mut response = hex("030000130ed00000000100021b0800");
            response.extend(args[1].parse::<u32>().unwrap().to_le_bytes());
            socket.write_all(&response)?;
            let mut peer = ctx.accept(socket)?;
            let prefix = exact(&mut peer, 2)?;
            assert_eq!(prefix[0], 0x30);
            let mut size = prefix[1] as usize;
            if size & 128 != 0 {
                size = exact(&mut peer, size & 127)?
                    .iter()
                    .fold(0, |n, b| (n << 8) | *b as usize);
            }
            let body = exact(&mut peer, size)?;
            let (version, body) = der_one(&body, 0xa0);
            assert_eq!(version, hex("020106"));
            let (data, tail) = der_one(body, 0xa1);
            assert!(tail.is_empty());
            let (data, tail) = der_one(data, 0x30);
            assert!(tail.is_empty());
            let (data, tail) = der_one(data, 0x30);
            assert!(tail.is_empty());
            let (data, tail) = der_one(data, 0xa0);
            assert!(tail.is_empty());
            let (token, tail) = der_one(data, 4);
            assert!(tail.is_empty());
            assert_eq!(&token[..12], b"NTLMSSP\0\x01\0\0\0");
            assert_eq!(&token[16..20], &[0; 4]);
            assert_eq!(&token[24..28], &[0; 4]);
            let response = hex(&args[0]);
            peer.write_all(&response[..2])?;
            peer.write_all(&response[2..])?;
            no_data(&mut peer);
            close(peer);
            no_more(&listener)?;
        }
        "https-redirect" => {
            let mut plain = accept(&listener)?;
            let req = request(&mut plain)?;
            assert!(req.starts_with("HEAD /selected HTTP/1.1\r\n") && !req.contains("PRIVATE"));
            safe_request(&req);
            plain.write_all(format!("HTTP/1.1 302 Found\r\nLocation: https://selected.invalid:{port}/PRIVATE?token=PRIVATE\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes())?;
            drop(plain);
            let mut peer = ctx.accept(accept(&listener)?)?;
            no_data(&mut peer);
            close(peer);
            let mut plain = accept(&listener)?;
            let req = request(&mut plain)?;
            assert!(req.starts_with("OPTIONS /selected HTTP/1.1\r\n") && !req.contains("PRIVATE"));
            safe_request(&req);
            plain
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
        }
        "iphttps" => {
            for mode in 0..6 {
                let paths = if mode == 0 {
                    vec!["/IPHTTPS", "/IPTLS"]
                } else if mode == 1 {
                    vec!["/IPHTTPS?token=PRIVATE"]
                } else if mode == 2 {
                    vec!["/IPTLS"]
                } else {
                    vec!["/IPHTTPS"]
                };
                for path in paths {
                    let mut peer = ctx.accept(accept(&listener)?)?;
                    let req = request(&mut peer)?;
                    assert_eq!(req.lines().next().unwrap(), format!("POST {path} HTTP/1.1"));
                    safe_request(&req);
                    assert_eq!(
                        header(&req, "Host"),
                        Some(format!("selected.invalid:{port}").as_str())
                    );
                    assert_eq!(header(&req, "Content-Length"), Some("18446744073709551615"));
                    assert_eq!(
                        header(&req, "Content-Type"),
                        Some("application/octet-stream")
                    );
                    let status = if mode == 0 && path == "/IPHTTPS" {
                        404
                    } else if mode == 5 {
                        302
                    } else {
                        200
                    };
                    let mut extra = if mode == 1 || mode == 3 || status != 200 {
                        "Content-Length: 0\r\n".to_string()
                    } else {
                        String::new()
                    };
                    if mode == 4 {
                        extra="Content-Length: 18446744073709551615\r\nContent-Length: 18446744073709551615\r\n".into();
                    }
                    if mode == 5 {
                        extra.push_str("Location: https://192.0.2.44/PRIVATE\r\n");
                    }
                    let server = if mode == 3 {
                        "Microsoft-IIS/10.0"
                    } else {
                        "Microsoft-HTTPAPI/2.0"
                    };
                    peer.write_all(
                        format!("HTTP/1.1 {status} Fixture\r\nServer: {server}\r\n{extra}\r\n")
                            .as_bytes(),
                    )?;
                    no_data(&mut peer);
                    close(peer);
                }
            }
            no_more(&listener)?;
        }
        "sstp" => {
            let responses = [
                "HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\n",
                "HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n\r\n",
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
                "HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\nContent-Length: 0\r\n\r\n",
                "HTTP/1.1 302 Found\r\nLocation: https://outside.invalid/PRIVATE\r\nContent-Length: 0\r\n\r\n",
            ];
            let mut seen = std::collections::BTreeSet::new();
            for response in responses {
                let mut peer = ctx.accept(accept(&listener)?)?;
                let req = request(&mut peer)?;
                assert_eq!(
                    req.lines().next().unwrap(),
                    "SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1"
                );
                safe_request(&req);
                assert_eq!(
                    header(&req, "Host"),
                    Some(format!("selected.invalid:{port}").as_str())
                );
                assert_eq!(header(&req, "Content-Length"), Some("18446744073709551615"));
                let uuid = header(&req, "SSTPCORRELATIONID")
                    .unwrap()
                    .trim_matches(['{', '}'])
                    .to_lowercase();
                let compact = uuid.replace('-', "");
                assert_eq!(compact.len(), 32);
                assert_eq!(uuid.as_bytes()[14], b'4');
                assert!(b"89ab".contains(&uuid.as_bytes()[19]));
                assert!(compact.bytes().all(|b| b.is_ascii_hexdigit()));
                assert!(seen.insert(uuid));
                peer.write_all(response.as_bytes())?;
                no_data(&mut peer);
                close(peer);
            }
            no_more(&listener)?;
        }
        "vpn-init" => {
            let expected=b"<config-auth client=\"vpn\" type=\"init\" aggregate-auth-version=\"2\"><version who=\"vpn\">0.1</version></config-auth>";
            let positive=b"<!DOCTYPE config-auth SYSTEM \"config-auth.dtd\"><config-auth client=\"vpn\" type=\"auth-request\"><version who=\"sg\">9.12(4)</version><auth id=\"main\"><form action=\"https://192.0.2.44/PRIVATE\" method=\"post\"><input type=\"password\" name=\"PRIVATE\" value=\"PRIVATE\"/></form></auth><session-token>PRIVATE</session-token></config-auth>";
            for mode in 0..5 {
                let methods = if mode < 2 || mode == 4 {
                    vec!["HEAD", "POST", "OPTIONS"]
                } else {
                    vec!["HEAD", "OPTIONS"]
                };
                for method in methods {
                    let mut peer = ctx.accept(accept(&listener)?)?;
                    let req = request(&mut peer)?;
                    assert_eq!(
                        req.lines().next().unwrap(),
                        format!("{method} /vpn?token=PRIVATE HTTP/1.1")
                    );
                    safe_request(&req);
                    assert_eq!(
                        header(&req, "Host"),
                        Some(format!("selected.invalid:{port}").as_str())
                    );
                    let length = header(&req, "Content-Length")
                        .unwrap_or("0")
                        .parse::<usize>()
                        .unwrap();
                    assert!(length < 4096);
                    let body = exact(&mut peer, length)?;
                    if method == "POST" {
                        assert_eq!(body, expected);
                        assert_eq!(header(&req, "X-Aggregate-Auth"), Some("1"));
                        assert_eq!(header(&req, "X-Transcend-Version"), Some("1"));
                        assert!(header(&req, "X-AnyConnect-Platform").is_none());
                    } else {
                        assert!(body.is_empty());
                    }
                    let status = if mode == 1 && method == "POST" || mode == 3 && method == "HEAD" {
                        302
                    } else {
                        200
                    };
                    let payload = if method == "POST" && status == 200 {
                        positive.as_slice()
                    } else {
                        b""
                    };
                    let marker = if mode == 2 {
                        "Server: Fixture\r\n"
                    } else if mode == 4 {
                        "Server: Fixture\r\nSet-Cookie: webvpncontext=PRIVATE; Secure; HttpOnly\r\n"
                    } else {
                        "Server: Cisco ASA\r\nSet-Cookie: webvpncontext=PRIVATE; Secure; HttpOnly\r\n"
                    };
                    peer.write_all(format!("HTTP/1.1 {status} Fixture\r\n{marker}Location: https://192.0.2.44/PRIVATE\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",payload.len()).as_bytes())?;
                    peer.write_all(payload)?;
                    no_data(&mut peer);
                    close(peer);
                }
            }
            no_more(&listener)?;
        }
        _ => return Err(io::Error::other(format!("Unknown TLS peer mode: {mode}"))),
    }
    Ok(())
}
