// SPDX-License-Identifier: AGPL-3.0-only
//! Native bounded DNS, LDAP and SMB negotiation. No referral following or ticket requests.
use crate::ad::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{BufRead, BufReader, Read, Write},
    net::{IpAddr, SocketAddr, TcpStream, UdpSocket},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    time::{Duration, Instant},
};
const MAX_LDAP: usize = 256 * 1024;
trait Connection: Read + Write {}
impl<T: Read + Write> Connection for T {}
struct NtlmConnection {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}
impl Drop for NtlmConnection {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Read for NtlmConnection {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.output.read(buffer)
    }
}
impl Write for NtlmConnection {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.input.write(bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.input.flush()
    }
}
impl NtlmConnection {
    fn open(address: IpAddr, username: &str, password: &str, seconds: u64) -> Result<Self, String> {
        let mut child = Command::new("/usr/bin/python3")
            .args(["-I", "-c", include_str!("ad_ldap_ntlm.py")])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "LDAP/NTLM requires system Python 3 with ldap3")?;
        let mut io = Self {
            input: child.stdin.take().unwrap(),
            output: BufReader::new(child.stdout.take().unwrap()),
            child,
        };
        let request = serde_json::json!({"address":address,"username":username,"password":password,"remaining_seconds":seconds});
        serde_json::to_writer(&mut io.input, &request)
            .map_err(|_| "LDAP/NTLM helper input failed")?;
        io.input
            .write_all(b"\n")
            .map_err(|_| "LDAP/NTLM helper input failed")?;
        let mut status = String::new();
        io.output
            .read_line(&mut status)
            .map_err(|_| "LDAP/NTLM helper did not respond")?;
        match status.trim_end() {
            "ready" => Ok(io),
            "missing_dependency" => Err("LDAP/NTLM requires system Python 3 with ldap3".into()),
            "failed:49" => Err(
                "LDAP/NTLM login was rejected (LDAP result 49); check the account and domain"
                    .into(),
            ),
            "failed:8" => Err(
                "The DC requires stronger authentication (LDAP result 8); use verified TLS".into(),
            ),
            _ => Err("LDAP/NTLM authentication failed or the connection closed".into()),
        }
    }
}
struct Session {
    io: Box<dyn Connection>,
    next: u32,
    authenticated: bool,
}
pub struct Native {
    deadline: Instant,
    last: Instant,
    sessions: BTreeMap<(IpAddr, u16, bool), Session>,
    attempted: BTreeSet<IpAddr>,
    auth_failed: bool,
    ca_certificate: String,
}
impl Native {
    pub fn new() -> Self {
        Self {
            deadline: Instant::now() + Duration::from_secs(90),
            last: Instant::now() - Duration::from_secs(1),
            sessions: BTreeMap::new(),
            attempted: BTreeSet::new(),
            auth_failed: false,
            ca_certificate: String::new(),
        }
    }
    fn ldap_on_port(
        &mut self,
        dc: &Controller,
        endpoint: (u16, bool),
        query: Query,
        base: &str,
        credentials: (&str, &str),
    ) -> Result<Search, String> {
        let (username, password) = credentials;
        let (port, secure) = endpoint;
        self.pace()?;
        if !secure && (!username.is_empty() || !matches!(query, Query::RootDse)) {
            return Err("Credentials and directory queries require verified LDAPS".into());
        }
        let key = (dc.address, port, secure);
        if !self.sessions.contains_key(&key) {
            if !username.is_empty() && self.attempted.contains(&dc.address) {
                return Err("LDAP authentication is never retried in this assessment".into());
            }
            let mut stream = self.connect(dc, port)?;
            let next = if secure && port == 389 {
                start_tls(
                    &mut stream,
                    self.deadline.min(Instant::now() + Duration::from_secs(4)),
                )?;
                2
            } else {
                1
            };
            let io: Box<dyn Connection> = if secure {
                let name = if dc.hostname.is_empty() {
                    dc.address.to_string()
                } else {
                    dc.hostname.clone()
                };
                Box::new(
                    crate::tls::TlsStream::wrap_socket_with_ca(stream, &name, &self.ca_certificate)
                        .map_err(tls_diagnostic)?,
                )
            } else {
                Box::new(stream)
            };
            self.sessions.insert(
                key,
                Session {
                    io,
                    next,
                    authenticated: false,
                },
            );
        }
        // Keep a connection only after SearchResultDone has been consumed. An early
        // limit/referral/error leaves unread frames with the old message ID.
        let mut session = self.sessions.remove(&key).unwrap();
        let mut drained = false;
        let result = (|| {
            let deadline = self.deadline.min(Instant::now() + Duration::from_secs(15));
            if !username.is_empty() && !session.authenticated {
                if self.auth_failed || !self.attempted.insert(dc.address) {
                    return Err(
                        "LDAP authentication disabled after a failed or prior attempt".into(),
                    );
                }
                let id = session.next;
                session.next += 1;
                let mut bind = integer(2, 3);
                bind.extend(tlv(4, username.as_bytes()));
                bind.extend(tlv(0x80, password.as_bytes()));
                let mut request = integer(2, id);
                request.extend(tlv(0x60, &bind));
                if session.io.write_all(&tlv(0x30, &request)).is_err() {
                    self.auth_failed = true;
                    return Err("LDAP bind did not complete; no retry".into());
                }
                let response = read_message(&mut *session.io, deadline);
                let accepted = response
                    .as_ref()
                    .ok()
                    .and_then(|b| message(b, id).ok())
                    .is_some_and(|(tag, body)| tag == 0x61 && result_code(body) == Some(0));
                if !accepted {
                    self.auth_failed = true;
                    return Err(
                        "LDAP bind rejected or unavailable; authentication will not be retried"
                            .into(),
                    );
                }
                session.authenticated = true;
            }
            let result = directory_search(&mut session, query, base, deadline)?;
            drained = result.coverage.limit_reason != "connection_budget";
            Ok(result)
        })();
        if drained {
            self.sessions.insert(key, session);
        }
        result
    }
    fn pace(&mut self) -> Result<(), String> {
        let pause = Duration::from_millis(250).saturating_sub(self.last.elapsed());
        if Instant::now() + pause >= self.deadline {
            return Err("AD assessment time budget exhausted".into());
        }
        std::thread::sleep(pause);
        self.last = Instant::now();
        Ok(())
    }
    fn connect(&mut self, dc: &Controller, port: u16) -> Result<TcpStream, String> {
        self.pace()?;
        let timeout = self
            .deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(750));
        let stream = TcpStream::connect_timeout(&SocketAddr::new(dc.address, port), timeout)
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::ConnectionRefused => "AD service connection refused",
                std::io::ErrorKind::TimedOut => "AD service connection timed out",
                _ => "AD service connection unavailable",
            })?;
        stream
            .set_read_timeout(Some(Duration::from_millis(750)))
            .map_err(|_| "AD socket timeout unavailable")?;
        stream
            .set_write_timeout(Some(Duration::from_millis(750)))
            .map_err(|_| "AD socket timeout unavailable")?;
        Ok(stream)
    }
    fn dns(&mut self, resolver: IpAddr, name: &str, ty: u16) -> Result<Vec<DnsRecord>, String> {
        self.pace()?;
        let mut random = [0u8; 2];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut random))
            .map_err(|_| "DNS transaction entropy unavailable")?;
        let id = u16::from_be_bytes(random);
        let request = dns_query(id, name, ty)?;
        let socket = UdpSocket::bind(if resolver.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .map_err(|_| "DNS socket unavailable")?;
        socket
            .set_read_timeout(Some(Duration::from_millis(750)))
            .map_err(|_| "DNS timeout unavailable")?;
        socket
            .set_write_timeout(Some(Duration::from_millis(750)))
            .map_err(|_| "DNS timeout unavailable")?;
        socket
            .connect(SocketAddr::new(resolver, 53))
            .map_err(|_| "DNS resolver unavailable")?;
        socket.send(&request).map_err(|_| "DNS query failed")?;
        let mut bytes = [0u8; 4096];
        let count = socket
            .recv(&mut bytes)
            .map_err(|_| "DNS query timed out or failed")?;
        dns_parse(&bytes[..count], id, name, ty)
    }
}
impl Transport for Native {
    fn configure_ca(&mut self, pem: &str) -> Result<(), String> {
        crate::tls::validate_ca_certificates(pem).map_err(|_| "Use up to eight valid public PEM CA certificates (64 KiB total); private keys are not accepted")?;
        self.ca_certificate = pem.into();
        Ok(())
    }
    fn start_tls_root(&mut self, dc: &Controller) -> Result<Search, String> {
        self.ldap_on_port(dc, (389, true), Query::RootDse, "", ("", ""))
    }
    fn secure_ldap(
        &mut self,
        dc: &Controller,
        query: Query,
        base: &str,
        username: &str,
        password: &str,
    ) -> Result<Search, String> {
        let port = if self.sessions.contains_key(&(dc.address, 389, true)) {
            389
        } else if self.sessions.contains_key(&(dc.address, 636, true)) {
            636
        } else {
            return Err("No verified directory TLS session; credentials were not sent".into());
        };
        self.ldap_on_port(dc, (port, true), query, base, (username, password))
    }

    fn ntlm_ldap(
        &mut self,
        dc: &Controller,
        query: Query,
        base: &str,
        username: &str,
        password: &str,
    ) -> Result<Search, String> {
        self.pace()?;
        let key = (dc.address, 389, false);
        let mut session = match self
            .sessions
            .remove(&key)
            .filter(|session| session.authenticated)
        {
            Some(session) => session,
            None => {
                if self.auth_failed || !self.attempted.insert(dc.address) {
                    return Err(
                        "LDAP authentication disabled after a failed or prior attempt".into(),
                    );
                }
                let seconds = (self
                    .deadline
                    .saturating_duration_since(Instant::now())
                    .as_secs())
                .max(1);
                let io = NtlmConnection::open(dc.address, username, password, seconds)
                    .inspect_err(|_| self.auth_failed = true)?;
                Session {
                    io: Box::new(io),
                    next: 100,
                    authenticated: true,
                }
            }
        };
        let result = directory_search(
            &mut session,
            query,
            base,
            self.deadline.min(Instant::now() + Duration::from_secs(15)),
        )?;
        if result.coverage.limit_reason != "connection_budget" {
            self.sessions.insert(key, session);
        }
        Ok(result)
    }

    fn srv(&mut self, resolver: IpAddr, name: &str) -> Result<Vec<Srv>, String> {
        Ok(self
            .dns(resolver, name, 33)?
            .into_iter()
            .filter_map(|r| {
                if let DnsRecord::Srv(s) = r {
                    Some(s)
                } else {
                    None
                }
            })
            .collect())
    }
    fn addresses(&mut self, resolver: IpAddr, name: &str) -> Result<Vec<IpAddr>, String> {
        let mut addresses = BTreeSet::new();
        for ty in [1, 28] {
            if let Ok(records) = self.dns(resolver, name, ty) {
                for r in records {
                    if let DnsRecord::Address(a) = r {
                        addresses.insert(a);
                    }
                }
            }
        }
        if addresses.is_empty() {
            return Err("No direct in-scope A/AAAA answer; aliases are not followed".into());
        }
        Ok(addresses.into_iter().collect())
    }
    fn tcp(&mut self, dc: &Controller, port: u16) -> Result<(), String> {
        self.connect(dc, port).map(|_| ())
    }
    fn ldap(
        &mut self,
        dc: &Controller,
        secure: bool,
        query: Query,
        base: &str,
        username: &str,
        password: &str,
    ) -> Result<Search, String> {
        self.ldap_on_port(
            dc,
            (if secure { 636 } else { 389 }, secure),
            query,
            base,
            (username, password),
        )
    }
    fn root_dse_at(&mut self, dc: &Controller, port: u16) -> Result<Search, String> {
        if ![389, 636, 3268, 3269].contains(&port) {
            return Err("Unsupported AD RootDSE port".into());
        }
        self.ldap_on_port(
            dc,
            (port, matches!(port, 636 | 3269)),
            Query::RootDse,
            "",
            ("", ""),
        )
    }
    fn smb_signing(&mut self, dc: &Controller) -> Result<bool, String> {
        let mut stream = self.connect(dc, 445)?;
        let mut guid = [0; 16];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut guid))
            .map_err(|_| "SMB client entropy unavailable")?;
        let frame = crate::native_smb::compatibility_request(guid);
        stream
            .write_all(&frame)
            .map_err(|_| "SMB negotiate failed")?;
        let deadline = self.deadline.min(Instant::now() + Duration::from_secs(3));
        let mut length = [0u8; 4];
        read_deadline(&mut stream, &mut length, deadline)?;
        if length[0] != 0 {
            return Err("Invalid SMB frame".into());
        }
        let size = u32::from_be_bytes(length) as usize;
        if !(128..=65536).contains(&size) {
            return Err("SMB response length out of bounds".into());
        }
        let mut response = vec![0u8; size];
        read_deadline(&mut stream, &mut response, deadline)?;
        parse_smb_signing(&response)
    }
}
fn tls_diagnostic(error: crate::tls::TlsError) -> String {
    match error {
        crate::tls::TlsError::CertificateVerification(code) => {
            crate::tls::certificate_diagnostic(code).into()
        }
        crate::tls::TlsError::Certificate => "TLS certificate verification failed".into(),
        crate::tls::TlsError::TrustStore => "TLS CA certificate bundle is invalid".into(),
        _ => "TLS handshake failed or timed out before directory authentication".into(),
    }
}
fn start_tls(stream: &mut dyn Connection, deadline: Instant) -> Result<(), String> {
    let mut body = integer(2, 1);
    body.extend(tlv(0x77, &tlv(0x80, b"1.3.6.1.4.1.1466.20037")));
    stream
        .write_all(&tlv(0x30, &body))
        .map_err(|_| "StartTLS negotiation write failed")?;
    let response = read_message(stream, deadline)?;
    let (tag, body) = message(&response, 1)?;
    match (tag, result_code(body)) {
        (0x78, Some(0)) => Ok(()),
        (0x78, Some(code)) => Err(format!(
            "LDAP server rejected StartTLS (LDAP result {code}); no credentials were sent"
        )),
        _ => Err("Invalid LDAP StartTLS response; no credentials were sent".into()),
    }
}
#[derive(Debug)]
enum DnsRecord {
    Srv(Srv),
    Address(IpAddr),
}
fn dns_query(id: u16, name: &str, ty: u16) -> Result<Vec<u8>, String> {
    if name.len() > 253 {
        return Err("DNS name exceeds limit".into());
    }
    let mut p = vec![0u8; 12];
    p[..2].copy_from_slice(&id.to_be_bytes());
    p[2] = 1;
    p[5] = 1;
    for part in name.trim_end_matches('.').split('.') {
        if part.is_empty()
            || part.len() > 63
            || !part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        {
            return Err("Invalid DNS query name".into());
        }
        p.push(part.len() as u8);
        p.extend(part.as_bytes());
    }
    p.push(0);
    p.extend(ty.to_be_bytes());
    p.extend(1u16.to_be_bytes());
    Ok(p)
}
fn name_at(bytes: &[u8], offset: &mut usize) -> Result<String, String> {
    let mut cursor = *offset;
    let mut end = None;
    let mut labels = Vec::new();
    let mut seen = BTreeSet::new();
    let mut len = 0;
    for _ in 0..128 {
        if !seen.insert(cursor) {
            return Err("DNS compression loop".into());
        }
        let size = *bytes.get(cursor).ok_or("DNS name truncated")?;
        cursor += 1;
        if size == 0 {
            *offset = end.unwrap_or(cursor);
            return Ok(labels.join(".").to_ascii_lowercase());
        }
        if size & 0xc0 == 0xc0 {
            let next = *bytes.get(cursor).ok_or("DNS pointer truncated")?;
            let pointer = (((size & 0x3f) as usize) << 8) | next as usize;
            end.get_or_insert(cursor + 1);
            cursor = pointer;
            continue;
        }
        if size > 63 {
            return Err("Invalid DNS label".into());
        }
        let label = bytes
            .get(cursor..cursor + size as usize)
            .ok_or("DNS label truncated")?;
        let label = std::str::from_utf8(label).map_err(|_| "Invalid DNS label encoding")?;
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        {
            return Err("Unsupported DNS label".into());
        }
        len += label.len() + 1;
        if len > 254 {
            return Err("DNS name oversized".into());
        }
        labels.push(label.to_string());
        cursor += size as usize;
    }
    Err("DNS compression exceeds limit".into())
}
fn dns_parse(bytes: &[u8], id: u16, name: &str, ty: u16) -> Result<Vec<DnsRecord>, String> {
    if bytes.len() < 12
        || u16::from_be_bytes([bytes[0], bytes[1]]) != id
        || bytes[2] & 0xf8 != 0x80
        || bytes[2] & 2 != 0
        || bytes[3] & 15 != 0
        || bytes[4..6] != [0, 1]
    {
        return Err("Invalid, truncated or unsuccessful DNS response".into());
    }
    let mut at = 12;
    let question = name_at(bytes, &mut at)?;
    if question != name.trim_end_matches('.').to_ascii_lowercase()
        || bytes.get(at..at + 4)
            != Some([ty.to_be_bytes()[0], ty.to_be_bytes()[1], 0, 1].as_slice())
    {
        return Err("DNS question mismatch".into());
    }
    at += 4;
    let answers = u16::from_be_bytes([bytes[6], bytes[7]]) as usize;
    if answers > 64 {
        return Err("DNS answer count exceeds limit".into());
    }
    let mut out = Vec::new();
    for _ in 0..answers {
        let owner = name_at(bytes, &mut at)?;
        let head = bytes.get(at..at + 10).ok_or("DNS record truncated")?;
        at += 10;
        let kind = u16::from_be_bytes([head[0], head[1]]);
        let class = u16::from_be_bytes([head[2], head[3]]);
        let size = u16::from_be_bytes([head[8], head[9]]) as usize;
        let end = at.checked_add(size).ok_or("DNS length overflow")?;
        let data = bytes.get(at..end).ok_or("DNS data truncated")?;
        if owner == question && kind == ty && class == 1 {
            match (kind, size) {
                (1, 4) => out.push(DnsRecord::Address(IpAddr::V4(std::net::Ipv4Addr::new(
                    data[0], data[1], data[2], data[3],
                )))),
                (28, 16) => out.push(DnsRecord::Address(IpAddr::V6(std::net::Ipv6Addr::from(
                    <[u8; 16]>::try_from(data).unwrap(),
                )))),
                (33, n) if n >= 7 => {
                    let port = u16::from_be_bytes([data[4], data[5]]);
                    let mut cursor = at + 6;
                    let target = name_at(bytes, &mut cursor)?;
                    if cursor > end {
                        return Err("SRV name exceeds record".into());
                    }
                    out.push(DnsRecord::Srv(Srv { target, port }));
                }
                _ => {}
            }
        }
        at = end;
    }
    Ok(out)
}
fn tlv(tag: u8, data: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if data.len() < 128 {
        out.push(data.len() as u8);
    } else {
        let bytes = (data.len() as u32).to_be_bytes();
        let start = bytes.iter().position(|b| *b != 0).unwrap_or(3);
        out.push(0x80 | (4 - start) as u8);
        out.extend(&bytes[start..]);
    }
    out.extend(data);
    out
}
fn integer(tag: u8, value: u32) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(3);
    let mut data = bytes[start..].to_vec();
    if data[0] & 0x80 != 0 {
        data.insert(0, 0);
    }
    tlv(tag, &data)
}
fn take<'a>(data: &mut &'a [u8]) -> Result<(u8, &'a [u8]), String> {
    if data.len() < 2 {
        return Err("Truncated LDAP BER".into());
    }
    let tag = data[0];
    let mut at = 2;
    let mut length = data[1] as usize;
    if length & 0x80 != 0 {
        let n = length & 0x7f;
        if n == 0 || n > 4 || data.len() < 2 + n {
            return Err("Invalid LDAP BER length".into());
        }
        length = 0;
        for b in &data[2..2 + n] {
            length = (length << 8) | *b as usize;
        }
        at += n;
    }
    let value = data
        .get(at..at + length)
        .ok_or("LDAP BER exceeds available data")?;
    *data = &data[at + length..];
    Ok((tag, value))
}
fn number(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || bytes.len() > 4 || bytes[0] & 0x80 != 0 {
        return None;
    }
    Some(bytes.iter().fold(0, |n, b| (n << 8) | *b as u32))
}
fn message(bytes: &[u8], id: u32) -> Result<(u8, &[u8]), String> {
    let mut packet = bytes;
    let (tag, mut body) = take(&mut packet)?;
    if tag != 0x30 || !packet.is_empty() {
        return Err("Invalid LDAP message wrapper".into());
    }
    let (tag, value) = take(&mut body)?;
    if tag != 2 || number(value) != Some(id) {
        return Err("LDAP message ID mismatch".into());
    }
    take(&mut body)
}
fn result_code(mut body: &[u8]) -> Option<u16> {
    let (tag, value) = take(&mut body).ok()?;
    if tag != 0x0a {
        return None;
    }
    let code = number(value).and_then(|v| u16::try_from(v).ok())?;
    for _ in 0..2 {
        if take(&mut body).ok()?.0 != 4 {
            return None;
        }
    }
    Some(code)
}

fn parse_entry(mut body: &[u8]) -> Result<Entry, String> {
    let (tag, dn) = take(&mut body)?;
    if tag != 4 || dn.len() > 2048 {
        return Err("Invalid LDAP entry DN".into());
    }
    let dn = std::str::from_utf8(dn)
        .map_err(|_| "Invalid LDAP DN encoding")?
        .to_string();
    let (tag, mut attrs) = take(&mut body)?;
    if tag != 0x30 {
        return Err("Invalid LDAP attributes".into());
    }
    let mut entry = Entry {
        dn,
        ..Default::default()
    };
    while !attrs.is_empty() {
        if entry.attrs.len() >= 32 {
            return Err("LDAP attribute count exceeds limit".into());
        }
        let (tag, mut attr) = take(&mut attrs)?;
        if tag != 0x30 {
            return Err("Invalid LDAP attribute".into());
        }
        let (tag, key) = take(&mut attr)?;
        if tag != 4 || key.len() > 128 {
            return Err("Invalid LDAP attribute name".into());
        }
        let key = std::str::from_utf8(key)
            .map_err(|_| "Invalid attribute encoding")?
            .to_ascii_lowercase();
        let (tag, mut values) = take(&mut attr)?;
        if tag != 0x31 {
            return Err("Invalid LDAP value set".into());
        }
        let mut out = Vec::new();
        while !values.is_empty() {
            if out.len() >= 1000 {
                return Err("LDAP values exceed limit".into());
            }
            let (tag, value) = take(&mut values)?;
            if tag != 4 || value.len() > 65536 {
                return Err("LDAP value exceeds limit".into());
            }
            out.push(value.to_vec());
        }
        entry.attrs.insert(key, out);
    }
    Ok(entry)
}
fn read_deadline(
    stream: &mut dyn Connection,
    mut output: &mut [u8],
    deadline: Instant,
) -> Result<(), String> {
    while !output.is_empty() {
        if Instant::now() >= deadline {
            return Err("AD response time budget exhausted".into());
        }
        let n = stream
            .read(output)
            .map_err(|_| "AD response unavailable or timed out")?;
        if n == 0 {
            return Err("AD response incomplete".into());
        }
        output = &mut output[n..];
    }
    Ok(())
}
fn read_message(stream: &mut dyn Connection, deadline: Instant) -> Result<Vec<u8>, String> {
    let mut head = [0u8; 2];
    read_deadline(stream, &mut head, deadline)?;
    if head[0] != 0x30 {
        return Err("Invalid LDAP framing".into());
    }
    let mut out = head.to_vec();
    let mut length = head[1] as usize;
    if length & 0x80 != 0 {
        let n = length & 0x7f;
        if n == 0 || n > 4 {
            return Err("Invalid LDAP message length".into());
        }
        let mut extra = vec![0; n];
        read_deadline(stream, &mut extra, deadline)?;
        length = extra.iter().fold(0usize, |v, b| (v << 8) | *b as usize);
        out.extend(extra);
    }
    if length > MAX_LDAP {
        return Err("LDAP message exceeds limit".into());
    }
    let at = out.len();
    out.resize(at + length, 0);
    read_deadline(stream, &mut out[at..], deadline)?;
    Ok(out)
}
fn equal(key: &str, value: &[u8]) -> Vec<u8> {
    let mut content = tlv(4, key.as_bytes());
    content.extend(tlv(4, value));
    tlv(0xa3, &content)
}
fn bits(mask: &str) -> Vec<u8> {
    let mut content = tlv(0x81, b"1.2.840.113556.1.4.803");
    content.extend(tlv(0x82, b"userAccountControl"));
    content.extend(tlv(0x83, mask.as_bytes()));
    tlv(0xa9, &content)
}
fn healthcheck_filter(filter: &crate::ad_healthcheck::Filter) -> Vec<u8> {
    use crate::ad_healthcheck::Filter;
    match filter {
        Filter::And(parts) => {
            let mut body = Vec::new();
            for part in *parts {
                body.extend(healthcheck_filter(part));
            }
            tlv(0xa0, &body)
        }
        Filter::Or(parts) => {
            let mut body = Vec::new();
            for part in *parts {
                body.extend(healthcheck_filter(part));
            }
            tlv(0xa1, &body)
        }
        Filter::Present(attribute) => tlv(0x87, attribute.as_bytes()),
        Filter::Eq(attribute, value) => {
            let mut body = tlv(4, attribute.as_bytes());
            body.extend(tlv(4, value.as_bytes()));
            tlv(0xa3, &body)
        }
        Filter::Prefix(attribute, value) => {
            let mut body = tlv(4, attribute.as_bytes());
            body.extend(tlv(4, format!("{value}*").as_bytes()));
            tlv(0xa3, &body)
        }
    }
}
fn search_request(id: u32, query: Query, base: &str) -> Result<Vec<u8>, String> {
    if base.len() > 2048 || base.chars().any(char::is_control) {
        return Err("Invalid LDAP naming context".into());
    }
    let present = |s: &str| tlv(0x87, s.as_bytes());
    let (scope, filter, attrs): (u32, Vec<u8>, Vec<&str>) = match query {
        Query::RootDse => (
            0,
            present("objectClass"),
            vec![
                "defaultNamingContext",
                "rootDomainNamingContext",
                "configurationNamingContext",
                "schemaNamingContext",
                "namingContexts",
                "dnsHostName",
                "supportedCapabilities",
                "supportedSASLMechanisms",
                "supportedLDAPVersion",
                "domainFunctionality",
                "forestFunctionality",
                "domainControllerFunctionality",
                "isGlobalCatalogReady",
                "isSynchronized",
            ],
        ),
        Query::Policy => (
            0,
            present("objectClass"),
            vec![
                "minPwdLength",
                "pwdHistoryLength",
                "maxPwdAge",
                "lockoutThreshold",
                "lockoutDuration",
                "ms-DS-MachineAccountQuota",
                "objectSid",
                "pwdProperties",
                "minPwdAge",
                "lockOutObservationWindow",
            ],
        ),
        Query::NoPreauth => {
            let mut f = equal("objectClass", b"user");
            f.extend(equal("objectCategory", b"person"));
            f.extend(bits("4194304"));
            f.extend(tlv(0xa2, &bits("2")));
            (2, tlv(0xa0, &f), vec!["userAccountControl"])
        }
        Query::Delegation => {
            let mut f = bits("524288");
            f.extend(present("msDS-AllowedToDelegateTo"));
            f.extend(present("msDS-AllowedToActOnBehalfOfOtherIdentity"));
            (
                2,
                tlv(0xa1, &f),
                vec![
                    "userAccountControl",
                    "msDS-AllowedToDelegateTo",
                    "msDS-AllowedToActOnBehalfOfOtherIdentity",
                ],
            )
        }
        Query::Spn => {
            let mut f = equal("objectClass", b"user");
            f.extend(equal("objectCategory", b"person"));
            f.extend(present("servicePrincipalName"));
            (2, tlv(0xa0, &f), vec!["pwdLastSet", "adminCount"])
        }
        Query::Encryption => (
            2,
            present("msDS-SupportedEncryptionTypes"),
            vec!["msDS-SupportedEncryptionTypes"],
        ),
        Query::PrivilegedGroups => {
            let mut f = equal("objectClass", b"group");
            f.extend(equal("adminCount", b"1"));
            (
                2,
                tlv(0xa0, &f),
                vec!["objectSid", "member;range=0-499", "uSNChanged"],
            )
        }
        Query::FineGrainedPolicy => (
            2,
            equal("objectClass", b"msDS-PasswordSettings"),
            vec![
                "msDS-MinimumPasswordLength",
                "msDS-PasswordHistoryLength",
                "msDS-LockoutThreshold",
                "msDS-PasswordComplexityEnabled",
                "msDS-PasswordReversibleEncryptionEnabled",
            ],
        ),
        Query::VisibleUsers | Query::NamedUsers => {
            let mut filter = equal("objectCategory", b"person");
            filter.extend(equal("objectClass", b"user"));
            let mut attrs = vec!["userAccountControl", "lastLogonTimestamp", "pwdLastSet"];
            if query == Query::NamedUsers {
                attrs.extend(["sAMAccountName", "displayName", "userPrincipalName"]);
            }
            (2, tlv(0xa0, &filter), attrs)
        }
        Query::DomainAdmins(sid) | Query::EnterpriseAdmins(sid) => {
            let mut filter = equal("objectClass", b"group");
            filter.extend(equal("objectSid", &sid));
            (
                2,
                tlv(0xa0, &filter),
                vec!["objectSid", "member;range=0-499", "uSNChanged"],
            )
        }
        Query::VisibleComputers => (
            2,
            equal("objectCategory", b"computer"),
            vec!["userAccountControl", "lastLogonTimestamp"],
        ),
        Query::NamedComputers => (
            2,
            equal("objectCategory", b"computer"),
            vec![
                "name",
                "operatingSystem",
                "userAccountControl",
                "lastLogonTimestamp",
            ],
        ),
        Query::VisibleGroups => (2, equal("objectClass", b"group"), vec!["groupType"]),
        Query::NamedGroups => (2, equal("objectClass", b"group"), vec!["name", "groupType"]),
        Query::VisibleGroupPolicies => (
            2,
            equal("objectClass", b"groupPolicyContainer"),
            vec!["flags"],
        ),
        Query::NamedGroupPolicies => (
            2,
            equal("objectClass", b"groupPolicyContainer"),
            vec!["name", "displayName", "flags"],
        ),
        Query::VisibleOrganizationalUnits => {
            (2, equal("objectClass", b"organizationalUnit"), vec!["1.1"])
        }
        Query::NamedOrganizationalUnits => {
            (2, equal("objectClass", b"organizationalUnit"), vec!["1.1"])
        }
        Query::Healthcheck(index) => {
            let spec = crate::ad_healthcheck::SEARCHES
                .get(usize::from(index))
                .ok_or("Unknown healthcheck search")?;
            (
                u32::from(spec.scope),
                healthcheck_filter(&spec.filter),
                spec.attrs.to_vec(),
            )
        }
    };
    let mut body = tlv(4, base.as_bytes());
    body.extend(integer(0x0a, scope));
    body.extend(integer(0x0a, 0));
    body.extend(integer(2, 100));
    body.extend(integer(2, 2));
    body.extend(tlv(1, &[0]));
    body.extend(filter);
    let attrs = attrs
        .into_iter()
        .flat_map(|a| tlv(4, a.as_bytes()))
        .collect::<Vec<_>>();
    body.extend(tlv(0x30, &attrs));
    let mut message = integer(2, id);
    message.extend(tlv(0x63, &body));
    Ok(tlv(0x30, &message))
}
const PAGING_OID: &[u8] = b"1.2.840.113556.1.4.319";
fn paging_control(cookie: &[u8]) -> Vec<u8> {
    let mut value = integer(2, 250);
    value.extend(tlv(4, cookie));
    let mut control = tlv(4, PAGING_OID);
    control.extend(tlv(1, &[0xff]));
    control.extend(tlv(4, &tlv(0x30, &value)));
    let mut controls = tlv(0x30, &control);
    // Keep this search inside the DC's selected naming context.
    controls.extend(tlv(0x30, &tlv(4, b"1.2.840.113556.1.4.1339")));
    tlv(0xa0, &controls)
}
fn page_cookie(packet: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let (_, mut body) = take(&mut &packet[..])?;
    take(&mut body)?;
    take(&mut body)?;
    if body.is_empty() {
        return Ok(None);
    }
    let (tag, mut controls) = take(&mut body)?;
    if tag != 0xa0 || !body.is_empty() {
        return Err("Invalid LDAP controls".into());
    }
    let mut cookie = None;
    while !controls.is_empty() {
        let (tag, mut control) = take(&mut controls)?;
        if tag != 0x30 {
            return Err("Invalid LDAP control".into());
        }
        let (tag, oid) = take(&mut control)?;
        if tag != 4 {
            return Err("Invalid LDAP control OID".into());
        }
        if oid != PAGING_OID {
            continue;
        }
        if cookie.is_some() {
            return Err("Duplicate LDAP page control".into());
        }
        let (mut tag, mut value) = take(&mut control)?;
        if tag == 1 {
            (tag, value) = take(&mut control)?;
        }
        if tag != 4 || !control.is_empty() {
            return Err("Invalid LDAP page control".into());
        }
        let (tag, mut fields) = take(&mut value)?;
        if tag != 0x30 || !value.is_empty() {
            return Err("Invalid LDAP page value".into());
        }
        let (tag, estimate) = take(&mut fields)?;
        if tag != 2 || number(estimate).is_none() {
            return Err("Invalid LDAP page size".into());
        }
        let (tag, value) = take(&mut fields)?;
        if tag != 4 || value.len() > 4096 || !fields.is_empty() {
            return Err("Invalid LDAP page cookie".into());
        }
        cookie = Some(value.to_vec());
    }
    Ok(cookie)
}
fn page_request(id: u32, query: Query, base: &str, cookie: &[u8]) -> Result<Vec<u8>, String> {
    let request = search_request(id, query, base)?;
    let (_, mut body) = take(&mut &request[..])?;
    take(&mut body)?;
    let (_, mut search) = take(&mut body)?;
    let mut fields = Vec::new();
    for _ in 0..3 {
        let (tag, value) = take(&mut search)?;
        fields.extend(tlv(tag, value));
    }
    take(&mut search)?; // No server size limit across pages; client budgets remain bounded.
    fields.extend(integer(2, 0));
    fields.extend(search);
    let mut body = integer(2, id);
    body.extend(tlv(0x63, &fields));
    body.extend(paging_control(cookie));
    Ok(tlv(0x30, &body))
}
fn range_request(id: u32, dn: &str, offset: usize) -> Vec<u8> {
    let mut body = tlv(4, dn.as_bytes());
    body.extend(integer(10, 0));
    body.extend(integer(10, 0));
    body.extend(integer(2, 1));
    body.extend(integer(2, 2));
    body.extend(tlv(1, &[0]));
    body.extend(tlv(0x87, b"objectClass"));
    let mut attrs = tlv(
        4,
        format!("member;range={offset}-{}", offset + 499).as_bytes(),
    );
    attrs.extend(tlv(4, b"uSNChanged"));
    body.extend(tlv(0x30, &attrs));
    let mut message = integer(2, id);
    message.extend(tlv(0x63, &body));
    tlv(0x30, &message)
}
type SearchPage = (Vec<Entry>, u16, Option<Vec<u8>>);
fn receive_search(
    session: &mut Session,
    id: u32,
    deadline: Instant,
    coverage: &mut Coverage,
    limit: usize,
) -> Result<SearchPage, String> {
    let mut entries = Vec::new();
    let mut partial = 0;
    loop {
        let packet = read_message(&mut *session.io, deadline)?;
        coverage.response_bytes += packet.len();
        if coverage.response_bytes > 8 * 1024 * 1024 {
            return Err("LDAP response byte budget exhausted".into());
        }
        let (tag, body) = message(&packet, id)?;
        match tag {
            0x64 => {
                if entries.len() < limit {
                    entries.push(parse_entry(body)?);
                } else {
                    partial = 4;
                }
            }
            0x73 => partial = 10,
            0x65 => {
                let code = result_code(body).ok_or("Invalid LDAP result")?;
                return Ok((
                    entries,
                    if code == 0 { partial } else { code },
                    page_cookie(&packet)?,
                ));
            }
            _ => return Err("Unexpected LDAP response operation".into()),
        }
    }
}
fn directory_search(
    session: &mut Session,
    query: Query,
    base: &str,
    deadline: Instant,
) -> Result<Search, String> {
    let paged = !matches!(query, Query::RootDse | Query::Policy);
    let mut result = Search::default();
    let mut cookie = Vec::new();
    let mut seen = BTreeSet::new();
    loop {
        let id = session.next;
        session.next += 1;
        let request = if paged {
            page_request(id, query, base, &cookie)?
        } else {
            search_request(id, query, base)?
        };
        session
            .io
            .write_all(&request)
            .map_err(|_| "LDAP query write failed")?;
        result.coverage.pages += 1;
        let (entries, code, next) = receive_search(
            session,
            id,
            deadline,
            &mut result.coverage,
            if paged {
                5000 - result.entries.len()
            } else {
                100
            },
        )?;
        let count = result.entries.len();
        let mut duplicate = false;
        for entry in entries {
            if !paged || seen.insert(entry.dn.to_ascii_lowercase()) {
                result.entries.push(entry);
            } else {
                duplicate = true;
            }
        }
        if duplicate {
            result.coverage.limit_reason = "connection_budget".into();
            break;
        }
        result.code = code;
        if code != 0 {
            result.coverage.limit_reason = format!("ldap_result_{code}");
            break;
        }
        if !paged {
            result.complete = true;
            break;
        }
        match next {
            Some(next) if next.is_empty() => {
                result.complete = true;
                break;
            }
            Some(next) => cookie = next,
            None => {
                result.coverage.limit_reason = "missing_page_control".into();
                break;
            }
        }
        if result.coverage.pages >= 20
            || result.entries.len() >= 5000
            || result.entries.len() == count
            || Instant::now() + Duration::from_millis(250) >= deadline
        {
            result.coverage.limit_reason = "connection_budget".into();
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    if matches!(
        query,
        Query::PrivilegedGroups | Query::DomainAdmins(_) | Query::EnterpriseAdmins(_)
    ) && result.complete
    {
        for entry in &mut result.entries {
            if !expand_members(session, entry, base, deadline, &mut result.coverage)? {
                result.complete = false;
                result.coverage.limit_reason = "membership_incomplete".into();
            }
        }
    }
    result.coverage.entries = result.entries.len();
    result.coverage.complete = result.complete;
    Ok(result)
}
fn expand_members(
    session: &mut Session,
    entry: &mut Entry,
    base: &str,
    deadline: Instant,
    coverage: &mut Coverage,
) -> Result<bool, String> {
    let mut current = entry.clone();
    let mut members = Vec::new();
    let version = entry.text("usnchanged").map(str::to_owned);
    loop {
        let ranges: Vec<_> = current
            .attrs
            .iter()
            .filter(|(k, _)| k.starts_with("member;range="))
            .collect();
        if ranges.is_empty() {
            return Ok(members.is_empty());
        }
        if ranges.len() != 1 {
            return Ok(false);
        }
        let (key, values) = ranges[0];
        let Some((low, high)) = key[13..].split_once('-') else {
            return Ok(false);
        };
        if low.parse::<usize>().ok() != Some(members.len()) || members.len() + values.len() > 20000
        {
            return Ok(false);
        }
        if high != "*"
            && high.parse::<usize>().ok().and_then(|h| h.checked_add(1))
                != Some(members.len() + values.len())
        {
            return Ok(false);
        }
        members.extend(values.clone());
        if high == "*" {
            entry.attrs.retain(|k, _| !k.starts_with("member;range="));
            entry.attrs.insert("member".into(), members);
            return Ok(true);
        }
        let dn = entry.dn.to_ascii_lowercase();
        let base = base.to_ascii_lowercase();
        if version.is_none()
            || !(dn == base || dn.ends_with(&format!(",{base}")))
            || coverage.range_requests >= 128
            || Instant::now() + Duration::from_millis(250) >= deadline
            || values.is_empty()
        {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(250));
        let id = session.next;
        session.next += 1;
        session
            .io
            .write_all(&range_request(id, &entry.dn, members.len()))
            .map_err(|_| "LDAP range request failed")?;
        coverage.range_requests += 1;
        let (mut entries, code, _) = receive_search(session, id, deadline, coverage, 2)?;
        if code != 0 || entries.len() != 1 {
            return Ok(false);
        }
        current = entries.remove(0);
        if !current.dn.eq_ignore_ascii_case(&entry.dn)
            || current.text("usnchanged") != version.as_deref()
        {
            return Ok(false);
        }
    }
}

fn parse_smb_signing(bytes: &[u8]) -> Result<bool, String> {
    if bytes.len() < 128
        || &bytes[..4] != b"\xfeSMB"
        || bytes[4..6] != 64u16.to_le_bytes()
        || bytes[8..12] != [0; 4]
        || bytes[12..14] != [0; 2]
        || bytes[16] & 1 == 0
        || bytes[24..32] != [0; 8]
        || bytes[64..66] != 65u16.to_le_bytes()
        || ![0x0202, 0x0210, 0x0300, 0x0302].contains(&u16::from_le_bytes([bytes[68], bytes[69]]))
    {
        return Err("Invalid SMB2 negotiation response".into());
    }
    let mode = u16::from_le_bytes([bytes[66], bytes[67]]);
    if mode & !3 != 0 || mode & 1 == 0 {
        return Err("Invalid SMB2 security mode".into());
    }
    Ok(mode & 2 != 0)
}
pub(crate) fn root_request() -> Vec<u8> {
    search_request(1, Query::RootDse, "").expect("fixed RootDSE request")
}
pub(crate) fn root_summary(
    mut bytes: &[u8],
) -> Result<std::collections::BTreeMap<String, Vec<String>>, String> {
    let mut entries = Vec::new();
    let mut done = false;
    while !bytes.is_empty() {
        let original = bytes;
        let (_, body) = take(&mut bytes)?;
        let used = original.len() - bytes.len();
        let (tag, value) = message(&original[..used], 1)?;
        match tag {
            0x64 => entries.push(parse_entry(value)?),
            0x65 => {
                if result_code(value) != Some(0) {
                    return Err("RootDSE search not readable".into());
                }
                done = true;
            }
            _ => return Err("Unexpected RootDSE response".into()),
        }
        let _ = body;
        if entries.len() > 1 {
            return Err("RootDSE returned multiple entries".into());
        }
    }
    if !done || entries.len() != 1 {
        return Err("RootDSE response incomplete".into());
    }
    Ok(crate::ad::safe_root(&Search {
        entries,
        code: 0,
        complete: true,
        coverage: Coverage::default(),
    }))
}
pub(crate) fn smb_mode(bytes: &[u8]) -> Result<bool, String> {
    parse_smb_signing(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    struct MemoryConnection(std::io::Cursor<Vec<u8>>);
    impl Read for MemoryConnection {
        fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
            self.0.read(bytes)
        }
    }
    impl Write for MemoryConnection {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    fn response(id: u32, tag: u8, body: &[u8]) -> Vec<u8> {
        let mut packet = integer(2, id);
        packet.extend(tlv(tag, body));
        tlv(0x30, &packet)
    }
    #[test]
    fn referrals_and_entry_limits_do_not_desynchronize_followup_searches() {
        let mut done = integer(10, 0);
        done.extend(tlv(4, b""));
        done.extend(tlv(4, b""));
        let mut entry = tlv(4, b"");
        entry.extend(tlv(0x30, b""));
        for limited in [false, true] {
            let mut bytes = Vec::new();
            if limited {
                for _ in 0..101 {
                    bytes.extend(response(1, 0x64, &entry));
                }
            } else {
                bytes.extend(response(1, 0x73, &tlv(4, b"ldap://outside.example.test")));
            }
            bytes.extend(response(1, 0x65, &done));
            bytes.extend(response(2, 0x64, &entry));
            bytes.extend(response(2, 0x65, &done));
            let dc = Controller {
                address: "192.0.2.10".parse().unwrap(),
                hostname: String::new(),
            };
            let mut native = Native::new();
            native.sessions.insert(
                (dc.address, 636, true),
                Session {
                    io: Box::new(MemoryConnection(std::io::Cursor::new(bytes))),
                    next: 1,
                    authenticated: true,
                },
            );
            let first = native.ldap(&dc, true, Query::Policy, "", "", "").unwrap();
            assert!(!first.complete);
            assert_eq!(first.code, if limited { 4 } else { 10 });
            assert_eq!(first.entries.len(), if limited { 100 } else { 0 });
            let second = native.ldap(&dc, true, Query::Policy, "", "", "").unwrap();
            assert!(second.complete);
            assert_eq!(second.entries.len(), 1);
        }
    }
    fn search_done(id: u32, cookie: Option<&[u8]>) -> Vec<u8> {
        let mut done = integer(10, 0);
        done.extend(tlv(4, b""));
        done.extend(tlv(4, b""));
        let mut body = integer(2, id);
        body.extend(tlv(0x65, &done));
        if let Some(cookie) = cookie {
            body.extend(paging_control(cookie));
        }
        tlv(0x30, &body)
    }
    fn entry_response(id: u32, dn: &str, attrs: &[(&str, Vec<Vec<u8>>)]) -> Vec<u8> {
        let mut body = tlv(4, dn.as_bytes());
        let mut attributes = Vec::new();
        for (key, values) in attrs {
            let mut a = tlv(4, key.as_bytes());
            a.extend(tlv(
                0x31,
                &values.iter().flat_map(|v| tlv(4, v)).collect::<Vec<_>>(),
            ));
            attributes.extend(tlv(0x30, &a));
        }
        body.extend(tlv(0x30, &attributes));
        let mut msg = integer(2, id);
        msg.extend(tlv(0x64, &body));
        tlv(0x30, &msg)
    }
    fn session_fixture(bytes: Vec<u8>) -> Session {
        Session {
            io: Box::new(MemoryConnection(std::io::Cursor::new(bytes))),
            next: 1,
            authenticated: true,
        }
    }
    #[test]
    fn paging_accepts_repeated_opaque_cookie_with_progress() {
        let mut bytes = Vec::new();
        for id in 1..=3 {
            bytes.extend(entry_response(id, &format!("CN={id},DC=test"), &[]));
            bytes.extend(search_done(
                id,
                Some(if id == 3 { b"" } else { b"same-cookie" }),
            ));
        }
        let result = directory_search(
            &mut session_fixture(bytes),
            Query::Spn,
            "DC=test",
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        assert!(result.complete);
        assert_eq!(result.entries.len(), 3);
        assert_eq!(result.coverage.pages, 3);
    }
    #[test]
    fn healthcheck_requests_encode_catalog_filters_and_bounds() {
        let index = crate::ad_healthcheck::SEARCHES
            .iter()
            .position(|spec| spec.key == "users")
            .unwrap() as u16;
        let request = search_request(3, Query::Healthcheck(index), "DC=example,DC=test").unwrap();
        let text = String::from_utf8_lossy(&request);
        assert!(text.contains("objectCategory"));
        assert!(text.contains("userPrincipalName"));
        assert!(text.contains("DC=example,DC=test"));
        assert!(search_request(3, Query::Healthcheck(u16::MAX), "").is_err());
    }

    #[test]
    fn paging_missing_control_and_no_progress_are_incomplete() {
        let result = directory_search(
            &mut session_fixture(search_done(1, None)),
            Query::Spn,
            "DC=test",
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        assert!(!result.complete);
        assert_eq!(result.coverage.limit_reason, "missing_page_control");
        let result = directory_search(
            &mut session_fixture(search_done(1, Some(b"next"))),
            Query::Spn,
            "DC=test",
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        assert!(!result.complete);
        assert_eq!(result.coverage.limit_reason, "connection_budget");
        assert!(page_cookie(&search_done(1, Some(&vec![0; 4097]))).is_err());
    }
    #[test]
    fn ranged_members_require_contiguous_offsets_and_stable_version() {
        for (range, version, expected) in [
            ("500-*", "10", true),
            ("501-*", "10", false),
            ("500-*", "11", false),
        ] {
            let mut entry = Entry {
                dn: "CN=group,DC=test".into(),
                ..Default::default()
            };
            entry.attrs.insert(
                "member;range=0-499".into(),
                (0..500).map(|v| v.to_string().into_bytes()).collect(),
            );
            entry
                .attrs
                .insert("usnchanged".into(), vec![b"10".to_vec()]);
            let mut bytes = entry_response(
                1,
                &entry.dn,
                &[
                    (&format!("member;range={range}"), vec![b"last".to_vec()]),
                    ("uSNChanged", vec![version.as_bytes().to_vec()]),
                ],
            );
            bytes.extend(search_done(1, None));
            let mut coverage = Coverage::default();
            assert_eq!(
                expand_members(
                    &mut session_fixture(bytes),
                    &mut entry,
                    "DC=test",
                    Instant::now() + Duration::from_secs(5),
                    &mut coverage
                )
                .unwrap(),
                expected
            );
            assert_eq!(coverage.range_requests, 1);
            if expected {
                assert_eq!(entry.attrs["member"].len(), 501);
                assert!(!entry.attrs.keys().any(|k| k.starts_with("member;range=")));
            }
        }
    }
    #[test]
    fn large_group_continues_past_ad_default_range() {
        let values = || {
            (0..500)
                .map(|n| n.to_string().into_bytes())
                .collect::<Vec<_>>()
        };
        let mut entry = Entry {
            dn: "CN=group,DC=test".into(),
            ..Default::default()
        };
        entry.attrs.insert("member;range=0-499".into(), values());
        entry
            .attrs
            .insert("usnchanged".into(), vec![b"10".to_vec()]);
        let mut bytes = Vec::new();
        for (id, range) in [(1, "500-999"), (2, "1000-1499"), (3, "1500-*")] {
            bytes.extend(entry_response(
                id,
                &entry.dn,
                &[
                    (
                        &format!("member;range={range}"),
                        if id == 3 {
                            vec![b"last".to_vec()]
                        } else {
                            values()
                        },
                    ),
                    ("uSNChanged", vec![b"10".to_vec()]),
                ],
            ));
            bytes.extend(search_done(id, None));
        }
        let mut coverage = Coverage::default();
        assert!(
            expand_members(
                &mut session_fixture(bytes),
                &mut entry,
                "DC=test",
                Instant::now() + Duration::from_secs(5),
                &mut coverage
            )
            .unwrap()
        );
        assert_eq!(entry.attrs["member"].len(), 1501);
        assert_eq!(coverage.range_requests, 3);
    }
    #[test]
    fn paging_budget_is_explicit_and_starttls_session_is_preferred() {
        let mut bytes = Vec::new();
        for id in 1..=20 {
            bytes.extend(entry_response(id, &format!("CN={id},DC=test"), &[]));
            bytes.extend(search_done(id, Some(b"continuation")));
        }
        let result = directory_search(
            &mut session_fixture(bytes),
            Query::Spn,
            "DC=test",
            Instant::now() + Duration::from_secs(10),
        )
        .unwrap();
        assert!(!result.complete);
        assert_eq!(result.coverage.pages, 20);
        assert_eq!(result.coverage.limit_reason, "connection_budget");
        let dc = Controller {
            address: "192.0.2.10".parse().unwrap(),
            hostname: String::new(),
        };
        let mut native = Native::new();
        native
            .sessions
            .insert((dc.address, 636, true), session_fixture(vec![]));
        native.sessions.insert(
            (dc.address, 389, true),
            session_fixture(search_done(1, None)),
        );
        assert!(
            native
                .secure_ldap(&dc, Query::Policy, "DC=test", "", "")
                .unwrap()
                .complete
        );
    }
    #[test]
    fn ranged_members_never_query_outside_base_or_without_version() {
        let mut entry = Entry {
            dn: "CN=group,DC=outside".into(),
            ..Default::default()
        };
        entry
            .attrs
            .insert("member;range=0-0".into(), vec![b"a".to_vec()]);
        let mut coverage = Coverage::default();
        assert!(
            !expand_members(
                &mut session_fixture(vec![]),
                &mut entry,
                "DC=test",
                Instant::now() + Duration::from_secs(5),
                &mut coverage
            )
            .unwrap()
        );
        assert_eq!(coverage.range_requests, 0);
    }
    #[test]
    fn starttls_rejection_does_not_send_bind() {
        let mut result = integer(10, 52);
        result.extend(tlv(4, b""));
        result.extend(tlv(4, b"private diagnostic"));
        let mut response = integer(2, 1);
        response.extend(tlv(0x78, &result));
        let mut pipe = MemoryConnection(std::io::Cursor::new(tlv(0x30, &response)));
        assert!(start_tls(&mut pipe, Instant::now() + Duration::from_secs(1)).is_err());
    }

    #[test]
    fn broken_ldap_stream_is_discarded() {
        let dc = Controller {
            address: "192.0.2.10".parse().unwrap(),
            hostname: String::new(),
        };
        let mut native = Native::new();
        native.sessions.insert(
            (dc.address, 636, true),
            Session {
                io: Box::new(MemoryConnection(std::io::Cursor::new(vec![0x30, 0x80]))),
                next: 1,
                authenticated: true,
            },
        );
        assert!(native.ldap(&dc, true, Query::Policy, "", "", "").is_err());
        assert!(!native.sessions.contains_key(&(dc.address, 636, true)));
    }
    #[test]
    fn user_queries_exclude_computer_subclasses() {
        for q in [Query::NoPreauth, Query::Spn] {
            let request = search_request(1, q, "DC=example,DC=test").unwrap();
            let person = equal("objectCategory", b"person");
            assert!(request.windows(person.len()).any(|w| w == person));
        }
    }
    #[test]
    fn dns_correlates_question_and_rejects_scope_tricks() {
        let query = dns_query(7, "_ldap._tcp.example.test", 33).unwrap();
        let mut response = query.clone();
        response[2] = 0x81;
        response[3] = 0x80;
        assert!(
            dns_parse(&response, 7, "_ldap._tcp.example.test", 33)
                .unwrap()
                .is_empty()
        );
        assert!(dns_parse(&response, 8, "_ldap._tcp.example.test", 33).is_err());
        response[2] |= 2;
        assert!(dns_parse(&response, 7, "_ldap._tcp.example.test", 33).is_err());
        let mut at = 0;
        assert!(name_at(&[0xc0, 0], &mut at).is_err());
    }
    #[test]
    fn ldap_parses_entries_and_denial_without_logging() {
        let mut attr = tlv(4, b"userAccountControl");
        attr.extend(tlv(0x31, &tlv(4, b"4194304")));
        let mut body = tlv(4, b"CN=sensitive-user,DC=example,DC=test");
        body.extend(tlv(0x30, &tlv(0x30, &attr)));
        let entry = parse_entry(&body).unwrap();
        assert_eq!(entry.number("userAccountControl"), Some(4194304));
        let mut denial = integer(10, 50);
        denial.extend(tlv(4, b""));
        denial.extend(tlv(4, b"redacted diagnostic"));
        assert_eq!(result_code(&denial), Some(50));
        assert!(take(&mut &[0x30, 0x80][..]).is_err());
    }
    #[test]
    fn rejected_bind_is_not_retried_and_no_followup_search_is_sent() {
        struct Pipe {
            read: std::io::Cursor<Vec<u8>>,
            writes: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
        }
        impl Read for Pipe {
            fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                self.read.read(b)
            }
        }
        impl Write for Pipe {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.writes.lock().unwrap().push(b.to_vec());
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut denial = integer(10, 49);
        denial.extend(tlv(4, b""));
        denial.extend(tlv(4, b"secret server diagnostic"));
        let mut packet = integer(2, 1);
        packet.extend(tlv(0x61, &denial));
        let writes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let dc = Controller {
            address: "192.0.2.10".parse().unwrap(),
            hostname: "dc.example.test".into(),
        };
        let mut native = Native::new();
        native.sessions.insert(
            (dc.address, 636, true),
            Session {
                io: Box::new(Pipe {
                    read: std::io::Cursor::new(tlv(0x30, &packet)),
                    writes: writes.clone(),
                }),
                next: 1,
                authenticated: false,
            },
        );
        for _ in 0..2 {
            assert!(
                native
                    .ldap(
                        &dc,
                        true,
                        Query::Policy,
                        "DC=example,DC=test",
                        "fixture-reader",
                        "ephemeral-placeholder"
                    )
                    .is_err()
            );
        }
        assert_eq!(writes.lock().unwrap().len(), 1);
        assert!(native.auth_failed);
    }
    #[test]
    fn ldap_requests_are_search_only_and_bound() {
        for q in QUERIES {
            let p = search_request(1, q, "DC=example,DC=test").unwrap();
            assert_eq!(message(&p, 1).unwrap().0, 0x63);
            assert!(p.len() < 4096);
        }
        assert!(search_request(1, Query::Policy, "bad\nbase").is_err());
    }
    #[test]
    fn time_budget_is_enforced_before_read() {
        let mut cursor = std::io::Cursor::new(vec![1u8]);
        assert!(
            read_deadline(
                &mut cursor,
                &mut [0],
                Instant::now() - Duration::from_secs(1)
            )
            .is_err()
        );
    }
    #[test]
    fn smb_negotiate_security_mode_requires_correlated_packet() {
        let mut p = vec![0u8; 128];
        p[..4].copy_from_slice(b"\xfeSMB");
        p[4..6].copy_from_slice(&64u16.to_le_bytes());
        p[16] = 1;
        p[64..66].copy_from_slice(&65u16.to_le_bytes());
        p[66] = 3;
        p[68..70].copy_from_slice(&0x0210u16.to_le_bytes());
        assert!(parse_smb_signing(&p).unwrap());
        p[66] = 1;
        assert!(!parse_smb_signing(&p).unwrap());
        p[8] = 1;
        assert!(parse_smb_signing(&p).is_err());
    }
}
