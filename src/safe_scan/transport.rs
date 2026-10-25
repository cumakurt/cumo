// SPDX-License-Identifier: AGPL-3.0-only
//! Fixed negotiation messages only. Every socket uses the scanner's pinned IP/port.
use super::*;
use std::{
    io::{Read, Write},
    time::{Duration, Instant},
};
trait Io: Read + Write {}
impl<T: Read + Write> Io for T {}
pub struct Native {
    address: SocketAddr,
    host: String,
    interface: String,
    deadline: Instant,
    requests: usize,
}
impl Native {
    pub fn new(address: SocketAddr, host: &str, interface: &str) -> Self {
        Self {
            address,
            host: crate::targets::Target::parse(host)
                .map(|t| t.host)
                .unwrap_or_default(),
            interface: interface.into(),
            deadline: Instant::now() + Duration::from_secs(6),
            requests: 0,
        }
    }
    fn connect(&mut self, secure: bool) -> Result<Box<dyn Io>, String> {
        if self.requests >= 3 || Instant::now() >= self.deadline {
            return Err("Safe protocol request budget exhausted".into());
        }
        self.requests += 1;
        let stream = crate::net_policy::tcp_connect(
            self.address,
            Duration::from_millis(750),
            &self.interface,
        )?;
        stream
            .set_read_timeout(Some(Duration::from_millis(500)))
            .map_err(|_| "Read timeout unavailable")?;
        stream
            .set_write_timeout(Some(Duration::from_millis(500)))
            .map_err(|_| "Write timeout unavailable")?;
        if secure {
            Ok(Box::new(
                crate::tls::TlsStream::wrap_socket(stream, &self.host, true, &[])
                    .map_err(|_| "Verified TLS was not established")?,
            ))
        } else {
            Ok(Box::new(stream))
        }
    }
    fn read(&self, io: &mut dyn Io, limit: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut block = [0; 2048];
        while out.len() < limit && Instant::now() < self.deadline {
            let size = (limit - out.len()).min(block.len());
            match io.read(&mut block[..size]) {
                Ok(0) => break,
                Ok(n) => out.extend(&block[..n]),
                Err(_) => break,
            }
        }
        out
    }
    fn line(&self, io: &mut dyn Io, limit: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut byte = [0];
        while out.len() < limit && Instant::now() < self.deadline {
            if io.read_exact(&mut byte).is_err() {
                break;
            }
            out.push(byte[0]);
            if byte[0] == b'\n' {
                break;
            }
        }
        out
    }
    fn request(&mut self, bytes: &[u8], secure: bool) -> Result<Wire, String> {
        let mut io = self.connect(secure)?;
        io.write_all(bytes)
            .map_err(|_| "Negotiation write failed")?;
        let first = self.read(&mut *io, 32768);
        if first.is_empty() {
            return Err("No protocol response".into());
        }
        Ok(Wire {
            first,
            second: vec![],
            tls: if secure { "verified_tls" } else { "plaintext" }.into(),
        })
    }
}
pub fn rpc_request(program: u32, version: u32, procedure: u32, args: &[u8]) -> Vec<u8> {
    let mut p = Vec::new();
    for word in [0x43554d4f, 0, 2, program, version, procedure, 0, 0, 0, 0] {
        p.extend(word.to_be_bytes());
    }
    p.extend(args);
    let mut out = ((p.len() as u32) | 0x80000000).to_be_bytes().to_vec();
    out.extend(p);
    out
}
fn smb_negotiate() -> Vec<u8> {
    let digest = crate::digest::sha256(b"Cumo read-only negotiation");
    crate::native_smb::compatibility_request(std::array::from_fn(|i| digest[i]))
}

fn smb1_negotiate() -> Vec<u8> {
    let mut p = vec![0; 32];
    p[..4].copy_from_slice(b"\xffSMB");
    p[4] = 0x72;
    p[9] = 0x18;
    p[10..12].copy_from_slice(&0x2801u16.to_le_bytes());
    p[30] = 1;
    p.push(0);
    let dialect = b"\x02NT LM 0.12\0";
    p.extend((dialect.len() as u16).to_le_bytes());
    p.extend(dialect);
    let mut out = (p.len() as u32).to_be_bytes().to_vec();
    out.extend(p);
    out
}
fn rpc_bind() -> Vec<u8> {
    let mut p = vec![5, 0, 11, 3, 0x10, 0, 0, 0, 72, 0, 0, 0, 1, 0, 0, 0];
    p.extend(4280u16.to_le_bytes());
    p.extend(4280u16.to_le_bytes());
    p.extend([0; 4]);
    p.extend([1, 0, 0, 0, 0, 0, 1, 0]);
    p.extend([
        0x08, 0x83, 0xaf, 0xe1, 0x1f, 0x5d, 0xc9, 0x11, 0x91, 0xa4, 0x08, 0, 0x2b, 0x14, 0xa0, 0xfa,
    ]);
    p.extend(3u32.to_le_bytes());
    p.extend([
        0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0, 0x2b, 0x10, 0x48, 0x60,
    ]);
    p.extend(2u32.to_le_bytes());
    p
}
fn prelogin() -> Vec<u8> {
    let mut body = vec![0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 0xff];
    body.extend([16, 0, 0, 0, 0, 0, 1]);
    let len = body.len() + 8;
    let mut p = vec![0x12, 1, (len >> 8) as u8, len as u8, 0, 0, 1, 0];
    p.extend(body);
    p
}
impl Transport for Native {
    fn exchange(&mut self, p: Protocol) -> Result<Wire, String> {
        match p {
            Protocol::Ftp | Protocol::Ssh | Protocol::Vnc | Protocol::Unknown => {
                let secure = p == Protocol::Ftp && self.address.port() == 990;
                let mut io = self.connect(secure)?;
                let first = if p == Protocol::Vnc {
                    let mut b = [0; 12];
                    io.read_exact(&mut b)
                        .map_err(|_| "RFB greeting unavailable")?;
                    b.to_vec()
                } else {
                    self.line(&mut *io, 512)
                };
                let mut second = Vec::new();
                if (p == Protocol::Ssh || p == Protocol::Unknown) && first.starts_with(b"SSH-") {
                    io.write_all(b"SSH-2.0-Cumo_ReadOnly\r\n")
                        .map_err(|_| "SSH identification failed")?;
                    second = self.read(&mut *io, 8192);
                }
                if p == Protocol::Ftp && first.starts_with(b"220") {
                    io.write_all(b"FEAT\r\n").map_err(|_| "FTP FEAT failed")?;
                    second = self.read(&mut *io, 4096);
                }
                if p == Protocol::Vnc && first.starts_with(b"RFB 003.") {
                    let version = if &first[8..11] <= b"003" {
                        b"RFB 003.003\n"
                    } else {
                        b"RFB 003.008\n"
                    };
                    io.write_all(version)
                        .map_err(|_| "RFB version exchange failed")?;
                    second = self.read(&mut *io, 512);
                }
                Ok(Wire {
                    first,
                    second,
                    tls: if secure { "verified_tls" } else { "plaintext" }.into(),
                })
            }
            Protocol::Ldap | Protocol::Ldaps => {
                self.request(&crate::ad_transport::root_request(), p == Protocol::Ldaps)
            }
            Protocol::Wmi => self.request(&rpc_bind(), false),
            Protocol::Nfs | Protocol::NfsMount => {
                let mut args = Vec::new();
                let (program, version, procid) = if self.address.port() == 111 {
                    for value in [100003u32, 3, 6, 0] {
                        args.extend(value.to_be_bytes());
                    }
                    (100000, 2, 3)
                } else if p == Protocol::NfsMount {
                    (100005, 3, 5)
                } else {
                    (100003, 3, 0)
                };
                let mut w = self.request(&rpc_request(program, version, procid, &args), false)?;
                if w.first.len() < 4 || w.first[0] & 0x80 == 0 {
                    return Err("RPC fragment missing".into());
                }
                let size =
                    (u32::from_be_bytes(w.first[..4].try_into().unwrap()) & 0x7fffffff) as usize;
                if size + 4 != w.first.len() {
                    return Err("RPC fragment truncated".into());
                }
                w.first.drain(..4);
                Ok(w)
            }
            Protocol::Smb => {
                let mut w = self.request(&smb_negotiate(), false)?;
                if let Ok(old) = self.request(&smb1_negotiate(), false) {
                    w.second = old.first;
                }
                Ok(w)
            }
            Protocol::Rdp => {
                if Instant::now() >= self.deadline {
                    return Err("RDP time budget exhausted".into());
                }
                let mut stream = crate::net_policy::tcp_connect(
                    self.address,
                    Duration::from_millis(750),
                    &self.interface,
                )?;
                stream
                    .set_read_timeout(Some(Duration::from_millis(500)))
                    .map_err(|_| "RDP timeout unavailable")?;
                stream
                    .set_write_timeout(Some(Duration::from_millis(500)))
                    .map_err(|_| "RDP timeout unavailable")?;
                stream
                    .write_all(&crate::native_rdp::negotiation_request(3))
                    .map_err(|_| "RDP negotiation failed")?;
                let mut first = vec![0; 4];
                stream
                    .read_exact(&mut first)
                    .map_err(|_| "RDP response incomplete")?;
                let length = usize::from(u16::from_be_bytes([first[2], first[3]]));
                if ![11, 19].contains(&length) {
                    return Err("Invalid RDP response length".into());
                }
                first.resize(length, 0);
                stream
                    .read_exact(&mut first[4..])
                    .map_err(|_| "RDP response incomplete")?;
                let choice = crate::native_rdp::negotiation(&first, 3)
                    .map_err(|_| "Invalid RDP negotiation")?;
                let tls = if matches!(
                    choice,
                    crate::native_rdp::Negotiation::Selected {
                        protocol: 1 | 2,
                        ..
                    }
                ) {
                    if crate::tls::TlsStream::wrap_socket(stream, &self.host, true, &[]).is_ok() {
                        "verified_tls"
                    } else {
                        "not_assessed"
                    }
                } else {
                    "not_assessed"
                };
                Ok(Wire {
                    first,
                    second: vec![],
                    tls: tls.into(),
                })
            }
            Protocol::Winrm => {
                let secure = matches!(self.address.port(), 443 | 5986 | 8443);
                let request = format!(
                    "HEAD /wsman HTTP/1.1\r\nHost: {}:{}\r\nUser-Agent: Cumo-ReadOnly\r\nConnection: close\r\n\r\n",
                    crate::targets::authority(&self.host),
                    self.address.port()
                );
                let mut io = self.connect(secure)?;
                io.write_all(request.as_bytes())
                    .map_err(|_| "HTTP metadata request failed")?;
                let mut head = Vec::new();
                while head.len() < 8192 && Instant::now() < self.deadline {
                    let line = self.line(&mut *io, 1024);
                    let done = line == b"\r\n" || line.is_empty();
                    head.extend(line);
                    if done {
                        break;
                    }
                }
                Ok(Wire {
                    first: head,
                    second: vec![],
                    tls: if secure { "verified_tls" } else { "plaintext" }.into(),
                })
            }
            Protocol::Mssql => self.request(&prelogin(), false),
        }
    }
}
pub fn sql_browser(
    address: SocketAddr,
    interface: &str,
) -> Result<crate::advanced::UdpObservation, String> {
    if !(crate::native_wire::Endpoint {
        address,
        host: "",
        interface,
        tls: false,
    })
    .is_unicast()
    {
        return Err("SQL Browser discovery requires a selected unicast endpoint".into());
    }
    let socket = crate::net_policy::udp_bind(interface, address.is_ipv6())?;
    socket
        .set_write_timeout(Some(Duration::from_millis(500)))
        .map_err(|_| "SQL Browser write timeout unavailable")?;
    socket
        .set_read_timeout(Some(Duration::from_millis(500)))
        .map_err(|_| "SQL Browser timeout unavailable")?;
    socket
        .connect(address)
        .map_err(|_| "SQL Browser endpoint unavailable")?;
    socket.send(&[3]).map_err(|_| "SQL Browser query failed")?;
    let mut bytes = [0; 8193];
    let n = socket
        .recv(&mut bytes)
        .map_err(|_| "SQL Browser reply unavailable")?;
    let count = crate::native_sql_browser::instance_count(&bytes[..n])
        .map_err(|_| "Invalid, unsupported or oversized SQL Browser records")?;
    Ok(crate::advanced::UdpObservation {
        port: address.port(),
        status: "responded".into(),
        protocol: "SQL Browser".into(),
        evidence: format!(
            "Correlated unicast SQL Browser response: {count} instance record(s); names and instance details were discarded; no advertised endpoint was followed"
        ),
        records: vec![],
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_packets_never_contain_authentication_or_file_operations() {
        assert_eq!(rpc_bind().len(), 72);
        let sql = prelogin();
        assert_eq!(sql[0], 0x12);
        let smb = smb_negotiate();
        assert_eq!(&smb[16..18], &[0, 0]);
        let rpc = rpc_request(100003, 3, 0, &[]);
        assert_eq!(rpc.len(), 44);
        assert_eq!(&rpc[24..28], &[0; 4]);
    }
}
