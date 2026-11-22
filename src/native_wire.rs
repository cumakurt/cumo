// SPDX-License-Identifier: AGPL-3.0-only
//! Deadline-bound transport shared by native protocol inventory checks.
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream, UdpSocket},
    time::{Duration, Instant},
};
#[derive(Clone, Copy)]
pub struct Endpoint<'a> {
    pub address: SocketAddr,
    pub host: &'a str,
    pub interface: &'a str,
    pub tls: bool,
}
impl Endpoint<'_> {
    pub fn is_unicast(self) -> bool {
        let ip = self.address.ip();
        !ip.is_multicast()
            && !ip.is_unspecified()
            && !matches!(ip, std::net::IpAddr::V4(address) if address.is_broadcast())
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Cancelled,
    Deadline,
    ByteLimit,
    InvalidResponse,
    Crypto,
    Connection,
}
impl Error {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Cancelled => "Diagnostic cancelled",
            Self::Deadline => "Diagnostic time budget expired",
            Self::ByteLimit => "Diagnostic byte limit reached",
            Self::InvalidResponse => "A complete supported protocol response was not received",
            Self::Crypto => {
                "Required native cryptographic profile was unavailable or failed; no target vulnerability is established"
            }
            Self::Connection => {
                "Pinned connection or TLS negotiation failed; this does not establish secure configuration"
            }
        }
    }
}
trait Io: Read + Write {}
impl<T: Read + Write> Io for T {}
fn io_budget(deadline: Instant, active: &mut dyn FnMut() -> bool) -> Result<Duration, Error> {
    if !active() {
        return Err(Error::Cancelled);
    }
    if Instant::now() >= deadline {
        return Err(Error::Deadline);
    }
    Ok(deadline
        .saturating_duration_since(Instant::now())
        .min(Duration::from_millis(50))
        .max(Duration::from_millis(1)))
}
/// Connected UDP transport for bounded multi-packet native inventories.
pub struct Datagram<'a> {
    io: DatagramIo,
    local_address: SocketAddr,
    deadline: Instant,
    remaining: usize,
    active: &'a mut dyn FnMut() -> bool,
}
enum DatagramIo {
    Plain(UdpSocket),
    Dtls(crate::tls::TlsStream),
}
impl<'a> Datagram<'a> {
    pub fn connect(
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &'a mut dyn FnMut() -> bool,
    ) -> Result<Self, Error> {
        io_budget(deadline, &mut *active)?;
        let socket = crate::net_policy::udp_bind(endpoint.interface, endpoint.address.is_ipv6())
            .map_err(|_| Error::Connection)?;
        let address = crate::net_policy::scoped_address(
            endpoint.address.ip(),
            endpoint.address.port(),
            endpoint.interface,
        )
        .map_err(|_| Error::Connection)?;
        socket.connect(address).map_err(|_| Error::Connection)?;
        let local_address = socket.local_addr().map_err(|_| Error::Connection)?;
        let io = if endpoint.tls {
            DatagramIo::Dtls(
                crate::tls::TlsStream::wrap_datagram_cancellable(
                    socket,
                    endpoint.host,
                    deadline,
                    &mut *active,
                )
                .map_err(|_| Error::Connection)?,
            )
        } else {
            DatagramIo::Plain(socket)
        };
        Ok(Self {
            io,
            local_address,
            deadline,
            remaining: 65536,
            active,
        })
    }
    pub fn local_address(&self) -> SocketAddr {
        self.local_address
    }
    /// Reserve an earlier plaintext local UDP binding until a bounded sequence
    /// ends. This keeps OS port reuse from confusing protocols without nonces.
    pub(crate) fn retain_local_binding(&self) -> Result<UdpSocket, Error> {
        match &self.io {
            DatagramIo::Plain(socket) => socket.try_clone().map_err(|_| Error::Connection),
            DatagramIo::Dtls(_) => Err(Error::InvalidResponse),
        }
    }
    pub fn send(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if bytes.len() > 8192 || bytes.len() > self.remaining {
            return Err(Error::ByteLimit);
        }
        loop {
            let budget = io_budget(self.deadline, &mut *self.active)?;
            let result = match &mut self.io {
                DatagramIo::Plain(socket) => {
                    socket
                        .set_write_timeout(Some(budget))
                        .map_err(|_| Error::Connection)?;
                    socket.send(bytes)
                }
                DatagramIo::Dtls(stream) => stream.write(bytes),
            };
            match result {
                Ok(size) if size == bytes.len() => {
                    self.remaining -= size;
                    return Ok(());
                }
                Err(error) if retryable(&error) => {
                    if matches!(self.io, DatagramIo::Dtls(_)) {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    continue;
                }
                _ => return Err(Error::Connection),
            }
        }
    }
    pub fn receive(&mut self) -> Result<Vec<u8>, Error> {
        let mut bytes = [0; 8193];
        loop {
            if self.remaining == 0 {
                return Err(Error::ByteLimit);
            }
            let budget = io_budget(self.deadline, &mut *self.active)?;
            let result = match &mut self.io {
                DatagramIo::Plain(socket) => {
                    socket
                        .set_read_timeout(Some(budget))
                        .map_err(|_| Error::Connection)?;
                    socket.recv(&mut bytes)
                }
                DatagramIo::Dtls(stream) => stream.read(&mut bytes),
            };
            match result {
                Ok(size) if size > 8192 || size > self.remaining => return Err(Error::ByteLimit),
                Ok(size) => {
                    self.remaining -= size;
                    return Ok(bytes[..size].to_vec());
                }
                Err(error) if retryable(&error) => {
                    if matches!(self.io, DatagramIo::Dtls(_)) {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    continue;
                }
                Err(_) => return Err(Error::Connection),
            }
        }
    }
}
pub struct Session<'a> {
    io: Box<dyn Io>,
    secure: bool,
    control: TcpStream,
    deadline: Instant,
    remaining: usize,
    active: &'a mut dyn FnMut() -> bool,
    /// Holds the pacing permit for the whole bounded protocol session. Without
    /// this, `tcp_connect` would release it while reads/writes and TLS still run.
    _operation: crate::scan_runtime::live::Operation,
}
impl<'a> Session<'a> {
    /// Raise the transport budget to at least `bytes`, up to a hard ceiling.
    ///
    /// The default budget protects protocol checks whose traffic is a few
    /// kilobytes. A file-content review is a deliberate, caller-bounded read,
    /// so it tops the budget up to exactly what the caller may still read. The
    /// ceiling stops a loop or a hostile listing from turning that into an
    /// unbounded read.
    pub fn reserve(&mut self, bytes: usize, ceiling: usize) -> Result<(), Error> {
        if bytes > ceiling {
            return Err(Error::ByteLimit);
        }
        if self.remaining < bytes {
            self.remaining = bytes;
        }
        Ok(())
    }
    pub fn local_address(&self) -> Result<SocketAddr, Error> {
        self.control.local_addr().map_err(|_| Error::Connection)
    }
    pub fn connect(
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &'a mut dyn FnMut() -> bool,
    ) -> Result<Self, Error> {
        Self::connect_with_trust(endpoint, None, deadline, active)
    }
    pub fn connect_verified(
        endpoint: Endpoint<'_>,
        ca_pem: &str,
        deadline: Instant,
        active: &'a mut dyn FnMut() -> bool,
    ) -> Result<Self, Error> {
        if !endpoint.tls {
            return Err(Error::InvalidResponse);
        }
        Self::connect_with_trust(endpoint, Some(ca_pem), deadline, active)
    }
    /// Explicit HTTP allowance; protocol sessions retain their 64 KiB default.
    pub(crate) fn connect_http(
        endpoint: Endpoint<'_>,
        ca_pem: &str,
        body_limit: usize,
        deadline: Instant,
        active: &'a mut dyn FnMut() -> bool,
    ) -> Result<Self, Error> {
        if !(1024..=2097152).contains(&body_limit) {
            return Err(Error::ByteLimit);
        }
        let mut session =
            Self::connect_with_trust(endpoint, endpoint.tls.then_some(ca_pem), deadline, active)?;
        session.remaining = body_limit + 32768;
        Ok(session)
    }
    fn connect_with_trust(
        endpoint: Endpoint<'_>,
        trust: Option<&str>,
        deadline: Instant,
        active: &'a mut dyn FnMut() -> bool,
    ) -> Result<Self, Error> {
        if !active() {
            return Err(Error::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(Error::Deadline);
        }
        let operation = crate::scan_runtime::live::operation_while(&mut *active)
            .map_err(|_| Error::Cancelled)?;
        let budget = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(500))
            .max(Duration::from_millis(1));
        let stream = crate::net_policy::tcp_connect(endpoint.address, budget, endpoint.interface)
            .map_err(|_| Error::Connection)?;
        let control = stream.try_clone().map_err(|_| Error::Connection)?;
        let io: Box<dyn Io> = if endpoint.tls {
            Box::new(
                match trust {
                    Some(ca) => crate::tls::TlsStream::wrap_socket_with_ca_cancellable(
                        stream,
                        endpoint.host,
                        ca,
                        deadline,
                        &mut *active,
                    ),
                    None => crate::tls::TlsStream::wrap_socket_cancellable(
                        stream,
                        endpoint.host,
                        deadline,
                        &mut *active,
                    ),
                }
                .map_err(|_| Error::Connection)?,
            )
        } else {
            Box::new(stream)
        };
        Ok(Self {
            io,
            secure: endpoint.tls,
            control,
            deadline,
            remaining: 65536,
            active,
            _operation: operation,
        })
    }
    fn budget(&mut self) -> Result<Duration, Error> {
        io_budget(self.deadline, &mut *self.active)
    }
    pub fn start_tls(&mut self, host: &str) -> Result<(), Error> {
        self.budget()?;
        if self.secure {
            return Err(Error::InvalidResponse);
        }
        let socket = self.control.try_clone().map_err(|_| Error::Connection)?;
        let tls = crate::tls::TlsStream::wrap_socket_cancellable(
            socket,
            host,
            self.deadline,
            &mut *self.active,
        )
        .map_err(|_| Error::Connection)?;
        self.io = Box::new(tls);
        self.secure = true;
        Ok(())
    }
    pub fn send(&mut self, mut bytes: &[u8]) -> Result<(), Error> {
        if bytes.len() > self.remaining {
            return Err(Error::ByteLimit);
        }
        while !bytes.is_empty() {
            let timeout = self.budget()?;
            self.control
                .set_write_timeout(Some(timeout))
                .map_err(|_| Error::Connection)?;
            match self.io.write(bytes) {
                Ok(0) => return Err(Error::Connection),
                Ok(n) => {
                    self.remaining -= n;
                    bytes = &bytes[n..];
                }
                Err(error) if retryable(&error) => continue,
                Err(_) => return Err(Error::Connection),
            }
        }
        Ok(())
    }
    pub fn exact(&mut self, length: usize) -> Result<Vec<u8>, Error> {
        if length > self.remaining {
            return Err(Error::ByteLimit);
        }
        let mut bytes = vec![0; length];
        let mut offset = 0;
        while offset < length {
            let timeout = self.budget()?;
            self.control
                .set_read_timeout(Some(timeout))
                .map_err(|_| Error::Connection)?;
            match self.io.read(&mut bytes[offset..]) {
                Ok(0) => return Err(Error::InvalidResponse),
                Ok(n) => {
                    self.remaining -= n;
                    offset += n;
                }
                Err(error) if retryable(&error) => continue,
                Err(_) => return Err(Error::Connection),
            }
        }
        Ok(bytes)
    }
    /// EOF-delimited diagnostic responses must complete before the deadline.
    pub fn read_to_eof(&mut self, limit: usize) -> Result<Vec<u8>, Error> {
        if limit == 0 || limit > 32768 {
            return Err(Error::ByteLimit);
        }
        let mut result = Vec::new();
        loop {
            let timeout = self.budget()?;
            self.control
                .set_read_timeout(Some(timeout))
                .map_err(|_| Error::Connection)?;
            let mut bytes = [0; 1024];
            match self.io.read(&mut bytes) {
                Ok(0) => return Ok(result),
                Ok(n) => {
                    if n > self.remaining || result.len() + n > limit {
                        return Err(Error::ByteLimit);
                    }
                    self.remaining -= n;
                    result.extend_from_slice(&bytes[..n]);
                }
                Err(error) if retryable(&error) => continue,
                Err(_) => return Err(Error::Connection),
            }
        }
    }
    /// Read an available bounded block for protocols with their own framing.
    pub fn chunk(&mut self, limit: usize) -> Result<Vec<u8>, Error> {
        if limit == 0 || limit > 8192 {
            return Err(Error::ByteLimit);
        }
        let mut bytes = vec![0; limit.min(self.remaining)];
        loop {
            let timeout = self.budget()?;
            if bytes.is_empty() {
                return Err(Error::ByteLimit);
            }
            self.control
                .set_read_timeout(Some(timeout))
                .map_err(|_| Error::Connection)?;
            match self.io.read(&mut bytes) {
                Ok(0) => return Err(Error::InvalidResponse),
                Ok(count) => {
                    self.remaining -= count;
                    bytes.truncate(count);
                    return Ok(bytes);
                }
                Err(error) if retryable(&error) => continue,
                Err(_) => return Err(Error::Connection),
            }
        }
    }
    /// Require a bounded idle/EOF window, rejecting immediate trailing protocol data.
    pub fn expect_quiet(&mut self, duration: Duration) -> Result<(), Error> {
        if !(Duration::from_millis(1)..=Duration::from_millis(100)).contains(&duration) {
            return Err(Error::InvalidResponse);
        }
        let until = Instant::now() + duration;
        if until >= self.deadline {
            return Err(Error::Deadline);
        }
        let original = self.deadline;
        self.deadline = until;
        let result = self.chunk(1);
        self.deadline = original;
        match result {
            Err(Error::Deadline | Error::InvalidResponse) => Ok(()),
            Ok(_) => Err(Error::InvalidResponse),
            Err(error) => Err(error),
        }
    }
    pub fn line(&mut self) -> Result<String, Error> {
        let mut bytes = Vec::new();
        while bytes.len() < 1024 {
            let byte = self.exact(1)?[0];
            bytes.push(byte);
            if byte == b'\n' {
                bytes.pop();
                if bytes.last() == Some(&b'\r') {
                    bytes.pop();
                }
                if bytes
                    .iter()
                    .any(|byte| byte.is_ascii_control() && *byte != b'\t')
                {
                    return Err(Error::InvalidResponse);
                }
                return String::from_utf8(bytes).map_err(|_| Error::InvalidResponse);
            }
        }
        Err(Error::ByteLimit)
    }
    pub fn until_eof(&mut self, limit: usize) -> Result<Vec<u8>, Error> {
        let mut bytes = Vec::new();
        let mut block = [0; 1024];
        loop {
            let budget = self.budget()?;
            self.control
                .set_read_timeout(Some(budget))
                .map_err(|_| Error::Connection)?;
            let size = block.len().min(self.remaining);
            if size == 0 {
                return Err(Error::ByteLimit);
            }
            match self.io.read(&mut block[..size]) {
                Ok(0) => {
                    return if bytes.is_empty() {
                        Err(Error::InvalidResponse)
                    } else {
                        Ok(bytes)
                    };
                }
                Ok(n) => {
                    self.remaining -= n;
                    if bytes.len() + n > limit {
                        return Err(Error::ByteLimit);
                    }
                    bytes.extend_from_slice(&block[..n]);
                }
                Err(error) if retryable(&error) => continue,
                Err(_) => return Err(Error::Connection),
            }
        }
    }
}
fn retryable(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::Interrupted
    )
}
pub fn deadline(timeout: Duration) -> Instant {
    Instant::now()
        + timeout
            .saturating_mul(4)
            .clamp(Duration::from_millis(1), Duration::from_secs(3))
}
pub fn failed(id: &str, title: &str, error: Error) -> crate::protocol_checks::ResultRow {
    crate::protocol_checks::ResultRow {
        id: id.into(),
        title: title.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: error.reason().into(),
        recommendation: "Review reachability, scope, required access and protocol compatibility"
            .into(),
        ..Default::default()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn silent_dtls_handshake_checks_cancellation_without_changing_the_udp_peer() {
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.connect(peer.local_addr().unwrap()).unwrap();
        let started = Instant::now();
        let mut calls = 0;
        let mut active = || {
            calls += 1;
            calls < 6
        };
        assert!(
            crate::tls::TlsStream::wrap_datagram_cancellable(
                socket,
                "localhost",
                Instant::now() + Duration::from_secs(2),
                &mut active
            )
            .is_err()
        );
        assert!(started.elapsed() < Duration::from_millis(500));
        let mut bytes = [0; 2048];
        let (size, source) = peer.recv_from(&mut bytes).unwrap();
        assert!(size > 13);
        assert_eq!(bytes[0], 22);
        assert_eq!(bytes[1], 0xfe);
        assert!(source.ip().is_loopback());
    }
    #[test]
    fn silent_peer_read_is_cancellable_within_the_io_slice() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            assert_eq!(socket.read(&mut [0]).unwrap(), 0);
        });
        let started = Instant::now();
        let mut calls = 0;
        let mut active = || {
            calls += 1;
            calls <= 2
        };
        let mut session = Session::connect(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            Instant::now() + Duration::from_secs(2),
            &mut active,
        )
        .unwrap();
        assert_eq!(session.exact(1), Err(Error::Cancelled));
        assert!(started.elapsed() < Duration::from_secs(1));
        drop(session);
        server.join().unwrap();
    }
    #[test]
    fn cancelled_transport_never_connects() {
        let endpoint = Endpoint {
            address: "127.0.0.1:1".parse().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        };
        assert!(matches!(
            Session::connect(
                endpoint,
                Instant::now() + Duration::from_secs(1),
                &mut || false
            ),
            Err(Error::Cancelled)
        ));
    }
}
