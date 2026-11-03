// SPDX-License-Identifier: AGPL-3.0-only
//! Linux SYN discovery for pcap scan mode.
//!
//! Probes are rate-limited IPv4 SYN packets. A port is open only when a
//! SYN-ACK acknowledges the per-probe sequence cookie. Packet payloads are
//! not stored. Each accepted handshake is closed with a RST so the target
//! does not keep a half-open connection.
//!
//! A full raw-socket send buffer slows the probe rate. If packets still cannot
//! be queued, discovery returns [`SynScanError::Unavailable`] so the caller
//! continues in socket mode. A full buffer does not fail the task.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

pub type PortOutcomes = BTreeMap<(Ipv4Addr, u16), crate::scan_runtime::Probe>;
pub type TcpStackFingerprints = BTreeMap<(Ipv4Addr, u16), crate::advanced::TcpStackObservation>;

pub struct SynDiscovery {
    pub open: Vec<(Ipv4Addr, u16)>,
    pub fingerprints: TcpStackFingerprints,
    pub outcomes: PortOutcomes,
}

#[derive(Debug)]
pub enum SynScanError {
    /// Raw TCP sockets are unavailable. Callers should continue in socket mode.
    Unavailable(String),
    Failed(String),
}

pub fn syn_scan_with_fingerprints(
    targets: &[(Ipv4Addr, &[u16])],
    packets_per_second: u32,
    response_timeout: Duration,
    active: impl FnMut() -> bool,
    progress: impl FnMut(usize) -> Result<(), String>,
) -> Result<SynDiscovery, SynScanError> {
    #[cfg(target_os = "linux")]
    {
        linux::syn_scan_with_fingerprints(
            targets,
            packets_per_second,
            response_timeout,
            active,
            progress,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            targets,
            packets_per_second,
            response_timeout,
            active,
            progress,
        );
        Err(SynScanError::Unavailable(
            "Pcap mode requires a Linux raw TCP socket".into(),
        ))
    }
}

/// Open/close only; this capability check never transmits a packet.
pub fn capability() -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        linux::capability()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err("Raw TCP discovery is available on Linux only".into())
    }
}

/// An allocation-free permutation of a shared port list. Coprime stride visits
/// every port once, including composite list lengths.
#[derive(Clone, Copy)]
pub(crate) struct PortOrder {
    length: usize,
    offset: usize,
    stride: usize,
}
impl PortOrder {
    pub(crate) fn new(length: usize, seed: u32) -> Self {
        let mut stride = ((seed as usize)
            .wrapping_mul(1_664_525)
            .wrapping_add(1_013_904_223)
            | 1)
            % length.max(1);
        stride = stride.max(1);
        let gcd = |mut a: usize, mut b: usize| {
            while b != 0 {
                (a, b) = (b, a % b);
            }
            a
        };
        while gcd(stride, length.max(1)) != 1 {
            stride += 1;
        }
        Self {
            length,
            offset: (seed as usize) % length.max(1),
            stride,
        }
    }
    pub(crate) fn index(self, index: usize) -> usize {
        (self.offset + index * self.stride) % self.length.max(1)
    }
}

pub(crate) fn syn_cookie(source: Ipv4Addr, target: Ipv4Addr, port: u16) -> u32 {
    let mixed = u32::from(source)
        ^ u32::from(target).rotate_left(7)
        ^ u32::from(port).wrapping_mul(0x1_0001);
    mixed.wrapping_mul(0x9E37_79B1).wrapping_add(0xC0A0_5CA1) | 1
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut index = 0;
    while index + 1 < data.len() {
        sum += u16::from_be_bytes([data[index], data[index + 1]]) as u32;
        index += 2;
    }
    if index < data.len() {
        sum += (data[index] as u32) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let checksum = !(sum as u16);
    if checksum == 0 { 0xffff } else { checksum }
}

fn build_ipv4_tcp(
    source: Ipv4Addr,
    target: Ipv4Addr,
    source_port: u16,
    dest_port: u16,
    sequence: u32,
    acknowledgment: u32,
    flags: u8,
) -> [u8; 40] {
    let mut packet = [0u8; 40];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&40u16.to_be_bytes());
    packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&target.octets());
    packet[20..22].copy_from_slice(&source_port.to_be_bytes());
    packet[22..24].copy_from_slice(&dest_port.to_be_bytes());
    packet[24..28].copy_from_slice(&sequence.to_be_bytes());
    packet[28..32].copy_from_slice(&acknowledgment.to_be_bytes());
    packet[32] = 5 << 4;
    packet[33] = flags;
    packet[34..36].copy_from_slice(&65535u16.to_be_bytes());
    let ip_sum = internet_checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    let tcp_sum = tcp_checksum(source, target, &packet[20..]);
    packet[36..38].copy_from_slice(&tcp_sum.to_be_bytes());
    packet
}

fn build_syn_probe(
    source: Ipv4Addr,
    target: Ipv4Addr,
    source_port: u16,
    dest_port: u16,
    sequence: u32,
) -> Vec<u8> {
    let mut packet =
        build_ipv4_tcp(source, target, source_port, dest_port, sequence, 0, 0x02).to_vec();
    packet.resize(60, 0);
    packet[2..4].copy_from_slice(&60u16.to_be_bytes());
    packet[32] = 10 << 4;
    packet[40..60].copy_from_slice(&[
        2, 4, 0x05, 0xb4, // MSS 1460
        4, 2, // SACK permitted
        8, 10, 0, 0, 0, 0, 0, 0, 0, 0, // timestamps
        1, 3, 3, 7, // NOP and window scale 7
    ]);
    packet[10..12].fill(0);
    let ip_sum = internet_checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    packet[36..38].fill(0);
    let tcp_sum = tcp_checksum(source, target, &packet[20..]);
    packet[36..38].copy_from_slice(&tcp_sum.to_be_bytes());
    packet
}

fn tcp_checksum(source: Ipv4Addr, target: Ipv4Addr, tcp: &[u8]) -> u16 {
    let mut pseudo = [0u8; 72];
    pseudo[..4].copy_from_slice(&source.octets());
    pseudo[4..8].copy_from_slice(&target.octets());
    pseudo[9] = 6;
    pseudo[10..12].copy_from_slice(&(tcp.len() as u16).to_be_bytes());
    pseudo[12..12 + tcp.len()].copy_from_slice(tcp);
    internet_checksum(&pseudo[..12 + tcp.len()])
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TcpView {
    source: Ipv4Addr,
    dest: Ipv4Addr,
    source_port: u16,
    dest_port: u16,
    sequence: u32,
    acknowledgment: u32,
    flags: u8,
    ttl: u8,
    window_size: u16,
    dont_fragment: bool,
    tcp_options: Vec<String>,
    mss: Option<u16>,
    window_scale: Option<u8>,
    sack_permitted: bool,
    timestamp: bool,
}

fn parse_tcp(packet: &[u8]) -> Option<TcpView> {
    if packet.len() < 40 || packet[0] >> 4 != 4 {
        return None;
    }
    if u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0 {
        return None;
    }
    let header_len = (packet[0] & 0x0f) as usize * 4;
    if header_len < 20 || packet.len() < header_len + 20 || packet[9] != 6 {
        return None;
    }
    let tcp = &packet[header_len..];
    let tcp_header_len = (tcp[12] >> 4) as usize * 4;
    if tcp_header_len < 20 || tcp_header_len > tcp.len() {
        return None;
    }
    let mut tcp_options = Vec::new();
    let mut mss = None;
    let mut window_scale = None;
    let mut sack_permitted = false;
    let mut timestamp = false;
    let mut offset = 20;
    let mut valid_options = true;
    let mut record_option = |option: String| {
        if tcp_options.len() < 16 {
            tcp_options.push(option);
        }
    };
    while offset < tcp_header_len {
        let kind = tcp[offset];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            record_option("NOP".into());
            offset += 1;
            continue;
        }
        if offset + 2 > tcp_header_len {
            valid_options = false;
            break;
        }
        let length = tcp[offset + 1] as usize;
        if length < 2 || offset + length > tcp_header_len {
            valid_options = false;
            break;
        }
        match (kind, length) {
            (2, 4) => {
                mss = Some(u16::from_be_bytes([tcp[offset + 2], tcp[offset + 3]]));
                record_option("MSS".into());
            }
            (3, 3) => {
                window_scale = Some(tcp[offset + 2].min(14));
                record_option("WS".into());
            }
            (4, 2) => {
                sack_permitted = true;
                record_option("SACK_PERMITTED".into());
            }
            (8, 10) => {
                timestamp = true;
                record_option("TIMESTAMP".into());
            }
            _ => record_option(format!("OPT_{kind}")),
        }
        offset += length;
    }
    if !valid_options {
        tcp_options.clear();
        mss = None;
        window_scale = None;
        sack_permitted = false;
        timestamp = false;
    }
    Some(TcpView {
        source: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
        dest: Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
        source_port: u16::from_be_bytes([tcp[0], tcp[1]]),
        dest_port: u16::from_be_bytes([tcp[2], tcp[3]]),
        sequence: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        acknowledgment: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
        flags: tcp[13],
        ttl: packet[8],
        window_size: u16::from_be_bytes([tcp[14], tcp[15]]),
        dont_fragment: u16::from_be_bytes([packet[6], packet[7]]) & 0x4000 != 0,
        tcp_options,
        mss,
        window_scale,
        sack_permitted,
        timestamp,
    })
}

/// Accept only a SYN-ACK to our probe port whose acknowledgment is the cookie + 1.
fn probe_response(packet: &[u8], local_port: u16) -> Option<Hit> {
    let view = parse_tcp(packet)?;
    if view.dest_port != local_port || view.flags & 0x14 != 0x10 || view.flags & 0x02 == 0 {
        return None;
    }
    let expected = syn_cookie(view.dest, view.source, view.source_port).wrapping_add(1);
    if view.acknowledgment != expected {
        return None;
    }
    Some(Hit {
        target: view.source,
        port: view.source_port,
        peer_seq: view.sequence,
        source: view.dest,
        stack: crate::advanced::TcpStackObservation {
            ttl: view.ttl,
            window_size: view.window_size,
            dont_fragment: view.dont_fragment,
            tcp_options: view.tcp_options,
            mss: view.mss,
            window_scale: view.window_scale,
            sack_permitted: view.sack_permitted,
            timestamp: view.timestamp,
        },
    })
}

fn icmp_rejection(packet: &[u8], local_port: u16) -> Option<(Ipv4Addr, u16, Ipv4Addr, u8)> {
    if packet.len() < 56 || packet[0] >> 4 != 4 || packet[9] != 1 {
        return None;
    }
    let outer = usize::from(packet[0] & 15) * 4;
    let icmp = packet.get(outer..)?;
    if icmp.len() < 36 || icmp[0] != 3 {
        return None;
    }
    let quoted = &icmp[8..];
    if packet[16..20] != quoted[12..16] {
        return None;
    }
    if quoted[0] >> 4 != 4 || quoted[9] != 6 {
        return None;
    }
    let header = usize::from(quoted[0] & 15) * 4;
    if header < 20 {
        return None;
    }
    let tcp = quoted.get(header..header + 8)?;
    let source = Ipv4Addr::from(<[u8; 4]>::try_from(&quoted[12..16]).ok()?);
    let target = Ipv4Addr::from(<[u8; 4]>::try_from(&quoted[16..20]).ok()?);
    let port = u16::from_be_bytes([tcp[2], tcp[3]]);
    if u16::from_be_bytes([tcp[0], tcp[1]]) != local_port
        || u32::from_be_bytes(tcp[4..8].try_into().ok()?) != syn_cookie(source, target, port)
    {
        return None;
    }
    Some((target, port, source, icmp[1]))
}

const EAGAIN: i32 = 11;
const ENOBUFS: i32 = 105;
const SEND_CONGESTION_BUDGET: Duration = Duration::from_millis(250);
const CONGESTION_FALLBACK_LIMIT: u32 = 3;
const MIN_SCAN_RATE: u32 = 100;

fn is_send_congestion(err: i32) -> bool {
    err == EAGAIN || err == ENOBUFS
}

fn next_send_backoff(current: Duration) -> Duration {
    let doubled = current.saturating_mul(2);
    if doubled < Duration::from_micros(200) {
        Duration::from_micros(200)
    } else if doubled > Duration::from_millis(20) {
        Duration::from_millis(20)
    } else {
        doubled
    }
}

fn slowed_scan_rate(rate: u32) -> u32 {
    (rate / 2).max(MIN_SCAN_RATE)
}

fn should_leave_pcap(consecutive_full_buffers: u32) -> bool {
    consecutive_full_buffers >= CONGESTION_FALLBACK_LIMIT
}

fn spacing_for(rate: u32) -> Duration {
    if crate::scan_runtime::live::current().is_some() {
        return Duration::ZERO;
    }
    Duration::from_nanos(1_000_000_000 / u64::from(rate.max(1)))
}

fn rebase_schedule(spacing: Duration, sent: usize) -> Instant {
    Instant::now()
        .checked_sub(spacing.saturating_mul(u32::try_from(sent).unwrap_or(u32::MAX)))
        .unwrap_or_else(Instant::now)
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Hit {
    target: Ipv4Addr,
    port: u16,
    peer_seq: u32,
    source: Ipv4Addr,
    stack: crate::advanced::TcpStackObservation,
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use super::{
        SEND_CONGESTION_BUDGET, is_send_congestion, next_send_backoff, rebase_schedule,
        should_leave_pcap, slowed_scan_rate, spacing_for,
    };

    const AF_INET: i32 = 2;
    const SOCK_RAW: i32 = 3;
    const IPPROTO_TCP: i32 = 6;
    const IPPROTO_IP: i32 = 0;
    const IP_HDRINCL: i32 = 3;
    const F_GETFL: i32 = 3;
    const F_SETFL: i32 = 4;
    const O_NONBLOCK: i32 = 0o4000;
    const POLLIN: i16 = 1;
    const SOL_SOCKET: i32 = 1;
    const SO_SNDBUF: i32 = 7;

    unsafe extern "C" {
        fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        fn setsockopt(sock: i32, level: i32, name: i32, value: *const i32, len: u32) -> i32;
        fn sendto(
            sock: i32,
            buf: *const u8,
            len: usize,
            flags: i32,
            addr: *const std::ffi::c_void,
            addrlen: u32,
        ) -> isize;
        fn recv(sock: i32, buf: *mut u8, len: usize, flags: i32) -> isize;
        fn poll(fds: *mut PollFd, nfds: usize, timeout: i32) -> i32;
        fn fcntl(fd: i32, cmd: i32, arg: i32) -> i32;
        fn close(fd: i32) -> i32;
        fn __errno_location() -> *mut i32;
    }

    #[repr(C)]
    struct SockAddrIn {
        family: u16,
        port: u16,
        addr: u32,
        zero: [u8; 8],
    }

    #[repr(C)]
    struct PollFd {
        fd: i32,
        events: i16,
        revents: i16,
    }

    struct RawFd(i32);
    impl Drop for RawFd {
        fn drop(&mut self) {
            unsafe { close(self.0) };
        }
    }

    fn errno() -> i32 {
        unsafe { *__errno_location() }
    }

    fn permission_denied(err: i32) -> bool {
        err == 1 || err == 13
    }

    pub(super) fn syn_scan_with_fingerprints(
        targets: &[(Ipv4Addr, &[u16])],
        packets_per_second: u32,
        response_timeout: Duration,
        mut active: impl FnMut() -> bool,
        mut progress: impl FnMut(usize) -> Result<(), String>,
    ) -> Result<SynDiscovery, SynScanError> {
        if targets.iter().all(|(_, ports)| ports.is_empty()) {
            return Ok(SynDiscovery {
                open: vec![],
                fingerprints: TcpStackFingerprints::new(),
                outcomes: PortOutcomes::new(),
            });
        }
        let socket = RawFd(open_raw()?);
        let icmp = RawFd(open_icmp()?);
        let reservation = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
            .map_err(|error| SynScanError::Failed(format!("Reserve probe identifier: {error}")))?;
        let local_port = reservation
            .local_addr()
            .map_err(|error| SynScanError::Failed(error.to_string()))?
            .port();
        let mut plans = Vec::with_capacity(targets.len());
        for (target, ports) in targets {
            if ports.is_empty() {
                continue;
            }
            let source = route_source(*target)?;
            plans.push((
                source,
                *target,
                *ports,
                PortOrder::new(ports.len(), u32::from(*target)),
            ));
        }
        let stop = AtomicBool::new(false);
        let found = Mutex::new(BTreeSet::<Hit>::new());
        let outcomes = Mutex::new(PortOutcomes::new());
        let allowed: BTreeMap<_, _> = plans
            .iter()
            .map(|(source, target, ports, _)| {
                (
                    *target,
                    (*source, ports.iter().copied().collect::<BTreeSet<_>>()),
                )
            })
            .collect();
        thread::scope(|scope| {
            let fd = socket.0;
            let stop_flag = &stop;
            let hits = &found;
            let reasons = &outcomes;
            let allowed = &allowed;
            scope.spawn(move || receive(fd, stop_flag, hits, reasons, allowed, local_port));
            let icmp_fd = icmp.0;
            scope.spawn(move || receive_icmp(icmp_fd, stop_flag, reasons, allowed, local_port));
            let result = transmit(
                fd,
                &plans,
                packets_per_second.clamp(1, 20_000),
                response_timeout,
                &mut active,
                &mut progress,
                (&outcomes, local_port),
            );
            let _ = reset_open(fd, &found, local_port);
            stop.store(true, Ordering::Relaxed);
            result
        })?;
        let hits: Vec<Hit> = found.into_inner().unwrap_or_default().into_iter().collect();
        let mut open: Vec<(Ipv4Addr, u16)> =
            hits.iter().map(|hit| (hit.target, hit.port)).collect();
        open.sort();
        open.dedup();
        let mut fingerprints = TcpStackFingerprints::new();
        for hit in hits {
            fingerprints
                .entry((hit.target, hit.port))
                .or_insert(hit.stack);
        }
        Ok(SynDiscovery {
            open,
            fingerprints,
            outcomes: outcomes.into_inner().unwrap_or_default(),
        })
    }

    pub(super) fn capability() -> Result<(), String> {
        let map = |error| match error {
            SynScanError::Unavailable(message) | SynScanError::Failed(message) => message,
        };
        let tcp = RawFd(open_raw().map_err(map)?);
        let icmp = RawFd(open_icmp().map_err(map)?);
        drop((tcp, icmp));
        Ok(())
    }

    fn open_icmp() -> Result<i32, SynScanError> {
        let fd = unsafe { socket(AF_INET, SOCK_RAW, 1) };
        if fd < 0 {
            return Err(SynScanError::Unavailable(
                "Raw ICMP capture is unavailable; socket discovery will be used".into(),
            ));
        }
        let flags = unsafe { fcntl(fd, F_GETFL, 0) };
        if flags < 0 || unsafe { fcntl(fd, F_SETFL, flags | O_NONBLOCK) } < 0 {
            unsafe { close(fd) };
            return Err(SynScanError::Failed("Configure ICMP capture".into()));
        }
        Ok(fd)
    }

    fn open_raw() -> Result<i32, SynScanError> {
        let fd = unsafe { socket(AF_INET, SOCK_RAW, IPPROTO_TCP) };
        if fd < 0 {
            let err = errno();
            if permission_denied(err) {
                return Err(SynScanError::Unavailable(
                    "Pcap mode could not open a raw TCP socket (CAP_NET_RAW or root is required)"
                        .into(),
                ));
            }
            return Err(SynScanError::Failed(format!(
                "Open raw TCP socket: errno {err}"
            )));
        }
        let enabled = 1i32;
        if unsafe { setsockopt(fd, IPPROTO_IP, IP_HDRINCL, &enabled, 4) } != 0 {
            let err = errno();
            unsafe { close(fd) };
            return Err(SynScanError::Failed(format!(
                "Enable IP headers on raw socket: errno {err}"
            )));
        }
        let flags = unsafe { fcntl(fd, F_GETFL, 0) };
        if flags < 0 || unsafe { fcntl(fd, F_SETFL, flags | O_NONBLOCK) } < 0 {
            let err = errno();
            unsafe { close(fd) };
            return Err(SynScanError::Failed(format!(
                "Set raw socket non-blocking: errno {err}"
            )));
        }
        // The kernel clamps this to wmem_max. A larger queue absorbs short
        // bursts; congestion handling still covers a full device queue.
        let send_buffer = 1024 * 1024;
        let _ = unsafe { setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &send_buffer, 4) };
        Ok(fd)
    }

    fn route_source(target: Ipv4Addr) -> Result<Ipv4Addr, SynScanError> {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).map_err(|error| {
            SynScanError::Failed(format!("Determine route to {target}: {error}"))
        })?;
        socket.connect((target, 1)).map_err(|error| {
            SynScanError::Failed(format!("Determine route to {target}: {error}"))
        })?;
        match socket.local_addr().map_err(|error| {
            SynScanError::Failed(format!("Determine route to {target}: {error}"))
        })? {
            std::net::SocketAddr::V4(addr) if !addr.ip().is_unspecified() => Ok(*addr.ip()),
            _ => Err(SynScanError::Failed(format!(
                "No IPv4 route source for {target}"
            ))),
        }
    }

    type Allowed = BTreeMap<Ipv4Addr, (Ipv4Addr, BTreeSet<u16>)>;
    fn remember(outcomes: &Mutex<PortOutcomes>, key: (Ipv4Addr, u16), state: &str, reason: &str) {
        let mut outcomes = outcomes.lock().unwrap();
        if outcomes.get(&key).is_some_and(|prior| {
            prior.state == "open" || (prior.state == "closed" && state == "filtered")
        }) {
            return;
        }
        if outcomes.len() < crate::coverage::MAX_RECORDS || outcomes.contains_key(&key) {
            let attempts = outcomes.get(&key).map_or(1, |prior| prior.attempts);
            outcomes.insert(
                key,
                crate::scan_runtime::Probe {
                    state: state.into(),
                    reason: reason.into(),
                    attempts,
                    rtt_ms: None,
                },
            );
        }
    }
    fn receive(
        fd: i32,
        stop: &AtomicBool,
        found: &Mutex<BTreeSet<Hit>>,
        outcomes: &Mutex<PortOutcomes>,
        allowed: &Allowed,
        local_port: u16,
    ) {
        let mut buffer = [0u8; 128];
        while !stop.load(Ordering::Relaxed) {
            let mut poll_fd = PollFd {
                fd,
                events: POLLIN,
                revents: 0,
            };
            let ready = unsafe { poll(&mut poll_fd, 1, 50) };
            if ready <= 0 {
                continue;
            }
            loop {
                let size = unsafe { recv(fd, buffer.as_mut_ptr(), buffer.len(), 0) };
                if size < 0 {
                    let err = errno();
                    if err == 4 {
                        continue;
                    }
                    break;
                }
                if size == 0 {
                    break;
                }
                let packet = &buffer[..size as usize];
                let Some(view) = parse_tcp(packet) else {
                    continue;
                };
                if view.dest_port != local_port
                    || !allowed.get(&view.source).is_some_and(|(source, ports)| {
                        *source == view.dest && ports.contains(&view.source_port)
                    })
                {
                    continue;
                }
                if let Some(hit) = probe_response(packet, local_port) {
                    remember(
                        outcomes,
                        (hit.target, hit.port),
                        "open",
                        "correlated_syn_ack",
                    );
                    found.lock().unwrap().insert(hit);
                } else if view.flags & 0x16 == 0x14
                    && view.acknowledgment
                        == syn_cookie(view.dest, view.source, view.source_port).wrapping_add(1)
                {
                    remember(
                        outcomes,
                        (view.source, view.source_port),
                        "closed",
                        "correlated_tcp_reset",
                    );
                }
            }
        }
    }

    fn receive_icmp(
        fd: i32,
        stop: &AtomicBool,
        outcomes: &Mutex<PortOutcomes>,
        allowed: &Allowed,
        local_port: u16,
    ) {
        let mut buffer = [0u8; 2048];
        while !stop.load(Ordering::Relaxed) {
            let mut poll_fd = PollFd {
                fd,
                events: POLLIN,
                revents: 0,
            };
            if unsafe { poll(&mut poll_fd, 1, 50) } <= 0 {
                continue;
            }
            let size = unsafe { recv(fd, buffer.as_mut_ptr(), buffer.len(), 0) };
            if size <= 0 {
                continue;
            }
            if let Some((target, port, source, code)) =
                icmp_rejection(&buffer[..size as usize], local_port)
                && allowed
                    .get(&target)
                    .is_some_and(|(local, ports)| *local == source && ports.contains(&port))
            {
                remember(
                    outcomes,
                    (target, port),
                    "filtered",
                    &format!("icmp_destination_unreachable_code_{code}"),
                );
            }
        }
    }

    // Keep raw SYN permits until a reply or response timeout, so concurrency
    // describes outstanding probes rather than the duration of sendto().
    struct ProbeWindow<'a> {
        outcomes: &'a Mutex<PortOutcomes>,
        pending: BTreeMap<(Ipv4Addr, u16), (Instant, crate::scan_runtime::live::Permit)>,
        timeout: Duration,
    }
    impl ProbeWindow<'_> {
        fn reap(&mut self) {
            let outcomes = self.outcomes.lock().unwrap();
            let now = Instant::now();
            self.pending.retain(|key, (at, _)| {
                now.duration_since(*at) < self.timeout && !outcomes.contains_key(key)
            });
        }
        fn send(
            &mut self,
            fd: i32,
            packet: &[u8],
            target: Ipv4Addr,
            port: u16,
            active: &mut impl FnMut() -> bool,
        ) -> Result<PacketSend, SynScanError> {
            let Some(control) = crate::scan_runtime::live::current() else {
                return send_packet(fd, packet, target, port);
            };
            let permit = control
                .acquire_while(&mut || {
                    self.reap();
                    active()
                })
                .map_err(SynScanError::Failed)?;
            let result = send_packet(fd, packet, target, port)?;
            if matches!(result, PacketSend::Delivered { .. }) {
                self.pending
                    .insert((target, port), (Instant::now(), permit));
            }
            Ok(result)
        }
    }

    fn transmit(
        fd: i32,
        plans: &[(Ipv4Addr, Ipv4Addr, &[u16], PortOrder)],
        rate: u32,
        response_timeout: Duration,
        active: &mut impl FnMut() -> bool,
        progress: &mut impl FnMut(usize) -> Result<(), String>,
        capture: (&Mutex<PortOutcomes>, u16),
    ) -> Result<(), SynScanError> {
        let (outcomes, local_port) = capture;
        let mut window = ProbeWindow {
            outcomes,
            pending: BTreeMap::new(),
            timeout: response_timeout,
        };
        let longest = plans
            .iter()
            .map(|(_, _, ports, _)| ports.len())
            .max()
            .unwrap_or(0);
        let mut rate = rate;
        let mut spacing = spacing_for(rate);
        let mut started = Instant::now();
        let mut sent = 0usize;
        let mut ip_id = 1u16;
        let mut full_buffers = 0u32;
        for index in 0..longest {
            for (source, target, ports, order) in plans {
                if index >= ports.len() {
                    continue;
                }
                let Some(&port) = ports.get(order.index(index)) else {
                    continue;
                };
                let cookie = syn_cookie(*source, *target, port);
                let mut packet = build_syn_probe(*source, *target, local_port, port, cookie);
                packet[4..6].copy_from_slice(&ip_id.to_be_bytes());
                packet[10..12].copy_from_slice(&0u16.to_be_bytes());
                let ip_sum = internet_checksum(&packet[..20]);
                packet[10..12].copy_from_slice(&ip_sum.to_be_bytes());
                loop {
                    if !active() {
                        progress(sent).map_err(SynScanError::Failed)?;
                        return Ok(());
                    }
                    pace(started, spacing, sent);
                    match window.send(fd, &packet, *target, port, active)? {
                        PacketSend::Delivered { waited } => {
                            if waited > Duration::from_millis(5) {
                                // Catching up the original schedule would burst
                                // into the same full queue.
                                started = rebase_schedule(spacing, sent);
                                if waited > Duration::from_millis(50) {
                                    rate = slowed_scan_rate(rate);
                                    spacing = spacing_for(rate);
                                }
                            }
                            full_buffers = 0;
                            break;
                        }
                        PacketSend::StillFull => {
                            full_buffers += 1;
                            started = rebase_schedule(spacing, sent);
                            rate = slowed_scan_rate(rate);
                            spacing = spacing_for(rate);
                            if should_leave_pcap(full_buffers) {
                                return Err(SynScanError::Unavailable(
                                    "Pcap mode could not send raw TCP packets because the socket buffer stayed full".into(),
                                ));
                            }
                        }
                    }
                }
                ip_id = ip_id.wrapping_add(1);
                sent += 1;
                if sent.is_multiple_of(256) {
                    progress(sent).map_err(SynScanError::Failed)?;
                }
            }
        }
        progress(sent).map_err(SynScanError::Failed)?;
        let deadline = Instant::now() + response_timeout;
        while Instant::now() < deadline {
            window.reap();
            if !active() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        if active() {
            let spacing = spacing_for((rate / 2).max(1));
            let retry_started = Instant::now();
            let mut retried = 0;
            let mut retry_keys = BTreeSet::new();
            for (source, target, ports, _) in plans {
                for port in *ports {
                    if !active() {
                        return Ok(());
                    }
                    if outcomes.lock().unwrap().contains_key(&(*target, *port)) {
                        continue;
                    }
                    pace(retry_started, spacing, retried);
                    let packet = build_syn_probe(
                        *source,
                        *target,
                        local_port,
                        *port,
                        syn_cookie(*source, *target, *port),
                    );
                    if matches!(
                        window.send(fd, &packet, *target, *port, active)?,
                        PacketSend::StillFull
                    ) {
                        remember(
                            outcomes,
                            (*target, *port),
                            "error",
                            "send_queue_exhausted_on_retry",
                        );
                    }
                    if retry_keys.len() < crate::coverage::MAX_RECORDS {
                        retry_keys.insert((*target, *port));
                    }
                    retried += 1;
                }
            }
            let deadline = Instant::now() + response_timeout;
            while retried > 0 && Instant::now() < deadline && active() {
                window.reap();
                thread::sleep(Duration::from_millis(20));
            }
            let mut outcomes = outcomes.lock().unwrap();
            for key in retry_keys {
                if let Some(outcome) = outcomes.get_mut(&key) {
                    outcome.attempts = 2;
                }
            }
        }
        Ok(())
    }

    fn pace(started: Instant, spacing: Duration, sent: usize) {
        let due = started + spacing * u32::try_from(sent).unwrap_or(u32::MAX);
        let now = Instant::now();
        if due <= now {
            return;
        }
        let wait = due - now;
        if wait > Duration::from_micros(250) {
            thread::sleep(wait - Duration::from_micros(200));
        }
        while Instant::now() < due {}
    }

    fn reset_open(
        fd: i32,
        found: &Mutex<BTreeSet<Hit>>,
        local_port: u16,
    ) -> Result<(), SynScanError> {
        let hits: Vec<Hit> = found.lock().unwrap().iter().cloned().collect();
        for hit in hits {
            let sequence = syn_cookie(hit.source, hit.target, hit.port).wrapping_add(1);
            let packet = build_ipv4_tcp(
                hit.source,
                hit.target,
                local_port,
                hit.port,
                sequence,
                hit.peer_seq.wrapping_add(1),
                0x14,
            );
            // A failed reset must not discard ports already confirmed by SYN-ACK.
            let _ = send_packet(fd, &packet, hit.target, hit.port);
        }
        Ok(())
    }

    enum PacketSend {
        Delivered { waited: Duration },
        StillFull,
    }

    fn send_packet(
        fd: i32,
        packet: &[u8],
        target: Ipv4Addr,
        port: u16,
    ) -> Result<PacketSend, SynScanError> {
        let address = SockAddrIn {
            family: AF_INET as u16,
            port: port.to_be(),
            addr: u32::from(target).to_be(),
            zero: [0; 8],
        };
        let started = Instant::now();
        let deadline = started + SEND_CONGESTION_BUDGET;
        let mut backoff = Duration::from_micros(200);
        loop {
            let sent = unsafe {
                sendto(
                    fd,
                    packet.as_ptr(),
                    packet.len(),
                    0,
                    (&address as *const SockAddrIn).cast(),
                    std::mem::size_of::<SockAddrIn>() as u32,
                )
            };
            if sent == packet.len() as isize {
                return Ok(PacketSend::Delivered {
                    waited: started.elapsed(),
                });
            }
            if sent < 0 {
                let err = errno();
                if err == 4 {
                    continue;
                }
                if is_send_congestion(err) {
                    if Instant::now() >= deadline {
                        return Ok(PacketSend::StillFull);
                    }
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    thread::sleep(backoff.min(remaining));
                    backoff = next_send_backoff(backoff);
                    continue;
                }
                if permission_denied(err) {
                    return Err(SynScanError::Unavailable(
                        "Pcap mode lost permission to send raw TCP packets".into(),
                    ));
                }
                return Err(SynScanError::Failed(format!(
                    "Send TCP packet to {target}:{port}: errno {err}"
                )));
            }
            return Err(SynScanError::Failed(format!(
                "Short TCP send to {target}:{port}"
            )));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syn_packet_checksums_and_cookie_identify_the_probe() {
        let source = Ipv4Addr::new(192, 0, 2, 10);
        let target = Ipv4Addr::new(192, 0, 2, 20);
        let cookie = syn_cookie(source, target, 80);
        let packet = build_ipv4_tcp(source, target, 44321, 80, cookie, 0, 0x02);
        assert_eq!(packet[33], 0x02);
        let probe = build_syn_probe(source, target, 44321, 80, cookie);
        assert_eq!(probe.len(), 60);
        assert_eq!(probe[2..4], 60u16.to_be_bytes());
        assert_eq!(probe[32] >> 4, 10);
        assert!(probe.windows(4).any(|option| option == [2, 4, 5, 180]));
        let mut probe_tcp = probe[20..].to_vec();
        let stored_probe_tcp = u16::from_be_bytes([probe_tcp[16], probe_tcp[17]]);
        probe_tcp[16] = 0;
        probe_tcp[17] = 0;
        assert_eq!(tcp_checksum(source, target, &probe_tcp), stored_probe_tcp);
        let mut ip_header = packet[..20].to_vec();
        let stored_ip = u16::from_be_bytes([ip_header[10], ip_header[11]]);
        ip_header[10] = 0;
        ip_header[11] = 0;
        assert_eq!(internet_checksum(&ip_header), stored_ip);
        let mut tcp_header = packet[20..].to_vec();
        let stored_tcp = u16::from_be_bytes([tcp_header[16], tcp_header[17]]);
        tcp_header[16] = 0;
        tcp_header[17] = 0;
        assert_eq!(tcp_checksum(source, target, &tcp_header), stored_tcp);
        let mut reply = build_ipv4_tcp(
            target,
            source,
            80,
            44321,
            0x1122_3344,
            cookie.wrapping_add(1),
            0x12,
        );
        reply[10..12].copy_from_slice(&0u16.to_be_bytes());
        let ip_sum = internet_checksum(&reply[..20]);
        reply[10..12].copy_from_slice(&ip_sum.to_be_bytes());
        let hit = probe_response(&reply, 44321).unwrap();
        assert_eq!(hit.target, target);
        assert_eq!(hit.port, 80);
        assert_eq!(hit.peer_seq, 0x1122_3344);
        reply[33] = 0x02;
        assert!(probe_response(&reply, 44321).is_none());
        let wrong = build_ipv4_tcp(target, source, 80, 44321, 1, cookie, 0x12);
        assert!(probe_response(&wrong, 44321).is_none());
    }

    #[test]
    fn syn_ack_stack_traits_are_parsed_with_strict_option_bounds() {
        let source = Ipv4Addr::new(192, 0, 2, 10);
        let target = Ipv4Addr::new(192, 0, 2, 20);
        let cookie = syn_cookie(source, target, 443);
        let mut reply = build_ipv4_tcp(target, source, 443, 44321, 9, cookie + 1, 0x12).to_vec();
        reply[8] = 61;
        reply[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        reply[32] = 11 << 4;
        reply[34..36].copy_from_slice(&64240u16.to_be_bytes());
        reply.extend_from_slice(&[
            2, 4, 0x05, 0xb4, // MSS 1460
            3, 3, 7, // window scale
            4, 2, // SACK permitted
            1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2, 1, 1, 1, // timestamps and padding
        ]);
        let hit = probe_response(&reply, 44321).unwrap();
        assert_eq!(hit.stack.ttl, 61);
        assert_eq!(hit.stack.window_size, 64240);
        assert!(hit.stack.dont_fragment);
        assert_eq!(hit.stack.mss, Some(1460));
        assert_eq!(hit.stack.window_scale, Some(7));
        assert!(hit.stack.sack_permitted && hit.stack.timestamp);

        reply[41] = 1;
        let valid_port_hit_without_bad_options = probe_response(&reply, 44321).unwrap();
        assert!(
            valid_port_hit_without_bad_options
                .stack
                .tcp_options
                .is_empty()
        );
    }

    #[test]
    fn icmp_quotes_require_current_tcp_source_port_and_cookie() {
        let source = Ipv4Addr::new(192, 0, 2, 1);
        let target = Ipv4Addr::new(192, 0, 2, 2);
        let port = 44321;
        let quoted = build_ipv4_tcp(
            source,
            target,
            port,
            445,
            syn_cookie(source, target, 445),
            0,
            2,
        );
        let mut packet = vec![0u8; 28];
        packet[0] = 0x45;
        packet[9] = 1;
        packet[20] = 3;
        packet[21] = 13;
        packet[16..20].copy_from_slice(&source.octets());
        packet.extend(&quoted[..28]);
        assert_eq!(
            icmp_rejection(&packet, port),
            Some((target, 445, source, 13))
        );
        assert!(icmp_rejection(&packet, port + 1).is_none());
        packet[55] ^= 1;
        assert!(icmp_rejection(&packet, port).is_none());
    }

    #[test]
    fn port_order_is_complete_stable_and_bounded() {
        for length in [0, 1, 2, 3, 8, 256, 510, 65535] {
            let order = PortOrder::new(length, 0xC0A0);
            let actual = (0..length).map(|i| order.index(i)).collect::<Vec<_>>();
            let repeated = (0..length)
                .map(|i| PortOrder::new(length, 0xC0A0).index(i))
                .collect::<Vec<_>>();
            assert_eq!(actual, repeated);
            assert_eq!(
                actual
                    .into_iter()
                    .collect::<std::collections::BTreeSet<_>>(),
                (0..length).collect()
            );
        }
        assert_ne!(
            (0..256)
                .map(|i| PortOrder::new(256, 123).index(i))
                .collect::<Vec<_>>(),
            (0..256).collect::<Vec<_>>()
        );
    }

    #[test]
    fn full_send_buffer_slows_down_before_leaving_pcap() {
        assert!(is_send_congestion(EAGAIN));
        assert!(is_send_congestion(ENOBUFS));
        assert!(!is_send_congestion(13));
        assert!(!should_leave_pcap(1));
        assert!(!should_leave_pcap(2));
        assert!(should_leave_pcap(CONGESTION_FALLBACK_LIMIT));
        assert_eq!(slowed_scan_rate(2_000), 1_000);
        assert_eq!(slowed_scan_rate(150), MIN_SCAN_RATE);
        assert_eq!(
            next_send_backoff(Duration::from_micros(200)),
            Duration::from_micros(400)
        );
        assert_eq!(
            next_send_backoff(Duration::from_millis(20)),
            Duration::from_millis(20)
        );
        assert_eq!(spacing_for(2_000), Duration::from_micros(500));
    }

    #[test]
    fn missing_raw_socket_permission_is_unavailable() {
        match syn_scan_with_fingerprints(
            &[(Ipv4Addr::LOCALHOST, &[9])],
            1000,
            Duration::from_millis(50),
            || true,
            |_| Ok(()),
        ) {
            Err(SynScanError::Unavailable(message)) => {
                assert!(message.contains("raw TCP socket"), "{message}");
            }
            Ok(_) => {}
            Err(SynScanError::Failed(message)) => panic!("{message}"),
        }
    }
}
