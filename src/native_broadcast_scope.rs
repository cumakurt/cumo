// SPDX-License-Identifier: AGPL-3.0-only
//! Shared local broadcast/multicast discovery scope helpers.
//!
//! Requires an explicit network interface name. Returned peer addresses are
//! advertisements only and must never be enqueued as scan targets by callers.
use crate::protocol_checks::ResultRow;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    time::{Duration, Instant},
};

pub const MAX_REPLIES: usize = 32;
pub const MAX_DATAGRAM: usize = 8192;
pub const DEFAULT_WINDOW: Duration = Duration::from_millis(800);

pub struct Scope<'a> {
    pub interface: &'a str,
    pub window: Duration,
    pub active: &'a mut dyn FnMut() -> bool,
}

pub fn require_interface(interface: &str) -> Result<(), String> {
    if interface.is_empty() {
        return Err(
            "local broadcast discovery requires an explicit network interface selection".into(),
        );
    }
    crate::net_policy::validate_interface_name(interface)
}

pub fn open_broadcast(scope: &Scope<'_>) -> Result<UdpSocket, String> {
    require_interface(scope.interface)?;
    let socket = crate::net_policy::udp_bind(scope.interface, false)?;
    socket
        .set_broadcast(true)
        .map_err(|error| error.to_string())?;
    socket
        .set_read_timeout(Some(Duration::from_millis(50)))
        .map_err(|error| error.to_string())?;
    socket
        .set_write_timeout(Some(scope.window.min(Duration::from_millis(250))))
        .map_err(|error| error.to_string())?;
    Ok(socket)
}

pub fn open_unicast(scope: &Scope<'_>, ipv6: bool) -> Result<UdpSocket, String> {
    require_interface(scope.interface)?;
    let socket = crate::net_policy::udp_bind(scope.interface, ipv6)?;
    socket
        .set_read_timeout(Some(Duration::from_millis(50)))
        .map_err(|error| error.to_string())?;
    socket
        .set_write_timeout(Some(scope.window.min(Duration::from_millis(250))))
        .map_err(|error| error.to_string())?;
    Ok(socket)
}

/// Send one datagram to an IPv4 limited/link broadcast or directed peer, then
/// collect up to `MAX_REPLIES` bounded replies until the window expires.
pub fn collect_ipv4(
    scope: &mut Scope<'_>,
    destination: SocketAddr,
    packet: &[u8],
) -> Result<Vec<(SocketAddr, Vec<u8>)>, String> {
    if packet.is_empty() || packet.len() > MAX_DATAGRAM {
        return Err("discovery probe size is outside the supported bound".into());
    }
    if !matches!(destination.ip(), IpAddr::V4(_)) {
        return Err("this discovery helper is limited to IPv4 destinations".into());
    }
    if !(scope.active)() {
        return Err("cancelled".into());
    }
    let socket = if matches!(
        destination.ip(),
        IpAddr::V4(ip) if ip.is_broadcast() || ip == Ipv4Addr::BROADCAST || ip.octets()[3] == 255
    ) {
        open_broadcast(scope)?
    } else {
        open_unicast(scope, false)?
    };
    let destination =
        crate::net_policy::scoped_address(destination.ip(), destination.port(), scope.interface)?;
    socket
        .send_to(packet, destination)
        .map_err(|error| error.to_string())?;
    let deadline = Instant::now() + scope.window;
    let mut replies = Vec::new();
    let mut buffer = [0u8; MAX_DATAGRAM];
    while Instant::now() < deadline && replies.len() < MAX_REPLIES {
        if !(scope.active)() {
            return Err("cancelled".into());
        }
        match socket.recv_from(&mut buffer) {
            Ok((size, from)) => {
                if size == 0 || size > MAX_DATAGRAM {
                    continue;
                }
                replies.push((from, buffer[..size].to_vec()));
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error.to_string()),
        }
    }
    Ok(replies)
}

pub fn unassessed(id: &str, title: &str, reason: &str) -> ResultRow {
    ResultRow {
        id: id.into(),
        title: title.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "{reason}. Returned addresses/names are advertisements only and were not followed as scan targets; no credential, write, mutation or third-party query was attempted"
        ),
        recommendation: "Select an explicit local interface, verify link-scope policy and independently confirm any advertised peers before treating them as assets".into(),
        ..Default::default()
    }
}

pub fn observed(
    id: &str,
    title: &str,
    evidence: &str,
    details: Vec<(String, Vec<String>)>,
) -> ResultRow {
    ResultRow {
        id: id.into(),
        title: title.into(),
        status: "observed".into(),
        severity: "info".into(),
        evidence: evidence.into(),
        recommendation: "Treat advertisements as unverified local-network observations; independently confirm reachability and authorization before follow-up".into(),
        details: details.into_iter().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    #[test]
    fn empty_interface_is_rejected() {
        assert!(require_interface("").is_err());
    }

    #[test]
    fn unassessed_row_is_honest() {
        let row = unassessed("native-test", "Test", "No probe");
        assert_eq!(row.status, "not_assessed");
        assert!(row.evidence.contains("not followed"));
    }

    #[test]
    fn observed_row_keeps_advertisement_guidance() {
        let row = observed(
            "native-test-observed",
            "Test",
            "one advertisement",
            vec![("peers".into(), vec!["192.0.2.8".into()])],
        );
        assert_eq!(row.status, "observed");
        assert!(row.recommendation.contains("unverified"));
    }

    #[test]
    fn helpers_reject_oversized_and_empty_probes() {
        let mut active = || true;
        let mut scope = Scope {
            interface: "lo",
            window: Duration::from_millis(5),
            active: &mut active,
        };
        let destination = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), 9);
        assert!(collect_ipv4(&mut scope, destination, &[]).is_err());
        assert!(collect_ipv4(&mut scope, destination, &vec![0; MAX_DATAGRAM + 1]).is_err());
        let _ = open_broadcast(&scope);
        let _ = open_unicast(&scope, false);
    }
}
