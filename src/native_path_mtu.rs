// SPDX-License-Identifier: AGPL-3.0-only
//! Path MTU observation via connected UDP socket options on Linux.
//!
//! Uses IP_MTU / IPV6_MTU on a connected datagram without crafting oversized
//! DF probes that require raw ICMP receive. When the platform option is
//! unavailable the check stays honestly unassessed.
use crate::{native_wire::Endpoint, protocol_checks::ResultRow};
use std::{collections::BTreeMap, net::IpAddr, time::Duration};

const ID: &str = "native-path-mtu";
const TITLE: &str = "Path MTU discovery";
const RECOMMENDATION: &str = "Treat reported MTU values as kernel observations for this socket and independently validate path behaviour";

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "Path MTU was not assessed: {reason}. No oversized DF flood, raw ICMP forge or lasting route change was attempted"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

pub fn observed(mtu: u32, family: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        details: BTreeMap::from([
            ("Socket family".into(), vec![family.into()]),
            ("Reported MTU bytes".into(), vec![mtu.to_string()]),
        ]),
        evidence: "One connected UDP socket to the selected unicast peer queried the kernel IP_MTU/IPV6_MTU option after a minimal diagnostic datagram. The value is a kernel path observation for this socket, not proof of end-to-end PMTUD policy, fragmentation behaviour or a vulnerability. No oversized DF series or raw ICMP crafting was used.".into(),
        recommendation: RECOMMENDATION.into(),
    }
}

#[cfg(target_os = "linux")]
fn read_mtu(endpoint: Endpoint<'_>) -> Result<(u32, &'static str), String> {
    use std::os::fd::AsRawFd;
    let ipv6 = endpoint.address.is_ipv6();
    let socket =
        crate::net_policy::udp_bind(endpoint.interface, ipv6).map_err(|e| format!("bind: {e}"))?;
    let address = crate::net_policy::scoped_address(
        endpoint.address.ip(),
        match endpoint.address.port() {
            0 => 33436,
            port => port,
        },
        endpoint.interface,
    )
    .map_err(|e| format!("scope: {e}"))?;
    socket
        .connect(address)
        .map_err(|e| format!("connect: {e}"))?;
    let _ = socket.send(b"cumo-pmtu");
    let mut value = 0i32;
    let mut length = 4u32;
    let (level, name, family) = if ipv6 {
        (41i32, 24i32, "IPv6") // IPV6_MTU
    } else {
        (0i32, 14i32, "IPv4") // IP_MTU
    };
    unsafe extern "C" {
        fn getsockopt(
            sockfd: i32,
            level: i32,
            optname: i32,
            optval: *mut u8,
            optlen: *mut u32,
        ) -> i32;
    }
    let rc = unsafe {
        getsockopt(
            socket.as_raw_fd(),
            level,
            name,
            &mut value as *mut i32 as *mut u8,
            &mut length,
        )
    };
    if rc != 0 || !(68..=65535).contains(&value) {
        return Err("kernel MTU option unavailable for this socket".into());
    }
    Ok((value as u32, family))
}

pub fn probe_on(
    endpoint: Endpoint<'_>,
    _timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return Vec::new();
    }
    if endpoint.tls {
        return vec![unassessed("TLS endpoints are outside this MTU probe")];
    }
    if !endpoint.is_unicast() {
        return vec![unassessed("the selected endpoint is not a unicast address")];
    }
    match endpoint.address.ip() {
        IpAddr::V4(_) | IpAddr::V6(_) => {}
    }
    #[cfg(target_os = "linux")]
    {
        match read_mtu(endpoint) {
            Ok((mtu, family)) => vec![observed(mtu, family)],
            Err(reason) => vec![unassessed(&reason)],
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        vec![unassessed(
            "connected-socket MTU observation requires Linux IP_MTU/IPV6_MTU",
        )]
    }
}

#[cfg(test)]
#[path = "native_path_mtu_tests.rs"]
mod tests;
