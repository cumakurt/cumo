// SPDX-License-Identifier: AGPL-3.0-only
//! RIPng request to ff02::9:521; route advertisements only.
//!
//! Uses `open_unicast` IPv6 because `collect_ipv4` cannot target IPv6 multicast.
use crate::{
    native_broadcast_scope::{self, MAX_DATAGRAM, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6},
    time::Instant,
};

const ID: &str = "native-broadcast-ripng-discover";
const TITLE: &str = "RIPng discovery";
const PORT: u16 = 521;
const GROUP: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 9);
const ENTRY_LEN: usize = 20;
const HEADER_LEN: usize = 4;
const MAX_ENTRIES: usize = 25;
const MAX_PACKET: usize = HEADER_LEN + MAX_ENTRIES * ENTRY_LEN;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RipngRoute {
    pub prefix: Ipv6Addr,
    pub prefix_len: u8,
    pub metric: u8,
    pub route_tag: u16,
}

pub(crate) fn request() -> Vec<u8> {
    let mut bytes = vec![1u8, 1, 0, 0]; // command=request, version=1
    // Whole-table request: zero prefix, prefix-len 0, metric 16.
    bytes.extend([0u8; 16]);
    bytes.extend(0u16.to_be_bytes());
    bytes.push(0); // prefix length
    bytes.push(16); // metric infinity
    bytes
}

pub(crate) fn parse_response(reply: &[u8]) -> Result<Vec<RipngRoute>, &'static str> {
    if reply.len() < HEADER_LEN || reply.len() > MAX_PACKET.min(MAX_DATAGRAM) {
        return Err("RIPng response length is outside the supported bound");
    }
    if !(reply.len() - HEADER_LEN).is_multiple_of(ENTRY_LEN) {
        return Err("RIPng response length is not aligned to route entries");
    }
    if reply[0] != 2 {
        return Err("RIPng datagram is not a response");
    }
    if reply[1] != 1 {
        return Err("RIPng version is not 1");
    }
    if reply[2] != 0 || reply[3] != 0 {
        return Err("RIPng header reserved field is non-zero");
    }
    let entry_count = (reply.len() - HEADER_LEN) / ENTRY_LEN;
    if entry_count == 0 || entry_count > MAX_ENTRIES {
        return Err("RIPng response entry count is outside the supported bound");
    }
    let mut routes = Vec::with_capacity(entry_count);
    for index in 0..entry_count {
        let at = HEADER_LEN + index * ENTRY_LEN;
        let entry = &reply[at..at + ENTRY_LEN];
        let mut prefix_octets = [0u8; 16];
        prefix_octets.copy_from_slice(&entry[..16]);
        let prefix = Ipv6Addr::from(prefix_octets);
        let route_tag = u16::from_be_bytes([entry[16], entry[17]]);
        let prefix_len = entry[18];
        let metric = entry[19];
        if prefix_len > 128 {
            return Err("RIPng prefix length exceeds 128");
        }
        // Next-hop RTE uses metric 0xFF; skip without treating as a route.
        if metric == 0xFF {
            continue;
        }
        if metric == 0 || metric > 16 {
            return Err("RIPng route metric is outside 1..=16");
        }
        routes.push(RipngRoute {
            prefix,
            prefix_len,
            metric,
            route_tag,
        });
        if routes.len() >= MAX_REPLIES {
            break;
        }
    }
    if routes.is_empty() {
        return Err("RIPng response contained no route advertisements");
    }
    Ok(routes)
}

fn interface_index(name: &str) -> Result<u32, String> {
    #[cfg(target_os = "linux")]
    {
        unsafe extern "C" {
            fn if_nametoindex(name: *const i8) -> u32;
        }
        let c_name = std::ffi::CString::new(name).map_err(|_| "Invalid interface")?;
        let index = unsafe { if_nametoindex(c_name.as_ptr()) };
        if index == 0 {
            return Err("Selected interface is unavailable".into());
        }
        Ok(index)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = name;
        Err("RIPng multicast interface selection requires Linux".into())
    }
}

fn collect_ipv6(
    scope: &mut Scope<'_>,
    packet: &[u8],
) -> Result<Vec<(SocketAddr, Vec<u8>)>, String> {
    if packet.is_empty() || packet.len() > MAX_DATAGRAM {
        return Err("discovery probe size is outside the supported bound".into());
    }
    if !(scope.active)() {
        return Err("cancelled".into());
    }
    let index = interface_index(scope.interface)?;
    let socket = native_broadcast_scope::open_unicast(scope, true)?;
    let destination = SocketAddr::V6(SocketAddrV6::new(GROUP, PORT, 0, index));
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

pub(crate) fn rows_from_peers(peers: &[(SocketAddr, Vec<RipngRoute>)]) -> Vec<ResultRow> {
    if peers.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No matching RIPng response advertisements within the bounded window",
        )];
    }
    let summaries: Vec<String> = peers
        .iter()
        .take(MAX_REPLIES)
        .flat_map(|(from, routes)| {
            routes.iter().take(MAX_ENTRIES).map(move |route| {
                format!(
                    "{} {}/{} tag={} metric={}",
                    from.ip(),
                    route.prefix,
                    route.prefix_len,
                    route.route_tag,
                    route.metric
                )
            })
        })
        .take(MAX_REPLIES)
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} RIPng route advertisement(s) via one bounded request to ff02::9:521; addresses are advertisements only and were not followed as scan targets; no route injection or third-party query was attempted",
            summaries.len()
        ),
        vec![("ripng_route_advertisements".into(), summaries)],
    )]
}

pub fn discover(scope: &mut Scope<'_>) -> Vec<ResultRow> {
    match collect_ipv6(scope, &request()) {
        Err(reason) => vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            &format!("RIPng discovery probe was not sent: {reason}"),
        )],
        Ok(replies) => {
            let mut peers = Vec::new();
            let mut seen = BTreeSet::new();
            for (from, bytes) in replies {
                if peers.len() >= MAX_REPLIES {
                    break;
                }
                let Ok(routes) = parse_response(&bytes) else {
                    continue;
                };
                let key = match from.ip() {
                    IpAddr::V6(ip) => ip,
                    IpAddr::V4(_) => continue,
                };
                if !seen.insert(key) {
                    continue;
                }
                peers.push((from, routes));
            }
            rows_from_peers(&peers)
        }
    }
}

#[cfg(test)]
#[path = "native_broadcast_ripng_tests.rs"]
mod tests;
