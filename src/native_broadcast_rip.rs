// SPDX-License-Identifier: AGPL-3.0-only
//! Local RIPv2 request to the RIPv2 multicast group; route advertisements only.
use crate::{
    native_broadcast_scope::{self, MAX_DATAGRAM, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

const ID: &str = "native-broadcast-rip-discover";
const TITLE: &str = "RIP discovery";
const PORT: u16 = 520;
const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 9);
const HEADER: usize = 4;
const ENTRY: usize = 20;
const MAX_ENTRIES: usize = 25;
const MAX_REPLY: usize = HEADER + ENTRY * MAX_ENTRIES;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RipRoute {
    pub address: Ipv4Addr,
    pub mask: Ipv4Addr,
    pub next_hop: Ipv4Addr,
    pub metric: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RipAdvertisement {
    pub routes: Vec<RipRoute>,
}

pub(crate) fn request() -> Vec<u8> {
    // RIPv2 request for the full table: one RTE with AFI=0 and metric=16.
    let mut bytes = vec![1, 2, 0, 0];
    bytes.extend([0u8; 16]);
    bytes.extend(16u32.to_be_bytes());
    bytes
}

pub(crate) fn parse_response(bytes: &[u8]) -> Result<RipAdvertisement, &'static str> {
    if bytes.len() < HEADER || bytes.len() > MAX_REPLY || bytes.len() > MAX_DATAGRAM {
        return Err("RIP response length is outside the supported bound");
    }
    if !(bytes.len() - HEADER).is_multiple_of(ENTRY) {
        return Err("RIP response length is not aligned to route entries");
    }
    if bytes[0] != 2 {
        return Err("RIP command is not Response");
    }
    if bytes[1] != 2 {
        return Err("RIP version is not 2");
    }
    if bytes[2..4] != [0, 0] {
        return Err("RIP unused header field is non-zero");
    }
    let count = (bytes.len() - HEADER) / ENTRY;
    if count > MAX_ENTRIES {
        return Err("RIP response exceeds the route entry bound");
    }
    let mut routes = Vec::with_capacity(count);
    for index in 0..count {
        let at = HEADER + index * ENTRY;
        let entry = &bytes[at..at + ENTRY];
        let afi = u16::from_be_bytes([entry[0], entry[1]]);
        if afi == 0xFFFF {
            // Authentication entry: accept framing but do not retain secrets.
            continue;
        }
        if afi != 2 {
            return Err("RIP route entry address family is unsupported");
        }
        let address = Ipv4Addr::new(entry[4], entry[5], entry[6], entry[7]);
        let mask = Ipv4Addr::new(entry[8], entry[9], entry[10], entry[11]);
        let next_hop = Ipv4Addr::new(entry[12], entry[13], entry[14], entry[15]);
        let metric = u32::from_be_bytes([entry[16], entry[17], entry[18], entry[19]]);
        if metric == 0 || metric > 16 {
            return Err("RIP route metric is outside 1..=16");
        }
        routes.push(RipRoute {
            address,
            mask,
            next_hop,
            metric,
        });
    }
    if routes.is_empty() {
        return Err("RIP response contains no usable route advertisements");
    }
    Ok(RipAdvertisement { routes })
}

pub(crate) fn rows_from_peers(peers: &[(SocketAddr, RipAdvertisement)]) -> Vec<ResultRow> {
    if peers.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No matching RIPv2 response advertisements within the bounded window",
        )];
    }
    let summaries: Vec<String> = peers
        .iter()
        .take(MAX_REPLIES)
        .map(|(from, adv)| {
            let routes: Vec<String> = adv
                .routes
                .iter()
                .take(MAX_ENTRIES)
                .map(|route| {
                    format!(
                        "{} mask={} next_hop={} metric={}",
                        route.address, route.mask, route.next_hop, route.metric
                    )
                })
                .collect();
            format!("{} routes=[{}]", from.ip(), routes.join("; "))
        })
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} RIPv2 response advertisement(s) via one bounded request to 224.0.0.9:520; route entries are advertisements only and were not followed as scan targets; no RIP update injection or table mutation was attempted",
            summaries.len()
        ),
        vec![("rip_route_advertisements".into(), summaries)],
    )]
}

pub fn discover(scope: &mut Scope<'_>) -> Vec<ResultRow> {
    let destination = SocketAddr::new(IpAddr::V4(GROUP), PORT);
    match native_broadcast_scope::collect_ipv4(scope, destination, &request()) {
        Err(reason) => vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            &format!("RIP discovery probe was not sent: {reason}"),
        )],
        Ok(replies) => {
            let mut peers = Vec::new();
            let mut seen = BTreeSet::new();
            for (from, bytes) in replies {
                if peers.len() >= MAX_REPLIES {
                    break;
                }
                let Ok(adv) = parse_response(&bytes) else {
                    continue;
                };
                if !seen.insert(from.ip()) {
                    continue;
                }
                peers.push((from, adv));
            }
            rows_from_peers(&peers)
        }
    }
}

#[cfg(test)]
#[path = "native_broadcast_rip_tests.rs"]
mod tests;
