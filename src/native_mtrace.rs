// SPDX-License-Identifier: AGPL-3.0-only
//! mtrace2 UDP query (RFC 7999); hop advertisements only.
//!
//! Classic IGMP-based mtrace is unavailable without raw IP sockets. This module
//! implements the UDP mtrace2 path on port 33435.
use crate::{
    native_broadcast_scope::{self, MAX_DATAGRAM, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

const ID: &str = "native-mtrace";
const TITLE: &str = "Multicast mtrace";
const PORT: u16 = 33435;
const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 2);
const REQUEST_LEN: usize = 20;
const MIN_REPLY: usize = 12;
const MAX_PACKET: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Mtrace2Advertisement {
    pub query_id: u32,
    pub hops: u8,
    pub responder: Ipv4Addr,
}

/// Minimal mtrace2 Query (type 1): version/type/hops/query-id + source/group/client placeholders.
pub(crate) fn request(query_id: u32) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(REQUEST_LEN);
    bytes.push(2); // mtrace2 version
    bytes.push(1); // Query
    bytes.push(0); // # hops (0 = unbound within receiver limits)
    bytes.push(0); // reserved
    bytes.extend(query_id.to_be_bytes());
    bytes.extend(Ipv4Addr::UNSPECIFIED.octets()); // source
    bytes.extend(Ipv4Addr::new(239, 255, 0, 1).octets()); // group
    bytes.extend(Ipv4Addr::UNSPECIFIED.octets()); // client
    bytes
}

pub(crate) fn parse_response(
    reply: &[u8],
    query_id: u32,
) -> Result<Mtrace2Advertisement, &'static str> {
    if reply.len() < MIN_REPLY || reply.len() > MAX_PACKET.min(MAX_DATAGRAM) {
        return Err("mtrace2 response length is outside the supported bound");
    }
    if reply[0] != 2 {
        return Err("mtrace2 version is not 2");
    }
    if reply[1] != 3 {
        return Err("mtrace2 message type is not Reply");
    }
    let hops = reply[2];
    if hops > 32 {
        return Err("mtrace2 hop count exceeds the supported bound");
    }
    let id = u32::from_be_bytes([reply[4], reply[5], reply[6], reply[7]]);
    if id != query_id {
        return Err("mtrace2 query id does not match the request");
    }
    let responder = Ipv4Addr::new(reply[8], reply[9], reply[10], reply[11]);
    Ok(Mtrace2Advertisement {
        query_id: id,
        hops,
        responder,
    })
}

pub(crate) fn rows_from_peers(peers: &[(SocketAddr, Mtrace2Advertisement)]) -> Vec<ResultRow> {
    if peers.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No matching mtrace2 Reply advertisements within the bounded window",
        )];
    }
    let summaries: Vec<String> = peers
        .iter()
        .take(MAX_REPLIES)
        .map(|(from, ad)| {
            format!(
                "{} query_id={} hops={} responder={}",
                from.ip(),
                ad.query_id,
                ad.hops,
                ad.responder
            )
        })
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} mtrace2 Reply advertisement(s) via one bounded UDP/33435 query; classic IGMP mtrace is unavailable without raw IP; addresses are advertisements only and were not followed as scan targets; no flood, spoofed source or third-party query was attempted",
            summaries.len()
        ),
        vec![("mtrace2_advertisements".into(), summaries)],
    )]
}

pub fn discover(scope: &mut Scope<'_>) -> Vec<ResultRow> {
    let query_id = 0xC050_0001u32;
    let destination = SocketAddr::new(IpAddr::V4(GROUP), PORT);
    match native_broadcast_scope::collect_ipv4(scope, destination, &request(query_id)) {
        Err(reason) => vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            &format!("mtrace2 discovery probe was not sent: {reason}"),
        )],
        Ok(replies) => {
            let mut peers = Vec::new();
            let mut seen = BTreeSet::new();
            for (from, bytes) in replies {
                if peers.len() >= MAX_REPLIES {
                    break;
                }
                let Ok(ad) = parse_response(&bytes, query_id) else {
                    continue;
                };
                let key = match from.ip() {
                    IpAddr::V4(ip) => ip,
                    IpAddr::V6(_) => continue,
                };
                if !seen.insert(key) {
                    continue;
                }
                peers.push((from, ad));
            }
            rows_from_peers(&peers)
        }
    }
}

#[cfg(test)]
#[path = "native_mtrace_tests.rs"]
mod tests;
