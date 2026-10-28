// SPDX-License-Identifier: AGPL-3.0-only
//! DVMRP/mrinfo neighbor advertisement parsing.
//!
//! mrinfo uses IGMP/DVMRP (IP protocol 2) ASK_NEIGHBORS exchanges, not UDP.
//! Discovery stays honestly `not_assessed`; fixtures validate neighbor reply
//! shapes for later promotion.
#![allow(dead_code)] // Fixture-backed offline parsers; live path pending privileges/L2.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::net::Ipv4Addr;

const ID: &str = "native-mrinfo";
const TITLE: &str = "Multicast mrinfo";
const PENDING_REASON: &str =
    "mrinfo ASK_NEIGHBORS uses IGMP/DVMRP (IP protocol 2) outside the UDP collect_ipv4 path";
const MIN_REPLY: usize = 8;
const MAX_PACKET: usize = 512;
const NEIGHBOR_LEN: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MrinfoNeighbor {
    pub local: Ipv4Addr,
    pub metric: u8,
    pub threshold: u8,
    pub flags: u8,
    pub neighbor_count: u8,
}

/// Parse a DVMRP Neighbors2 reply payload (IGMP type 0x13 / DVMRP code Neighbors2).
pub(crate) fn parse_neighbors_reply(payload: &[u8]) -> Result<Vec<MrinfoNeighbor>, &'static str> {
    if payload.len() < MIN_REPLY || payload.len() > MAX_PACKET {
        return Err("mrinfo reply length is outside the supported bound");
    }
    // IGMP type DVMRP = 0x13, code Neighbors2 = 0x06 (common historical encoding).
    if payload[0] != 0x13 {
        return Err("mrinfo IGMP type is not DVMRP");
    }
    if payload[1] != 0x06 {
        return Err("mrinfo DVMRP code is not Neighbors2");
    }
    let mut offset = 8; // type, code, checksum, reserved/capabilities
    let mut neighbors = Vec::new();
    while offset + NEIGHBOR_LEN <= payload.len() {
        if neighbors.len() >= MAX_REPLIES {
            break;
        }
        let local = Ipv4Addr::new(
            payload[offset],
            payload[offset + 1],
            payload[offset + 2],
            payload[offset + 3],
        );
        let metric = payload[offset + 4];
        let threshold = payload[offset + 5];
        let flags = payload[offset + 6];
        let neighbor_count = payload[offset + 7];
        offset += NEIGHBOR_LEN;
        let skip = neighbor_count as usize * 4;
        if offset + skip > payload.len() {
            return Err("mrinfo neighbor address list overruns the payload");
        }
        offset += skip;
        if local.is_unspecified() {
            return Err("mrinfo local interface address is unspecified");
        }
        neighbors.push(MrinfoNeighbor {
            local,
            metric,
            threshold,
            flags,
            neighbor_count,
        });
    }
    if offset != payload.len() {
        return Err("mrinfo reply has trailing bytes");
    }
    if neighbors.is_empty() {
        return Err("mrinfo reply contained no interface advertisements");
    }
    Ok(neighbors)
}

pub(crate) fn rows_from_advertisements(
    peers: &[(Ipv4Addr, Vec<MrinfoNeighbor>)],
) -> Vec<ResultRow> {
    if peers.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No mrinfo neighbor advertisements were supplied",
        )];
    }
    let summaries: Vec<String> = peers
        .iter()
        .take(MAX_REPLIES)
        .flat_map(|(peer, list)| {
            list.iter().map(move |n| {
                format!(
                    "{peer} local={} metric={} threshold={} flags=0x{:02x} neighbors={}",
                    n.local, n.metric, n.threshold, n.flags, n.neighbor_count
                )
            })
        })
        .take(MAX_REPLIES)
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} mrinfo neighbor advertisement(s) from fixture or raw-IP capture; addresses are advertisements only and were not followed as scan targets; no prune, graft or third-party query was attempted",
            summaries.len()
        ),
        vec![("mrinfo_neighbor_advertisements".into(), summaries)],
    )]
}

pub fn discover(_scope: &mut Scope<'_>) -> Vec<ResultRow> {
    vec![native_broadcast_scope::unassessed(
        ID,
        TITLE,
        PENDING_REASON,
    )]
}

#[cfg(test)]
#[path = "native_mrinfo_tests.rs"]
mod tests;
