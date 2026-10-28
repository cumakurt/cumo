// SPDX-License-Identifier: AGPL-3.0-only
//! IPv6 multicast invalid-destination ICMPv6 error advertisement parsing.
//!
//! Probes toward invalid multicast destinations may yield ICMPv6 Destination
//! Unreachable or Parameter Problem advertisements. Live ICMPv6 is outside the
//! UDP `collect_ipv4` path. Returned addresses are NEVER enqueued as scan targets.
#![allow(dead_code)] // Fixture-backed offline parsers; live path pending privileges/L2.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::net::Ipv6Addr;

const ID: &str = "native-targets-ipv6-multicast-invalid-dst";
const TITLE: &str = "IPv6 multicast invalid destination targets";
const PENDING_REASON: &str = "IPv6 multicast invalid-destination probes use ICMPv6 datagrams outside the UDP collect_ipv4 path; returned addresses are NEVER enqueued as scan targets / no task enqueue";
const HEADER_LEN: usize = 8;
const MAX_PACKET: usize = 1280;
const DEST_UNREACH: u8 = 1;
const PARAM_PROBLEM: u8 = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InvalidDstAdvertisement {
    pub icmp_type: u8,
    pub icmp_code: u8,
    pub probe_id: u16,
}

/// Parse ICMPv6 type 1 or 4 and correlate the embedded probe identifier.
pub(crate) fn parse_invalid_dst(
    payload: &[u8],
    probe_id: u16,
) -> Result<InvalidDstAdvertisement, &'static str> {
    if payload.len() < HEADER_LEN || payload.len() > MAX_PACKET {
        return Err("ICMPv6 error length is outside the supported bound");
    }
    let icmp_type = payload[0];
    if icmp_type != DEST_UNREACH && icmp_type != PARAM_PROBLEM {
        return Err("ICMPv6 type is not Destination Unreachable or Parameter Problem");
    }
    let id = u16::from_be_bytes([payload[4], payload[5]]);
    if id != probe_id {
        return Err("ICMPv6 error probe identifier does not match the request");
    }
    Ok(InvalidDstAdvertisement {
        icmp_type,
        icmp_code: payload[1],
        probe_id: id,
    })
}

pub(crate) fn rows_from_advertisements(
    peers: &[(Ipv6Addr, InvalidDstAdvertisement)],
) -> Vec<ResultRow> {
    if peers.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No ICMPv6 invalid-destination advertisements were supplied; returned addresses are never enqueued as scan targets and no task enqueue was attempted",
        )];
    }
    let summaries: Vec<String> = peers
        .iter()
        .take(MAX_REPLIES)
        .map(|(peer, adv)| {
            format!(
                "{peer} type={} code={} probe_id={}",
                adv.icmp_type, adv.icmp_code, adv.probe_id
            )
        })
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} ICMPv6 invalid-destination advertisement(s) from fixture or ICMPv6 capture; returned addresses are NEVER enqueued as scan targets and no task enqueue was attempted; advertisements only; no flood or third-party query was attempted",
            summaries.len()
        ),
        vec![("ipv6_mcast_invalid_dst_advertisements".into(), summaries)],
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
#[path = "native_targets_mcast_invalid_tests.rs"]
mod tests;
