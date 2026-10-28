// SPDX-License-Identifier: AGPL-3.0-only
//! IPv6 multicast SLAAC Neighbor Advertisement parsing.
//!
//! SLAAC-related ND Neighbor Advertisements (ICMPv6 type 136) require ICMPv6
//! outside UDP `collect_ipv4`. Discovery stays honestly `not_assessed`; fixtures
//! validate NA target addresses. Returned addresses are NEVER enqueued as scan targets.
#![allow(dead_code)] // Fixture-backed offline parsers; live path pending privileges/L2.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::net::Ipv6Addr;

const ID: &str = "native-targets-ipv6-multicast-slaac";
const TITLE: &str = "IPv6 multicast SLAAC targets";
const PENDING_REASON: &str = "IPv6 multicast SLAAC Neighbor Advertisement discovery uses ICMPv6 datagrams outside the UDP collect_ipv4 path; returned addresses are NEVER enqueued as scan targets / no task enqueue";
const NA_HEADER_LEN: usize = 24;
const MAX_PACKET: usize = 1280;
const NEIGHBOR_ADVERT: u8 = 136;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SlaacAdvertisement {
    pub target: Ipv6Addr,
    pub router: bool,
    pub solicited: bool,
    pub override_flag: bool,
}

/// Parse an ICMPv6 Neighbor Advertisement (type 136) and extract the target address.
pub(crate) fn parse_neighbor_advert(payload: &[u8]) -> Result<SlaacAdvertisement, &'static str> {
    if payload.len() < NA_HEADER_LEN || payload.len() > MAX_PACKET {
        return Err("Neighbor Advertisement length is outside the supported bound");
    }
    if payload[0] != NEIGHBOR_ADVERT {
        return Err("ICMPv6 type is not Neighbor Advertisement");
    }
    if payload[1] != 0 {
        return Err("Neighbor Advertisement code is not zero");
    }
    let flags = payload[4];
    let target = Ipv6Addr::from(
        <[u8; 16]>::try_from(&payload[8..24]).map_err(|_| "NA target address slice")?,
    );
    if target.is_unspecified() || target.is_multicast() {
        return Err("Neighbor Advertisement target is not a unicast address");
    }
    Ok(SlaacAdvertisement {
        target,
        router: flags & 0x80 != 0,
        solicited: flags & 0x40 != 0,
        override_flag: flags & 0x20 != 0,
    })
}

pub(crate) fn rows_from_advertisements(peers: &[(Ipv6Addr, SlaacAdvertisement)]) -> Vec<ResultRow> {
    if peers.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No ICMPv6 SLAAC Neighbor Advertisement records were supplied; returned addresses are never enqueued as scan targets and no task enqueue was attempted",
        )];
    }
    let summaries: Vec<String> = peers
        .iter()
        .take(MAX_REPLIES)
        .map(|(peer, adv)| {
            format!(
                "{peer} target={} R={} S={} O={}",
                adv.target,
                u8::from(adv.router),
                u8::from(adv.solicited),
                u8::from(adv.override_flag)
            )
        })
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} ICMPv6 SLAAC Neighbor Advertisement(s) from fixture or ICMPv6 capture; returned addresses are NEVER enqueued as scan targets and no task enqueue was attempted; advertisements only; no flood or third-party query was attempted",
            summaries.len()
        ),
        vec![("ipv6_mcast_slaac_advertisements".into(), summaries)],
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
#[path = "native_targets_mcast_slaac_tests.rs"]
mod tests;
