// SPDX-License-Identifier: AGPL-3.0-only
//! IPv6 multicast MLD target advertisement parsing.
//!
//! Soliciting ff02::1 with ICMPv6 MLD listener reports requires ICMPv6 outside
//! UDP `collect_ipv4`. Discovery stays honestly `not_assessed`; fixtures validate
//! MLD Report shapes with source IPv6. Returned addresses are NEVER enqueued as scan targets.
#![allow(dead_code)] // Fixture-backed offline parsers; live path pending privileges/L2.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::net::Ipv6Addr;

const ID: &str = "native-targets-ipv6-multicast-mld";
const TITLE: &str = "IPv6 multicast MLD targets";
const PENDING_REASON: &str = "IPv6 multicast MLD discovery uses ICMPv6 datagrams outside the UDP collect_ipv4 path; returned addresses are NEVER enqueued as scan targets / no task enqueue";
const HEADER_LEN: usize = 8;
const MAX_PACKET: usize = 1280;
const MLDV1_REPORT: u8 = 131;
const MLDV2_REPORT: u8 = 143;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MldTargetAdvertisement {
    pub version_label: &'static str,
    pub groups: Vec<Ipv6Addr>,
}

fn parse_multicast_at(payload: &[u8], offset: usize) -> Result<Ipv6Addr, &'static str> {
    if offset + 16 > payload.len() {
        return Err("MLD multicast address is truncated");
    }
    let addr = Ipv6Addr::from(
        <[u8; 16]>::try_from(&payload[offset..offset + 16]).map_err(|_| "MLD address slice")?,
    );
    if !addr.is_multicast() {
        return Err("MLD group address is not multicast");
    }
    Ok(addr)
}

pub(crate) fn parse_mld_report(payload: &[u8]) -> Result<MldTargetAdvertisement, &'static str> {
    if payload.len() < HEADER_LEN || payload.len() > MAX_PACKET {
        return Err("MLD report length is outside the supported bound");
    }
    match payload[0] {
        MLDV1_REPORT => {
            if payload[1] != 0 {
                return Err("MLDv1 report code is not zero");
            }
            let group = parse_multicast_at(payload, 8)?;
            Ok(MldTargetAdvertisement {
                version_label: "MLDv1",
                groups: vec![group],
            })
        }
        MLDV2_REPORT => {
            if payload[1] != 0 {
                return Err("MLDv2 report code is not zero");
            }
            let records = u16::from_be_bytes([payload[6], payload[7]]) as usize;
            if records == 0 || records > 64 {
                return Err("MLDv2 multicast address record count is outside the supported bound");
            }
            let mut offset = 8;
            let mut groups = Vec::with_capacity(records);
            for _ in 0..records {
                if offset + 20 > payload.len() {
                    return Err("MLDv2 group record overruns the datagram");
                }
                let aux_len = payload[offset + 1] as usize;
                let source_count =
                    u16::from_be_bytes([payload[offset + 2], payload[offset + 3]]) as usize;
                let group = parse_multicast_at(payload, offset + 4)?;
                offset += 20
                    + source_count
                        .checked_mul(16)
                        .ok_or("MLDv2 source list size overflows")?
                    + aux_len
                        .checked_mul(4)
                        .ok_or("MLDv2 auxiliary data size overflows")?;
                if offset > payload.len() {
                    return Err("MLDv2 group record sources overrun the datagram");
                }
                groups.push(group);
            }
            if offset != payload.len() {
                return Err("MLDv2 report has trailing bytes");
            }
            Ok(MldTargetAdvertisement {
                version_label: "MLDv2",
                groups,
            })
        }
        _ => Err("ICMPv6 type is not an MLD listener report"),
    }
}

pub(crate) fn rows_from_advertisements(
    peers: &[(Ipv6Addr, MldTargetAdvertisement)],
) -> Vec<ResultRow> {
    if peers.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No ICMPv6 MLD target advertisements were supplied; returned addresses are never enqueued as scan targets and no task enqueue was attempted",
        )];
    }
    let summaries: Vec<String> = peers
        .iter()
        .take(MAX_REPLIES)
        .map(|(source, adv)| {
            let groups: Vec<String> = adv.groups.iter().map(|g| g.to_string()).collect();
            format!(
                "{source} {} groups=[{}]",
                adv.version_label,
                groups.join(", ")
            )
        })
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} ICMPv6 MLD target advertisement(s) from fixture or ICMPv6 capture; returned addresses are NEVER enqueued as scan targets and no task enqueue was attempted; advertisements only; no flood or third-party query was attempted",
            summaries.len()
        ),
        vec![("ipv6_mcast_mld_advertisements".into(), summaries)],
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
#[path = "native_targets_mcast_mld_tests.rs"]
mod tests;
