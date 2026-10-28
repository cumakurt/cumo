// SPDX-License-Identifier: AGPL-3.0-only
//! IGMP Membership Report advertisement parsing.
//!
//! IGMP uses IP protocol 2, not UDP. Discovery stays honestly `not_assessed`;
//! fixtures validate Membership Report shapes.
#![allow(dead_code)] // Fixture-backed offline parsers; live path pending privileges/L2.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::net::Ipv4Addr;

const ID: &str = "native-broadcast-igmp-discovery";
const TITLE: &str = "IGMP discovery";
const PENDING_REASON: &str =
    "IGMP Membership Report uses IP protocol 2 outside the UDP collect_ipv4 path";

const IGMPV2_REPORT: u8 = 0x16;
const IGMPV3_REPORT: u8 = 0x22;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IgmpAdvertisement {
    pub version_label: &'static str,
    pub groups: Vec<Ipv4Addr>,
}

pub(crate) fn parse_report(bytes: &[u8]) -> Result<IgmpAdvertisement, &'static str> {
    if bytes.len() < 8 || bytes.len() > 1500 {
        return Err("IGMP report length is outside the supported bound");
    }
    match bytes[0] {
        IGMPV2_REPORT => {
            if bytes.len() != 8 {
                return Err("IGMPv2 report length must be 8 bytes");
            }
            let group = Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
            if !group.is_multicast() {
                return Err("IGMPv2 report group is not multicast");
            }
            Ok(IgmpAdvertisement {
                version_label: "IGMPv2",
                groups: vec![group],
            })
        }
        IGMPV3_REPORT => {
            // type, reserved, checksum(2), reserved(2), number of group records(2)
            if bytes.len() < 8 {
                return Err("IGMPv3 report header is truncated");
            }
            let records = u16::from_be_bytes([bytes[6], bytes[7]]) as usize;
            if records == 0 || records > 64 {
                return Err("IGMPv3 group record count is outside the supported bound");
            }
            let mut offset = 8;
            let mut groups = Vec::with_capacity(records);
            for _ in 0..records {
                if offset + 8 > bytes.len() {
                    return Err("IGMPv3 group record overruns the datagram");
                }
                let record_type = bytes[offset];
                let aux_len = bytes[offset + 1] as usize;
                let source_count =
                    u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]]) as usize;
                let group = Ipv4Addr::new(
                    bytes[offset + 4],
                    bytes[offset + 5],
                    bytes[offset + 6],
                    bytes[offset + 7],
                );
                if !group.is_multicast() {
                    return Err("IGMPv3 group address is not multicast");
                }
                // Accept mode-is-include/exclude and change-to-* types 1..=6.
                if !(1..=6).contains(&record_type) {
                    return Err("IGMPv3 group record type is unsupported");
                }
                offset += 8
                    + source_count
                        .checked_mul(4)
                        .ok_or("IGMPv3 source list size overflows")?
                    + aux_len
                        .checked_mul(4)
                        .ok_or("IGMPv3 auxiliary data size overflows")?;
                if offset > bytes.len() {
                    return Err("IGMPv3 group record sources overrun the datagram");
                }
                groups.push(group);
            }
            if offset != bytes.len() {
                return Err("IGMPv3 report has trailing bytes");
            }
            Ok(IgmpAdvertisement {
                version_label: "IGMPv3",
                groups,
            })
        }
        _ => Err("IGMP type is not a Membership Report"),
    }
}

pub(crate) fn rows_from_advertisements(peers: &[(Ipv4Addr, IgmpAdvertisement)]) -> Vec<ResultRow> {
    if peers.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No IGMP Membership Report advertisements were supplied",
        )];
    }
    let summaries: Vec<String> = peers
        .iter()
        .take(MAX_REPLIES)
        .map(|(from, adv)| {
            let groups: Vec<String> = adv.groups.iter().map(|g| g.to_string()).collect();
            format!(
                "{from} {} groups=[{}]",
                adv.version_label,
                groups.join(", ")
            )
        })
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} IGMP Membership Report advertisement(s) from fixture or raw IP capture; group addresses are advertisements only and were not followed as scan targets; no IGMP leave or membership mutation was attempted",
            summaries.len()
        ),
        vec![("igmp_membership_advertisements".into(), summaries)],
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
#[path = "native_broadcast_igmp_tests.rs"]
mod tests;
