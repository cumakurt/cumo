// SPDX-License-Identifier: AGPL-3.0-only
//! OSPFv2 Hello advertisement parsing.
//!
//! OSPFv2 uses IP protocol 89 to 224.0.0.5/6, not UDP. Discovery stays honestly
//! `not_assessed`; fixtures validate Hello packet shapes.
#![allow(dead_code)] // Fixture-backed offline parsers; live path pending privileges/L2.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::net::Ipv4Addr;

const ID: &str = "native-broadcast-ospf2-discover";
const TITLE: &str = "OSPFv2 discovery";
const PENDING_REASON: &str =
    "OSPFv2 Hello uses IP protocol 89 to 224.0.0.5 outside the UDP collect_ipv4 path";

const OSPF_VERSION: u8 = 2;
const OSPF_TYPE_HELLO: u8 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OspfHelloAdvertisement {
    pub router_id: Ipv4Addr,
    pub area_id: Ipv4Addr,
    pub network_mask: Ipv4Addr,
    pub hello_interval: u16,
    pub router_priority: u8,
    pub neighbors: Vec<Ipv4Addr>,
}

pub(crate) fn parse_hello(bytes: &[u8]) -> Result<OspfHelloAdvertisement, &'static str> {
    // OSPF header 24 bytes + Hello body 20 bytes + 4-byte neighbor IDs.
    if bytes.len() < 44 || bytes.len() > 1500 {
        return Err("OSPFv2 Hello length is outside the supported bound");
    }
    if bytes[0] != OSPF_VERSION {
        return Err("OSPFv2 version is not 2");
    }
    if bytes[1] != OSPF_TYPE_HELLO {
        return Err("OSPFv2 type is not Hello");
    }
    let packet_length = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
    if packet_length != bytes.len() {
        return Err("OSPFv2 length field does not match the packet");
    }
    let router_id = Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
    let area_id = Ipv4Addr::new(bytes[8], bytes[9], bytes[10], bytes[11]);
    let network_mask = Ipv4Addr::new(bytes[24], bytes[25], bytes[26], bytes[27]);
    let hello_interval = u16::from_be_bytes([bytes[28], bytes[29]]);
    let router_priority = bytes[31];
    // Designated/backup routers at 36..44; neighbors follow.
    if !(bytes.len() - 44).is_multiple_of(4) {
        return Err("OSPFv2 neighbor list is not aligned");
    }
    let neighbor_count = (bytes.len() - 44) / 4;
    if neighbor_count > 64 {
        return Err("OSPFv2 neighbor count exceeds the bound");
    }
    let mut neighbors = Vec::with_capacity(neighbor_count);
    for index in 0..neighbor_count {
        let at = 44 + index * 4;
        neighbors.push(Ipv4Addr::new(
            bytes[at],
            bytes[at + 1],
            bytes[at + 2],
            bytes[at + 3],
        ));
    }
    Ok(OspfHelloAdvertisement {
        router_id,
        area_id,
        network_mask,
        hello_interval,
        router_priority,
        neighbors,
    })
}

pub(crate) fn rows_from_advertisements(
    peers: &[(Ipv4Addr, OspfHelloAdvertisement)],
) -> Vec<ResultRow> {
    if peers.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No OSPFv2 Hello advertisements were supplied",
        )];
    }
    let summaries: Vec<String> = peers
        .iter()
        .take(MAX_REPLIES)
        .map(|(from, adv)| {
            format!(
                "{from} router_id={} area={} mask={} hello={} priority={} neighbors={}",
                adv.router_id,
                adv.area_id,
                adv.network_mask,
                adv.hello_interval,
                adv.router_priority,
                adv.neighbors.len()
            )
        })
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} OSPFv2 Hello advertisement(s) from fixture or raw IP capture; router and neighbor IDs are advertisements only and were not followed as scan targets; no LSA exchange or adjacency was attempted",
            summaries.len()
        ),
        vec![("ospf_hello_advertisements".into(), summaries)],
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
#[path = "native_broadcast_ospf_tests.rs"]
mod tests;
