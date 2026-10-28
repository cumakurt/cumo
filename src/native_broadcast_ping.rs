// SPDX-License-Identifier: AGPL-3.0-only
//! Broadcast ICMP echo reply advertisement parsing.
//!
//! Broadcast ping requires an ICMP datagram/raw path outside `collect_ipv4`.
//! Discovery stays honestly `not_assessed`; fixtures validate Echo Reply shapes.
#![allow(dead_code)] // Fixture-backed offline parsers; live path pending privileges/L2.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::net::Ipv4Addr;

const ID: &str = "native-broadcast-ping";
const TITLE: &str = "Broadcast ping discovery";
const PENDING_REASON: &str =
    "broadcast ICMP Echo Request/Reply uses IP protocol 1 outside the UDP collect_ipv4 path";

const ICMP_ECHO_REPLY: u8 = 0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BroadcastPingAdvertisement {
    pub peer: Ipv4Addr,
    pub identifier: u16,
    pub sequence: u16,
}

pub(crate) fn parse_echo_reply(
    bytes: &[u8],
    identifier: u16,
    sequence: u16,
    peer: Ipv4Addr,
) -> Result<BroadcastPingAdvertisement, &'static str> {
    if bytes.len() < 8 || bytes.len() > 1500 {
        return Err("ICMP Echo Reply length is outside the supported bound");
    }
    if bytes[0] != ICMP_ECHO_REPLY {
        return Err("ICMP type is not Echo Reply");
    }
    if bytes[1] != 0 {
        return Err("ICMP Echo Reply code is not zero");
    }
    let id = u16::from_be_bytes([bytes[4], bytes[5]]);
    let seq = u16::from_be_bytes([bytes[6], bytes[7]]);
    if id != identifier || seq != sequence {
        return Err("ICMP Echo Reply identifier/sequence does not match the request");
    }
    if peer.is_unspecified() || peer.is_broadcast() || peer.is_multicast() {
        return Err("ICMP Echo Reply peer address is not a unicast advertisement");
    }
    Ok(BroadcastPingAdvertisement {
        peer,
        identifier: id,
        sequence: seq,
    })
}

pub(crate) fn rows_from_advertisements(peers: &[BroadcastPingAdvertisement]) -> Vec<ResultRow> {
    if peers.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No broadcast ICMP Echo Reply advertisements were supplied",
        )];
    }
    let summaries: Vec<String> = peers
        .iter()
        .take(MAX_REPLIES)
        .map(|adv| format!("{} id={} seq={}", adv.peer, adv.identifier, adv.sequence))
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} broadcast ICMP Echo Reply advertisement(s) from fixture or ICMP capture; peer addresses are advertisements only and were not followed as scan targets; no flood or DoS-oriented ping was attempted",
            summaries.len()
        ),
        vec![("broadcast_ping_advertisements".into(), summaries)],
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
#[path = "native_broadcast_ping_tests.rs"]
mod tests;
