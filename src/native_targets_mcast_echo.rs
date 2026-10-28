// SPDX-License-Identifier: AGPL-3.0-only
//! IPv6 multicast ICMPv6 Echo Reply advertisement parsing.
//!
//! Soliciting ff02::1 with ICMPv6 Echo requires an ICMPv6/raw path outside UDP
//! `collect_ipv4`. Discovery stays honestly `not_assessed`; fixtures validate
//! Echo Reply shapes. Returned addresses are NEVER enqueued as scan targets.
#![allow(dead_code)] // Fixture-backed offline parsers; live path pending privileges/L2.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::net::Ipv6Addr;

const ID: &str = "native-targets-ipv6-multicast-echo";
const TITLE: &str = "IPv6 multicast echo targets";
const PENDING_REASON: &str = "IPv6 multicast Echo to ff02::1 uses ICMPv6 datagrams outside the UDP collect_ipv4 path; returned addresses are NEVER enqueued as scan targets / no task enqueue";
const HEADER_LEN: usize = 8;
const MAX_PACKET: usize = 1280;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Icmpv6EchoReply {
    pub identifier: u16,
    pub sequence: u16,
    pub payload_len: usize,
}

/// Parse an ICMPv6 Echo Reply (type 129).
pub(crate) fn parse_echo_reply(
    payload: &[u8],
    identifier: u16,
    sequence: u16,
) -> Result<Icmpv6EchoReply, &'static str> {
    if payload.len() < HEADER_LEN || payload.len() > MAX_PACKET {
        return Err("ICMPv6 Echo Reply length is outside the supported bound");
    }
    if payload[0] != 129 {
        return Err("ICMPv6 type is not Echo Reply");
    }
    if payload[1] != 0 {
        return Err("ICMPv6 Echo Reply code is not zero");
    }
    let id = u16::from_be_bytes([payload[4], payload[5]]);
    let seq = u16::from_be_bytes([payload[6], payload[7]]);
    if id != identifier {
        return Err("ICMPv6 Echo Reply identifier does not match the request");
    }
    if seq != sequence {
        return Err("ICMPv6 Echo Reply sequence does not match the request");
    }
    Ok(Icmpv6EchoReply {
        identifier: id,
        sequence: seq,
        payload_len: payload.len() - HEADER_LEN,
    })
}

pub(crate) fn request(
    identifier: u16,
    sequence: u16,
    body: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if body.len() > MAX_PACKET - HEADER_LEN {
        return Err("ICMPv6 Echo Request body exceeds the supported bound");
    }
    let mut bytes = vec![128u8, 0, 0, 0]; // Echo Request
    bytes.extend(identifier.to_be_bytes());
    bytes.extend(sequence.to_be_bytes());
    bytes.extend(body);
    Ok(bytes)
}

pub(crate) fn rows_from_advertisements(peers: &[(Ipv6Addr, Icmpv6EchoReply)]) -> Vec<ResultRow> {
    if peers.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No ICMPv6 multicast Echo Reply advertisements were supplied; returned addresses are never enqueued as scan targets and no task enqueue was attempted",
        )];
    }
    let summaries: Vec<String> = peers
        .iter()
        .take(MAX_REPLIES)
        .map(|(peer, reply)| {
            format!(
                "{peer} id={} seq={} payload_len={}",
                reply.identifier, reply.sequence, reply.payload_len
            )
        })
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} ICMPv6 multicast Echo Reply advertisement(s) from fixture or ICMPv6 capture; returned addresses are NEVER enqueued as scan targets and no task enqueue was attempted; advertisements only; no flood or third-party query was attempted",
            summaries.len()
        ),
        vec![("ipv6_mcast_echo_advertisements".into(), summaries)],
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
#[path = "native_targets_mcast_echo_tests.rs"]
mod tests;
