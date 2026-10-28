// SPDX-License-Identifier: AGPL-3.0-only
//! Link-local multicast LLMNR A resolve (224.0.0.252:5355).
//!
//! Uses a fixed documentation label. Answers are advertisements only; returned
//! addresses are never enqueued. Directed unicast LLMNR remains in `advanced::llmnr_probe`.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

const ID: &str = "native-llmnr-resolve";
const TITLE: &str = "LLMNR resolve";
const PORT: u16 = 5355;
const MULTICAST: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 252);
/// Documentation-style label; not a live asset name.
const LABEL: &str = "cumo-llmnr";

pub(crate) fn probe(transaction_id: u16) -> Vec<u8> {
    let mut packet = Vec::with_capacity(64);
    packet.extend(transaction_id.to_be_bytes());
    packet.extend([0x00, 0x00]); // standard query
    packet.extend(1u16.to_be_bytes()); // QDCOUNT
    packet.extend([0, 0, 0, 0, 0, 0]);
    let label = LABEL.as_bytes();
    packet.push(label.len() as u8);
    packet.extend(label);
    packet.push(0);
    packet.extend(1u16.to_be_bytes()); // A
    packet.extend(1u16.to_be_bytes()); // IN
    packet
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Advertisement {
    pub peer: String,
    pub addresses: Vec<String>,
    pub rcode: u8,
}

fn word(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn skip_name(bytes: &[u8], at: &mut usize) -> Option<()> {
    loop {
        let len = *bytes.get(*at)? as usize;
        *at += 1;
        if len == 0 {
            return Some(());
        }
        if len >= 0xc0 {
            *at += 1;
            return Some(());
        }
        if len > 63 {
            return None;
        }
        *at += len;
    }
}

/// Parse a correlated LLMNR response with A answers.
pub(crate) fn parse_reply(request: &[u8], from: SocketAddr, reply: &[u8]) -> Option<Advertisement> {
    if reply.len() < 12 || reply.len() > native_broadcast_scope::MAX_DATAGRAM {
        return None;
    }
    if reply[..2] != request[..2] {
        return None;
    }
    if reply[2] & 0x80 == 0 {
        return None;
    }
    let rcode = reply[3] & 0x0f;
    let qd = word(reply, 4)? as usize;
    let an = word(reply, 6)? as usize;
    if qd > 1 || an > 8 {
        return None;
    }
    let mut at = 12;
    for _ in 0..qd {
        skip_name(reply, &mut at)?;
        at += 4;
    }
    let mut addresses = Vec::new();
    for _ in 0..an {
        skip_name(reply, &mut at)?;
        let rtype = word(reply, at)?;
        let class = word(reply, at + 2)?;
        let rdlen = word(reply, at + 8)? as usize;
        at += 10;
        let rdata = reply.get(at..at + rdlen)?;
        at += rdlen;
        if rtype == 1 && class == 1 && rdlen == 4 {
            addresses.push(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).to_string());
        }
    }
    if addresses.is_empty() && an > 0 {
        return None;
    }
    // Empty answers with rcode remain informative advertisements of a responder.
    Some(Advertisement {
        peer: from.ip().to_string(),
        addresses,
        rcode,
    })
}

pub fn discover(scope: &mut Scope<'_>) -> Vec<ResultRow> {
    if !(scope.active)() {
        return Vec::new();
    }
    let xid = 0x4c4c; // 'LL'
    let packet = probe(xid);
    let destination = SocketAddr::new(IpAddr::V4(MULTICAST), PORT);
    match native_broadcast_scope::collect_ipv4(scope, destination, &packet) {
        Ok(replies) => {
            let mut seen = BTreeSet::new();
            let mut rows = Vec::new();
            for (from, bytes) in replies {
                if let Some(ad) = parse_reply(&packet, from, &bytes)
                    && seen.insert(ad.peer.clone())
                {
                    let addrs = if ad.addresses.is_empty() {
                        "-".into()
                    } else {
                        ad.addresses.join(",")
                    };
                    rows.push(format!(
                        "{} label={LABEL} rcode={} a={}",
                        ad.peer, ad.rcode, addrs
                    ));
                }
                if rows.len() >= MAX_REPLIES {
                    break;
                }
            }
            if rows.is_empty() {
                vec![native_broadcast_scope::unassessed(
                    ID,
                    TITLE,
                    "No validated LLMNR responses within the discovery window",
                )]
            } else {
                vec![native_broadcast_scope::observed(
                    ID,
                    TITLE,
                    &format!(
                        "{} LLMNR advertisement(s) for label {LABEL}; returned addresses were not followed",
                        rows.len()
                    ),
                    vec![("advertisements".into(), rows)],
                )]
            }
        }
        Err(reason) if reason == "cancelled" => Vec::new(),
        Err(reason) => vec![native_broadcast_scope::unassessed(ID, TITLE, &reason)],
    }
}

#[cfg(test)]
#[path = "native_llmnr_resolve_tests.rs"]
mod tests;
