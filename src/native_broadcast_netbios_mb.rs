// SPDX-License-Identifier: AGPL-3.0-only
//! NetBIOS master-browser broadcast name query for `__MSBROWSE__`.
//!
//! Only correlated NB answers are retained. No NBSTAT follow-up or returned-host
//! scan is performed.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

const ID: &str = "native-broadcast-netbios-master-browser";
const TITLE: &str = "NetBIOS master browser broadcast";
const PORT: u16 = 137;
const NB_TYPE: u16 = 0x0020;
/// Broadcast + recursion-desired per NBNS name-query usage.
const FLAGS: u16 = 0x0110;

fn encode_name(name: [u8; 16]) -> Vec<u8> {
    let mut encoded = vec![32];
    for byte in name {
        encoded.extend([b'A' + (byte >> 4), b'A' + (byte & 15)]);
    }
    encoded.push(0);
    encoded
}

fn msbrowse_name() -> [u8; 16] {
    // `\x01\x02__MSBROWSE__\x02` + suffix `\x01`
    let mut name = [0u8; 16];
    let raw: &[u8] = b"\x01\x02__MSBROWSE__\x02\x01";
    name.copy_from_slice(raw);
    name
}

pub(crate) fn probe(transaction_id: u16) -> Vec<u8> {
    let mut packet = transaction_id.to_be_bytes().to_vec();
    packet.extend(FLAGS.to_be_bytes());
    packet.extend(1u16.to_be_bytes()); // QDCOUNT
    packet.extend([0, 0, 0, 0, 0, 0]); // AN/NS/AR
    packet.extend(encode_name(msbrowse_name()));
    packet.extend(NB_TYPE.to_be_bytes());
    packet.extend(1u16.to_be_bytes()); // IN
    packet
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Advertisement {
    pub peer: String,
    pub addresses: Vec<String>,
}

/// Parse a correlated NB answer for the master-browser query.
pub(crate) fn parse_reply(request: &[u8], from: SocketAddr, reply: &[u8]) -> Option<Advertisement> {
    if reply.len() < 12 || reply.len() > native_broadcast_scope::MAX_DATAGRAM {
        return None;
    }
    if reply[..2] != request[..2] {
        return None;
    }
    let flags = word(reply, 2)?;
    if flags & 0x8000 == 0 {
        return None;
    }
    let answers = word(reply, 6)? as usize;
    if answers == 0 || answers > 8 {
        return None;
    }
    let mut at = 12;
    let qd = word(reply, 4)? as usize;
    for _ in 0..qd {
        skip_name(reply, &mut at)?;
        at += 4;
    }
    let mut addresses = Vec::new();
    for _ in 0..answers {
        skip_name(reply, &mut at)?;
        let rtype = word(reply, at)?;
        let class = word(reply, at + 2)?;
        let rdlen = word(reply, at + 8)? as usize;
        at += 10;
        if rtype != NB_TYPE || class != 1 {
            return None;
        }
        let body = reply.get(at..at + rdlen)?;
        at += rdlen;
        if !body.len().is_multiple_of(6) || body.is_empty() {
            return None;
        }
        for chunk in body.chunks_exact(6) {
            let ip = Ipv4Addr::new(chunk[2], chunk[3], chunk[4], chunk[5]);
            addresses.push(ip.to_string());
            if addresses.len() >= 8 {
                break;
            }
        }
    }
    if addresses.is_empty() {
        return None;
    }
    Some(Advertisement {
        peer: from.ip().to_string(),
        addresses,
    })
}

pub fn discover(scope: &mut Scope<'_>) -> Vec<ResultRow> {
    if !(scope.active)() {
        return Vec::new();
    }
    let xid = 0x4d42; // 'MB'
    let packet = probe(xid);
    let destination = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), PORT);
    match native_broadcast_scope::collect_ipv4(scope, destination, &packet) {
        Ok(replies) => {
            let mut seen = BTreeSet::new();
            let mut rows = Vec::new();
            for (from, bytes) in replies {
                if let Some(ad) = parse_reply(&packet, from, &bytes)
                    && seen.insert(ad.peer.clone())
                {
                    rows.push(format!(
                        "{} nb_addresses={}",
                        ad.peer,
                        ad.addresses.join(",")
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
                    "No validated NetBIOS master-browser advertisements within the discovery window",
                )]
            } else {
                vec![native_broadcast_scope::observed(
                    ID,
                    TITLE,
                    &format!(
                        "{} NetBIOS master-browser advertisement(s); NBSTAT follow-up was not performed",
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
#[path = "native_broadcast_netbios_mb_tests.rs"]
mod tests;
