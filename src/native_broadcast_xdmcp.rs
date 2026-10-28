// SPDX-License-Identifier: AGPL-3.0-only
//! XDMCP BroadcastQuery discovery (UDP/177).
//!
//! Willing/Unwilling advertisements only; no session Request/Accept/Manage.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

const ID: &str = "native-broadcast-xdmcp-discover";
const TITLE: &str = "XDMCP discovery broadcast";
const PORT: u16 = 177;
/// version=1, opcode=BCAST_QUERY(1), length=1, auth-name count=0
const PROBE: &[u8] = &[0, 1, 0, 1, 0, 1, 0];

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Advertisement {
    pub peer: String,
    pub willing: bool,
    pub hostname: Option<String>,
}

fn array<'a>(bytes: &'a [u8], at: &mut usize) -> Option<&'a [u8]> {
    let header = bytes.get(*at..*at + 2)?;
    let length = u16::from_be_bytes([header[0], header[1]]) as usize;
    *at += 2;
    if length > 512 {
        return None;
    }
    let value = bytes.get(*at..*at + length)?;
    *at += length;
    Some(value)
}

/// Parse Willing (5) / Unwilling (6) replies to BroadcastQuery.
pub(crate) fn parse_reply(from: SocketAddr, bytes: &[u8]) -> Option<Advertisement> {
    if !(6..=2048).contains(&bytes.len()) || bytes[..2] != [0, 1] {
        return None;
    }
    let opcode = u16::from_be_bytes([bytes[2], bytes[3]]);
    let length = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
    if length != bytes.len() - 6 {
        return None;
    }
    let willing = match opcode {
        5 => true,
        6 => false,
        _ => return None,
    };
    let mut at = 6;
    let _authentication = array(bytes, &mut at)?;
    let hostname = array(bytes, &mut at)?;
    let _status = array(bytes, &mut at)?;
    if at != bytes.len() {
        return None;
    }
    let hostname = if !hostname.is_empty()
        && hostname.len() <= 256
        && hostname.iter().all(|b| b.is_ascii_graphic() || *b == b' ')
    {
        std::str::from_utf8(hostname).ok().map(str::to_string)
    } else {
        None
    };
    Some(Advertisement {
        peer: from.ip().to_string(),
        willing,
        hostname,
    })
}

pub fn discover(scope: &mut Scope<'_>) -> Vec<ResultRow> {
    if !(scope.active)() {
        return Vec::new();
    }
    let destination = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), PORT);
    match native_broadcast_scope::collect_ipv4(scope, destination, PROBE) {
        Ok(replies) => {
            let mut seen = BTreeSet::new();
            let mut rows = Vec::new();
            for (from, bytes) in replies {
                if let Some(ad) = parse_reply(from, &bytes)
                    && seen.insert(ad.peer.clone())
                {
                    let state = if ad.willing { "Willing" } else { "Unwilling" };
                    let host = ad.hostname.as_deref().unwrap_or("-");
                    rows.push(format!("{} state={state} hostname={host}", ad.peer));
                }
                if rows.len() >= MAX_REPLIES {
                    break;
                }
            }
            if rows.is_empty() {
                vec![native_broadcast_scope::unassessed(
                    ID,
                    TITLE,
                    "No validated XDMCP Willing/Unwilling advertisements within the discovery window",
                )]
            } else {
                vec![native_broadcast_scope::observed(
                    ID,
                    TITLE,
                    &format!(
                        "{} XDMCP advertisement(s); no session Request/Accept/Manage was sent",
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
#[path = "native_broadcast_xdmcp_tests.rs"]
mod tests;
