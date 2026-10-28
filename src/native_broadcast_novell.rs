// SPDX-License-Identifier: AGPL-3.0-only
//! Local Novell NCP-over-IP ping locate broadcast; peer advertisements only.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

const ID: &str = "native-broadcast-novell-locate";
const TITLE: &str = "Novell NCP locate broadcast";
const PORT: u16 = 524;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NovellAdvertisement {
    pub signature: u16,
    pub reply_type: u32,
}

fn request() -> Vec<u8> {
    // Historical NCP Ping over IP request (signature 0x1111) used by local locate scripts.
    let mut bytes = vec![0x11, 0x11];
    bytes.extend(1u32.to_be_bytes()); // version / request type
    bytes.extend(0u32.to_be_bytes());
    bytes.extend(0x11u32.to_be_bytes()); // request length marker
    bytes.extend([0u8; 18]);
    bytes
}

pub(crate) fn parse_reply(bytes: &[u8]) -> Result<NovellAdvertisement, &'static str> {
    if bytes.len() < 8 || bytes.len() > 1024 {
        return Err("Novell NCP reply length is outside the supported bound");
    }
    let signature = u16::from_be_bytes([bytes[0], bytes[1]]);
    // Replies historically use 0x3333; some stacks echo 0x2222.
    if signature != 0x3333 && signature != 0x2222 {
        return Err("Novell NCP reply signature is not recognized");
    }
    let reply_type = u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]);
    Ok(NovellAdvertisement {
        signature,
        reply_type,
    })
}

pub(crate) fn rows_from_peers(peers: &[(SocketAddr, NovellAdvertisement)]) -> Vec<ResultRow> {
    if peers.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No matching Novell NCP locate advertisements within the bounded window",
        )];
    }
    let summaries: Vec<String> = peers
        .iter()
        .take(MAX_REPLIES)
        .map(|(from, adv)| {
            format!(
                "{} signature={:#06x} reply_type={}",
                from.ip(),
                adv.signature,
                adv.reply_type
            )
        })
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} Novell NCP-over-IP locate advertisement(s) via one bounded ping broadcast; peer addresses are advertisements only and were not followed as scan targets; no NCP login, bindery or file operation was attempted",
            summaries.len()
        ),
        vec![("novell_ncp_advertisements".into(), summaries)],
    )]
}

pub fn discover(scope: &mut Scope<'_>) -> Vec<ResultRow> {
    let destination = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), PORT);
    match native_broadcast_scope::collect_ipv4(scope, destination, &request()) {
        Err(reason) => vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            &format!("Novell locate probe was not sent: {reason}"),
        )],
        Ok(replies) => {
            let mut peers = Vec::new();
            let mut seen = BTreeSet::new();
            for (from, bytes) in replies {
                if peers.len() >= MAX_REPLIES {
                    break;
                }
                let Ok(adv) = parse_reply(&bytes) else {
                    continue;
                };
                if !seen.insert(from.ip()) {
                    continue;
                }
                peers.push((from, adv));
            }
            rows_from_peers(&peers)
        }
    }
}

#[cfg(test)]
#[path = "native_broadcast_novell_tests.rs"]
mod tests;
