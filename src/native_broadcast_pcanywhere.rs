// SPDX-License-Identifier: AGPL-3.0-only
//! Symantec pcAnywhere LAN broadcast discovery (UDP/5632).
//!
//! Probe `NQ` and reply `NR<name>_*AHM_3___\0` are advertisements only.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

const ID: &str = "native-broadcast-pc-anywhere";
const TITLE: &str = "pcAnywhere broadcast discovery";
const PORT: u16 = 5632;
const PROBE: &[u8] = b"NQ";
const SUFFIX: &[u8] = b"AHM_3___\0";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Advertisement {
    pub peer: String,
    pub name: String,
}

fn printable_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
}

/// Parse an `NR` name advertisement ending in `AHM_3___\0`.
pub(crate) fn parse_reply(from: SocketAddr, bytes: &[u8]) -> Option<Advertisement> {
    if bytes.len() < 3 + SUFFIX.len() || bytes.len() > 256 {
        return None;
    }
    if &bytes[..2] != b"NR" || !bytes.ends_with(SUFFIX) {
        return None;
    }
    let middle = &bytes[2..bytes.len() - SUFFIX.len()];
    // Name may be padded with underscores before the fixed suffix marker.
    let name_bytes = middle
        .iter()
        .position(|b| *b == b'_')
        .map(|at| &middle[..at])
        .unwrap_or(middle);
    let name = std::str::from_utf8(name_bytes).ok()?;
    if !printable_name(name) {
        return None;
    }
    Some(Advertisement {
        peer: from.ip().to_string(),
        name: name.into(),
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
                    rows.push(format!("{} name={}", ad.peer, ad.name));
                }
                if rows.len() >= MAX_REPLIES {
                    break;
                }
            }
            if rows.is_empty() {
                vec![native_broadcast_scope::unassessed(
                    ID,
                    TITLE,
                    "No validated pcAnywhere advertisements within the discovery window",
                )]
            } else {
                vec![native_broadcast_scope::observed(
                    ID,
                    TITLE,
                    &format!(
                        "{} pcAnywhere advertisement(s) on UDP/{PORT}; no session was opened",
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
#[path = "native_broadcast_pcanywhere_tests.rs"]
mod tests;
