// SPDX-License-Identifier: AGPL-3.0-only
//! PC-Duo host (UDP/1505) and gateway (UDP/2303) broadcast discovery.
//!
//! Probe bytes and hostname extraction follow the documented LAN probe layout.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

const ID: &str = "native-broadcast-pc-duo";
const TITLE: &str = "PC Duo broadcast discovery";
const HOST_PORT: u16 = 1505;
const GATEWAY_PORT: u16 = 2303;
const HOST_PROBE: [u8; 6] = [0x00, 0x80, 0x80, 0x08, 0xff, 0x00];
const GATEWAY_PROBE: [u8; 6] = [0x20, 0x90, 0x80, 0x08, 0xff, 0x00];

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Advertisement {
    pub role: &'static str,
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

/// Reply layout: 9-byte prefix, NUL-terminated alphanumeric hostname.
pub(crate) fn parse_reply(
    role: &'static str,
    from: SocketAddr,
    bytes: &[u8],
) -> Option<Advertisement> {
    if bytes.len() < 10 || bytes.len() > 256 {
        return None;
    }
    let rest = bytes.get(9..)?;
    let end = rest.iter().position(|b| *b == 0)?;
    let name = std::str::from_utf8(&rest[..end]).ok()?;
    if !printable_name(name) {
        return None;
    }
    Some(Advertisement {
        role,
        peer: from.ip().to_string(),
        name: name.into(),
    })
}

fn collect_role(
    scope: &mut Scope<'_>,
    role: &'static str,
    port: u16,
    probe: &[u8],
    seen: &mut BTreeSet<String>,
    rows: &mut Vec<String>,
) -> Result<(), String> {
    let destination = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), port);
    let replies = native_broadcast_scope::collect_ipv4(scope, destination, probe)?;
    for (from, bytes) in replies {
        if let Some(ad) = parse_reply(role, from, &bytes) {
            let key = format!("{}:{}:{}", ad.role, ad.peer, ad.name);
            if seen.insert(key) {
                rows.push(format!("{} {} name={}", ad.role, ad.peer, ad.name));
            }
        }
        if rows.len() >= MAX_REPLIES {
            break;
        }
    }
    Ok(())
}

pub fn discover(scope: &mut Scope<'_>) -> Vec<ResultRow> {
    if !(scope.active)() {
        return Vec::new();
    }
    let mut seen = BTreeSet::new();
    let mut rows = Vec::new();
    for (role, port, probe) in [
        ("host", HOST_PORT, HOST_PROBE.as_slice()),
        ("gateway", GATEWAY_PORT, GATEWAY_PROBE.as_slice()),
    ] {
        match collect_role(scope, role, port, probe, &mut seen, &mut rows) {
            Ok(()) => {}
            Err(reason) if reason == "cancelled" => return Vec::new(),
            Err(reason) => return vec![native_broadcast_scope::unassessed(ID, TITLE, &reason)],
        }
        if rows.len() >= MAX_REPLIES {
            break;
        }
    }
    if rows.is_empty() {
        vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No validated PC-Duo host/gateway advertisements within the discovery window",
        )]
    } else {
        vec![native_broadcast_scope::observed(
            ID,
            TITLE,
            &format!(
                "{} PC-Duo advertisement(s); no remote-control session was opened",
                rows.len()
            ),
            vec![("advertisements".into(), rows)],
        )]
    }
}

#[cfg(test)]
#[path = "native_broadcast_pcduo_tests.rs"]
mod tests;
