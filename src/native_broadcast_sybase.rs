// SPDX-License-Identifier: AGPL-3.0-only
//! Local Sybase ASA CONNECTION_BROADCAST discovery; advertisements only.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

const ID: &str = "native-broadcast-sybase-asa-discover";
const TITLE: &str = "Sybase ASA discovery broadcast";
const PORT: u16 = 2638;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SybaseAdvertisement {
    pub name: String,
    pub port: Option<u16>,
}

fn request() -> Vec<u8> {
    // Historical ASA connection broadcast request used by local discovery scripts.
    let mut bytes = vec![1, 0, 0, 0];
    bytes.extend(b"CONNECTION_BROADCAST");
    bytes.push(0);
    bytes.extend([0u8; 8]);
    bytes
}

pub(crate) fn parse_reply(bytes: &[u8]) -> Result<SybaseAdvertisement, &'static str> {
    if bytes.len() < 8 || bytes.len() > 1024 {
        return Err("Sybase ASA reply length is outside the supported bound");
    }
    // Replies are typically NUL-separated name/connection fields or CONNECTION_ name.
    let text = std::str::from_utf8(bytes).map_err(|_| "Sybase ASA reply is not UTF-8")?;
    if text.chars().any(|c| c.is_control() && c != '\0') {
        return Err("Sybase ASA reply contains unexpected control bytes");
    }
    let parts: Vec<&str> = text
        .split('\0')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect();
    if parts.is_empty() {
        return Err("Sybase ASA reply lacks an engine name");
    }
    let name = parts[0].to_owned();
    if name.len() > 128 || !name.is_ascii() {
        return Err("Sybase ASA engine name is malformed");
    }
    // Prefer an explicit CONNECTION_ENGINE=name style when present.
    let name = parts
        .iter()
        .find_map(|part| {
            part.strip_prefix("CONNECTION_")
                .or_else(|| part.strip_prefix("ENG="))
                .or_else(|| part.strip_prefix("EngineName="))
                .map(str::to_owned)
        })
        .filter(|value| !value.is_empty() && value.len() <= 128)
        .unwrap_or(name);
    let port = parts.iter().find_map(|part| {
        part.strip_prefix("PORT=")
            .or_else(|| part.strip_prefix("TcpPort="))
            .and_then(|value| value.parse::<u16>().ok())
            .filter(|port| *port != 0)
    });
    Ok(SybaseAdvertisement { name, port })
}

pub(crate) fn rows_from_peers(peers: &[(SocketAddr, SybaseAdvertisement)]) -> Vec<ResultRow> {
    if peers.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No matching Sybase ASA advertisements within the bounded window",
        )];
    }
    let summaries: Vec<String> = peers
        .iter()
        .take(MAX_REPLIES)
        .map(|(from, adv)| {
            format!(
                "{} engine={} port={}",
                from.ip(),
                adv.name,
                adv.port
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "not advertised".into())
            )
        })
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} Sybase ASA CONNECTION_BROADCAST advertisement(s) via one bounded local broadcast; engine names and ports are advertisements only and were not followed as scan targets; no SQL login or schema query was attempted",
            summaries.len()
        ),
        vec![("sybase_asa_advertisements".into(), summaries)],
    )]
}

pub fn discover(scope: &mut Scope<'_>) -> Vec<ResultRow> {
    let destination = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), PORT);
    match native_broadcast_scope::collect_ipv4(scope, destination, &request()) {
        Err(reason) => vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            &format!("Sybase ASA discovery probe was not sent: {reason}"),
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
                let key = (from.ip(), adv.name.clone());
                if !seen.insert(key) {
                    continue;
                }
                peers.push((from, adv));
            }
            rows_from_peers(&peers)
        }
    }
}

#[cfg(test)]
#[path = "native_broadcast_sybase_tests.rs"]
mod tests;
