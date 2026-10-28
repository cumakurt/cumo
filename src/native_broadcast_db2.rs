// SPDX-License-Identifier: AGPL-3.0-only
//! Local IBM DB2 discovery broadcast (DB2GETADDR); advertisements only.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

const ID: &str = "native-broadcast-db2-discover";
const TITLE: &str = "DB2 discovery broadcast";
const PORT: u16 = 523;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Db2Advertisement {
    pub hostname: String,
    pub instance: String,
}

fn request() -> Vec<u8> {
    // Historical DB2 DAS discovery probe used by local scanners.
    let mut bytes = b"DB2GETADDR".to_vec();
    bytes.push(0);
    bytes.extend(b"SQL09010");
    bytes.push(0);
    bytes
}

pub(crate) fn parse_reply(bytes: &[u8]) -> Result<Db2Advertisement, &'static str> {
    if bytes.len() < 4 || bytes.len() > 512 {
        return Err("DB2 discovery reply length is outside the supported bound");
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "DB2 discovery reply is not UTF-8")?;
    if text.chars().any(|c| c.is_control() && c != '\0') {
        return Err("DB2 discovery reply contains unexpected control bytes");
    }
    let mut parts = text.split('\0').filter(|part| !part.is_empty());
    let hostname = parts
        .next()
        .ok_or("DB2 discovery reply lacks a hostname")?
        .to_owned();
    let instance = parts
        .next()
        .ok_or("DB2 discovery reply lacks an instance name")?
        .to_owned();
    if hostname.len() > 128
        || instance.len() > 128
        || !hostname.is_ascii()
        || !instance.is_ascii()
        || parts.next().is_some()
    {
        return Err("DB2 discovery reply fields are malformed");
    }
    Ok(Db2Advertisement { hostname, instance })
}

pub(crate) fn rows_from_peers(peers: &[(SocketAddr, Db2Advertisement)]) -> Vec<ResultRow> {
    if peers.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No matching DB2 discovery advertisements within the bounded window",
        )];
    }
    let summaries: Vec<String> = peers
        .iter()
        .take(MAX_REPLIES)
        .map(|(from, adv)| {
            format!(
                "{} hostname={} instance={}",
                from.ip(),
                adv.hostname,
                adv.instance
            )
        })
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} DB2 DAS discovery advertisement(s) via one bounded local broadcast; host and instance names are advertisements only and were not followed as scan targets; no DRDA/SQL session was attempted",
            summaries.len()
        ),
        vec![("db2_discovery_advertisements".into(), summaries)],
    )]
}

pub fn discover(scope: &mut Scope<'_>) -> Vec<ResultRow> {
    let destination = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), PORT);
    match native_broadcast_scope::collect_ipv4(scope, destination, &request()) {
        Err(reason) => vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            &format!("DB2 discovery probe was not sent: {reason}"),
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
                let key = (from.ip(), adv.hostname.clone(), adv.instance.clone());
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
#[path = "native_broadcast_db2_tests.rs"]
mod tests;
