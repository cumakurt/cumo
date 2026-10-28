// SPDX-License-Identifier: AGPL-3.0-only
//! Local Jenkins auto-discovery UDP broadcast; version/URL advertisements only.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

const ID: &str = "native-broadcast-jenkins-discover";
const TITLE: &str = "Jenkins discovery broadcast";
const PORT: u16 = 33848;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct JenkinsAdvertisement {
    pub version: String,
    pub url: Option<String>,
    pub server_id: Option<String>,
}

fn request() -> Vec<u8> {
    // Historical Jenkins/Hudson auto-discovery probe is an empty datagram;
    // some builds also accept a single newline. Send one newline for clarity.
    b"\n".to_vec()
}

pub(crate) fn parse_reply(bytes: &[u8]) -> Result<JenkinsAdvertisement, &'static str> {
    if bytes.is_empty() || bytes.len() > 1024 {
        return Err("Jenkins discovery reply length is outside the supported bound");
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "Jenkins discovery reply is not UTF-8")?;
    let text = text.trim();
    if text.is_empty() || text.chars().any(char::is_control) {
        return Err("Jenkins discovery reply is empty or contains control characters");
    }
    let parts: Vec<&str> = text.split('|').collect();
    if parts.is_empty() || parts[0].is_empty() || parts[0].len() > 128 {
        return Err("Jenkins discovery reply lacks a version field");
    }
    let version = parts[0].to_owned();
    if !version.is_ascii() {
        return Err("Jenkins version field is not ASCII");
    }
    let url = parts
        .get(1)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && s.len() <= 512 && s.is_ascii())
        .map(str::to_owned);
    let server_id = parts
        .get(2)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && s.len() <= 128 && s.is_ascii())
        .map(str::to_owned);
    Ok(JenkinsAdvertisement {
        version,
        url,
        server_id,
    })
}

pub(crate) fn rows_from_peers(peers: &[(SocketAddr, JenkinsAdvertisement)]) -> Vec<ResultRow> {
    if peers.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No matching Jenkins discovery advertisements within the bounded window",
        )];
    }
    let summaries: Vec<String> = peers
        .iter()
        .take(MAX_REPLIES)
        .map(|(from, adv)| {
            format!(
                "{} version={} url={} server_id={}",
                from.ip(),
                adv.version,
                adv.url.as_deref().unwrap_or("not advertised"),
                adv.server_id.as_deref().unwrap_or("not advertised")
            )
        })
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} Jenkins auto-discovery advertisement(s) via one bounded local broadcast; version and URL fields are advertisements only and were not followed as scan targets; no HTTP session, job trigger or agent connection was attempted",
            summaries.len()
        ),
        vec![("jenkins_discovery_advertisements".into(), summaries)],
    )]
}

pub fn discover(scope: &mut Scope<'_>) -> Vec<ResultRow> {
    let destination = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), PORT);
    match native_broadcast_scope::collect_ipv4(scope, destination, &request()) {
        Err(reason) => vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            &format!("Jenkins discovery probe was not sent: {reason}"),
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
                let key = (
                    from.ip(),
                    adv.server_id.clone().unwrap_or_default(),
                    adv.version.clone(),
                );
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
#[path = "native_broadcast_jenkins_tests.rs"]
mod tests;
