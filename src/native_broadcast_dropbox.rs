// SPDX-License-Identifier: AGPL-3.0-only
//! Local Dropbox LAN sync discovery broadcast; peer JSON advertisements only.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

const ID: &str = "native-broadcast-dropbox-listener";
const TITLE: &str = "Dropbox LAN sync listener discovery";
const PORT: u16 = 17500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DropboxPeer {
    pub host_int: u64,
    pub displayname: Option<String>,
    pub version: String,
    pub port: u16,
}

fn request() -> Vec<u8> {
    // Minimal discovery announcement; namespaces stay empty (no share sync).
    br#"{"host_int":1,"version":[2,0],"port":17500,"namespaces":[]}"#.to_vec()
}

fn json_string_field<'a>(body: &'a str, key: &str) -> Option<&'a str> {
    let pattern = format!("\"{key}\":\"");
    let start = body.find(&pattern)? + pattern.len();
    let rest = &body[start..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn json_number_field(body: &str, key: &str) -> Option<u64> {
    let pattern = format!("\"{key}\":");
    let start = body.find(&pattern)? + pattern.len();
    let rest = body[start..].trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse().ok()
}

pub(crate) fn parse_peer(bytes: &[u8]) -> Result<DropboxPeer, &'static str> {
    if bytes.len() < 16 || bytes.len() > 2048 {
        return Err("Dropbox LAN sync datagram length is outside the supported bound");
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "Dropbox LAN sync datagram is not UTF-8")?;
    if text.chars().any(char::is_control) {
        return Err("Dropbox LAN sync datagram contains control characters");
    }
    if !text.contains("\"host_int\"") || !text.contains("\"version\"") {
        return Err("Dropbox LAN sync datagram lacks required discovery fields");
    }
    let host_int =
        json_number_field(text, "host_int").ok_or("Dropbox host_int field is missing")?;
    if host_int == 0 {
        return Err("Dropbox host_int must be non-zero");
    }
    let port = json_number_field(text, "port")
        .ok_or("Dropbox port field is missing")?
        .try_into()
        .map_err(|_| "Dropbox port field is out of range")?;
    if port == 0 {
        return Err("Dropbox port must be non-zero");
    }
    let version_start = text
        .find("\"version\":[")
        .ok_or("Dropbox version array is missing")?
        + "\"version\":[".len();
    let version_rest = &text[version_start..];
    let version_end = version_rest
        .find(']')
        .ok_or("Dropbox version array is truncated")?;
    let version = version_rest[..version_end].trim().to_owned();
    if version.is_empty()
        || version.len() > 32
        || !version
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b',' || b == b' ')
    {
        return Err("Dropbox version array is malformed");
    }
    let displayname = json_string_field(text, "displayname")
        .filter(|name| !name.is_empty() && name.len() <= 128)
        .map(str::to_owned);
    Ok(DropboxPeer {
        host_int,
        displayname,
        version,
        port,
    })
}

pub(crate) fn rows_from_peers(peers: &[(SocketAddr, DropboxPeer)]) -> Vec<ResultRow> {
    if peers.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No matching Dropbox LAN sync advertisements within the bounded window",
        )];
    }
    let summaries: Vec<String> = peers
        .iter()
        .take(MAX_REPLIES)
        .map(|(from, peer)| {
            format!(
                "{} host_int={} version=[{}] port={} displayname={}",
                from.ip(),
                peer.host_int,
                peer.version,
                peer.port,
                peer.displayname.as_deref().unwrap_or("not advertised")
            )
        })
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} Dropbox LAN sync discovery advertisement(s) via one bounded local broadcast; host identifiers and display names are advertisements only and were not followed as scan targets; no namespace sync, authentication or file transfer was attempted",
            summaries.len()
        ),
        vec![("dropbox_lan_sync_advertisements".into(), summaries)],
    )]
}

pub fn discover(scope: &mut Scope<'_>) -> Vec<ResultRow> {
    let destination = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), PORT);
    match native_broadcast_scope::collect_ipv4(scope, destination, &request()) {
        Err(reason) => vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            &format!("Dropbox LAN sync probe was not sent: {reason}"),
        )],
        Ok(replies) => {
            let mut peers = Vec::new();
            let mut seen = BTreeSet::new();
            for (from, bytes) in replies {
                if peers.len() >= MAX_REPLIES {
                    break;
                }
                let Ok(peer) = parse_peer(&bytes) else {
                    continue;
                };
                if !seen.insert(peer.host_int) {
                    continue;
                }
                peers.push((from, peer));
            }
            rows_from_peers(&peers)
        }
    }
}

#[cfg(test)]
#[path = "native_broadcast_dropbox_tests.rs"]
mod tests;
