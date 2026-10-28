// SPDX-License-Identifier: AGPL-3.0-only
//! HID discoveryd LAN broadcast advertisements (UDP/4070).
//!
//! Probe and reply framing follow the public discoveryd ASCII layout. Returned
//! addresses and names are advertisements only and are never followed.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

const ID: &str = "native-broadcast-hid-discoveryd";
const TITLE: &str = "Apple HID discoveryd";
const PORT: u16 = 4070;
const PROBE: &[u8] = b"discover;013;";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Advertisement {
    pub peer: String,
    pub mac: String,
    pub name: String,
    pub ip: String,
    pub model: String,
    pub version: String,
}

fn printable(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.chars().all(|ch| ch.is_ascii_graphic() || ch == ' ')
}

/// Parse a discoveryd `discovered;...` reply. Length field must match the full packet.
pub(crate) fn parse_reply(from: SocketAddr, bytes: &[u8]) -> Option<Advertisement> {
    if bytes.len() > native_broadcast_scope::MAX_DATAGRAM {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    if !text.starts_with("discovered;") {
        return None;
    }
    let fields: Vec<&str> = text.split(';').collect();
    if fields.len() != 10 || fields[0] != "discovered" {
        return None;
    }
    let declared: usize = fields[1].parse().ok()?;
    if declared != text.len() {
        return None;
    }
    let mac = fields[2];
    let name = fields[3];
    let ip = fields[4];
    let model = fields[6];
    let version = fields[7];
    if !(printable(mac, 32)
        && printable(name, 64)
        && printable(ip, 64)
        && printable(model, 64)
        && printable(version, 64))
    {
        return None;
    }
    if ip.parse::<Ipv4Addr>().is_err() {
        return None;
    }
    Some(Advertisement {
        peer: from.ip().to_string(),
        mac: mac.into(),
        name: name.into(),
        ip: ip.into(),
        model: model.into(),
        version: version.into(),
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
                if let Some(ad) = parse_reply(from, &bytes) {
                    let key = format!("{}|{}|{}", ad.peer, ad.mac, ad.ip);
                    if seen.insert(key) {
                        rows.push(format!(
                            "{} mac={} name={} ip={} model={} version={}",
                            ad.peer, ad.mac, ad.name, ad.ip, ad.model, ad.version
                        ));
                    }
                }
                if rows.len() >= MAX_REPLIES {
                    break;
                }
            }
            if rows.is_empty() {
                vec![native_broadcast_scope::unassessed(
                    ID,
                    TITLE,
                    "No validated HID discoveryd advertisements within the discovery window",
                )]
            } else {
                vec![native_broadcast_scope::observed(
                    ID,
                    TITLE,
                    &format!(
                        "{} HID discoveryd advertisement(s) on UDP/{PORT}; locations were not followed",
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
#[path = "native_broadcast_hid_tests.rs"]
mod tests;
