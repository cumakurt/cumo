// SPDX-License-Identifier: AGPL-3.0-only
//! SSDP M-SEARCH multicast discovery (239.255.255.250:1900).
//!
//! LOCATION URI contents are discarded; only ST/SERVER/USN advertisements are kept.
//! Device-description HTTP follow-up is never performed (see `native_upnp` for unicast).
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

const ID: &str = "native-broadcast-upnp-info";
const TITLE: &str = "UPnP SSDP discovery broadcast";
const PORT: u16 = 1900;
const MULTICAST: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);

pub(crate) fn probe() -> Vec<u8> {
    format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: {MULTICAST}:{PORT}\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"
    )
    .into_bytes()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Advertisement {
    pub peer: String,
    pub st: String,
    pub server: String,
    pub usn: String,
    pub location_present: bool,
}

fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    for line in head.lines().skip(1) {
        let (key, value) = line.split_once(':')?;
        if key.eq_ignore_ascii_case(name) {
            let value = value.trim();
            if value.is_empty() || value.len() > 256 {
                return None;
            }
            if value
                .chars()
                .any(|ch| ch.is_control() && !matches!(ch, '\t'))
            {
                return None;
            }
            return Some(value);
        }
    }
    None
}

/// Parse an SSDP HTTP/1.x 200 reply; LOCATION contents are not retained.
pub(crate) fn parse_reply(from: SocketAddr, bytes: &[u8]) -> Option<Advertisement> {
    if bytes.len() > native_broadcast_scope::MAX_DATAGRAM {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let (head, _) = text.split_once("\r\n\r\n")?;
    let status = head.lines().next()?;
    if !(status.starts_with("HTTP/1.1 200 ") || status.starts_with("HTTP/1.0 200 ")) {
        return None;
    }
    let st = header_value(head, "ST")?.to_string();
    let server = header_value(head, "SERVER")
        .or_else(|| header_value(head, "Server"))
        .unwrap_or("")
        .to_string();
    let usn = header_value(head, "USN").unwrap_or("").to_string();
    if st.is_empty() {
        return None;
    }
    let location_present = header_value(head, "LOCATION")
        .or_else(|| header_value(head, "Location"))
        .is_some();
    Some(Advertisement {
        peer: from.ip().to_string(),
        st,
        server,
        usn,
        location_present,
    })
}

pub fn discover(scope: &mut Scope<'_>) -> Vec<ResultRow> {
    if !(scope.active)() {
        return Vec::new();
    }
    let destination = SocketAddr::new(IpAddr::V4(MULTICAST), PORT);
    let packet = probe();
    match native_broadcast_scope::collect_ipv4(scope, destination, &packet) {
        Ok(replies) => {
            let mut seen = BTreeSet::new();
            let mut rows = Vec::new();
            for (from, bytes) in replies {
                if let Some(ad) = parse_reply(from, &bytes) {
                    let key = format!("{}|{}|{}", ad.peer, ad.st, ad.usn);
                    if seen.insert(key) {
                        rows.push(format!(
                            "{} st={} server={} usn={} location_present={}",
                            ad.peer, ad.st, ad.server, ad.usn, ad.location_present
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
                    "No validated SSDP advertisements within the discovery window",
                )]
            } else {
                vec![native_broadcast_scope::observed(
                    ID,
                    TITLE,
                    &format!(
                        "{} SSDP advertisement(s); LOCATION URLs were discarded and not fetched",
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
#[path = "native_broadcast_upnp_tests.rs"]
mod tests;
