// SPDX-License-Identifier: AGPL-3.0-only
//! WS-Discovery Probe multicast (239.255.255.250:3702).
//!
//! Endpoint identities and XAddrs are discarded; only type counts and peer addresses
//! are retained. Unicast SOAP probing remains in `native_wsdd`.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

const ID: &str = "native-broadcast-wsdd-discover";
const TITLE: &str = "WS-Discovery broadcast";
const PORT: u16 = 3702;
const MULTICAST: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
const SOAP: &str = "http://www.w3.org/2003/05/soap-envelope";
const DISCOVERY: &str = "http://schemas.xmlsoap.org/ws/2005/04/discovery";
const ADDRESSING: &str = "http://schemas.xmlsoap.org/ws/2004/08/addressing";
const TO: &str = "urn:schemas-xmlsoap-org:ws:2005:04:discovery";

pub(crate) fn probe(message_id: &str) -> Vec<u8> {
    format!(
        "<s:Envelope xmlns:s=\"{SOAP}\" xmlns:a=\"{ADDRESSING}\" xmlns:d=\"{DISCOVERY}\">\
         <s:Header>\
         <a:To>{TO}</a:To>\
         <a:Action>{DISCOVERY}/Probe</a:Action>\
         <a:MessageID>{message_id}</a:MessageID>\
         </s:Header>\
         <s:Body><d:Probe><d:Types xmlns:p=\"http://schemas.xmlsoap.org/ws/2006/02/devprof\">p:Device</d:Types></d:Probe></s:Body>\
         </s:Envelope>"
    )
    .into_bytes()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Advertisement {
    pub peer: String,
    pub relates_ok: bool,
    pub type_count: usize,
    pub xaddrs_discarded: usize,
}

fn extract(tag: &str, xml: &str) -> Option<String> {
    let open = format!("<{tag}");
    let start = xml.find(&open)?;
    let after = xml.get(start..)?;
    let value_start = after.find('>')? + 1 + start;
    let close = format!("</{tag}>");
    let end = xml[value_start..].find(&close)? + value_start;
    let value = xml.get(value_start..end)?.trim();
    if value.is_empty() || value.len() > 512 {
        return None;
    }
    Some(value.into())
}

fn count_local_names(types: &str) -> usize {
    types
        .split_whitespace()
        .filter(|t| !t.is_empty() && t.len() <= 128)
        .take(32)
        .count()
}

/// Lightweight ProbeMatches advertisement parser for multicast replies.
pub(crate) fn parse_reply(
    message_id: &str,
    from: SocketAddr,
    bytes: &[u8],
) -> Option<Advertisement> {
    if bytes.len() > native_broadcast_scope::MAX_DATAGRAM {
        return None;
    }
    let xml = std::str::from_utf8(bytes).ok()?;
    if !(xml.contains("ProbeMatches") && xml.contains(DISCOVERY) && xml.contains(SOAP)) {
        return None;
    }
    let relates = extract("a:RelatesTo", xml).or_else(|| extract("RelatesTo", xml))?;
    if relates != message_id {
        return None;
    }
    let types = extract("d:Types", xml)
        .or_else(|| extract("Types", xml))
        .unwrap_or_default();
    let xaddrs = extract("d:XAddrs", xml)
        .or_else(|| extract("XAddrs", xml))
        .unwrap_or_default();
    let xaddrs_discarded = xaddrs.split_whitespace().filter(|u| !u.is_empty()).count();
    Some(Advertisement {
        peer: from.ip().to_string(),
        relates_ok: true,
        type_count: count_local_names(&types),
        xaddrs_discarded,
    })
}

pub fn discover(scope: &mut Scope<'_>) -> Vec<ResultRow> {
    if !(scope.active)() {
        return Vec::new();
    }
    let message_id = "urn:uuid:c0m0-0000-4000-8000-00000000wsdd";
    let packet = probe(message_id);
    let destination = SocketAddr::new(IpAddr::V4(MULTICAST), PORT);
    match native_broadcast_scope::collect_ipv4(scope, destination, &packet) {
        Ok(replies) => {
            let mut seen = BTreeSet::new();
            let mut rows = Vec::new();
            for (from, bytes) in replies {
                if let Some(ad) = parse_reply(message_id, from, &bytes)
                    && seen.insert(ad.peer.clone())
                {
                    rows.push(format!(
                        "{} types={} xaddrs_discarded={}",
                        ad.peer, ad.type_count, ad.xaddrs_discarded
                    ));
                }
                if rows.len() >= MAX_REPLIES {
                    break;
                }
            }
            if rows.is_empty() {
                vec![native_broadcast_scope::unassessed(
                    ID,
                    TITLE,
                    "No validated WS-Discovery ProbeMatches within the discovery window",
                )]
            } else {
                vec![native_broadcast_scope::observed(
                    ID,
                    TITLE,
                    &format!(
                        "{} WS-Discovery advertisement(s); endpoint identities and XAddrs were discarded",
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
#[path = "native_broadcast_wsdd_tests.rs"]
mod tests;
