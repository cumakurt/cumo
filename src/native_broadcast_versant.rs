// SPDX-License-Identifier: AGPL-3.0-only
//! Versant object-database locate via SLP Service Request multicast (239.255.255.253:427).
//!
//! Advertised service URLs are retained without connecting to returned hosts or OBE ports.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

const ID: &str = "native-broadcast-versant-locate";
const TITLE: &str = "Versant locate broadcast";
const PORT: u16 = 427;
const MULTICAST: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 253);
const SERVICE_TYPE: &str = "service:odbms.versant:vod";
const SCOPE_LIST: &str = "default";
const FLAG_BROADCAST: u16 = 0x2000;

fn put_u24(out: &mut Vec<u8>, value: u32) {
    out.extend([
        ((value >> 16) & 0xff) as u8,
        ((value >> 8) & 0xff) as u8,
        (value & 0xff) as u8,
    ]);
}

fn put_str(out: &mut Vec<u8>, value: &str) {
    out.extend((value.len() as u16).to_be_bytes());
    out.extend(value.as_bytes());
}

pub(crate) fn probe(xid: u16) -> Vec<u8> {
    // SLP v2 Service Request (function=1), flags=broadcast/multicast.
    let lang = "en";
    let base = 24 + lang.len() + SERVICE_TYPE.len() + SCOPE_LIST.len();
    let mut packet = Vec::with_capacity(base);
    packet.push(2); // version
    packet.push(1); // SERVICE_REQUEST
    put_u24(&mut packet, base as u32);
    packet.extend(FLAG_BROADCAST.to_be_bytes());
    put_u24(&mut packet, 0); // next extension
    packet.extend(xid.to_be_bytes());
    put_str(&mut packet, lang);
    packet.extend(0u16.to_be_bytes()); // prev-resp-list length
    put_str(&mut packet, SERVICE_TYPE);
    put_str(&mut packet, SCOPE_LIST);
    packet.extend(0u16.to_be_bytes()); // predicate
    packet.extend(0u16.to_be_bytes()); // SPI
    debug_assert_eq!(packet.len(), base);
    packet
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Advertisement {
    pub peer: String,
    pub url: String,
}

fn take_u16(bytes: &[u8], at: &mut usize) -> Option<u16> {
    let value = u16::from_be_bytes(bytes.get(*at..*at + 2)?.try_into().ok()?);
    *at += 2;
    Some(value)
}

fn take_u24(bytes: &[u8], at: &mut usize) -> Option<u32> {
    let slice = bytes.get(*at..*at + 3)?;
    *at += 3;
    Some(u32::from(slice[0]) << 16 | u32::from(slice[1]) << 8 | u32::from(slice[2]))
}

fn take_str<'a>(bytes: &'a [u8], at: &mut usize) -> Option<&'a str> {
    let len = take_u16(bytes, at)? as usize;
    if len > 512 {
        return None;
    }
    let value = bytes.get(*at..*at + len)?;
    *at += len;
    std::str::from_utf8(value).ok()
}

/// Parse an SLP v2 Service Reply carrying a Versant VOD URL.
pub(crate) fn parse_reply(xid: u16, from: SocketAddr, bytes: &[u8]) -> Option<Advertisement> {
    if bytes.len() < 14 || bytes.len() > native_broadcast_scope::MAX_DATAGRAM {
        return None;
    }
    if bytes[0] != 2 || bytes[1] != 2 {
        return None;
    }
    let mut at = 2;
    let len = take_u24(bytes, &mut at)? as usize;
    if len != bytes.len() {
        return None;
    }
    let _flags = take_u16(bytes, &mut at)?;
    let _next = take_u24(bytes, &mut at)?;
    let reply_xid = take_u16(bytes, &mut at)?;
    if reply_xid != xid {
        return None;
    }
    let _lang = take_str(bytes, &mut at)?;
    let error = take_u16(bytes, &mut at)?;
    if error != 0 {
        return None;
    }
    let url_count = take_u16(bytes, &mut at)?;
    if url_count == 0 || url_count > 8 {
        return None;
    }
    // URL entry: reserved(1) + lifetime(2) + url(string) + auth count(1)
    let _reserved = *bytes.get(at)?;
    at += 1;
    let _lifetime = take_u16(bytes, &mut at)?;
    let url = take_str(bytes, &mut at)?;
    if !url.starts_with("service:odbms.versant:vod://") && !url.starts_with("vod://") {
        // Accept either full service URL or shortened form from some responders.
        if !url.contains(":5019") && !url.contains("versant") {
            return None;
        }
    }
    if url.len() > 256
        || url
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '<' | '>' | '"'))
    {
        return None;
    }
    let display = url
        .strip_prefix("service:odbms.versant:vod://")
        .unwrap_or(url)
        .to_string();
    Some(Advertisement {
        peer: from.ip().to_string(),
        url: display,
    })
}

pub fn discover(scope: &mut Scope<'_>) -> Vec<ResultRow> {
    if !(scope.active)() {
        return Vec::new();
    }
    let xid = 0x5653; // 'VS'
    let packet = probe(xid);
    let destination = SocketAddr::new(IpAddr::V4(MULTICAST), PORT);
    match native_broadcast_scope::collect_ipv4(scope, destination, &packet) {
        Ok(replies) => {
            let mut seen = BTreeSet::new();
            let mut rows = Vec::new();
            for (from, bytes) in replies {
                if let Some(ad) = parse_reply(xid, from, &bytes)
                    && seen.insert(ad.url.clone())
                {
                    rows.push(format!("{} url={}", ad.peer, ad.url));
                }
                if rows.len() >= MAX_REPLIES {
                    break;
                }
            }
            if rows.is_empty() {
                vec![native_broadcast_scope::unassessed(
                    ID,
                    TITLE,
                    "No validated Versant SLP advertisements within the discovery window",
                )]
            } else {
                vec![native_broadcast_scope::observed(
                    ID,
                    TITLE,
                    &format!(
                        "{} Versant locate advertisement(s); returned hosts/OBE ports were not contacted",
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
#[path = "native_broadcast_versant_tests.rs"]
mod tests;
