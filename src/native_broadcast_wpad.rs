// SPDX-License-Identifier: AGPL-3.0-only
//! WPAD DHCP option-252 discovery via limited broadcast DHCPDISCOVER.
//!
//! Option 252 URLs are reported as advertisements only. The WPAD file is never
//! fetched and no DNS third-party lookup is performed.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

const ID: &str = "native-broadcast-wpad-discover";
const TITLE: &str = "WPAD discovery broadcast";
const PORT: u16 = 67;
const MAGIC: [u8; 4] = [99, 130, 83, 99];
const OPT_MESSAGE_TYPE: u8 = 53;
const OPT_PARAM_LIST: u8 = 55;
const OPT_WPAD: u8 = 252;
const OPT_END: u8 = 255;
const DHCPDISCOVER: u8 = 1;
const DHCPOFFER: u8 = 2;

pub(crate) fn probe(xid: u32) -> Vec<u8> {
    let mut packet = vec![0u8; 240];
    packet[0] = 1; // BOOTREQUEST
    packet[1] = 1; // ethernet
    packet[2] = 6; // hlen
    packet[4..8].copy_from_slice(&xid.to_be_bytes());
    packet[10] = 0x80; // broadcast flag
    // documentation MAC
    packet[28..34].copy_from_slice(&[0x02, 0x00, 0x00, 0xc0, 0x00, 0x02]);
    packet[236..240].copy_from_slice(&MAGIC);
    packet.extend([OPT_MESSAGE_TYPE, 1, DHCPDISCOVER]);
    packet.extend([OPT_PARAM_LIST, 1, OPT_WPAD]);
    packet.push(OPT_END);
    packet
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Advertisement {
    pub peer: String,
    pub wpad_url: String,
}

fn options(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.len() < 241 || bytes[236..240] != MAGIC {
        return None;
    }
    Some(&bytes[240..])
}

fn find_option(opts: &[u8], code: u8) -> Option<&[u8]> {
    let mut at = 0;
    while at < opts.len() {
        match opts[at] {
            OPT_END => return None,
            0 => at += 1,
            c => {
                let len = *opts.get(at + 1)? as usize;
                let start = at + 2;
                let end = start + len;
                if end > opts.len() {
                    return None;
                }
                if c == code {
                    return Some(&opts[start..end]);
                }
                at = end;
            }
        }
    }
    None
}

/// Parse a DHCPOFFER/ACK carrying option 252. URL bytes are not fetched.
pub(crate) fn parse_reply(xid: u32, from: SocketAddr, bytes: &[u8]) -> Option<Advertisement> {
    if bytes.len() > native_broadcast_scope::MAX_DATAGRAM || bytes.len() < 241 {
        return None;
    }
    if bytes[0] != 2 {
        return None;
    }
    if bytes[4..8] != xid.to_be_bytes() {
        return None;
    }
    let opts = options(bytes)?;
    let message = find_option(opts, OPT_MESSAGE_TYPE)?;
    if message != [DHCPOFFER] && message != [5] {
        // 5 = DHCPACK
        return None;
    }
    let wpad = find_option(opts, OPT_WPAD)?;
    if wpad.is_empty() || wpad.len() > 256 {
        return None;
    }
    let url = std::str::from_utf8(wpad).ok()?.trim_matches(char::from(0));
    if url.is_empty() || url.len() > 256 || !url.is_ascii() || url.chars().any(|ch| ch.is_control())
    {
        return None;
    }
    // Accept only URL-shaped advertisements; never dereference them.
    if !(url.starts_with("http://") || url.starts_with("https://") || url.starts_with('/')) {
        return None;
    }
    Some(Advertisement {
        peer: from.ip().to_string(),
        wpad_url: url.into(),
    })
}

pub fn discover(scope: &mut Scope<'_>) -> Vec<ResultRow> {
    if !(scope.active)() {
        return Vec::new();
    }
    let xid = 0xc0_00_02_52;
    let packet = probe(xid);
    let destination = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), PORT);
    match native_broadcast_scope::collect_ipv4(scope, destination, &packet) {
        Ok(replies) => {
            let mut seen = BTreeSet::new();
            let mut rows = Vec::new();
            for (from, bytes) in replies {
                if let Some(ad) = parse_reply(xid, from, &bytes)
                    && seen.insert(ad.wpad_url.clone())
                {
                    rows.push(format!("{} option252={}", ad.peer, ad.wpad_url));
                }
                if rows.len() >= MAX_REPLIES {
                    break;
                }
            }
            if rows.is_empty() {
                vec![native_broadcast_scope::unassessed(
                    ID,
                    TITLE,
                    "No validated WPAD DHCP option-252 advertisements within the discovery window; DNS WPAD lookup was not attempted",
                )]
            } else {
                vec![native_broadcast_scope::observed(
                    ID,
                    TITLE,
                    &format!(
                        "{} WPAD option-252 advertisement(s); PAC files were not retrieved and DNS was not queried",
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
#[path = "native_broadcast_wpad_tests.rs"]
mod tests;
