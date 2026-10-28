// SPDX-License-Identifier: AGPL-3.0-only
//! SonicWall SetupTool-style UDP discovery (UDP/26214).
//!
//! Probe `ackfin ping\0`. Reply fields after a 12-byte prefix are advertisements.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

const ID: &str = "native-broadcast-sonicwall-discover";
const TITLE: &str = "SonicWall discovery broadcast";
const PORT: u16 = 26214;
const PROBE: &[u8] = b"ackfin ping\0";
const MIN_PAYLOAD: usize = 30;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Advertisement {
    pub peer: String,
    pub advertised_ip: String,
    pub netmask: String,
    pub serial_hex: String,
    pub rom: String,
    pub firmware: String,
}

fn version_pair(bytes: &[u8]) -> Option<String> {
    if bytes.len() != 2 {
        return None;
    }
    Some(format!("{}.{}", bytes[0], bytes[1]))
}

/// Parse SetupTool reply payload: 12-byte prefix, IPv4, netmask, 6-byte serial, ROM, firmware.
pub(crate) fn parse_reply(from: SocketAddr, bytes: &[u8]) -> Option<Advertisement> {
    if bytes.len() < MIN_PAYLOAD || bytes.len() > native_broadcast_scope::MAX_DATAGRAM {
        return None;
    }
    let ip = Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]);
    let mask = Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]);
    let serial = &bytes[20..26];
    let rom = version_pair(&bytes[26..28])?;
    let firmware = version_pair(&bytes[28..30])?;
    if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
        return None;
    }
    Some(Advertisement {
        peer: from.ip().to_string(),
        advertised_ip: ip.to_string(),
        netmask: mask.to_string(),
        serial_hex: serial.iter().map(|b| format!("{b:02X}")).collect(),
        rom,
        firmware,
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
                if let Some(ad) = parse_reply(from, &bytes)
                    && seen.insert(ad.serial_hex.clone())
                {
                    rows.push(format!(
                        "{} ip={} mask={} serial={} rom={} firmware={}",
                        ad.peer, ad.advertised_ip, ad.netmask, ad.serial_hex, ad.rom, ad.firmware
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
                    "No validated SonicWall advertisements within the discovery window",
                )]
            } else {
                vec![native_broadcast_scope::observed(
                    ID,
                    TITLE,
                    &format!(
                        "{} SonicWall advertisement(s) on UDP/{PORT}; no management session was opened",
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
#[path = "native_broadcast_sonicwall_tests.rs"]
mod tests;
