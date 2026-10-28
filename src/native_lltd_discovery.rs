// SPDX-License-Identifier: AGPL-3.0-only
//! Microsoft LLTD (ethertype 0x88D9) discovery helpers.
//!
//! Live discovery requires raw Ethernet send/capture and cannot be expressed
//! through the UDP `collect_ipv4` helpers. `discover` therefore reports an
//! honest `not_assessed` outcome. Hello-frame parsing is fixture-backed offline.
#![allow(dead_code)] // Fixture-backed offline parsers; live path pending privileges/L2.
use crate::{native_broadcast_scope::Scope, protocol_checks::ResultRow};
use std::net::Ipv4Addr;

const ID: &str = "native-lltd-discovery";
const TITLE: &str = "LLTD discovery";
const ETHERTYPE: u16 = 0x88d9;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HelloAdvertisement {
    pub mac_src: String,
    pub ipv4: Option<String>,
    pub hostname: Option<String>,
}

fn mac_string(bytes: &[u8]) -> Option<String> {
    if bytes.len() != 6 {
        return None;
    }
    Some(format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    ))
}

fn utf16le_hostname(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 2 || !bytes.len().is_multiple_of(2) || bytes.len() > 256 {
        return None;
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let text = String::from_utf16(&units).ok()?;
    let text = text.trim_end_matches('\0').to_string();
    if text.is_empty() || text.len() > 64 || text.chars().any(|ch| ch.is_control() && ch != ' ') {
        return None;
    }
    Some(text)
}

/// Parse an Ethernet LLTD Hello frame (Quick Discovery response).
///
/// Layout: Ethernet(14) + demux(4) + base(14) + generation(2) + mapper(12) + TLVs.
pub(crate) fn parse_hello_frame(frame: &[u8]) -> Option<HelloAdvertisement> {
    if frame.len() < 46 || frame.len() > 1500 {
        return None;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype != ETHERTYPE {
        return None;
    }
    let mac_src = mac_string(&frame[6..12])?;
    // TLV list starts after ethernet(14)+demux(4)+base(14)+generation(2)+current(6)+apparent(6)=46
    let mut at = 46;
    let mut ipv4 = None;
    let mut hostname = None;
    while at + 2 <= frame.len() {
        let t = frame[at];
        let l = frame[at + 1] as usize;
        at += 2;
        if t == 0 {
            break;
        }
        let value = frame.get(at..at + l)?;
        at += l;
        match t {
            0x07 if l >= 4 => {
                ipv4 = Some(Ipv4Addr::new(value[0], value[1], value[2], value[3]).to_string());
            }
            0x0f => {
                hostname = utf16le_hostname(value);
            }
            _ => {}
        }
        if ipv4.is_some() && hostname.is_some() {
            break;
        }
    }
    Some(HelloAdvertisement {
        mac_src,
        ipv4,
        hostname,
    })
}

/// Build a minimal Discover request frame for fixture/round-trip tests (not sent on-wire).
pub(crate) fn discover_request_frame(mac_src: [u8; 6]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(60);
    frame.extend([0xff; 6]); // dst broadcast
    frame.extend(mac_src);
    frame.extend(ETHERTYPE.to_be_bytes());
    frame.extend([1, 1, 0, 0]); // version, Quick Discovery, reserved, Discover
    frame.extend([0xff; 6]); // base dst
    frame.extend(mac_src); // base src
    frame.extend([0x00, 0x01]); // seq
    frame.extend([0x00, 0x01]); // generation
    frame.extend(0u16.to_be_bytes()); // station count
    frame.extend([0u8; 24]); // station list (4*6)
    frame
}

pub fn discover(scope: &mut Scope<'_>) -> Vec<ResultRow> {
    if !(scope.active)() {
        return Vec::new();
    }
    if let Err(reason) = crate::native_broadcast_scope::require_interface(scope.interface) {
        return vec![crate::native_broadcast_scope::unassessed(
            ID, TITLE, &reason,
        )];
    }
    vec![crate::native_broadcast_scope::unassessed(
        ID,
        TITLE,
        "LLTD Quick Discovery uses Ethernet ethertype 0x88D9 and cannot be expressed through the UDP broadcast helpers; offline Hello-frame fixtures are validated in unit tests only",
    )]
}

#[cfg(test)]
#[path = "native_lltd_discovery_tests.rs"]
mod tests;
