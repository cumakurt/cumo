// SPDX-License-Identifier: AGPL-3.0-only
//! PPPoE Discovery (PADI/PADO) advertisement parsing.
//!
//! PPPoE Discovery uses EtherType 0x8863 frames, not UDP. Discovery stays
//! honestly `not_assessed`; fixtures validate PADO tag shapes.
#![allow(dead_code)] // Fixture-backed offline parsers; live path pending privileges/L2.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};

const ID: &str = "native-broadcast-pppoe-discover";
const TITLE: &str = "PPPoE discovery";
const PENDING_REASON: &str =
    "PPPoE Discovery uses EtherType 0x8863 PADI/PADO frames outside the UDP collect_ipv4 path";

const PPPOE_VERSION_TYPE: u8 = 0x11;
const CODE_PADO: u8 = 0x07;
const TAG_SERVICE_NAME: u16 = 0x0101;
const TAG_AC_NAME: u16 = 0x0102;
const TAG_END: u16 = 0x0000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PppoeAdvertisement {
    pub session_id: u16,
    pub service_name: Option<String>,
    pub ac_name: Option<String>,
}

pub(crate) fn parse_pado(bytes: &[u8]) -> Result<PppoeAdvertisement, &'static str> {
    if bytes.len() < 6 || bytes.len() > 1500 {
        return Err("PPPoE PADO length is outside the supported bound");
    }
    if bytes[0] != PPPOE_VERSION_TYPE {
        return Err("PPPoE version/type is not 1/1");
    }
    if bytes[1] != CODE_PADO {
        return Err("PPPoE code is not PADO");
    }
    let session_id = u16::from_be_bytes([bytes[2], bytes[3]]);
    let payload_length = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
    if 6 + payload_length != bytes.len() {
        return Err("PPPoE length field does not match the packet");
    }
    let mut offset = 6;
    let mut service_name = None;
    let mut ac_name = None;
    let mut count = 0;
    let mut ended = false;
    while offset + 4 <= bytes.len() {
        count += 1;
        if count > 32 {
            return Err("PPPoE tag count exceeds the bound");
        }
        let tag = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
        let length = u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]]) as usize;
        offset += 4;
        let end = offset
            .checked_add(length)
            .filter(|end| *end <= bytes.len())
            .ok_or("PPPoE tag overruns the datagram")?;
        let value = &bytes[offset..end];
        offset = end;
        match tag {
            TAG_END => {
                ended = true;
                break;
            }
            TAG_SERVICE_NAME if service_name.is_none() => {
                if length > 256 {
                    return Err("PPPoE Service-Name exceeds the bound");
                }
                if !value.is_ascii() || value.iter().any(|b| b.is_ascii_control()) {
                    return Err("PPPoE Service-Name is not printable ASCII");
                }
                service_name = Some(
                    std::str::from_utf8(value)
                        .map_err(|_| "PPPoE Service-Name is not UTF-8")?
                        .to_owned(),
                );
            }
            TAG_AC_NAME if ac_name.is_none() => {
                if value.is_empty() || value.len() > 256 {
                    return Err("PPPoE AC-Name length is unsupported");
                }
                if !value.is_ascii() || value.iter().any(|b| b.is_ascii_control()) {
                    return Err("PPPoE AC-Name is not printable ASCII");
                }
                ac_name = Some(
                    std::str::from_utf8(value)
                        .map_err(|_| "PPPoE AC-Name is not UTF-8")?
                        .to_owned(),
                );
            }
            _ => {}
        }
    }
    if !ended && offset != bytes.len() {
        return Err("PPPoE PADO has trailing bytes without End-Of-List");
    }
    if service_name.is_none() && ac_name.is_none() {
        return Err("PPPoE PADO lacks Service-Name and AC-Name advertisements");
    }
    Ok(PppoeAdvertisement {
        session_id,
        service_name,
        ac_name,
    })
}

pub(crate) fn rows_from_advertisements(peers: &[(String, PppoeAdvertisement)]) -> Vec<ResultRow> {
    if peers.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No PPPoE PADO advertisements were supplied",
        )];
    }
    let summaries: Vec<String> = peers
        .iter()
        .take(MAX_REPLIES)
        .map(|(peer, adv)| {
            format!(
                "{peer} session_id={} service={} ac={}",
                adv.session_id,
                adv.service_name.as_deref().unwrap_or("not advertised"),
                adv.ac_name.as_deref().unwrap_or("not advertised")
            )
        })
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} PPPoE PADO advertisement(s) from fixture or link-layer capture; AC and service names are advertisements only and were not followed as scan targets; no PADR/PADS session establishment was attempted",
            summaries.len()
        ),
        vec![("pppoe_pado_advertisements".into(), summaries)],
    )]
}

pub fn discover(_scope: &mut Scope<'_>) -> Vec<ResultRow> {
    vec![native_broadcast_scope::unassessed(
        ID,
        TITLE,
        PENDING_REASON,
    )]
}

#[cfg(test)]
#[path = "native_broadcast_pppoe_tests.rs"]
mod tests;
