// SPDX-License-Identifier: AGPL-3.0-only
//! PIM Hello advertisement parsing.
//!
//! PIM Hello uses IP protocol 103 to 224.0.0.13, not UDP. Discovery stays
//! honestly `not_assessed`; fixtures validate Hello option shapes.
#![allow(dead_code)] // Fixture-backed offline parsers; live path pending privileges/L2.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::net::Ipv4Addr;

const ID: &str = "native-broadcast-pim-discovery";
const TITLE: &str = "PIM discovery";
const PENDING_REASON: &str =
    "PIM Hello uses IP protocol 103 to 224.0.0.13 outside the UDP collect_ipv4 path";

const PIM_VERSION_TYPE_HELLO: u8 = 0x20; // version 2, type Hello (0)
const OPT_HOLDTIME: u16 = 1;
const OPT_DR_PRIORITY: u16 = 19;
const OPT_GENERATION_ID: u16 = 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PimHelloAdvertisement {
    pub holdtime: Option<u16>,
    pub dr_priority: Option<u32>,
    pub generation_id: Option<u32>,
}

pub(crate) fn parse_hello(bytes: &[u8]) -> Result<PimHelloAdvertisement, &'static str> {
    if bytes.len() < 4 || bytes.len() > 1500 {
        return Err("PIM Hello length is outside the supported bound");
    }
    if bytes[0] != PIM_VERSION_TYPE_HELLO {
        return Err("PIM version/type is not Hello v2");
    }
    // bytes[1] reserved; bytes[2..4] checksum — accepted without verification in fixtures.
    let mut offset = 4;
    let mut holdtime = None;
    let mut dr_priority = None;
    let mut generation_id = None;
    let mut count = 0;
    while offset + 4 <= bytes.len() {
        count += 1;
        if count > 32 {
            return Err("PIM Hello option count exceeds the bound");
        }
        let option = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
        let length = u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]]) as usize;
        offset += 4;
        let end = offset
            .checked_add(length)
            .filter(|end| *end <= bytes.len())
            .ok_or("PIM Hello option overruns the datagram")?;
        let value = &bytes[offset..end];
        offset = end;
        match (option, length) {
            (OPT_HOLDTIME, 2) if holdtime.is_none() => {
                holdtime = Some(u16::from_be_bytes([value[0], value[1]]));
            }
            (OPT_DR_PRIORITY, 4) if dr_priority.is_none() => {
                dr_priority = Some(u32::from_be_bytes([value[0], value[1], value[2], value[3]]));
            }
            (OPT_GENERATION_ID, 4) if generation_id.is_none() => {
                generation_id = Some(u32::from_be_bytes([value[0], value[1], value[2], value[3]]));
            }
            _ => {}
        }
    }
    if offset != bytes.len() {
        return Err("PIM Hello has trailing bytes");
    }
    if holdtime.is_none() && dr_priority.is_none() && generation_id.is_none() {
        return Err("PIM Hello lacks recognizable options");
    }
    Ok(PimHelloAdvertisement {
        holdtime,
        dr_priority,
        generation_id,
    })
}

pub(crate) fn rows_from_advertisements(
    peers: &[(Ipv4Addr, PimHelloAdvertisement)],
) -> Vec<ResultRow> {
    if peers.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No PIM Hello advertisements were supplied",
        )];
    }
    let summaries: Vec<String> = peers
        .iter()
        .take(MAX_REPLIES)
        .map(|(from, adv)| {
            format!(
                "{from} holdtime={} dr_priority={} generation_id={}",
                adv.holdtime
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "not advertised".into()),
                adv.dr_priority
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "not advertised".into()),
                adv.generation_id
                    .map(|v| format!("0x{v:08x}"))
                    .unwrap_or_else(|| "not advertised".into())
            )
        })
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} PIM Hello advertisement(s) from fixture or raw IP capture; addresses are advertisements only and were not followed as scan targets; no PIM Join/Prune or state change was attempted",
            summaries.len()
        ),
        vec![("pim_hello_advertisements".into(), summaries)],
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
#[path = "native_broadcast_pim_tests.rs"]
mod tests;
