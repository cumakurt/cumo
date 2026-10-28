// SPDX-License-Identifier: AGPL-3.0-only
//! ATA over Ethernet (AoE) config-query advertisement parsing.
//!
//! AoE uses Ethernet type 0x88A2 frames, not UDP. This module keeps an honest
//! `not_assessed` discovery outcome until a link-layer path exists, while still
//! validating the historical AoE config-query/response payload shape in fixtures.
use crate::{
    native_broadcast_scope::{self, Scope},
    protocol_checks::ResultRow,
};

const ID: &str = "native-broadcast-ataoe-discover";
const TITLE: &str = "ATA over Ethernet discovery broadcast";
const PENDING_REASON: &str = "ATA over Ethernet uses Ethernet type 0x88A2 config-query frames outside the UDP collect_ipv4 path";

/// Parsed AoE config-query advertisement (payload after the Ethernet header).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // Exercised by fixtures until a link-layer collect path exists.
pub(crate) struct AoeConfigAdvertisement {
    pub major: u16,
    pub minor: u8,
    pub tag: u32,
    pub buffer_count: u16,
    pub firmware: u16,
    pub sector_count: u8,
    pub config: String,
}

/// AoE header is 10 bytes; config query/response command is 0x01.
#[allow(dead_code)] // Exercised by fixtures until a link-layer collect path exists.
pub(crate) fn parse_config_response(
    payload: &[u8],
) -> Result<AoeConfigAdvertisement, &'static str> {
    if payload.len() < 24 || payload.len() > 1024 {
        return Err("AoE config response length is outside the supported bound");
    }
    let version_flags = payload[0];
    if version_flags >> 4 != 1 {
        return Err("AoE version is not 1");
    }
    // Response bit must be set for a config reply.
    if version_flags & 0x08 == 0 {
        return Err("AoE response flag is not set");
    }
    if payload[1] != 0 {
        return Err("AoE error code is non-zero");
    }
    let major = u16::from_be_bytes([payload[2], payload[3]]);
    let minor = payload[4];
    if payload[5] != 0x01 {
        return Err("AoE command is not Config");
    }
    let tag = u32::from_be_bytes([payload[6], payload[7], payload[8], payload[9]]);
    let buffer_count = u16::from_be_bytes([payload[10], payload[11]]);
    let firmware = u16::from_be_bytes([payload[12], payload[13]]);
    let sector_count = payload[14];
    let aflags = payload[15];
    if aflags & 0xf0 != 0 {
        return Err("AoE config aflags reserved bits are set");
    }
    let config_len = u16::from_be_bytes([payload[16], payload[17]]) as usize;
    if config_len > 1024 || 18 + config_len > payload.len() {
        return Err("AoE config string overruns the payload");
    }
    let raw = &payload[18..18 + config_len];
    if !raw.is_ascii() || raw.iter().any(|b| b.is_ascii_control()) {
        return Err("AoE config string is not printable ASCII");
    }
    let config = std::str::from_utf8(raw)
        .map_err(|_| "AoE config string is not UTF-8")?
        .to_owned();
    Ok(AoeConfigAdvertisement {
        major,
        minor,
        tag,
        buffer_count,
        firmware,
        sector_count,
        config,
    })
}

#[allow(dead_code)] // Exercised by fixtures until a link-layer collect path exists.
pub(crate) fn rows_from_advertisements(
    peers: &[(String, AoeConfigAdvertisement)],
) -> Vec<ResultRow> {
    if peers.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No AoE config advertisements were supplied",
        )];
    }
    let summaries: Vec<String> = peers
        .iter()
        .take(native_broadcast_scope::MAX_REPLIES)
        .map(|(peer, adv)| {
            format!(
                "{peer} major={} minor={} tag={} buffers={} firmware={} sectors={} config={}",
                adv.major,
                adv.minor,
                adv.tag,
                adv.buffer_count,
                adv.firmware,
                adv.sector_count,
                adv.config
            )
        })
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} AoE config-query advertisement(s) from fixture or link-layer capture; addresses and config strings are advertisements only and were not followed as scan targets; no ATA command, write or shelf mutation was attempted",
            summaries.len()
        ),
        vec![("aoe_config_advertisements".into(), summaries)],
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
#[path = "native_broadcast_ataoe_tests.rs"]
mod tests;
