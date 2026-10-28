// SPDX-License-Identifier: AGPL-3.0-only
//! EIGRP Hello/TLV advertisement parsing.
//!
//! EIGRP uses IP protocol 88 to 224.0.0.10, not UDP. Discovery stays honestly
//! `not_assessed`; fixtures validate Hello TLV shapes.
#![allow(dead_code)] // Fixture-backed offline parsers; live path pending privileges/L2.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::net::Ipv4Addr;

const ID: &str = "native-broadcast-eigrp-discovery";
const TITLE: &str = "EIGRP discovery";
const PENDING_REASON: &str =
    "EIGRP Hello uses IP protocol 88 to 224.0.0.10 outside the UDP collect_ipv4 path";

const OPCODE_HELLO: u8 = 5;
const TLV_PARAMETERS: u16 = 0x0001;
const TLV_SOFTWARE: u16 = 0x0004;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EigrpHelloAdvertisement {
    pub as_number: u32,
    pub k_values: Option<[u8; 5]>,
    pub software: Option<String>,
}

pub(crate) fn parse_hello(bytes: &[u8]) -> Result<EigrpHelloAdvertisement, &'static str> {
    // Classic EIGRP header: version, opcode, checksum, flags, seq, ack, AS (20 bytes).
    if bytes.len() < 20 || bytes.len() > 1500 {
        return Err("EIGRP Hello length is outside the supported bound");
    }
    if bytes[0] != 2 {
        return Err("EIGRP version is not 2");
    }
    if bytes[1] != OPCODE_HELLO {
        return Err("EIGRP opcode is not Hello");
    }
    let as_number = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let mut offset = 20;
    let mut k_values = None;
    let mut software = None;
    let mut count = 0;
    while offset + 4 <= bytes.len() {
        count += 1;
        if count > 32 {
            return Err("EIGRP TLV count exceeds the bound");
        }
        let tlv_type = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
        let length = u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]]) as usize;
        if length < 4 {
            return Err("EIGRP TLV length is too short");
        }
        let end = offset
            .checked_add(length)
            .filter(|end| *end <= bytes.len())
            .ok_or("EIGRP TLV overruns the datagram")?;
        let value = &bytes[offset + 4..end];
        offset = end;
        match tlv_type {
            TLV_PARAMETERS if value.len() >= 5 && k_values.is_none() => {
                k_values = Some([value[0], value[1], value[2], value[3], value[4]]);
            }
            TLV_SOFTWARE if software.is_none() => {
                if value.is_empty() || value.len() > 64 {
                    return Err("EIGRP software TLV length is unsupported");
                }
                if !value.is_ascii() || value.iter().any(|b| b.is_ascii_control()) {
                    return Err("EIGRP software TLV is not printable ASCII");
                }
                software = Some(
                    std::str::from_utf8(value)
                        .map_err(|_| "EIGRP software TLV is not UTF-8")?
                        .to_owned(),
                );
            }
            _ => {}
        }
    }
    if offset != bytes.len() {
        return Err("EIGRP Hello has trailing bytes");
    }
    Ok(EigrpHelloAdvertisement {
        as_number,
        k_values,
        software,
    })
}

pub(crate) fn rows_from_advertisements(
    peers: &[(Ipv4Addr, EigrpHelloAdvertisement)],
) -> Vec<ResultRow> {
    if peers.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No EIGRP Hello advertisements were supplied",
        )];
    }
    let summaries: Vec<String> = peers
        .iter()
        .take(MAX_REPLIES)
        .map(|(from, adv)| {
            format!(
                "{from} as={} software={}",
                adv.as_number,
                adv.software.as_deref().unwrap_or("not advertised")
            )
        })
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} EIGRP Hello advertisement(s) from fixture or raw IP capture; AS and software fields are advertisements only and were not followed as scan targets; no EIGRP update injection was attempted",
            summaries.len()
        ),
        vec![("eigrp_hello_advertisements".into(), summaries)],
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
#[path = "native_broadcast_eigrp_tests.rs"]
mod tests;
