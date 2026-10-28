// SPDX-License-Identifier: AGPL-3.0-only
//! EAPOL / EAP Identity advertisement parsing.
//!
//! EAP info uses Ethernet type 0x888E EAPOL frames, not UDP. Discovery stays
//! honestly `not_assessed`; fixtures validate EAP Identity Request/Response
//! shapes for later promotion.
#![allow(dead_code)] // Fixture-backed offline parsers; live path pending privileges/L2.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};

const ID: &str = "native-eap-info";
const TITLE: &str = "EAP info discovery";
const PENDING_REASON: &str =
    "EAPOL/EAP Identity uses Ethernet type 0x888E frames outside the UDP collect_ipv4 path";
const MIN_FRAME: usize = 9;
const MAX_PACKET: usize = 1500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EapIdentity {
    pub eap_code: u8,
    pub identifier: u8,
    pub identity: Option<String>,
}

/// Parse an EAPOL frame carrying an EAP Identity Request (1) or Response (2).
pub(crate) fn parse_eap_identity(payload: &[u8]) -> Result<EapIdentity, &'static str> {
    if payload.len() < MIN_FRAME || payload.len() > MAX_PACKET {
        return Err("EAPOL/EAP length is outside the supported bound");
    }
    // EAPOL: version, packet type (0=EAP), length
    if payload[0] == 0 || payload[0] > 3 {
        return Err("EAPOL version is unsupported");
    }
    if payload[1] != 0 {
        return Err("EAPOL packet type is not EAP");
    }
    let eapol_len = u16::from_be_bytes([payload[2], payload[3]]) as usize;
    if 4 + eapol_len != payload.len() {
        return Err("EAPOL length does not match the payload");
    }
    if eapol_len < 5 {
        return Err("EAP header is truncated");
    }
    let eap = &payload[4..];
    let eap_code = eap[0];
    if !matches!(eap_code, 1 | 2) {
        return Err("EAP code is neither Request nor Response");
    }
    let identifier = eap[1];
    let eap_len = u16::from_be_bytes([eap[2], eap[3]]) as usize;
    if eap_len != eap.len() || eap_len < 5 {
        return Err("EAP length does not match the EAPOL payload");
    }
    if eap[4] != 1 {
        return Err("EAP type is not Identity");
    }
    let identity = if eap_len > 5 {
        let raw = &eap[5..eap_len];
        if raw.len() > 253 || !raw.is_ascii() || raw.iter().any(|b| b.is_ascii_control()) {
            return Err("EAP Identity is not printable ASCII");
        }
        Some(
            std::str::from_utf8(raw)
                .map_err(|_| "EAP Identity is not UTF-8")?
                .to_owned(),
        )
    } else {
        None
    };
    Ok(EapIdentity {
        eap_code,
        identifier,
        identity,
    })
}

pub(crate) fn rows_from_advertisements(peers: &[(String, EapIdentity)]) -> Vec<ResultRow> {
    if peers.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No EAP Identity advertisements were supplied",
        )];
    }
    let summaries: Vec<String> = peers
        .iter()
        .take(MAX_REPLIES)
        .map(|(peer, eap)| {
            format!(
                "{peer} code={} id={} identity={}",
                eap.eap_code,
                eap.identifier,
                eap.identity.as_deref().unwrap_or("not advertised")
            )
        })
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} EAP Identity advertisement(s) from fixture or link-layer capture; identities are advertisements only and were not followed as scan targets; no credential, TLS tunnel or third-party query was attempted",
            summaries.len()
        ),
        vec![("eap_identity_advertisements".into(), summaries)],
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
#[path = "native_eap_info_tests.rs"]
mod tests;
