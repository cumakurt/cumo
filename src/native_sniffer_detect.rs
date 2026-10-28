// SPDX-License-Identifier: AGPL-3.0-only
//! Promiscuous-mode heuristic classifier; honest not_assessed without L2 Ethernet.
//!
//! Live detection needs raw Ethernet ARP craft/capture on a directly connected
//! link. Without that path the check stays not_assessed. Fixture-backed parse
//! classifies the eight ARP destination-MAC response bits from the historical
//! SecurityFriday / nmap sniffer-detect method. No packet forge on the live
//! unicast path.
#![allow(dead_code)] // Fixture-backed ARP classifier; live L2 path pending.
use crate::{native_wire::Endpoint, protocol_checks::ResultRow};
use std::{collections::BTreeMap, time::Duration};

const ID: &str = "native-sniffer-detect";
const TITLE: &str = "Promiscuous-mode ARP heuristic";
const RECOMMENDATION: &str = "Confirm intentional promiscuous capture on the host and independently validate monitoring policy";
const L2_REASON: &str = "promiscuous-mode detection requires raw Ethernet ARP craft and capture on a directly connected link; no L2 send/receive path is available here";

/// Eight-bit ARP response pattern: '1' answered, '_' timed out, matching nmap sniffer-detect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpProbePattern {
    pub bits: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromiscuousClass {
    LikelyPromiscuous,
    LikelyNotPromiscuous,
    AmbiguousWindowsPcap,
    Unknown,
}

/// Classify the eight historical ARP destination tests.
///
/// Order matches nmap: B32, B31, B16, B8, G, M0, M1, M3.
pub fn classify_pattern(bits: &str) -> Result<PromiscuousClass, &'static str> {
    if bits.len() != 8 || !bits.bytes().all(|b| matches!(b, b'1' | b'_')) {
        return Err("ARP probe pattern must be exactly eight characters of '1' or '_'");
    }
    Ok(match bits {
        "11111111" | "111___1_" => PromiscuousClass::LikelyPromiscuous,
        "1_1___1_" => PromiscuousClass::AmbiguousWindowsPcap,
        "1_____1_" | "1_______" | "1___1_1_" => PromiscuousClass::LikelyNotPromiscuous,
        _ => PromiscuousClass::Unknown,
    })
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "Promiscuous-mode detection was not assessed: {reason}. No raw Ethernet ARP craft, capture or third-party target was attempted"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

/// Build a result row from a correlated eight-bit ARP response pattern.
pub fn rows_from_pattern(pattern: &ArpProbePattern) -> Vec<ResultRow> {
    match classify_pattern(&pattern.bits) {
        Err(reason) => vec![unassessed(reason)],
        Ok(PromiscuousClass::LikelyPromiscuous) => vec![ResultRow {
            id: ID.into(),
            title: TITLE.into(),
            status: "risk_indicator".into(),
            severity: "low".into(),
            details: BTreeMap::from([(
                "ARP destination-MAC response bits".into(),
                vec![pattern.bits.clone()],
            )]),
            evidence: "Eight correlated ARP probes with non-standard destination MACs produced a response pattern historically associated with promiscuous reception (nmap/SecurityFriday heuristic). This is a qualified local-link indicator only; firmware filters, virtualization and capture stacks can false-positive or false-negative. No payload beyond ARP who-has was sent.".into(),
            recommendation: RECOMMENDATION.into(),
        }],
        Ok(PromiscuousClass::LikelyNotPromiscuous) => vec![ResultRow {
            id: ID.into(),
            title: TITLE.into(),
            status: "observed".into(),
            severity: "info".into(),
            details: BTreeMap::from([(
                "ARP destination-MAC response bits".into(),
                vec![pattern.bits.clone()],
            )]),
            evidence: "Eight correlated ARP probes with non-standard destination MACs produced a response pattern historically associated with ordinary non-promiscuous NIC filtering. Absence of a promiscuous-class pattern does not prove monitoring is absent. No payload beyond ARP who-has was sent.".into(),
            recommendation: RECOMMENDATION.into(),
        }],
        Ok(PromiscuousClass::AmbiguousWindowsPcap) => vec![unassessed(&format!(
            "ARP response pattern {} matches Windows with libpcap installed and does not distinguish sniffing from non-sniffing",
            pattern.bits
        ))],
        Ok(PromiscuousClass::Unknown) => vec![unassessed(&format!(
            "ARP response pattern {} is outside the documented promiscuous and non-promiscuous classes",
            pattern.bits
        ))],
    }
}

pub fn probe_on(
    endpoint: Endpoint<'_>,
    _timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return Vec::new();
    }
    if endpoint.tls || !endpoint.is_unicast() {
        return vec![unassessed("endpoint is TLS or not unicast")];
    }
    vec![unassessed(L2_REASON)]
}

#[cfg(test)]
#[path = "native_sniffer_detect_tests.rs"]
mod tests;
