// SPDX-License-Identifier: AGPL-3.0-only
//! FTP passive-mode helper advertisement classifier from fixture payloads.
//!
//! Live firewall-bypass observation would require crafting and spoofing raw
//! Ethernet/IP helper traffic toward the peer. That path is unavailable here, so
//! `probe_on` stays honestly `not_assessed`. Fixtures parse `227 Entering Passive
//! Mode (h1,h2,h3,h4,pHi,pLo)` tuples only; parsed advertisements are diagnostics,
//! not proof of a live bypass.
#![allow(dead_code)] // Fixture-backed FTP 227 parser; live spoof path pending.
use crate::{native_wire::Endpoint, protocol_checks::ResultRow};
use std::{collections::BTreeMap, net::Ipv4Addr, time::Duration};

const ID: &str = "native-firewall-bypass";
const TITLE: &str = "FTP passive helper port advertisement";
const RECOMMENDATION: &str = "Treat passive-mode host/port tuples as unverified control-channel advertisements; independently validate FTP helper policy and effective filtering before inferring bypass exposure";
const LIVE_REASON: &str = "live firewall-bypass observation requires raw Ethernet/IP spoof of FTP helper traffic toward the selected peer; no spoof or craft path is available here";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassiveModeAdvertisement {
    pub host: Ipv4Addr,
    pub port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelperAdvertisementShape {
    WellFormed227,
    Malformed227,
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "FTP passive helper observation was not assessed: {reason}. No raw Ethernet/IP spoof, helper craft, third-party bounce or lasting mapping was attempted; parsed tuples are not live firewall-bypass proof"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

fn parse_ipv4_octets(values: &[u8]) -> Option<Ipv4Addr> {
    if values.len() != 4 {
        return None;
    }
    Some(Ipv4Addr::new(values[0], values[1], values[2], values[3]))
}

/// Parse one FTP `227` passive-mode helper line from fixture text.
pub fn parse_227_line(line: &str) -> Result<PassiveModeAdvertisement, &'static str> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err("227 line length is outside the supported bound");
    }
    let upper = trimmed.to_ascii_uppercase();
    if !upper.starts_with("227") {
        return Err("fixture line is not an FTP 227 passive-mode response");
    }
    let open = trimmed
        .rfind('(')
        .ok_or("227 line is missing the passive-mode parenthesis tuple")?;
    let close = trimmed
        .rfind(')')
        .ok_or("227 line is missing the passive-mode parenthesis tuple")?;
    if close <= open {
        return Err("227 passive-mode tuple is malformed");
    }
    let tuple = &trimmed[open + 1..close];
    let parts: Vec<&str> = tuple.split(',').map(str::trim).collect();
    if parts.len() != 6 {
        return Err("227 passive-mode tuple must contain six comma-separated values");
    }
    let mut numbers = [0u8; 6];
    for (index, part) in parts.iter().enumerate() {
        let value: u16 = part
            .parse()
            .map_err(|_| "227 passive-mode tuple contains a non-numeric field")?;
        if value > 255 {
            return Err("227 passive-mode tuple field exceeds one byte");
        }
        numbers[index] = value as u8;
    }
    let host = parse_ipv4_octets(&numbers[0..4]).ok_or("227 passive-mode host is not IPv4")?;
    let port = u16::from(numbers[4]) << 8 | u16::from(numbers[5]);
    if port == 0 {
        return Err("227 passive-mode port must be non-zero");
    }
    Ok(PassiveModeAdvertisement { host, port })
}

pub fn classify_helper_shape(line: &str) -> HelperAdvertisementShape {
    let trimmed = line.trim();
    let upper = trimmed.to_ascii_uppercase();
    if upper.starts_with("227") && parse_227_line(trimmed).is_err() {
        HelperAdvertisementShape::Malformed227
    } else {
        HelperAdvertisementShape::WellFormed227
    }
}

pub fn rows_from_fixture(lines: &[&str]) -> Vec<ResultRow> {
    let mut parsed = Vec::new();
    for line in lines.iter().take(32) {
        if let Ok(ad) = parse_227_line(line) {
            parsed.push(ad);
        }
    }
    if parsed.is_empty() {
        let malformed = lines
            .iter()
            .any(|line| classify_helper_shape(line) == HelperAdvertisementShape::Malformed227);
        if malformed {
            return vec![ResultRow {
                id: ID.into(),
                title: TITLE.into(),
                status: "risk_indicator".into(),
                severity: "low".into(),
                evidence: "Fixture contained an FTP 227-shaped passive-mode line with a malformed helper tuple. This is a qualified control-channel shape indicator only; it is not live firewall-bypass proof and no spoof or craft was attempted".into(),
                recommendation: RECOMMENDATION.into(),
                ..Default::default()
            }];
        }
        return vec![unassessed(
            "no well-formed FTP 227 passive-mode helper lines were supplied in the fixture",
        )];
    }
    let summaries: Vec<String> = parsed
        .iter()
        .map(|ad| format!("{}:{}", ad.host, ad.port))
        .collect();
    vec![ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        details: BTreeMap::from([(
            "ftp_passive_helper_endpoints".into(),
            summaries,
        )]),
        evidence: "Parsed one or more FTP 227 passive-mode helper host/port advertisements from fixture text. These are unverified control-channel tuples only; they are not live firewall-bypass proof and no raw Ethernet/IP spoof or helper craft was attempted".into(),
        recommendation: RECOMMENDATION.into(),
    }]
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
    vec![unassessed(LIVE_REASON)]
}

#[cfg(test)]
#[path = "native_firewall_bypass_tests.rs"]
mod tests;
