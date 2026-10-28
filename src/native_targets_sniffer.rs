// SPDX-License-Identifier: AGPL-3.0-only
//! Sniffer-capture address classification from fixture byte dumps.
//!
//! Live passive capture requires raw L2 privileges. Without that path discovery
//! stays honestly `not_assessed`. Fixtures classify printable IPv4/IPv6 address
//! strings embedded in capture dumps. Returned addresses are NEVER enqueued as scan targets.
#![allow(dead_code)] // Fixture-backed offline parsers; live capture path pending.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::net::IpAddr;

const ID: &str = "native-targets-sniffer";
const TITLE: &str = "Sniffer capture target addresses";
const PENDING_REASON: &str = "Passive sniffer capture requires raw L2 receive privileges that are not available on the UDP collect_ipv4 path; returned addresses are NEVER enqueued as scan targets / no task enqueue";
const MAX_DUMP: usize = 8192;
const MAX_ADDRESSES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SnifferCapture {
    pub addresses: Vec<IpAddr>,
}

fn push_unique(addrs: &mut Vec<IpAddr>, addr: IpAddr) {
    if addrs.len() >= MAX_ADDRESSES {
        return;
    }
    if !addrs.contains(&addr) {
        addrs.push(addr);
    }
}

/// Classify IPv4 and IPv6 address literals from a fixture capture byte dump.
pub(crate) fn parse_capture_dump(dump: &[u8]) -> Result<SnifferCapture, &'static str> {
    if dump.is_empty() || dump.len() > MAX_DUMP {
        return Err("sniffer capture dump length is outside the supported bound");
    }
    let text = std::str::from_utf8(dump).map_err(|_| "sniffer capture dump must be valid UTF-8")?;
    let mut addresses = Vec::new();
    for token in text.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
        let token = token.trim_matches(|c| c == '"' || c == '\'');
        if token.is_empty() {
            continue;
        }
        if let Ok(addr) = token.parse::<IpAddr>() {
            push_unique(&mut addresses, addr);
        }
    }
    if addresses.is_empty() {
        return Err("no IPv4 or IPv6 address literals were found in the capture dump");
    }
    Ok(SnifferCapture { addresses })
}

pub(crate) fn rows_from_capture(capture: &SnifferCapture) -> Vec<ResultRow> {
    if capture.addresses.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No sniffer capture addresses were supplied; returned addresses are never enqueued as scan targets and no task enqueue was attempted",
        )];
    }
    let summaries: Vec<String> = capture
        .addresses
        .iter()
        .take(MAX_REPLIES)
        .map(|addr| addr.to_string())
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} sniffer capture address literal(s) from fixture dump; returned addresses are NEVER enqueued as scan targets and no task enqueue was attempted; no live capture or third-party query was attempted",
            summaries.len()
        ),
        vec![("sniffer_capture_addresses".into(), summaries)],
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
#[path = "native_targets_sniffer_tests.rs"]
mod tests;
