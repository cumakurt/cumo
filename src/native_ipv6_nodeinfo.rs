// SPDX-License-Identifier: AGPL-3.0-only
//! IPv6 Node Information Query (RFC 4620) response classification.
//!
//! Parsing of NI replies is fixture-backed. Live ICMPv6 Node Information queries
//! require raw ICMPv6 privileges; when unavailable the check stays honestly
//! unassessed. No DNS follow-up of returned names and no credential use.
#![allow(dead_code)] // Fixture-backed offline parsers; live path pending privileges/L2.
use crate::{native_wire::Endpoint, protocol_checks::ResultRow};
use std::{collections::BTreeMap, net::IpAddr, time::Duration};

const ID: &str = "native-ipv6-node-info";
const TITLE: &str = "IPv6 node information";
const RECOMMENDATION: &str = "Restrict ICMPv6 Node Information responses where unintended and independently verify advertised names";

/// Parsed NI reply advertisements (qtype + optional UTF-8 names).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeInfo {
    pub qtype: u16,
    pub names: Vec<String>,
}

/// Parse an ICMPv6 Node Information reply body after the ICMPv6 header.
/// Expected layout: type=140, code, checksum, qtype, flags, nonce(8), optional names.
pub fn parse_ni_reply(icmp: &[u8]) -> Result<NodeInfo, &'static str> {
    if icmp.len() < 16 || icmp.len() > 512 {
        return Err("length");
    }
    if icmp[0] != 140 {
        return Err("type");
    }
    let qtype = u16::from_be_bytes([icmp[4], icmp[5]]);
    if ![0, 1, 2, 3, 4].contains(&qtype) {
        return Err("qtype");
    }
    let mut names = Vec::new();
    if icmp.len() > 16 {
        let payload = &icmp[16..];
        for part in payload.split(|&b| b == 0) {
            if part.is_empty() {
                continue;
            }
            if part.len() > 63
                || !part
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(b))
            {
                return Err("name");
            }
            if names.len() >= 8 {
                break;
            }
            names.push(String::from_utf8(part.to_vec()).map_err(|_| "utf8")?);
        }
    }
    Ok(NodeInfo { qtype, names })
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "IPv6 Node Information was not assessed: {reason}. No DNS follow-up of returned names, raw exploit or credential was attempted"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

pub fn observed(info: NodeInfo) -> ResultRow {
    let mut details = BTreeMap::from([("NI qtype".into(), vec![info.qtype.to_string()])]);
    if !info.names.is_empty() {
        details.insert("Advertised node names".into(), info.names);
    }
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        details,
        evidence: "An ICMPv6 Node Information reply (type 140) was classified for qtype and optional printable names. Names are unverified advertisements and are never resolved or followed. Live queries require raw ICMPv6 privileges; this observation does not prove OS identity or a vulnerability.".into(),
        recommendation: RECOMMENDATION.into(),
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
    if !endpoint.is_unicast() {
        return vec![unassessed("the selected endpoint is not a unicast address")];
    }
    match endpoint.address.ip() {
        IpAddr::V6(_) => vec![unassessed(
            "sending ICMPv6 Node Information queries requires raw ICMPv6 privileges that are not available to this probe",
        )],
        IpAddr::V4(_) => vec![unassessed(
            "IPv6 Node Information applies only to IPv6 peers; no query was sent",
        )],
    }
}

#[cfg(test)]
#[path = "native_ipv6_nodeinfo_tests.rs"]
mod tests;
