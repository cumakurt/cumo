// SPDX-License-Identifier: AGPL-3.0-only
//! NAT-PMP mapping capability probe without lasting mappings.
//!
//! On UDP/5351: one external-address query, then one TCP map request with
//! lifetime=0 and ports=0 (delete-all / capability probe). Lifetime zero avoids
//! creating lasting mappings. No credentials and no follow-up of returned WAN IPs.
use crate::{
    native_wire::{Datagram, Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, net::Ipv4Addr, time::Duration};

const ID: &str = "native-nat-pmp-mapport";
const TITLE: &str = "NAT-PMP mapport probe";
const RECOMMENDATION: &str = "Disable unintended NAT-PMP mapping on untrusted networks and independently verify WAN exposure";

fn external_request() -> [u8; 2] {
    [0, 0]
}

/// Lifetime-zero TCP map request with zero ports: capability / delete-all style.
fn map_discard_request() -> [u8; 12] {
    let mut bytes = [0u8; 12];
    bytes[0] = 0; // version
    bytes[1] = 2; // TCP map opcode
    // reserved + privport + pubport already zero
    // lifetime already zero
    bytes
}

pub fn parse_external_reply(bytes: &[u8]) -> Result<(u16, u32, Option<Ipv4Addr>), Error> {
    if bytes.len() != 12 || bytes[..2] != [0, 128] {
        return Err(Error::InvalidResponse);
    }
    let result = u16::from_be_bytes([bytes[2], bytes[3]]);
    let epoch = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let address = if result == 0 {
        Some(Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[8..12]).unwrap()))
    } else {
        None
    };
    Ok((result, epoch, address))
}

pub fn parse_map_reply(bytes: &[u8]) -> Result<(u8, u16, u16, u16, u32), Error> {
    if bytes.len() != 16 || bytes[0] != 0 {
        return Err(Error::InvalidResponse);
    }
    let op = bytes[1];
    if op != 129 && op != 130 {
        return Err(Error::InvalidResponse);
    }
    let result = u16::from_be_bytes([bytes[2], bytes[3]]);
    let _epoch = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let privport = u16::from_be_bytes([bytes[8], bytes[9]]);
    let pubport = u16::from_be_bytes([bytes[10], bytes[11]]);
    let lifetime = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    Ok((op, result, privport, pubport, lifetime))
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "NAT-PMP mapport was not assessed: {reason}. No lasting mapping with positive lifetime was requested and no returned WAN address was followed"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

fn observed(details: BTreeMap<String, Vec<String>>) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        details,
        evidence: "One pinned UDP NAT-PMP external-address query and one TCP map request with lifetime=0 and zero ports on the selected peer. Lifetime zero probes mapping support without creating a lasting mapping. Result codes, epoch and port fields are unverified advertisements; returned WAN addresses are never followed. No credentials or positive-lifetime mapping.".into(),
        recommendation: RECOMMENDATION.into(),
    }
}

fn exchange(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut transport = Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    transport.send(&external_request())?;
    let external = transport.receive()?;
    let (ext_result, epoch, wan) = parse_external_reply(&external)?;
    let mut details = BTreeMap::from([
        (
            "External-address result code".into(),
            vec![ext_result.to_string()],
        ),
        (
            "Epoch seconds advertisement".into(),
            vec![epoch.to_string()],
        ),
    ]);
    if let Some(address) = wan {
        // Retain only that a WAN advertisement was present; do not store the address
        // as a follow-up target. Record a redacted shape instead.
        details.insert(
            "WAN IPv4 advertisement present".into(),
            vec![if address.is_unspecified() {
                "unspecified".into()
            } else {
                "yes".into()
            }],
        );
    }
    transport.send(&map_discard_request())?;
    let mapped = transport.receive()?;
    let (op, result, privport, pubport, lifetime) = parse_map_reply(&mapped)?;
    details.insert("Map reply opcode".into(), vec![op.to_string()]);
    details.insert("Map result code".into(), vec![result.to_string()]);
    details.insert(
        "Map ports advertisement".into(),
        vec![format!("private={privport}; public={pubport}")],
    );
    details.insert("Map lifetime seconds".into(), vec![lifetime.to_string()]);
    if lifetime != 0 {
        details.insert(
            "Safety note".into(),
            vec!["peer returned a non-zero lifetime for a zero-lifetime request; no cleanup beyond this observation".into()],
        );
    }
    Ok(observed(details))
}

pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return Vec::new();
    }
    if endpoint.tls {
        return vec![unassessed("TLS endpoints are outside NAT-PMP")];
    }
    if !endpoint.is_unicast() {
        return vec![unassessed("the selected endpoint is not a unicast address")];
    }
    let port = endpoint.address.port();
    if port == 0 {
        return vec![unassessed(
            "host-scoped endpoint has port 0; NAT-PMP requires selected UDP/5351",
        )];
    }
    if port != 5351 {
        return vec![unassessed(
            "this probe is limited to UDP/5351 and sent no packet",
        )];
    }
    if endpoint.address.is_ipv6() {
        return vec![unassessed(
            "NAT-PMP mapport probing is limited to IPv4 peers",
        )];
    }
    match exchange(endpoint, timeout, active) {
        Ok(row) => vec![row],
        Err(Error::Cancelled) => Vec::new(),
        Err(error) => vec![unassessed(error.reason())],
    }
}

#[cfg(test)]
#[path = "native_natpmp_map_tests.rs"]
mod tests;
