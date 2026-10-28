// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit DNS UPDATE then best-effort DELETE cleanup for one operator name (UDP/53).
use crate::{
    native_wire::{Datagram, Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeMap,
    io::Read,
    time::{Duration, Instant},
};

const ID: &str = "native-dns-update";
const TITLE: &str = "DNS dynamic UPDATE capability probe";
const TXT_PAYLOAD: &[u8] = b"cumo-dns-update-probe";
const RECOMMENDATION: &str = "Disable unauthenticated dynamic DNS updates, restrict UPDATE ACLs to authorized clients, and independently verify zone integrity";
const EVIDENCE: &str = "One operator-supplied FQDN receives a single UDP DNS UPDATE (opcode 5) that adds one TXT RR with the fixed cumo-dns-update-probe value, then one best-effort UPDATE that deletes that TXT RR on the same selected resolver. Only correlated response codes and cleanup disposition are retained; RDATA beyond the fixed probe marker is never stored. Acceptance is an UPDATE-capability observation for that name only, not zone-wide authority, authentication policy, or a confirmed vulnerability";

pub fn validate_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Ok(());
    }
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.len() > 253
        || name.parse::<std::net::IpAddr>().is_ok()
        || name.split('.').count() < 2
        || name.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(
            "DNS update name must be an explicit ASCII domain with at least two valid labels"
                .into(),
        );
    }
    Ok(())
}

fn encode_name(name: &str) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    for label in name.strip_suffix('.').unwrap_or(name).split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(Error::InvalidResponse);
        }
        out.push(label.len() as u8);
        out.extend(label.as_bytes());
    }
    out.push(0);
    Ok(out)
}

fn header(opcode: u8, zone: u16, update: u16) -> Result<[u8; 12], Error> {
    let mut bytes = [0u8; 12];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes[..2]))
        .map_err(|_| Error::Connection)?;
    bytes[2] = (opcode & 0x0f) << 3;
    bytes[4..6].copy_from_slice(&zone.to_be_bytes());
    bytes[8..10].copy_from_slice(&update.to_be_bytes());
    Ok(bytes)
}

fn zone_section(name: &str) -> Result<Vec<u8>, Error> {
    let mut bytes = encode_name(name)?;
    bytes.extend([0, 6, 0, 1]); // SOA IN
    Ok(bytes)
}

fn txt_rr(name: &str, class: u16, ttl: u32, include_rdata: bool) -> Result<Vec<u8>, Error> {
    let mut bytes = encode_name(name)?;
    bytes.extend([0, 16]); // TXT
    bytes.extend(class.to_be_bytes());
    bytes.extend(ttl.to_be_bytes());
    if include_rdata {
        let rdlen = 1 + TXT_PAYLOAD.len();
        bytes.extend((rdlen as u16).to_be_bytes());
        bytes.push(TXT_PAYLOAD.len() as u8);
        bytes.extend_from_slice(TXT_PAYLOAD);
    } else {
        bytes.extend([0, 0]);
    }
    Ok(bytes)
}

fn update_add(name: &str) -> Result<Vec<u8>, Error> {
    let mut packet = header(5, 1, 1)?.to_vec();
    packet.extend(zone_section(name)?);
    packet.extend(txt_rr(name, 1, 300, true)?);
    Ok(packet)
}

fn update_delete(name: &str) -> Result<Vec<u8>, Error> {
    // CLASS=NONE deletes an exact RR match (RFC 2136 §2.5.4).
    let mut packet = header(5, 1, 1)?.to_vec();
    packet.extend(zone_section(name)?);
    packet.extend(txt_rr(name, 254, 0, true)?);
    Ok(packet)
}

fn parse_rcode(request: &[u8], reply: &[u8]) -> Result<u8, Error> {
    if reply.len() < 12 || reply.len() > 8192 || reply[..2] != request[..2] || reply[2] & 0x80 == 0
    {
        return Err(Error::InvalidResponse);
    }
    let opcode = (reply[2] >> 3) & 0x0f;
    if opcode != 5 {
        return Err(Error::InvalidResponse);
    }
    Ok(reply[3] & 0x0f)
}

fn exchange(
    endpoint: Endpoint<'_>,
    packet: &[u8],
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<u8, Error> {
    let mut transport = Datagram::connect(endpoint, deadline, active)?;
    transport.send(packet)?;
    let reply = transport.receive()?;
    parse_rcode(packet, &reply)
}

fn rcode_label(code: u8) -> &'static str {
    match code {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        _ => "other",
    }
}

pub fn run(
    endpoint: Endpoint<'_>,
    name: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() || !endpoint.is_unicast() {
        return Vec::new();
    }
    if endpoint.tls || endpoint.address.is_ipv6() {
        return vec![ResultRow {
            id: ID.into(),
            title: TITLE.into(),
            status: "not_assessed".into(),
            severity: "info".into(),
            evidence: "DNS UPDATE probing is limited to selected IPv4 UDP peers without TLS".into(),
            recommendation: RECOMMENDATION.into(),
            ..Default::default()
        }];
    }
    if name.is_empty() || validate_name(name).is_err() {
        return vec![ResultRow {
            id: ID.into(),
            title: TITLE.into(),
            status: "not_assessed".into(),
            severity: "info".into(),
            evidence:
                "DNS UPDATE requires one explicit operator FQDN under intrusive_mutation; no packet sent"
                    .into(),
            recommendation: RECOMMENDATION.into(),
            ..Default::default()
        }];
    }
    let name = name.strip_suffix('.').unwrap_or(name);
    let deadline =
        (Instant::now() + Duration::from_secs(3)).min(crate::native_wire::deadline(timeout));
    let mut row = ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        details: BTreeMap::from([("Operator name".into(), vec![name.into()])]),
    };
    let add = match update_add(name) {
        Ok(packet) => packet,
        Err(error) => {
            row.details
                .entry("Outcome".into())
                .or_default()
                .push(error.reason().into());
            return vec![row];
        }
    };
    let add_code = match exchange(endpoint, &add, deadline, active) {
        Ok(code) => code,
        Err(Error::Cancelled) => return Vec::new(),
        Err(error) => {
            row.details
                .entry("Bounded exchanges".into())
                .or_default()
                .push(format!("UPDATE add TXT: not assessed: {}", error.reason()));
            return vec![row];
        }
    };
    row.details
        .entry("Bounded exchanges".into())
        .or_default()
        .push(format!(
            "UPDATE add TXT: RCODE {add_code} ({})",
            rcode_label(add_code)
        ));
    if add_code == 0 {
        row.status = "observed".into();
        let cleanup = match update_delete(name) {
            Ok(packet) => exchange(endpoint, &packet, deadline, active),
            Err(error) => Err(error),
        };
        let note = match cleanup {
            Ok(0) => "UPDATE delete TXT: RCODE 0 (NOERROR); cleanup succeeded".into(),
            Ok(code) => format!(
                "UPDATE delete TXT: RCODE {code} ({}); cleanup not confirmed",
                rcode_label(code)
            ),
            Err(error) => format!(
                "UPDATE delete TXT: not assessed: {}; cleanup not confirmed",
                error.reason()
            ),
        };
        row.details
            .entry("Cleanup disposition".into())
            .or_default()
            .push(note);
    } else if matches!(add_code, 4 | 5 | 9) {
        row.details
            .entry("Outcome".into())
            .or_default()
            .push("UPDATE denied or unsupported for the selected name on this peer".into());
    } else {
        row.details
            .entry("Outcome".into())
            .or_default()
            .push(format!(
                "UPDATE returned RCODE {add_code}; update capability not established"
            ));
    }
    vec![row]
}

#[cfg(test)]
#[path = "native_dns_update_tests.rs"]
mod tests;
