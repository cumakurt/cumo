// SPDX-License-Identifier: AGPL-3.0-only
//! Fixed-name resolver cache-presence observation; no dictionary or recursion request.
use crate::{
    native_wire::{Datagram, Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeMap,
    io::Read,
    time::{Duration, Instant},
};

/// Compile-time list of public documentation/IANA names. No name is derived
/// from user input, discovered data or a generated dictionary.
const NAMES: [&str; 6] = [
    "example.com",
    "www.example.com",
    "example.net",
    "example.org",
    "iana.org",
    "www.iana.org",
];

const MAX_REPLY: usize = 1232;
const MAX_COUNTED_RECORDS: usize = 64;
const QUERY_PROFILE: &str = "RD=0 A queries; one datagram per fixed name; at most six";
const EVIDENCE: &str = "At most six connected selected-peer UDP A/IN queries with RD=0 for a fixed public name list; fresh 16-bit identifiers, one datagram each, at most 1232-byte replies, no retries, no dictionary, no zone transfer, no recursion request, no DNSSEC validation and no address follow-up. Positive answers indicate resolver cache presence for those public names only; they do not prove cache sharing with other clients, resolver misconfiguration severity, privacy exposure of user data or a vulnerability, and different forwarders or caches produce different results.";
const RECOMMENDATION: &str =
    "Confirm resolver cache policy and restrict recursion and cache access to intended clients.";
const NO_EVIDENCE: &str = "No complete matching cache-presence answer was observed; resolver hardening, forwarder behaviour, recursion policy or a cold cache can produce the same result";
const SILENCE: &str = "No reply to any fixed RD=0 A query; silence stays unknown and resolver hardening, forwarder behaviour, recursion policy or a cold cache can produce the same result";

fn word(bytes: &[u8], at: usize) -> Result<u16, Error> {
    Ok(u16::from_be_bytes(
        bytes
            .get(at..at + 2)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    ))
}

fn same_name(left: &str, right: &str) -> bool {
    left.trim_end_matches('.')
        .eq_ignore_ascii_case(right.trim_end_matches('.'))
}

/// Reads all identifiers up front so each query uses a fresh 16-bit value and
/// no two selected names share one.
fn identifiers() -> Result<[u16; NAMES.len()], Error> {
    let mut random = [0u8; NAMES.len() * 2];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut random))
        .map_err(|_| Error::Connection)?;
    let mut identifiers = [0u16; NAMES.len()];
    for index in 0..identifiers.len() {
        let mut candidate = u16::from_be_bytes([random[index * 2], random[index * 2 + 1]]);
        while identifiers[..index].contains(&candidate) {
            candidate = candidate.wrapping_add(1);
        }
        identifiers[index] = candidate;
    }
    Ok(identifiers)
}

fn query(name: &str, identifier: u16) -> Result<Vec<u8>, Error> {
    let mut bytes = vec![0; 12];
    bytes[..2].copy_from_slice(&identifier.to_be_bytes());
    bytes[5] = 1;
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(Error::InvalidResponse);
        }
        bytes.push(label.len() as u8);
        bytes.extend_from_slice(label.as_bytes());
    }
    // Root terminator, A, IN; RD in byte 2 stays unset.
    bytes.extend([0, 0, 1, 0, 1]);
    Ok(bytes)
}

struct Reply {
    cache_present: bool,
}

fn parse(name: &str, request: &[u8], reply: &[u8]) -> Result<Reply, Error> {
    if reply.len() < 12
        || reply.len() > MAX_REPLY
        || reply[..2] != request[..2]
        || reply[2] & 0x80 == 0
        || reply[2] & 0x78 != 0
        || reply[2] & 0x02 != 0
        || word(reply, 4)? != 1
    {
        return Err(Error::InvalidResponse);
    }
    let counts = [word(reply, 6)?, word(reply, 8)?, word(reply, 10)?];
    if counts
        .iter()
        .map(|count| usize::from(*count))
        .sum::<usize>()
        > MAX_COUNTED_RECORDS
    {
        return Err(Error::ByteLimit);
    }
    let mut at = 12;
    let question = crate::advanced::name(reply, &mut at).map_err(|_| Error::InvalidResponse)?;
    if !same_name(&question, name) || word(reply, at)? != 1 || word(reply, at + 2)? != 1 {
        return Err(Error::InvalidResponse);
    }
    at += 4;
    let code = reply[3] & 15;
    let mut cache_present = false;
    for (section, count) in counts.into_iter().enumerate() {
        for _ in 0..count {
            let owner =
                crate::advanced::name(reply, &mut at).map_err(|_| Error::InvalidResponse)?;
            let kind = word(reply, at)?;
            let class = word(reply, at + 2)?;
            reply.get(at + 4..at + 8).ok_or(Error::InvalidResponse)?;
            let size = usize::from(word(reply, at + 8)?);
            at += 10;
            let end = at
                .checked_add(size)
                .filter(|end| *end <= reply.len())
                .ok_or(Error::InvalidResponse)?;
            if section == 0 && kind == 1 && class == 1 {
                if size != 4 {
                    return Err(Error::InvalidResponse);
                }
                if code == 0 && same_name(&owner, name) {
                    cache_present = true;
                }
            }
            // Non-A RDATA is opaque and discarded; no name or address content
            // from other record types is trusted or followed.
            at = end;
        }
    }
    if at != reply.len() {
        return Err(Error::InvalidResponse);
    }
    Ok(Reply { cache_present })
}

/// One connected socket per query keeps each fixed name on its own deadline and
/// stops a late reply from one name being parsed as the next name's answer.
fn exchange(
    endpoint: Endpoint<'_>,
    request: &[u8],
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<Vec<u8>, Error> {
    let mut session = Datagram::connect(endpoint, deadline, active)?;
    session.send(request)?;
    session.receive()
}

fn empty_row() -> ResultRow {
    ResultRow {
        id: "native-dns-cache-snoop".into(),
        title: "Fixed-name resolver cache presence".into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        details: BTreeMap::new(),
    }
}

fn result_row(cached: &[&str], valid_replies: usize, received_any: bool) -> ResultRow {
    let mut row = empty_row();
    if !cached.is_empty() {
        row.status = "observed".into();
        row.severity = "low".into();
        row.details.insert(
            "Cached name count".into(),
            vec![format!(
                "{} of {} fixed public names",
                cached.len(),
                NAMES.len()
            )],
        );
        row.details.insert(
            "Cached names".into(),
            cached.iter().map(|name| (*name).into()).collect(),
        );
    } else {
        let assessment = if valid_replies == 0 && !received_any {
            SILENCE
        } else {
            NO_EVIDENCE
        };
        row.details
            .insert("Cache-presence assessment".into(), vec![assessment.into()]);
    }
    row.details
        .insert("Query profile".into(), vec![QUERY_PROFILE.into()]);
    row
}

pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() || endpoint.tls || !endpoint.is_unicast() {
        return vec![];
    }
    let overall = crate::native_wire::deadline(timeout);
    let identifiers = match identifiers() {
        Ok(identifiers) => identifiers,
        Err(error) => {
            let mut row = empty_row();
            row.details.insert(
                "Cache-presence assessment".into(),
                vec![format!("No query was sent: {}", error.reason())],
            );
            row.details
                .insert("Query profile".into(), vec![QUERY_PROFILE.into()]);
            return vec![row];
        }
    };
    let mut cached = Vec::new();
    let mut valid_replies = 0usize;
    let mut received_any = false;
    for (index, name) in NAMES.iter().enumerate() {
        if !active() {
            return vec![];
        }
        let now = Instant::now();
        if now >= overall {
            break;
        }
        // Give every remaining fixed name an equal share of the overall budget
        // so one silent name cannot consume the whole observation.
        let slots = NAMES.len() - index;
        let slice = overall.saturating_duration_since(now) / slots as u32;
        let deadline = (now + slice).min(overall);
        let request = match query(name, identifiers[index]) {
            Ok(request) => request,
            Err(_) => continue,
        };
        match exchange(endpoint, &request, deadline, active) {
            Ok(bytes) => {
                received_any = true;
                if let Ok(reply) = parse(name, &request, &bytes) {
                    valid_replies += 1;
                    if reply.cache_present {
                        cached.push(*name);
                    }
                }
            }
            Err(Error::Cancelled) => return vec![],
            Err(_) => {}
        }
    }
    vec![result_row(&cached, valid_replies, received_any)]
}

#[cfg(test)]
#[path = "native_dns_cache_tests.rs"]
mod tests;
