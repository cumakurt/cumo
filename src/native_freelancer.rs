// SPDX-License-Identifier: AGPL-3.0-only
//! One fixed Freelancer status query; only public advertisement fields are kept.
use crate::{
    native_wire::{Datagram, Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};

const ID: &str = "native-freelancer-info";
const TITLE: &str = "Freelancer game server public status advertisement";
const MAX_REPLY: usize = 4096;
const MAX_NAME: usize = 256;
const MAX_DESCRIPTION: usize = 512;
const PROBE: [u8; 21] = [
    0x00, 0x02, 0xf1, 0x26, 0x01, 0x26, 0xf0, 0x90, 0xa6, 0xf0, 0x26, 0x57, 0x4e, 0xac, 0xa0, 0xec,
    0xf8, 0x68, 0xe4, 0x8d, 0x21,
];
const SCOPE: &str = "One fixed 21-byte UDP status query to the pinned selected unicast endpoint and at most one bounded reply. The reply must start with 00 03 f1 26 and provide fully bounded fixed-offset player and password bytes, a NUL-terminated server name, two flag characters and a NUL-NUL-terminated description; at most 4096 reply bytes are accepted. Only public advertisement fields are retained, sanitized to printable characters, with the name limited to 256 and the description to 512 characters. No returned peer, player join or query, game session, broadcast, retry storm or target follow-up occurs. Advertisements are unverified and can be spoofed; they do not prove product identity, current occupancy, access policy or a vulnerability";
const RECOMMENDATION: &str = "Restrict game-server reachability and validate advertised identity and access policy independently";

struct Status {
    password: bool,
    players: u8,
    maximum: u8,
    name: String,
    pvp: Option<bool>,
    new_players: Option<bool>,
    description: String,
    description_truncated: bool,
}

/// Removes bytes that are not printable ASCII and bounds the projected text.
fn printable(bytes: &[u8], limit: usize) -> (String, bool) {
    let filtered: Vec<u8> = bytes
        .iter()
        .copied()
        .filter(|byte| (0x20..=0x7e).contains(byte))
        .collect();
    let truncated = filtered.len() > limit;
    let kept = &filtered[..filtered.len().min(limit)];
    (String::from_utf8_lossy(kept).into_owned(), truncated)
}

fn flag(byte: u8) -> Option<bool> {
    match byte {
        b'0' => Some(false),
        b'1' => Some(true),
        _ => None,
    }
}

fn parse(bytes: &[u8]) -> Result<Status, Error> {
    if bytes.len() > MAX_REPLY {
        return Err(Error::ByteLimit);
    }
    if bytes.len() < 34 || bytes[..4] != [0x00, 0x03, 0xf1, 0x26] {
        return Err(Error::InvalidResponse);
    }
    let password = bytes[16] & 0x80 != 0;
    // Store values are advertised one above the real count; zero would underflow.
    let maximum = bytes[20].checked_sub(1).ok_or(Error::InvalidResponse)?;
    let players = bytes[24].checked_sub(1).ok_or(Error::InvalidResponse)?;
    if players > maximum {
        return Err(Error::InvalidResponse);
    }
    let name_end = bytes[28..]
        .iter()
        .position(|byte| *byte == 0)
        .map(|offset| 28 + offset)
        .ok_or(Error::InvalidResponse)?;
    if bytes.get(name_end + 1) != Some(&0) {
        return Err(Error::InvalidResponse);
    }
    if name_end - 28 > MAX_NAME {
        return Err(Error::ByteLimit);
    }
    let (name, _) = printable(&bytes[28..name_end], MAX_NAME);
    let mut at = name_end + 2;
    let pvp = flag(*bytes.get(at).ok_or(Error::InvalidResponse)?);
    if bytes.get(at + 1) != Some(&b':') {
        return Err(Error::InvalidResponse);
    }
    let new_players = flag(*bytes.get(at + 2).ok_or(Error::InvalidResponse)?);
    if bytes.get(at + 3) != Some(&b':') {
        return Err(Error::InvalidResponse);
    }
    at += 4;
    // Three opaque colon-separated fields precede the description.
    for _ in 0..3 {
        let colon = bytes
            .get(at..)
            .ok_or(Error::InvalidResponse)?
            .iter()
            .position(|byte| *byte == b':')
            .ok_or(Error::InvalidResponse)?;
        at += colon + 1;
    }
    if !bytes.ends_with(&[0, 0]) || at + 2 > bytes.len() {
        return Err(Error::InvalidResponse);
    }
    let description_bytes = &bytes[at..bytes.len() - 2];
    if description_bytes.contains(&0) {
        return Err(Error::InvalidResponse);
    }
    let (description, description_truncated) = printable(description_bytes, MAX_DESCRIPTION);
    Ok(Status {
        password,
        players,
        maximum,
        name,
        pvp,
        new_players,
        description,
        description_truncated,
    })
}

fn unassessed(reason: &str) -> Vec<ResultRow> {
    vec![ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        details: BTreeMap::from([("Assessment".into(), vec![reason.into()])]),
        evidence: format!("{SCOPE}. Assessment: {reason}"),
        recommendation: RECOMMENDATION.into(),
    }]
}

fn yes_no(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "yes",
        Some(false) => "no",
        None => "n/a",
    }
}

fn observed(status: &Status) -> ResultRow {
    let mut details = BTreeMap::new();
    if !status.name.is_empty() {
        details.insert("Advertised server name".into(), vec![status.name.clone()]);
    }
    if !status.description.is_empty() {
        details.insert(
            "Advertised server description".into(),
            vec![status.description.clone()],
        );
    }
    details.insert(
        "Advertised player counts".into(),
        vec![format!(
            "current={}; maximum={} (unverified server advertisement)",
            status.players, status.maximum
        )],
    );
    details.insert(
        "Password required".into(),
        vec![if status.password { "yes" } else { "no" }.into()],
    );
    details.insert(
        "Players may harm other players".into(),
        vec![yes_no(status.pvp).into()],
    );
    details.insert(
        "New players allowed".into(),
        vec![yes_no(status.new_players).into()],
    );
    details.insert(
        "Response framing".into(),
        vec![format!(
            "Complete bounded status reply accepted within {MAX_REPLY} bytes; name at most {MAX_NAME} and description at most {MAX_DESCRIPTION} printable characters"
        )],
    );
    if status.description_truncated {
        details.insert(
            "Description truncation".into(),
            vec![format!(
                "Advertised description exceeded {MAX_DESCRIPTION} printable characters and was truncated"
            )],
        );
    }
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        details,
        evidence: SCOPE.into(),
        recommendation: RECOMMENDATION.into(),
    }
}

pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return Vec::new();
    }
    if endpoint.tls || !endpoint.is_unicast() {
        return unassessed(
            "Non-unicast or TLS endpoint rejected before transport; no datagram was sent",
        );
    }
    let outcome = (|| {
        let mut session =
            Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        session.send(&PROBE)?;
        parse(&session.receive()?)
    })();
    match outcome {
        Ok(status) => vec![observed(&status)],
        Err(Error::Cancelled) => Vec::new(),
        Err(error) => unassessed(error.reason()),
    }
}

/// Directed-UDP adapter: the observed row becomes the observation's records.
pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> crate::advanced::UdpObservation {
    let port = endpoint.address.port();
    let Some(row) = run(endpoint, timeout, active).into_iter().next() else {
        return crate::advanced::UdpObservation {
            port,
            status: "unknown".into(),
            protocol: "Freelancer probe".into(),
            evidence: "UDP inventory cancelled before sending a probe".into(),
            records: Vec::new(),
        };
    };
    if row.status == "observed" {
        let records = row
            .details
            .into_iter()
            .map(|(name, values)| crate::advanced::Record {
                kind: "native-freelancer-info".into(),
                name,
                value: values.join("; "),
            })
            .collect();
        crate::advanced::UdpObservation {
            port,
            status: "responded".into(),
            protocol: "Freelancer status advertisement".into(),
            evidence: row.evidence,
            records,
        }
    } else {
        crate::advanced::UdpObservation {
            port,
            status: "unknown".into(),
            protocol: "Freelancer probe".into(),
            evidence: row.evidence,
            records: Vec::new(),
        }
    }
}

#[cfg(test)]
#[path = "native_freelancer_tests.rs"]
mod tests;
