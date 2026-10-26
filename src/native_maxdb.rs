// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded read-only SAP MaxDB DBM handshake, version and database inventory.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};

const ID: &str = "native-maxdb-info";
const TITLE: &str = "SAP MaxDB public version and database inventory";
const MAX_PACKET: usize = 16384;
const MAX_LINES: usize = 128;
const MAX_RECORDS: usize = 16;
const VERSION_FIELDS: [(&str, usize); 5] = [
    ("VERSION", 64),
    ("BUILD", 256),
    ("OS", 64),
    ("INSTROOT", 256),
    ("SYSNAME", 256),
];
const DATABASE_LABELS: [&str; 5] = ["instance", "path", "version", "kernel", "state"];
const DATABASE_LIMITS: [usize; 5] = [64, 192, 32, 16, 16];

// Unmodified reference DBM packets: client handshake, dbm_version and db_enum.
// Every request is fixed; no credential, logon or variable command is sent.
const HANDSHAKE: [u8; 90] = [
    0x5a, 0x00, 0x00, 0x00, 0x03, 0x5b, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
    0x00, 0x00, 0x04, 0x00, 0x5a, 0x00, 0x00, 0x00, 0x00, 0x02, 0x42, 0x00, 0x04, 0x09, 0x00, 0x00,
    0x00, 0x40, 0x00, 0x00, 0xd0, 0x3f, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x70, 0x00, 0x00, 0x00,
    0x00, 0x05, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00,
    0x07, 0x49, 0x34, 0x32, 0x31, 0x36, 0x00, 0x04, 0x50, 0x1c, 0x2a, 0x03, 0x52, 0x01, 0x03, 0x72,
    0x01, 0x09, 0x70, 0x64, 0x62, 0x6d, 0x73, 0x72, 0x76, 0x00,
];
const DBM_VERSION: [u8; 40] = [
    0x28, 0x00, 0x00, 0x00, 0x03, 0x3f, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xac, 0x13, 0x00, 0x00,
    0x00, 0x00, 0x04, 0x00, 0x28, 0x00, 0x00, 0x00, 0x64, 0x62, 0x6d, 0x5f, 0x76, 0x65, 0x72, 0x73,
    0x69, 0x6f, 0x6e, 0x20, 0x20, 0x20, 0x20, 0x20,
];
const DB_ENUM: [u8; 32] = [
    0x20, 0x00, 0x00, 0x00, 0x03, 0x3f, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xac, 0x13, 0x00, 0x00,
    0x00, 0x00, 0x04, 0x00, 0x20, 0x00, 0x00, 0x00, 0x64, 0x62, 0x5f, 0x65, 0x6e, 0x75, 0x6d, 0x20,
];

const SCOPE: &str = "One TCP connection to the pinned selected unicast endpoint using the fixed reference MaxDB DBM sequence: a 90-byte handshake, a dbm_version request and a db_enum request, each answered by exactly one little-endian length-prefixed packet bounded to 16384 bytes. No retry, logon, password, credential, database query, configuration change or returned-peer connection is performed; the request bytes are the unmodified reference packets. Only the five reference version fields (VERSION, BUILD, OS, INSTROOT, SYSNAME) and tab-delimited instance/path/version/kernel/state advertisements are retained. All other response fields, including LOGON, CODE, INSTANCE and SDBDBM_IPCLOCATION, are discarded and raw packets are never persisted. Values are unverified server advertisements that can be spoofed and do not prove product identity, version, database state, authorization policy or a vulnerability";
const RECOMMENDATION: &str = "Restrict MaxDB reachability and validate database version, access policy and patch level independently";

struct VersionFields {
    version: String,
    build: String,
    os: String,
    instroot: String,
    sysname: String,
}

fn packet(session: &mut Session<'_>, request: &[u8]) -> Result<Vec<u8>, Error> {
    session.send(request)?;
    let prefix = session.exact(2)?;
    let length = usize::from(u16::from_le_bytes([prefix[0], prefix[1]]));
    if length < 2 {
        return Err(Error::InvalidResponse);
    }
    if length > MAX_PACKET {
        return Err(Error::ByteLimit);
    }
    let mut data = Vec::with_capacity(length);
    data.extend_from_slice(&prefix);
    data.extend_from_slice(&session.exact(length - 2)?);
    Ok(data)
}

/// The reference response layout is a 24-byte header, `OK` at offsets 24..26 and
/// payload lines from offset 27. Handshake replies are only frame-checked; the
/// reference does not interpret their body.
fn payload(packet: &[u8], require_ok: bool) -> Result<&str, Error> {
    if packet.len() < 27 {
        return Err(Error::InvalidResponse);
    }
    if require_ok && (packet[24] != b'O' || packet[25] != b'K') {
        return Err(Error::InvalidResponse);
    }
    let bytes = &packet[27..];
    if bytes.contains(&0) {
        return Err(Error::InvalidResponse);
    }
    std::str::from_utf8(bytes).map_err(|_| Error::InvalidResponse)
}

/// Mirrors the reference `KEY = VALUE` line match: a non-whitespace key, an
/// optional run of spaces before `=`, at least one whitespace byte after it and
/// trailing whitespace removed.
fn split_field(line: &str) -> Option<(&str, &str)> {
    let (raw_key, raw_value) = line.split_once('=')?;
    let key = raw_key.trim_end_matches(|ch: char| ch.is_ascii_whitespace());
    if key.is_empty() || key.chars().any(char::is_whitespace) {
        return None;
    }
    let mut chars = raw_value.chars();
    let separator = chars.next()?;
    if !separator.is_ascii_whitespace() {
        return None;
    }
    Some((
        key,
        chars
            .as_str()
            .trim_end_matches(|ch: char| ch.is_ascii_whitespace()),
    ))
}

fn valid_text(value: &str, limit: usize) -> bool {
    !value.is_empty()
        && value.len() <= limit
        && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

fn version_fields(payload: &str) -> Result<VersionFields, Error> {
    let mut selected: BTreeMap<&str, &str> = BTreeMap::new();
    for line in payload.split('\n') {
        let Some((key, value)) = split_field(line) else {
            continue;
        };
        let Some(&(name, limit)) = VERSION_FIELDS.iter().find(|(name, _)| *name == key) else {
            continue;
        };
        if !valid_text(value, limit) || selected.insert(name, value).is_some() {
            return Err(Error::InvalidResponse);
        }
    }
    let fetch = |name: &str| {
        selected
            .get(name)
            .map(|value| (*value).to_owned())
            .ok_or(Error::InvalidResponse)
    };
    Ok(VersionFields {
        version: fetch("VERSION")?,
        build: fetch("BUILD")?,
        os: fetch("OS")?,
        instroot: fetch("INSTROOT")?,
        sysname: fetch("SYSNAME")?,
    })
}

fn database_record(line: &str) -> Result<String, Error> {
    let fields: Vec<&str> = line
        .split('\t')
        .map(|field| field.trim_matches(|ch: char| ch.is_ascii_whitespace()))
        .collect();
    if fields.len() != DATABASE_LABELS.len() {
        return Err(Error::InvalidResponse);
    }
    let mut parts = Vec::with_capacity(fields.len());
    for (index, field) in fields.iter().enumerate() {
        if !valid_text(field, DATABASE_LIMITS[index]) {
            return Err(Error::InvalidResponse);
        }
        parts.push(format!("{}={}", DATABASE_LABELS[index], field));
    }
    Ok(parts.join("; "))
}

fn database_records(payload: &str) -> Result<(usize, Vec<String>), Error> {
    let mut total = 0;
    let mut retained = Vec::new();
    for line in payload.split('\n') {
        if line
            .trim_matches(|ch: char| ch.is_ascii_whitespace())
            .is_empty()
        {
            continue;
        }
        if total == MAX_LINES {
            return Err(Error::ByteLimit);
        }
        let record = database_record(line)?;
        total += 1;
        if retained.len() < MAX_RECORDS {
            retained.push(record);
        }
    }
    Ok((total, retained))
}

fn unassessed(reason: &str) -> Vec<ResultRow> {
    vec![ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        details: BTreeMap::from([("Assessment".into(), vec![reason.into()])]),
        evidence: format!("{SCOPE} Assessment: {reason}"),
        recommendation: RECOMMENDATION.into(),
    }]
}

fn observed(fields: &VersionFields, total: usize, records: Vec<String>) -> ResultRow {
    let mut details = BTreeMap::from([
        (
            "Advertised version".into(),
            vec![format!("{} (unverified advertisement)", fields.version)],
        ),
        (
            "Advertised build".into(),
            vec![format!("{} (unverified advertisement)", fields.build)],
        ),
        (
            "Advertised OS".into(),
            vec![format!("{} (unverified advertisement)", fields.os)],
        ),
        (
            "Advertised installation root".into(),
            vec![format!("{} (unverified advertisement)", fields.instroot)],
        ),
        (
            "Advertised system name".into(),
            vec![format!("{} (unverified advertisement)", fields.sysname)],
        ),
        ("Database records".into(), vec![total.to_string()]),
        (
            "Probe sequence".into(),
            vec![
                "Fixed three-packet read-only reference sequence on one connection; no retry, logon, password, credential, database query or configuration write was sent"
                    .into(),
            ],
        ),
    ]);
    details.insert("Database inventory".into(), records);
    if total > MAX_RECORDS {
        details.insert(
            "Display limit".into(),
            vec![format!(
                "First {MAX_RECORDS} database records retained of {total}"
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
            "Non-unicast or TLS endpoint rejected before transport; no connection was attempted",
        );
    }
    let outcome = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)
        .and_then(|mut session| {
            let _handshake = packet(&mut session, &HANDSHAKE)?;
            let version = packet(&mut session, &DBM_VERSION)?;
            let fields = version_fields(payload(&version, false)?)?;
            let databases = packet(&mut session, &DB_ENUM)?;
            let (total, records) = database_records(payload(&databases, true)?)?;
            Ok((fields, total, records))
        });
    match outcome {
        Ok((fields, total, records)) => vec![observed(&fields, total, records)],
        Err(Error::Cancelled) => Vec::new(),
        Err(error) => unassessed(error.reason()),
    }
}

#[cfg(test)]
#[path = "native_maxdb_tests.rs"]
mod tests;
