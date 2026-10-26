// SPDX-License-Identifier: AGPL-3.0-only
//! One bounded Versant getNodeInfo request on the pinned endpoint; no OBE port.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};

const ID: &str = "native-versant-info";
const TITLE: &str = "Versant object database inventory advertisement";

/// Selected getNodeInfo request framing. The fixed
/// header and trailer surround zero-terminated command, application client
/// fields, then the target endpoint and command argument.
const REQUEST_HEADER: [u8; 36] = [
    0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x00, 0x00,
];
const REQUEST_TRAILER: [u8; 16] = [
    0x00, 0x00, 0x00, 0x0b, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
const COMMAND: &[u8] = b"o_getnodeinfo\0";
/// Application client identity, followed by the protocol library version.
const CLIENT_USER: &[u8] = b"cumo\0";
const CLIENT_VERSION: &[u8] = b"8.0.2\0";
const ARGUMENT: &[u8] = b"-nodeinfo\0";
const REQUEST_SIZE: usize = 2048;
const PREAMBLE_SIZE: usize = 2048;

/// Reference getNodeInfo() record offsets and bounds.
const NAME_OFFSET: usize = 22;
const OWNER_OFFSET: usize = 598;
const CREATED_OFFSET: usize = 630;
const VERSION_OFFSET: usize = 662;
const MIN_RECORD_SIZE: usize = 664;
const MAX_RECORD_SIZE: usize = 4096;
const MAX_RECORDS: usize = 64;
const DISPLAY_RECORDS: usize = 16;
/// Records must fit the shared 64 KiB transport budget with the request and
/// fixed response blocks; exceeding it is rejected instead of truncated.
const RECORD_BUDGET: usize = 60_000;
const MAX_NAME: usize = 255;
const MAX_OWNER: usize = 31;
const MAX_CREATED: usize = 31;
const MAX_VERSION: usize = 64;

const SCOPE: &str = "One fixed 2048-byte reference getNodeInfo request on one pinned unicast connection under the original deadline. A complete 2048-byte preamble, a database count of 1..=64, a big-endian record size of 664..=4096 within a 60000-byte record budget, and every record's NUL-terminated name/owner/created/version slots at the reference offsets are required. Only database names and per-database version advertisements are retained, with the first 16 displayed and the full count reported. Owner and creation timestamps are validated for framing and discarded; raw bytes are discarded. The reference OBE phase, which contacts a server-advertised secondary port to obtain hostname and filesystem paths, is deliberately not performed. Advertised values are unverified and do not prove installation, current database availability, ownership, authorization, patch state or a vulnerability. No login, credential, database read or write, query, OBE port connection, returned host request or state change occurs";

fn request(endpoint: Endpoint<'_>) -> Vec<u8> {
    let peer = format!("{}:{}", endpoint.address.ip(), endpoint.address.port());
    let mut bytes = Vec::with_capacity(REQUEST_SIZE);
    bytes.extend_from_slice(&REQUEST_HEADER);
    bytes.extend_from_slice(COMMAND);
    bytes.extend_from_slice(CLIENT_USER);
    bytes.extend_from_slice(CLIENT_VERSION);
    // The reference pads to the next four-byte boundary, including a full word
    // when already aligned.
    let padding = 4 - (bytes.len() % 4);
    bytes.resize(bytes.len() + padding, 0);
    bytes.extend_from_slice(&REQUEST_TRAILER);
    bytes.extend_from_slice(peer.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(&[0; 10]);
    bytes.extend_from_slice(ARGUMENT);
    debug_assert!(bytes.len() <= REQUEST_SIZE);
    bytes.resize(REQUEST_SIZE, 0);
    bytes
}

fn big_endian(bytes: &[u8]) -> Result<u32, Error> {
    Ok(u32::from_be_bytes(
        bytes.try_into().map_err(|_| Error::InvalidResponse)?,
    ))
}

/// Reads a bounded NUL-terminated string from a fixed record slot. Owners and
/// timestamps are allowed a trailing line ending from the reference capture.
fn text(
    record: &[u8],
    start: usize,
    end: usize,
    limit: usize,
    trim_line_end: bool,
) -> Result<&str, Error> {
    if end > record.len() || start >= end {
        return Err(Error::InvalidResponse);
    }
    let slot = &record[start..end];
    let length = slot
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(Error::InvalidResponse)?;
    let mut value = &slot[..length];
    if trim_line_end {
        while value
            .last()
            .is_some_and(|byte| matches!(byte, b'\n' | b'\r'))
        {
            value = &value[..value.len() - 1];
        }
    }
    if value.len() > limit {
        return Err(Error::ByteLimit);
    }
    if !value.iter().all(|byte| (0x20..=0x7e).contains(byte)) {
        return Err(Error::InvalidResponse);
    }
    std::str::from_utf8(value).map_err(|_| Error::InvalidResponse)
}

struct Database {
    name: String,
    version: String,
}

fn database(record: &[u8]) -> Result<Database, Error> {
    let name = text(record, NAME_OFFSET, OWNER_OFFSET, MAX_NAME, false)?;
    if name.is_empty() {
        return Err(Error::InvalidResponse);
    }
    // Owner and creation time are validated but deliberately not retained.
    text(record, OWNER_OFFSET, CREATED_OFFSET, MAX_OWNER, false)?;
    text(record, CREATED_OFFSET, VERSION_OFFSET, MAX_CREATED, true)?;
    let version = text(record, VERSION_OFFSET, record.len(), MAX_VERSION, true)?;
    if version.is_empty() {
        return Err(Error::InvalidResponse);
    }
    Ok(Database {
        name: name.into(),
        version: version.into(),
    })
}

fn observed(databases: &[Database]) -> ResultRow {
    let mut details = BTreeMap::from([(
        "Validated database records".into(),
        vec![databases.len().to_string()],
    )]);
    details.insert(
        "Advertised databases".into(),
        databases
            .iter()
            .take(DISPLAY_RECORDS)
            .map(|database| {
                format!(
                    "{}; advertised version: {} (unverified advertisement)",
                    database.name, database.version
                )
            })
            .collect(),
    );
    if databases.len() > DISPLAY_RECORDS {
        details.insert(
            "Display limit".into(),
            vec![format!(
                "First {DISPLAY_RECORDS} of {} validated database records are displayed",
                databases.len()
            )],
        );
    }
    details.insert(
        "Discarded record fields".into(),
        vec![
            "Database owner and creation timestamp were validated for framing but are not retained"
                .into(),
        ],
    );
    details.insert(
        "Deferred reference fields".into(),
        vec![
            "Hostname, root/database/library paths and the overall version require the reference OBE phase; the server-advertised secondary port is not contacted"
                .into(),
        ],
    );
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        details,
        evidence: SCOPE.into(),
        recommendation: "Restrict Versant database service exposure and verify the advertised database inventory and releases through authorized administration".into(),
    }
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        details: BTreeMap::from([("Assessment".into(), vec![reason.into()])]),
        evidence: format!(
            "Versant getNodeInfo assessment did not complete: {reason}. No OBE port, returned host, credential, database read or write, query or state change was attempted"
        ),
        recommendation: "Confirm Versant exposure through an authorized inventory before attributing identity, version or risk".into(),
    }
}

fn inventory(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if endpoint.tls || !endpoint.is_unicast() {
        return Err(Error::InvalidResponse);
    }
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(&request(endpoint))?;
    // The reference client discards this fixed response block.
    session.exact(PREAMBLE_SIZE)?;
    let count = big_endian(&session.exact(4)?)? as usize;
    if count == 0 || count > MAX_RECORDS {
        return Err(Error::InvalidResponse);
    }
    let record_size = big_endian(&session.exact(4)?)? as usize;
    if !(MIN_RECORD_SIZE..=MAX_RECORD_SIZE).contains(&record_size) {
        return Err(Error::InvalidResponse);
    }
    match count.checked_mul(record_size) {
        Some(total) if total <= RECORD_BUDGET => (),
        _ => return Err(Error::ByteLimit),
    }
    let mut databases = Vec::with_capacity(count);
    for _ in 0..count {
        databases.push(database(&session.exact(record_size)?)?);
    }
    Ok(observed(&databases))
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
        return vec![unassessed(
            "Non-unicast or TLS endpoint rejected before transport; no connection was attempted",
        )];
    }
    match inventory(endpoint, timeout, active) {
        Ok(row) => vec![row],
        Err(Error::Cancelled) => Vec::new(),
        Err(error) => vec![unassessed(error.reason())],
    }
}

#[cfg(test)]
#[path = "native_versant_tests.rs"]
mod tests;
