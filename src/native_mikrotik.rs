// SPDX-License-Identifier: AGPL-3.0-only
//! Credential-free MikroTik RouterOS version detection from the Winbox service.
//!
//! Two fixed legacy Winbox queries (`index` and `list`) use separate connections,
//! a 20-byte reply header whose body length is a signed big-endian value at
//! offset 14, and the reference chunk-header removal before text extraction.
//! No login, username, password, configuration command or returned peer is used.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

const ID: &str = "native-mikrotik-routeros-version";
const TITLE: &str = "MikroTik RouterOS version advertisement";
const MAX_BODY: usize = 8192;
const MAX_RECORDS: usize = 128;
const DISPLAY_RECORDS: usize = 16;
const MAX_NAME: usize = 64;
const MAX_VERSION: usize = 32;
const SCOPE: &str = "Two fixed reference Winbox queries ('index' and 'list') were sent over separate pinned plaintext TCP connections to the selected unicast endpoint; no login, credential, configuration command, file access or returned address was used. Each reply requires a 20-byte reference header with a positive body length, at most 8192 body bytes, reference chunk-header removal and at least one valid module or package record. Only advertised module/package names and dotted versions are retained; raw replies, host identity and all other text are discarded. Version strings are unverified server advertisements, not proof of installed software, patch level or a vulnerability. The reference payload is documented for RouterOS through 6.49.17; newer 7.x replies may not expose the module list, so absence is not proof of version or product. Winbox TLS secure mode is not assessed";
const RECOMMENDATION: &str = "Restrict Winbox management reachability and independently verify the RouterOS release and patch state before making exposure or vulnerability decisions";

// Fixed queries from the reference script. Each is one Winbox chunk:
// chunk length (0x13), tag (0x02), then the legacy request body.
const INDEX_QUERY: [u8; 21] = [
    0x13, 0x02, b'i', b'n', b'd', b'e', b'x', 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xed,
    0x00, 0x00, 0x00, 0x00, 0x00,
];
const LIST_QUERY: [u8; 21] = [
    0x13, 0x02, b'l', b'i', b's', b't', 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xed,
    0x00, 0x00, 0x00, 0x00, 0x00,
];

type Records = Vec<(String, String)>;
type Query = (&'static str, &'static [u8], fn(&[u8]) -> Records);

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// The reference pattern accepts `[%d.]+`; this stricter profile keeps only
/// proper dotted-numeric releases so that arbitrary reply text is discarded.
fn dotted_version(value: &[u8]) -> bool {
    if value.is_empty() || value.len() > MAX_VERSION {
        return false;
    }
    let mut parts = 0;
    for part in value.split(|byte| *byte == b'.') {
        if part.is_empty() || part.len() > 5 || !part.iter().all(|byte| byte.is_ascii_digit()) {
            return false;
        }
        parts += 1;
    }
    parts <= 4
}

fn index_records(data: &[u8]) -> Records {
    let mut records = Records::new();
    let mut from = 0;
    while records.len() < MAX_RECORDS {
        let Some(relative) = find(&data[from..], b".dll") else {
            break;
        };
        let marker = from + relative;
        let end = marker + 4;
        let mut start = marker;
        while start > 0 && data[start - 1].is_ascii_alphanumeric() {
            start -= 1;
        }
        if start == marker || marker - start > MAX_NAME || data.get(end) != Some(&b' ') {
            from = end;
            continue;
        }
        let value_start = end + 1;
        let mut value_end = value_start;
        while value_end < data.len()
            && (data[value_end].is_ascii_digit() || data[value_end] == b'.')
        {
            value_end += 1;
        }
        let value = &data[value_start..value_end];
        if dotted_version(value)
            && let (Ok(name), Ok(version)) = (
                std::str::from_utf8(&data[start..end]),
                std::str::from_utf8(value),
            )
        {
            records.push((name.to_owned(), version.to_owned()));
        }
        from = end;
    }
    records
}

fn quoted(data: &[u8], start: usize, limit: usize) -> Option<(String, usize)> {
    if data.get(start) != Some(&b'"') {
        return None;
    }
    let mut end = start + 1;
    while end < data.len() && data[end] != b'"' {
        if end - start > limit || !(0x20..=0x7e).contains(&data[end]) {
            return None;
        }
        end += 1;
    }
    if data.get(end) != Some(&b'"') || end == start + 1 {
        return None;
    }
    let value = std::str::from_utf8(&data[start + 1..end]).ok()?.to_owned();
    Some((value, end + 1))
}

fn list_records(data: &[u8]) -> Records {
    let mut records = Records::new();
    let mut from = 0;
    while records.len() < MAX_RECORDS {
        let Some(relative) = find(&data[from..], b"name: \"") else {
            break;
        };
        let at = from + relative + b"name: ".len();
        let Some((name, after_name)) = quoted(data, at, MAX_NAME) else {
            from = at;
            continue;
        };
        let Some(unique_relative) = find(&data[after_name..], b", unique: \"") else {
            from = after_name;
            continue;
        };
        if unique_relative != 0 {
            from = after_name;
            continue;
        }
        let unique_start = after_name + b", unique: ".len();
        let Some((_, after_unique)) = quoted(data, unique_start, 256) else {
            from = after_name;
            continue;
        };
        let Some(version_relative) = find(&data[after_unique..], b", version: \"") else {
            from = after_unique;
            continue;
        };
        if version_relative != 0 {
            from = after_unique;
            continue;
        }
        let version_start = after_unique + b", version: ".len();
        let Some((version, after_version)) = quoted(data, version_start, MAX_VERSION) else {
            from = after_unique;
            continue;
        };
        if !version.bytes().any(|byte| byte.is_ascii_digit())
            || version
                .bytes()
                .any(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')))
        {
            from = after_version;
            continue;
        }
        records.push((name, version));
        from = after_version;
    }
    records
}

/// The reference implementation removes non-overlapping byte pairs followed by
/// 0xFF (chunk continuation headers) and then reads two more bytes per removed
/// pair. `\n` is preserved because Lua's `.` does not match a newline.
fn strip_chunks(session: &mut Session<'_>, body: Vec<u8>) -> Result<Vec<u8>, Error> {
    let mut clean = Vec::with_capacity(body.len());
    let mut removed = 0usize;
    let mut at = 0;
    while at < body.len() {
        if body[at] != b'\n' && at + 1 < body.len() && body[at + 1] == 0xff {
            removed += 1;
            at += 2;
        } else {
            clean.push(body[at]);
            at += 1;
        }
    }
    if removed > 0 {
        let extra = removed.checked_mul(2).ok_or(Error::ByteLimit)?;
        if extra > MAX_BODY {
            return Err(Error::ByteLimit);
        }
        clean.extend_from_slice(&session.exact(extra)?);
    }
    Ok(clean)
}

fn read_frame(session: &mut Session<'_>) -> Result<Vec<u8>, Error> {
    let header = session.exact(20)?;
    let length = i16::from_be_bytes([header[14], header[15]]);
    if length <= 0 {
        return Err(Error::InvalidResponse);
    }
    let length = length as usize;
    if length > MAX_BODY {
        return Err(Error::ByteLimit);
    }
    let body = session.exact(length)?;
    strip_chunks(session, body)
}

fn collect(
    endpoint: Endpoint<'_>,
    deadline: std::time::Instant,
    payload: &[u8],
    parse: fn(&[u8]) -> Records,
    active: &mut dyn FnMut() -> bool,
) -> Result<Records, Error> {
    let mut session = Session::connect(endpoint, deadline, active)?;
    session.send(payload)?;
    let body = read_frame(&mut session)?;
    Ok(parse(&body))
}

fn record_lines(records: &[(String, String)]) -> (Vec<String>, usize) {
    let mut seen = BTreeSet::new();
    let mut values = Vec::new();
    let mut omitted = 0;
    for (name, version) in records {
        if !seen.insert((name.clone(), version.clone())) {
            continue;
        }
        if values.len() < DISPLAY_RECORDS {
            values.push(format!("{name} = {version}"));
        } else {
            omitted += 1;
        }
    }
    (values, omitted)
}

fn unassessed(reason: &str) -> Vec<ResultRow> {
    vec![ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        details: BTreeMap::from([("Assessment".into(), vec![reason.into()])]),
        evidence: SCOPE.into(),
        recommendation: RECOMMENDATION.into(),
    }]
}

fn described(
    index: &Records,
    list: &Records,
    attempts: &BTreeMap<&'static str, String>,
) -> ResultRow {
    let versions: BTreeSet<String> = index
        .iter()
        .chain(list)
        .map(|(_, version)| version.clone())
        .collect();
    let mut details = BTreeMap::new();
    details.insert(
        "Advertised RouterOS version".into(),
        versions.iter().take(DISPLAY_RECORDS).cloned().collect(),
    );
    let (index_values, index_omitted) = record_lines(index);
    if !index_values.is_empty() {
        details.insert("Module index records".into(), index_values);
    }
    let (list_values, list_omitted) = record_lines(list);
    if !list_values.is_empty() {
        details.insert("Package list records".into(), list_values);
    }
    if index_omitted + list_omitted > 0 {
        details.insert(
            "Display limit".into(),
            vec![format!(
                "{} module/package records omitted beyond {DISPLAY_RECORDS} per query",
                index_omitted + list_omitted
            )],
        );
    }
    let query_lines: Vec<String> = attempts
        .iter()
        .map(|(source, outcome)| format!("{source}: {outcome}"))
        .collect();
    details.insert("Query assessment".into(), query_lines);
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
    let deadline = crate::native_wire::deadline(timeout);
    let mut index = Records::new();
    let mut list = Records::new();
    let mut attempts: BTreeMap<&'static str, String> = BTreeMap::new();
    let queries: [Query; 2] = [
        ("index", INDEX_QUERY.as_slice(), index_records),
        ("list", LIST_QUERY.as_slice(), list_records),
    ];
    for (source, payload, parse) in queries {
        if !active() {
            return Vec::new();
        }
        match collect(endpoint, deadline, payload, parse, &mut *active) {
            Ok(found) => {
                attempts.insert(
                    source,
                    format!("complete response; {} version record(s)", found.len()),
                );
                if source == "index" {
                    index = found;
                } else {
                    list = found;
                }
            }
            Err(Error::Cancelled) => return Vec::new(),
            Err(error) => {
                attempts.insert(source, error.reason().to_owned());
            }
        }
    }
    let record_count = index.len() + list.len();
    if record_count == 0 {
        let mut reason = String::from("No supported Winbox version advertisement was decoded");
        for (source, outcome) in &attempts {
            reason.push_str(&format!("; {source}: {outcome}"));
        }
        return unassessed(&reason);
    }
    vec![described(&index, &list, &attempts)]
}

#[cfg(test)]
#[path = "native_mikrotik_tests.rs"]
mod tests;
