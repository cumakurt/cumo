// SPDX-License-Identifier: AGPL-3.0-only
//! Passive ACARS decoder daemon greeting; only public advertisements are kept.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};

const ID: &str = "native-acarsd-info";
const TITLE: &str = "ACARS decoder daemon public advertisement";
const MAX_GREETING: usize = 4096;
const MAX_VERSION: usize = 64;
const MAX_FREQUENCY: usize = 128;
const MAX_LICENSE: usize = 128;
const SCOPE: &str = "One TCP connection to the pinned selected unicast endpoint; the acarsd greeting is read passively without sending any request. At most 4096 greeting bytes are read, and at least the acarsd marker plus one allowlisted advertisement are required. Only public version, API-version, authorization, connected-client, frequency and license advertisements are retained. The administrator e-mail and host, port, server-UUID and all other identifiers are discarded, as is the raw greeting and its binary header. Values remain unverified server advertisements that can be spoofed and do not prove product identity, licensing, authorization policy, client inventory or a vulnerability. No credential, login, command, client list, returned address or follow-up request was sent";
const RECOMMENDATION: &str = "Restrict ACARS decoder reachability and validate advertised identity and access policy independently";

#[derive(Default)]
struct Fields {
    version: Option<String>,
    api: Option<String>,
    need_auth: Option<bool>,
    clients: Option<u32>,
    frequency: Option<String>,
    license: Option<String>,
    restricted_greeting: bool,
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Rejects control characters, invalid UTF-8 and non-printable bytes so that a
/// projected advertisement cannot smuggle terminal control or binary data.
fn printable(bytes: &[u8], limit: usize) -> Option<String> {
    if bytes.is_empty() || bytes.len() > limit {
        return None;
    }
    if bytes.iter().any(|byte| !(0x20..=0x7e).contains(byte)) {
        return None;
    }
    std::str::from_utf8(bytes).ok().map(str::to_owned)
}

fn decode_entities(value: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::with_capacity(value.len());
    let mut at = 0;
    while at < value.len() {
        if value[at..].starts_with(b"&amp;") {
            decoded.push(b'&');
            at += 5;
        } else {
            decoded.push(value[at]);
            at += 1;
        }
    }
    decoded
}

fn tag<'a>(data: &'a [u8], name: &str) -> Option<&'a [u8]> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let start = find(data, open.as_bytes())? + open.len();
    let rest = &data[start..];
    let end = find(rest, close.as_bytes())?;
    Some(&rest[..end])
}

/// Reads a `Key=value` pair delimited by an ampersand, NUL, tag or line end.
/// The key must start a field so that `APIVersion=` is not read as `Version=`.
fn pair<'a>(data: &'a [u8], key: &str) -> Option<&'a [u8]> {
    let needle = format!("{key}=");
    let needle = needle.as_bytes();
    let mut from = 0;
    while let Some(relative) = find(&data[from..], needle) {
        let at = from + relative;
        let starts_field =
            at == 0 || matches!(data[at - 1], b'&' | 0 | b'<' | b' ' | b'\r' | b'\n');
        let start = at + needle.len();
        let mut end = start;
        while end < data.len() && !matches!(data[end], b'&' | 0 | b'<' | b'\r' | b'\n') {
            end += 1;
        }
        if starts_field && end > start {
            return Some(&data[start..end]);
        }
        from = start;
    }
    None
}

/// Parses the tab-separated daemon header used by the reference fingerprint and
/// by authorization-required greetings: `acarsd\t<version>\tAPI-<version>)`.
fn tab_fields(data: &[u8]) -> Option<(String, String)> {
    let mut from = 0;
    while let Some(relative) = find(&data[from..], b"acarsd\t") {
        let at = from + relative;
        let mut end = at;
        while end < data.len() && !matches!(data[end], 0 | b'<' | b'\r' | b'\n') {
            end += 1;
        }
        let fields: Vec<_> = data[at..end].split(|byte| *byte == b'\t').collect();
        if fields.len() >= 3 && fields[0] == b"acarsd" {
            let version = printable(fields[1], MAX_VERSION)?;
            let api = fields[2].strip_suffix(b")").unwrap_or(fields[2]);
            if !api.starts_with(b"API") {
                return None;
            }
            return Some((version, printable(api, MAX_VERSION)?));
        }
        from = at + 7;
    }
    None
}

fn xml(data: &[u8], name: &str, limit: usize) -> Option<String> {
    printable(&decode_entities(tag(data, name)?), limit)
}

fn key_value(data: &[u8], name: &str, limit: usize) -> Option<String> {
    printable(&decode_entities(pair(data, name)?), limit)
}

/// Duplicate open tags would make the projected value ambiguous, so they are
/// treated as absent rather than silently taking the first occurrence.
fn unique_xml(data: &[u8], name: &str, limit: usize) -> Option<String> {
    let open = format!("<{name}>");
    let start = find(data, open.as_bytes())?;
    if find(&data[start + open.len()..], open.as_bytes()).is_some() {
        return None;
    }
    xml(data, name, limit)
}

fn advertised(data: &[u8], name: &str, limit: usize) -> Option<String> {
    unique_xml(data, name, limit).or_else(|| key_value(data, name, limit))
}

fn boolean(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "0" | "no" | "false" => Some(false),
        "1" | "yes" | "true" => Some(true),
        _ => None,
    }
}

fn connected(value: &str) -> Option<u32> {
    if value.is_empty() || value.len() > 9 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value
        .parse::<u32>()
        .ok()
        .filter(|count| *count <= 1_000_000)
}

/// Frequencies are advertised as one or more decimal values, optionally joined
/// by `&`; unit letters and separators are accepted but no other text is kept.
fn frequency(value: &str) -> Option<String> {
    if value.len() > MAX_FREQUENCY
        || !value.bytes().any(|byte| byte.is_ascii_digit())
        || value.bytes().any(|byte| {
            !(byte.is_ascii_alphanumeric()
                || matches!(byte, b' ' | b'.' | b',' | b';' | b'&' | b'/' | b'+' | b'-'))
        })
    {
        return None;
    }
    Some(value.into())
}

fn parse(data: &[u8]) -> Result<Fields, Error> {
    if find(data, b"acarsd").is_none() {
        return Err(Error::InvalidResponse);
    }
    let mut fields = Fields::default();
    if let Some((version, api)) = tab_fields(data) {
        fields.version = Some(version);
        fields.api = Some(api);
    }
    fields.version = fields
        .version
        .or_else(|| advertised(data, "Version", MAX_VERSION));
    fields.api = fields
        .api
        .or_else(|| advertised(data, "APIVersion", MAX_VERSION));
    fields.need_auth = advertised(data, "NeedAuth", 16).and_then(|value| boolean(&value));
    fields.clients = advertised(data, "ClientsConnected", 16)
        .as_deref()
        .and_then(connected);
    fields.frequency = advertised(data, "Frequency", MAX_FREQUENCY)
        .as_deref()
        .and_then(frequency);
    fields.license = advertised(data, "License", MAX_LICENSE);
    // The reference script treats this sentence as proof of a restricted
    // greeting even when no structured authorization field is present.
    fields.restricted_greeting = find(data, b"Authorization needed").is_some();
    if fields.need_auth.is_none() && fields.restricted_greeting {
        fields.need_auth = Some(true);
    }
    if fields.version.is_none()
        && fields.api.is_none()
        && fields.need_auth.is_none()
        && fields.clients.is_none()
        && fields.frequency.is_none()
        && fields.license.is_none()
    {
        return Err(Error::InvalidResponse);
    }
    Ok(fields)
}

/// The greeting has no reliable terminator: the reference implementation reads
/// until its byte limit or timeout. EOF, timeout or cancellation of the read
/// slice all end the passive observation; the accumulated bounded bytes are
/// then parsed as one greeting.
fn greeting(session: &mut Session<'_>) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    loop {
        if bytes.len() >= MAX_GREETING {
            return Err(Error::ByteLimit);
        }
        match session.chunk(MAX_GREETING - bytes.len()) {
            Ok(block) => bytes.extend_from_slice(&block),
            Err(Error::Deadline | Error::InvalidResponse) => {
                return if bytes.is_empty() {
                    Err(Error::InvalidResponse)
                } else {
                    Ok(bytes)
                };
            }
            Err(error) => return Err(error),
        }
    }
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

fn observed(fields: &Fields) -> ResultRow {
    let mut details = BTreeMap::new();
    if let Some(version) = &fields.version {
        details.insert(
            "Advertised version".into(),
            vec![format!("{version} (unverified greeting advertisement)")],
        );
    }
    if let Some(api) = &fields.api {
        details.insert(
            "Advertised API version".into(),
            vec![format!("{api} (unverified greeting advertisement)")],
        );
    }
    if let Some(required) = fields.need_auth {
        details.insert(
            "Authorization required".into(),
            vec![if required { "yes" } else { "no" }.into()],
        );
    }
    if let Some(clients) = fields.clients {
        details.insert(
            "Advertised connected clients".into(),
            vec![format!("{clients} (reported by the daemon; not verified)")],
        );
    }
    if let Some(frequency) = &fields.frequency {
        details.insert(
            "Advertised frequency".into(),
            vec![format!("{frequency} (unverified advertisement)")],
        );
    }
    if let Some(license) = &fields.license {
        details.insert(
            "Advertised license".into(),
            vec![format!("{license} (unverified advertisement)")],
        );
    }
    details.insert(
        "Greeting framing".into(),
        vec![format!(
            "Complete passive greeting accepted within {MAX_GREETING} bytes; administrator e-mail and host/port/UUID identifiers discarded"
        )],
    );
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
        .and_then(|mut session| greeting(&mut session))
        .and_then(|bytes| parse(&bytes));
    match outcome {
        Ok(fields) => vec![observed(&fields)],
        Err(Error::Cancelled) => Vec::new(),
        Err(error) => unassessed(error.reason()),
    }
}

#[cfg(test)]
#[path = "native_acarsd_tests.rs"]
mod tests;
