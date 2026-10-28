// SPDX-License-Identifier: AGPL-3.0-only
//! Elasticsearch root JSON version.number CVE-2015-1427 window indicator.
//!
//! Issues at most one GET `/` and parses `version.number` only. Never sends
//! groovy scripts, `_search`, script_fields, index-create, or other mutation
//! paths. A matched historical version window is a risk indicator only, not
//! confirmed RCE.
use crate::{
    native_http::HeaderMetadata,
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

const ID: &str = "native-http-elasticsearch-version";
const TITLE: &str = "Elasticsearch version CVE-2015-1427 window indicator";
const PATH: &str = "/";
const MAX_BODY: usize = 32 * 1024;
const EVIDENCE: &str = "One pinned cancellable GET / reads the Elasticsearch root JSON advertisement and retains only the parsed version.number string. When that version falls in the historical 1.3.0-1.3.7 or 1.4.0-1.4.2 window associated with CVE-2015-1427, the outcome is a version-associated risk indicator only, not confirmed remote code execution, groovy script enablement, or installed patch status. Response body bytes beyond the version string are discarded. No groovy, _search, script_fields, commands, or index-create requests are sent";
const RECOMMENDATION: &str = "Upgrade Elasticsearch past the historical CVE-2015-1427 window, disable dynamic scripting where applicable, and independently verify whether groovy script execution is possible";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SemVer {
    major: u16,
    minor: u16,
    patch: u16,
}

/// Parse a strict `major.minor.patch` decimal triple; reject extra segments or junk.
fn parse_semver(text: &str) -> Option<SemVer> {
    if text.is_empty() || text.len() > 32 {
        return None;
    }
    if !text
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        return None;
    }
    let mut parts = text.split('.');
    let major = parts.next()?.parse::<u16>().ok()?;
    let minor = parts.next()?.parse::<u16>().ok()?;
    let patch = parts.next()?.parse::<u16>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    // Reject leading zeros that change token shape except a lone "0".
    let tokens = [major.to_string(), minor.to_string(), patch.to_string()];
    let expected = tokens.join(".");
    if expected != text {
        return None;
    }
    Some(SemVer {
        major,
        minor,
        patch,
    })
}

fn in_cve_window(version: SemVer) -> bool {
    let v13_lo = SemVer {
        major: 1,
        minor: 3,
        patch: 0,
    };
    let v13_hi = SemVer {
        major: 1,
        minor: 3,
        patch: 7,
    };
    let v14_lo = SemVer {
        major: 1,
        minor: 4,
        patch: 0,
    };
    let v14_hi = SemVer {
        major: 1,
        minor: 4,
        patch: 2,
    };
    (version >= v13_lo && version <= v13_hi) || (version >= v14_lo && version <= v14_hi)
}

fn version_number(body: &[u8]) -> Option<String> {
    if body.len() > MAX_BODY {
        return None;
    }
    let value = crate::native_json::parse(body)?;
    let number = value.get("version")?.get("number")?;
    match number {
        Value::String(text) if !text.is_empty() && text.len() <= 32 => Some(text.clone()),
        _ => None,
    }
}

fn read_body(session: &mut Session<'_>, metadata: &HeaderMetadata) -> Result<Vec<u8>, Error> {
    if matches!(metadata.status, 204 | 304) {
        return Ok(Vec::new());
    }
    if metadata.ambiguous.contains("content-length")
        || metadata.ambiguous.contains("transfer-encoding")
    {
        return Err(Error::InvalidResponse);
    }
    if let Some(encoding) = metadata.headers.get("transfer-encoding") {
        if !encoding.eq_ignore_ascii_case("chunked") {
            return Err(Error::InvalidResponse);
        }
        return session.until_eof(MAX_BODY);
    }
    if let Some(length) = metadata.headers.get("content-length") {
        if length.is_empty() || !length.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(Error::InvalidResponse);
        }
        let length = length
            .parse::<usize>()
            .map_err(|_| Error::InvalidResponse)?;
        if length > MAX_BODY {
            return Err(Error::ByteLimit);
        }
        return if length == 0 {
            Ok(Vec::new())
        } else {
            session.exact(length)
        };
    }
    session.until_eof(MAX_BODY).or_else(|error| {
        if error == Error::InvalidResponse {
            Ok(Vec::new())
        } else {
            Err(error)
        }
    })
}

fn get_root(
    endpoint: Endpoint<'_>,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<(u16, Vec<u8>), Error> {
    let host = crate::targets::authority(endpoint.host);
    if host.contains(['\r', '\n', ' ']) {
        return Err(Error::InvalidResponse);
    }
    let mut session = Session::connect(endpoint, deadline, active)?;
    let wire = format!(
        "GET {PATH} HTTP/1.1\r\nHost: {host}:{}\r\nUser-Agent: Cumo/0.1\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        endpoint.address.port()
    );
    session.send(wire.as_bytes())?;
    let head = crate::native_http::read_stream_head(&mut session)?;
    let metadata = crate::native_http::response_head(&head).ok_or(Error::InvalidResponse)?;
    let payload = read_body(&mut session, &metadata)?;
    Ok((metadata.status, payload))
}

pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() || !endpoint.is_unicast() {
        return vec![];
    }
    let deadline =
        (Instant::now() + Duration::from_secs(4)).min(crate::native_wire::deadline(timeout));
    let mut row = ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    };
    let mut notes = BTreeMap::<String, Vec<String>>::new();
    let exchange = get_root(endpoint, deadline, active);
    let (status, body) = match exchange {
        Ok(value) => value,
        Err(error) => {
            notes
                .entry("Bounded exchanges".into())
                .or_default()
                .push(format!("GET /: not assessed: {}", error.reason()));
            row.details = notes;
            return vec![row];
        }
    };
    notes
        .entry("Bounded exchanges".into())
        .or_default()
        .push(format!("GET /: HTTP {status}"));
    if status != 200 {
        notes
            .entry("Outcome".into())
            .or_default()
            .push("Root response was not HTTP 200; Elasticsearch version not assessed".into());
        row.details = notes;
        return vec![row];
    }
    let Some(raw_version) = version_number(&body) else {
        notes.entry("Outcome".into()).or_default().push(
            "Root JSON lacked a version.number string; not Elasticsearch-shaped for this check"
                .into(),
        );
        row.details = notes;
        return vec![row];
    };
    // Drop body immediately after extracting the version string.
    drop(body);
    let Some(parsed) = parse_semver(&raw_version) else {
        notes.entry("Outcome".into()).or_default().push(format!(
            "version.number {raw_version:?} was not a strict major.minor.patch triple"
        ));
        row.details = notes;
        return vec![row];
    };
    notes
        .entry("Advertised version".into())
        .or_default()
        .push(format!(
            "{}.{}.{}",
            parsed.major, parsed.minor, parsed.patch
        ));
    if in_cve_window(parsed) {
        row.status = "risk_indicator".into();
        row.severity = "medium".into();
        notes.entry("Outcome".into()).or_default().push(
            "version.number falls in the historical CVE-2015-1427 window (1.3.0-1.3.7 or 1.4.0-1.4.2); version-associated indicator only, not confirmed RCE"
                .into(),
        );
    } else {
        row.status = "observed".into();
        notes
            .entry("Outcome".into())
            .or_default()
            .push("version.number observed outside the historical CVE-2015-1427 window".into());
    }
    row.details = notes;
    vec![row]
}

#[cfg(test)]
#[path = "native_http_elasticsearch_version_tests.rs"]
mod tests;
