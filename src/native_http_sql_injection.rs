// SPDX-License-Identifier: AGPL-3.0-only
//! Boolean SQLi indicator on one explicit path/query; no data dump and no time-based waits.
use crate::{
    native_http::HeaderMetadata,
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::time::{Duration, Instant};

const ID: &str = "native-http-sql-injection";
const TITLE: &str = "HTTP boolean SQL injection indicator";
const DEFAULT_PATH: &str = "/cumo_sqli_probe?id=1";
const BODY_LIMIT: usize = 65536;
const RECOMMENDATION: &str = "Use parameterized queries, reject unexpected boolean operators in identifiers, and independently verify application input handling";
const EVIDENCE: &str = "One explicit absolute path/query (operator-supplied or fixed /cumo_sqli_probe?id=1) receives three bounded GETs on the selected host: baseline, boolean-true (AND 1=1), and boolean-false (AND 1=2). Only HTTP status and body-length advertisements are retained; response bodies are discarded and no result rows, table names or dumped data are kept. Differing true/false outcomes after a stable baseline are a boolean SQLi indicator only, not confirmed exploitability or data exposure. Time-based SLEEP/WAITFOR probes are never used";

pub fn validate_path(path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Ok(());
    }
    if path.len() > 256
        || !path.starts_with('/')
        || path.starts_with("//")
        || path.contains(['\r', '\n', ' ', '#'])
        || !path
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'\\' && byte != b'"' && byte != b'\'')
        || path.split('/').any(|segment| segment == "..")
        || path.matches('?').count() > 1
    {
        return Err(
            "HTTP SQL injection path must be a unique absolute ASCII path of 1..256 bytes with at most one query string and without traversal, quotes or whitespace".into(),
        );
    }
    Ok(())
}

fn effective_path(path: &str) -> &str {
    if path.is_empty() { DEFAULT_PATH } else { path }
}

fn with_suffix(path: &str, suffix: &str) -> Result<String, Error> {
    if path.contains(['\r', '\n', ' ']) || !path.starts_with('/') {
        return Err(Error::InvalidResponse);
    }
    if path.contains('?') {
        Ok(format!("{path}{suffix}"))
    } else {
        Ok(format!("{path}?cumo=1{suffix}"))
    }
}

fn discard_body(session: &mut Session<'_>, metadata: &HeaderMetadata) -> Result<usize, Error> {
    if matches!(metadata.status, 204 | 304) {
        return Ok(0);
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
        return Ok(session.until_eof(BODY_LIMIT)?.len());
    }
    if let Some(length) = metadata.headers.get("content-length") {
        if length.is_empty() || !length.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(Error::InvalidResponse);
        }
        let length = length
            .parse::<usize>()
            .map_err(|_| Error::InvalidResponse)?;
        if length > BODY_LIMIT {
            return Err(Error::ByteLimit);
        }
        if length > 0 {
            session.exact(length)?;
        }
        return Ok(length);
    }
    match session.until_eof(BODY_LIMIT) {
        Ok(body) => Ok(body.len()),
        Err(Error::InvalidResponse) => Ok(0),
        Err(error) => Err(error),
    }
}

fn exchange(
    endpoint: Endpoint<'_>,
    path: &str,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<(u16, usize), Error> {
    if !path.starts_with('/') || path.contains(['\r', '\n', ' ']) {
        return Err(Error::InvalidResponse);
    }
    let host = crate::targets::authority(endpoint.host);
    if host.contains(['\r', '\n', ' ']) {
        return Err(Error::InvalidResponse);
    }
    let mut session = Session::connect(endpoint, deadline, active)?;
    let wire = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}:{}\r\nUser-Agent: Cumo/0.1\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        endpoint.address.port()
    );
    session.send(wire.as_bytes())?;
    let head = crate::native_http::read_stream_head(&mut session)?;
    let metadata = crate::native_http::response_head(&head).ok_or(Error::InvalidResponse)?;
    let length = discard_body(&mut session, &metadata)?;
    Ok((metadata.status, length))
}

pub fn run(
    endpoint: Endpoint<'_>,
    path: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() || !endpoint.is_unicast() {
        return Vec::new();
    }
    if validate_path(path).is_err() {
        return vec![crate::native_wire::failed(
            ID,
            TITLE,
            Error::InvalidResponse,
        )];
    }
    let base = effective_path(path);
    let deadline =
        (Instant::now() + Duration::from_secs(3)).min(crate::native_wire::deadline(timeout));
    let mut row = ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    };
    row.details
        .entry("Probe path".into())
        .or_default()
        .push(base.into());
    let true_path = match with_suffix(base, "+AND+1%3D1") {
        Ok(value) => value,
        Err(_) => return vec![row],
    };
    let false_path = match with_suffix(base, "+AND+1%3D2") {
        Ok(value) => value,
        Err(_) => return vec![row],
    };
    let baseline = match exchange(endpoint, base, deadline, active) {
        Ok(value) => value,
        Err(Error::Cancelled) => return Vec::new(),
        Err(error) => {
            row.details
                .entry("Bounded exchanges".into())
                .or_default()
                .push(format!("baseline: not assessed: {}", error.reason()));
            return vec![row];
        }
    };
    let truth = match exchange(endpoint, &true_path, deadline, active) {
        Ok(value) => value,
        Err(error) => {
            row.details
                .entry("Bounded exchanges".into())
                .or_default()
                .push(format!("boolean-true: not assessed: {}", error.reason()));
            return vec![row];
        }
    };
    let falsy = match exchange(endpoint, &false_path, deadline, active) {
        Ok(value) => value,
        Err(error) => {
            row.details
                .entry("Bounded exchanges".into())
                .or_default()
                .push(format!("boolean-false: not assessed: {}", error.reason()));
            return vec![row];
        }
    };
    row.details
        .entry("Bounded exchanges".into())
        .or_default()
        .extend([
            format!("baseline: HTTP {} length={}", baseline.0, baseline.1),
            format!("boolean-true: HTTP {} length={}", truth.0, truth.1),
            format!("boolean-false: HTTP {} length={}", falsy.0, falsy.1),
        ]);
    let true_matches_base = truth.0 == baseline.0 && truth.1 == baseline.1;
    let false_differs = falsy.0 != truth.0 || falsy.1 != truth.1;
    if true_matches_base && false_differs {
        row.status = "risk_indicator".into();
        row.severity = "medium".into();
        row.details.entry("Outcome".into()).or_default().push(
            "Boolean-true matched baseline while boolean-false differed; SQLi indicator only"
                .into(),
        );
    } else {
        row.details
            .entry("Outcome".into())
            .or_default()
            .push("Boolean true/false responses did not establish a differential indicator".into());
    }
    vec![row]
}

#[cfg(test)]
#[path = "native_http_sql_injection_tests.rs"]
mod tests;
