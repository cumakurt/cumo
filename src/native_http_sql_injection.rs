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
const EVIDENCE: &str = "One explicit absolute path/query (operator-supplied or fixed /cumo_sqli_probe?id=1) receives bounded GETs on the selected host: a baseline plus, for each of a numeric (AND 1=1 / AND 1=2) and a single-quote string ('AND'1'='1 / 'AND'1'='2) context, the boolean-true probe twice and the boolean-false probe once. Only HTTP status and a bounded body-prefix hash are compared; response bodies are discarded and no result rows, table names or dumped data are kept. A body larger than 64 KiB is compared on a truncated prefix hash rather than failing. A stable true matching the baseline while false differs, in either context, is a boolean SQLi indicator only, not confirmed exploitability or data exposure. Time-based SLEEP/WAITFOR probes are never used";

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

/// Bounded summary of one probe response. The body itself is never retained: a stable prefix
/// hash plus the advertised length is enough to compare true/false/baseline outcomes.
#[derive(Clone, PartialEq, Eq)]
struct Sample {
    status: u16,
    /// Advertised body length (content-length) or bytes read for EOF/chunked framing.
    length: usize,
    /// Hash of the body prefix actually read, bounded to `BODY_LIMIT`.
    hash: String,
    /// The advertised body exceeded `BODY_LIMIT`, so only a prefix was hashed.
    truncated: bool,
}

/// Read and hash a bounded prefix of the body. A body larger than `BODY_LIMIT` is compared on a
/// truncated prefix hash rather than failing the whole check.
fn body_sample(
    session: &mut Session<'_>,
    metadata: &HeaderMetadata,
) -> Result<(usize, String, bool), Error> {
    if matches!(metadata.status, 204 | 304) {
        return Ok((0, crate::operations::hash(&[]), false));
    }
    if metadata.ambiguous.contains("content-length")
        || metadata.ambiguous.contains("transfer-encoding")
    {
        return Err(Error::InvalidResponse);
    }
    // Guarantee enough transport budget to read a full prefix even on large bodies.
    session.reserve(BODY_LIMIT + 32768, 2 * 1024 * 1024)?;
    if let Some(encoding) = metadata.headers.get("transfer-encoding") {
        if !encoding.eq_ignore_ascii_case("chunked") {
            return Err(Error::InvalidResponse);
        }
        let body = session.until_eof(BODY_LIMIT)?;
        return Ok((body.len(), crate::operations::hash(&body), false));
    }
    if let Some(length) = metadata.headers.get("content-length") {
        if length.is_empty() || !length.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(Error::InvalidResponse);
        }
        let length = length
            .parse::<usize>()
            .map_err(|_| Error::InvalidResponse)?;
        let prefix = length.min(BODY_LIMIT);
        let body = if prefix > 0 {
            session.exact(prefix)?
        } else {
            Vec::new()
        };
        return Ok((length, crate::operations::hash(&body), length > BODY_LIMIT));
    }
    match session.until_eof(BODY_LIMIT) {
        Ok(body) => Ok((body.len(), crate::operations::hash(&body), false)),
        Err(Error::InvalidResponse) => Ok((0, crate::operations::hash(&[]), false)),
        Err(error) => Err(error),
    }
}

fn exchange(
    endpoint: Endpoint<'_>,
    path: &str,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<Sample, Error> {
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
    let (length, hash, truncated) = body_sample(&mut session, &metadata)?;
    Ok(Sample {
        status: metadata.status,
        length,
        hash,
        truncated,
    })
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
    record_sample(&mut row, "baseline", &baseline);
    // Numeric and single-quote string contexts: a differential in either is an indicator. The
    // true probe is repeated so a one-off difference cannot look like a boolean split.
    let contexts = [
        ("numeric", "+AND+1%3D1", "+AND+1%3D2"),
        ("single-quote", "%27+AND+%271%27%3D%271", "%27+AND+%271%27%3D%272"),
    ];
    let mut indicator = false;
    for (label, true_suffix, false_suffix) in contexts {
        let (Ok(true_path), Ok(false_path)) =
            (with_suffix(base, true_suffix), with_suffix(base, false_suffix))
        else {
            continue;
        };
        let samples = [
            exchange(endpoint, &true_path, deadline, active),
            exchange(endpoint, &true_path, deadline, active),
            exchange(endpoint, &false_path, deadline, active),
        ];
        let mut resolved = Vec::with_capacity(3);
        for (probe, sample) in [
            (format!("{label} boolean-true #1"), &samples[0]),
            (format!("{label} boolean-true #2"), &samples[1]),
            (format!("{label} boolean-false"), &samples[2]),
        ] {
            match sample {
                Ok(value) => {
                    record_sample(&mut row, &probe, value);
                    resolved.push(value.clone());
                }
                Err(Error::Cancelled) => return Vec::new(),
                Err(error) => {
                    row.details
                        .entry("Bounded exchanges".into())
                        .or_default()
                        .push(format!("{probe}: not assessed: {}", error.reason()));
                }
            }
        }
        let [true_a, true_b, falsy] = resolved.as_slice() else {
            continue;
        };
        // Both true probes must be stable, match the baseline, and the false probe must differ.
        let stable_true = outcome_matches(true_a, true_b);
        let true_matches_base = outcome_matches(true_a, &baseline);
        let false_differs = !outcome_matches(falsy, true_a);
        if stable_true && true_matches_base && false_differs {
            indicator = true;
            row.details.entry("Outcome".into()).or_default().push(format!(
                "{label} context: stable boolean-true matched baseline while boolean-false differed; SQLi indicator only"
            ));
            break;
        }
    }
    if indicator {
        row.status = "risk_indicator".into();
        row.severity = "medium".into();
    } else {
        row.details
            .entry("Outcome".into())
            .or_default()
            .push("Boolean true/false responses did not establish a differential indicator".into());
    }
    vec![row]
}

/// Two outcomes are equal when their status and body-prefix hash match. Exact length is not
/// compared so dynamic trailing content (timestamps, tokens) does not mask a real differential.
fn outcome_matches(left: &Sample, right: &Sample) -> bool {
    left.status == right.status && left.hash == right.hash
}

fn record_sample(row: &mut ResultRow, label: &str, sample: &Sample) {
    let truncation = if sample.truncated { " (truncated)" } else { "" };
    row.details
        .entry("Bounded exchanges".into())
        .or_default()
        .push(format!(
            "{label}: HTTP {} length={}{truncation}",
            sample.status, sample.length
        ));
}

#[cfg(test)]
#[path = "native_http_sql_injection_tests.rs"]
mod tests;
