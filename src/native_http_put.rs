// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit-path HTTP PUT probe with fixed diagnostic body and best-effort DELETE cleanup.
use crate::{
    native_http::HeaderMetadata,
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::time::{Duration, Instant};

const PROBE_BODY: &[u8] = b"cumo-http-put-probe\n";
const BODY_LIMIT: usize = 65536;
const EVIDENCE: &str = "One operator-supplied absolute path receives PUT with only the fixed cumo-http-put-probe diagnostic body; host filesystem files are never read. A successful PUT (2xx) triggers one best-effort DELETE on the same path for cleanup. Only HTTP status outcomes and cleanup disposition are retained; response bodies, headers and cookies are discarded. PUT acceptance is an upload-capability observation only, not verified authorization, data retention, traversal or a confirmed vulnerability";
const RECOMMENDATION: &str = "Confirm whether PUT/DELETE should be enabled on this endpoint, restrict write methods at the application or reverse proxy, and review uploaded content handling";

pub fn validate_path(path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err("HTTP PUT probe path must be explicit when the probe is enabled".into());
    }
    if path.len() > 128
        || !path.starts_with('/')
        || path.starts_with("//")
        || path.contains('?')
        || !path.bytes().all(|byte| byte.is_ascii_graphic())
        || path.split('/').any(|segment| segment == "..")
    {
        return Err(
            "HTTP PUT probe path must be a unique absolute ASCII path of 1..128 bytes without queries, traversal or backslashes".into(),
        );
    }
    Ok(())
}

fn discard_body(session: &mut Session<'_>, metadata: &HeaderMetadata) -> Result<(), Error> {
    if matches!(metadata.status, 204 | 304) {
        return Ok(());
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
        session.until_eof(BODY_LIMIT)?;
        return Ok(());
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
        return Ok(());
    }
    match session.until_eof(BODY_LIMIT) {
        Ok(_) | Err(Error::InvalidResponse) => Ok(()),
        Err(error) => Err(error),
    }
}

fn exchange(
    endpoint: Endpoint<'_>,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    content_type: Option<&str>,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<u16, Error> {
    if !["PUT", "DELETE"].contains(&method)
        || !path.starts_with('/')
        || path.contains(['\r', '\n', ' '])
    {
        return Err(Error::InvalidResponse);
    }
    let host = crate::targets::authority(endpoint.host);
    if host.contains(['\r', '\n', ' ']) {
        return Err(Error::InvalidResponse);
    }
    let mut session = Session::connect(endpoint, deadline, active)?;
    let mut wire = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}:{}\r\nUser-Agent: Cumo/0.1\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
        endpoint.address.port()
    );
    if let Some(body) = body {
        wire.push_str(&format!("Content-Length: {}\r\n", body.len()));
        if let Some(mime) = content_type {
            wire.push_str(&format!("Content-Type: {mime}\r\n"));
        }
    }
    wire.push_str("\r\n");
    session.send(wire.as_bytes())?;
    if let Some(body) = body {
        session.send(body)?;
    }
    let head = crate::native_http::read_stream_head(&mut session)?;
    let metadata = crate::native_http::response_head(&head).ok_or(Error::InvalidResponse)?;
    discard_body(&mut session, &metadata)?;
    Ok(metadata.status)
}

pub fn run(
    endpoint: Endpoint<'_>,
    path: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() || !endpoint.is_unicast() {
        return vec![];
    }
    if validate_path(path).is_err() {
        return vec![crate::native_wire::failed(
            "native-http-put",
            "HTTP PUT upload capability probe",
            Error::InvalidResponse,
        )];
    }
    let deadline =
        (Instant::now() + Duration::from_secs(3)).min(crate::native_wire::deadline(timeout));
    let mut row = ResultRow {
        id: "native-http-put".into(),
        title: "HTTP PUT upload capability probe".into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    };
    let put = exchange(
        endpoint,
        "PUT",
        path,
        Some(PROBE_BODY),
        Some("text/plain"),
        deadline,
        active,
    );
    let put_status = match put {
        Ok(status) => status,
        Err(error) => {
            row.details
                .entry("Bounded exchanges".into())
                .or_default()
                .push(format!("PUT {path}: not assessed: {}", error.reason()));
            return vec![row];
        }
    };
    row.details
        .entry("Bounded exchanges".into())
        .or_default()
        .push(format!("PUT {path}: HTTP {put_status}"));
    if (200..=299).contains(&put_status) {
        row.status = "observed".into();
        let cleanup = exchange(endpoint, "DELETE", path, None, None, deadline, active);
        let cleanup_note = match cleanup {
            Ok(status) if (200..=299).contains(&status) => {
                format!("DELETE {path}: HTTP {status}; cleanup succeeded")
            }
            Ok(status) => format!("DELETE {path}: HTTP {status}; cleanup not confirmed"),
            Err(error) => format!(
                "DELETE {path}: not assessed: {}; cleanup not confirmed",
                error.reason()
            ),
        };
        row.details
            .entry("Cleanup disposition".into())
            .or_default()
            .push(cleanup_note);
    } else if matches!(put_status, 401 | 403 | 405 | 501 | 411) {
        row.details
            .entry("Outcome".into())
            .or_default()
            .push("PUT denied or unsupported on the selected path".into());
    } else {
        row.details
            .entry("Outcome".into())
            .or_default()
            .push(format!(
                "PUT returned HTTP {put_status}; upload capability not established"
            ));
    }
    vec![row]
}

#[cfg(test)]
#[path = "native_http_put_tests.rs"]
mod tests;
