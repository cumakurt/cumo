// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded remote-file-include indicator via fixed external URL token reflection.
//!
//! Probes only the selected host. The fixed `http://cumo.invalid/...` token is a
//! reflection marker; this module never fetches third-party attacker content.
use crate::{
    native_http::HeaderMetadata,
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    io::Read,
    time::{Duration, Instant},
};

const ID: &str = "native-http-rfi-spider";
const TITLE: &str = "HTTP remote file include reflection indicator";
const PATH: &str = "/cumo_rfi_probe";
const PARAM: &str = "file";
const TOKEN_LEN: usize = 12;
const BODY_LIMIT: usize = 65536;
const RECOMMENDATION: &str = "Disable remote URL inclusion in application parameters, restrict outbound fetches from the web tier, and independently verify input validation";
const EVIDENCE: &str = "One control GET on /cumo_rfi_probe without an include parameter and one probe GET that sets file= to a fixed http://cumo.invalid/rfi-<token> URL on the selected host only. Response bodies are scanned solely for reflection of that correlation token and then discarded. No third-party fetch of attacker-controlled content is performed by this check; any outbound fetch is initiated only by the selected peer if vulnerable. Token reflection after a clean control is an RFI-indicator observation only, not confirmed remote code execution or file disclosure";

fn token() -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut bytes = [0u8; TOKEN_LEN];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .is_err()
    {
        return "cumoRfiToken0".into();
    }
    bytes
        .iter()
        .map(|&byte| ALPHABET[byte as usize % ALPHABET.len()] as char)
        .collect()
}

fn probe_url(token: &str) -> String {
    format!("http://cumo.invalid/rfi-{token}")
}

fn discard_body(session: &mut Session<'_>, metadata: &HeaderMetadata) -> Result<Vec<u8>, Error> {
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
        return session.until_eof(BODY_LIMIT);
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
        return if length == 0 {
            Ok(Vec::new())
        } else {
            session.exact(length)
        };
    }
    session.until_eof(BODY_LIMIT).or_else(|error| {
        if error == Error::InvalidResponse {
            Ok(Vec::new())
        } else {
            Err(error)
        }
    })
}

fn exchange(
    endpoint: Endpoint<'_>,
    path_and_query: &str,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<(u16, Vec<u8>), Error> {
    if !path_and_query.starts_with('/') || path_and_query.contains(['\r', '\n', ' ']) {
        return Err(Error::InvalidResponse);
    }
    let host = crate::targets::authority(endpoint.host);
    if host.contains(['\r', '\n', ' ']) {
        return Err(Error::InvalidResponse);
    }
    let mut session = Session::connect(endpoint, deadline, active)?;
    let wire = format!(
        "GET {path_and_query} HTTP/1.1\r\nHost: {host}:{}\r\nUser-Agent: Cumo/0.1\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        endpoint.address.port()
    );
    session.send(wire.as_bytes())?;
    let head = crate::native_http::read_stream_head(&mut session)?;
    let metadata = crate::native_http::response_head(&head).ok_or(Error::InvalidResponse)?;
    let body = discard_body(&mut session, &metadata)?;
    Ok((metadata.status, body))
}

fn reflects(body: &[u8], token: &str) -> bool {
    let Ok(text) = std::str::from_utf8(body) else {
        return body
            .windows(token.len())
            .any(|window| window == token.as_bytes());
    };
    text.contains(token)
}

pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() || !endpoint.is_unicast() {
        return Vec::new();
    }
    let deadline =
        (Instant::now() + Duration::from_secs(3)).min(crate::native_wire::deadline(timeout));
    let marker = token();
    let mut row = ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    };
    let control = exchange(endpoint, PATH, deadline, active);
    let (control_status, control_body) = match control {
        Ok(value) => value,
        Err(Error::Cancelled) => return Vec::new(),
        Err(error) => {
            row.details
                .entry("Bounded exchanges".into())
                .or_default()
                .push(format!("GET {PATH}: not assessed: {}", error.reason()));
            return vec![row];
        }
    };
    row.details
        .entry("Bounded exchanges".into())
        .or_default()
        .push(format!("GET {PATH}: HTTP {control_status}"));
    if reflects(&control_body, &marker) {
        row.details
            .entry("Outcome".into())
            .or_default()
            .push("Control response already contained the correlation token; probe skipped".into());
        return vec![row];
    }
    let url = probe_url(&marker);
    let probe_path = format!("{PATH}?{PARAM}={}", {
        let mut encoded = String::new();
        for byte in url.bytes() {
            match byte {
                b'a'..=b'z'
                | b'A'..=b'Z'
                | b'0'..=b'9'
                | b'-'
                | b'_'
                | b'.'
                | b'~'
                | b':'
                | b'/' => encoded.push(byte as char),
                _ => encoded.push_str(&format!("%{byte:02X}")),
            }
        }
        encoded
    });
    let probe = exchange(endpoint, &probe_path, deadline, active);
    let (probe_status, probe_body) = match probe {
        Ok(value) => value,
        Err(error) => {
            row.details
                .entry("Bounded exchanges".into())
                .or_default()
                .push(format!("GET RFI probe: not assessed: {}", error.reason()));
            return vec![row];
        }
    };
    row.details
        .entry("Bounded exchanges".into())
        .or_default()
        .push(format!("GET RFI probe: HTTP {probe_status}"));
    if reflects(&probe_body, &marker) {
        row.status = "risk_indicator".into();
        row.severity = "medium".into();
        row.details.entry("Outcome".into()).or_default().push(
            "Probe response reflected the fixed external URL correlation token after a clean control"
                .into(),
        );
    } else {
        row.details
            .entry("Outcome".into())
            .or_default()
            .push("No correlation-token reflection observed; RFI indicator not established".into());
    }
    // Drop bodies; retain only status/outcome metadata already recorded.
    let _ = (control_body, probe_body);
    vec![row]
}

#[cfg(test)]
#[path = "native_http_rfi_spider_tests.rs"]
mod tests;
