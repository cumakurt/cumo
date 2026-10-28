// SPDX-License-Identifier: AGPL-3.0-only
//! WordPress REST API date-parameter mutation indicator (CVE-2017-1001000 associated).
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

const POSTS_PATH: &str = "/index.php/wp-json/wp/v2/posts/";
const MISSING_PATH: &str = "/cumo-missing-wp-rest-posts";
const MAX_BODY: usize = 32 * 1024;
const EVIDENCE: &str = "Bounded WordPress REST posts listing gates a missing-path control and one date/id query POST on the first returned post identifier. Only HTTP status outcomes are retained; JSON listing fields used for routing are discarded after parsing and response bodies are never stored. A POST HTTP 200 after controls is a CVE-2017-1001000-associated content-injection indicator only, not confirmed exploitability, post modification or installed patch status";
const RECOMMENDATION: &str = "Upgrade WordPress and REST API components, restrict unauthenticated post mutations, and independently verify whether content injection is possible";

fn query_component(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b':' => {
                encoded.push(byte as char);
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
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

fn exchange(
    endpoint: Endpoint<'_>,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    content_type: Option<&str>,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<(u16, Vec<u8>), Error> {
    if !["GET", "POST"].contains(&method) || !path.starts_with('/') || path.contains(['\r', '\n']) {
        return Err(Error::InvalidResponse);
    }
    let host = crate::targets::authority(endpoint.host);
    if host.contains(['\r', '\n', ' ']) {
        return Err(Error::InvalidResponse);
    }
    let mut session = Session::connect(endpoint, deadline, active)?;
    let mut wire = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}:{}\r\nUser-Agent: Cumo/0.1\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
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
    let payload = discard_body(&mut session, &metadata)?;
    Ok((metadata.status, payload))
}

fn first_post_id_date(body: &[u8]) -> Option<(String, String)> {
    if body.len() > MAX_BODY {
        return None;
    }
    let value = crate::native_json::parse(body)?;
    let posts = value.as_array()?;
    let first = posts.first()?;
    let id = match first.get("id")? {
        Value::Number(number) => number.as_u64()?.to_string(),
        Value::String(text)
            if !text.is_empty() && text.len() <= 32 && text.bytes().all(|b| b.is_ascii_digit()) =>
        {
            text.clone()
        }
        _ => return None,
    };
    let date = first.get("date")?.as_str()?;
    if date.is_empty()
        || date.len() > 64
        || !date
            .bytes()
            .all(|byte| byte.is_ascii() && (byte.is_ascii_graphic() || byte == b' '))
    {
        return None;
    }
    Some((id, date.into()))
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
        id: "native-http-wp-rest-date".into(),
        title: "WordPress REST date-parameter mutation indicator".into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    };
    let mut notes = BTreeMap::<String, Vec<String>>::new();
    let listing = exchange(endpoint, "GET", POSTS_PATH, None, None, deadline, active);
    let (list_status, list_body) = match listing {
        Ok(value) => value,
        Err(error) => {
            notes
                .entry("Bounded exchanges".into())
                .or_default()
                .push(format!("GET posts index: not assessed: {}", error.reason()));
            row.details = notes;
            return vec![row];
        }
    };
    notes
        .entry("Bounded exchanges".into())
        .or_default()
        .push(format!("GET posts index: HTTP {list_status}"));
    if list_status != 200 {
        row.details = notes;
        return vec![row];
    }
    let Some((post_id, post_date)) = first_post_id_date(&list_body) else {
        notes
            .entry("Outcome".into())
            .or_default()
            .push("Posts index did not expose a bounded first-post id and date".into());
        row.details = notes;
        return vec![row];
    };
    let missing = exchange(endpoint, "GET", MISSING_PATH, None, None, deadline, active);
    let missing_status = match missing {
        Ok((status, _)) => status,
        Err(error) => {
            notes
                .entry("Bounded exchanges".into())
                .or_default()
                .push(format!(
                    "GET missing-path control: not assessed: {}",
                    error.reason()
                ));
            row.details = notes;
            return vec![row];
        }
    };
    notes
        .entry("Bounded exchanges".into())
        .or_default()
        .push(format!("GET missing-path control: HTTP {missing_status}"));
    if missing_status == 200 {
        row.status = "observed".into();
        notes.entry("Outcome".into()).or_default().push(
            "Missing-path control returned HTTP 200; catch-all routing prevents assessment".into(),
        );
        row.details = notes;
        return vec![row];
    }
    let post_path = format!(
        "/index.php/wp-json/wp/v2/posts/{post_id}/?id={}abc&date={}",
        query_component(&post_id),
        query_component(&post_date)
    );
    let mutation = exchange(
        endpoint,
        "POST",
        &post_path,
        Some(b"{}"),
        Some("application/json"),
        deadline,
        active,
    );
    let mutation_status = match mutation {
        Ok((status, _)) => status,
        Err(error) => {
            notes
                .entry("Bounded exchanges".into())
                .or_default()
                .push(format!(
                    "POST date/id probe: not assessed: {}",
                    error.reason()
                ));
            row.details = notes;
            return vec![row];
        }
    };
    notes
        .entry("Bounded exchanges".into())
        .or_default()
        .push(format!("POST date/id probe: HTTP {mutation_status}"));
    if mutation_status == 200 {
        row.status = "risk_indicator".into();
        row.severity = "medium".into();
        notes
            .entry("Outcome".into())
            .or_default()
            .push("POST returned HTTP 200 after listing and missing-path controls".into());
    } else {
        row.status = "observed".into();
        notes
            .entry("Outcome".into())
            .or_default()
            .push("POST did not return HTTP 200; injection indicator not established".into());
    }
    row.details = notes;
    vec![row]
}

#[cfg(test)]
#[path = "native_http_wp_rest_date_tests.rs"]
mod tests;
