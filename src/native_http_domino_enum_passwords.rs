// SPDX-License-Identifier: AGPL-3.0-only
//! Domino HTTP names.nsf password-database enumeration with mandatory hash redaction.
//!
//! Fetches the People view and linked person documents using one explicit audit
//! Basic credential pair. Person display names may be retained; HTTP password
//! hash values are always replaced with `[redacted]`. ID-file bodies are never
//! downloaded.
use crate::{
    auth::AuditConfig,
    native_http::HeaderMetadata,
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

const ID: &str = "native-http-domino-enum-passwords";
const TITLE: &str = "Domino HTTP password-database advertisements";
const RECOMMENDATION: &str = "Restrict anonymous and broadly-authenticated access to names.nsf Person documents, rotate Internet passwords, and review Domino ACL exposure";
const EVIDENCE: &str = "One explicit audit HTTP Basic session against selected Domino names.nsf People view paths. At most 32 person display-name advertisements are retained; every HTTPPassword / dspHTTPPassword value is replaced with [redacted] before retention. Password hashes, ID-file bytes, cookies and raw document bodies never enter result rows. No ID download, write, form login mutation or returned-target follow-up.";
const REDACTED: &str = "[redacted]";
const VIEW_PATH: &str = "/names.nsf/People?OpenView";
const BODY_LIMIT: usize = 65536;
const MAX_ADS: usize = 32;
const MAX_DOCS: usize = 32;

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "Domino HTTP password-database advertisements were not assessed: {reason}. No password hash was retained"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

pub fn validate_audit(audit: &AuditConfig) -> Result<(), String> {
    if !audit.enabled
        || audit.factory_defaults
        || audit.usernames.len() != 1
        || audit.passwords.len() != 1
        || audit.usernames[0].is_empty()
        || [&audit.usernames[0], &audit.passwords[0]]
            .iter()
            .any(|value| value.len() > 256 || value.chars().any(char::is_control))
    {
        return Err(
            "Domino HTTP password enumeration requires an enabled audit with exactly one username/password pair and factory defaults disabled"
                .into(),
        );
    }
    Ok(())
}

fn basic_header(username: &str, password: &str) -> Result<String, Error> {
    let mut raw = Vec::with_capacity(username.len() + password.len() + 1);
    raw.extend(username.as_bytes());
    raw.push(b':');
    raw.extend(password.as_bytes());
    if raw.len() > 512 {
        return Err(Error::ByteLimit);
    }
    Ok(format!("Basic {}", crate::digest::base64_encode(&raw)))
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
        return session.until_eof(BODY_LIMIT);
    }
    if let Some(length) = metadata.headers.get("content-length") {
        if length.is_empty() || !length.bytes().all(|b| b.is_ascii_digit()) {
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
    match session.until_eof(BODY_LIMIT) {
        Ok(body) => Ok(body),
        Err(Error::InvalidResponse) => Ok(Vec::new()),
        Err(error) => Err(error),
    }
}

fn get(
    endpoint: Endpoint<'_>,
    path: &str,
    authorization: &str,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<(u16, String), Error> {
    if !path.starts_with('/') || path.contains(['\r', '\n', ' ']) {
        return Err(Error::InvalidResponse);
    }
    let host = crate::targets::authority(endpoint.host);
    if host.contains(['\r', '\n', ' ']) {
        return Err(Error::InvalidResponse);
    }
    let mut session = Session::connect(endpoint, deadline, active)?;
    let wire = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}:{}\r\nUser-Agent: Cumo/0.1\r\nAccept: */*\r\nAuthorization: {authorization}\r\nConnection: close\r\n\r\n",
        endpoint.address.port()
    );
    session.send(wire.as_bytes())?;
    let head = crate::native_http::read_stream_head(&mut session)?;
    let metadata = crate::native_http::response_head(&head).ok_or(Error::InvalidResponse)?;
    let body = read_body(&mut session, &metadata)?;
    let text = String::from_utf8_lossy(&body).into_owned();
    Ok((metadata.status, text))
}

fn input_value<'a>(body: &'a str, name: &str) -> Option<&'a str> {
    let pattern = format!("name=\"{name}\"");
    let at = body.find(&pattern)?;
    let slice = &body[at..];
    let value_at = slice.find("value=\"")?;
    let rest = &slice[value_at + 7..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

/// Extract person document links that open Domino documents.
pub fn document_links(body: &str) -> Vec<String> {
    let mut links = BTreeSet::new();
    let mut rest = body;
    while let Some(start) = rest.find("href=\"") {
        rest = &rest[start + 6..];
        let Some(end) = rest.find('"') else {
            break;
        };
        let link = &rest[..end];
        rest = &rest[end + 1..];
        if link.contains("?OpenDocument") || link.contains("?opendocument") {
            let normalized = if link.starts_with('/') {
                link.to_owned()
            } else if let Some(stripped) = link.strip_prefix("./") {
                format!("/names.nsf/{stripped}")
            } else if !link.contains("://") {
                format!("/names.nsf/{link}")
            } else {
                continue;
            };
            if normalized.len() <= 256 && !normalized.contains(['\r', '\n', ' ']) {
                links.insert(normalized);
            }
        }
        if links.len() >= MAX_DOCS {
            break;
        }
    }
    links.into_iter().take(MAX_DOCS).collect()
}

/// Classify a person document; hashes are detected then discarded.
pub fn person_advertisement(body: &str) -> Option<String> {
    let full_name = input_value(body, "FullName")
        .or_else(|| input_value(body, "fullname"))
        .unwrap_or("")
        .trim();
    if full_name.is_empty() || full_name.len() > 128 || full_name.chars().any(char::is_control) {
        return None;
    }
    let name = full_name
        .rsplit(';')
        .next()
        .unwrap_or(full_name)
        .trim()
        .to_owned();
    let hash = input_value(body, "HTTPPassword")
        .or_else(|| input_value(body, "dspHTTPPassword"))
        .unwrap_or("")
        .trim()
        .trim_matches(|c| c == '(' || c == ')');
    if hash.is_empty() {
        return None;
    }
    // Detect hash presence only; never retain hash bytes.
    let _ = hash;
    Some(format!("{name}: {REDACTED}"))
}

fn exchange(
    endpoint: Endpoint<'_>,
    username: &str,
    password: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let deadline = Instant::now() + timeout.min(Duration::from_secs(3));
    let authorization = basic_header(username, password)?;
    let (status, view) = get(endpoint, VIEW_PATH, &authorization, deadline, active)?;
    if status == 401 {
        return Ok(unassessed("HTTP Basic authentication was rejected"));
    }
    if status != 200 {
        return Ok(unassessed(&format!("People view returned HTTP {status}")));
    }
    let links = document_links(&view);
    if links.is_empty() {
        // Some fixtures embed person fields directly in the view body.
        if let Some(ad) = person_advertisement(&view) {
            let mut details = BTreeMap::new();
            details.insert("Password advertisements".into(), vec![ad]);
            return Ok(ResultRow {
                id: ID.into(),
                title: TITLE.into(),
                status: "risk_indicator".into(),
                severity: "high".into(),
                details,
                evidence: EVIDENCE.into(),
                recommendation: RECOMMENDATION.into(),
            });
        }
        return Ok(unassessed(
            "People view did not advertise OpenDocument person links",
        ));
    }
    let mut ads = Vec::new();
    for link in links {
        if !active() || Instant::now() >= deadline || ads.len() >= MAX_ADS {
            break;
        }
        let (status, body) = get(endpoint, &link, &authorization, deadline, active)?;
        if status != 200 {
            continue;
        }
        if let Some(ad) = person_advertisement(&body) {
            ads.push(ad);
        }
    }
    if ads.is_empty() {
        return Ok(unassessed(
            "no person documents with HTTP password fields were returned",
        ));
    }
    ads.truncate(MAX_ADS);
    let mut details = BTreeMap::new();
    details.insert("Password advertisements".into(), ads);
    details.insert(
        "Redaction".into(),
        vec!["HTTP password hashes replaced with [redacted]; ID files not downloaded".into()],
    );
    Ok(ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "risk_indicator".into(),
        severity: "high".into(),
        details,
        evidence: EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
    })
}

pub fn run(
    endpoint: Endpoint<'_>,
    audit: &AuditConfig,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() || !endpoint.is_unicast() {
        return vec![];
    }
    if validate_audit(audit).is_err() {
        return vec![unassessed(
            "enabled audit with exactly one username/password pair is required",
        )];
    }
    let username = audit.usernames[0].as_str();
    let password = audit.passwords[0].as_str();
    match exchange(endpoint, username, password, timeout, active) {
        Ok(row) => {
            let encoded = serde_json::to_string(&row).unwrap_or_default();
            if !password.is_empty() && encoded.contains(password) {
                return vec![unassessed(
                    "credential reflection was rejected before retention",
                )];
            }
            vec![row]
        }
        Err(error) => vec![crate::native_wire::failed(ID, TITLE, error)],
    }
}

#[cfg(test)]
#[path = "native_http_domino_enum_passwords_tests.rs"]
mod tests;
