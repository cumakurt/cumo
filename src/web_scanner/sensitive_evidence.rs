// SPDX-License-Identifier: AGPL-3.0-only
//! Redacted, bounded evidence extraction for sensitive discovery findings.

use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

/// Maximum number of leading bytes inspected for content-signature detection.
const INSPECTION_CAP: usize = 4096;
/// Maximum number of body bytes stored in `body_prefix`.
const PREFIX_CAP: usize = 256;
/// Maximum number of bytes stored for a single response header value.
const HEADER_VALUE_CAP: usize = 512;

const REDACTED: &str = "<redacted>";

const ALLOWED_HEADERS: [&str; 7] = [
    "content-type",
    "content-length",
    "last-modified",
    "etag",
    "location",
    "server",
    "www-authenticate",
];

/// Key fragments that mark a key/value pair as sensitive. Matching is
/// case-insensitive and substring-based, as required by the evidence standard.
const SENSITIVE_KEY_FRAGMENTS: [&str; 12] = [
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "app_key",
    "private_key",
    "private key",
    "authorization",
    "cookie",
    "connection_string",
];

/// Coarse classification of a candidate body derived from its magic bytes or
/// leading content. Never derived from the full body.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentSignature {
    Zip,
    Sqlite,
    Pem,
    Json,
    Xml,
    Sql,
    Log,
    Html,
    PlainText,
    Binary,
    Unknown,
}

/// Redacted and bounded evidence for a single sensitive discovery candidate.
///
/// The full response body is never stored; only its digest and, for text-like
/// content, a short redacted prefix.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub status: u16,
    pub content_type: Option<String>,
    pub content_length: usize,
    pub content_signature: ContentSignature,
    pub body_sha256: String,
    pub body_prefix: Option<String>,
    pub response_headers: Vec<(String, String)>,
    pub truncated: bool,
}

impl Evidence {
    /// Validate bounded, redacted evidence before it is serialized.
    ///
    /// The check rejects unknown header names, oversized values, malformed
    /// digests and any prefix that still contains an unredacted key/value secret.
    pub fn validate(&self) -> Result<(), String> {
        if !(100..=599).contains(&self.status)
            || self.content_length > 32 * 1024 * 1024
            || self.body_sha256.len() != 64
            || !self
                .body_sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || self.response_headers.len() > ALLOWED_HEADERS.len()
        {
            return Err("Invalid sensitive discovery evidence envelope".into());
        }
        if let Some(content_type) = &self.content_type
            && (content_type.len() > HEADER_VALUE_CAP || content_type.chars().any(char::is_control))
        {
            return Err("Invalid sensitive discovery content type".into());
        }
        for (name, value) in &self.response_headers {
            if !ALLOWED_HEADERS.contains(&name.as_str())
                || value.len() > HEADER_VALUE_CAP
                || value.chars().any(char::is_control)
            {
                return Err("Invalid sensitive discovery response header".into());
            }
        }
        if let Some(prefix) = &self.body_prefix
            && (prefix.len() > 4 * PREFIX_CAP
                || prefix.chars().any(char::is_control)
                || contains_unredacted_secret(prefix))
        {
            return Err("Sensitive discovery evidence prefix is not redacted".into());
        }
        Ok(())
    }
}

/// Extracts redacted evidence from a response.
///
/// Header names are lower-cased and filtered through an allow-list; values
/// containing control characters are dropped and the rest are capped at
/// [`HEADER_VALUE_CAP`] bytes. Cookie, `Set-Cookie` and `Authorization` values
/// are never stored because those names are not allow-listed.
pub fn extract(status: u16, headers: &[(String, String)], body: &[u8]) -> Evidence {
    let response_headers = sanitize_headers(headers);
    let content_type = response_headers
        .iter()
        .find(|(name, _)| name == "content-type")
        .map(|(_, value)| value.clone());
    let content_signature = detect_signature(body);
    let body_prefix = build_body_prefix(content_signature, body);
    let prefix_cut = body_prefix.is_some() && body.len() > PREFIX_CAP;
    let pem_payload_cut = content_signature == ContentSignature::Pem && pem_body_has_payload(body);
    Evidence {
        status,
        content_type,
        content_length: body.len(),
        content_signature,
        body_sha256: hex(&crate::digest::sha256(body)),
        body_prefix,
        response_headers,
        truncated: body.len() > INSPECTION_CAP || prefix_cut || pem_payload_cut,
    }
}

pub(super) fn sanitize_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .filter_map(|(name, value)| {
            if name.chars().any(char::is_control) {
                return None;
            }
            let name = name.to_ascii_lowercase();
            if !ALLOWED_HEADERS.contains(&name.as_str()) {
                return None;
            }
            if value.chars().any(char::is_control) {
                return None;
            }
            let value = value.trim();
            let value = if name == "location" {
                redact_location(value)
            } else {
                truncate_utf8(value, HEADER_VALUE_CAP).to_string()
            };
            Some((name, value))
        })
        .collect()
}

/// Strip credentials and query/fragment data from a redirect target.
pub(super) fn redact_location(value: &str) -> String {
    let without_fragment = value.split('#').next().unwrap_or_default();
    let without_query = without_fragment.split('?').next().unwrap_or_default();
    let without_userinfo = strip_userinfo(without_query);
    truncate_utf8(&without_userinfo, HEADER_VALUE_CAP).to_string()
}

fn strip_userinfo(value: &str) -> String {
    let start = if let Some(index) = value.find("://") {
        index + 3
    } else if value.starts_with("//") {
        2
    } else {
        return value.to_owned();
    };
    let authority_end = value[start..]
        .find('/')
        .map(|offset| start + offset)
        .unwrap_or(value.len());
    let Some(at) = value[start..authority_end].rfind('@') else {
        return value.to_owned();
    };
    format!("{}{}", &value[..start], &value[start + at + 1..])
}

pub(super) fn contains_unredacted_secret(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut search = 0usize;
    while let Some((_, match_end)) = find_next_sensitive(bytes, search) {
        if let Some((value_start, value_end)) = sensitive_value_range(bytes, match_end)
            && value_end > value_start
        {
            // Control characters are escaped to `\n`/`\t` after redaction, so
            // the escaped line break marks the end of the value here.
            let value = text[value_start..value_end]
                .split('\\')
                .next()
                .unwrap_or_default();
            if !value.eq_ignore_ascii_case(REDACTED) {
                return true;
            }
        }
        search = match_end;
    }
    false
}

pub(super) fn truncate_utf8(value: &str, max_bytes: usize) -> &str {
    if value.len() <= max_bytes {
        return value;
    }
    let mut end = max_bytes;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn detect_signature(body: &[u8]) -> ContentSignature {
    if body.is_empty() {
        return ContentSignature::Unknown;
    }
    let sample = &body[..body.len().min(INSPECTION_CAP)];
    if sample.starts_with(b"PK\x03\x04") {
        return ContentSignature::Zip;
    }
    if sample.starts_with(b"SQLite format 3") {
        return ContentSignature::Sqlite;
    }
    if pem_header(sample).is_some() {
        return ContentSignature::Pem;
    }
    if !is_probably_text(sample) {
        return ContentSignature::Binary;
    }
    let text = std::str::from_utf8(sample).unwrap_or_default();
    let trimmed = trim_leading_http(text);
    if trimmed.is_empty() {
        return ContentSignature::Unknown;
    }
    if starts_with_ignore_ascii_case(trimmed, "<!doctype")
        || starts_with_ignore_ascii_case(trimmed, "<html")
    {
        return ContentSignature::Html;
    }
    if starts_with_ignore_ascii_case(trimmed, "<?xml") {
        return ContentSignature::Xml;
    }
    if looks_like_json(trimmed, sample) {
        return ContentSignature::Json;
    }
    if looks_like_sql(trimmed) {
        return ContentSignature::Sql;
    }
    if looks_like_log(trimmed) {
        return ContentSignature::Log;
    }
    if trimmed.starts_with('<') {
        return ContentSignature::Xml;
    }
    ContentSignature::PlainText
}

fn trim_leading_http(text: &str) -> &str {
    text.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
}

fn starts_with_ignore_ascii_case(text: &str, prefix: &str) -> bool {
    text.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

fn is_probably_text(sample: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(sample) else {
        return false;
    };
    if text.is_empty() || text.contains('\0') {
        return false;
    }
    let mut controls = 0usize;
    let mut total = 0usize;
    for ch in text.chars() {
        total += 1;
        if ch.is_control() && !matches!(ch, '\n' | '\r' | '\t') {
            controls += 1;
        }
    }
    controls * 20 <= total
}

fn pem_header(sample: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(sample).ok()?;
    let trimmed = trim_leading_http(text);
    if !trimmed.starts_with("-----BEGIN") {
        return None;
    }
    let line_end = trimmed.find(['\r', '\n']).unwrap_or(trimmed.len());
    Some(&trimmed[..line_end])
}

fn pem_body_has_payload(body: &[u8]) -> bool {
    let sample = &body[..body.len().min(INSPECTION_CAP)];
    let Some(text) = std::str::from_utf8(sample).ok() else {
        return true;
    };
    let trimmed = trim_leading_http(text);
    let line_end = trimmed.find(['\r', '\n']).unwrap_or(trimmed.len());
    !trimmed[line_end..].trim().is_empty()
}

fn looks_like_json(trimmed: &str, sample: &[u8]) -> bool {
    if !(trimmed.starts_with('{') || trimmed.starts_with('[')) {
        return false;
    }
    matches!(
        serde_json::from_slice::<serde_json::Value>(sample),
        Ok(serde_json::Value::Object(_) | serde_json::Value::Array(_))
    )
}

fn looks_like_sql(trimmed: &str) -> bool {
    if trimmed.starts_with("--") || trimmed.starts_with("/*") {
        return true;
    }
    const KEYWORDS: [&str; 12] = [
        "select ",
        "insert into ",
        "insert ",
        "update ",
        "delete from ",
        "create table ",
        "create ",
        "drop table ",
        "drop ",
        "alter table ",
        "begin transaction",
        "pragma ",
    ];
    let lower = trimmed.to_ascii_lowercase();
    KEYWORDS.iter().any(|keyword| lower.starts_with(keyword))
}

fn looks_like_log(trimmed: &str) -> bool {
    let text = trimmed.strip_prefix('[').unwrap_or(trimmed);
    let bytes = text.as_bytes();
    // ISO-like timestamp: YYYY-MM-DD followed by a separator or end of line.
    if bytes.len() >= 10
        && bytes[..4].iter().all(u8::is_ascii_digit)
        && bytes[4] == b'-'
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[7] == b'-'
        && bytes[8..10].iter().all(u8::is_ascii_digit)
    {
        return match bytes.get(10) {
            None => true,
            Some(separator) => matches!(separator, b' ' | b'T' | b'\t'),
        };
    }
    // Syslog-style timestamp: "Mon DD ..." (also covers common access logs).
    const MONTHS: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    let prefix = text.get(..3).unwrap_or_default().to_ascii_lowercase();
    if MONTHS.contains(&prefix.as_str()) {
        let rest = &text[3..];
        if let Some(rest) = rest.strip_prefix(' ') {
            return rest.starts_with(|c: char| c.is_ascii_digit());
        }
    }
    false
}

fn build_body_prefix(signature: ContentSignature, body: &[u8]) -> Option<String> {
    match signature {
        ContentSignature::Pem => {
            let header = pem_header(&body[..body.len().min(INSPECTION_CAP)])?;
            let header = truncate_utf8(header, PREFIX_CAP - REDACTED.len() - 1);
            Some(format!("{header}\\n{REDACTED}"))
        }
        ContentSignature::Html
        | ContentSignature::PlainText
        | ContentSignature::Json
        | ContentSignature::Xml
        | ContentSignature::Sql
        | ContentSignature::Log => {
            let mut end = body.len().min(PREFIX_CAP);
            let text = loop {
                if let Ok(text) = std::str::from_utf8(&body[..end]) {
                    break text;
                }
                if end == 0 {
                    return None;
                }
                end -= 1;
            };
            let redacted = redact_secrets(text);
            Some(escape_controls(&redacted))
        }
        ContentSignature::Zip
        | ContentSignature::Sqlite
        | ContentSignature::Binary
        | ContentSignature::Unknown => None,
    }
}

pub(super) fn redact_secrets(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut search = 0usize;
    while let Some((_, match_end)) = find_next_sensitive(bytes, search) {
        let Some((value_start, value_end)) = sensitive_value_range(bytes, match_end) else {
            search = match_end;
            continue;
        };
        if value_end <= value_start {
            search = match_end;
            continue;
        }
        out.push_str(&text[cursor..value_start]);
        out.push_str(REDACTED);
        cursor = value_end;
        search = value_end;
    }
    out.push_str(&text[cursor..]);
    out
}

fn find_next_sensitive(bytes: &[u8], from: usize) -> Option<(usize, usize)> {
    let mut best: Option<(usize, usize)> = None;
    for fragment in SENSITIVE_KEY_FRAGMENTS {
        if let Some(offset) = find_ignore_ascii_case(&bytes[from..], fragment.as_bytes()) {
            let start = from + offset;
            if best.is_none_or(|(current, _)| start < current) {
                best = Some((start, start + fragment.len()));
            }
        }
    }
    best
}

fn find_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    (0..=haystack.len() - needle.len())
        .find(|&index| haystack[index..index + needle.len()].eq_ignore_ascii_case(needle))
}

/// Starting right after a matched sensitive key, locates the value range for
/// common `key=value`, `key: value` and `"key": "value"` forms.
fn sensitive_value_range(bytes: &[u8], key_end: usize) -> Option<(usize, usize)> {
    let mut position = key_end;
    while position < bytes.len() && matches!(bytes[position], b' ' | b'\t' | b'"' | b'\'') {
        position += 1;
    }
    let separator_len = if bytes.get(position..position + 2) == Some(b"=>") {
        2
    } else if matches!(bytes.get(position), Some(b':' | b'=')) {
        1
    } else {
        return None;
    };
    position += separator_len;
    while position < bytes.len() && matches!(bytes[position], b' ' | b'\t') {
        position += 1;
    }
    if matches!(bytes.get(position), Some(b'"' | b'\'')) {
        position += 1;
    }
    let value_start = position;
    let mut value_end = value_start;
    while value_end < bytes.len() {
        if matches!(
            bytes[value_end],
            b'\n' | b'\r' | b',' | b';' | b'&' | b'}' | b']' | b'"' | b'\''
        ) {
            break;
        }
        value_end += 1;
    }
    while value_end > value_start && matches!(bytes[value_end - 1], b' ' | b'\t') {
        value_end -= 1;
    }
    Some((value_start, value_end))
}

pub(super) fn escape_controls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            control if control.is_control() => {
                let _ = write!(&mut out, "\\u{{{:x}}}", control as u32);
            }
            printable => out.push(printable),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
            .collect()
    }

    #[test]
    fn detects_zip_and_sqlite_magic() {
        let zip = extract(200, &[], b"PK\x03\x04rest-of-archive");
        assert_eq!(zip.content_signature, ContentSignature::Zip);
        assert_eq!(zip.body_prefix, None);

        let sqlite = extract(200, &[], b"SQLite format 3\0binary-ish content");
        assert_eq!(sqlite.content_signature, ContentSignature::Sqlite);
        assert_eq!(sqlite.body_prefix, None);
    }

    #[test]
    fn detects_pem_and_redacts_private_key_body() {
        let body =
            b"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n";
        let evidence = extract(200, &[], body);
        evidence.validate().expect("redacted PEM evidence");
        assert_eq!(evidence.content_signature, ContentSignature::Pem);
        let prefix = evidence.body_prefix.expect("PEM header is text-like");
        assert!(prefix.contains("-----BEGIN RSA PRIVATE KEY-----"));
        assert!(prefix.contains(REDACTED));
        assert!(!prefix.contains("MIIEowIBAAKCAQEA"));
        assert!(evidence.truncated);
    }

    #[test]
    fn detects_json_html_xml_sql_and_log() {
        assert_eq!(
            extract(200, &[], br#"{"user":"bob"}"#).content_signature,
            ContentSignature::Json
        );
        assert_eq!(
            extract(200, &[], b"<!DOCTYPE html><html></html>").content_signature,
            ContentSignature::Html
        );
        assert_eq!(
            extract(200, &[], b"<root><item/></root>").content_signature,
            ContentSignature::Xml
        );
        assert_eq!(
            extract(200, &[], b"SELECT * FROM users;").content_signature,
            ContentSignature::Sql
        );
        assert_eq!(
            extract(200, &[], b"2024-01-02 03:04:05 INFO started").content_signature,
            ContentSignature::Log
        );
        assert_eq!(
            extract(200, &[], b"just some plain text").content_signature,
            ContentSignature::PlainText
        );
    }

    #[test]
    fn digest_is_lowercase_sha256_hex() {
        let evidence = extract(200, &[], b"abc");
        assert_eq!(evidence.body_sha256.len(), 64);
        assert_eq!(
            evidence.body_sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let empty = extract(200, &[], b"");
        assert_eq!(empty.content_signature, ContentSignature::Unknown);
        assert_eq!(
            empty.body_sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn redacts_password_token_and_secret_values() {
        let body = b"password=hunter2\napi_token: abc123\nclient_secret => s3cr3t\nuser=bob";
        let evidence = extract(200, &[], body);
        assert_eq!(evidence.content_signature, ContentSignature::PlainText);
        let prefix = evidence.body_prefix.expect("plain text prefix");
        assert!(prefix.contains(&format!("password={REDACTED}")));
        assert!(prefix.contains(&format!("api_token: {REDACTED}")));
        assert!(prefix.contains(&format!("client_secret => {REDACTED}")));
        assert!(!prefix.contains("hunter2"));
        assert!(!prefix.contains("abc123"));
        assert!(!prefix.contains("s3cr3t"));
        assert!(prefix.contains("user=bob"));
    }

    #[test]
    fn redacts_json_credentials() {
        let body = br#"{"user":"bob","password":"hunter2","api_key":"abc123"}"#;
        let evidence = extract(200, &[], body);
        assert_eq!(evidence.content_signature, ContentSignature::Json);
        let prefix = evidence.body_prefix.expect("json prefix");
        assert!(prefix.contains(&format!("\"password\":\"{REDACTED}\"")));
        assert!(prefix.contains(&format!("\"api_key\":\"{REDACTED}\"")));
        assert!(!prefix.contains("hunter2"));
        assert!(!prefix.contains("abc123"));
        assert!(prefix.contains("\"user\":\"bob\""));
    }

    #[test]
    fn binary_bodies_have_no_prefix() {
        let evidence = extract(200, &[], &[0x89, b'P', b'N', b'G', 0x00, 0x1a]);
        assert_eq!(evidence.content_signature, ContentSignature::Binary);
        assert_eq!(evidence.body_prefix, None);
    }

    #[test]
    fn header_allow_list_lowercases_and_redacts() {
        let input = headers(&[
            ("Content-Type", "application/json"),
            ("Set-Cookie", "session=abc"),
            ("Authorization", "Bearer top-secret"),
            ("Cookie", "sid=abc"),
            ("ETag", "\"v1\""),
            ("Location", "/login"),
            ("Server", "nginx"),
            ("X-Custom", "ignored"),
        ]);
        let evidence = extract(200, &input, b"{}");
        assert_eq!(evidence.content_type.as_deref(), Some("application/json"));
        assert_eq!(
            evidence.response_headers,
            vec![
                ("content-type".to_string(), "application/json".to_string()),
                ("etag".to_string(), "\"v1\"".to_string()),
                ("location".to_string(), "/login".to_string()),
                ("server".to_string(), "nginx".to_string()),
            ]
        );
        let serialized = serde_json::to_string(&evidence).unwrap();
        assert!(!serialized.contains("abc"));
        assert!(!serialized.contains("top-secret"));
    }

    #[test]
    fn header_values_are_capped_and_control_characters_rejected() {
        let long_value = "a".repeat(600);
        let input = headers(&[("ETag", &long_value), ("Last-Modified", "ok\ninjected")]);
        let evidence = extract(200, &input, b"{}");
        let etag = evidence
            .response_headers
            .iter()
            .find(|(name, _)| name == "etag")
            .map(|(_, value)| value)
            .expect("etag retained");
        assert_eq!(etag.len(), HEADER_VALUE_CAP);
        assert!(
            !evidence
                .response_headers
                .iter()
                .any(|(name, _)| name == "last-modified")
        );
    }

    #[test]
    fn control_characters_in_prefix_are_escaped() {
        let body = b"line one\nline two\x07bell";
        let evidence = extract(200, &[], body);
        assert_eq!(evidence.content_signature, ContentSignature::PlainText);
        let prefix = evidence.body_prefix.expect("plain text prefix");
        assert!(prefix.contains("line one\\nline two"));
        assert!(prefix.contains("\\u{7}"));
        assert!(!prefix.chars().any(|c| c.is_control()));
    }

    #[test]
    fn prefix_respects_utf8_boundary() {
        let body = format!("a{}", "é".repeat(300));
        let evidence = extract(200, &[], body.as_bytes());
        assert_eq!(evidence.content_signature, ContentSignature::PlainText);
        let prefix = evidence.body_prefix.expect("plain text prefix");
        assert!(prefix.len() <= PREFIX_CAP);
        assert_eq!(prefix, &body[..prefix.len()]);
        assert!(evidence.truncated);
    }

    #[test]
    fn bounds_long_bodies() {
        let body = vec![b'A'; 5000];
        let evidence = extract(200, &[], &body);
        assert_eq!(evidence.content_length, 5000);
        assert!(evidence.truncated);
        assert_eq!(
            evidence.body_prefix.as_deref().map(str::len),
            Some(PREFIX_CAP)
        );
        assert_eq!(evidence.body_sha256.len(), 64);
    }

    #[test]
    fn serde_round_trip_and_snake_case() {
        let evidence = extract(200, &headers(&[("Content-Type", "text/plain")]), b"hello");
        let encoded = serde_json::to_string(&evidence).unwrap();
        assert!(encoded.contains("\"content_signature\":\"plain_text\""));
        let decoded: Evidence = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, evidence);

        let mut value = serde_json::to_value(&evidence).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("unexpected".to_string(), serde_json::Value::Bool(true));
        assert!(serde_json::from_value::<Evidence>(value).is_err());
    }
}
