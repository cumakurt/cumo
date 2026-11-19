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
const SENSITIVE_KEY_FRAGMENTS: [&str; 74] = [
    "password",
    "passwd",
    "pwd",
    "passcode",
    "secret",
    "token",
    "api_key",
    "api-key",
    "apikey",
    "app_key",
    "private_key",
    "private key",
    "authorization",
    "credentials",
    "credential",
    "cookie",
    "connection_string",
    "session_id",
    "otp",
    "pin",
    "pass",
    "auth",
    "jwt",
    "cvv",
    "secret_key",
    "card_number",
    "aws_access_key_id",
    "şifresi",
    // Localised keys. Turkish is the application's second language; a
    // credential assignment must not survive merely because the key is local.
    "şifre",
    "parola",
    // ASCII transliterations used by terminals, logs and copied table output.
    "sifre",
    "sifresi",
    "passphrase",
    "idtoken",
    "secretkey",
    "anahtar",
    "parolası",
    "parolasi",
    "access_key",
    "signing_key",
    "master_key",
    "encryption_key",
    "session",
    "sessionid",
    "jsessionid",
    "phpsessid",
    "totp",
    "one_time_password",
    "cvc",
    "pan",
    "ssn",
    "iban",
    "dsn",
    "db_password",
    "consumer_secret",
    "bearer_token",
    "csrf_token",
    "xsrf_token",
    "access_token",
    "refresh_token",
    "id_token",
    "auth_token",
    "session_token",
    "cardnumber",
    "conn_str",
    "credit_card",
    "creditcard",
    "database_url",
    "sifreler",
    "şifreler",
    "parolalar",
    "sess",
    "sessid",
    "sess_id",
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
    while let Some((match_start, match_end)) = find_next_sensitive(bytes, search) {
        if let Some((value_start, value_end)) = sensitive_value_range(bytes, match_start, match_end)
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

/// Mask every PEM private-key block, keeping surrounding prose intact.
///
/// A block is a credential regardless of any surrounding key name, so this runs
/// before the assignment scanner. An unterminated block is masked to the end of
/// the text rather than left partially visible.
fn redact_pem_blocks(text: &str) -> String {
    const BEGIN: &str = "-----BEGIN";
    const END: &str = "-----END";
    if !text.contains("PRIVATE KEY-----") && !text.contains("PRIVATE KEY BLOCK-----") {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    while let Some(rel) = text[cursor..].find(BEGIN) {
        let begin = cursor + rel;
        // Only treat armour that names a private key as a credential block.
        let header_end = text[begin..]
            .find("-----\n")
            .or_else(|| text[begin..].find("-----\r\n"))
            .map(|offset| begin + offset + 5);
        let Some(header_end) = header_end else {
            break;
        };
        let header = &text[begin..header_end];
        if !header.contains("PRIVATE KEY") {
            out.push_str(&text[cursor..header_end]);
            cursor = header_end;
            continue;
        }
        out.push_str(&text[cursor..begin]);
        out.push_str(REDACTED);
        let block_end = match text[begin..].find(END) {
            Some(rel_end) => {
                let end_marker = begin + rel_end;
                text[end_marker..]
                    .find("-----")
                    .map(|offset| end_marker + offset + 5)
                    .unwrap_or(text.len())
            }
            None => text.len(),
        };
        cursor = block_end;
    }
    out.push_str(&text[cursor..]);
    out
}

pub(super) fn redact_secrets(text: &str) -> String {
    let text = &redact_pem_blocks(text);
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        // Decode JSON keys before classifying them and replace the whole value,
        // including quoted/nested data. A textual quote scan is not a JSON parser.
        if let Ok(mut value) = serde_json::from_str::<serde_json::Value>(text) {
            redact_json(&mut value);
            return serde_json::to_string(&value).unwrap_or_else(|_| REDACTED.into());
        }
        // A truncated or malformed object cannot safely establish field boundaries.
        if text != "[binary body omitted]" {
            return format!("{REDACTED} (incomplete structured body)");
        }
    }
    let form = !text.contains(['\n', '\r'])
        && text.split('&').all(|part| {
            part.split_once('=').is_some_and(|(key, _)| {
                !key.is_empty()
                    && key.len() <= 512
                    && key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-.%[]+".contains(&b))
            })
        });
    if form {
        return text
            .split('&')
            .map(|part| {
                let (key, value) = part.split_once('=').unwrap();
                let decoded = crate::native_http_context::decode(&key.replace('+', " "));
                let value = if decoded.as_deref().is_none_or(sensitive_key) {
                    REDACTED.to_owned()
                } else {
                    redact_assignments(value)
                };
                format!("{key}={value}")
            })
            .collect::<Vec<_>>()
            .join("&");
    }
    redact_assignments(text)
}

/// Trailing segments that turn a credential word into metadata about it
/// (`password_policy`, `token_count`, `otp_length`). Those name a property, not an
/// assigned secret, so masking their value destroys evidence.
const META_SUFFIXES: [&str; 12] = [
    "policy", "count", "length", "rotation", "hint", "field", "label", "name", "type", "age",
    "expiry", "reset",
];

/// Split a key into comparable segments: `_`, `-`, `.` and camelCase boundaries.
/// `accessToken`, `access-token`, `access_token` and `ACCESS_TOKEN` all become
/// `["access", "token"]`, so one rule covers every separator style.
fn key_segments(key: &str) -> Vec<String> {
    let mut normalised = String::with_capacity(key.len() + 4);
    let mut previous_lowercase = false;
    for ch in key.chars() {
        match ch {
            '-' | '.' | ' ' => {
                normalised.push('_');
                previous_lowercase = false;
                continue;
            }
            _ => {}
        }
        // A camelCase boundary needs a lowercase letter before the capital. A run of
        // capitals (an acronym such as PASSWORD or API) stays one segment.
        if ch.is_uppercase()
            && previous_lowercase
            && !normalised.is_empty()
            && !normalised.ends_with('_')
        {
            normalised.push('_');
        }
        previous_lowercase = ch.is_lowercase() || ch.is_ascii_digit();
        // Unicode lowercasing, not ASCII-only: Turkish `ŞİFRE` must fold to `şifre`.
        // `to_lowercase` also maps İ to `i` + a combining dot, so combining marks are
        // stripped below to keep the segments comparable.
        for folded in ch.to_lowercase() {
            if !matches!(folded, '\u{0300}'..='\u{036F}') {
                normalised.push(folded);
            }
        }
    }
    normalised
        .split('_')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// True when a key names an assigned credential rather than metadata about one.
fn key_names_credential(key: &str) -> bool {
    let segments = key_segments(key);
    if segments.is_empty() {
        return false;
    }
    let last = segments.last().map(String::as_str).unwrap_or("");
    if segments.len() > 1 && META_SUFFIXES.contains(&last) {
        return false;
    }
    let joined = segments.join("_");
    SENSITIVE_KEY_FRAGMENTS.iter().any(|fragment| {
        // Single-word fragments match a segment; multi-word fragments
        // (`api_key`, `aws_access_key_id`) match the joined key.
        segments.iter().any(|segment| segment == fragment)
            || joined == *fragment
            || joined.contains(&format!("_{fragment}"))
            || joined.contains(&format!("{fragment}_"))
    })
}

fn sensitive_key(key: &str) -> bool {
    key_names_credential(key)
}

fn redact_json(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(fields) => {
            for (key, value) in fields {
                if sensitive_key(key) {
                    *value = serde_json::Value::String(REDACTED.into());
                } else {
                    redact_json(value);
                }
            }
        }
        serde_json::Value::Array(values) => values.iter_mut().for_each(redact_json),
        serde_json::Value::String(text) => *text = redact_assignments(text),
        _ => {}
    }
}

/// Mask credential assignments in free text.
///
/// Rather than searching for key fragments inside raw bytes (which cannot match
/// camelCase compounds like `privateKey` against a multi-word fragment such as
/// `private_key`), this scans for the general shape `key <sep> value`, extracts
/// the whole key token, and asks [`key_names_credential`] whether it names a
/// secret. One rule then covers `access_token`, `access-token`, `accessToken` and
/// `ACCESS_TOKEN`, and the value shape only matters for prose.
fn redact_assignments(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut index = 0usize;
    while index < bytes.len() {
        if !is_key_byte(bytes[index]) {
            index += 1;
            continue;
        }
        // A key token starts here only if the previous byte is not part of a key.
        if index > 0 && is_key_byte(bytes[index - 1]) {
            index += 1;
            continue;
        }
        let key_start = index;
        let mut key_end = index;
        while key_end < bytes.len() && is_key_byte(bytes[key_end]) {
            key_end += 1;
        }
        let key = &text[key_start..key_end];
        match sensitive_value_range(bytes, key_start, key_end) {
            Some((value_start, value_end))
                if key_names_credential(key) && value_end > value_start =>
            {
                out.push_str(&text[cursor..value_start]);
                out.push_str(REDACTED);
                cursor = value_end;
                index = value_end;
            }
            _ => index = key_end,
        }
    }
    out.push_str(&text[cursor..]);
    out
}

fn is_key_byte(byte: u8) -> bool {
    // Non-ASCII bytes are part of a UTF-8 key such as `şifre`; the key is validated
    // as text afterwards.
    byte.is_ascii_alphanumeric() || byte >= 0x80 || matches!(byte, b'_' | b'-' | b'.')
}

/// A fragment may only match at the start of a key token. Without this,
/// "shipping: 12.50" matched the `pin` fragment and masked an unrelated value.
fn starts_key_token(bytes: &[u8], index: usize) -> bool {
    if index == 0 {
        return true;
    }
    let previous = bytes[index - 1];
    let current = bytes.get(index).copied().unwrap_or(b' ');
    // A camelCase boundary starts a new segment: "accessToken" hides "token" behind
    // a lowercase letter, and "privateKey" hides "key" behind an e followed by K.
    if previous.is_ascii_lowercase() && current.is_ascii_uppercase() {
        return true;
    }
    // A hyphen is a key separator (`api-key`), like an underscore.
    if previous == b'-' || previous == b'_' {
        return true;
    }
    // Otherwise only an alphanumeric predecessor makes the match part of a longer
    // word ("shipping" hides "pin"). `_`/`-` are key separators, and the whole key
    // token is validated afterwards, so `client_secret` must still match.
    !matches!(previous, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9')
}

fn find_next_sensitive(bytes: &[u8], from: usize) -> Option<(usize, usize)> {
    let mut best: Option<(usize, usize)> = None;
    for fragment in SENSITIVE_KEY_FRAGMENTS {
        let mut search = from;
        while let Some(offset) = find_ignore_ascii_case(&bytes[search..], fragment.as_bytes()) {
            let start = search + offset;
            if starts_key_token(bytes, start) {
                if best.is_none_or(|(current, _)| start < current) {
                    best = Some((start, start + fragment.len()));
                }
                break;
            }
            search = start + 1;
            if search >= bytes.len() {
                break;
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
/// Bounded first token inside `[from, to)`, skipping leading whitespace.
fn first_token(bytes: &[u8], from: usize, to: usize) -> (usize, usize) {
    let mut start = from;
    while start < to && matches!(bytes[start], b' ' | b'\t') {
        start += 1;
    }
    let mut end = start;
    while end < to && !matches!(bytes[end], b' ' | b'\t') {
        end += 1;
    }
    (start, end)
}

fn is_auth_scheme(word: &str) -> bool {
    matches!(
        word,
        "bearer" | "basic" | "digest" | "negotiate" | "token" | "ntlm"
    )
}

/// A credential token after an auth scheme: base64/b64url shaped, at least 8 bytes,
/// with padding only at the end. `realm="example"` is rejected (internal `=` and `"`).
fn is_base64_token(token: &[u8]) -> bool {
    if token.len() < 8 || token.iter().any(char_is_quote) {
        return false;
    }
    let mut seen_padding = false;
    for (index, byte) in token.iter().enumerate() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' | b'-' | b'_' | b'.' => {
                if seen_padding {
                    return false;
                }
            }
            b'=' => {
                // Padding is only valid at the very end of the token.
                if index + 2 < token.len() {
                    return false;
                }
                seen_padding = true;
            }
            _ => return false,
        }
    }
    true
}

fn char_is_quote(byte: &u8) -> bool {
    matches!(*byte, b'"' | b'\'')
}

fn sensitive_value_range(bytes: &[u8], key_start: usize, key_end: usize) -> Option<(usize, usize)> {
    let mut position = key_end;
    // A matched fragment is often the head of a compound key (`otp_code: 987654`).
    // Consume the rest of the key token first, so the separator scan starts at the
    // real delimiter rather than insisting the fragment is the whole key.
    while position < bytes.len()
        && (bytes[position].is_ascii_alphanumeric() || matches!(bytes[position], b'_' | b'-'))
    {
        position += 1;
    }
    // The whole key token decides, not just the matched fragment: `tokenizer` and
    // `passwordless` contain a fragment but are not credential keys, and
    // `password_policy` is metadata.
    let full_key = std::str::from_utf8(&bytes[key_start..position]).unwrap_or("");
    if !key_names_credential(full_key) {
        return None;
    }
    let mut skipped_tab = false;
    while position < bytes.len() && matches!(bytes[position], b' ' | b'\t' | b'"' | b'\'') {
        skipped_tab |= bytes[position] == b'\t';
        position += 1;
    }
    let separator_len = if bytes.get(position..position + 2) == Some(b"=>") {
        2
    } else if matches!(bytes.get(position), Some(b':' | b'=')) {
        1
    } else if skipped_tab {
        // Tab-separated key/value pairs appear in copied table output. The tab was
        // already consumed by the whitespace skip above, so the value starts here.
        0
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
    if value_end == value_start {
        return None;
    }
    // Free-text prose can name a credential without assigning one, e.g.
    // "Note: the password: policy below". Only mask a value that looks like a
    // credential rather than an ordinary word: it must carry a digit, a symbol or
    // be a quoted/long opaque token. A single short alphabetic word is left alone.
    let value = &bytes[value_start..value_end];
    let single_token = !value.iter().any(|b| matches!(b, b' ' | b'\t'));

    // An authentication scheme word carries the credential in the token that follows
    // it ("Authorization: Basic dXNlcjpwYXNz"). This must be decided *before* any
    // "does the value look secret" heuristic: a base64 token can be entirely
    // alphabetic, and a challenge parameter ("Basic realm=\"x\"") looks similar but
    // is not a credential. Getting the order wrong either leaks or destroys evidence.
    let (first_start, first_end) = first_token(bytes, value_start, value_end);
    let scheme = std::str::from_utf8(&bytes[first_start..first_end])
        .unwrap_or("")
        .to_ascii_lowercase();
    if is_auth_scheme(&scheme) {
        let (token_start, token_end) = first_token(bytes, first_end, value_end);
        if token_start < token_end && is_base64_token(&bytes[token_start..token_end]) {
            return Some((value_start, token_end));
        }
        // A challenge header names the scheme but assigns parameters, not a secret.
        return None;
    }

    let looks_like_secret = |slice: &[u8]| {
        slice.iter().any(|b| b.is_ascii_digit())
            || slice
                .iter()
                .any(|b| !b.is_ascii_alphanumeric() && *b != b' ' && *b != b'\t')
            || (slice.len() >= 24 && !slice.iter().any(|b| matches!(b, b' ' | b'\t')))
    };

    if !single_token {
        // In a sentence, only the first token is the assigned value; the rest is prose
        // that must survive. "password: hunter2 and then continue" keeps its tail.
        if looks_like_secret(&bytes[first_start..first_end]) {
            return Some((value_start, first_end));
        }
        return None;
    }
    // A matched credential key with a single-token value is an assignment: mask it
    // whatever shape the value has. A base64 credential can be all alphabetic
    // (`dXNlcjpwYXNz`), so a shape test here would leak exactly the labelled case
    // that a secret scanner must catch. Prose is handled by the multi-token branch.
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
    fn abbreviated_and_localised_credential_keys_are_redacted() {
        // AUD-0004 follow-up: the independent verifier found labelled credential
        // assignments that the twelve original fragments did not cover.
        for body in [
            "pwd=hunter2",
            "passcode=1234",
            "pin=4321",
            "otp=987654",
            "session_id=abc123",
            "credentials=user:pass",
            "api-key=sk-live-1",
            "auth_token=xyz",
        ] {
            let redacted = redact_secrets(body);
            assert!(
                !redacted.contains("hunter2")
                    && !redacted.contains("1234")
                    && !redacted.contains("4321")
                    && !redacted.contains("987654")
                    && !redacted.contains("abc123")
                    && !redacted.contains("user:pass")
                    && !redacted.contains("sk-live-1")
                    && !redacted.contains("xyz"),
                "credential value survived redaction for {body}: {redacted}"
            );
            assert!(redacted.contains(REDACTED), "{body} -> {redacted}");
        }
        // A bearer token in prose (no key= separator) must also be masked.
        let bearer = redact_secrets("Authorization: Bearer abc123def456");
        assert!(!bearer.contains("abc123def456"), "{bearer}");

        // Turkish credential key used by localised applications.
        let turkish = redact_secrets("şifre=hunter2");
        assert!(!turkish.contains("hunter2"), "{turkish}");

        // Tab-separated key/value pairs are still assignments.
        let tabbed = redact_secrets("user\tbob\npassword\thunter2");
        assert!(!tabbed.contains("hunter2"), "{tabbed}");

        // Positive control: ordinary text and unrelated keys must survive.
        for body in ["user=bob&page=2", "quantity=3&total=99.50"] {
            let kept = redact_secrets(body);
            assert_eq!(
                kept, body,
                "ordinary evidence was altered: {body} -> {kept}"
            );
        }
        // Prose that only names a credential concept without an assignment must
        // not lose its meaning.
        let prose = "The report mentions a password policy but shows no value.";
        assert_eq!(redact_secrets(prose), prose);
    }

    #[test]
    fn compound_keys_and_prose_are_handled_without_destroying_evidence() {
        // AUD-0004 re-verification: the credential word is often not the last key
        // segment, and free-text prose must not be over-redacted.
        for body in [
            "pass=hunter2",
            "auth=Basic-x",
            "jwt=eyJhbGciOi",
            "cvv=123",
            "secret_key=sk-9",
            "card_number=4111111111111111",
            "aws_access_key_id=AKIA1234",
            "otp_code: 987654",
            "sifre=hunter2",
            "şifresi=hunter2",
        ] {
            let redacted = redact_secrets(body);
            assert!(
                redacted.contains(REDACTED),
                "compound/abbreviated key not redacted: {body} -> {redacted}"
            );
            for leaked in [
                "hunter2",
                "Basic-x",
                "eyJhbGciOi",
                "123",
                "sk-9",
                "4111",
                "AKIA1234",
                "987654",
            ] {
                assert!(
                    !redacted.contains(leaked) || !body.contains(leaked),
                    "value {leaked} survived in {body} -> {redacted}"
                );
            }
        }

        // Prose that names a credential without assigning a value-like token must keep
        // its meaning; only a value that looks like a credential may be masked.
        for prose in [
            "Note: the password: policy below",
            "The token: rotation guide is in the appendix",
        ] {
            assert_eq!(redact_secrets(prose), prose, "over-redacted prose: {prose}");
        }

        // A real assignment still redacts, including in a sentence.
        let assigned = redact_secrets("password: hunter2 and then continue");
        assert!(!assigned.contains("hunter2"), "{assigned}");
        assert!(
            assigned.contains("and then continue"),
            "tail destroyed: {assigned}"
        );
    }

    #[test]
    fn auth_schemes_and_pem_blocks_are_masked_without_corrupting_challenges() {
        // AUD-0004 third verification: a digit-free base64 credential after an auth
        // scheme was left verbatim because the scheme branch sat behind the
        // "looks like a secret" gate.
        for body in [
            "Authorization: Basic dXNlcjpwYXNz",
            "Authorization: Bearer abcdefghij",
            "auth: Basic YWJjZGVm",
            "Proxy-Authorization: Bearer eyJhbGciOiJIUzI1NiJ9",
        ] {
            let redacted = redact_secrets(body);
            for leaked in [
                "dXNlcjpwYXNz",
                "abcdefghij",
                "YWJjZGVm",
                "eyJhbGciOiJIUzI1NiJ9",
            ] {
                assert!(
                    !redacted.contains(leaked),
                    "auth token {leaked} survived: {body} -> {redacted}"
                );
            }
            assert!(redacted.contains(REDACTED), "{body} -> {redacted}");
        }

        // Inline PEM blocks are credentials even when preceded by prose.
        let pem = "key follows: -----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----";
        let redacted_pem = redact_secrets(pem);
        assert!(!redacted_pem.contains("MIIEowIBAAKCAQEA"), "{redacted_pem}");
        assert!(
            redacted_pem.contains("key follows:"),
            "prose lost: {redacted_pem}"
        );

        // A challenge header names a scheme but carries no credential; the parameter
        // must survive so response evidence is not destroyed.
        for challenge in [
            "WWW-Authenticate: Basic realm=\"example\"",
            "WWW-Authenticate: Digest realm=\"r\", qop=\"auth\"",
            "Proxy-Authenticate: Basic realm=\"corp\"",
        ] {
            assert_eq!(
                redact_secrets(challenge),
                challenge,
                "challenge corrupted: {challenge}"
            );
        }

        // A digit-free alphabetic passphrase IS masked: a matched credential key with
        // a single-token value is an assignment, whatever the value looks like. This
        // used to be a documented limit and was closed by the key-space sweep.
        assert!(!redact_secrets("pass: letmein").contains("letmein"));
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
