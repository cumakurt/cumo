// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded soft-404 control signatures and deterministic similarity classification.
//!
//! The model is pure: callers supply observed responses and receive a verdict. It
//! performs no I/O and keeps no request state. Dynamic markers (long hex, base64
//! and digit runs, UUIDs) are replaced with a fixed placeholder before hashing so
//! catch-all pages that embed per-request nonces still match.

use serde::{Deserialize, Serialize};

/// Upper bound on maintained control samples per directory.
pub const MAX_CONTROLS: usize = 4;

/// Bodies are hashed only up to this many leading bytes.
const MAX_BODY_BYTES: usize = 1024 * 1024;
/// Response lengths are rounded to this bucket size before comparison.
const LENGTH_BUCKET_BYTES: usize = 64;
/// Only a bounded prefix of `<title>` text contributes to the title hash.
const MAX_TITLE_BYTES: usize = 256;
/// Location headers are inspected only up to this many bytes.
const MAX_LOCATION_BYTES: usize = 2048;
/// Fixed replacement for normalized dynamic markers.
const DYNAMIC_PLACEHOLDER: &str = "[dynamic]";
const HEX_RUN_MIN: usize = 16;
const DIGIT_RUN_MIN: usize = 6;
const BASE64_RUN_MIN: usize = 24;
const BASE64_LONG_RUN: usize = 32;
/// Two lengths are similar when the smaller is at least 98% of the larger.
const LENGTH_RATIO_MIN_PERCENT: u128 = 98;
const LENGTH_RATIO_PERCENT: u128 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentClass {
    Html,
    Text,
    Json,
    Empty,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocationClass {
    None,
    SameHost,
    CrossHost,
    Login,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    pub status: u16,
    pub content_class: ContentClass,
    pub normalized_body_hash: String,
    pub length_bucket: usize,
    pub title_hash: String,
    pub location_class: LocationClass,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Suppressed,
    Candidate,
    NotMatched,
    Unknown,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Controls {
    pub signatures: Vec<Signature>,
}

impl Controls {
    /// Builds a controls set, keeping at most [`MAX_CONTROLS`] samples.
    #[cfg(test)]
    pub fn from_signatures(signatures: impl IntoIterator<Item = Signature>) -> Self {
        Self {
            signatures: signatures.into_iter().take(MAX_CONTROLS).collect(),
        }
    }

    /// Appends a control sample, returning `false` when the bound is reached.
    pub fn push(&mut self, signature: Signature) -> bool {
        if self.signatures.len() >= MAX_CONTROLS {
            return false;
        }
        self.signatures.push(signature);
        true
    }

    pub fn is_bounded(&self) -> bool {
        self.signatures.len() <= MAX_CONTROLS
    }
}

/// Builds a bounded, normalization-stable signature for one response.
///
/// `location` is the raw `Location` header when present. Because no origin is
/// supplied, absolute locations are treated as cross-host and relative ones as
/// same-host; a trailing-slash-only redirect is therefore same-host.
pub fn signature(
    status: u16,
    content_type: &str,
    body: &[u8],
    location: Option<&str>,
) -> Signature {
    let capped = capped_body(body);
    let content_class = content_class(content_type, capped);
    let normalized_body_hash = sha256_hex(&normalized_body(capped));
    let length_bucket = capped.len().div_ceil(LENGTH_BUCKET_BYTES) * LENGTH_BUCKET_BYTES;
    let title_hash = if content_class == ContentClass::Html {
        title_hash(capped)
    } else {
        sha256_hex(&[])
    };
    Signature {
        status,
        content_class,
        normalized_body_hash,
        length_bucket,
        title_hash,
        location_class: location_class(location),
    }
}

/// Controls are usable only when at least two identical samples were collected.
pub fn controls_stable(controls: &Controls) -> bool {
    if controls.signatures.len() < 2 || !controls.is_bounded() {
        return false;
    }
    let Some(first) = controls.signatures.first() else {
        return false;
    };
    controls.signatures.iter().all(|sample| sample == first)
}

/// Classifies a candidate against already-collected controls.
///
/// The result is deterministic and uses only exact matches plus an integer
/// length-ratio guard; no fuzzy or external similarity library is involved.
pub fn classify(candidate: &Signature, controls: &Controls) -> Verdict {
    if !controls_stable(controls) {
        return Verdict::Unknown;
    }
    let matches = controls
        .signatures
        .iter()
        .filter(|control| similar(candidate, control))
        .count();
    if matches >= 2 {
        Verdict::Suppressed
    } else if matches == 1 {
        Verdict::Candidate
    } else {
        Verdict::NotMatched
    }
}

/// A control and candidate are similar when status, content class, title hash
/// and either the normalized body hash or the bounded length ratio agree.
fn similar(candidate: &Signature, control: &Signature) -> bool {
    candidate.status == control.status
        && candidate.content_class == control.content_class
        && candidate.title_hash == control.title_hash
        && (candidate.normalized_body_hash == control.normalized_body_hash
            || lengths_within_ratio(candidate.length_bucket, control.length_bucket))
}

/// Integer-only 2% length comparison; avoids floating-point non-determinism.
fn lengths_within_ratio(left: usize, right: usize) -> bool {
    let (smaller, larger) = if left <= right {
        (left, right)
    } else {
        (right, left)
    };
    if larger == 0 {
        return true;
    }
    (smaller as u128) * LENGTH_RATIO_PERCENT >= (larger as u128) * LENGTH_RATIO_MIN_PERCENT
}

fn capped_body(body: &[u8]) -> &[u8] {
    if body.len() > MAX_BODY_BYTES {
        &body[..MAX_BODY_BYTES]
    } else {
        body
    }
}

fn content_class(content_type: &str, body: &[u8]) -> ContentClass {
    if body.is_empty() {
        return ContentClass::Empty;
    }
    let media_type = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if media_type == "text/html" {
        ContentClass::Html
    } else if media_type.starts_with("text/") {
        ContentClass::Text
    } else if media_type == "application/json" || media_type.ends_with("+json") {
        ContentClass::Json
    } else {
        ContentClass::Other
    }
}

/// Replaces deterministic dynamic markers, then returns the bytes to hash.
fn normalized_body(body: &[u8]) -> Vec<u8> {
    let mut normalized = Vec::with_capacity(body.len());
    let mut index = 0;
    while index < body.len() {
        if let Some(end) = uuid_end(body, index) {
            normalized.extend_from_slice(DYNAMIC_PLACEHOLDER.as_bytes());
            index = end;
            continue;
        }
        if let Some(end) = base64_run_end(body, index) {
            normalized.extend_from_slice(DYNAMIC_PLACEHOLDER.as_bytes());
            index = end;
            continue;
        }
        let hex_end = ascii_run_end(body, index, |byte| byte.is_ascii_hexdigit());
        if hex_end - index >= HEX_RUN_MIN {
            normalized.extend_from_slice(DYNAMIC_PLACEHOLDER.as_bytes());
            index = hex_end;
            continue;
        }
        let digit_end = ascii_run_end(body, index, |byte| byte.is_ascii_digit());
        if digit_end - index >= DIGIT_RUN_MIN {
            normalized.extend_from_slice(DYNAMIC_PLACEHOLDER.as_bytes());
            index = digit_end;
            continue;
        }
        normalized.push(body[index]);
        index += 1;
    }
    normalized
}

fn ascii_run_end(bytes: &[u8], start: usize, predicate: impl Fn(u8) -> bool) -> usize {
    let mut end = start;
    while end < bytes.len() && predicate(bytes[end]) {
        end += 1;
    }
    end
}

fn uuid_end(bytes: &[u8], start: usize) -> Option<usize> {
    const SEGMENT_LENGTHS: [usize; 5] = [8, 4, 4, 4, 12];
    let mut index = start;
    for (position, length) in SEGMENT_LENGTHS.iter().enumerate() {
        if position > 0 {
            if bytes.get(index) != Some(&b'-') {
                return None;
            }
            index += 1;
        }
        for _ in 0..*length {
            if !bytes.get(index).is_some_and(u8::is_ascii_hexdigit) {
                return None;
            }
            index += 1;
        }
    }
    Some(index)
}

fn base64_run_end(bytes: &[u8], start: usize) -> Option<usize> {
    if !is_base64_byte(bytes.get(start).copied()?) {
        return None;
    }
    let mut end = ascii_run_end(bytes, start, is_base64_byte);
    while bytes.get(end) == Some(&b'=') {
        end += 1;
    }
    let run = &bytes[start..end];
    if run.len() < BASE64_RUN_MIN {
        return None;
    }
    let has_upper = run.iter().any(u8::is_ascii_uppercase);
    let has_lower = run.iter().any(u8::is_ascii_lowercase);
    let has_digit = run.iter().any(u8::is_ascii_digit);
    let has_padding_or_symbol = run.iter().any(|byte| matches!(byte, b'+' | b'/' | b'='));
    let looks_like_encoded = has_upper
        && has_lower
        && has_digit
        && (has_padding_or_symbol || run.len() >= BASE64_LONG_RUN);
    looks_like_encoded.then_some(end)
}

fn is_base64_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/')
}

fn title_hash(body: &[u8]) -> String {
    match extract_title(body) {
        Some(title) => sha256_hex(&normalized_body(title)),
        None => sha256_hex(&[]),
    }
}

fn extract_title(body: &[u8]) -> Option<&[u8]> {
    let open = find_ascii_case_insensitive(body, b"<title")?;
    let mut start = open + b"<title".len();
    while start < body.len() && body[start].is_ascii_whitespace() && body[start] != b'>' {
        start += 1;
    }
    if body.get(start) != Some(&b'>') {
        return None;
    }
    start += 1;
    let rest = &body[start..];
    let close = find_ascii_case_insensitive(rest, b"</title>")?;
    let title = trim_ascii(&rest[..close]);
    Some(&title[..title.len().min(MAX_TITLE_BYTES)])
}

fn find_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window.eq_ignore_ascii_case(needle))
}

fn trim_ascii(bytes: &[u8]) -> &[u8] {
    let mut start = 0;
    let mut end = bytes.len();
    while start < end && bytes[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    &bytes[start..end]
}

fn location_class(location: Option<&str>) -> LocationClass {
    let Some(location) = location else {
        return LocationClass::None;
    };
    let location = capped_str(location.trim(), MAX_LOCATION_BYTES);
    if location.is_empty() {
        return LocationClass::None;
    }
    let path = location_path(location);
    if contains_login_marker(path) {
        return LocationClass::Login;
    }
    if is_absolute_location(location) {
        LocationClass::CrossHost
    } else {
        LocationClass::SameHost
    }
}

fn capped_str(value: &str, max_bytes: usize) -> &str {
    if value.len() <= max_bytes {
        return value;
    }
    let mut end = max_bytes;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

fn is_absolute_location(location: &str) -> bool {
    if location.starts_with("//") {
        return true;
    }
    match location.find("://") {
        Some(index) => {
            index > 0
                && location[..index]
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
        }
        None => false,
    }
}

fn location_path(location: &str) -> &str {
    let path = if let Some(authority_and_path) = location.strip_prefix("//") {
        path_after_authority(authority_and_path)
    } else if let Some(index) = location.find("://") {
        path_after_authority(&location[index + 3..])
    } else {
        location
    };
    match path.find(['?', '#']) {
        Some(index) => &path[..index],
        None => path,
    }
}

fn path_after_authority(authority_and_path: &str) -> &str {
    match authority_and_path.find('/') {
        Some(index) => &authority_and_path[index..],
        None => "",
    }
}

fn contains_login_marker(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    ["login", "signin", "auth", "session"]
        .iter()
        .any(|marker| lower.contains(marker))
}

fn sha256_hex(data: &[u8]) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
    let digest = crate::digest::sha256(data);
    let mut encoded = String::with_capacity(digest.len() * 2);
    for byte in digest {
        encoded.push(HEX_DIGITS[usize::from(byte >> 4)] as char);
        encoded.push(HEX_DIGITS[usize::from(byte & 0x0f)] as char);
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    fn catch_all_body(marker: &str) -> Vec<u8> {
        format!("<html><title>Not Found</title><body>path {marker} not found</body></html>")
            .into_bytes()
    }

    fn stable_controls(signature: Signature) -> Controls {
        Controls::from_signatures([signature.clone(), signature])
    }

    #[test]
    fn identical_catch_all_controls_suppress_candidate() {
        let control = signature(
            200,
            "text/html; charset=utf-8",
            &catch_all_body("abc"),
            None,
        );
        let controls = stable_controls(control);
        assert!(controls_stable(&controls));

        let candidate = signature(200, "text/html", &catch_all_body("abc"), None);
        assert_eq!(classify(&candidate, &controls), Verdict::Suppressed);
    }

    #[test]
    fn genuine_file_under_catch_all_directory_is_not_matched() {
        let control = signature(200, "text/html", &catch_all_body("abc"), None);
        let controls = stable_controls(control);

        let file = signature(
            200,
            "text/html",
            b"<html><title>Admin console</title><body>dashboard and settings</body></html>",
            None,
        );
        assert_eq!(classify(&file, &controls), Verdict::NotMatched);
    }

    #[test]
    fn divergent_controls_are_unknown() {
        let first = signature(200, "text/html", &catch_all_body("one"), None);
        let second = signature(200, "text/html", &catch_all_body("two"), None);
        let controls = Controls::from_signatures([first.clone(), second]);
        assert!(!controls_stable(&controls));
        assert_eq!(classify(&first, &controls), Verdict::Unknown);
    }

    #[test]
    fn fewer_than_two_controls_are_unknown() {
        let control = signature(200, "text/html", &catch_all_body("one"), None);
        let controls = Controls::from_signatures([control.clone()]);
        assert!(!controls_stable(&controls));
        assert_eq!(classify(&control, &controls), Verdict::Unknown);
    }

    #[test]
    fn overlong_control_sets_are_rejected() {
        let control = signature(200, "text/html", &catch_all_body("one"), None);
        let controls = Controls {
            signatures: vec![control.clone(); MAX_CONTROLS + 1],
        };
        assert!(!controls.is_bounded());
        assert!(!controls_stable(&controls));
        assert_eq!(classify(&control, &controls), Verdict::Unknown);
    }

    #[test]
    fn content_type_mismatch_is_never_suppressed() {
        let control = signature(200, "text/html", b"not found page body", None);
        let controls = stable_controls(control);

        let archive = signature(200, "application/zip", b"not found page body", None);
        assert_eq!(archive.content_class, ContentClass::Other);
        assert_eq!(classify(&archive, &controls), Verdict::NotMatched);
    }

    #[test]
    fn dynamic_markers_are_normalized_before_hashing() {
        let first = signature(
            200,
            "text/html",
            b"<html><title>Not Found</title>request 1234567890 token 0123456789abcdef0123456789abcdef id 550e8400-e29b-41d4-a716-446655440000</html>",
            None,
        );
        let second = signature(
            200,
            "text/html",
            b"<html><title>Not Found</title>request 9876543210 token fedcba9876543210fedcba9876543210 id 6ba7b810-9dad-11d1-80b4-00c04fd430c8</html>",
            None,
        );
        assert_eq!(first.normalized_body_hash, second.normalized_body_hash);
        assert_eq!(first.title_hash, second.title_hash);

        let controls = stable_controls(first);
        assert_eq!(classify(&second, &controls), Verdict::Suppressed);
    }

    #[test]
    fn login_redirect_is_classified_as_login() {
        let redirect = signature(
            302,
            "text/html",
            &[],
            Some("https://example.test/login?next=%2Fadmin"),
        );
        assert_eq!(redirect.location_class, LocationClass::Login);
        assert_eq!(redirect.content_class, ContentClass::Empty);
    }

    #[test]
    fn location_classes_cover_relative_absolute_and_absent_targets() {
        assert_eq!(location_class(None), LocationClass::None);
        assert_eq!(location_class(Some("   ")), LocationClass::None);
        assert_eq!(location_class(Some("/admin/")), LocationClass::SameHost);
        assert_eq!(
            location_class(Some("admin/index.html")),
            LocationClass::SameHost
        );
        assert_eq!(
            location_class(Some("https://other.test/admin/")),
            LocationClass::CrossHost
        );
        assert_eq!(
            location_class(Some("//other.test/session/start")),
            LocationClass::Login
        );
    }

    #[test]
    fn body_hash_is_bounded_to_one_mebibyte() {
        let mut long = vec![b'a'; MAX_BODY_BYTES];
        long.extend_from_slice(b"trailing bytes outside the hash bound");
        let truncated = vec![b'a'; MAX_BODY_BYTES];

        let long_signature = signature(200, "text/plain", &long, None);
        let truncated_signature = signature(200, "text/plain", &truncated, None);
        assert_eq!(
            long_signature.normalized_body_hash,
            truncated_signature.normalized_body_hash
        );
        assert_eq!(
            long_signature.length_bucket,
            truncated_signature.length_bucket
        );
        assert_eq!(truncated_signature.length_bucket, MAX_BODY_BYTES);
    }

    #[test]
    fn title_hash_is_bounded() {
        let first = format!(
            "<html><title>{}{}</title></html>",
            "A".repeat(MAX_TITLE_BYTES),
            "x"
        );
        let second = format!(
            "<html><title>{}{}</title></html>",
            "A".repeat(MAX_TITLE_BYTES),
            "y"
        );
        let first_signature = signature(200, "text/html", first.as_bytes(), None);
        let second_signature = signature(200, "text/html", second.as_bytes(), None);

        assert_eq!(first_signature.title_hash, second_signature.title_hash);
        assert_ne!(
            first_signature.normalized_body_hash,
            second_signature.normalized_body_hash
        );
    }

    #[test]
    fn content_classes_follow_content_type() {
        assert_eq!(
            content_class("text/html; charset=utf-8", b"x"),
            ContentClass::Html
        );
        assert_eq!(content_class("text/plain", b"x"), ContentClass::Text);
        assert_eq!(content_class("application/json", b"{}"), ContentClass::Json);
        assert_eq!(
            content_class("application/problem+json", b"{}"),
            ContentClass::Json
        );
        assert_eq!(content_class("application/zip", b"PK"), ContentClass::Other);
        assert_eq!(content_class("text/html", b""), ContentClass::Empty);
    }

    #[test]
    fn signature_and_verdict_round_trip_through_serde() {
        let signature = signature(
            404,
            "text/html",
            b"<html><title>Not Found</title></html>",
            Some("/missing/"),
        );
        let encoded = serde_json::to_string(&signature).unwrap();
        let decoded: Signature = serde_json::from_str(&encoded).unwrap();
        assert_eq!(signature, decoded);

        let controls = stable_controls(signature);
        let encoded_controls = serde_json::to_string(&controls).unwrap();
        let decoded_controls: Controls = serde_json::from_str(&encoded_controls).unwrap();
        assert_eq!(controls, decoded_controls);

        for verdict in [
            Verdict::Suppressed,
            Verdict::Candidate,
            Verdict::NotMatched,
            Verdict::Unknown,
        ] {
            let encoded = serde_json::to_string(&verdict).unwrap();
            let decoded: Verdict = serde_json::from_str(&encoded).unwrap();
            assert_eq!(verdict, decoded);
        }
    }

    #[test]
    fn signature_rejects_unknown_fields() {
        let signature = signature(200, "text/plain", b"body", None);
        let mut value = serde_json::to_value(signature).unwrap();
        value["unexpected"] = serde_json::json!(true);
        assert!(serde_json::from_value::<Signature>(value).is_err());
    }

    #[test]
    fn controls_push_stops_at_the_bound() {
        let control = signature(200, "text/plain", b"body", None);
        let mut controls = Controls::default();
        for _ in 0..MAX_CONTROLS {
            assert!(controls.push(control.clone()));
        }
        assert!(!controls.push(control));
        assert_eq!(controls.signatures.len(), MAX_CONTROLS);
        assert!(controls_stable(&controls));
    }

    #[test]
    fn length_ratio_is_integer_and_deterministic() {
        assert!(lengths_within_ratio(0, 0));
        assert!(lengths_within_ratio(100, 100));
        assert!(lengths_within_ratio(98, 100));
        assert!(!lengths_within_ratio(97, 100));
        assert!(lengths_within_ratio(100, 98));
        assert!(!lengths_within_ratio(0, 64));
    }
}
