// SPDX-License-Identifier: AGPL-3.0-only
//! Deterministic encoding and WAF-variant pipeline for web probe payloads.
//!
//! The scan engine consumes the [`Encoding::Plain`] and [`Encoding::Url`]
//! transforms for opt-in SQL/XSS query probes; the remaining transforms are a
//! fixed, reviewed table for later probe families. Transforms are deterministic:
//! a rerun of the same chain produces the same output, which keeps probe
//! sequences reproducible.

use super::input::Location;
use serde::{Deserialize, Serialize};

/// Maximum number of transforms in one chain.
pub const MAX_CHAIN: usize = 3;
/// Maximum encoded payload size in bytes.
pub const MAX_OUTPUT: usize = 4096;

/// One deterministic transform in the encoding pipeline.
// The full fixed transform table is part of the reviewed Phase 1 contract even
// while the live engine selects only the first entries. Keeping the table whole
// avoids renumbering wire values as later families start consuming them.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Encoding {
    Plain,
    Url,
    UrlDouble,
    Hex,
    Unicode,
    OverlongUtf8,
    HtmlEntity,
    JsEscape,
    CaseMix,
    CommentSplit,
    WhitespaceAlt,
}

/// Apply a bounded, validated chain of deterministic transforms.
///
/// JSON and XML callers escape the payload into the surrounding document, so
/// these transforms only have to keep the payload itself free of raw control
/// bytes; the caller remains responsible for document-level escaping.
pub fn apply_chain(
    chain: &[Encoding],
    payload: &str,
    location: Location,
    context: Option<&str>,
) -> Result<String, String> {
    if chain.len() > MAX_CHAIN {
        return Err(format!(
            "encoding chain length {} exceeds the maximum of {MAX_CHAIN}",
            chain.len()
        ));
    }
    validate_payload(payload, location)?;

    let mut current = payload.to_owned();
    for encoding in chain {
        let next = apply_one(*encoding, &current, location, context)?;
        if next.len() > MAX_OUTPUT {
            return Err(format!(
                "encoded payload is {} bytes, exceeding the {MAX_OUTPUT}-byte limit",
                next.len()
            ));
        }
        validate_output(&next, location)?;
        current = next;
    }
    Ok(current)
}

fn validate_payload(payload: &str, location: Location) -> Result<(), String> {
    if payload.len() > MAX_OUTPUT {
        return Err(format!(
            "payload is {} bytes, exceeding the {MAX_OUTPUT}-byte limit",
            payload.len()
        ));
    }
    if payload.chars().any(char::is_control) {
        return Err("payload contains a control character".into());
    }
    match location {
        Location::Header | Location::Cookie => {
            if payload.chars().any(|ch| matches!(ch, '\r' | '\n' | '\0')) {
                return Err("header or cookie payload contains CR, LF or NUL".into());
            }
        }
        Location::Path => {
            if payload.chars().any(|ch| matches!(ch, '/' | '?' | '#')) {
                return Err("path payload contains a route delimiter".into());
            }
        }
        Location::Query | Location::Form | Location::Json | Location::Xml | Location::Multipart => {
        }
    }
    Ok(())
}

fn validate_output(output: &str, location: Location) -> Result<(), String> {
    if output.chars().any(char::is_control) {
        return Err("encoded payload contains a control character".into());
    }
    match location {
        Location::Header | Location::Cookie => {
            if output.chars().any(|ch| matches!(ch, '\r' | '\n' | '\0')) {
                return Err("encoded header or cookie value contains CR, LF or NUL".into());
            }
        }
        Location::Path => {
            if output.chars().any(|ch| matches!(ch, '/' | '?' | '#')) {
                return Err("encoded path payload contains a route delimiter".into());
            }
        }
        _ => {}
    }
    Ok(())
}

fn apply_one(
    encoding: Encoding,
    payload: &str,
    location: Location,
    context: Option<&str>,
) -> Result<String, String> {
    match encoding {
        Encoding::Plain => Ok(payload.to_owned()),
        Encoding::Url => Ok(url_encode(payload)),
        Encoding::UrlDouble => Ok(url_encode(&url_encode(payload))),
        Encoding::Hex => Ok(hex_encode(payload)),
        Encoding::Unicode => Ok(unicode_escape(payload)),
        Encoding::OverlongUtf8 => {
            if !matches!(
                location,
                Location::Query | Location::Form | Location::Multipart
            ) {
                return Err(
                    "overlong UTF-8 is only valid for query, form or multipart inputs".into(),
                );
            }
            Ok(overlong_utf8_encode(payload))
        }
        Encoding::HtmlEntity => Ok(html_entity_encode(payload)),
        Encoding::JsEscape => Ok(js_escape(payload)),
        Encoding::CaseMix => Ok(case_mix(payload)),
        Encoding::CommentSplit => Ok(comment_split(payload)),
        Encoding::WhitespaceAlt => {
            let use_comment = context.is_some_and(|value| {
                value.contains("sql") || value.contains("body") || value.contains("comment")
            });
            Ok(whitespace_alt(payload, use_comment))
        }
    }
}

fn push_percent_byte(out: &mut String, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push('%');
    out.push(HEX[(byte >> 4) as usize] as char);
    out.push(HEX[(byte & 0x0f) as usize] as char);
}

/// Percent-encode every byte outside the RFC 3986 unreserved set.
fn url_encode(payload: &str) -> String {
    let mut out = String::with_capacity(payload.len() * 3);
    for byte in payload.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            push_percent_byte(&mut out, byte);
        }
    }
    out
}

/// Percent-encode every byte, including unreserved characters.
fn hex_encode(payload: &str) -> String {
    let mut out = String::with_capacity(payload.len() * 3);
    for byte in payload.bytes() {
        push_percent_byte(&mut out, byte);
    }
    out
}

/// Escape non-ASCII scalars as `\uXXXX` (or a surrogate pair above U+FFFF).
/// ASCII bytes are left untouched so SQL/JS syntax remains intact.
fn unicode_escape(payload: &str) -> String {
    let mut out = String::with_capacity(payload.len() * 2);
    for ch in payload.chars() {
        if ch.is_ascii() {
            out.push(ch);
        } else {
            let mut units = [0u16; 2];
            for unit in ch.encode_utf16(&mut units) {
                out.push_str("\\u");
                out.push_str(&format!("{unit:04X}"));
            }
        }
    }
    out
}

/// Overlong two-byte UTF-8 forms for characters frequently filtered by WAFs.
/// The output stays printable ASCII; only body-like locations may use it.
fn overlong_utf8_encode(payload: &str) -> String {
    let mut out = String::with_capacity(payload.len() * 4);
    for ch in payload.chars() {
        if ch.is_ascii() && b"<>'\"()&=/% ;".contains(&(ch as u8)) {
            let byte = ch as u8;
            push_percent_byte(&mut out, 0xC0 | (byte >> 6));
            push_percent_byte(&mut out, 0x80 | (byte & 0x3F));
        } else {
            out.push(ch);
        }
    }
    out
}

fn html_entity_encode(payload: &str) -> String {
    let mut out = String::with_capacity(payload.len() * 2);
    for ch in payload.chars() {
        match ch {
            '&' => out.push_str("&#x26;"),
            '<' => out.push_str("&#x3c;"),
            '>' => out.push_str("&#x3e;"),
            '"' => out.push_str("&#x22;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn js_escape(payload: &str) -> String {
    let mut out = String::with_capacity(payload.len() * 2);
    for ch in payload.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '"' => out.push_str("\\\""),
            '<' => out.push_str("\\x3c"),
            '>' => out.push_str("\\x3e"),
            '&' => out.push_str("\\x26"),
            _ => out.push(ch),
        }
    }
    out
}

/// Alternate ASCII letter case, starting with uppercase. Non-letters are
/// preserved and do not advance the alternation.
fn case_mix(payload: &str) -> String {
    let mut uppercase = true;
    let mut out = String::with_capacity(payload.len());
    for ch in payload.chars() {
        if ch.is_ascii_alphabetic() {
            out.push(if uppercase {
                ch.to_ascii_uppercase()
            } else {
                ch.to_ascii_lowercase()
            });
            uppercase = !uppercase;
        } else {
            out.push(ch);
        }
    }
    out
}

/// SQL keyword tokens used to decide where `/**/` may replace whitespace.
const SQL_KEYWORDS: &[&str] = &[
    "select",
    "union",
    "where",
    "and",
    "or",
    "from",
    "order",
    "by",
    "group",
    "having",
    "limit",
    "insert",
    "update",
    "delete",
    "drop",
    "exec",
    "cast",
    "convert",
    "null",
    "true",
    "false",
    "like",
    "sleep",
    "waitfor",
    "delay",
    "benchmark",
    "pg_sleep",
];

/// Replace whitespace between two SQL keyword tokens with a `/**/` comment so
/// the statement still parses while keyword boundaries change.
fn comment_split(payload: &str) -> String {
    let parts: Vec<&str> = payload.split(' ').collect();
    let mut out = String::with_capacity(payload.len() + 8);
    for (index, part) in parts.iter().enumerate() {
        if index > 0 {
            if is_sql_keyword(parts[index - 1]) && is_sql_keyword(part) {
                out.push_str("/**/");
            } else {
                out.push(' ');
            }
        }
        out.push_str(part);
    }
    out
}

fn is_sql_keyword(raw: &str) -> bool {
    let token = raw.trim_matches(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_');
    SQL_KEYWORDS
        .iter()
        .any(|keyword| token.eq_ignore_ascii_case(keyword))
}

/// Alternate spaces with tab/newline URL escapes, or use `/**/` for SQL bodies.
fn whitespace_alt(payload: &str, use_comment: bool) -> String {
    if use_comment {
        return payload.replace(' ', "/**/");
    }
    let mut out = String::with_capacity(payload.len() * 3);
    let mut linefeed = false;
    for ch in payload.chars() {
        if ch == ' ' {
            out.push_str(if linefeed { "%0a" } else { "%09" });
            linefeed = !linefeed;
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_and_double_url_are_deterministic() {
        let once = apply_chain(&[Encoding::Url], "a b<>", Location::Query, None).unwrap();
        assert_eq!(once, "a%20b%3C%3E");
        assert_eq!(
            apply_chain(&[Encoding::Url], "a b<>", Location::Query, None).unwrap(),
            once
        );

        let twice = apply_chain(&[Encoding::UrlDouble], "a b<>", Location::Query, None).unwrap();
        assert_eq!(twice, "a%2520b%253C%253E");
        assert_eq!(
            apply_chain(&[Encoding::UrlDouble], "a b<>", Location::Query, None).unwrap(),
            twice
        );
    }

    #[test]
    fn header_rejects_invalid_encodings() {
        assert!(
            apply_chain(&[Encoding::OverlongUtf8], "'", Location::Header, None).is_err(),
            "overlong UTF-8 must never reach a header"
        );
        assert!(
            apply_chain(&[Encoding::OverlongUtf8], "'", Location::Cookie, None).is_err(),
            "overlong UTF-8 must never reach a cookie"
        );
        assert!(
            apply_chain(
                &[Encoding::Plain],
                "value\r\nX-Injected: 1",
                Location::Header,
                None
            )
            .is_err()
        );
        assert!(apply_chain(&[Encoding::Plain], "value\0nul", Location::Cookie, None).is_err());

        let hex = apply_chain(&[Encoding::Hex], "'", Location::Header, None).unwrap();
        assert_eq!(hex, "%27");
        assert!(hex.chars().all(|ch| ch.is_ascii_graphic()));
    }

    #[test]
    fn overlong_utf8_is_body_only() {
        assert_eq!(
            apply_chain(&[Encoding::OverlongUtf8], "'", Location::Query, None).unwrap(),
            "%C0%A7"
        );
        for location in [
            Location::Json,
            Location::Xml,
            Location::Path,
            Location::Header,
            Location::Cookie,
        ] {
            assert!(
                apply_chain(&[Encoding::OverlongUtf8], "'", location, None).is_err(),
                "overlong UTF-8 must be rejected for {location:?}"
            );
        }
    }

    #[test]
    fn chain_length_is_bounded() {
        let three = [Encoding::Plain; 3];
        assert!(apply_chain(&three, "x", Location::Query, None).is_ok());
        let four = [Encoding::Plain; 4];
        assert!(apply_chain(&four, "x", Location::Query, None).is_err());
    }

    #[test]
    fn output_bound_is_enforced() {
        let long = "<".repeat(2000);
        assert!(apply_chain(&[Encoding::Url], &long, Location::Query, None).is_err());
        let oversized = "a".repeat(MAX_OUTPUT + 1);
        assert!(apply_chain(&[], &oversized, Location::Query, None).is_err());
        let fits = "a".repeat(MAX_OUTPUT);
        assert_eq!(
            apply_chain(&[], &fits, Location::Query, None).unwrap(),
            fits
        );
    }

    #[test]
    fn path_rejects_route_delimiters() {
        assert!(apply_chain(&[Encoding::Plain], "a/b", Location::Path, None).is_err());
        assert!(apply_chain(&[Encoding::Plain], "a?b", Location::Path, None).is_err());
        assert!(apply_chain(&[Encoding::Plain], "a#b", Location::Path, None).is_err());
        // Reserved delimiters are rejected before a transform can hide them.
        assert!(apply_chain(&[Encoding::Url], "a/b", Location::Path, None).is_err());
    }

    #[test]
    fn case_mix_is_deterministic_and_ascii_only() {
        assert_eq!(
            apply_chain(&[Encoding::CaseMix], "select", Location::Query, None).unwrap(),
            "SeLeCt"
        );
        assert_eq!(
            apply_chain(&[Encoding::CaseMix], "select", Location::Query, None).unwrap(),
            "SeLeCt"
        );
        assert_eq!(
            apply_chain(&[Encoding::CaseMix], "şq", Location::Query, None).unwrap(),
            "şQ"
        );
    }

    #[test]
    fn fixed_transforms_are_exact() {
        assert_eq!(
            apply_chain(&[Encoding::HtmlEntity], "'<>", Location::Json, None).unwrap(),
            "&#x27;&#x3c;&#x3e;"
        );
        assert_eq!(
            apply_chain(&[Encoding::JsEscape], "a'b<c", Location::Json, None).unwrap(),
            "a\\'b\\x3cc"
        );
        assert_eq!(
            apply_chain(&[Encoding::Unicode], "é", Location::Json, None).unwrap(),
            "\\u00E9"
        );
        assert_eq!(
            apply_chain(&[Encoding::Hex], "'", Location::Query, None).unwrap(),
            "%27"
        );
    }

    #[test]
    fn whitespace_and_comment_variants() {
        assert_eq!(
            apply_chain(&[Encoding::WhitespaceAlt], "a b c", Location::Query, None).unwrap(),
            "a%09b%0ac"
        );
        assert_eq!(
            apply_chain(
                &[Encoding::WhitespaceAlt],
                "a b c",
                Location::Form,
                Some("sql body")
            )
            .unwrap(),
            "a/**/b/**/c"
        );
        assert_eq!(
            apply_chain(
                &[Encoding::CommentSplit],
                "UNION SELECT x",
                Location::Query,
                None
            )
            .unwrap(),
            "UNION/**/SELECT x"
        );
    }

    #[test]
    fn enums_round_trip_as_snake_case() {
        for (encoding, wire) in [
            (Encoding::Plain, "\"plain\""),
            (Encoding::Url, "\"url\""),
            (Encoding::UrlDouble, "\"url_double\""),
            (Encoding::Hex, "\"hex\""),
            (Encoding::Unicode, "\"unicode\""),
            (Encoding::OverlongUtf8, "\"overlong_utf8\""),
            (Encoding::HtmlEntity, "\"html_entity\""),
            (Encoding::JsEscape, "\"js_escape\""),
            (Encoding::CaseMix, "\"case_mix\""),
            (Encoding::CommentSplit, "\"comment_split\""),
            (Encoding::WhitespaceAlt, "\"whitespace_alt\""),
        ] {
            assert_eq!(serde_json::to_string(&encoding).unwrap(), wire);
        }
    }
}
