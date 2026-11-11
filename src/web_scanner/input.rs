// SPDX-License-Identifier: AGPL-3.0-only
//! Typed discovery and mutation of web input points (query, form, JSON, XML,
//! header, cookie, path and multipart) for SQLi/XSS probe planning.
//!
//! Everything here is pure: mutation returns the request material for a single
//! payload and never performs I/O. The scan engine consumes a deliberately narrow
//! subset (JSON body, header and path points); the remaining vectors stay unused
//! until their live flows exist.

use super::scope;
use serde::{Deserialize, Serialize};

/// Maximum accepted input-point identifier length.
pub const MAX_ID_LEN: usize = 128;
/// Maximum accepted input-point name length.
pub const MAX_NAME_LEN: usize = 256;
/// Maximum accepted RFC 6901 JSON pointer length.
pub const MAX_POINTER_LEN: usize = 512;
/// Maximum accepted payload value length for a single mutation.
pub const MAX_VALUE_LEN: usize = 4096;

const ALLOWED_METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE"];

/// Headers that may never be mutated even though they are valid HTTP tokens.
/// `Host`, framing and authentication headers change request semantics or leak
/// credentials, so they stay out of the writable surface.
const FORBIDDEN_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "transfer-encoding",
    "connection",
    "te",
    "trailer",
    "upgrade",
    "expect",
];

/// Case-insensitive markers that identify a cookie as session-bearing. A name
/// containing one of these is treated as read-only regardless of caller intent.
const SESSION_COOKIE_MARKERS: &[&str] = &[
    "session", "sess", "sid", "auth", "token", "jwt", "csrf", "xsrf",
];

/// Where an input value lives in the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Location {
    Query,
    Form,
    Json,
    Xml,
    Header,
    Cookie,
    Path,
    Multipart,
}

/// The JSON value type a JSON input point is expected to carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueType {
    String,
    Number,
    Boolean,
    Array,
    Object,
}

/// One typed request input that a probe may mutate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputPoint {
    pub id: String,
    pub location: Location,
    pub name: String,
    #[serde(default)]
    pub json_pointer: Option<String>,
    pub value_type: ValueType,
    pub writable: bool,
    pub method: String,
}

impl InputPoint {
    /// Validate the declared shape before any mutation is attempted.
    ///
    /// Location-specific rules mirror the scan's existing conventions: query,
    /// form and multipart names use [`scope::valid_name`], JSON inputs need a
    /// resolvable RFC 6901 pointer, headers must be valid HTTP tokens outside
    /// the forbidden set, and session-looking cookies can never be writable.
    pub fn validate(&self) -> Result<(), String> {
        if self.id.is_empty() || self.id.len() > MAX_ID_LEN {
            return Err(format!("input id must be between 1 and {MAX_ID_LEN} bytes"));
        }
        if contains_control(&self.id) {
            return Err("input id contains a control character".into());
        }
        if self.name.is_empty() || self.name.len() > MAX_NAME_LEN {
            return Err(format!(
                "input name must be between 1 and {MAX_NAME_LEN} bytes"
            ));
        }
        if contains_control(&self.name) {
            return Err("input name contains a control character".into());
        }
        if !ALLOWED_METHODS.contains(&self.method.as_str()) {
            return Err(format!("unsupported HTTP method '{}'", self.method));
        }

        match self.location {
            Location::Query | Location::Form | Location::Multipart => {
                if !scope::valid_name(&self.name) {
                    return Err(format!(
                        "input name '{}' is not a valid parameter name",
                        self.name
                    ));
                }
            }
            Location::Path => {
                if !valid_path_name(&self.name) {
                    return Err(format!(
                        "input segment '{}' is not a valid route placeholder",
                        self.name
                    ));
                }
            }
            Location::Header => {
                if !is_header_allowed(&self.name) {
                    return Err(format!("header '{}' is not writable", self.name));
                }
            }
            Location::Cookie => {
                if !is_http_token(&self.name) {
                    return Err(format!("cookie '{}' is not a valid HTTP token", self.name));
                }
            }
            Location::Json => {
                let pointer = self
                    .json_pointer
                    .as_deref()
                    .ok_or_else(|| "JSON input requires a json_pointer".to_owned())?;
                if pointer.is_empty() || !valid_json_pointer(pointer) {
                    return Err(format!("invalid JSON pointer '{pointer}'"));
                }
            }
            Location::Xml => {
                if self.json_pointer.is_some() {
                    return Err("xml inputs must not declare a json_pointer".into());
                }
            }
        }

        if self.location != Location::Json && self.json_pointer.is_some() {
            return Err("json_pointer is only valid for JSON inputs".into());
        }
        if self.location == Location::Cookie && self.writable && is_session_cookie(&self.name) {
            return Err(format!(
                "cookie '{}' looks session-bearing and is not writable",
                self.name
            ));
        }
        Ok(())
    }
}

/// A resolved mutation plan for one input point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mutation {
    location: Location,
    json_pointer: Option<String>,
    path_segment: Option<usize>,
}

impl Mutation {
    /// Build a mutation plan from a validated input point.
    ///
    /// `path_segment` is the zero-based index of the declared route segment and
    /// is required exactly for [`Location::Path`] inputs.
    pub fn for_point(point: &InputPoint, path_segment: Option<usize>) -> Result<Self, String> {
        point.validate()?;
        if !point.writable {
            return Err(format!("input '{}' is not writable", point.id));
        }
        match (point.location, path_segment) {
            (Location::Path, Some(index)) if index < 64 => Ok(Self {
                location: point.location,
                json_pointer: None,
                path_segment: Some(index),
            }),
            (Location::Path, Some(_)) => Err("path segment index is out of range".into()),
            (Location::Path, None) => Err("path inputs require a segment index".into()),
            (_, Some(_)) => Err("a path segment index is only valid for path inputs".into()),
            (_, None) => Ok(Self {
                location: point.location,
                json_pointer: point.json_pointer.clone(),
                path_segment: None,
            }),
        }
    }

    /// Apply one payload to a path segment by percent-encoding the whole value
    /// before the structural guard. This is required for diagnostic payloads that
    /// legitimately contain a route delimiter (for example a balanced closing tag):
    /// encoding it keeps the request target at exactly one segment, so the declared
    /// route cannot gain a segment, a query or a fragment. Traversal-only values
    /// and control bytes are still rejected.
    pub fn apply_path_encoded(&self, path: &str, payload: &str) -> Result<String, String> {
        if self.location != Location::Path {
            return Err("encoded path mutation requires a path input".into());
        }
        let index = self
            .path_segment
            .ok_or_else(|| "path mutation is missing a segment index".to_owned())?;
        if payload.len() > MAX_VALUE_LEN {
            return Err(format!(
                "payload is {} bytes, exceeding the {MAX_VALUE_LEN}-byte limit",
                payload.len()
            ));
        }
        if !path.starts_with('/') || path.contains('?') || path.contains('#') {
            return Err("base path must be canonical and query-free".into());
        }
        if payload == "." || payload == ".." || contains_control(payload) {
            return Err("payload would traverse to a different route".into());
        }
        let encoded = percent_encode_segment(payload);
        if encoded.contains(['/', '?', '#']) {
            return Err("payload would change the route structure".into());
        }
        let mut segments: Vec<&str> = path.split('/').collect();
        let position = index + 1;
        if position >= segments.len() {
            return Err(format!("path segment index {index} is out of bounds"));
        }
        segments[position] = &encoded;
        Ok(segments.join("/"))
    }

    /// Apply one payload and return the replacement request material.
    ///
    /// The meaning of the returned string follows the location: JSON inputs
    /// return the re-serialized document, path inputs return the full path,
    /// XML inputs return escaped text only, and every other location returns
    /// the replacement value. Query/form/multipart callers remain responsible
    /// for percent-encoding and joining the value into the request.
    pub fn apply(&self, original: &str, payload: &str) -> Result<String, String> {
        if payload.len() > MAX_VALUE_LEN {
            return Err(format!(
                "payload is {} bytes, exceeding the {MAX_VALUE_LEN}-byte limit",
                payload.len()
            ));
        }
        match self.location {
            Location::Json => {
                let pointer = self
                    .json_pointer
                    .as_deref()
                    .ok_or_else(|| "JSON mutation is missing a pointer".to_owned())?;
                apply_json(original, pointer, payload)
            }
            Location::Xml => apply_xml(payload),
            Location::Header | Location::Cookie => apply_field_value(payload),
            Location::Path => {
                let index = self
                    .path_segment
                    .ok_or_else(|| "path mutation is missing a segment index".to_owned())?;
                apply_path(original, index, payload)
            }
            Location::Query | Location::Form | Location::Multipart => apply_value(payload),
        }
    }
}

/// Maximum number of typed input-probe report rows per scan. The derived point
/// budget is the same value so one row can never require unbounded requests.
pub const MAX_INPUT_PROBES: usize = 16;

/// Report-facing location of a live typed input probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputProbeLocation {
    Query,
    Body,
    Header,
    Path,
}

/// Diagnostic family a typed input probe exercised.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputProbeFamily {
    SqlError,
    Markup,
    SqlUnion,
    NoSqlMongo,
}

/// Outcome of one typed input probe. The labels mirror the existing SQL and
/// reflected-markup ledgers without retaining their observation payloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputProbeOutcome {
    SqlErrorSignature,
    ErrorSignature,
    NoErrorSignature,
    ReflectedMarkup,
    Reflected,
    NotReflected,
    Inconclusive,
    Unstable,
    Unassessed,
    UnionMarker,
    UnionPartial,
    UnionNoMarker,
    NoSqlDifferential,
    NoSqlPartial,
    NoSqlNoDifferential,
}

/// Conservative confidence for a typed input probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputProbeConfidence {
    Confirmed,
    Unconfirmed,
    Inconclusive,
    Unassessed,
}

/// One bounded typed-input diagnostic row.
///
/// Only stable labels and an evidence hash are retained. Payloads, marker
/// values and response bodies are never serialized.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputProbeRow {
    pub location: InputProbeLocation,
    pub name: String,
    pub family: InputProbeFamily,
    pub method: String,
    pub path: String,
    pub outcome: InputProbeOutcome,
    pub confidence: InputProbeConfidence,
    pub evidence: String,
    /// Bounded exchange of the representative probe, when one completed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_exchange: Option<crate::model::HttpExchange>,
}

impl InputProbeRow {
    /// Validate bounded, non-sensitive report evidence before persistence.
    pub fn validate(&self) -> Result<(), String> {
        if self.name.is_empty() || self.name.len() > MAX_NAME_LEN || contains_control(&self.name) {
            return Err("invalid typed input-probe name".into());
        }
        if !ALLOWED_METHODS.contains(&self.method.as_str()) {
            return Err("invalid typed input-probe method".into());
        }
        if !self.path.starts_with('/')
            || self.path.len() > 1024
            || self.path.contains(['?', '#', '\\'])
            || !self.path.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err("invalid typed input-probe path".into());
        }
        if self.evidence.len() != 64 || !self.evidence.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err("invalid typed input-probe evidence hash".into());
        }
        if let Some(exchange) = &self.http_exchange {
            exchange.validate()?;
        }
        Ok(())
    }
}

/// True when the string contains any ASCII or Unicode control character.
fn contains_control(value: &str) -> bool {
    value.chars().any(char::is_control)
}

/// HTTP token syntax from RFC 7230: a non-empty run of token characters.
pub fn is_http_token(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

/// Whether a header may be mutated: any custom HTTP token except the fixed
/// forbidden set. The documented standard set (`User-Agent`, `Referer`,
/// `X-Forwarded-For`, `Accept-Language`, `Content-Language`,
/// `X-Requested-With`) is accepted by the same token rule.
pub fn is_header_allowed(name: &str) -> bool {
    is_http_token(name) && !FORBIDDEN_HEADERS.contains(&name.to_ascii_lowercase().as_str())
}

/// Whether a cookie name looks session-bearing and therefore read-only.
pub fn is_session_cookie(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("__host-")
        || lower.starts_with("__secure-")
        || SESSION_COOKIE_MARKERS
            .iter()
            .any(|marker| lower.contains(marker))
}

/// A path input name is either a plain valid name or a `{placeholder}`.
fn valid_path_name(name: &str) -> bool {
    if scope::valid_name(name) {
        return true;
    }
    name.strip_prefix('{')
        .and_then(|inner| inner.strip_suffix('}'))
        .is_some_and(scope::valid_name)
}

/// RFC 6901 pointer syntax: empty or `/`-separated reference tokens with only
/// `~0` and `~1` escapes.
pub fn valid_json_pointer(pointer: &str) -> bool {
    if pointer.len() > MAX_POINTER_LEN || contains_control(pointer) {
        return false;
    }
    if pointer.is_empty() {
        return true;
    }
    if !pointer.starts_with('/') {
        return false;
    }
    pointer.split('/').skip(1).all(valid_pointer_token)
}

fn valid_pointer_token(token: &str) -> bool {
    let mut chars = token.chars();
    while let Some(ch) = chars.next() {
        if ch == '~' && !matches!(chars.next(), Some('0' | '1')) {
            return false;
        }
    }
    true
}

fn unescape_pointer_token(token: &str) -> Result<String, String> {
    let mut out = String::with_capacity(token.len());
    let mut chars = token.chars();
    while let Some(ch) = chars.next() {
        if ch == '~' {
            match chars.next() {
                Some('0') => out.push('~'),
                Some('1') => out.push('/'),
                _ => return Err(format!("invalid JSON pointer escape in '{token}'")),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

/// Replace the value at a JSON pointer while preserving the existing type.
///
/// Only existing keys and in-bounds array indices are accepted: adding a key
/// or appending with `-` would change the document shape, so those pointers
/// are rejected as out of bounds.
pub fn apply_json(document: &str, pointer: &str, payload: &str) -> Result<String, String> {
    let mut root: serde_json::Value = serde_json::from_str(document)
        .map_err(|error| format!("invalid JSON document: {error}"))?;
    set_json_pointer(&mut root, pointer, payload)?;
    serde_json::to_string(&root).map_err(|error| format!("failed to serialize JSON: {error}"))
}

fn set_json_pointer(
    root: &mut serde_json::Value,
    pointer: &str,
    payload: &str,
) -> Result<(), String> {
    if !valid_json_pointer(pointer) {
        return Err(format!("invalid JSON pointer '{pointer}'"));
    }
    if pointer.is_empty() {
        *root = coerce_json_value(root, payload)?;
        return Ok(());
    }
    let tokens = pointer
        .split('/')
        .skip(1)
        .map(unescape_pointer_token)
        .collect::<Result<Vec<_>, _>>()?;
    let (last, parents) = tokens
        .split_last()
        .ok_or_else(|| "JSON pointer has no reference tokens".to_owned())?;

    let mut current = root;
    for token in parents {
        current = match current {
            serde_json::Value::Object(map) => map
                .get_mut(token)
                .ok_or_else(|| format!("JSON pointer segment '{token}' does not exist"))?,
            serde_json::Value::Array(items) => {
                let index = array_index(token, items.len())?;
                &mut items[index]
            }
            serde_json::Value::Null => {
                return Err("JSON pointer traverses a null parent".into());
            }
            _ => return Err("JSON pointer traverses a scalar parent".into()),
        };
    }

    match current {
        serde_json::Value::Object(map) => {
            let slot = map
                .get_mut(last)
                .ok_or_else(|| format!("JSON pointer segment '{last}' does not exist"))?;
            *slot = coerce_json_value(slot, payload)?;
            Ok(())
        }
        serde_json::Value::Array(items) => {
            let index = array_index(last, items.len())?;
            items[index] = coerce_json_value(&items[index], payload)?;
            Ok(())
        }
        serde_json::Value::Null => Err("JSON pointer targets a null parent".into()),
        _ => Err("JSON pointer targets a scalar parent".into()),
    }
}

fn array_index(token: &str, len: usize) -> Result<usize, String> {
    if token == "-" {
        return Err("JSON pointer append index '-' is out of bounds".into());
    }
    let index = token
        .parse::<usize>()
        .map_err(|_| format!("JSON pointer array index '{token}' is invalid"))?;
    if index >= len {
        return Err(format!(
            "JSON pointer array index {index} is out of bounds for length {len}"
        ));
    }
    Ok(index)
}

fn coerce_json_value(
    existing: &serde_json::Value,
    payload: &str,
) -> Result<serde_json::Value, String> {
    match existing {
        serde_json::Value::String(_) => Ok(serde_json::Value::String(payload.to_owned())),
        serde_json::Value::Number(_) => match serde_json::from_str(payload) {
            Ok(serde_json::Value::Number(number)) => Ok(serde_json::Value::Number(number)),
            _ => Err("payload is not a valid JSON number for this input".into()),
        },
        serde_json::Value::Bool(_) => match payload {
            "true" => Ok(serde_json::Value::Bool(true)),
            "false" => Ok(serde_json::Value::Bool(false)),
            _ => Err("payload is not a valid JSON boolean for this input".into()),
        },
        serde_json::Value::Array(_) => match serde_json::from_str(payload) {
            Ok(array @ serde_json::Value::Array(_)) => Ok(array),
            _ => Err("payload is not a valid JSON array for this input".into()),
        },
        serde_json::Value::Object(_) => match serde_json::from_str(payload) {
            Ok(object @ serde_json::Value::Object(_)) => Ok(object),
            _ => Err("payload is not a valid JSON object for this input".into()),
        },
        serde_json::Value::Null => Err("cannot preserve the type of a null JSON value".into()),
    }
}

/// Validate and return a header or cookie field value. HTTP field values must
/// stay on one line and must not carry NUL, CR or LF.
pub fn apply_field_value(payload: &str) -> Result<String, String> {
    if payload.chars().any(char::is_control) {
        return Err("header or cookie value contains a control character".into());
    }
    Ok(payload.to_owned())
}

/// Validate and return a query, form or multipart value. Percent-encoding and
/// joining into the request body remain the caller's responsibility.
pub fn apply_value(payload: &str) -> Result<String, String> {
    if contains_control(payload) {
        return Err("parameter value contains a control character".into());
    }
    Ok(payload.to_owned())
}

/// Escape a text node or attribute value for XML.
pub fn apply_xml(payload: &str) -> Result<String, String> {
    if contains_control(payload) {
        return Err("XML value contains a control character".into());
    }
    Ok(escape_xml(payload))
}

fn escape_xml(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Replace exactly one path segment. Structural delimiters and control bytes
/// are rejected, and every other non-unreserved byte is percent-encoded so the
/// route template cannot change shape.
pub fn apply_path(path: &str, segment: usize, payload: &str) -> Result<String, String> {
    if !path.starts_with('/') {
        return Err("path must be absolute".into());
    }
    if path.contains('?') || path.contains('#') {
        return Err("path must not contain a query or fragment".into());
    }
    if payload == "." || payload == ".." {
        return Err("payload would traverse to a different route".into());
    }
    if payload.contains('/')
        || payload.contains('?')
        || payload.contains('#')
        || contains_control(payload)
    {
        return Err("payload would change the route structure".into());
    }

    let encoded = percent_encode_segment(payload);
    let mut segments: Vec<&str> = path.split('/').collect();
    let position = segment + 1;
    if position >= segments.len() {
        return Err(format!("path segment index {segment} is out of bounds"));
    }
    segments[position] = &encoded;
    Ok(segments.join("/"))
}

/// Percent-encode everything except RFC 3986 unreserved characters.
pub fn percent_encode_segment(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(value.len() * 3);
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn point(location: Location, name: &str, writable: bool) -> InputPoint {
        InputPoint {
            id: "input-1".into(),
            location,
            name: name.into(),
            json_pointer: None,
            value_type: ValueType::String,
            writable,
            method: "POST".into(),
        }
    }

    fn json_point(pointer: &str, value_type: ValueType) -> InputPoint {
        InputPoint {
            json_pointer: Some(pointer.into()),
            value_type,
            ..point(Location::Json, "body", true)
        }
    }

    fn parse(document: &str) -> Value {
        serde_json::from_str(document).expect("mutated document must remain valid JSON")
    }

    #[test]
    fn json_pointer_preserves_type() {
        let document = r#"{"s":"x","n":1,"b":true,"a":[1],"o":{"k":1}}"#;

        let mutation = Mutation::for_point(&json_point("/s", ValueType::String), None).unwrap();
        let mutated = parse(&mutation.apply(document, "42").unwrap());
        assert_eq!(mutated["s"], Value::String("42".into()));

        let mutation = Mutation::for_point(&json_point("/n", ValueType::Number), None).unwrap();
        let mutated = parse(&mutation.apply(document, "7").unwrap());
        assert_eq!(mutated["n"].as_i64(), Some(7));

        let mutation = Mutation::for_point(&json_point("/b", ValueType::Boolean), None).unwrap();
        let mutated = parse(&mutation.apply(document, "false").unwrap());
        assert_eq!(mutated["b"], Value::Bool(false));

        let mutation = Mutation::for_point(&json_point("/a", ValueType::Array), None).unwrap();
        let mutated = parse(&mutation.apply(document, "[1,2,3]").unwrap());
        assert_eq!(mutated["a"].as_array().map(Vec::len), Some(3));

        let mutation = Mutation::for_point(&json_point("/o", ValueType::Object), None).unwrap();
        let mutated = parse(&mutation.apply(document, r#"{"k":2}"#).unwrap());
        assert_eq!(mutated["o"]["k"].as_i64(), Some(2));
    }

    #[test]
    fn json_pointer_type_mismatch_is_rejected() {
        let document = r#"{"n":1,"b":true}"#;
        let number = Mutation::for_point(&json_point("/n", ValueType::Number), None).unwrap();
        assert!(number.apply(document, "not-a-number").is_err());
        let boolean = Mutation::for_point(&json_point("/b", ValueType::Boolean), None).unwrap();
        assert!(boolean.apply(document, "yes").is_err());
    }

    #[test]
    fn invalid_pointer_is_rejected() {
        let document = r#"{"s":"x","a":[1],"o":{"k":1}}"#;
        assert!(apply_json(document, "/missing", "1").is_err());
        assert!(apply_json(document, "/a/5", "1").is_err());
        assert!(apply_json(document, "/a/-", "1").is_err());
        assert!(apply_json(document, "/o/k/deep", "1").is_err());
        assert!(apply_json(document, "no-leading-slash", "1").is_err());
        assert!(apply_json(document, "/bad~2escape", "1").is_err());

        let mut invalid = json_point("no-leading-slash", ValueType::String);
        assert!(invalid.validate().is_err());
        invalid.json_pointer = Some("/s".into());
        assert!(invalid.validate().is_ok());

        let mut foreign = point(Location::Query, "q", true);
        foreign.json_pointer = Some("/s".into());
        assert!(foreign.validate().is_err());
    }

    #[test]
    fn header_value_rejects_crlf_and_nul() {
        let header = point(Location::Header, "User-Agent", true);
        let mutation = Mutation::for_point(&header, None).unwrap();
        assert!(mutation.apply("", "value\r\nX-Injected: 1").is_err());
        assert!(mutation.apply("", "value\nmore").is_err());
        assert!(mutation.apply("", "value\0nul").is_err());
        assert_eq!(mutation.apply("", "Mozilla/5.0").unwrap(), "Mozilla/5.0");
    }

    #[test]
    fn header_allow_list_enforced() {
        assert!(is_header_allowed("User-Agent"));
        assert!(is_header_allowed("Referer"));
        assert!(is_header_allowed("X-Forwarded-For"));
        assert!(is_header_allowed("Accept-Language"));
        assert!(is_header_allowed("Content-Language"));
        assert!(is_header_allowed("X-Requested-With"));
        assert!(is_header_allowed("X-Custom-Token"));
        assert!(!is_header_allowed("Host"));
        assert!(!is_header_allowed("Authorization"));
        assert!(!is_header_allowed("Content-Length"));
        assert!(!is_header_allowed(""), "empty header name must be rejected");

        let forbidden = point(Location::Header, "Authorization", true);
        assert!(forbidden.validate().is_err());
    }

    #[test]
    fn session_cookie_is_not_writable() {
        for name in [
            "JSESSIONID",
            "PHPSESSID",
            "sid",
            "__Host-session",
            "__Secure-auth",
            "csrftoken",
        ] {
            assert!(is_session_cookie(name), "{name} must look session-bearing");
            let writable = point(Location::Cookie, name, true);
            assert!(writable.validate().is_err());
            let readonly = point(Location::Cookie, name, false);
            assert!(readonly.validate().is_ok());
            assert!(Mutation::for_point(&readonly, None).is_err());
        }
        let ordinary = point(Location::Cookie, "theme", true);
        assert!(ordinary.validate().is_ok());
    }

    #[test]
    fn path_segment_mutation_stays_in_template() {
        let path = point(Location::Path, "{id}", true);
        let mutation = Mutation::for_point(&path, Some(1)).unwrap();
        assert_eq!(
            mutation.apply("/api/123/items", "abc").unwrap(),
            "/api/abc/items"
        );
        assert_eq!(
            mutation.apply("/api/123/items", "a b").unwrap(),
            "/api/a%20b/items"
        );
        assert_eq!(
            mutation.apply("/api/123/items", "a=b&c").unwrap(),
            "/api/a%3Db%26c/items"
        );
        for payload in ["../", "..", "a/b", "a?b", "a#b", "bad\u{1}"] {
            assert!(
                mutation.apply("/api/123/items", payload).is_err(),
                "payload {payload:?} must be rejected"
            );
        }
        assert!(mutation.apply("/api/123/items/", "x").is_ok());
        assert!(
            Mutation::for_point(&path, Some(9))
                .unwrap()
                .apply("/api/123/items", "x")
                .is_err()
        );
        assert!(Mutation::for_point(&path, None).is_err());
    }

    #[test]
    fn xml_values_are_escaped() {
        let xml = point(Location::Xml, "soap:Body", true);
        let mutation = Mutation::for_point(&xml, None).unwrap();
        assert_eq!(
            mutation.apply("", "<a & b>\"'").unwrap(),
            "&lt;a &amp; b&gt;&quot;&apos;"
        );
        assert!(mutation.apply("", "bad\0").is_err());
    }

    #[test]
    fn parameters_and_bounds_are_validated() {
        let query = point(Location::Query, "q", true);
        let mutation = Mutation::for_point(&query, None).unwrap();
        assert_eq!(mutation.apply("", "1' OR '1'='1").unwrap(), "1' OR '1'='1");

        let mut long = query.clone();
        long.id = "a".repeat(MAX_ID_LEN + 1);
        assert!(long.validate().is_err());
        let mut long = query.clone();
        long.name = "a".repeat(MAX_NAME_LEN + 1);
        assert!(long.validate().is_err());
        let mut long = json_point("/s", ValueType::String);
        long.json_pointer = Some(format!("/{}", "a".repeat(MAX_POINTER_LEN)));
        assert!(long.validate().is_err());
        let mut invalid_name = point(Location::Query, "a b", true);
        assert!(invalid_name.validate().is_err());
        invalid_name.location = Location::Form;
        assert!(invalid_name.validate().is_err());
        let mut method = query.clone();
        method.method = "get".into();
        assert!(method.validate().is_err());
        assert!(mutation.apply("", &"x".repeat(MAX_VALUE_LEN + 1)).is_err());
    }

    #[test]
    fn non_writable_points_cannot_be_mutated() {
        let readonly = point(Location::Query, "q", false);
        assert!(readonly.validate().is_ok());
        assert!(Mutation::for_point(&readonly, None).is_err());
    }

    #[test]
    fn enums_round_trip_as_snake_case() {
        for (location, wire) in [
            (Location::Query, "\"query\""),
            (Location::Form, "\"form\""),
            (Location::Json, "\"json\""),
            (Location::Xml, "\"xml\""),
            (Location::Header, "\"header\""),
            (Location::Cookie, "\"cookie\""),
            (Location::Path, "\"path\""),
            (Location::Multipart, "\"multipart\""),
        ] {
            assert_eq!(serde_json::to_string(&location).unwrap(), wire);
        }
        assert_eq!(
            serde_json::to_string(&ValueType::String).unwrap(),
            "\"string\""
        );
        assert_eq!(
            serde_json::to_string(&ValueType::Object).unwrap(),
            "\"object\""
        );
    }
}
