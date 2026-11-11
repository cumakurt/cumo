// SPDX-License-Identifier: AGPL-3.0-only
//! Stored-XSS confirmation behind an explicit operator-declared write/read fixture.
//!
//! Stored payloads mutate application state, so this family is never inferred from a discovered
//! form. The operator declares one fixture: a scoped write endpoint with an approved body
//! declaration, the dynamic field that receives the payload, a canonical read-back GET path and
//! either an explicit restoration program (at most four steps) or a `disposable` declaration.
//!
//! Each fixture receives exactly two writes, one per independent inert payload, and never a
//! retry. A row is confirmed only when every write completed exactly once, the read-back page of
//! BOTH payloads contains that payload's unique bounded marker verbatim, the isolated-browser
//! `cumoXss` oracle fired for BOTH independent markers, and the restoration program succeeded
//! (or the fixture is declared disposable). A failed restoration is `restoration_required` and is
//! never confirmed. No payload, body, marker value or session value is serialized.
//!
//! # Local permit rules
//!
//! `web_sessions::browser_login::permit` is private to the session runtime, so this module
//! carries a local equivalent with the same validation rules: a scoped canonical path, a bounded
//! set of explicit string fields, bounded values and no control characters. The caller owns the
//! one-use window.

use super::{Placement, scope};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Per-run candidate ceiling; the configuration ceiling is and must remain this low.
const MAX_ROWS: usize = 4;
const MAX_CANDIDATES: usize = 128;
const MAX_BODY_BYTES: usize = 32768;
const MARKER_HEX_LEN: usize = 16;
const MAX_FIELDS: usize = 16;
const MAX_FIELD_VALUE: usize = 2048;
const MAX_RESTORE_STEPS: usize = 4;
/// Maximum accepted RFC 6901 JSON pointer length for a JSON vector.
const MAX_JSON_POINTER: usize = 512;
/// Maximum accepted header value length for a header vector.
const MAX_HEADER_VALUE: usize = 4096;
/// Transport body bound shared with the native credential transport.
const MAX_REQUEST_BODY: usize = 8192;
/// Header vectors may only write these request fields. Framing, authentication and cookie
/// headers change request semantics or carry secrets, so they are never writable here.
pub const ALLOWED_HEADERS: [&str; 4] = [
    "User-Agent",
    "Referer",
    "X-Forwarded-For",
    "X-Requested-With",
];
/// Approved writes per declared fixture: one per independent payload.
pub const WRITES_PER_FIXTURE: usize = 2;
/// The global name exposed by the existing inert browser oracle.
pub const ORACLE_GLOBAL: &str = super::xss::ORACLE_GLOBAL;

pub const DEFAULT_MAX_STORED_XSS_CHECKS: usize = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Encoding {
    Form,
    Json,
}

impl Encoding {
    pub fn content_type(self) -> &'static str {
        match self {
            Encoding::Form => "application/x-www-form-urlencoded",
            Encoding::Json => "application/json",
        }
    }
}

/// Persistence vector for a declared fixture.
///
/// `Form` is the default and preserves the existing body-encoded fixture behavior. `Json` writes
/// an escaped JSON string at a declared field or RFC 6901 pointer. `Header` writes one allow-listed
/// request header value and never sends a body. The scan engine currently sends only the default
/// form vector; JSON and header rendering are available to the confirmation planning layer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(not(test), allow(dead_code))]
pub enum Vector {
    #[default]
    Form,
    Json,
    Header,
}

impl Vector {
    fn is_form(&self) -> bool {
        *self == Self::Form
    }
}

/// One rendered write for a declared vector. It carries request material only; the caller owns
/// transport and must send it at most once.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub enum RenderedWrite {
    Body { content_type: String, body: String },
    Header { name: String, value: String },
}

/// Local equivalent of the session-runtime mutation permit. The caller owns the one-use window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Permit {
    pub path: String,
    pub encoding: Encoding,
    /// Exactly the declared fields are sent. A `null` value is replaced at runtime.
    pub fields: BTreeMap<String, Option<String>>,
}

impl Permit {
    pub fn validate(&self) -> Result<(), String> {
        if !crate::web_sessions::valid_path(&self.path)
            || self.fields.is_empty()
            || self.fields.len() > MAX_FIELDS
        {
            return Err(
                "Stored-XSS permits require a scoped canonical write path and bounded fields"
                    .into(),
            );
        }
        if self.fields.iter().any(|(name, value)| {
            !field_name(name)
                || value
                    .as_ref()
                    .is_some_and(|value| !field_value(value) || value.len() > MAX_FIELD_VALUE)
        }) {
            return Err("Stored-XSS permits require bounded explicit string fields".into());
        }
        Ok(())
    }

    /// Canonical `(content_type, body)` for one payload value. The declared field must already be
    /// declared dynamic so a fixed operator value can never be silently replaced.
    pub fn render(&self, field: &str, payload: &str) -> Option<(String, String)> {
        if !field_name(field) || !field_value(payload) {
            return None;
        }
        let mut fields = self.fields.clone();
        match fields.get_mut(field) {
            Some(slot) if slot.is_none() => *slot = Some(payload.to_owned()),
            _ => return None,
        }
        let values = fields
            .into_iter()
            .map(|(name, value)| (name, value.unwrap_or_default()))
            .collect::<BTreeMap<_, _>>();
        let body = match self.encoding {
            Encoding::Form => values
                .iter()
                .map(|(name, value)| {
                    format!(
                        "{}={}",
                        super::verification::encode_query_value(name),
                        super::verification::encode_query_value(value)
                    )
                })
                .collect::<Vec<_>>()
                .join("&"),
            Encoding::Json => serde_json::to_string(&values).ok()?,
        };
        (body.len() <= MAX_REQUEST_BODY).then(|| (self.encoding.content_type().into(), body))
    }
}

fn field_name(value: &str) -> bool {
    !value.is_empty() && value.len() <= 64 && !value.chars().any(char::is_control)
}

fn field_value(value: &str) -> bool {
    value.len() <= MAX_REQUEST_BODY && !value.chars().any(char::is_control)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreMethod {
    Get,
    Post,
}

/// One declared restoration step. POST steps carry only fixed values; the payload is never
/// replayed during restoration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreStep {
    pub method: RestoreMethod,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<RestoreBody>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreBody {
    pub encoding: Encoding,
    pub fields: BTreeMap<String, String>,
}

impl RestoreStep {
    fn validate(&self) -> Result<(), String> {
        if !crate::web_sessions::valid_path(&self.path) {
            return Err("Restoration steps require scoped canonical paths".into());
        }
        match (self.method, &self.body) {
            (RestoreMethod::Get, None) => Ok(()),
            (RestoreMethod::Post, Some(body)) => {
                if body.fields.is_empty()
                    || body.fields.len() > MAX_FIELDS
                    || body.fields.iter().any(|(name, value)| {
                        !field_name(name) || !field_value(value) || value.len() > MAX_FIELD_VALUE
                    })
                {
                    return Err("Restoration POST steps require bounded fixed fields".into());
                }
                Ok(())
            }
            _ => Err(
                "Restoration steps require a GET without a body or a POST with fixed fields".into(),
            ),
        }
    }

    /// Canonical `(content_type, body)` for a POST step.
    pub fn render(&self) -> Option<(String, String)> {
        let body = self.body.as_ref()?;
        let encoded = match body.encoding {
            Encoding::Form => body
                .fields
                .iter()
                .map(|(name, value)| {
                    format!(
                        "{}={}",
                        super::verification::encode_query_value(name),
                        super::verification::encode_query_value(value)
                    )
                })
                .collect::<Vec<_>>()
                .join("&"),
            Encoding::Json => serde_json::to_string(&body.fields).ok()?,
        };
        (encoded.len() <= MAX_REQUEST_BODY).then(|| (body.encoding.content_type().into(), encoded))
    }
}

/// Operator-declared write/read fixture. The declaration is the permit; no write is sent
/// without it and the runtime enforces [`WRITES_PER_FIXTURE`] with no retry path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fixture {
    /// Canonical query-free read-back GET path.
    pub read_path: String,
    pub permit: Permit,
    /// Declared dynamic field that receives the payload.
    pub payload_field: String,
    /// Persistence vector. Defaults to `Form` so existing declarations stay valid.
    #[serde(default, skip_serializing_if = "Vector::is_form")]
    pub vector: Vector,
    /// Declared RFC 6901 pointer for the JSON vector. When absent the payload is written at the
    /// top-level `payload_field`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json_pointer: Option<String>,
    /// Declared allow-listed header name for the header vector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    /// The fixture state may be left as written; no restoration program is required.
    #[serde(default, skip_serializing_if = "is_false")]
    pub disposable: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub restoration: Vec<RestoreStep>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl Fixture {
    pub fn validate(&self) -> Result<(), String> {
        if !crate::web_sessions::valid_path(&self.read_path)
            || self.read_path.contains(['%', '\\', '#'])
        {
            return Err("Stored-XSS fixtures require a canonical query-free read-back path".into());
        }
        match self.vector {
            Vector::Form => {
                self.validate_body_vector()?;
                if self.json_pointer.is_some() {
                    return Err("JSON pointers require the JSON vector".into());
                }
                if self.header.is_some() {
                    return Err("Declared headers require the header vector".into());
                }
            }
            Vector::Json => {
                self.validate_body_vector()?;
                if self.permit.encoding != Encoding::Json {
                    return Err("Stored-XSS JSON vectors require JSON permit encoding".into());
                }
                if let Some(pointer) = &self.json_pointer
                    && !json_pointer(pointer)
                {
                    return Err("Stored-XSS JSON vectors require a bounded RFC 6901 pointer".into());
                }
                if self.header.is_some() {
                    return Err("Stored-XSS JSON vectors do not declare request headers".into());
                }
            }
            Vector::Header => {
                if !crate::web_sessions::valid_path(&self.permit.path)
                    || !self.permit.fields.is_empty()
                {
                    return Err(
                        "Stored-XSS header vectors require a scoped write path without a body declaration"
                            .into(),
                    );
                }
                if canonical_header(self.header.as_deref().unwrap_or_default()).is_none() {
                    return Err(format!(
                        "Stored-XSS header vectors require one allow-listed header ({})",
                        ALLOWED_HEADERS.join(", ")
                    ));
                }
                if !field_name(&self.payload_field) {
                    return Err("Stored-XSS header vectors require a bounded payload label".into());
                }
                if self.json_pointer.is_some() {
                    return Err("JSON pointers require the JSON vector".into());
                }
            }
        }
        if self.restoration.len() > MAX_RESTORE_STEPS
            || (!self.disposable && self.restoration.is_empty())
            || (self.disposable && !self.restoration.is_empty())
        {
            return Err(
                "Stored-XSS fixtures require either a disposable declaration or one to four restoration steps"
                    .into(),
            );
        }
        for step in &self.restoration {
            step.validate()?;
        }
        Ok(())
    }

    fn validate_body_vector(&self) -> Result<(), String> {
        self.permit.validate()?;
        if !field_name(&self.payload_field)
            || !self
                .permit
                .fields
                .get(&self.payload_field)
                .is_some_and(Option::is_none)
        {
            return Err(
                "Stored-XSS fixtures require a declared dynamic payload field (`null` value)"
                    .into(),
            );
        }
        Ok(())
    }

    /// Render the declared vector for one payload. Returns `None` for an invalid configuration or
    /// a payload that cannot be represented safely (control bytes, header outside the allow-list).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn render_payload(&self, payload: &str) -> Option<RenderedWrite> {
        match self.vector {
            Vector::Form => self
                .permit
                .render(&self.payload_field, payload)
                .map(|(content_type, body)| RenderedWrite::Body { content_type, body }),
            Vector::Json => self.render_json(payload),
            Vector::Header => self.render_header(payload),
        }
    }

    fn render_json(&self, payload: &str) -> Option<RenderedWrite> {
        if self.permit.encoding != Encoding::Json || !field_value(payload) {
            return None;
        }
        let pointer = match &self.json_pointer {
            Some(pointer) if json_pointer(pointer) => pointer.clone(),
            Some(_) => return None,
            None => format!("/{}", escape_pointer_token(&self.payload_field)),
        };
        // Fixed fields keep their declared string type. The payload always arrives as a JSON
        // string so serde_json performs the escaping rather than string concatenation.
        let mut document = serde_json::Map::new();
        for (name, value) in &self.permit.fields {
            if name == &self.payload_field {
                continue;
            }
            document.insert(
                name.clone(),
                serde_json::Value::String(value.clone().unwrap_or_default()),
            );
        }
        let mut document = serde_json::Value::Object(document);
        set_json_pointer(
            &mut document,
            &pointer,
            serde_json::Value::String(payload.into()),
        )?;
        let body = serde_json::to_string(&document).ok()?;
        (body.len() <= MAX_REQUEST_BODY).then(|| RenderedWrite::Body {
            content_type: Encoding::Json.content_type().into(),
            body,
        })
    }

    fn render_header(&self, payload: &str) -> Option<RenderedWrite> {
        let name = canonical_header(self.header.as_deref()?)?;
        if !header_value(payload) {
            return None;
        }
        Some(RenderedWrite::Header {
            name: name.into(),
            value: payload.into(),
        })
    }
}

fn canonical_header(value: &str) -> Option<&'static str> {
    ALLOWED_HEADERS
        .iter()
        .copied()
        .find(|allowed| value.eq_ignore_ascii_case(allowed))
}

/// A header value must stay a single printable HTTP field value: no CR, LF, NUL or other control
/// characters, and a bounded length.
fn header_value(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_HEADER_VALUE && !value.chars().any(char::is_control)
}

/// RFC 6901 pointer validation. Array indices are not modelled; every segment must be a bounded
/// object key with valid `~0`/`~1` escapes and no control characters.
fn json_pointer(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_JSON_POINTER
        && value.starts_with('/')
        && value.split('/').skip(1).all(pointer_segment)
}

fn pointer_segment(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'~' => {
                if !matches!(bytes.get(index + 1), Some(b'0') | Some(b'1')) {
                    return false;
                }
                index += 2;
            }
            byte if byte < 0x20 || byte == 0x7f => return false,
            _ => index += 1,
        }
    }
    true
}

fn decode_pointer_segment(segment: &str) -> String {
    let mut decoded = String::with_capacity(segment.len());
    let mut characters = segment.chars();
    while let Some(character) = characters.next() {
        if character != '~' {
            decoded.push(character);
            continue;
        }
        match characters.next() {
            Some('0') => decoded.push('~'),
            Some('1') => decoded.push('/'),
            Some(other) => {
                decoded.push('~');
                decoded.push(other);
            }
            None => decoded.push('~'),
        }
    }
    decoded
}

fn escape_pointer_token(value: &str) -> String {
    value.replace('~', "~0").replace('/', "~1")
}

/// Write `value` at `pointer`, creating intermediate objects. A pointer that traverses an
/// existing non-object value is rejected rather than silently replacing the declared document.
fn set_json_pointer(
    root: &mut serde_json::Value,
    pointer: &str,
    value: serde_json::Value,
) -> Option<()> {
    let segments = pointer
        .split('/')
        .skip(1)
        .map(decode_pointer_segment)
        .collect::<Vec<_>>();
    let (last, parents) = segments.split_last()?;
    let mut current = root;
    for segment in parents {
        let object = current.as_object_mut()?;
        if !object.contains_key(segment) {
            object.insert(
                segment.clone(),
                serde_json::Value::Object(serde_json::Map::new()),
            );
        }
        current = object.get_mut(segment)?;
    }
    current.as_object_mut()?.insert(last.clone(), value);
    Some(())
}

/// One-use write window for a declared fixture. Each grant is consumed exactly once and is never
/// restored; a fixture that needs another write needs a new approved declaration.
#[derive(Debug)]
pub struct WritePermit {
    remaining: usize,
}

impl WritePermit {
    pub fn new() -> Self {
        Self {
            remaining: WRITES_PER_FIXTURE,
        }
    }

    pub fn claim(&mut self) -> bool {
        if self.remaining == 0 {
            return false;
        }
        self.remaining -= 1;
        true
    }
}

impl Default for WritePermit {
    fn default() -> Self {
        Self::new()
    }
}

/// One inert execution payload. Only the derived marker may appear in evidence; the payload text
/// never leaves the runtime.
#[derive(Clone, Debug)]
pub struct Payload {
    pub marker: String,
    pub text: String,
}

/// Two independent inert payloads with unique hex markers. Each only calls the existing inert
/// `cumoXss` oracle; neither reads data nor performs network I/O.
pub fn payloads(nonce: &str, index: usize) -> (Payload, Payload) {
    let marker = |kind: &str| {
        crate::operations::hash(format!("{nonce}|{index}|stored|{kind}").as_bytes())
            [..MARKER_HEX_LEN]
            .to_owned()
    };
    let first = marker("a");
    let mut second = marker("b");
    if first == second {
        second = crate::operations::hash(format!("{second}|distinct").as_bytes())[..MARKER_HEX_LEN]
            .to_owned();
    }
    let make = |marker: String, break_attribute: bool| Payload {
        text: if break_attribute {
            format!("\"><img src=x onerror=\"{ORACLE_GLOBAL}('{marker}')\">")
        } else {
            format!("<img src=x onerror=\"{ORACLE_GLOBAL}('{marker}')\">")
        },
        marker,
    };
    (make(first, false), make(second, true))
}

/// Bounded marker search in a complete read-back body. The marker is never retained.
pub fn contains_marker(body: &[u8], marker: &str) -> bool {
    !marker.is_empty()
        && body.len() >= marker.len()
        && body
            .windows(marker.len())
            .any(|window| window == marker.as_bytes())
}

/// Persistence requires the exact marker in two independent read-back fetches. A marker observed
/// after a single fetch is a stored reflection, not confirmation; evaluation additionally requires
/// both oracle executions and satisfied restoration.
#[cfg_attr(not(test), allow(dead_code))]
pub fn marker_persisted(read_backs: &[&[u8]], marker: &str) -> bool {
    read_backs.len() >= 2
        && contains_marker(read_backs[0], marker)
        && contains_marker(read_backs[1], marker)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Restoration {
    /// The operator declared the fixture state disposable.
    Disposable,
    /// Every declared restoration step completed with its expected status.
    Succeeded,
    /// At least one declared restoration step did not complete as expected.
    Failed,
    /// Restoration was not attempted because the run was limited or cancelled.
    NotRun,
}

impl Restoration {
    fn satisfied(self) -> bool {
        matches!(self, Self::Disposable | Self::Succeeded)
    }
}

/// One approved write. `attempts` is the number of times this write was sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteObservation {
    pub status: u16,
    pub length: usize,
    pub complete: bool,
    pub attempts: u8,
}

/// A read-back observation. `marker_present` and `oracle_fired` are bounded booleans only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_hash: Option<String>,
    pub length: usize,
    pub complete: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub marker_present: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub oracle_fired: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestObservation {
    pub write: WriteObservation,
    pub read: Observation,
}

#[derive(Clone, Debug, Default)]
pub struct CandidateObservation {
    pub baseline: Option<Observation>,
    pub control: Option<Observation>,
    pub tests: Vec<TestObservation>,
    pub restoration: Option<Restoration>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Assessment {
    pub outcome: Outcome,
    pub confidence: Confidence,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Both stored markers were read back verbatim and both executed in the isolated browser.
    StoredExecuted,
    /// A marker was stored and/or executed for only one of the two payloads.
    PartialExecution,
    /// Stable controls with no stored marker in either read-back page.
    NotStored,
    /// Both markers executed but the declared restoration did not succeed.
    RestorationRequired,
    /// Stable controls with a difference that does not establish storage or execution.
    Inconclusive,
    /// Baseline and control differed in status or body hash.
    Unstable,
    /// A write or read-back observation is missing or incomplete.
    Unassessed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Both stored markers executed with stable controls and satisfied restoration.
    Confirmed,
    /// Stored or executed evidence that does not meet every confirmation condition.
    Unconfirmed,
    /// The comparison itself was not stable enough to interpret.
    Inconclusive,
    /// Observations were missing, incomplete or limited.
    Unassessed,
}

/// Pure, conservative evaluation. Confirmation requires a stable marker-free control pair, two
/// complete single-attempt writes, both read-back pages carrying their own marker verbatim, both
/// oracle executions, and satisfied restoration.
pub fn evaluate(candidate: &CandidateObservation) -> Assessment {
    let (Some(baseline), Some(control)) = (&candidate.baseline, &candidate.control) else {
        return assessment(Outcome::Unassessed, Confidence::Unassessed);
    };
    if candidate.tests.len() != 2
        || candidate.tests.iter().any(|test| {
            !test.write.complete
                || test.write.attempts != 1
                || !(200..=399).contains(&test.write.status)
                || !test.read.complete
                || test.read.body_hash.is_none()
        })
    {
        return assessment(Outcome::Unassessed, Confidence::Unassessed);
    }
    if !baseline.complete
        || !control.complete
        || baseline.body_hash.is_none()
        || control.body_hash.is_none()
        || baseline.marker_present
        || control.marker_present
        || baseline.oracle_fired
        || control.oracle_fired
    {
        return assessment(Outcome::Unassessed, Confidence::Unassessed);
    }
    if baseline.status != control.status || baseline.body_hash != control.body_hash {
        return assessment(Outcome::Unstable, Confidence::Inconclusive);
    }
    let Some(restoration) = candidate.restoration else {
        return assessment(Outcome::Unassessed, Confidence::Unassessed);
    };
    let markers = candidate
        .tests
        .iter()
        .filter(|test| test.read.marker_present)
        .count();
    let fired = candidate
        .tests
        .iter()
        .filter(|test| test.read.oracle_fired)
        .count();
    if !restoration.satisfied() {
        return if markers > 0 || fired > 0 {
            assessment(Outcome::RestorationRequired, Confidence::Unconfirmed)
        } else if restoration == Restoration::NotRun {
            assessment(Outcome::Unassessed, Confidence::Unassessed)
        } else {
            assessment(Outcome::Inconclusive, Confidence::Inconclusive)
        };
    }
    if markers == 2 && fired == 2 {
        return assessment(Outcome::StoredExecuted, Confidence::Confirmed);
    }
    if markers == 0 && fired == 0 {
        let unchanged = candidate
            .tests
            .iter()
            .all(|test| test.read.body_hash == baseline.body_hash);
        return if unchanged {
            assessment(Outcome::NotStored, Confidence::Unconfirmed)
        } else {
            assessment(Outcome::Inconclusive, Confidence::Inconclusive)
        };
    }
    assessment(Outcome::PartialExecution, Confidence::Unconfirmed)
}

fn assessment(outcome: Outcome, confidence: Confidence) -> Assessment {
    Assessment {
        outcome,
        confidence,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    /// Read-back GET path (the retained location).
    pub path: String,
    pub write_path: String,
    pub field: String,
    pub placement: Placement,
    pub outcome: Outcome,
    pub confidence: Confidence,
    pub baseline: Option<Observation>,
    pub control: Option<Observation>,
    pub tests: Vec<TestObservation>,
    pub restoration: Restoration,
    pub evidence_hash: String,
    /// Bounded, redacted exchange for the confirming (or last complete) write/read pair.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_exchange: Option<crate::model::HttpExchange>,
}

impl Row {
    pub fn assess(
        read_path: &str,
        write_path: &str,
        field: &str,
        candidate: &CandidateObservation,
    ) -> Self {
        let assessment = evaluate(candidate);
        let restoration = candidate.restoration.unwrap_or(Restoration::NotRun);
        Self {
            path: read_path.into(),
            write_path: write_path.into(),
            field: field.into(),
            placement: Placement::Form,
            outcome: assessment.outcome,
            confidence: assessment.confidence,
            baseline: candidate.baseline.clone(),
            control: candidate.control.clone(),
            tests: candidate.tests.clone(),
            restoration,
            evidence_hash: evidence(
                read_path,
                write_path,
                field,
                candidate,
                assessment,
                restoration,
            ),
            http_exchange: None,
        }
    }
}

fn observation_part(observation: &Option<Observation>) -> String {
    observation
        .as_ref()
        .map(observation_part_value)
        .unwrap_or_else(|| "-".into())
}

fn observation_part_value(observation: &Observation) -> String {
    format!(
        "{}:{}:{}:{}:{}:{}",
        observation.status,
        observation.body_hash.as_deref().unwrap_or(""),
        observation.length,
        u8::from(observation.complete),
        u8::from(observation.marker_present),
        u8::from(observation.oracle_fired)
    )
}

fn test_part_value(test: &TestObservation) -> String {
    format!(
        "{}:{}:{}:{}|{}",
        test.write.status,
        test.write.length,
        u8::from(test.write.complete),
        test.write.attempts,
        observation_part_value(&test.read)
    )
}

/// Stable, non-sensitive label for evidence text, hashes and UI rows.
pub fn restoration_label(restoration: Restoration) -> &'static str {
    match restoration {
        Restoration::Disposable => "disposable",
        Restoration::Succeeded => "succeeded",
        Restoration::Failed => "failed",
        Restoration::NotRun => "not_run",
    }
}

fn evidence(
    read_path: &str,
    write_path: &str,
    field: &str,
    candidate: &CandidateObservation,
    assessment: Assessment,
    restoration: Restoration,
) -> String {
    let tests = candidate
        .tests
        .iter()
        .map(test_part_value)
        .collect::<Vec<_>>()
        .join(",");
    crate::operations::hash(
        format!(
            "{read_path}\0{write_path}\0{field}\0form\0{}\0{}\0{tests}\0{}\0{:?}\0{:?}",
            observation_part(&candidate.baseline),
            observation_part(&candidate.control),
            restoration_label(restoration),
            assessment.outcome,
            assessment.confidence
        )
        .as_bytes(),
    )
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredXss {
    /// Declared fixtures considered in this run.
    pub candidates: usize,
    /// Fixtures with complete control, write and read-back observations.
    pub evaluated: usize,
    /// Declared fixtures that were not probed because of limits or cancellation.
    pub omitted: usize,
    /// Fixtures whose two stored markers executed with satisfied restoration.
    pub confirmed: usize,
    pub rows: Vec<Row>,
}

impl StoredXss {
    pub(super) fn validate<F>(&self, in_scope: F) -> Result<(), String>
    where
        F: Fn(&str) -> bool,
    {
        if self.rows.len() > MAX_ROWS
            || self.candidates > MAX_CANDIDATES
            || self.omitted > MAX_CANDIDATES
            || self.rows.len() + self.omitted != self.candidates
            || self.evaluated > self.rows.len()
            || self.confirmed > self.rows.len()
        {
            return Err("Invalid stored-XSS envelope".into());
        }
        let mut keys = BTreeSet::new();
        let mut evaluated = 0;
        let mut confirmed = 0;
        for row in &self.rows {
            if !in_scope(&row.path)
                || row.path.contains('?')
                || scope::normalize(&row.path).as_deref() != Some(row.path.as_str())
                || !in_scope(&row.write_path)
                || row.write_path.contains('?')
                || scope::normalize(&row.write_path).as_deref() != Some(row.write_path.as_str())
                || !field_name(&row.field)
                || row.placement != Placement::Form
                || !digest(&row.evidence_hash)
                || !keys.insert((&row.path, &row.write_path))
                || row.tests.len() > 2
                || row
                    .http_exchange
                    .as_ref()
                    .is_some_and(|exchange| exchange.validate().is_err())
            {
                return Err("Invalid stored-XSS fixture".into());
            }
            for observation in row.baseline.iter().chain(&row.control) {
                if !valid_observation(observation)
                    || observation.marker_present
                    || observation.oracle_fired
                {
                    return Err("Invalid stored-XSS control observation".into());
                }
            }
            for test in &row.tests {
                if !valid_write(&test.write) || !valid_observation(&test.read) {
                    return Err("Invalid stored-XSS test observation".into());
                }
            }
            let candidate = CandidateObservation {
                baseline: row.baseline.clone(),
                control: row.control.clone(),
                tests: row.tests.clone(),
                restoration: Some(row.restoration),
            };
            let expected = evaluate(&candidate);
            if row.outcome != expected.outcome
                || row.confidence != expected.confidence
                || row.evidence_hash
                    != evidence(
                        &row.path,
                        &row.write_path,
                        &row.field,
                        &candidate,
                        expected,
                        row.restoration,
                    )
            {
                return Err("Stored-XSS outcome differs from its observations".into());
            }
            if complete(&candidate) {
                evaluated += 1;
            }
            if row.confidence == Confidence::Confirmed {
                confirmed += 1;
            }
        }
        if self.evaluated != evaluated || self.confirmed != confirmed {
            return Err("Stored-XSS counters differ from retained rows".into());
        }
        Ok(())
    }
}

fn complete(candidate: &CandidateObservation) -> bool {
    candidate
        .baseline
        .as_ref()
        .is_some_and(|value| value.complete)
        && candidate
            .control
            .as_ref()
            .is_some_and(|value| value.complete)
        && candidate.tests.len() == 2
        && candidate
            .tests
            .iter()
            .all(|test| test.write.complete && test.write.attempts == 1 && test.read.complete)
}

fn valid_observation(observation: &Observation) -> bool {
    (200..=599).contains(&observation.status)
        && observation.length <= MAX_BODY_BYTES
        && observation.complete == observation.body_hash.is_some()
        && (observation.complete || (!observation.marker_present && !observation.oracle_fired))
        && observation
            .body_hash
            .as_ref()
            .is_none_or(|hash| digest(hash))
}

fn valid_write(write: &WriteObservation) -> bool {
    (200..=599).contains(&write.status) && write.length <= MAX_BODY_BYTES && write.attempts <= 1
}

fn digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plain() -> Observation {
        Observation {
            status: 200,
            body_hash: Some(crate::operations::hash(b"stable")),
            length: 6,
            complete: true,
            marker_present: false,
            oracle_fired: false,
        }
    }

    fn stored(marker: bool, oracle: bool) -> TestObservation {
        TestObservation {
            write: WriteObservation {
                status: 200,
                length: 4,
                complete: true,
                attempts: 1,
            },
            read: Observation {
                status: 200,
                body_hash: Some(crate::operations::hash(if marker {
                    b"read-back".as_slice()
                } else {
                    b"stable".as_slice()
                })),
                length: 9,
                complete: true,
                marker_present: marker,
                oracle_fired: oracle,
            },
        }
    }

    fn candidate(tests: Vec<TestObservation>, restoration: Restoration) -> CandidateObservation {
        CandidateObservation {
            baseline: Some(plain()),
            control: Some(plain()),
            tests,
            restoration: Some(restoration),
        }
    }

    fn fixture() -> Fixture {
        serde_json::from_value(serde_json::json!({
            "read_path": "/comments",
            "permit": {
                "path": "/comments",
                "encoding": "form",
                "fields": {"body": null, "csrf": "fixed-token"}
            },
            "payload_field": "body",
            "disposable": false,
            "restoration": [{
                "method": "post",
                "path": "/comments",
                "body": {"encoding": "form", "fields": {"body": "restored"}}
            }]
        }))
        .unwrap()
    }

    #[test]
    fn payloads_use_unique_hex_markers_and_only_the_oracle() {
        let (first, second) = payloads("nonce", 3);
        assert_ne!(first.marker, second.marker);
        for payload in [&first, &second] {
            assert_eq!(payload.marker.len(), MARKER_HEX_LEN);
            assert!(payload.marker.bytes().all(|b| b.is_ascii_hexdigit()));
            assert!(
                payload
                    .text
                    .contains(&format!("{ORACLE_GLOBAL}('{}')", payload.marker))
            );
            for forbidden in [
                "fetch(",
                "XMLHttpRequest",
                "document.cookie",
                "localStorage",
                "sendBeacon",
                "location=",
            ] {
                assert!(!payload.text.contains(forbidden));
            }
        }
        assert!(first.text.starts_with("<img"));
        assert!(second.text.starts_with("\"><img"));
        assert!(contains_marker(
            format!("<div>{}</div>", first.text).as_bytes(),
            &first.marker
        ));
        assert!(!contains_marker(b"stable", &first.marker));
    }

    #[test]
    fn permit_requires_a_dynamic_declared_field_and_renders_canonical_bodies() {
        let fixture = fixture();
        fixture.validate().unwrap();
        let (content_type, body) = fixture.permit.render("body", "payload").unwrap();
        assert_eq!(content_type, "application/x-www-form-urlencoded");
        assert!(body.starts_with("body=payload&csrf=fixed-token"));
        assert!(fixture.permit.render("csrf", "x").is_none());
        let mut fixed = fixture.clone();
        fixed.payload_field = "csrf".into();
        assert!(fixed.validate().is_err());
        let mut missing = fixture.clone();
        missing.payload_field = "absent".into();
        assert!(missing.validate().is_err());
        let mut both = fixture.clone();
        both.disposable = true;
        assert!(both.validate().is_err());
        let mut none = fixture.clone();
        none.restoration.clear();
        assert!(none.validate().is_err());
        let mut read = fixture.clone();
        read.read_path = "/comments?x=1".into();
        assert!(read.validate().is_err());
        let mut steps = fixture;
        steps.restoration = vec![fixture_step(); MAX_RESTORE_STEPS + 1];
        assert!(steps.validate().is_err());
    }

    fn fixture_step() -> RestoreStep {
        RestoreStep {
            method: RestoreMethod::Get,
            path: "/comments".into(),
            body: None,
        }
    }

    fn json_fixture() -> Fixture {
        serde_json::from_value(serde_json::json!({
            "read_path": "/items",
            "permit": {
                "path": "/items",
                "encoding": "json",
                "fields": {"body": null, "kind": "note"}
            },
            "payload_field": "body",
            "disposable": true
        }))
        .unwrap()
    }

    #[test]
    fn json_permit_renders_a_canonical_object_and_bounds_bodies() {
        let fixture = json_fixture();
        fixture.validate().unwrap();
        let (content_type, body) = fixture.permit.render("body", "value").unwrap();
        assert_eq!(content_type, "application/json");
        assert_eq!(body, r#"{"body":"value","kind":"note"}"#);
        assert!(
            fixture
                .permit
                .render("body", &"a".repeat(MAX_REQUEST_BODY + 1))
                .is_none()
        );
    }

    #[test]
    fn write_permit_is_one_use_per_payload_and_never_restored() {
        let mut permit = WritePermit::new();
        assert_eq!(WRITES_PER_FIXTURE, 2);
        assert!(permit.claim());
        assert!(permit.claim());
        assert!(!permit.claim());
    }

    #[test]
    fn both_markers_and_both_oracles_confirm_with_satisfied_restoration() {
        let assessment = evaluate(&candidate(
            vec![stored(true, true), stored(true, true)],
            Restoration::Succeeded,
        ));
        assert_eq!(
            assessment,
            Assessment {
                outcome: Outcome::StoredExecuted,
                confidence: Confidence::Confirmed
            }
        );
        let disposable = evaluate(&candidate(
            vec![stored(true, true), stored(true, true)],
            Restoration::Disposable,
        ));
        assert_eq!(disposable.confidence, Confidence::Confirmed);
    }

    #[test]
    fn one_marker_or_one_oracle_is_partial_only() {
        let one = evaluate(&candidate(
            vec![stored(true, true), stored(false, false)],
            Restoration::Succeeded,
        ));
        assert_eq!(one.outcome, Outcome::PartialExecution);
        assert_eq!(one.confidence, Confidence::Unconfirmed);
        let no_oracle = evaluate(&candidate(
            vec![stored(true, false), stored(true, false)],
            Restoration::Succeeded,
        ));
        assert_eq!(no_oracle.outcome, Outcome::PartialExecution);
        assert_ne!(no_oracle.confidence, Confidence::Confirmed);
    }

    #[test]
    fn failed_or_unrun_restoration_is_never_confirmed() {
        let failed = evaluate(&candidate(
            vec![stored(true, true), stored(true, true)],
            Restoration::Failed,
        ));
        assert_eq!(failed.outcome, Outcome::RestorationRequired);
        assert_eq!(failed.confidence, Confidence::Unconfirmed);
        let unrun = evaluate(&candidate(
            vec![stored(true, true), stored(true, true)],
            Restoration::NotRun,
        ));
        assert_eq!(unrun.outcome, Outcome::RestorationRequired);
        assert_ne!(unrun.confidence, Confidence::Confirmed);
    }

    #[test]
    fn multiple_attempts_unstable_or_incomplete_observations_never_confirm() {
        let mut retried = stored(true, true);
        retried.write.attempts = 2;
        assert_eq!(
            evaluate(&candidate(
                vec![retried, stored(true, true)],
                Restoration::Succeeded
            ))
            .outcome,
            Outcome::Unassessed
        );
        let mut unstable = candidate(
            vec![stored(true, true), stored(true, true)],
            Restoration::Succeeded,
        );
        unstable.control = Some(Observation {
            status: 500,
            ..plain()
        });
        assert_eq!(evaluate(&unstable).outcome, Outcome::Unstable);
        let mut incomplete = candidate(
            vec![stored(true, true), stored(true, true)],
            Restoration::Succeeded,
        );
        incomplete.tests[1].read.complete = false;
        incomplete.tests[1].read.body_hash = None;
        assert_eq!(evaluate(&incomplete).outcome, Outcome::Unassessed);
    }

    #[test]
    fn no_marker_and_unchanged_pages_are_not_stored() {
        let assessment = evaluate(&candidate(
            vec![stored(false, false), stored(false, false)],
            Restoration::Succeeded,
        ));
        assert_eq!(assessment.outcome, Outcome::NotStored);
        assert_eq!(assessment.confidence, Confidence::Unconfirmed);
    }

    #[test]
    fn marker_in_controls_is_never_a_baseline() {
        let mut control = candidate(
            vec![stored(true, true), stored(true, true)],
            Restoration::Succeeded,
        );
        control.baseline = Some(Observation {
            marker_present: true,
            ..plain()
        });
        assert_eq!(evaluate(&control).outcome, Outcome::Unassessed);
    }

    #[test]
    fn ledger_validation_recomputes_and_rejects_forged_confirmation() {
        let row = Row::assess(
            "/comments",
            "/comments",
            "body",
            &candidate(
                vec![stored(true, true), stored(true, true)],
                Restoration::Succeeded,
            ),
        );
        assert_eq!(row.confidence, Confidence::Confirmed);
        let ledger = StoredXss {
            candidates: 1,
            evaluated: 1,
            omitted: 0,
            confirmed: 1,
            rows: vec![row],
        };
        assert!(ledger.validate(|_| true).is_ok());
        assert!(ledger.validate(|_| false).is_err());
        let mutators: [fn(&mut Row); 5] = [
            |row| row.tests[1].read.oracle_fired = false,
            |row| row.tests[1].read.marker_present = false,
            |row| row.tests[0].write.attempts = 2,
            |row| row.restoration = Restoration::Failed,
            |row| row.evidence_hash = "short".into(),
        ];
        for mutate in mutators {
            let mut forged = ledger.clone();
            mutate(&mut forged.rows[0]);
            assert!(forged.validate(|_| true).is_err());
        }
    }

    fn json_vector_fixture() -> Fixture {
        serde_json::from_value(serde_json::json!({
            "read_path": "/items",
            "vector": "json",
            "json_pointer": "/item/body",
            "permit": {
                "path": "/items",
                "encoding": "json",
                "fields": {"body": null, "kind": "note"}
            },
            "payload_field": "body",
            "disposable": true
        }))
        .unwrap()
    }

    fn header_vector_fixture(header: Option<&str>) -> Fixture {
        let mut value = serde_json::json!({
            "read_path": "/profile",
            "vector": "header",
            "permit": {"path": "/profile", "encoding": "form", "fields": {}},
            "payload_field": "agent",
            "disposable": true
        });
        if let Some(header) = header {
            value["header"] = serde_json::json!(header);
        }
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn json_vector_renders_a_declared_pointer_and_preserves_types() {
        let fixture = json_vector_fixture();
        fixture.validate().unwrap();
        let RenderedWrite::Body { content_type, body } = fixture.render_payload("a\"b<c>").unwrap()
        else {
            panic!("JSON vector must render a body");
        };
        assert_eq!(content_type, "application/json");
        let document: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(document["item"]["body"], "a\"b<c>");
        assert_eq!(document["kind"], "note");
        assert!(document["kind"].is_string());
        assert!(body.contains("\\\""));

        let mut top_level = json_vector_fixture();
        top_level.json_pointer = None;
        top_level.validate().unwrap();
        let RenderedWrite::Body { body, .. } = top_level.render_payload("value").unwrap() else {
            panic!("JSON vector must render a body");
        };
        let document: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(document["body"], "value");
        assert_eq!(document["kind"], "note");
    }

    #[test]
    fn header_vector_writes_only_allow_listed_single_line_values() {
        let fixture = header_vector_fixture(Some("user-agent"));
        fixture.validate().unwrap();
        let RenderedWrite::Header { name, value } = fixture
            .render_payload("<img src=x onerror=cumoXss('m')>")
            .unwrap()
        else {
            panic!("header vector must render a header");
        };
        assert_eq!(name, "User-Agent");
        assert_eq!(value, "<img src=x onerror=cumoXss('m')>");

        let long = "a".repeat(MAX_HEADER_VALUE + 1);
        for payload in ["a\r\nb", "a\rb", "a\nb", "a\0b", "", long.as_str()] {
            assert!(
                fixture.render_payload(payload).is_none(),
                "header value accepted {payload:?}"
            );
        }

        let unsupported = header_vector_fixture(Some("Authorization"));
        assert!(unsupported.validate().is_err());
        assert!(unsupported.render_payload("value").is_none());
        let undeclared = header_vector_fixture(None);
        assert!(undeclared.validate().is_err());
        assert!(undeclared.render_payload("value").is_none());
    }

    #[test]
    fn vector_configuration_rejects_cross_vector_options() {
        let mut pointer = json_vector_fixture();
        pointer.json_pointer = Some("item/body".into());
        assert!(pointer.validate().is_err());
        pointer.json_pointer = Some("/item/~2body".into());
        assert!(pointer.validate().is_err());
        pointer.json_pointer = Some("/item/body".into());
        pointer.permit.encoding = Encoding::Form;
        assert!(pointer.validate().is_err());

        let form = fixture();
        let mut form_with_pointer = form.clone();
        form_with_pointer.json_pointer = Some("/body".into());
        assert!(form_with_pointer.validate().is_err());
        let mut form_with_header = form;
        form_with_header.header = Some("User-Agent".into());
        assert!(form_with_header.validate().is_err());

        let mut header_with_body = header_vector_fixture(Some("Referer"));
        header_with_body
            .permit
            .fields
            .insert("fixed".into(), Some("value".into()));
        assert!(header_with_body.validate().is_err());
    }

    #[test]
    fn persistence_requires_the_exact_marker_from_a_second_fetch() {
        let marker = "0123456789abcdef";
        let first = format!("<div>{marker}</div>");
        let second = format!("<div>{marker}</div>");
        assert!(marker_persisted(
            &[first.as_bytes(), second.as_bytes()],
            marker
        ));
        assert!(!marker_persisted(&[first.as_bytes()], marker));
        assert!(!marker_persisted(
            &[first.as_bytes(), b"<div>stable</div>"],
            marker
        ));
        assert!(!marker_persisted(
            &[b"<div>stable</div>", b"<div>stable</div>"],
            marker
        ));
        assert!(!marker_persisted(
            &[first.as_bytes(), second.as_bytes()],
            "different"
        ));

        // Storage alone is never confirmation: both markers must also execute.
        let marker_only = evaluate(&candidate(
            vec![stored(true, false), stored(true, false)],
            Restoration::Succeeded,
        ));
        assert_ne!(marker_only.confidence, Confidence::Confirmed);
    }

    #[test]
    fn form_vector_preserves_existing_render_behavior() {
        let fixture = fixture();
        fixture.validate().unwrap();
        assert_eq!(
            fixture.render_payload("payload"),
            Some(RenderedWrite::Body {
                content_type: "application/x-www-form-urlencoded".into(),
                body: "body=payload&csrf=fixed-token".into(),
            })
        );
    }

    #[test]
    fn row_round_trips_without_payload_marker_or_body_bytes() {
        let row = Row::assess(
            "/comments",
            "/comments",
            "body",
            &candidate(
                vec![stored(true, true), stored(true, true)],
                Restoration::Succeeded,
            ),
        );
        let encoded = serde_json::to_string(&row).unwrap();
        assert!(!encoded.contains(ORACLE_GLOBAL));
        assert!(!encoded.contains("<img"));
        assert!(encoded.contains("succeeded"));
        let restored: Row = serde_json::from_str(&encoded).unwrap();
        assert_eq!(restored.outcome, row.outcome);
    }
}
