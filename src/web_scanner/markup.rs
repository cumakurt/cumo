// SPDX-License-Identifier: AGPL-3.0-only
//! Conservative reflected-HTML-markup ledger for non-mutating GET query inputs.
//!
//! The expression "<cumo-probe-hex></cumo-probe-hex>" is reflected verbatim in an element
//! markup context only when two independent probes agree. This is an HTML-injection
//! indicator derived from response bytes. It never establishes script execution, XSS,
//! SQL injection or any other vulnerability. No payload or response body is retained.

use super::{Placement, scope, verification};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Per-run candidate ceiling; the configuration ceiling is and must remain this low.
const MAX_ROWS: usize = 4;
const MAX_CANDIDATES: usize = 128;
const MAX_BODY_BYTES: usize = 1048576;
const PROBE_HEX_LEN: usize = 16;

pub const DEFAULT_MAX_MARKUP_CHECKS: usize = 2;

/// Where an exact probe payload was found in a complete response body.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Context {
    /// Data state outside tags, comments, CDATA and raw-text elements: the payload parses
    /// as two balanced start/end tags with no attributes.
    ElementMarkup,
    /// Inside a start/end tag (including quoted and unquoted attribute values).
    Attribute,
    /// Inside a script, style, textarea, title or another raw-text element.
    RawText,
    /// Inside an HTML comment.
    Comment,
    /// Inside a CDATA section.
    Cdata,
    /// A declaration, processing instruction or otherwise unclassified construct.
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Two independent payloads were reflected as element markup in a stable response.
    ReflectedMarkup,
    /// The payload was reflected, but the confirmation conditions were not all met.
    Reflected,
    /// Stable observations with no probe payload in any test response.
    NotReflected,
    /// Stable controls with a response difference that does not establish reflection.
    Inconclusive,
    /// Baseline and control differed in status or body hash.
    Unstable,
    /// At least one observation is missing or incomplete.
    Unassessed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Two independent markers reflected as element markup. Script execution is unverified.
    Confirmed,
    /// Reflection or a stable negative result that establishes no vulnerability.
    Unconfirmed,
    /// The comparison itself was not stable enough to interpret.
    Inconclusive,
    /// Observations were missing, incomplete or limited.
    Unassessed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_hash: Option<String>,
    pub length: usize,
    pub complete: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub payload_present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<Context>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Debug, Default)]
pub struct CandidateObservation {
    pub baseline: Option<Observation>,
    pub control: Option<Observation>,
    pub tests: Vec<Observation>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Assessment {
    pub outcome: Outcome,
    pub confidence: Confidence,
}

/// Two distinct balanced-element payloads. Only the derived hex identifiers stay in memory;
/// the payload bytes are never serialized.
pub fn payloads(nonce: &str, index: usize) -> (String, String) {
    let make = |variant: &str| {
        let digest =
            crate::operations::hash(format!("{nonce}|{index}|markup|{variant}").as_bytes());
        let hex = &digest[..PROBE_HEX_LEN];
        format!("<cumo-probe-{hex}></cumo-probe-{hex}>")
    };
    (make("a"), make("b"))
}

/// Build the probe path for one observed query input. The route must stay canonical and
/// query-free; the payload is encoded as a value, never as a raw URL fragment.
pub fn probe_path(route: &str, name: &str, payload: &str) -> Option<String> {
    verification::probe_path(route, name, payload)
}

/// Conservative classification of every occurrence of the exact payload bytes.
///
/// Returns [`None`] when the payload is absent. A payload that appears anywhere outside a
/// plain data-state element position yields the rejecting context instead of
/// [`Context::ElementMarkup`].
pub fn classify(body: &[u8], payload: &str) -> Option<Context> {
    let needle = payload.as_bytes();
    if needle.is_empty() {
        return None;
    }
    let mut found = false;
    let mut rejected = None;
    let mut index = 0;
    while index + needle.len() <= body.len() {
        if body[index..].starts_with(needle) {
            found = true;
            let context = if well_formed(payload) {
                Scan::context(state_at(body, index))
            } else {
                Context::Other
            };
            if context != Context::ElementMarkup {
                rejected = Some(context);
                break;
            }
            index += needle.len();
        } else {
            index += 1;
        }
    }
    match (found, rejected) {
        (true, None) => Some(Context::ElementMarkup),
        (true, Some(context)) => Some(context),
        (false, _) => None,
    }
}

/// The constructed payload must remain exactly two balanced custom-element tags with a
/// bounded hex name and no attributes or whitespace.
fn well_formed(payload: &str) -> bool {
    let bytes = payload.as_bytes();
    let Some(close_start) = bytes.iter().position(|byte| *byte == b'>') else {
        return false;
    };
    let name = &bytes[1..close_start];
    let Some(suffix) = name.strip_prefix(b"cumo-probe-") else {
        return false;
    };
    if suffix.len() != PROBE_HEX_LEN || !suffix.iter().all(u8::is_ascii_hexdigit) {
        return false;
    }
    let rest = match payload.get(close_start + 1..) {
        Some(rest) => rest.as_bytes(),
        None => return false,
    };
    let mut expected = Vec::with_capacity(name.len() + 3);
    expected.extend_from_slice(b"</");
    expected.extend_from_slice(name);
    expected.push(b'>');
    rest == expected.as_slice()
}

enum Scan {
    Data,
    Tag,
    RawText,
    Comment,
    Cdata,
    Other,
}

impl Scan {
    fn context(self) -> Context {
        match self {
            Scan::Data => Context::ElementMarkup,
            Scan::Tag => Context::Attribute,
            Scan::RawText => Context::RawText,
            Scan::Comment => Context::Comment,
            Scan::Cdata => Context::Cdata,
            Scan::Other => Context::Other,
        }
    }
}

struct TagInfo {
    end: usize,
    name: Vec<u8>,
    closing: bool,
}

/// State of a deliberately small HTML scanner at `offset`. Raw-text elements and
/// unterminated constructs are treated conservatively: without a proven data-state
/// boundary, the payload is not markup.
fn state_at(body: &[u8], offset: usize) -> Scan {
    let mut index = 0;
    let mut raw: Option<&'static [u8]> = None;
    while index < offset {
        if let Some(end_name) = raw {
            match find_raw_close(body, index, end_name) {
                Some(start) => match find_byte(body, start, b'>') {
                    Some(end) => {
                        if offset <= end {
                            return Scan::RawText;
                        }
                        index = end + 1;
                        raw = None;
                    }
                    None => return Scan::RawText,
                },
                None => return Scan::RawText,
            }
            continue;
        }
        if body[index] != b'<' {
            index += 1;
            continue;
        }
        if body[index..].starts_with(b"<!--") {
            match find(body, index + 4, b"-->") {
                Some(end) => {
                    let close = end + 3;
                    if offset < close {
                        return Scan::Comment;
                    }
                    index = close;
                }
                None => return Scan::Comment,
            }
            continue;
        }
        if body[index..].starts_with(b"<![CDATA[") {
            match find(body, index + 9, b"]]>") {
                Some(end) => {
                    let close = end + 3;
                    if offset < close {
                        return Scan::Cdata;
                    }
                    index = close;
                }
                None => return Scan::Cdata,
            }
            continue;
        }
        if body[index..].starts_with(b"<!") || body[index..].starts_with(b"<?") {
            match find_byte(body, index, b'>') {
                Some(end) => {
                    if offset <= end {
                        return Scan::Other;
                    }
                    index = end + 1;
                }
                None => return Scan::Other,
            }
            continue;
        }
        match parse_tag(body, index) {
            Some(tag) => {
                if offset <= tag.end {
                    return Scan::Tag;
                }
                index = tag.end + 1;
                if !tag.closing {
                    raw = raw_end_name(&tag.name);
                }
            }
            None => index += 1,
        }
    }
    Scan::Data
}

fn parse_tag(body: &[u8], start: usize) -> Option<TagInfo> {
    let mut index = start + 1;
    let closing = body.get(index) == Some(&b'/');
    if closing {
        index += 1;
    }
    let name_start = index;
    if !body.get(index).is_some_and(u8::is_ascii_alphabetic) {
        return None;
    }
    while body
        .get(index)
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || b"-:_".contains(byte))
    {
        index += 1;
    }
    let name = body[name_start..index].to_ascii_lowercase();
    let mut quote = None;
    while index < body.len() {
        let byte = body[index];
        match quote {
            Some(open) if byte == open => quote = None,
            Some(_) => {}
            None if byte == b'"' || byte == b'\'' => quote = Some(byte),
            None if byte == b'>' => {
                return Some(TagInfo {
                    end: index,
                    name,
                    closing,
                });
            }
            None => {}
        }
        index += 1;
    }
    None
}

fn raw_end_name(name: &[u8]) -> Option<&'static [u8]> {
    match name {
        b"script" => Some(b"script"),
        b"style" => Some(b"style"),
        b"textarea" => Some(b"textarea"),
        b"title" => Some(b"title"),
        b"xmp" => Some(b"xmp"),
        b"iframe" => Some(b"iframe"),
        b"noembed" => Some(b"noembed"),
        b"noframes" => Some(b"noframes"),
        b"plaintext" => Some(b"plaintext"),
        _ => None,
    }
}

fn find_raw_close(body: &[u8], from: usize, name: &[u8]) -> Option<usize> {
    let mut index = from;
    while index + name.len() + 1 < body.len() {
        if body[index] == b'<'
            && body.get(index + 1) == Some(&b'/')
            && body[index + 2..].starts_with(name)
        {
            let after = index + 2 + name.len();
            if body
                .get(after)
                .is_some_and(|byte| byte.is_ascii_whitespace() || *byte == b'>' || *byte == b'/')
            {
                return Some(index);
            }
        }
        index += 1;
    }
    None
}

fn find(body: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || from >= body.len() {
        return None;
    }
    let mut index = from;
    while index + needle.len() <= body.len() {
        if body[index..].starts_with(needle) {
            return Some(index);
        }
        index += 1;
    }
    None
}

fn find_byte(body: &[u8], from: usize, byte: u8) -> Option<usize> {
    body.get(from..)?
        .iter()
        .position(|value| *value == byte)
        .map(|offset| from + offset)
}

/// Pure, conservative evaluation. Only two independently reflected element-markup probes
/// over a stable baseline/control pair can yield [`Confidence::Confirmed`].
pub fn evaluate(candidate: &CandidateObservation) -> Assessment {
    let (Some(baseline), Some(control)) = (&candidate.baseline, &candidate.control) else {
        return assessment(Outcome::Unassessed, Confidence::Unassessed);
    };
    if !baseline.complete
        || !control.complete
        || baseline.body_hash.is_none()
        || control.body_hash.is_none()
    {
        return assessment(Outcome::Unassessed, Confidence::Unassessed);
    }
    if candidate.tests.len() != 2
        || candidate
            .tests
            .iter()
            .any(|test| !test.complete || test.body_hash.is_none())
    {
        return assessment(Outcome::Unassessed, Confidence::Unassessed);
    }
    if baseline.status != control.status || baseline.body_hash != control.body_hash {
        return assessment(Outcome::Unstable, Confidence::Inconclusive);
    }
    if baseline.payload_present || control.payload_present {
        return assessment(Outcome::Inconclusive, Confidence::Inconclusive);
    }
    let present = candidate
        .tests
        .iter()
        .filter(|test| test.payload_present)
        .count();
    if present == 0 {
        return assessment(Outcome::NotReflected, Confidence::Unconfirmed);
    }
    if candidate
        .tests
        .iter()
        .any(|test| test.payload_present && test.body_hash == baseline.body_hash)
    {
        // A response containing the payload cannot share a body hash with a control that
        // does not contain it; such a stored row is internally contradictory.
        return assessment(Outcome::Inconclusive, Confidence::Inconclusive);
    }
    if present < 2 {
        return assessment(Outcome::Reflected, Confidence::Unconfirmed);
    }
    if candidate
        .tests
        .iter()
        .any(|test| test.status != baseline.status)
    {
        return assessment(Outcome::Inconclusive, Confidence::Inconclusive);
    }
    if candidate
        .tests
        .iter()
        .any(|test| test.context != Some(Context::ElementMarkup))
    {
        return assessment(Outcome::Reflected, Confidence::Unconfirmed);
    }
    assessment(Outcome::ReflectedMarkup, Confidence::Confirmed)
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
    pub path: String,
    pub name: String,
    pub placement: Placement,
    pub outcome: Outcome,
    pub confidence: Confidence,
    pub baseline: Option<Observation>,
    pub control: Option<Observation>,
    pub tests: Vec<Observation>,
    pub evidence_hash: String,
}

impl Row {
    pub fn assess(path: &str, name: &str, candidate: &CandidateObservation) -> Self {
        let assessment = evaluate(candidate);
        Self {
            path: path.into(),
            name: name.into(),
            placement: Placement::Query,
            outcome: assessment.outcome,
            confidence: assessment.confidence,
            baseline: candidate.baseline.clone(),
            control: candidate.control.clone(),
            tests: candidate.tests.clone(),
            evidence_hash: evidence(path, name, candidate, assessment),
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
        u8::from(observation.payload_present),
        observation.context.map(context_label).unwrap_or("")
    )
}

fn context_label(context: Context) -> &'static str {
    match context {
        Context::ElementMarkup => "element_markup",
        Context::Attribute => "attribute",
        Context::RawText => "raw_text",
        Context::Comment => "comment",
        Context::Cdata => "cdata",
        Context::Other => "other",
    }
}

fn evidence(
    path: &str,
    name: &str,
    candidate: &CandidateObservation,
    assessment: Assessment,
) -> String {
    let tests = candidate
        .tests
        .iter()
        .map(observation_part_value)
        .collect::<Vec<_>>()
        .join(",");
    crate::operations::hash(
        format!(
            "{path}\0{name}\0query\0{}\0{}\0{tests}\0{:?}\0{:?}",
            observation_part(&candidate.baseline),
            observation_part(&candidate.control),
            assessment.outcome,
            assessment.confidence
        )
        .as_bytes(),
    )
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Markup {
    /// Eligible GET query insertion points observed in the retained inventory.
    pub candidates: usize,
    /// Rows with complete baseline, control and both independent test observations.
    pub evaluated: usize,
    /// Eligible candidates that were not probed because of limits or cancellation.
    pub omitted: usize,
    /// Rows whose two independent markers confirmed reflected element markup.
    pub confirmed: usize,
    pub rows: Vec<Row>,
}

impl Markup {
    pub(super) fn validate<F>(&self, in_scope: F) -> Result<(), String>
    where
        F: Fn(&str) -> bool,
    {
        self.validate_for_coverage(in_scope, false)
    }

    pub(super) fn validate_for_coverage<F>(
        &self,
        in_scope: F,
        full_site: bool,
    ) -> Result<(), String>
    where
        F: Fn(&str) -> bool,
    {
        if (!full_site
            && (self.rows.len() > MAX_ROWS
                || self.candidates > MAX_CANDIDATES
                || self.omitted > MAX_CANDIDATES))
            || self.rows.len() + self.omitted != self.candidates
            || self.evaluated > self.rows.len()
            || self.confirmed > self.rows.len()
        {
            return Err("Invalid reflected-markup envelope".into());
        }
        let mut keys = BTreeSet::new();
        let mut evaluated = 0;
        let mut confirmed = 0;
        for row in &self.rows {
            if !in_scope(&row.path)
                || row.path.contains('?')
                || scope::normalize_for_coverage(&row.path, full_site).as_deref()
                    != Some(row.path.as_str())
                || !scope::valid_name(&row.name)
                || row.placement != Placement::Query
                || !digest(&row.evidence_hash)
                || !keys.insert((&row.path, &row.name))
                || row.tests.len() > 2
            {
                return Err("Invalid reflected-markup insertion point".into());
            }
            for observation in row.baseline.iter().chain(&row.control) {
                if !valid_observation(observation)
                    || observation.payload_present
                    || observation.context.is_some()
                {
                    return Err("Invalid reflected-markup control observation".into());
                }
            }
            for test in &row.tests {
                if !valid_observation(test) || test.payload_present != test.context.is_some() {
                    return Err("Invalid reflected-markup test observation".into());
                }
            }
            let candidate = CandidateObservation {
                baseline: row.baseline.clone(),
                control: row.control.clone(),
                tests: row.tests.clone(),
            };
            let expected = evaluate(&candidate);
            if row.outcome != expected.outcome
                || row.confidence != expected.confidence
                || row.evidence_hash != evidence(&row.path, &row.name, &candidate, expected)
            {
                return Err("Reflected-markup outcome differs from its observations".into());
            }
            if complete(&candidate) {
                evaluated += 1;
            }
            if row.confidence == Confidence::Confirmed {
                confirmed += 1;
            }
        }
        if self.evaluated != evaluated || self.confirmed != confirmed {
            return Err("Reflected-markup counters differ from retained rows".into());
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
        && candidate.tests.iter().all(|test| test.complete)
}

fn valid_observation(observation: &Observation) -> bool {
    (200..=599).contains(&observation.status)
        && observation.length <= MAX_BODY_BYTES
        && observation.complete == observation.body_hash.is_some()
        && observation
            .body_hash
            .as_ref()
            .is_none_or(|hash| digest(hash))
}

fn digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation(status: u16, complete: bool) -> Observation {
        Observation {
            status,
            body_hash: complete.then(|| crate::operations::hash(b"body")),
            length: 4,
            complete,
            payload_present: false,
            context: None,
        }
    }

    fn test_observation(context: Context) -> Observation {
        Observation {
            status: 200,
            body_hash: Some(crate::operations::hash(b"reflected")),
            length: 10,
            complete: true,
            payload_present: true,
            context: Some(context),
        }
    }

    fn candidate(
        baseline: Observation,
        control: Observation,
        tests: Vec<Observation>,
    ) -> CandidateObservation {
        CandidateObservation {
            baseline: Some(baseline),
            control: Some(control),
            tests,
        }
    }

    #[test]
    fn payloads_are_distinct_balanced_elements() {
        let (first, second) = payloads("nonce", 1);
        assert_ne!(first, second);
        for payload in [&first, &second] {
            assert!(well_formed(payload));
            assert!(payload.starts_with("<cumo-probe-"));
            assert!(payload.ends_with(">"));
        }
        assert!(!well_formed("<cumo-probe-x></cumo-probe-x>"));
        assert!(!well_formed(
            "<cumo-probe-0123456789abcdef x></cumo-probe-0123456789abcdef>"
        ));
    }

    #[test]
    fn classifier_accepts_data_state_markup_only() {
        let payload = "<cumo-probe-0123456789abcdef></cumo-probe-0123456789abcdef>";
        assert_eq!(
            classify(
                format!("<html><div>{payload}</div></html>").as_bytes(),
                payload
            ),
            Some(Context::ElementMarkup)
        );
        assert_eq!(classify(b"<html>no probe here</html>", payload), None);
        assert_eq!(
            classify(
                format!("<html><div class=\"{payload}\"></div></html>").as_bytes(),
                payload
            ),
            Some(Context::Attribute)
        );
        assert_eq!(
            classify(
                format!("<html><script>let value=\"{payload}\";</script></html>").as_bytes(),
                payload
            ),
            Some(Context::RawText)
        );
        assert_eq!(
            classify(format!("<!-- {payload} -->").as_bytes(), payload),
            Some(Context::Comment)
        );
        assert_eq!(
            classify(format!("<![CDATA[{payload}]]>").as_bytes(), payload),
            Some(Context::Cdata)
        );
        assert_eq!(
            classify(format!("<div data={payload}></div>").as_bytes(), payload),
            Some(Context::Attribute)
        );
    }

    #[test]
    fn escaped_payload_is_absent() {
        let payload = "<cumo-probe-0123456789abcdef></cumo-probe-0123456789abcdef>";
        let escaped = "&lt;cumo-probe-0123456789abcdef&gt;&lt;/cumo-probe-0123456789abcdef&gt;";
        assert_eq!(classify(escaped.as_bytes(), payload), None);
    }

    #[test]
    fn two_element_markup_markers_confirm() {
        let plain = observation(200, true);
        let assessment = evaluate(&candidate(
            plain.clone(),
            plain,
            vec![
                test_observation(Context::ElementMarkup),
                test_observation(Context::ElementMarkup),
            ],
        ));
        assert_eq!(
            assessment,
            Assessment {
                outcome: Outcome::ReflectedMarkup,
                confidence: Confidence::Confirmed
            }
        );
    }

    #[test]
    fn only_one_marker_or_a_non_markup_context_stays_unconfirmed() {
        let plain = observation(200, true);
        let one = evaluate(&candidate(
            plain.clone(),
            plain.clone(),
            vec![
                test_observation(Context::ElementMarkup),
                observation(200, true),
            ],
        ));
        assert_eq!(one.outcome, Outcome::Reflected);
        assert_eq!(one.confidence, Confidence::Unconfirmed);
        let attribute = evaluate(&candidate(
            plain.clone(),
            plain.clone(),
            vec![
                test_observation(Context::ElementMarkup),
                test_observation(Context::Attribute),
            ],
        ));
        assert_eq!(attribute.outcome, Outcome::Reflected);
        assert_eq!(attribute.confidence, Confidence::Unconfirmed);
        let raw = evaluate(&candidate(
            plain.clone(),
            plain,
            vec![
                test_observation(Context::ElementMarkup),
                test_observation(Context::RawText),
            ],
        ));
        assert_eq!(raw.outcome, Outcome::Reflected);
        assert_ne!(raw.confidence, Confidence::Confirmed);
    }

    #[test]
    fn unstable_or_incomplete_observations_never_confirm() {
        let plain = observation(200, true);
        let unstable = evaluate(&candidate(
            plain.clone(),
            observation(200, false),
            vec![
                test_observation(Context::ElementMarkup),
                test_observation(Context::ElementMarkup),
            ],
        ));
        assert_eq!(unstable.outcome, Outcome::Unassessed);
        let incomplete = evaluate(&candidate(
            plain.clone(),
            plain,
            vec![
                test_observation(Context::ElementMarkup),
                observation(200, false),
            ],
        ));
        assert_eq!(incomplete.outcome, Outcome::Unassessed);
        assert_ne!(incomplete.confidence, Confidence::Confirmed);
    }

    #[test]
    fn ledger_validation_recomputes_and_rejects_forged_confirmation() {
        let plain = observation(200, true);
        let row = Row::assess(
            "/search",
            "q",
            &candidate(
                plain.clone(),
                plain.clone(),
                vec![
                    test_observation(Context::ElementMarkup),
                    test_observation(Context::ElementMarkup),
                ],
            ),
        );
        assert_eq!(row.confidence, Confidence::Confirmed);
        let ledger = Markup {
            candidates: 1,
            evaluated: 1,
            omitted: 0,
            confirmed: 1,
            rows: vec![row.clone()],
        };
        assert!(ledger.validate(|_| true).is_ok());
        assert!(ledger.validate(|_| false).is_err());

        let mut forged = ledger.clone();
        forged.rows[0].tests[1] = observation(200, true);
        assert!(forged.validate(|_| true).is_err());
        forged.rows[0].tests[1] = test_observation(Context::Attribute);
        assert!(forged.validate(|_| true).is_err());
        let mut reassessed = ledger.clone();
        reassessed.rows[0].tests.pop();
        assert!(reassessed.validate(|_| true).is_err());
        let mut tampered_hash = ledger;
        tampered_hash.rows[0].evidence_hash = "short".into();
        assert!(tampered_hash.validate(|_| true).is_err());
    }

    #[test]
    fn row_round_trips_without_payload_or_body_bytes() {
        let plain = observation(200, true);
        let row = Row::assess(
            "/search",
            "q",
            &candidate(
                plain.clone(),
                plain,
                vec![
                    test_observation(Context::ElementMarkup),
                    test_observation(Context::ElementMarkup),
                ],
            ),
        );
        let encoded = serde_json::to_string(&row).unwrap();
        assert!(!encoded.contains("cumo-probe"));
        let restored: Row = serde_json::from_str(&encoded).unwrap();
        assert_eq!(restored.outcome, row.outcome);
    }
}
