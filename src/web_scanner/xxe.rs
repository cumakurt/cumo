// SPDX-License-Identifier: AGPL-3.0-only
//! Conservative XML entity-expansion indicator behind an explicit operator-declared fixture.
//!
//! The operator declares one XML endpoint, the multipart part name and the XML filename. Each
//! declared fixture receives exactly four approved writes, one per probe and never retried:
//! two identical plain-XML controls and two XML documents that declare a local, non-network
//! entity whose value is a unique bounded hex token.
//!
//! A row is confirmed only when both entity documents produce one stable entity-expansion
//! signature, the controls do not, and every observation is complete and stable. No external
//! entity, network, file path or parameter entity is sent, and this ledger never claims file
//! disclosure, SSRF or any other vulnerability. No payload or response body is retained.
//!
//! # Transport boundary
//!
//! The shared native HTTP client permits only form, JSON and canonical multipart request
//! bodies. The XML document is therefore carried as the single `text/xml` part of a canonical
//! multipart body. The request still contains exactly one XML document, no form fields, no
//! file content and no other parts.

use super::{Placement, scope};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Per-run candidate ceiling; the configuration ceiling is and must remain this low.
const MAX_ROWS: usize = 4;
const MAX_CANDIDATES: usize = 128;
const MAX_BODY_BYTES: usize = 32768;
const PROBE_HEX_LEN: usize = 16;
/// Approved writes per declared fixture: two controls and two entity documents.
pub const WRITES_PER_FIXTURE: usize = 4;
const MAX_XML_BYTES: usize = 4096;
const BOUNDARY: &str = "----cumoXxeBoundary7f3a";

pub const DEFAULT_MAX_XXE_CHECKS: usize = 1;

/// Operator-declared XML endpoint fixture. This declaration is the permit: no write is sent
/// without it, and the runtime enforces [`WRITES_PER_FIXTURE`] with no retry path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fixture {
    /// Canonical query-free same-origin path that accepts the XML document.
    pub path: String,
    /// Multipart part name carrying the XML document.
    pub part: String,
    /// Declared XML filename; must end with `.xml`.
    pub filename: String,
}

impl Fixture {
    pub fn validate(&self) -> Result<(), String> {
        if !crate::web_sessions::valid_path(&self.path)
            || !fixture_name(&self.part)
            || !fixture_name(&self.filename)
            || !self.filename.to_ascii_lowercase().ends_with(".xml")
        {
            return Err(
                "XML endpoint fixtures require a canonical query-free path, a bounded part name and an .xml filename"
                    .into(),
            );
        }
        Ok(())
    }
}

fn fixture_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

/// One-use write window for a declared fixture. Grants are consumed exactly once per probe and
/// are never restored; a fixture that needs another write needs a new approved declaration.
#[derive(Debug)]
pub struct Permit {
    remaining: usize,
}

impl Permit {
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

impl Default for Permit {
    fn default() -> Self {
        Self::new()
    }
}

/// One XML entity document with its unique bounded expansion token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payload {
    pub xml: String,
    /// Token that only appears when the local entity is expanded.
    pub marker: String,
    /// Literal outer entity reference sent on the wire.
    pub outer_reference: String,
}

/// Two independent XML documents. Each declares a local entity holding a unique hex token and
/// an outer entity that references it. Nothing external, networked or file-based is declared.
pub fn payloads(nonce: &str, index: usize) -> (Payload, Payload) {
    let make = |variant: &str| {
        let digest = crate::operations::hash(format!("{nonce}|{index}|xxe|{variant}").as_bytes());
        let marker = format!("cumo-xxe-{}", &digest[..PROBE_HEX_LEN]);
        let outer = format!("cumo-outer-{variant}");
        let xml = format!(
            "<?xml version=\"1.0\"?><!DOCTYPE cumo [<!ENTITY {variant} \"{marker}\"><!ENTITY {outer} \"&{variant};\">]><cumo>&{outer};</cumo>"
        );
        Payload {
            xml,
            marker,
            outer_reference: format!("&{outer};"),
        }
    };
    (make("innera"), make("innerb"))
}

/// The single plain-XML control document. It declares no entity and carries no marker.
pub fn control_xml() -> &'static str {
    "<?xml version=\"1.0\"?><cumo>cumo-xxe-control</cumo>"
}

/// Canonical multipart content type for the declared document.
pub fn content_type() -> String {
    format!("multipart/form-data; boundary={BOUNDARY}")
}

/// Build the canonical single-part multipart body carrying exactly one XML document.
pub fn body(part: &str, filename: &str, xml: &str) -> Option<String> {
    if !fixture_name(part) || !fixture_name(filename) || xml.len() > MAX_XML_BYTES {
        return None;
    }
    if xml
        .bytes()
        .any(|b| b.is_ascii_control() && !b"\t\r\n".contains(&b))
    {
        return None;
    }
    Some(format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{part}\"; filename=\"{filename}\"\r\nContent-Type: text/xml\r\n\r\n{xml}\r\n--{BOUNDARY}--\r\n"
    ))
}

/// Bounded entity-expansion signature labels. Detection never stores the matched text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Signature {
    /// The response contained the expanded local entity value and no raw declaration.
    EntityExpansion,
}

/// Where a probe document was echoed, and whether an entity-expansion signature was observed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_hash: Option<String>,
    pub length: usize,
    pub complete: bool,
    /// The raw entity declaration appeared in a complete response body (a raw echo, not
    /// expansion). Informational on tests; a raw echo in baseline/control rejects confirmation.
    #[serde(default, skip_serializing_if = "is_false")]
    pub payload_present: bool,
    /// Bounded entity-expansion label. Never the matched text or body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<Signature>,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Both entity documents produced a stable expansion signature absent from controls.
    EntityExpansion,
    /// An entity-expansion indicator appeared without meeting every confirmation condition.
    ExpansionObserved,
    /// Stable observations with no entity-expansion signature in either test.
    NoExpansion,
    /// Stable controls with a response difference that does not establish the signature.
    Inconclusive,
    /// Baseline and control differed in status or body hash.
    Unstable,
    /// At least one observation is missing or incomplete.
    Unassessed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Stable local entity expansion observed for the declared XML fixture. Not a file-read or
    /// SSRF proof.
    Confirmed,
    /// Echo, a partial signature or an unexplained difference. No vulnerability established.
    Unconfirmed,
    /// The comparison itself was not stable enough to interpret.
    Inconclusive,
    /// Observations were missing, incomplete or limited.
    Unassessed,
}

/// Detect a local entity-expansion signature in a complete body.
///
/// Scan a complete body for an escaped or raw copy of the probe document.
///
/// A server that HTML-escapes the submitted XML still contains the entity marker, so
/// expansion detection must reject the escaped declaration and outer reference too.
pub fn raw_payload_present(body: &[u8]) -> bool {
    ["<!ENTITY", "&lt;!ENTITY", "&#60;!ENTITY", "&#x3c;!ENTITY"]
        .iter()
        .any(|needle| body_contains_ci(body, needle.as_bytes()))
}

fn body_contains_ci(body: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && body.len() >= needle.len()
        && body
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
}

/// True when the unique expanded token appears while the raw entity declaration and the literal
/// or escaped outer reference are absent, so a plain echo of the submitted document is never
/// treated as expansion. The matched text is not retained.
pub fn entity_signature(body: &[u8], payload: &Payload) -> Option<Signature> {
    let contains = |needle: &str| {
        !needle.is_empty()
            && body
                .windows(needle.len())
                .any(|window| window == needle.as_bytes())
    };
    if !contains(&payload.marker) {
        return None;
    }
    if raw_payload_present(body) {
        return None;
    }
    let outer_name = payload
        .outer_reference
        .trim_start_matches('&')
        .trim_end_matches(';');
    if ["&", "&amp;", "&#38;", "&#x26;"]
        .iter()
        .any(|prefix| contains(&format!("{prefix}{outer_name};")))
    {
        return None;
    }
    Some(Signature::EntityExpansion)
}

/// Pure, conservative evaluation. Only a stable differential entity-expansion pair over a
/// matched baseline/control pair can yield [`Confidence::Confirmed`].
///
/// Confirmation requires every one of:
/// 1. Baseline and control complete and identical in status and body hash.
/// 2. Neither control contains a raw declaration or an expansion signature.
/// 3. Both tests complete with the baseline status and no raw echo flag.
/// 4. Both tests carry the same entity-expansion signature.
///
/// A raw echo, one of two expansions, a signature already present in controls, a status change,
/// unstable tests, encoding or truncation can never confirm.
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
    if baseline.signature.is_some() || control.signature.is_some() {
        return if candidate.tests.iter().any(|test| test.signature.is_some()) {
            assessment(Outcome::ExpansionObserved, Confidence::Unconfirmed)
        } else {
            assessment(Outcome::Inconclusive, Confidence::Inconclusive)
        };
    }
    let (first, second) = (&candidate.tests[0], &candidate.tests[1]);
    let same_status = first.status == baseline.status && second.status == baseline.status;
    match (first.signature, second.signature) {
        (Some(left), Some(right))
            if left == right
                && same_status
                && !first.payload_present
                && !second.payload_present =>
        {
            assessment(Outcome::EntityExpansion, Confidence::Confirmed)
        }
        (Some(_), Some(_)) | (Some(_), None) | (None, Some(_)) => {
            assessment(Outcome::ExpansionObserved, Confidence::Unconfirmed)
        }
        (None, None) => {
            if first.body_hash == baseline.body_hash && second.body_hash == baseline.body_hash {
                assessment(Outcome::NoExpansion, Confidence::Unconfirmed)
            } else {
                assessment(Outcome::Inconclusive, Confidence::Inconclusive)
            }
        }
    }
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
    pub part: String,
    pub placement: Placement,
    pub outcome: Outcome,
    pub confidence: Confidence,
    pub baseline: Option<Observation>,
    pub control: Option<Observation>,
    pub tests: Vec<Observation>,
    pub evidence_hash: String,
    /// Bounded exchange of the confirming test probe (or the last complete test).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_exchange: Option<crate::model::HttpExchange>,
}

impl Row {
    pub fn assess(path: &str, part: &str, candidate: &CandidateObservation) -> Self {
        let assessment = evaluate(candidate);
        Self {
            path: path.into(),
            part: part.into(),
            placement: Placement::Form,
            outcome: assessment.outcome,
            confidence: assessment.confidence,
            baseline: candidate.baseline.clone(),
            control: candidate.control.clone(),
            tests: candidate.tests.clone(),
            evidence_hash: evidence(path, part, candidate, assessment),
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
        u8::from(observation.payload_present),
        observation.signature.map(signature_label).unwrap_or("")
    )
}

/// Stable, non-sensitive label for evidence text, hashes and UI rows.
pub fn signature_label(signature: Signature) -> &'static str {
    match signature {
        Signature::EntityExpansion => "entity_expansion",
    }
}

fn evidence(
    path: &str,
    part: &str,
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
            "{path}\0{part}\0form\0{}\0{}\0{tests}\0{:?}\0{:?}",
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
pub struct Xxe {
    /// Declared XML fixtures considered in this run.
    pub candidates: usize,
    /// Fixtures with complete baseline, control and both entity observations.
    pub evaluated: usize,
    /// Declared fixtures that were not probed because of limits or cancellation.
    pub omitted: usize,
    /// Fixtures whose two entity documents confirmed a stable expansion signature.
    pub confirmed: usize,
    pub rows: Vec<Row>,
}

impl Xxe {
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
            return Err("Invalid XML entity-expansion envelope".into());
        }
        let mut keys = BTreeSet::new();
        let mut evaluated = 0;
        let mut confirmed = 0;
        for row in &self.rows {
            if !in_scope(&row.path)
                || row.path.contains('?')
                || scope::normalize(&row.path).as_deref() != Some(row.path.as_str())
                || !fixture_name(&row.part)
                || row.placement != Placement::Form
                || !digest(&row.evidence_hash)
                || !keys.insert((&row.path, &row.part))
                || row.tests.len() > 2
                || row
                    .http_exchange
                    .as_ref()
                    .is_some_and(|exchange| exchange.validate().is_err())
            {
                return Err("Invalid XML entity-expansion fixture".into());
            }
            for observation in row.baseline.iter().chain(&row.control) {
                if !valid_observation(observation) || observation.payload_present {
                    return Err("Invalid XML entity-expansion control observation".into());
                }
            }
            for test in &row.tests {
                if !valid_observation(test) {
                    return Err("Invalid XML entity-expansion test observation".into());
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
                || row.evidence_hash != evidence(&row.path, &row.part, &candidate, expected)
            {
                return Err("XML entity-expansion outcome differs from its observations".into());
            }
            if complete(&candidate) {
                evaluated += 1;
            }
            if row.confidence == Confidence::Confirmed {
                confirmed += 1;
            }
        }
        if self.evaluated != evaluated || self.confirmed != confirmed {
            return Err("XML entity-expansion counters differ from retained rows".into());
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
        && (observation.signature.is_none() || observation.complete)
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

    fn plain() -> Observation {
        Observation {
            status: 200,
            body_hash: Some(crate::operations::hash(b"body")),
            length: 4,
            complete: true,
            payload_present: false,
            signature: None,
        }
    }

    fn expanded(seed: &[u8]) -> Observation {
        Observation {
            status: 200,
            body_hash: Some(crate::operations::hash(seed)),
            length: seed.len(),
            complete: true,
            payload_present: false,
            signature: Some(Signature::EntityExpansion),
        }
    }

    fn candidate(tests: Vec<Observation>) -> CandidateObservation {
        CandidateObservation {
            baseline: Some(plain()),
            control: Some(plain()),
            tests,
        }
    }

    #[test]
    fn payloads_declare_only_local_non_network_entities() {
        let (first, second) = payloads("nonce", 2);
        assert_ne!(first.marker, second.marker);
        assert_ne!(first.xml, second.xml);
        for payload in [&first, &second] {
            assert!(payload.xml.contains("<!DOCTYPE cumo ["));
            assert!(payload.xml.contains("<!ENTITY"));
            assert!(payload.xml.contains(&payload.marker));
            assert!(payload.xml.contains(&payload.outer_reference));
            for forbidden in [
                "SYSTEM",
                "PUBLIC",
                "http://",
                "https://",
                "file://",
                "/etc/",
                "php://",
                "expect://",
            ] {
                assert!(!payload.xml.contains(forbidden), "{forbidden}");
            }
        }
        assert!(first.xml.contains("<cumo>&"));
    }

    #[test]
    fn multipart_body_carries_exactly_one_xml_part() {
        let multipart = body("xml", "cumo.xml", control_xml()).unwrap();
        assert_eq!(
            multipart.matches("Content-Disposition: form-data;").count(),
            1
        );
        assert!(multipart.contains("Content-Type: text/xml"));
        assert!(multipart.contains(control_xml()));
        assert!(multipart.starts_with("--"));
        assert!(multipart.ends_with("--\r\n"));
        assert!(content_type().starts_with("multipart/form-data; boundary="));
        assert!(crate::native_http::canonical_multipart_content_type(
            &content_type()
        ));
        assert!(body("bad name", "cumo.xml", control_xml()).is_none());
        assert!(body("xml", "cumo.xml", &"x".repeat(MAX_XML_BYTES + 1)).is_none());
    }

    #[test]
    fn entity_signature_requires_expansion_and_rejects_raw_echo() {
        let (first, _) = payloads("nonce", 1);
        assert_eq!(
            entity_signature(format!("<cumo>{}</cumo>", first.marker).as_bytes(), &first),
            Some(Signature::EntityExpansion)
        );
        assert_eq!(entity_signature(first.xml.as_bytes(), &first), None);
        assert_eq!(
            entity_signature(format!("<cumo>{}</cumo>", first.marker).as_bytes(), &first),
            Some(Signature::EntityExpansion)
        );
        let echoed = format!("<echo>{}</echo>", first.xml);
        assert_eq!(entity_signature(echoed.as_bytes(), &first), None);
        // An HTML-escaped echo still contains the marker but not the declaration or
        // expansion. It must never be treated as entity expansion.
        let escaped = format!(
            "<pre>&lt;!ENTITY innera \"{}\"&gt; &amp;cumo-outer-innera;</pre>",
            first.marker
        );
        assert_eq!(entity_signature(escaped.as_bytes(), &first), None);
        assert!(raw_payload_present(escaped.as_bytes()));
        assert_eq!(entity_signature(b"stable page", &first), None);
        assert_eq!(entity_signature(b"", &first), None);
    }

    #[test]
    fn matching_expansion_on_both_documents_confirms() {
        let assessment = evaluate(&candidate(vec![expanded(b"first"), expanded(b"second")]));
        assert_eq!(
            assessment,
            Assessment {
                outcome: Outcome::EntityExpansion,
                confidence: Confidence::Confirmed
            }
        );
    }

    #[test]
    fn one_of_two_or_control_signature_stays_unconfirmed() {
        let one = evaluate(&candidate(vec![expanded(b"first"), plain()]));
        assert_eq!(one.outcome, Outcome::ExpansionObserved);
        assert_eq!(one.confidence, Confidence::Unconfirmed);
        let controls = evaluate(&CandidateObservation {
            baseline: Some(expanded(b"first")),
            control: Some(expanded(b"first")),
            tests: vec![expanded(b"first"), expanded(b"second")],
        });
        assert_eq!(controls.outcome, Outcome::ExpansionObserved);
        assert_ne!(controls.confidence, Confidence::Confirmed);
    }

    #[test]
    fn raw_echo_never_confirms() {
        let mut echoed = expanded(b"first");
        echoed.payload_present = true;
        let assessment = evaluate(&candidate(vec![echoed.clone(), echoed]));
        assert_eq!(assessment.outcome, Outcome::ExpansionObserved);
        assert_eq!(assessment.confidence, Confidence::Unconfirmed);
    }

    #[test]
    fn unstable_incomplete_or_status_changed_observations_never_confirm() {
        let unstable = evaluate(&CandidateObservation {
            baseline: Some(plain()),
            control: Some(Observation {
                status: 500,
                ..plain()
            }),
            tests: vec![expanded(b"first"), expanded(b"second")],
        });
        assert_eq!(unstable.outcome, Outcome::Unstable);
        let incomplete = evaluate(&candidate(vec![
            expanded(b"first"),
            Observation {
                complete: false,
                body_hash: None,
                ..expanded(b"second")
            },
        ]));
        assert_eq!(incomplete.outcome, Outcome::Unassessed);
        let changed = evaluate(&candidate(vec![
            Observation {
                status: 500,
                ..expanded(b"first")
            },
            Observation {
                status: 500,
                ..expanded(b"second")
            },
        ]));
        assert_ne!(changed.confidence, Confidence::Confirmed);
    }

    #[test]
    fn ledger_validation_recomputes_and_rejects_forged_confirmation() {
        let row = Row::assess(
            "/import",
            "xml",
            &candidate(vec![expanded(b"first"), expanded(b"second")]),
        );
        assert_eq!(row.confidence, Confidence::Confirmed);
        let ledger = Xxe {
            candidates: 1,
            evaluated: 1,
            omitted: 0,
            confirmed: 1,
            rows: vec![row],
        };
        assert!(ledger.validate(|_| true).is_ok());
        assert!(ledger.validate(|_| false).is_err());
        let mutators: [fn(&mut Row); 4] = [
            |row| row.tests[1].signature = None,
            |row| row.tests[1].payload_present = true,
            |row| row.baseline.as_mut().unwrap().payload_present = true,
            |row| row.evidence_hash = "short".into(),
        ];
        for mutate in mutators {
            let mut forged = ledger.clone();
            mutate(&mut forged.rows[0]);
            assert!(forged.validate(|_| true).is_err());
        }
        let mut popped = ledger;
        popped.rows[0].tests.pop();
        assert!(popped.validate(|_| true).is_err());
    }

    #[test]
    fn row_round_trips_without_payload_or_body_bytes() {
        let row = Row::assess(
            "/import",
            "xml",
            &candidate(vec![expanded(b"first"), expanded(b"second")]),
        );
        let encoded = serde_json::to_string(&row).unwrap();
        assert!(!encoded.contains("cumo-xxe"));
        assert!(!encoded.contains("<!ENTITY"));
        assert!(encoded.contains("entity_expansion"));
        let restored: Row = serde_json::from_str(&encoded).unwrap();
        assert_eq!(restored.outcome, row.outcome);
    }
}
