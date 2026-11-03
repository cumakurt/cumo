// SPDX-License-Identifier: AGPL-3.0-only
//! Conservative NoSQL/XML error-signature ledger for non-mutating GET query inputs.
//!
//! Two bounded, syntactically inert NoSQL/XML-metacharacter probes are compared against a
//! matched baseline/control pair. A row is confirmed only when both independent probes yield
//! the same stable database/driver error-class signature, that signature is absent from
//! baseline/control, and every observation is complete and stable. The token list is
//! deliberately separate from `sql.rs`: those tokens describe SQL engines, while this list
//! covers document/database drivers and XML parsers. Echo alone is never confirmation.
//! This is a NoSQL/XML error-disclosure indicator for a query input. It never establishes
//! NoSQL injection, XML external entity processing, exploitation, data access or any other
//! vulnerability. No payload or response body is retained.

use super::{Placement, scope, verification};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Per-run candidate ceiling; the configuration ceiling is and must remain this low.
const MAX_ROWS: usize = 4;
const MAX_CANDIDATES: usize = 128;
const MAX_BODY_BYTES: usize = 1048576;
const PROBE_HEX_LEN: usize = 16;

pub const DEFAULT_MAX_NOSQL_CHECKS: usize = 2;

/// Bounded NoSQL/XML error-class labels. Detection uses the fixed ASCII token list below and
/// never stores response text. These tokens are intentionally distinct from `sql.rs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorClass {
    /// MongoDB / motor / pymongo family.
    Mongo,
    /// Generic document-database operator or cast failures.
    NoSql,
    /// XML parser and DOM/SAX family.
    Xml,
    /// Managed document-database client exceptions.
    Driver,
}

/// Deterministic priority: specific engine/driver strings before generic parse errors.
/// Tokens are matched ASCII case-insensitively at an alphanumeric boundary so `MongoError`
/// cannot fire inside `NotMongoError`.
const ERROR_TOKENS: &[(ErrorClass, &[&str])] = &[
    (
        ErrorClass::Mongo,
        &[
            "MongoError",
            "MongoServerError",
            "MongoException",
            "mongodb.",
            "pymongo.",
            "Cast to ObjectId failed",
        ],
    ),
    (
        ErrorClass::Xml,
        &[
            "SAXParseException",
            "XMLSyntaxError",
            "XML parsing error",
            "xml_parse",
            "JDOM",
            "Document is empty",
        ],
    ),
    (
        ErrorClass::Driver,
        &[
            "BSONObject",
            "BsonSerializationException",
            "MongoClient",
            "E11000",
        ],
    ),
    // Bare "NoSQL" is omitted: the `cumo-nosql-` probe prefix would self-match.
    (ErrorClass::NoSql, &["nosql injection", "Invalid operator"]),
];

/// Where a probe value was echoed, and whether a NoSQL/XML error-class token was observed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_hash: Option<String>,
    pub length: usize,
    pub complete: bool,
    /// Either probe payload appeared verbatim in a complete response body. Informational on
    /// tests; a probe in baseline/control rejects confirmation.
    #[serde(default, skip_serializing_if = "is_false")]
    pub payload_present: bool,
    /// Bounded NoSQL/XML error-class label. Never the matched text or body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_class: Option<ErrorClass>,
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
    /// Both probes produced the same stable NoSQL/XML error-class signature absent from controls.
    DatabaseErrorSignature,
    /// A NoSQL/XML error-class signal appeared without meeting every confirmation condition.
    ErrorSignature,
    /// Stable observations with no NoSQL/XML error-class signature in either test.
    NoErrorSignature,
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
    /// Stable NoSQL/XML error-signature reflection for a query input. Injection is unverified.
    Confirmed,
    /// Echo or a partial signature that establishes no vulnerability.
    Unconfirmed,
    /// The comparison itself was not stable enough to interpret.
    Inconclusive,
    /// Observations were missing, incomplete or limited.
    Unassessed,
}

/// Two distinct syntactically inert NoSQL/XML-metacharacter probes. Only the derived hex
/// identifiers stay in memory; the payload bytes are never serialized.
///
/// * `[$ne]=1` — a classic document-database operator shape used as a plain query value.
///   Inert as a value; surfaces driver/operator error text when a backend parses the value
///   as an operator document.
/// * `cumo-nosql-<hex>'"` — a single-quote and double-quote pair after a distinctive hex
///   token. Inert as a query value; surfaces XML/parser or driver error text when a backend
///   interpolates the value into a statement or document.
pub fn payloads(nonce: &str, index: usize) -> (String, String) {
    let make = |variant: &str| {
        let digest = crate::operations::hash(format!("{nonce}|{index}|nosql|{variant}").as_bytes());
        let hex = &digest[..PROBE_HEX_LEN];
        if variant == "a" {
            "[$ne]=1".to_string()
        } else {
            format!("cumo-nosql-{hex}'\"")
        }
    };
    (make("a"), make("b"))
}

/// Build the probe path for one observed query input. The route must stay canonical and
/// query-free; the payload is encoded as a value, never as a raw URL fragment.
pub fn probe_path(route: &str, name: &str, payload: &str) -> Option<String> {
    verification::probe_path(route, name, payload)
}

/// Scan a complete body for a bounded NoSQL/XML error-class token.
///
/// Returns the highest-priority matching class or [`None`]. The matched text is never
/// retained. Incomplete or undecodable observations must not call this in place of the
/// engine's completeness gate; absence on a complete body is the only meaningful negative.
pub fn error_class(body: &[u8]) -> Option<ErrorClass> {
    for (class, tokens) in ERROR_TOKENS {
        if tokens
            .iter()
            .any(|token| contains_token(body, token.as_bytes()))
        {
            return Some(*class);
        }
    }
    None
}

fn contains_token(body: &[u8], token: &[u8]) -> bool {
    if token.is_empty() || body.len() < token.len() {
        return false;
    }
    for start in 0..=body.len() - token.len() {
        if starts_with_ci(&body[start..], token)
            && (start == 0 || !body[start - 1].is_ascii_alphanumeric())
        {
            return true;
        }
    }
    false
}

fn starts_with_ci(body: &[u8], token: &[u8]) -> bool {
    body.len() >= token.len()
        && body[..token.len()]
            .iter()
            .zip(token)
            .all(|(left, right)| left.eq_ignore_ascii_case(right))
}

/// Pure, conservative evaluation. Only a stable differential NoSQL/XML error-signature pair
/// over a matched baseline/control pair can yield [`Confidence::Confirmed`].
///
/// Confirmation requires every one of:
/// 1. Baseline and control complete and identical in status and body hash.
/// 2. Neither control contains a probe payload.
/// 3. Neither control contains a NoSQL/XML error-class signature.
/// 4. Both tests complete with the baseline status.
/// 5. Both tests byte-identical to each other.
/// 6. Both tests carry the same NoSQL/XML error-class signature.
///
/// Echo alone, one of two signatures, a signature already present in controls, a status
/// change, unstable tests, encoding or truncation can never confirm.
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
    if baseline.error_class.is_some() || control.error_class.is_some() {
        return if candidate
            .tests
            .iter()
            .any(|test| test.error_class.is_some())
        {
            assessment(Outcome::ErrorSignature, Confidence::Unconfirmed)
        } else {
            assessment(Outcome::Inconclusive, Confidence::Inconclusive)
        };
    }
    let (first, second) = (&candidate.tests[0], &candidate.tests[1]);
    let same_status = first.status == baseline.status && second.status == baseline.status;
    let same_body = first.body_hash == second.body_hash;
    match (first.error_class, second.error_class) {
        (Some(left), Some(right)) if left == right && same_status && same_body => {
            assessment(Outcome::DatabaseErrorSignature, Confidence::Confirmed)
        }
        (Some(_), Some(_)) | (Some(_), None) | (None, Some(_)) => {
            assessment(Outcome::ErrorSignature, Confidence::Unconfirmed)
        }
        (None, None) => {
            if same_body && first.body_hash == baseline.body_hash {
                assessment(Outcome::NoErrorSignature, Confidence::Unconfirmed)
            } else {
                // Echo or unexplained difference without a NoSQL/XML error-class signature.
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
        observation.error_class.map(error_class_label).unwrap_or("")
    )
}

/// Stable, non-sensitive label for evidence text, hashes and UI rows.
pub fn error_class_label(class: ErrorClass) -> &'static str {
    match class {
        ErrorClass::Mongo => "mongo",
        ErrorClass::NoSql => "nosql",
        ErrorClass::Xml => "xml",
        ErrorClass::Driver => "driver",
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
pub struct NoSql {
    /// Eligible GET query insertion points observed in the retained inventory.
    pub candidates: usize,
    /// Rows with complete baseline, control and both independent test observations.
    pub evaluated: usize,
    /// Eligible candidates that were not probed because of limits or cancellation.
    pub omitted: usize,
    /// Rows whose two independent probes confirmed a stable NoSQL/XML error-signature.
    pub confirmed: usize,
    pub rows: Vec<Row>,
}

impl NoSql {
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
            return Err("Invalid NoSQL/XML error-signature envelope".into());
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
                return Err("Invalid NoSQL/XML error-signature insertion point".into());
            }
            for observation in row.baseline.iter().chain(&row.control) {
                if !valid_observation(observation) || observation.payload_present {
                    return Err("Invalid NoSQL/XML error-signature control observation".into());
                }
            }
            for test in &row.tests {
                if !valid_observation(test) {
                    return Err("Invalid NoSQL/XML error-signature test observation".into());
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
                return Err(
                    "NoSQL/XML error-signature outcome differs from its observations".into(),
                );
            }
            if complete(&candidate) {
                evaluated += 1;
            }
            if row.confidence == Confidence::Confirmed {
                confirmed += 1;
            }
        }
        if self.evaluated != evaluated || self.confirmed != confirmed {
            return Err("NoSQL/XML error-signature counters differ from retained rows".into());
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
        && (observation.error_class.is_none() || observation.complete)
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
            error_class: None,
        }
    }

    fn test_observation(class: ErrorClass) -> Observation {
        Observation {
            status: 200,
            body_hash: Some(crate::operations::hash(b"db-error")),
            length: 10,
            complete: true,
            payload_present: false,
            error_class: Some(class),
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
    fn payloads_are_distinct_inert_and_separate_from_sql() {
        let (first, second) = payloads("nonce", 1);
        assert_ne!(first, second);
        assert_eq!(first, "[$ne]=1");
        assert!(second.starts_with("cumo-nosql-"));
        assert!(second.ends_with("'\""));
        assert!(!first.contains(';'));
        assert!(!second.contains(';'));
        assert!(!first.to_ascii_lowercase().contains("insert"));
        assert!(!first.to_ascii_lowercase().contains("sleep"));
        let path = probe_path("/find", "q", &second).unwrap();
        assert!(path.starts_with("/find?q=cumo-nosql-"));
    }

    #[test]
    fn error_class_tokens_are_bounded_and_boundary_safe() {
        assert_eq!(
            error_class(b"MongoError: unknown operator: $ne"),
            Some(ErrorClass::Mongo)
        );
        assert_eq!(
            error_class(b"SAXParseException: unexpected token"),
            Some(ErrorClass::Xml)
        );
        assert_eq!(
            error_class(b"Cast to ObjectId failed for value"),
            Some(ErrorClass::Mongo)
        );
        assert_eq!(
            error_class(b"E11000 duplicate key error"),
            Some(ErrorClass::Driver)
        );
        assert_eq!(error_class(b"NotMongoError"), None);
        assert_eq!(error_class(b"stable page"), None);
        assert_eq!(error_class(b""), None);
    }

    #[test]
    fn stable_pair_with_matching_signatures_confirms() {
        let plain = observation(200, true);
        let assessment = evaluate(&candidate(
            plain.clone(),
            plain,
            vec![
                test_observation(ErrorClass::Mongo),
                test_observation(ErrorClass::Mongo),
            ],
        ));
        assert_eq!(
            assessment,
            Assessment {
                outcome: Outcome::DatabaseErrorSignature,
                confidence: Confidence::Confirmed
            }
        );
    }

    #[test]
    fn one_of_two_signatures_or_mismatched_classes_stay_unconfirmed() {
        let plain = observation(200, true);
        let one = evaluate(&candidate(
            plain.clone(),
            plain.clone(),
            vec![test_observation(ErrorClass::Mongo), observation(200, true)],
        ));
        assert_eq!(one.outcome, Outcome::ErrorSignature);
        assert_eq!(one.confidence, Confidence::Unconfirmed);
        let mixed = evaluate(&candidate(
            plain.clone(),
            plain,
            vec![
                test_observation(ErrorClass::Mongo),
                test_observation(ErrorClass::Xml),
            ],
        ));
        assert_eq!(mixed.outcome, Outcome::ErrorSignature);
        assert_eq!(mixed.confidence, Confidence::Unconfirmed);
    }

    #[test]
    fn echo_without_signature_is_not_evidence() {
        let plain = observation(200, true);
        let mut echoed = observation(200, true);
        echoed.payload_present = true;
        echoed.body_hash = Some(crate::operations::hash(b"echo"));
        let identical = evaluate(&candidate(
            plain.clone(),
            plain.clone(),
            vec![echoed.clone(), echoed.clone()],
        ));
        assert_eq!(identical.outcome, Outcome::Inconclusive);
        assert_ne!(identical.confidence, Confidence::Confirmed);
    }

    #[test]
    fn signature_in_controls_is_not_a_differential() {
        let errored = test_observation(ErrorClass::Mongo);
        let assessment = evaluate(&candidate(
            errored.clone(),
            errored,
            vec![
                test_observation(ErrorClass::Mongo),
                test_observation(ErrorClass::Mongo),
            ],
        ));
        assert_eq!(assessment.outcome, Outcome::ErrorSignature);
        assert_ne!(assessment.confidence, Confidence::Confirmed);
    }

    #[test]
    fn unstable_or_incomplete_observations_never_confirm() {
        let plain = observation(200, true);
        let unstable = evaluate(&candidate(
            plain.clone(),
            observation(200, false),
            vec![
                test_observation(ErrorClass::Mongo),
                test_observation(ErrorClass::Mongo),
            ],
        ));
        assert_eq!(unstable.outcome, Outcome::Unassessed);
        let incomplete = evaluate(&candidate(
            plain.clone(),
            plain.clone(),
            vec![test_observation(ErrorClass::Mongo), observation(200, false)],
        ));
        assert_eq!(incomplete.outcome, Outcome::Unassessed);
        let drifted = evaluate(&candidate(
            plain,
            observation(503, true),
            vec![
                test_observation(ErrorClass::Mongo),
                test_observation(ErrorClass::Mongo),
            ],
        ));
        assert_eq!(drifted.outcome, Outcome::Unstable);
        assert_ne!(drifted.confidence, Confidence::Confirmed);
    }

    #[test]
    fn status_change_blocks_confirmation() {
        let plain = observation(200, true);
        let mut errored = test_observation(ErrorClass::Mongo);
        errored.status = 500;
        let assessment = evaluate(&candidate(
            plain.clone(),
            plain,
            vec![errored.clone(), errored],
        ));
        assert_eq!(assessment.outcome, Outcome::ErrorSignature);
        assert_ne!(assessment.confidence, Confidence::Confirmed);
    }

    #[test]
    fn ledger_validation_recomputes_and_rejects_forged_confirmation() {
        let plain = observation(200, true);
        let row = Row::assess(
            "/find",
            "q",
            &candidate(
                plain.clone(),
                plain.clone(),
                vec![
                    test_observation(ErrorClass::Mongo),
                    test_observation(ErrorClass::Mongo),
                ],
            ),
        );
        assert_eq!(row.confidence, Confidence::Confirmed);
        let ledger = NoSql {
            candidates: 1,
            evaluated: 1,
            omitted: 0,
            confirmed: 1,
            rows: vec![row.clone()],
        };
        assert!(ledger.validate(|_| true).is_ok());
        assert!(ledger.validate(|_| false).is_err());

        let mut forged = ledger.clone();
        forged.rows[0].tests[1].error_class = None;
        assert!(forged.validate(|_| true).is_err());
        let mut forged = ledger.clone();
        forged.rows[0].tests[1].error_class = Some(ErrorClass::Xml);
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
            "/find",
            "q",
            &candidate(
                plain.clone(),
                plain,
                vec![
                    test_observation(ErrorClass::Mongo),
                    test_observation(ErrorClass::Mongo),
                ],
            ),
        );
        let encoded = serde_json::to_string(&row).unwrap();
        assert!(!encoded.contains("cumo-nosql"));
        assert!(!encoded.contains("[$ne]"));
        assert!(encoded.contains("mongo"));
        let restored: Row = serde_json::from_str(&encoded).unwrap();
        assert_eq!(restored.outcome, row.outcome);
    }
}
