// SPDX-License-Identifier: AGPL-3.0-only
//! Conservative CRLF/header-injection indicator for non-mutating GET query inputs.
//!
//! Two independent percent-encoded CRLF probes are compared against a matched baseline/control
//! pair. A row is confirmed only when both probes cause one bounded injected response header
//! whose name is absent from the controls, on the baseline status, with every observation
//! complete and stable. This is a header-injection indicator for a query input. It never
//! establishes response splitting, cache poisoning, exploitation or any other vulnerability.
//! No payload, response body or header value is retained.

use super::{Placement, scope, verification};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Per-run candidate ceiling; the configuration ceiling is and must remain this low.
const MAX_ROWS: usize = 4;
const MAX_CANDIDATES: usize = 128;
const MAX_BODY_BYTES: usize = 1048576;
const PROBE_HEX_LEN: usize = 16;
/// The only response header name whose appearance is treated as a header-injection signature.
pub const INJECTED_HEADER: &str = "cumo-injected";
/// Bounded value prefix emitted by the probe and required in the injected header value.
const INJECTED_VALUE_PREFIX: &str = "cumo-crlf-";
const MAX_HEADER_VALUE: usize = 128;

pub const DEFAULT_MAX_CRLF_CHECKS: usize = 2;

/// Bounded header-injection signature labels. Detection never stores the header value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeaderSignature {
    /// The response carried the fixed injected header name with a bounded probe value.
    InjectedHeader,
}

/// Where a probe value was echoed, and whether an injected response header was observed.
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
    /// Bounded injected-header label. Never the header value or the body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<HeaderSignature>,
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
    /// Both probes injected the same bounded response header, absent from controls.
    InjectedHeader,
    /// An injected header appeared without meeting every confirmation condition.
    HeaderObserved,
    /// Stable observations with no injected header in either test.
    NoInjectedHeader,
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
    /// Stable injected-header signature for a query input. Exploitation is unverified.
    Confirmed,
    /// Echo or partial evidence that establishes no vulnerability.
    Unconfirmed,
    /// The comparison itself was not stable enough to interpret.
    Inconclusive,
    /// Observations were missing, incomplete or limited.
    Unassessed,
}

/// Two independent CRLF probes. Only the derived hex identifiers stay in memory; the payload
/// bytes (including the raw CR/LF pair) are never serialized.
///
/// Each probe is a distinctive hex token followed by a raw CRLF and one fixed injected header
/// line. The query encoder percent-encodes the CR/LF pair, so the wire value is inert unless a
/// backend decodes it and copies the value into a response header. The injected header value
/// carries only the probe's own hex token; no cookie, credential or other header is read or
/// written.
pub fn payloads(nonce: &str, index: usize) -> (String, String) {
    let make = |variant: &str| {
        let digest = crate::operations::hash(format!("{nonce}|{index}|crlf|{variant}").as_bytes());
        let hex = &digest[..PROBE_HEX_LEN];
        format!("cumo-crlf-{hex}\r\nCumo-Injected: {INJECTED_VALUE_PREFIX}{hex}")
    };
    (make("a"), make("b"))
}

/// Build the probe path for one observed query input. The route must stay canonical and
/// query-free; the payload is encoded as a value, never as a raw URL fragment.
pub fn probe_path(route: &str, name: &str, payload: &str) -> Option<String> {
    verification::probe_path(route, name, payload)
}

/// Scan complete response headers for the fixed injected header with a bounded probe value.
///
/// Returns [`HeaderSignature::InjectedHeader`] only for the exact fixed header name and a
/// value derived from this family's probe prefix. Incomplete or ambiguous observations must not
/// call this in place of the engine's completeness gate.
pub fn header_signature(headers: &BTreeMap<String, String>) -> Option<HeaderSignature> {
    let value = headers.get(INJECTED_HEADER)?;
    let value = value.trim();
    (value.len() <= MAX_HEADER_VALUE
        && value.starts_with(INJECTED_VALUE_PREFIX)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !value.contains(' '))
    .then_some(HeaderSignature::InjectedHeader)
}

/// Pure, conservative evaluation. Only a stable differential injected-header pair over a
/// matched baseline/control pair can yield [`Confidence::Confirmed`].
///
/// Confirmation requires every one of:
/// 1. Baseline and control complete and identical in status and body hash.
/// 2. Neither control contains a probe payload or an injected header.
/// 3. Both tests complete with the baseline status.
/// 4. Both tests carry the same bounded injected-header signature.
///
/// Echo alone, one of two injections, an injected header already present in controls, a status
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
    if baseline.signature.is_some() || control.signature.is_some() {
        return if candidate.tests.iter().any(|test| test.signature.is_some()) {
            assessment(Outcome::HeaderObserved, Confidence::Unconfirmed)
        } else {
            assessment(Outcome::Inconclusive, Confidence::Inconclusive)
        };
    }
    let (first, second) = (&candidate.tests[0], &candidate.tests[1]);
    let same_status = first.status == baseline.status && second.status == baseline.status;
    match (first.signature, second.signature) {
        (Some(left), Some(right)) if left == right && same_status => {
            assessment(Outcome::InjectedHeader, Confidence::Confirmed)
        }
        (Some(_), Some(_)) | (Some(_), None) | (None, Some(_)) => {
            assessment(Outcome::HeaderObserved, Confidence::Unconfirmed)
        }
        (None, None) => {
            if first.body_hash == baseline.body_hash && second.body_hash == baseline.body_hash {
                assessment(Outcome::NoInjectedHeader, Confidence::Unconfirmed)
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
    pub name: String,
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
pub fn signature_label(signature: HeaderSignature) -> &'static str {
    match signature {
        HeaderSignature::InjectedHeader => "injected_header",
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
pub struct Crlf {
    /// Eligible GET query insertion points observed in the retained inventory.
    pub candidates: usize,
    /// Rows with complete baseline, control and both independent test observations.
    pub evaluated: usize,
    /// Eligible candidates that were not probed because of limits or cancellation.
    pub omitted: usize,
    /// Rows whose two independent probes confirmed a stable injected-header signature.
    pub confirmed: usize,
    pub rows: Vec<Row>,
}

impl Crlf {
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
            return Err("Invalid CRLF header-injection envelope".into());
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
                || row
                    .http_exchange
                    .as_ref()
                    .is_some_and(|exchange| exchange.validate().is_err())
            {
                return Err("Invalid CRLF header-injection insertion point".into());
            }
            for observation in row.baseline.iter().chain(&row.control) {
                if !valid_observation(observation) || observation.payload_present {
                    return Err("Invalid CRLF control observation".into());
                }
            }
            for test in &row.tests {
                if !valid_observation(test) {
                    return Err("Invalid CRLF test observation".into());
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
                return Err("CRLF outcome differs from its observations".into());
            }
            if complete(&candidate) {
                evaluated += 1;
            }
            if row.confidence == Confidence::Confirmed {
                confirmed += 1;
            }
        }
        if self.evaluated != evaluated || self.confirmed != confirmed {
            return Err("CRLF counters differ from retained rows".into());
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

    fn injected(body: &[u8]) -> Observation {
        Observation {
            status: 200,
            body_hash: Some(crate::operations::hash(body)),
            length: body.len(),
            complete: true,
            payload_present: false,
            signature: Some(HeaderSignature::InjectedHeader),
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
    fn payloads_are_distinct_encoded_crlf_and_hex_derived() {
        let (first, second) = payloads("nonce", 1);
        assert_ne!(first, second);
        assert!(first.starts_with("cumo-crlf-"));
        assert!(first.contains("\r\nCumo-Injected: cumo-crlf-"));
        assert!(second.contains("\r\nCumo-Injected: cumo-crlf-"));
        let path = probe_path("/redirect", "next", &first).unwrap();
        assert!(path.starts_with("/redirect?next=cumo-crlf-"));
        assert!(path.contains("%0D%0A"));
        assert!(!path.contains('\r'));
        assert!(!path.contains('\n'));
        assert!(!first.contains("Cookie"));
        assert!(!first.contains("Set-Cookie"));
    }

    #[test]
    fn header_signature_requires_the_fixed_name_and_a_bounded_value() {
        let mut headers = BTreeMap::new();
        headers.insert(
            INJECTED_HEADER.into(),
            format!("{INJECTED_VALUE_PREFIX}0123456789abcdef"),
        );
        assert_eq!(
            header_signature(&headers),
            Some(HeaderSignature::InjectedHeader)
        );
        let mut other = BTreeMap::new();
        other.insert(
            "x-echo".into(),
            format!("{INJECTED_VALUE_PREFIX}0123456789abcdef"),
        );
        assert_eq!(header_signature(&other), None);
        let mut unbounded = BTreeMap::new();
        unbounded.insert(INJECTED_HEADER.into(), "stable value".into());
        assert_eq!(header_signature(&unbounded), None);
        let mut controls = BTreeMap::new();
        controls.insert(
            INJECTED_HEADER.into(),
            format!("{INJECTED_VALUE_PREFIX}bad value"),
        );
        assert_eq!(header_signature(&controls), None);
    }

    #[test]
    fn matching_injected_header_on_both_probes_confirms() {
        let assessment = evaluate(&candidate(vec![injected(b"a"), injected(b"b")]));
        assert_eq!(
            assessment,
            Assessment {
                outcome: Outcome::InjectedHeader,
                confidence: Confidence::Confirmed
            }
        );
    }

    #[test]
    fn one_of_two_or_control_signature_stays_unconfirmed() {
        let one = evaluate(&candidate(vec![injected(b"a"), plain()]));
        assert_eq!(one.outcome, Outcome::HeaderObserved);
        assert_eq!(one.confidence, Confidence::Unconfirmed);
        let already = evaluate(&CandidateObservation {
            baseline: Some(injected(b"a")),
            control: Some(injected(b"a")),
            tests: vec![injected(b"a"), injected(b"a")],
        });
        assert_eq!(already.outcome, Outcome::HeaderObserved);
        assert_ne!(already.confidence, Confidence::Confirmed);
    }

    #[test]
    fn echo_and_no_header_cases_never_confirm() {
        let mut echoed = plain();
        echoed.payload_present = true;
        echoed.body_hash = Some(crate::operations::hash(b"echo"));
        let echo = evaluate(&candidate(vec![echoed.clone(), echoed]));
        assert_eq!(echo.outcome, Outcome::Inconclusive);
        let none = evaluate(&candidate(vec![plain(), plain()]));
        assert_eq!(none.outcome, Outcome::NoInjectedHeader);
        assert_eq!(none.confidence, Confidence::Unconfirmed);
    }

    #[test]
    fn unstable_incomplete_or_status_changed_observations_never_confirm() {
        let unstable = evaluate(&CandidateObservation {
            baseline: Some(plain()),
            control: Some(Observation {
                status: 503,
                ..plain()
            }),
            tests: vec![injected(b"a"), injected(b"b")],
        });
        assert_eq!(unstable.outcome, Outcome::Unstable);
        let incomplete = evaluate(&candidate(vec![
            injected(b"a"),
            Observation {
                complete: false,
                body_hash: None,
                ..injected(b"b")
            },
        ]));
        assert_eq!(incomplete.outcome, Outcome::Unassessed);
        let changed = evaluate(&candidate(vec![
            Observation {
                status: 500,
                ..injected(b"a")
            },
            Observation {
                status: 500,
                ..injected(b"b")
            },
        ]));
        assert_eq!(changed.outcome, Outcome::HeaderObserved);
        assert_ne!(changed.confidence, Confidence::Confirmed);
    }

    #[test]
    fn ledger_validation_recomputes_and_rejects_forged_confirmation() {
        let row = Row::assess(
            "/redirect",
            "next",
            &candidate(vec![injected(b"a"), injected(b"b")]),
        );
        assert_eq!(row.confidence, Confidence::Confirmed);
        let ledger = Crlf {
            candidates: 1,
            evaluated: 1,
            omitted: 0,
            confirmed: 1,
            rows: vec![row],
        };
        assert!(ledger.validate(|_| true).is_ok());
        assert!(ledger.validate(|_| false).is_err());
        let mutators: [fn(&mut Row); 3] = [
            |row| row.tests[1].signature = None,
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
    fn row_round_trips_without_payload_or_header_value() {
        let row = Row::assess(
            "/redirect",
            "next",
            &candidate(vec![injected(b"a"), injected(b"b")]),
        );
        let encoded = serde_json::to_string(&row).unwrap();
        assert!(!encoded.contains("cumo-crlf"));
        assert!(!encoded.contains("Cumo-Injected"));
        assert!(encoded.contains("injected_header"));
        let restored: Row = serde_json::from_str(&encoded).unwrap();
        assert_eq!(restored.outcome, row.outcome);
    }
}
