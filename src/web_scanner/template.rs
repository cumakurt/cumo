// SPDX-License-Identifier: AGPL-3.0-only
//! Conservative template/expression evaluation ledger for non-mutating GET query inputs.
//!
//! Two independent expression probes (`{{1235*'7919'}}` and `${1235*'7919'}`) are compared
//! against a matched baseline/control pair. A row is confirmed only when both probes reflect
//! the same evaluated result `9779965` as a distinct token while baseline/control contain
//! neither the raw probe nor the evaluated token. The multi-digit, non-round result keeps a
//! generic error page or status code from masquerading as an evaluation. A reflected raw
//! probe is unconfirmed.
//! This is a template-injection indicator only. It never establishes server-side template
//! injection, exploitation, code execution or any other vulnerability. No payload or
//! response body is retained.

use super::{Placement, scope, verification};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Per-run candidate ceiling; the configuration ceiling is and must remain this low.
const MAX_ROWS: usize = 4;
const MAX_CANDIDATES: usize = 128;
const MAX_BODY_BYTES: usize = 1048576;

pub const DEFAULT_MAX_TEMPLATE_CHECKS: usize = 2;

/// Evaluated result of both probes in common template/expression engines: 1235 * 7919.
/// Matched as a whole token so `19779965` or `97799650` can never fire.
const EVALUATED_RESULT: &str = "9779965";

/// Where a probe value was echoed, and whether the evaluated expression result was observed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_hash: Option<String>,
    pub length: usize,
    pub complete: bool,
    /// Either raw probe payload appeared verbatim in a complete response body. A raw echo
    /// blocks confirmation even when the evaluated token is also present.
    #[serde(default, skip_serializing_if = "is_false")]
    pub payload_present: bool,
    /// The evaluated result `49` appeared as a distinct token in a complete response body.
    #[serde(default, skip_serializing_if = "is_false")]
    pub evaluated_present: bool,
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
    /// Both probes reflected the evaluated result while controls contained neither raw
    /// nor evaluated tokens.
    EvaluatedExpression,
    /// A raw probe reflection or a partial evaluated signal without full confirmation.
    ExpressionObserved,
    /// Stable observations with neither a raw probe nor the evaluated token in tests.
    NotEvaluated,
    /// Stable controls with a response difference that does not establish evaluation.
    Inconclusive,
    /// Baseline and control differed in status or body hash.
    Unstable,
    /// At least one observation is missing or incomplete.
    Unassessed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Stable evaluated-expression reflection for a query input. Injection is unverified.
    Confirmed,
    /// Raw reflection or a partial signal that establishes no vulnerability.
    Unconfirmed,
    /// The comparison itself was not stable enough to interpret.
    Inconclusive,
    /// Observations were missing, incomplete or limited.
    Unassessed,
}

/// Two distinct expression-syntax probes. The payloads are the well-known inert arithmetic
/// expressions themselves; they are never serialized.
///
/// * `{{1235*'7919'}}` — common double-brace template syntax. Engines that coerce the
///   string `'7919'` to a number evaluate this to `9779965`.
/// * `${1235*'7919'}` — common dollar-brace expression syntax with the same result.
pub struct Payload {
    pub value: String,
    /// Decimal result this probe evaluates to when the engine coerces `'7919'`.
    pub evaluated: &'static str,
}

pub fn payloads(_nonce: &str, _index: usize) -> (Payload, Payload) {
    (
        Payload {
            value: "{{1235*'7919'}}".into(),
            evaluated: EVALUATED_RESULT,
        },
        Payload {
            value: "${1235*'7919'}".into(),
            evaluated: EVALUATED_RESULT,
        },
    )
}

/// Build the probe path for one observed query input. The route must stay canonical and
/// query-free; the payload is encoded as a value, never as a raw URL fragment.
pub fn probe_path(route: &str, name: &str, payload: &str) -> Option<String> {
    verification::probe_path(route, name, payload)
}

/// True when the probe's own evaluated result appears as a distinct alphanumeric-boundary
/// token. `149`, `490` and `49x` never match. The matched text is never retained.
pub fn evaluated_token(body: &[u8], token: &str) -> bool {
    contains_token(body, token.as_bytes())
}

fn contains_token(body: &[u8], token: &[u8]) -> bool {
    if token.is_empty() || body.len() < token.len() {
        return false;
    }
    for start in 0..=body.len() - token.len() {
        if body[start..].starts_with(token)
            && (start == 0 || !body[start - 1].is_ascii_alphanumeric())
            && (start + token.len() >= body.len()
                || !body[start + token.len()].is_ascii_alphanumeric())
        {
            return true;
        }
    }
    false
}

/// Pure, conservative evaluation. Only a stable differential evaluated-expression pair over
/// a matched baseline/control pair can yield [`Confidence::Confirmed`].
///
/// Confirmation requires every one of:
/// 1. Baseline and control complete and identical in status and body hash.
/// 2. Neither control contains a raw probe or an evaluated token.
/// 3. Both tests complete with the baseline status and one shared body hash.
/// 4. Neither test reflects a raw probe.
/// 5. Both tests reflect the evaluated token `9779965`.
///
/// A raw reflection, one of two evaluations, an evaluated token already present in
/// controls, a status change, unstable tests, encoding or truncation can never confirm.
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
    if baseline.payload_present
        || control.payload_present
        || baseline.evaluated_present
        || control.evaluated_present
    {
        return assessment(Outcome::Inconclusive, Confidence::Inconclusive);
    }
    if candidate.tests.iter().any(|test| test.payload_present) {
        // A reflected raw probe is unconfirmed even when an evaluated token is also present.
        return assessment(Outcome::ExpressionObserved, Confidence::Unconfirmed);
    }
    let evaluated = candidate
        .tests
        .iter()
        .filter(|test| test.evaluated_present)
        .count();
    if evaluated == 0 {
        let same_body = candidate.tests[0].body_hash == candidate.tests[1].body_hash;
        let matches_baseline = candidate.tests[0].body_hash == baseline.body_hash;
        if same_body && matches_baseline {
            return assessment(Outcome::NotEvaluated, Confidence::Unconfirmed);
        }
        return assessment(Outcome::Inconclusive, Confidence::Inconclusive);
    }
    if evaluated < 2 {
        return assessment(Outcome::ExpressionObserved, Confidence::Unconfirmed);
    }
    let (first, second) = (&candidate.tests[0], &candidate.tests[1]);
    let same_status = first.status == baseline.status && second.status == baseline.status;
    let same_body = first.body_hash == second.body_hash;
    if same_status && same_body {
        assessment(Outcome::EvaluatedExpression, Confidence::Confirmed)
    } else {
        assessment(Outcome::ExpressionObserved, Confidence::Unconfirmed)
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
        u8::from(observation.evaluated_present)
    )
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
pub struct Template {
    /// Eligible GET query insertion points observed in the retained inventory.
    pub candidates: usize,
    /// Rows with complete baseline, control and both independent test observations.
    pub evaluated: usize,
    /// Eligible candidates that were not probed because of limits or cancellation.
    pub omitted: usize,
    /// Rows whose two independent probes confirmed a stable evaluated-expression reflection.
    pub confirmed: usize,
    pub rows: Vec<Row>,
}

impl Template {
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
            return Err("Invalid template evaluation envelope".into());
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
                return Err("Invalid template evaluation insertion point".into());
            }
            for observation in row.baseline.iter().chain(&row.control) {
                // `evaluated_present` may appear on controls (the page already contains the
                // token); `evaluate` treats that as a non-differential. A raw probe echo in
                // a control still rejects the row.
                if !valid_observation(observation) || observation.payload_present {
                    return Err("Invalid template evaluation control observation".into());
                }
            }
            for test in &row.tests {
                if !valid_observation(test) {
                    return Err("Invalid template evaluation test observation".into());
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
                return Err("Template evaluation outcome differs from its observations".into());
            }
            if complete(&candidate) {
                evaluated += 1;
            }
            if row.confidence == Confidence::Confirmed {
                confirmed += 1;
            }
        }
        if self.evaluated != evaluated || self.confirmed != confirmed {
            return Err("Template evaluation counters differ from retained rows".into());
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
        && (!observation.evaluated_present || observation.complete)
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
            evaluated_present: false,
        }
    }

    fn test_observation(evaluated: bool, raw: bool) -> Observation {
        Observation {
            status: 200,
            body_hash: Some(crate::operations::hash(if evaluated {
                b"evaluated"
            } else {
                b"raw"
            })),
            length: 10,
            complete: true,
            payload_present: raw,
            evaluated_present: evaluated,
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
    fn payloads_are_distinct_expression_forms() {
        let (first, second) = payloads("nonce", 1);
        assert_eq!(first.value, "{{1235*'7919'}}");
        assert_eq!(first.evaluated, "9779965");
        assert_eq!(second.value, "${1235*'7919'}");
        assert_eq!(second.evaluated, "9779965");
        assert_ne!(first.value, second.value);
        let path = probe_path("/view", "name", &first.value).unwrap();
        assert!(path.starts_with("/view?name="));
        assert!(!path.contains("{{"));
    }

    #[test]
    fn evaluated_token_is_a_distinct_numeric_token() {
        assert!(evaluated_token(b"result=9779965", "9779965"));
        assert!(evaluated_token(b"(9779965)", "9779965"));
        assert!(evaluated_token(b" 9779965 ", "9779965"));
        assert!(!evaluated_token(b"19779965", "9779965"));
        assert!(!evaluated_token(b"97799650", "9779965"));
        assert!(!evaluated_token(b"9779965x", "9779965"));
        assert!(!evaluated_token(b"", "9779965"));
        assert!(!evaluated_token(b"result=49", "9779965"));
    }

    #[test]
    fn two_evaluated_probes_without_raw_reflection_confirm() {
        let plain = observation(200, true);
        let assessment = evaluate(&candidate(
            plain.clone(),
            plain,
            vec![test_observation(true, false), test_observation(true, false)],
        ));
        assert_eq!(
            assessment,
            Assessment {
                outcome: Outcome::EvaluatedExpression,
                confidence: Confidence::Confirmed
            }
        );
    }

    #[test]
    fn raw_probe_reflection_stays_unconfirmed() {
        let plain = observation(200, true);
        let raw = evaluate(&candidate(
            plain.clone(),
            plain.clone(),
            vec![test_observation(false, true), test_observation(false, true)],
        ));
        assert_eq!(raw.outcome, Outcome::ExpressionObserved);
        assert_eq!(raw.confidence, Confidence::Unconfirmed);
        let mixed = evaluate(&candidate(
            plain.clone(),
            plain,
            vec![test_observation(true, false), test_observation(true, true)],
        ));
        assert_eq!(mixed.outcome, Outcome::ExpressionObserved);
        assert_ne!(mixed.confidence, Confidence::Confirmed);
    }

    #[test]
    fn one_of_two_evaluations_stays_unconfirmed() {
        let plain = observation(200, true);
        let one = evaluate(&candidate(
            plain.clone(),
            plain,
            vec![
                test_observation(true, false),
                test_observation(false, false),
            ],
        ));
        assert_eq!(one.outcome, Outcome::ExpressionObserved);
        assert_eq!(one.confidence, Confidence::Unconfirmed);
    }

    #[test]
    fn evaluated_token_in_controls_is_not_a_differential() {
        let mut plain = observation(200, true);
        plain.evaluated_present = true;
        let assessment = evaluate(&candidate(
            plain.clone(),
            plain,
            vec![test_observation(true, false), test_observation(true, false)],
        ));
        assert_eq!(assessment.outcome, Outcome::Inconclusive);
        assert_ne!(assessment.confidence, Confidence::Confirmed);
    }

    #[test]
    fn unstable_or_incomplete_observations_never_confirm() {
        let plain = observation(200, true);
        let unstable = evaluate(&candidate(
            plain.clone(),
            observation(200, false),
            vec![test_observation(true, false), test_observation(true, false)],
        ));
        assert_eq!(unstable.outcome, Outcome::Unassessed);
        let incomplete = evaluate(&candidate(
            plain.clone(),
            plain.clone(),
            vec![test_observation(true, false), observation(200, false)],
        ));
        assert_eq!(incomplete.outcome, Outcome::Unassessed);
        let drifted = evaluate(&candidate(
            plain,
            observation(503, true),
            vec![test_observation(true, false), test_observation(true, false)],
        ));
        assert_eq!(drifted.outcome, Outcome::Unstable);
        assert_ne!(drifted.confidence, Confidence::Confirmed);
    }

    #[test]
    fn status_change_or_body_mismatch_blocks_confirmation() {
        let plain = observation(200, true);
        let mut other = test_observation(true, false);
        other.status = 500;
        let assessment = evaluate(&candidate(
            plain.clone(),
            plain,
            vec![test_observation(true, false), other],
        ));
        assert_eq!(assessment.outcome, Outcome::ExpressionObserved);
        assert_ne!(assessment.confidence, Confidence::Confirmed);
        let plain = observation(200, true);
        let mut diverged = test_observation(true, false);
        diverged.body_hash = Some(crate::operations::hash(b"other"));
        let assessment = evaluate(&candidate(
            plain.clone(),
            plain,
            vec![test_observation(true, false), diverged],
        ));
        assert_ne!(assessment.confidence, Confidence::Confirmed);
    }

    #[test]
    fn ledger_validation_recomputes_and_rejects_forged_confirmation() {
        let plain = observation(200, true);
        let row = Row::assess(
            "/view",
            "name",
            &candidate(
                plain.clone(),
                plain.clone(),
                vec![test_observation(true, false), test_observation(true, false)],
            ),
        );
        assert_eq!(row.confidence, Confidence::Confirmed);
        let ledger = Template {
            candidates: 1,
            evaluated: 1,
            omitted: 0,
            confirmed: 1,
            rows: vec![row.clone()],
        };
        assert!(ledger.validate(|_| true).is_ok());
        assert!(ledger.validate(|_| false).is_err());

        let mut forged = ledger.clone();
        forged.rows[0].tests[1].evaluated_present = false;
        assert!(forged.validate(|_| true).is_err());
        let mut forged = ledger.clone();
        forged.rows[0].tests[1].payload_present = true;
        assert!(forged.validate(|_| true).is_err());
        let mut forged = ledger.clone();
        forged.rows[0].baseline.as_mut().unwrap().payload_present = true;
        assert!(forged.validate(|_| true).is_err());
        // An evaluated token already present on a control is storable; the recomputed
        // assessment is inconclusive and the confirmed counter must not claim otherwise.
        let mut control_hit = ledger.clone();
        control_hit.rows[0]
            .baseline
            .as_mut()
            .unwrap()
            .evaluated_present = true;
        assert!(control_hit.validate(|_| true).is_err());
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
            "/view",
            "name",
            &candidate(
                plain.clone(),
                plain,
                vec![test_observation(true, false), test_observation(true, false)],
            ),
        );
        let encoded = serde_json::to_string(&row).unwrap();
        assert!(!encoded.contains("{{7"));
        assert!(!encoded.contains("${7"));
        assert!(!encoded.contains("49"));
        let restored: Row = serde_json::from_str(&encoded).unwrap();
        assert_eq!(restored.outcome, row.outcome);
    }
}
