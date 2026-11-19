// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded baseline/control/test ledger for non-mutating GET query inputs.
//!
//! This module never sends a request and never derives a vulnerability. The engine feeds
//! complete response observations into [`evaluate`]; reflection and response variation are
//! reported as unconfirmed or inconclusive. A confirmed state deliberately has no producer
//! in this increment, and report validation rejects it.
use super::{Placement, scope};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Per-run candidate ceiling; the configuration ceiling is and must remain this low.
const MAX_ROWS: usize = 8;
const MAX_CANDIDATES: usize = 128;
const MAX_BODY_BYTES: usize = 1048576;

pub const DEFAULT_MAX_REFLECTION_CHECKS: usize = 2;

/// Percent-encode one query value with a deliberately narrow safe set. Reserved delimiters,
/// spaces, control bytes and non-ASCII UTF-8 bytes are encoded as uppercase `%XX`.
pub fn encode_query_value(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(byte) {
            encoded.push(char::from(*byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

/// Fixed placeholder that replaces a probe value inside a hashed response body.
const PROBE_PLACEHOLDER: &[u8] = b"<<cumo-probe>>";

/// Marker-neutral digest of one baseline or control response body.
///
/// Servers commonly echo the submitted value: search pages repeat the term, JSON
/// APIs include the argument in a `query` field and database error messages quote
/// the statement that contained it. The baseline and control markers are different
/// strings, so hashing the raw body makes those two observations differ even when
/// nothing else did. Every comparison on such an input is then reported as
/// `unstable`, which hides a real differential such as a database error signature
/// or a reflected markup context.
///
/// Replacing this request's own probe value with one fixed placeholder keeps the
/// digest independent of which marker was sent while preserving every other byte,
/// including the surrounding quoting and the position of the echoed value. Only
/// baseline and control bodies are hashed this way; test bodies keep their raw
/// digest because their payload establishes the difference being measured.
pub fn canonical_body_hash(body: &[u8], value: &str) -> String {
    let needle = value.as_bytes();
    if needle.is_empty() || body.len() < needle.len() {
        return crate::operations::hash(body);
    }
    let mut canonical = Vec::with_capacity(body.len());
    let mut start = 0;
    while start + needle.len() <= body.len() {
        match body[start..]
            .windows(needle.len())
            .position(|window| window == needle)
        {
            Some(offset) => {
                canonical.extend_from_slice(&body[start..start + offset]);
                canonical.extend_from_slice(PROBE_PLACEHOLDER);
                start += offset + needle.len();
            }
            None => break,
        }
    }
    canonical.extend_from_slice(&body[start..]);
    crate::operations::hash(&canonical)
}

/// Three distinct benign markers. Prefixes are stable so fixtures can exercise one class;
/// values are derived from a per-run nonce and stay only in memory.
pub fn markers(nonce: &str, index: usize) -> (String, String, String) {
    let make = |kind: &str| {
        let digest = crate::operations::hash(format!("{nonce}|{index}|{kind}").as_bytes());
        format!("cumo-{kind}-{}", &digest[..16])
    };
    (make("b"), make("c"), make("t"))
}

/// Build the probe path for one observed query input. The route must stay canonical and
/// query-free; the marker is encoded as a value, never as a raw URL fragment.
pub fn probe_path(route: &str, name: &str, marker: &str) -> Option<String> {
    if route.len() > 900
        || !route.starts_with('/')
        || route.starts_with("//")
        || route.contains(['?', '#', '\\'])
        || route.to_ascii_lowercase().contains("%2f")
        || route.to_ascii_lowercase().contains("%5c")
        || scope::normalize_for_coverage(route, true).as_deref() != Some(route)
        || !scope::valid_name(name)
    {
        return None;
    }
    let path = format!("{route}?{name}={}", encode_query_value(marker));
    (path.len() <= 1024).then_some(path)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The test marker appeared in a stable baseline/control pair. Not a vulnerability.
    Reflected,
    /// Stable baseline/control/test with no test marker.
    NotReflected,
    /// Stable controls but a different response without the marker.
    Inconclusive,
    /// Baseline and control differed in status or hash; no comparison is valid.
    Unstable,
    /// At least one observation is missing or incomplete.
    Unassessed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Reserved for a future verified check. Never produced by this increment.
    Confirmed,
    /// Observed evidence exists but establishes no vulnerability.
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
}

#[derive(Clone, Debug, Default)]
pub struct CandidateObservation {
    pub baseline: Option<Observation>,
    pub control: Option<Observation>,
    pub test: Option<Observation>,
    /// Whether the test marker byte sequence was found in a complete test body.
    pub test_marker_present: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Assessment {
    pub outcome: Outcome,
    pub confidence: Confidence,
}

/// Pure, conservative evaluation. There is intentionally no path that yields
/// [`Confidence::Confirmed`].
pub fn evaluate(candidate: &CandidateObservation) -> Assessment {
    let (Some(baseline), Some(control), Some(test)) =
        (&candidate.baseline, &candidate.control, &candidate.test)
    else {
        return assessment(Outcome::Unassessed, Confidence::Unassessed);
    };
    if !baseline.complete
        || !control.complete
        || !test.complete
        || baseline.body_hash.is_none()
        || control.body_hash.is_none()
        || test.body_hash.is_none()
    {
        return assessment(Outcome::Unassessed, Confidence::Unassessed);
    }
    if baseline.status != control.status || baseline.body_hash != control.body_hash {
        return assessment(Outcome::Unstable, Confidence::Inconclusive);
    }
    if test.status == baseline.status && test.body_hash == baseline.body_hash {
        return assessment(Outcome::NotReflected, Confidence::Unconfirmed);
    }
    if candidate.test_marker_present {
        return assessment(Outcome::Reflected, Confidence::Unconfirmed);
    }
    assessment(Outcome::Inconclusive, Confidence::Inconclusive)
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
    pub test: Option<Observation>,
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
            test: candidate.test.clone(),
            evidence_hash: evidence(path, name, candidate),
        }
    }

    /// Re-evaluate an existing insertion point against fresh observations. This is a pure
    /// function: changed evidence can move a row between unconfirmed/inconclusive/unassessed
    /// but can never manufacture [`Confidence::Confirmed`].
    #[allow(dead_code)] // Rerun API consumed by tests and later verification increments.
    pub fn reassess(&self, candidate: &CandidateObservation) -> Self {
        Self::assess(&self.path, &self.name, candidate)
    }
}

fn evidence(path: &str, name: &str, candidate: &CandidateObservation) -> String {
    let part = |observation: &Option<Observation>| match observation {
        Some(observation) => format!(
            "{}:{}:{}:{}",
            observation.status,
            observation.body_hash.as_deref().unwrap_or(""),
            observation.length,
            u8::from(observation.complete)
        ),
        None => "-".into(),
    };
    crate::operations::hash(
        format!(
            "{path}\0{name}\0query\0{}\0{}\0{}\0{}",
            part(&candidate.baseline),
            part(&candidate.control),
            part(&candidate.test),
            u8::from(candidate.test_marker_present)
        )
        .as_bytes(),
    )
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verification {
    /// Eligible insertion points observed in the retained inventory.
    pub candidates: usize,
    /// Rows with complete baseline, control and test observations.
    pub evaluated: usize,
    /// Eligible candidates that were not probed because of limits or cancellation.
    pub omitted: usize,
    pub rows: Vec<Row>,
}

impl Verification {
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
        {
            return Err("Invalid query verification envelope".into());
        }
        let mut keys = BTreeSet::new();
        let mut evaluated = 0;
        for row in &self.rows {
            if !in_scope(&row.path)
                || row.path.contains('?')
                || scope::normalize_for_coverage(&row.path, full_site).as_deref()
                    != Some(row.path.as_str())
                || !scope::valid_name(&row.name)
                || row.placement != Placement::Query
                || !digest(&row.evidence_hash)
                || !keys.insert((&row.path, &row.name))
            {
                return Err("Invalid query verification insertion point".into());
            }
            for observation in [&row.baseline, &row.control, &row.test] {
                if let Some(observation) = observation
                    && (!(200..=599).contains(&observation.status)
                        || observation.length > MAX_BODY_BYTES
                        || observation.complete != observation.body_hash.is_some()
                        || observation
                            .body_hash
                            .as_ref()
                            .is_some_and(|hash| !digest(hash)))
                {
                    return Err("Invalid query verification observation".into());
                }
            }
            let expected = match row.outcome {
                Outcome::Reflected | Outcome::NotReflected => Confidence::Unconfirmed,
                Outcome::Inconclusive | Outcome::Unstable => Confidence::Inconclusive,
                Outcome::Unassessed => Confidence::Unassessed,
            };
            if row.confidence != expected || row.confidence == Confidence::Confirmed {
                return Err("Invalid query verification confidence state".into());
            }
            let triple = row
                .baseline
                .as_ref()
                .zip(row.control.as_ref())
                .zip(row.test.as_ref());
            let complete = triple.is_some_and(|((baseline, control), test)| {
                baseline.complete && control.complete && test.complete
            });
            let stable = triple.is_some_and(|((baseline, control), _)| {
                baseline.status == control.status && baseline.body_hash == control.body_hash
            });
            let test_matches = triple.is_some_and(|((baseline, _), test)| {
                baseline.status == test.status && baseline.body_hash == test.body_hash
            });
            let outcome_valid = match row.outcome {
                Outcome::Unassessed => !complete,
                Outcome::Unstable => complete && !stable,
                Outcome::Reflected => complete && stable && !test_matches,
                Outcome::NotReflected => complete && stable && test_matches,
                Outcome::Inconclusive => complete && stable && !test_matches,
            };
            if !outcome_valid {
                return Err("Query verification outcome differs from its observations".into());
            }
            if complete {
                evaluated += 1;
            }
        }
        if self.evaluated != evaluated {
            return Err("Query verification counters differ from retained rows".into());
        }
        Ok(())
    }
}

fn digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation(status: u16, marker: Option<&str>, complete: bool) -> Observation {
        Observation {
            status,
            body_hash: complete
                .then(|| crate::operations::hash(marker.unwrap_or("stable").as_bytes())),
            length: 6,
            complete,
        }
    }

    fn candidate(
        baseline: Observation,
        control: Observation,
        test: Observation,
        marker: bool,
    ) -> CandidateObservation {
        CandidateObservation {
            baseline: Some(baseline),
            control: Some(control),
            test: Some(test),
            test_marker_present: marker,
        }
    }

    #[test]
    fn encoder_covers_reserved_unicode_and_control_bytes() {
        assert_eq!(encode_query_value("abc-._~09"), "abc-._~09");
        assert_eq!(
            encode_query_value("a b&c=d#e?f/g+h%i"),
            "a%20b%26c%3Dd%23e%3Ff%2Fg%2Bh%25i"
        );
        assert_eq!(encode_query_value("\u{00e7}\u{011f}"), "%C3%A7%C4%9F");
        assert_eq!(encode_query_value("\0\r\n\t"), "%00%0D%0A%09");
        assert_eq!(encode_query_value("\u{1f600}"), "%F0%9F%98%80");
    }

    #[test]
    fn probe_paths_are_canonical_and_distinct_per_marker() {
        let (baseline, control, test) = markers("nonce", 3);
        assert_ne!(baseline, control);
        assert_ne!(control, test);
        let first = probe_path("/app/search", "q", &baseline).unwrap();
        let second = probe_path("/app/search", "q", &test).unwrap();
        assert!(first.starts_with("/app/search?q=cumo-b-"));
        assert!(second.starts_with("/app/search?q=cumo-t-"));
        assert_eq!(first.len() - "/app/search?q=".len(), baseline.len());
        for route in ["app/search", "//host/x", "/x?y=1", "/x#y", "/x%2f", ""] {
            assert!(probe_path(route, "q", &test).is_none(), "{route}");
        }
        assert!(probe_path("/app/search", "bad name", &test).is_none());
        assert!(probe_path("/urun/%C3%A7elik", "q", &test).is_some());
        assert!(probe_path("/x%2F", "q", &test).is_none());
    }

    #[test]
    fn stable_identical_observations_are_not_reflections() {
        let stable = observation(200, None, true);
        let assessment = evaluate(&candidate(stable.clone(), stable.clone(), stable, false));
        assert_eq!(
            assessment,
            Assessment {
                outcome: Outcome::NotReflected,
                confidence: Confidence::Unconfirmed
            }
        );
    }

    #[test]
    fn reflection_alone_is_unconfirmed() {
        let stable = observation(200, None, true);
        let reflected = observation(200, Some("cumo-t-value"), true);
        let assessment = evaluate(&candidate(stable.clone(), stable, reflected, true));
        assert_eq!(assessment.outcome, Outcome::Reflected);
        assert_eq!(assessment.confidence, Confidence::Unconfirmed);
    }

    #[test]
    fn unstable_baseline_or_control_is_inconclusive() {
        let assessment = evaluate(&candidate(
            observation(200, None, true),
            observation(200, Some("different"), true),
            observation(200, Some("cumo-t-value"), true),
            true,
        ));
        assert_eq!(assessment.outcome, Outcome::Unstable);
        assert_eq!(assessment.confidence, Confidence::Inconclusive);
        let status = evaluate(&candidate(
            observation(200, None, true),
            observation(503, None, true),
            observation(200, None, true),
            false,
        ));
        assert_eq!(status.outcome, Outcome::Unstable);
    }

    #[test]
    fn missing_or_incomplete_observations_are_unassessed() {
        let stable = observation(200, None, true);
        let mut case = candidate(stable.clone(), stable.clone(), stable, false);
        case.control = None;
        assert_eq!(evaluate(&case).outcome, Outcome::Unassessed);
        let assessment = evaluate(&candidate(
            observation(200, None, false),
            observation(200, None, true),
            observation(200, None, true),
            false,
        ));
        assert_eq!(assessment.outcome, Outcome::Unassessed);
    }

    #[test]
    fn changed_response_without_marker_is_inconclusive() {
        let assessment = evaluate(&candidate(
            observation(200, None, true),
            observation(200, None, true),
            observation(200, Some("changed"), true),
            false,
        ));
        assert_eq!(assessment.outcome, Outcome::Inconclusive);
        assert_eq!(assessment.confidence, Confidence::Inconclusive);
    }

    #[test]
    fn confirmed_state_is_unreachable_and_rejected() {
        let values = [None, Some(200), Some(500)];
        let marker_values = [false, true];
        for status in values {
            for marker in marker_values {
                let observation = || Observation {
                    status: status.unwrap_or(200),
                    body_hash: Some(crate::operations::hash(b"body")),
                    length: 4,
                    complete: true,
                };
                let candidate = CandidateObservation {
                    baseline: status.map(|_| observation()),
                    control: status.map(|_| observation()),
                    test: status.map(|_| observation()),
                    test_marker_present: marker,
                };
                assert_ne!(evaluate(&candidate).confidence, Confidence::Confirmed);
                let row = Row::assess("/a", "q", &candidate);
                let verification = Verification {
                    candidates: 1,
                    evaluated: usize::from(row.outcome != Outcome::Unassessed),
                    omitted: 0,
                    rows: vec![row],
                };
                assert!(verification.validate(|_| true).is_ok());
                let mut tampered = verification;
                tampered.rows[0].confidence = Confidence::Confirmed;
                assert!(tampered.validate(|_| true).is_err());
            }
        }
    }

    #[test]
    fn reevaluation_uses_fresh_observations_without_fabricating_confirmation() {
        let stable = observation(200, None, true);
        let row = Row::assess(
            "/app/search",
            "q",
            &candidate(stable.clone(), stable.clone(), stable.clone(), false),
        );
        assert_eq!(row.outcome, Outcome::NotReflected);
        let again = row.reassess(&candidate(
            stable.clone(),
            stable.clone(),
            stable.clone(),
            false,
        ));
        assert_eq!(again.outcome, Outcome::NotReflected);
        assert_eq!(again.confidence, row.confidence);
        assert_eq!(again.evidence_hash, row.evidence_hash);
        let changed = row.reassess(&candidate(
            observation(200, None, true),
            observation(200, Some("control"), true),
            observation(200, Some("test"), true),
            true,
        ));
        assert_eq!(changed.outcome, Outcome::Unstable);
        assert_eq!(changed.confidence, Confidence::Inconclusive);
        assert_ne!(changed.evidence_hash, row.evidence_hash);
        assert_ne!(changed.confidence, Confidence::Confirmed);
    }

    #[test]
    fn echoed_probe_values_do_not_make_controls_unstable() {
        // A search page or JSON API that echoes the submitted value returns a
        // different body for every marker. The digest must ignore which marker
        // was sent, otherwise the matched control pair never compares equal.
        let baseline = br#"{"query":"SELECT id FROM products WHERE id = cumo-b-4f2a9c","rows":[]}"#;
        let control = br#"{"query":"SELECT id FROM products WHERE id = cumo-c-91be07","rows":[]}"#;
        assert_eq!(
            canonical_body_hash(baseline, "cumo-b-4f2a9c"),
            canonical_body_hash(control, "cumo-c-91be07")
        );
        // Everything else still differentiates the pair.
        let changed = br#"{"query":"SELECT id FROM products WHERE id = cumo-c-91be07","rows":[],"error":"x"}"#;
        assert_ne!(
            canonical_body_hash(baseline, "cumo-b-4f2a9c"),
            canonical_body_hash(changed, "cumo-c-91be07")
        );
        // An absent value and an empty value fall back to the plain digest.
        assert_eq!(
            canonical_body_hash(b"plain body", "cumo-b-4f2a9c"),
            crate::operations::hash(b"plain body")
        );
        assert_eq!(
            canonical_body_hash(b"plain body", ""),
            crate::operations::hash(b"plain body")
        );
        // Every occurrence is normalised, not only the first one.
        assert_eq!(
            canonical_body_hash(b"a cumo-b-1 x cumo-b-1 z", "cumo-b-1"),
            canonical_body_hash(b"a cumo-c-2 x cumo-c-2 z", "cumo-c-2")
        );
    }

    #[test]
    fn ledger_validation_bounds_rows_names_hashes_and_counts() {
        let stable = observation(200, None, true);
        let row = Row::assess(
            "/app/search",
            "q",
            &candidate(stable.clone(), stable.clone(), stable, false),
        );
        let mut ledger = Verification {
            candidates: 1,
            evaluated: 1,
            omitted: 0,
            rows: vec![row],
        };
        assert!(ledger.validate(|_| true).is_ok());
        assert!(ledger.validate(|_| false).is_err());
        ledger.omitted = 1;
        assert!(ledger.validate(|_| true).is_err());
        ledger.omitted = 0;
        ledger.evaluated = 0;
        assert!(ledger.validate(|_| true).is_err());
        ledger.evaluated = 1;
        ledger.rows[0].evidence_hash = "short".into();
        assert!(ledger.validate(|_| true).is_err());
    }
}
