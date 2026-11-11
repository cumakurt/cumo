// SPDX-License-Identifier: AGPL-3.0-only
//! Conservative open-redirect indicator for non-mutating GET query inputs.
//!
//! Two independent probe values (an absolute URL and a scheme-relative URL on the same
//! reserved `.invalid` host) are sent as query values. A row is confirmed only when both
//! probes produce a redirect response whose `Location` host is exactly that reserved host,
//! while the matched baseline/control pair does not. No probe destination is contacted,
//! no redirect is followed and no `Location` value is retained.
//!
//! Confirmation is an open-redirect indicator for a query input. It does not establish
//! victim impact, authentication bypass, phishing success or any other exploitation.

use super::{Placement, scope, verification};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Per-run candidate ceiling; the configuration ceiling is and must remain this low.
const MAX_ROWS: usize = 4;
const MAX_CANDIDATES: usize = 128;
const MAX_BODY_BYTES: usize = 1048576;
const TOKEN_HEX_LEN: usize = 16;
const RESERVED_SUFFIX: &str = ".invalid";
const MAX_LOCATION_BYTES: usize = 2048;

pub const DEFAULT_MAX_REDIRECT_CHECKS: usize = 2;

/// Query-input names that a redirect handler commonly consumes. Matching folds ASCII case
/// and removes `_`/`-`, so `redirect_uri` and `redirect-uri` are the same name.
pub fn parameter(name: &str) -> bool {
    if name.is_empty() || name.len() > 64 || !scope::valid_name(name) {
        return false;
    }
    let folded = name
        .chars()
        .filter(|c| *c != '_' && *c != '-')
        .flat_map(char::to_lowercase)
        .collect::<String>();
    [
        "url",
        "uri",
        "link",
        "redirect",
        "redirecturi",
        "redirecturl",
        "redirectto",
        "redir",
        "next",
        "nexturl",
        "nextpage",
        "return",
        "returnurl",
        "returnto",
        "returnpath",
        "dest",
        "destination",
        "destinationurl",
        "goto",
        "continue",
        "continueurl",
        "callback",
        "callbackurl",
        "forward",
        "forwardurl",
        "out",
        "outurl",
    ]
    .contains(&folded.as_str())
}

/// Probe host token derived from the run nonce and candidate index. Only this bounded
/// hexadecimal label may appear in serialized evidence.
pub fn probe_token(nonce: &str, index: usize) -> String {
    let digest = crate::operations::hash(format!("{nonce}|{index}|redirect").as_bytes());
    digest[..TOKEN_HEX_LEN].to_owned()
}

fn probe_host(token: &str) -> String {
    format!("cumo-{token}{RESERVED_SUFFIX}")
}

/// Absolute and scheme-relative probe values that share one reserved probe host.
pub fn payloads(nonce: &str, index: usize) -> (String, String) {
    let host = probe_host(&probe_token(nonce, index));
    (format!("https://{host}/"), format!("//{host}/"))
}

/// Build the probe path for one observed query input. The route must stay canonical and
/// query-free; the payload is encoded as a value, never as a raw URL fragment.
pub fn probe_path(route: &str, name: &str, payload: &str) -> Option<String> {
    verification::probe_path(route, name, payload)
}

/// Extract the host of a bounded `Location` value. Returns `None` for relative, malformed,
/// oversized, control-bearing or non-HTTP(S) values. User info and a port are discarded
/// before the host comparison; the caller compares the exact host.
pub fn location_host(location: &str) -> Option<String> {
    if location.is_empty()
        || location.len() > MAX_LOCATION_BYTES
        || location.chars().any(char::is_control)
        || location.chars().any(char::is_whitespace)
    {
        return None;
    }
    // Schemes are case-insensitive per RFC 3986; ASCII lowercasing preserves byte offsets.
    let folded = location.to_ascii_lowercase();
    let rest = if folded.starts_with("https://") {
        &location["https://".len()..]
    } else if folded.starts_with("http://") {
        &location["http://".len()..]
    } else if folded.starts_with("//") {
        &location["//".len()..]
    } else {
        return None;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = if let Some((host, port)) = authority.rsplit_once(':') {
        if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
            host
        } else {
            authority
        }
    } else {
        authority
    }
    .to_ascii_lowercase();
    (!host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
    .then_some(host)
}

/// The bounded token when a `Location` value targets exactly the expected probe host.
pub fn location_token(location: &str, expected: &str) -> Option<String> {
    let host = location_host(location)?;
    (host == probe_host(expected)).then(|| expected.to_owned())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_hash: Option<String>,
    pub length: usize,
    pub complete: bool,
    /// Bounded probe token present only when `Location` targeted the expected probe host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_token: Option<String>,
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
    /// Both probes returned a redirect to the reserved host and the controls did not.
    RedirectedToProbe,
    /// A probe target appeared without meeting every confirmation condition.
    RedirectObserved,
    /// Stable controls; neither probe redirected to the reserved host.
    NoRedirect,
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
    /// Stable redirect-target signature for a query input. Exploitation is unverified.
    Confirmed,
    /// Partial or echo evidence that establishes no vulnerability.
    Unconfirmed,
    /// The comparison itself was not stable enough to interpret.
    Inconclusive,
    /// Observations were missing, incomplete or limited.
    Unassessed,
}

fn assessment(outcome: Outcome, confidence: Confidence) -> Assessment {
    Assessment {
        outcome,
        confidence,
    }
}

fn redirect_status(status: u16) -> bool {
    (300..=399).contains(&status)
}

fn token_well_formed(token: &str) -> bool {
    token.len() == TOKEN_HEX_LEN && token.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Pure, conservative evaluation. Only two complete probes whose `Location` host equals the
/// same reserved probe host, on a redirect status, over a stable control pair, can confirm.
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
    if candidate.tests.len() != 2 || candidate.tests.iter().any(|test| !test.complete) {
        return assessment(Outcome::Unassessed, Confidence::Unassessed);
    }
    if baseline.status != control.status || baseline.body_hash != control.body_hash {
        return assessment(Outcome::Unstable, Confidence::Inconclusive);
    }
    if baseline.redirect_token.is_some() || control.redirect_token.is_some() {
        return assessment(Outcome::Inconclusive, Confidence::Inconclusive);
    }
    let (first, second) = (&candidate.tests[0], &candidate.tests[1]);
    match (&first.redirect_token, &second.redirect_token) {
        (Some(left), Some(right))
            if left == right
                && token_well_formed(left)
                && redirect_status(first.status)
                && redirect_status(second.status) =>
        {
            assessment(Outcome::RedirectedToProbe, Confidence::Confirmed)
        }
        (Some(_), Some(_)) | (Some(_), None) | (None, Some(_)) => {
            assessment(Outcome::RedirectObserved, Confidence::Unconfirmed)
        }
        (None, None) => {
            if first.body_hash == baseline.body_hash && second.body_hash == baseline.body_hash {
                assessment(Outcome::NoRedirect, Confidence::Unconfirmed)
            } else {
                assessment(Outcome::Inconclusive, Confidence::Inconclusive)
            }
        }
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<Observation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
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
        "{}:{}:{}:{}:{}",
        observation.status,
        observation.body_hash.as_deref().unwrap_or(""),
        observation.length,
        u8::from(observation.complete),
        observation.redirect_token.as_deref().unwrap_or("")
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
pub struct Redirect {
    /// Eligible redirect-shaped GET query insertion points observed in the retained inventory.
    pub candidates: usize,
    /// Rows with complete baseline, control and both independent test observations.
    pub evaluated: usize,
    /// Eligible candidates that were not probed because of limits or cancellation.
    pub omitted: usize,
    /// Rows whose two independent probes confirmed a stable redirect-target signature.
    pub confirmed: usize,
    pub rows: Vec<Row>,
}

impl Redirect {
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
            return Err("Invalid open-redirect envelope".into());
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
                || !parameter(&row.name)
                || row.placement != Placement::Query
                || !digest(&row.evidence_hash)
                || !keys.insert((&row.path, &row.name))
                || row.tests.len() > 2
                || row
                    .http_exchange
                    .as_ref()
                    .is_some_and(|exchange| exchange.validate().is_err())
            {
                return Err("Invalid open-redirect insertion point".into());
            }
            for observation in row.baseline.iter().chain(&row.control) {
                if !valid_observation(observation) || observation.redirect_token.is_some() {
                    return Err("Invalid open-redirect control observation".into());
                }
            }
            for test in &row.tests {
                if !valid_observation(test) {
                    return Err("Invalid open-redirect test observation".into());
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
                return Err("Open-redirect outcome differs from its observations".into());
            }
            if complete(&candidate) {
                evaluated += 1;
            }
            if row.confidence == Confidence::Confirmed {
                confirmed += 1;
            }
        }
        if self.evaluated != evaluated || self.confirmed != confirmed {
            return Err("Open-redirect counters differ from retained rows".into());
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
            .redirect_token
            .as_deref()
            .is_none_or(|token| token_well_formed(token) && redirect_status(observation.status))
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
            redirect_token: None,
        }
    }

    fn redirected(token: &str) -> Observation {
        Observation {
            status: 302,
            body_hash: Some(crate::operations::hash(b"moved")),
            length: 5,
            complete: true,
            redirect_token: Some(token.into()),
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
    fn parameter_matching_folds_case_and_separators() {
        for name in [
            "url",
            "next",
            "redirect_uri",
            "returnUrl",
            "return-to",
            "goto",
        ] {
            assert!(parameter(name), "{name} must be eligible");
        }
        for name in ["q", "search", "id", "file", "lang", ""] {
            assert!(!parameter(name), "{name} must not be eligible");
        }
    }

    #[test]
    fn payloads_share_one_reserved_host_and_encode() {
        let (absolute, relative) = payloads("nonce", 1);
        let token = probe_token("nonce", 1);
        assert_eq!(absolute, format!("https://cumo-{token}.invalid/"));
        assert_eq!(relative, format!("//cumo-{token}.invalid/"));
        assert_ne!(probe_token("nonce", 1), probe_token("nonce", 2));
        let path = probe_path("/login", "next", &absolute).unwrap();
        assert!(path.starts_with("/login?next=https%3A%2F%2Fcumo-"));
        assert!(!path.contains("://"));
    }

    #[test]
    fn location_host_requires_an_absolute_http_or_scheme_relative_value() {
        assert_eq!(
            location_host("https://Cumo-abc.invalid:8443/x"),
            Some("cumo-abc.invalid".into())
        );
        assert_eq!(
            location_host("//cumo-abc.invalid/path?q=1"),
            Some("cumo-abc.invalid".into())
        );
        assert_eq!(
            location_host("HTTPS://Cumo-ABC.invalid/"),
            Some("cumo-abc.invalid".into())
        );
        assert_eq!(
            location_host("https://user@cumo-abc.invalid/"),
            Some("cumo-abc.invalid".into())
        );
        for value in [
            "/relative",
            "javascript:alert(1)",
            "https://cumo-abc.invalid /",
            "ftp://cumo-abc.invalid/",
            "",
        ] {
            assert_eq!(location_host(value), None, "{value}");
        }
    }

    #[test]
    fn location_token_requires_the_exact_expected_host() {
        let token = probe_token("nonce", 3);
        assert_eq!(
            location_token(&format!("https://cumo-{token}.invalid/"), &token),
            Some(token.clone())
        );
        assert_eq!(
            location_token(&format!("https://cumo-{token}.invalid.evil/"), &token),
            None
        );
        assert_eq!(
            location_token(
                &format!("https://cumo-{}.invalid/", probe_token("nonce", 4)),
                &token
            ),
            None
        );
    }

    #[test]
    fn both_probes_on_the_reserved_host_confirm() {
        let token = probe_token("nonce", 0);
        let result = evaluate(&candidate(vec![redirected(&token), redirected(&token)]));
        assert_eq!(
            result,
            Assessment {
                outcome: Outcome::RedirectedToProbe,
                confidence: Confidence::Confirmed
            }
        );
    }

    #[test]
    fn one_probe_different_tokens_or_non_redirect_status_stay_unconfirmed() {
        let token = probe_token("nonce", 0);
        let other = probe_token("nonce", 1);
        for tests in [
            vec![redirected(&token), plain()],
            vec![redirected(&token), redirected(&other)],
            vec![
                redirected(&token),
                Observation {
                    status: 200,
                    ..redirected(&token)
                },
            ],
        ] {
            let result = evaluate(&candidate(tests));
            assert_ne!(result.confidence, Confidence::Confirmed);
            assert_eq!(result.outcome, Outcome::RedirectObserved);
        }
    }

    #[test]
    fn controls_stability_and_completeness_are_mandatory() {
        let token = probe_token("nonce", 0);
        let unstable = evaluate(&CandidateObservation {
            baseline: Some(plain()),
            control: Some(Observation {
                status: 503,
                ..plain()
            }),
            tests: vec![redirected(&token), redirected(&token)],
        });
        assert_eq!(unstable.outcome, Outcome::Unstable);

        let incomplete = evaluate(&candidate(vec![
            redirected(&token),
            Observation {
                complete: false,
                body_hash: None,
                ..redirected(&token)
            },
        ]));
        assert_eq!(incomplete.outcome, Outcome::Unassessed);

        let control = evaluate(&CandidateObservation {
            baseline: Some(redirected(&token)),
            control: Some(redirected(&token)),
            tests: vec![redirected(&token), redirected(&token)],
        });
        assert_eq!(control.outcome, Outcome::Inconclusive);
    }

    #[test]
    fn stable_controls_without_a_probe_redirect_never_confirm() {
        let result = evaluate(&candidate(vec![plain(), plain()]));
        assert_eq!(result.outcome, Outcome::NoRedirect);
        assert_eq!(result.confidence, Confidence::Unconfirmed);
    }

    #[test]
    fn ledger_validation_recomputes_and_rejects_forged_rows() {
        let token = probe_token("nonce", 0);
        let row = Row::assess(
            "/login",
            "next",
            &candidate(vec![redirected(&token), redirected(&token)]),
        );
        assert_eq!(row.confidence, Confidence::Confirmed);
        let ledger = Redirect {
            candidates: 1,
            evaluated: 1,
            omitted: 0,
            confirmed: 1,
            rows: vec![row],
        };
        assert!(ledger.validate(|_| true).is_ok());
        assert!(ledger.validate(|_| false).is_err());
        let mut forged = ledger.clone();
        forged.rows[0].tests[1].redirect_token = Some(probe_token("nonce", 1));
        assert!(forged.validate(|_| true).is_err());
        let mut control = ledger.clone();
        control.rows[0].control = Some(redirected(&token));
        assert!(control.validate(|_| true).is_err());
    }

    #[test]
    fn row_round_trips_without_location_value() {
        let token = probe_token("nonce", 0);
        let row = Row::assess(
            "/login",
            "next",
            &candidate(vec![redirected(&token), redirected(&token)]),
        );
        let encoded = serde_json::to_string(&row).unwrap();
        assert!(!encoded.contains("https://"));
        assert!(!encoded.contains(".invalid"));
        assert!(encoded.contains(&token));
        let restored: Row = serde_json::from_str(&encoded).unwrap();
        assert_eq!(restored.outcome, row.outcome);
    }
}
