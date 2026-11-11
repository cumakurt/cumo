// SPDX-License-Identifier: AGPL-3.0-only
//! Conservative LDAP-injection indicator for non-mutating GET query inputs.
//!
//! Two independent filter-shaped probes are compared against a matched baseline/control pair in
//! two interleaved rounds. A row is confirmed only when the same stable directory-error class
//! appears in both probes on BOTH rounds and is absent from the controls. A stable result
//! differential is recorded as an observation but never confirms, because a generic
//! input-validation page produces the same shape. This is a directory-filter indicator for a
//! query input. It never establishes
//! LDAP injection, authentication bypass, directory enumeration, data access or any other
//! vulnerability. No payload or response body is retained.

use super::{Placement, scope, verification};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Per-run candidate ceiling; the configuration ceiling is and must remain this low.
const MAX_ROWS: usize = 4;
const MAX_CANDIDATES: usize = 128;
const MAX_BODY_BYTES: usize = 1048576;
const PROBE_HEX_LEN: usize = 16;
/// Probes sent per interleaved round: filter A, filter B, baseline, control.
pub const PROBES_PER_ROUND: usize = 4;
/// Rounds required before a differential can be confirmed.
const REQUIRED_ROUNDS: usize = 2;

pub const DEFAULT_MAX_LDAP_CHECKS: usize = 2;

/// Bounded directory-error labels. Detection uses the fixed ASCII token list below and never
/// stores response text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectoryError {
    /// Java Naming/Directory LDAP exception family.
    #[serde(rename = "java_ldap")]
    JavaLdap,
    /// OpenLDAP/libldap diagnostics.
    #[serde(rename = "open_ldap")]
    OpenLdap,
    /// .NET `System.DirectoryServices` diagnostics.
    #[serde(rename = "dotnet_directory")]
    DotNetDirectory,
    /// Python `ldap`/`python-ldap` exception family.
    #[serde(rename = "python_ldap")]
    PythonLdap,
    /// Generic LDAP protocol error code text.
    #[serde(rename = "protocol_error")]
    ProtocolError,
    /// Invalid filter/DN syntax diagnostics.
    #[serde(rename = "invalid_syntax")]
    InvalidSyntax,
}

const ERROR_TOKENS: &[(DirectoryError, &[&str])] = &[
    (
        DirectoryError::JavaLdap,
        &[
            "javax.naming.directory",
            "javax.naming.NamingException",
            "LDAPException",
            "LDAPInvalidFilterException",
        ],
    ),
    (
        DirectoryError::DotNetDirectory,
        &[
            "System.DirectoryServices",
            "DirectoryServicesCOMException",
            "DirectoryOperationException",
        ],
    ),
    (
        DirectoryError::PythonLdap,
        &[
            "ldap.LDAPError",
            "ldap.FILTER_ERROR",
            "python-ldap",
            "ldap.NO_SUCH_OBJECT",
        ],
    ),
    (
        DirectoryError::OpenLdap,
        &["ldap_search", "ldap_bind", "libldap", "OpenLDAP"],
    ),
    (
        DirectoryError::ProtocolError,
        &[
            "ldap: error code",
            "Protocol error occurred",
            "LDAP protocol error",
            "sizeLimitExceeded",
            "unwilling to perform",
        ],
    ),
    (
        DirectoryError::InvalidSyntax,
        &[
            "invalid filter",
            "Invalid DN syntax",
            "invalid DN",
            "bad search filter",
        ],
    ),
];

/// One interleaved probe round in the documented send order
/// **filter A, filter B, baseline, control**.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Round {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_a: Option<Observation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_b: Option<Observation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<Observation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control: Option<Observation>,
}

impl Round {
    fn slots(&self) -> [Option<&Observation>; 4] {
        [
            self.probe_a.as_ref(),
            self.probe_b.as_ref(),
            self.baseline.as_ref(),
            self.control.as_ref(),
        ]
    }

    fn is_complete(&self) -> bool {
        self.slots()
            .iter()
            .all(|slot| slot.is_some_and(|o| o.complete))
    }
}

/// Where a probe value was echoed, and whether a directory error class was observed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_hash: Option<String>,
    pub length: usize,
    pub complete: bool,
    /// Either probe payload appeared verbatim in a complete response body. Informational on
    /// probes; a probe in baseline/control rejects confirmation.
    #[serde(default, skip_serializing_if = "is_false")]
    pub payload_present: bool,
    /// Bounded directory-error label. Never the matched text or body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_class: Option<DirectoryError>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Debug, Default)]
pub struct CandidateObservation {
    pub rounds: Vec<Round>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Assessment {
    pub outcome: Outcome,
    pub confidence: Confidence,
}

/// The stable class that confirmation is based on. Never carries response text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Signature {
    /// Both probes surfaced the same bounded directory-error class.
    DirectoryError(DirectoryError),
    /// Both probes returned one byte-identical body different from the stable controls. A
    /// generic rejection page looks identical, so this class is recorded but never confirmed.
    ResultDifferential,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The same signature reproduced on two independent rounds.
    DirectorySignature,
    /// A signature appeared on some but not every required round.
    PartialSignature,
    /// Stable observations with no directory signature in either probe.
    NoSignature,
    /// Stable controls with a response difference that does not establish a signature.
    Inconclusive,
    /// Baseline and control differed in status or body hash.
    Unstable,
    /// At least one observation is missing or incomplete.
    Unassessed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Stable directory-filter signature reproduced twice. Injection is unverified.
    Confirmed,
    /// Echo or partial evidence that establishes no vulnerability.
    Unconfirmed,
    /// The comparison itself was not stable enough to interpret.
    Inconclusive,
    /// Observations were missing, incomplete or limited.
    Unassessed,
}

/// Two distinct filter-shaped probes. Only the derived hex identifiers stay in memory; the
/// payload bytes are never serialized.
///
/// * `cumo-ldap-<hex>)(|(objectClass=*` closes an assumed value and appends an OR filter.
/// * `cumo-ldap-<hex>*)(uid=*))(|(uid=*` closes a value and appends wildcard/OR fragments.
///
/// Both are inert as query values: they write nothing, bind nothing and enumerate nothing by
/// themselves. A backend that interpolates the value into a filter may surface a bounded
/// directory-error diagnostic or a stable result difference.
pub fn payloads(nonce: &str, index: usize) -> (String, String) {
    let make = |variant: &str| {
        let digest = crate::operations::hash(format!("{nonce}|{index}|ldap|{variant}").as_bytes());
        let hex = &digest[..PROBE_HEX_LEN];
        if variant == "a" {
            format!("cumo-ldap-{hex})(|(objectClass=*")
        } else {
            format!("cumo-ldap-{hex}*)(uid=*))(|(uid=*")
        }
    };
    (make("a"), make("b"))
}

/// Build the probe path for one observed query input. The route must stay canonical and
/// query-free; the payload is encoded as a value, never as a raw URL fragment.
pub fn probe_path(route: &str, name: &str, payload: &str) -> Option<String> {
    verification::probe_path(route, name, payload)
}

/// Scan a complete body for a bounded directory-error class. The matched text is never
/// retained; absence on a complete body is the only meaningful negative.
pub fn error_class(body: &[u8]) -> Option<DirectoryError> {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RoundStatus {
    Pass(Signature),
    /// Complete and stable, but no signature class held for this round.
    Fail,
    /// Baseline and control differed.
    Unstable,
    /// Missing or incomplete observation.
    Incomplete,
}

fn complete_with_hash(observation: &Observation) -> bool {
    observation.complete && observation.body_hash.is_some()
}

fn matches(left: &Observation, right: &Observation) -> bool {
    left.status == right.status && left.body_hash == right.body_hash
}

fn round_status(round: &Round) -> RoundStatus {
    let (Some(probe_a), Some(probe_b), Some(baseline), Some(control)) = (
        round.probe_a.as_ref(),
        round.probe_b.as_ref(),
        round.baseline.as_ref(),
        round.control.as_ref(),
    ) else {
        return RoundStatus::Incomplete;
    };
    for observation in [probe_a, probe_b, baseline, control] {
        if !complete_with_hash(observation) {
            return RoundStatus::Incomplete;
        }
    }
    if !matches(baseline, control) {
        return RoundStatus::Unstable;
    }
    if baseline.payload_present || control.payload_present {
        return RoundStatus::Fail;
    }
    if baseline.error_class.is_some() || control.error_class.is_some() {
        return RoundStatus::Fail;
    }
    if probe_a.status != baseline.status || probe_b.status != baseline.status {
        return RoundStatus::Fail;
    }
    // Both probes must produce one stable response class; a differing response is never enough.
    if !matches(probe_a, probe_b) {
        return RoundStatus::Fail;
    }
    match (probe_a.error_class, probe_b.error_class) {
        (Some(left), Some(right)) if left == right => {
            RoundStatus::Pass(Signature::DirectoryError(left))
        }
        (Some(_), Some(_)) => RoundStatus::Fail,
        (None, Some(_)) | (Some(_), None) => RoundStatus::Fail,
        (None, None) => {
            if matches(probe_a, baseline) || probe_a.payload_present || probe_b.payload_present {
                RoundStatus::Fail
            } else {
                RoundStatus::Pass(Signature::ResultDifferential)
            }
        }
    }
}

/// Pure, conservative evaluation. Only the same signature reproduced on two independent rounds
/// can yield [`Confidence::Confirmed`].
///
/// Each round requires: all four observations complete with body hashes; baseline and control
/// identical in status and body hash and carrying neither payload nor directory error; both
/// probes on the baseline status and byte-identical to each other. The round then passes with a
/// signature when both probes carry the same bounded directory-error class. A shared body
/// different from the controls is recorded as a result differential but never confirms.
///
/// One round, an echoed probe without a differential, a signature already present in controls,
/// instability, truncation or encoding can never confirm.
pub fn evaluate(candidate: &CandidateObservation) -> Assessment {
    if candidate.rounds.len() < REQUIRED_ROUNDS {
        return if candidate.rounds.is_empty()
            || candidate.rounds.iter().any(|round| !round.is_complete())
        {
            assessment(Outcome::Unassessed, Confidence::Unassessed)
        } else {
            // One complete round is never enough.
            assessment(Outcome::PartialSignature, Confidence::Unconfirmed)
        };
    }
    if candidate.rounds.len() > REQUIRED_ROUNDS
        || candidate.rounds.iter().any(|round| !round.is_complete())
    {
        return assessment(Outcome::Unassessed, Confidence::Unassessed);
    }
    let statuses = candidate
        .rounds
        .iter()
        .map(round_status)
        .collect::<Vec<_>>();
    if statuses.contains(&RoundStatus::Unstable) {
        return assessment(Outcome::Unstable, Confidence::Inconclusive);
    }
    if statuses.contains(&RoundStatus::Incomplete) {
        return assessment(Outcome::Unassessed, Confidence::Unassessed);
    }
    let signatures = statuses
        .iter()
        .filter_map(|status| match status {
            RoundStatus::Pass(signature) => Some(*signature),
            _ => None,
        })
        .collect::<Vec<_>>();
    // Only a stable, signature-class-specific diagnostic can confirm. A bare result
    // differential (one shared body different from the controls) is exactly what a
    // generic input-validation or WAF rejection page produces for both probe shapes,
    // so it stays an observation and never becomes a finding.
    let confirmed_class = signatures
        .iter()
        .all(|signature| !matches!(signature, Signature::ResultDifferential));
    if signatures.len() == REQUIRED_ROUNDS && signatures[0] == signatures[1] && confirmed_class {
        return assessment(Outcome::DirectorySignature, Confidence::Confirmed);
    }
    if !signatures.is_empty() {
        return assessment(Outcome::PartialSignature, Confidence::Unconfirmed);
    }
    let partial_class = candidate.rounds.iter().any(|round| {
        round
            .slots()
            .iter()
            .flatten()
            .any(|observation| observation.error_class.is_some())
    });
    if partial_class {
        return assessment(Outcome::PartialSignature, Confidence::Unconfirmed);
    }
    if candidate.rounds.iter().any(|round| {
        round
            .slots()
            .iter()
            .flatten()
            .any(|observation| observation.payload_present)
    }) {
        return assessment(Outcome::Inconclusive, Confidence::Inconclusive);
    }
    let stable = candidate.rounds.iter().all(|round| {
        round
            .probe_a
            .as_ref()
            .zip(round.baseline.as_ref())
            .is_some_and(|(probe, baseline)| probe.body_hash == baseline.body_hash)
    });
    if stable {
        return assessment(Outcome::NoSignature, Confidence::Unconfirmed);
    }
    assessment(Outcome::Inconclusive, Confidence::Inconclusive)
}

fn assessment(outcome: Outcome, confidence: Confidence) -> Assessment {
    Assessment {
        outcome,
        confidence,
    }
}

/// Recomputable top-level signature label for a candidate, if one holds on both rounds.
fn signature_of(candidate: &CandidateObservation) -> Option<Signature> {
    if candidate.rounds.len() != REQUIRED_ROUNDS {
        return None;
    }
    let mut found = None;
    for round in &candidate.rounds {
        match round_status(round) {
            RoundStatus::Pass(signature) if found.is_none_or(|value| value == signature) => {
                found = Some(signature);
            }
            _ => return None,
        }
    }
    found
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
    pub signature: Option<Signature>,
    pub rounds: Vec<Round>,
    pub evidence_hash: String,
    /// Bounded exchange of the confirming test probe (or the last complete test).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_exchange: Option<crate::model::HttpExchange>,
}

impl Row {
    pub fn assess(path: &str, name: &str, candidate: &CandidateObservation) -> Self {
        let assessment = evaluate(candidate);
        let signature = signature_of(candidate);
        Self {
            path: path.into(),
            name: name.into(),
            placement: Placement::Query,
            outcome: assessment.outcome,
            confidence: assessment.confidence,
            signature,
            rounds: candidate.rounds.clone(),
            evidence_hash: evidence(path, name, candidate, assessment, signature),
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
        observation.error_class.map(error_class_label).unwrap_or("")
    )
}

/// Stable, non-sensitive label for evidence text, hashes and UI rows.
pub fn error_class_label(class: DirectoryError) -> &'static str {
    match class {
        DirectoryError::JavaLdap => "java_ldap",
        DirectoryError::OpenLdap => "open_ldap",
        DirectoryError::DotNetDirectory => "dotnet_directory",
        DirectoryError::PythonLdap => "python_ldap",
        DirectoryError::ProtocolError => "protocol_error",
        DirectoryError::InvalidSyntax => "invalid_syntax",
    }
}

pub fn signature_label(signature: Signature) -> &'static str {
    match signature {
        Signature::DirectoryError(class) => error_class_label(class),
        Signature::ResultDifferential => "result_differential",
    }
}

fn evidence(
    path: &str,
    name: &str,
    candidate: &CandidateObservation,
    assessment: Assessment,
    signature: Option<Signature>,
) -> String {
    let rounds = candidate
        .rounds
        .iter()
        .map(|round| {
            format!(
                "{}|{}|{}|{}",
                observation_part(&round.probe_a),
                observation_part(&round.probe_b),
                observation_part(&round.baseline),
                observation_part(&round.control)
            )
        })
        .collect::<Vec<_>>()
        .join(";");
    crate::operations::hash(
        format!(
            "{path}\0{name}\0query\0{rounds}\0{}\0{:?}\0{:?}",
            signature.map(signature_label).unwrap_or(""),
            assessment.outcome,
            assessment.confidence
        )
        .as_bytes(),
    )
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ldap {
    /// Eligible GET query insertion points observed in the retained inventory.
    pub candidates: usize,
    /// Rows with complete observations on both interleaved rounds.
    pub evaluated: usize,
    /// Eligible candidates that were not probed because of limits or cancellation.
    pub omitted: usize,
    /// Rows whose two independent rounds confirmed the same directory signature.
    pub confirmed: usize,
    pub rows: Vec<Row>,
}

impl Ldap {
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
            return Err("Invalid LDAP directory-signature envelope".into());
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
                || row.rounds.len() > REQUIRED_ROUNDS
                || row
                    .http_exchange
                    .as_ref()
                    .is_some_and(|exchange| exchange.validate().is_err())
            {
                return Err("Invalid LDAP directory-signature insertion point".into());
            }
            for round in &row.rounds {
                if round
                    .slots()
                    .iter()
                    .flatten()
                    .any(|observation| !valid_observation(observation))
                {
                    return Err("Invalid LDAP directory observation".into());
                }
            }
            let candidate = CandidateObservation {
                rounds: row.rounds.clone(),
            };
            let expected = evaluate(&candidate);
            let signature = signature_of(&candidate);
            if row.outcome != expected.outcome
                || row.confidence != expected.confidence
                || row.signature != signature
                || row.evidence_hash
                    != evidence(&row.path, &row.name, &candidate, expected, signature)
            {
                return Err("LDAP directory outcome differs from its observations".into());
            }
            if complete(&candidate) {
                evaluated += 1;
            }
            if row.confidence == Confidence::Confirmed {
                confirmed += 1;
            }
        }
        if self.evaluated != evaluated || self.confirmed != confirmed {
            return Err("LDAP directory counters differ from retained rows".into());
        }
        Ok(())
    }
}

fn complete(candidate: &CandidateObservation) -> bool {
    candidate.rounds.len() == REQUIRED_ROUNDS && candidate.rounds.iter().all(Round::is_complete)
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

    fn observation(seed: &str) -> Observation {
        Observation {
            status: 200,
            body_hash: Some(crate::operations::hash(seed.as_bytes())),
            length: seed.len(),
            complete: true,
            payload_present: false,
            error_class: None,
        }
    }

    fn errored(class: DirectoryError) -> Observation {
        Observation {
            status: 200,
            body_hash: Some(crate::operations::hash(b"directory-error")),
            length: 15,
            complete: true,
            payload_present: false,
            error_class: Some(class),
        }
    }

    fn differential_round() -> Round {
        Round {
            probe_a: Some(observation("result")),
            probe_b: Some(observation("result")),
            baseline: Some(observation("stable")),
            control: Some(observation("stable")),
        }
    }

    fn error_round(class: DirectoryError) -> Round {
        Round {
            probe_a: Some(errored(class)),
            probe_b: Some(errored(class)),
            baseline: Some(observation("stable")),
            control: Some(observation("stable")),
        }
    }

    fn candidate(rounds: Vec<Round>) -> CandidateObservation {
        CandidateObservation { rounds }
    }

    #[test]
    fn payloads_are_distinct_filter_shaped_and_inert() {
        let (first, second) = payloads("nonce", 1);
        assert_ne!(first, second);
        assert!(first.starts_with("cumo-ldap-"));
        assert!(first.contains(")(|("));
        assert!(second.contains("*)(uid=*"));
        for payload in [&first, &second] {
            for forbidden in [';', '\n', '\r', '\0'] {
                assert!(!payload.contains(forbidden));
            }
        }
        assert!(
            probe_path("/directory", "uid", &first)
                .unwrap()
                .starts_with("/directory?uid=cumo-ldap-")
        );
    }

    #[test]
    fn error_tokens_are_bounded_and_boundary_safe() {
        assert_eq!(
            error_class(b"javax.naming.directory.InvalidSearchFilterException: bad filter"),
            Some(DirectoryError::JavaLdap)
        );
        assert_eq!(
            error_class(b"LDAP: error code 87 - invalid filter"),
            Some(DirectoryError::ProtocolError)
        );
        assert_eq!(
            error_class(b"System.DirectoryServices.DirectoryServicesCOMException"),
            Some(DirectoryError::DotNetDirectory)
        );
        assert_eq!(error_class(b"notjavax.naming.directory.invalid"), None);
        assert_eq!(error_class(b"stable page"), None);
        assert_eq!(error_class(b""), None);
    }

    #[test]
    fn stable_error_signature_on_two_rounds_confirms() {
        let assessment = evaluate(&candidate(vec![
            error_round(DirectoryError::JavaLdap),
            error_round(DirectoryError::JavaLdap),
        ]));
        assert_eq!(
            assessment,
            Assessment {
                outcome: Outcome::DirectorySignature,
                confidence: Confidence::Confirmed
            }
        );
    }

    #[test]
    fn stable_result_differential_alone_never_confirms() {
        // A generic rejection page shared by both probe shapes is not directory evidence.
        let assessment = evaluate(&candidate(vec![differential_round(), differential_round()]));
        assert_eq!(assessment.outcome, Outcome::PartialSignature);
        assert_eq!(assessment.confidence, Confidence::Unconfirmed);
    }

    #[test]
    fn one_round_or_changed_class_stays_unconfirmed() {
        let one = evaluate(&candidate(vec![error_round(DirectoryError::JavaLdap)]));
        assert_eq!(one.outcome, Outcome::PartialSignature);
        assert_eq!(one.confidence, Confidence::Unconfirmed);
        let changed = evaluate(&candidate(vec![
            error_round(DirectoryError::JavaLdap),
            error_round(DirectoryError::OpenLdap),
        ]));
        assert_eq!(changed.outcome, Outcome::PartialSignature);
        assert_eq!(changed.confidence, Confidence::Unconfirmed);
    }

    #[test]
    fn probes_without_a_shared_class_or_difference_are_not_evidence() {
        let identical = Round {
            probe_a: Some(observation("stable")),
            probe_b: Some(observation("stable")),
            baseline: Some(observation("stable")),
            control: Some(observation("stable")),
        };
        let assessment = evaluate(&candidate(vec![identical.clone(), identical]));
        assert_eq!(assessment.outcome, Outcome::NoSignature);
        assert_eq!(assessment.confidence, Confidence::Unconfirmed);
        let split = Round {
            probe_a: Some(observation("one")),
            probe_b: Some(observation("two")),
            baseline: Some(observation("stable")),
            control: Some(observation("stable")),
        };
        let assessment = evaluate(&candidate(vec![split.clone(), split]));
        assert_ne!(assessment.confidence, Confidence::Confirmed);
    }

    #[test]
    fn echo_without_differential_is_inconclusive() {
        let mut echoed = differential_round();
        for slot in [&mut echoed.probe_a, &mut echoed.probe_b] {
            slot.as_mut().unwrap().payload_present = true;
        }
        let assessment = evaluate(&candidate(vec![echoed.clone(), echoed]));
        assert_eq!(assessment.outcome, Outcome::Inconclusive);
        assert_eq!(assessment.confidence, Confidence::Inconclusive);
    }

    #[test]
    fn signature_in_controls_and_unstable_or_incomplete_rounds_never_confirm() {
        let controls = Round {
            probe_a: Some(errored(DirectoryError::JavaLdap)),
            probe_b: Some(errored(DirectoryError::JavaLdap)),
            baseline: Some(errored(DirectoryError::JavaLdap)),
            control: Some(errored(DirectoryError::JavaLdap)),
        };
        assert_ne!(
            evaluate(&candidate(vec![controls.clone(), controls])).confidence,
            Confidence::Confirmed
        );
        let unstable = Round {
            probe_a: Some(errored(DirectoryError::JavaLdap)),
            probe_b: Some(errored(DirectoryError::JavaLdap)),
            baseline: Some(observation("stable")),
            control: Some(observation("other")),
        };
        assert_eq!(
            evaluate(&candidate(vec![unstable.clone(), unstable])).outcome,
            Outcome::Unstable
        );
        let mut incomplete = error_round(DirectoryError::JavaLdap);
        incomplete.control = Some(Observation {
            complete: false,
            body_hash: None,
            ..observation("stable")
        });
        assert_eq!(
            evaluate(&candidate(vec![incomplete.clone(), incomplete])).outcome,
            Outcome::Unassessed
        );
    }

    #[test]
    fn ledger_validation_recomputes_and_rejects_forged_confirmation() {
        let row = Row::assess(
            "/directory",
            "uid",
            &candidate(vec![
                error_round(DirectoryError::JavaLdap),
                error_round(DirectoryError::JavaLdap),
            ]),
        );
        assert_eq!(row.confidence, Confidence::Confirmed);
        assert_eq!(
            row.signature,
            Some(Signature::DirectoryError(DirectoryError::JavaLdap))
        );
        let ledger = Ldap {
            candidates: 1,
            evaluated: 1,
            omitted: 0,
            confirmed: 1,
            rows: vec![row],
        };
        assert!(ledger.validate(|_| true).is_ok());
        assert!(ledger.validate(|_| false).is_err());
        let mutators: [fn(&mut Row); 4] = [
            |row| row.rounds[1].probe_b.as_mut().unwrap().error_class = None,
            |row| {
                row.rounds[1].probe_b.as_mut().unwrap().error_class = Some(DirectoryError::OpenLdap)
            },
            |row| row.rounds[0].control.as_mut().unwrap().payload_present = true,
            |row| row.evidence_hash = "short".into(),
        ];
        for mutate in mutators {
            let mut forged = ledger.clone();
            mutate(&mut forged.rows[0]);
            assert!(forged.validate(|_| true).is_err());
        }
        let mut popped = ledger;
        popped.rows[0].rounds.pop();
        assert!(popped.validate(|_| true).is_err());
    }

    #[test]
    fn row_round_trips_without_payload_or_body_bytes() {
        let row = Row::assess(
            "/directory",
            "uid",
            &candidate(vec![differential_round(), differential_round()]),
        );
        let encoded = serde_json::to_string(&row).unwrap();
        assert!(!encoded.contains("cumo-ldap"));
        assert!(encoded.contains("result_differential"));
        let restored: Row = serde_json::from_str(&encoded).unwrap();
        assert_eq!(restored.outcome, row.outcome);
    }
}
