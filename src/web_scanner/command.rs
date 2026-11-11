// SPDX-License-Identifier: AGPL-3.0-only
//! Conservative command-engine output-signature ledger for non-mutating GET query inputs.
//!
//! Two bounded, syntactically inert shell-metacharacter probes are compared against a matched
//! baseline/control pair. A row is confirmed only when both independent probes yield the same
//! stable command-engine output signature, that signature is absent from baseline/control, the
//! bodies are byte-identical and every observation is complete. This is a command-engine output
//! indicator for a query input. It never establishes command injection, execution, exploitation
//! or any other vulnerability. No payload, response body or matched text is retained.

use super::{Placement, scope, verification};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Per-run candidate ceiling; the configuration ceiling is and must remain this low.
const MAX_ROWS: usize = 4;
const MAX_CANDIDATES: usize = 128;
const MAX_BODY_BYTES: usize = 1048576;
const PROBE_HEX_LEN: usize = 16;

pub const DEFAULT_MAX_COMMAND_CHECKS: usize = 2;

/// Bounded command-engine output-class labels. Detection uses the fixed ASCII token list
/// below and never stores response text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShellClass {
    /// POSIX shell parse failure (dash/bash/sh) on the interpolated value.
    #[serde(rename = "shell_syntax")]
    ShellSyntax,
    /// A shell reported that the interpolated word names no command.
    #[serde(rename = "shell_not_found")]
    ShellNotFound,
    /// Windows `cmd.exe` "not recognized" diagnostic.
    #[serde(rename = "windows_shell")]
    WindowsShell,
    /// PowerShell "not recognized as the name of a cmdlet" diagnostic.
    #[serde(rename = "powershell")]
    PowerShell,
}

/// Specific diagnostic strings only; a generic word such as `command` is never a signature.
/// Tokens are matched ASCII case-insensitively at an alphanumeric boundary so a token cannot
/// fire inside a longer word.
const SIGNATURE_TOKENS: &[(ShellClass, &[&str])] = &[
    (
        ShellClass::ShellSyntax,
        &[
            "syntax error near unexpected token",
            "unexpected eof while looking for matching",
            "sh: 1: syntax error",
            "bash: syntax error",
            "syntax error: \"(\" unexpected",
            "syntax error: \")\" unexpected",
        ],
    ),
    (ShellClass::ShellNotFound, &["command not found"]),
    (
        ShellClass::WindowsShell,
        &["is not recognized as an internal or external command"],
    ),
    (
        ShellClass::PowerShell,
        &["not recognized as the name of a cmdlet"],
    ),
];

/// Where a probe value was echoed, and whether a command-engine signature was observed.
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
    /// Bounded command-engine output-class label. Never the matched text or body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<ShellClass>,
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
    /// Both probes produced the same stable command-engine signature absent from controls.
    CommandSignature,
    /// A command-engine signal appeared without meeting every confirmation condition.
    Signature,
    /// Stable observations with no command-engine signature in either test.
    NoSignature,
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
    /// Stable command-engine signature for a query input. Injection is unverified.
    Confirmed,
    /// Echo, a partial signature or an unexplained difference. No vulnerability established.
    Unconfirmed,
    /// The comparison itself was not stable enough to interpret.
    Inconclusive,
    /// Observations were missing, incomplete or limited.
    Unassessed,
}

/// Two independent inert shell-metacharacter probes. Only the derived hex identifiers stay in
/// memory; the payload bytes are never serialized.
///
/// Each probe is a distinctive hex token followed by a single unbalanced opening parenthesis.
/// As a query value it is inert: an unbalanced subshell open cannot execute a command, start a
/// pipeline, redirect output or read a file. A backend that interpolates the value into a shell
/// command line may surface a bounded shell parse diagnostic instead.
pub fn payloads(nonce: &str, index: usize) -> (String, String) {
    let make = |variant: &str| {
        let digest =
            crate::operations::hash(format!("{nonce}|{index}|command|{variant}").as_bytes());
        format!("cumo-cmd-{}(", &digest[..PROBE_HEX_LEN])
    };
    (make("a"), make("b"))
}

/// Build the probe path for one observed query input. The route must stay canonical and
/// query-free; the payload is encoded as a value, never as a raw URL fragment.
pub fn probe_path(route: &str, name: &str, payload: &str) -> Option<String> {
    verification::probe_path(route, name, payload)
}

/// Scan a complete body for a bounded command-engine output signature.
///
/// Returns the highest-priority matching class or [`None`]. The matched text is never retained.
/// Incomplete or undecodable observations must not call this in place of the engine's
/// completeness gate; absence on a complete body is the only meaningful negative.
pub fn signature(body: &[u8]) -> Option<ShellClass> {
    for (class, tokens) in SIGNATURE_TOKENS {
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
            && (start + token.len() >= body.len()
                || !body[start + token.len()].is_ascii_alphanumeric())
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

/// Pure, conservative evaluation. Only a stable differential command-engine signature pair
/// over a matched baseline/control pair can yield [`Confidence::Confirmed`].
///
/// Confirmation requires every one of:
/// 1. Baseline and control complete and identical in status and body hash.
/// 2. Neither control contains a probe payload or a command-engine signature.
/// 3. Both tests complete with the baseline status.
/// 4. Both tests byte-identical to each other, so the probes produced one stable response
///    class rather than two independent echoes.
/// 5. Both tests carry the same command-engine signature.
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
    if baseline.signature.is_some() || control.signature.is_some() {
        // Controls already disclose a command-engine signature, so its presence in the tests
        // is not a meaningful differential.
        return if candidate.tests.iter().any(|test| test.signature.is_some()) {
            assessment(Outcome::Signature, Confidence::Unconfirmed)
        } else {
            assessment(Outcome::Inconclusive, Confidence::Inconclusive)
        };
    }
    let (first, second) = (&candidate.tests[0], &candidate.tests[1]);
    let same_status = first.status == baseline.status && second.status == baseline.status;
    let same_body = first.body_hash == second.body_hash;
    match (first.signature, second.signature) {
        (Some(left), Some(right)) if left == right && same_status && same_body => {
            assessment(Outcome::CommandSignature, Confidence::Confirmed)
        }
        (Some(_), Some(_)) | (Some(_), None) | (None, Some(_)) => {
            assessment(Outcome::Signature, Confidence::Unconfirmed)
        }
        (None, None) => {
            if same_body && first.body_hash == baseline.body_hash {
                assessment(Outcome::NoSignature, Confidence::Unconfirmed)
            } else {
                // Echo or unexplained difference without a command-engine signature.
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
pub fn signature_label(class: ShellClass) -> &'static str {
    match class {
        ShellClass::ShellSyntax => "shell_syntax",
        ShellClass::ShellNotFound => "shell_not_found",
        ShellClass::WindowsShell => "windows_shell",
        ShellClass::PowerShell => "powershell",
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
pub struct Command {
    /// Eligible GET query insertion points observed in the retained inventory.
    pub candidates: usize,
    /// Rows with complete baseline, control and both independent test observations.
    pub evaluated: usize,
    /// Eligible candidates that were not probed because of limits or cancellation.
    pub omitted: usize,
    /// Rows whose two independent probes confirmed a stable command-engine signature.
    pub confirmed: usize,
    pub rows: Vec<Row>,
}

impl Command {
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
            return Err("Invalid command-engine signature envelope".into());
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
                return Err("Invalid command-engine signature insertion point".into());
            }
            for observation in row.baseline.iter().chain(&row.control) {
                if !valid_observation(observation) || observation.payload_present {
                    return Err("Invalid command-engine control observation".into());
                }
            }
            for test in &row.tests {
                if !valid_observation(test) {
                    return Err("Invalid command-engine test observation".into());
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
                return Err("Command-engine outcome differs from its observations".into());
            }
            if complete(&candidate) {
                evaluated += 1;
            }
            if row.confidence == Confidence::Confirmed {
                confirmed += 1;
            }
        }
        if self.evaluated != evaluated || self.confirmed != confirmed {
            return Err("Command-engine counters differ from retained rows".into());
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

    fn test_observation(class: ShellClass) -> Observation {
        Observation {
            status: 200,
            body_hash: Some(crate::operations::hash(b"shell-error")),
            length: 11,
            complete: true,
            payload_present: false,
            signature: Some(class),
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
    fn payloads_are_distinct_inert_and_hex_derived() {
        let (first, second) = payloads("nonce", 1);
        assert_ne!(first, second);
        assert!(first.starts_with("cumo-cmd-"));
        assert!(first.ends_with('('));
        assert!(second.ends_with('('));
        for payload in [&first, &second] {
            for forbidden in [';', '|', '&', '`', '$', '>', '<', '\n', '\r'] {
                assert!(!payload.contains(forbidden), "{payload}");
            }
            let lower = payload.to_ascii_lowercase();
            for word in ["curl", "wget", "echo", "sleep", "rm ", "cat "] {
                assert!(!lower.contains(word), "{payload}");
            }
        }
        assert!(
            probe_path("/ping", "host", &first)
                .unwrap()
                .starts_with("/ping?host=cumo-cmd-")
        );
    }

    #[test]
    fn signature_tokens_are_bounded_and_boundary_safe() {
        assert_eq!(
            signature(b"sh: 1: Syntax error: \"(\" unexpected"),
            Some(ShellClass::ShellSyntax)
        );
        assert_eq!(
            signature(b"bash: -c: line 1: syntax error near unexpected token `('\n"),
            Some(ShellClass::ShellSyntax)
        );
        assert_eq!(
            signature(b"cumo-cmd-abc: command not found"),
            Some(ShellClass::ShellNotFound)
        );
        assert_eq!(
            signature(b"'x' is not recognized as an internal or external command"),
            Some(ShellClass::WindowsShell)
        );
        assert_eq!(
            signature(b"x : The term 'x' is not recognized as the name of a cmdlet"),
            Some(ShellClass::PowerShell)
        );
        assert_eq!(signature(b"subcommand not foundness"), None);
        assert_eq!(signature(b"stable page"), None);
        assert_eq!(signature(b""), None);
    }

    #[test]
    fn stable_pair_with_matching_signatures_confirms() {
        let assessment = evaluate(&candidate(vec![
            test_observation(ShellClass::ShellSyntax),
            test_observation(ShellClass::ShellSyntax),
        ]));
        assert_eq!(
            assessment,
            Assessment {
                outcome: Outcome::CommandSignature,
                confidence: Confidence::Confirmed
            }
        );
    }

    #[test]
    fn one_of_two_signatures_or_mismatched_classes_stay_unconfirmed() {
        let one = evaluate(&candidate(vec![
            test_observation(ShellClass::ShellSyntax),
            plain(),
        ]));
        assert_eq!(one.outcome, Outcome::Signature);
        assert_eq!(one.confidence, Confidence::Unconfirmed);
        let mixed = evaluate(&candidate(vec![
            test_observation(ShellClass::ShellSyntax),
            test_observation(ShellClass::PowerShell),
        ]));
        assert_eq!(mixed.outcome, Outcome::Signature);
        assert_eq!(mixed.confidence, Confidence::Unconfirmed);
    }

    #[test]
    fn echo_without_signature_is_not_evidence() {
        let mut echoed = plain();
        echoed.payload_present = true;
        echoed.body_hash = Some(crate::operations::hash(b"echo"));
        let identical = evaluate(&candidate(vec![echoed.clone(), echoed.clone()]));
        assert_eq!(identical.outcome, Outcome::Inconclusive);
        assert_eq!(identical.confidence, Confidence::Inconclusive);
        let mut other = echoed;
        other.body_hash = Some(crate::operations::hash(b"echo-other"));
        let differ = evaluate(&candidate(vec![other.clone(), other]));
        assert_eq!(differ.outcome, Outcome::Inconclusive);
    }

    #[test]
    fn signature_in_controls_is_not_a_differential() {
        let errored = test_observation(ShellClass::ShellSyntax);
        let assessment = evaluate(&CandidateObservation {
            baseline: Some(errored.clone()),
            control: Some(errored),
            tests: vec![
                test_observation(ShellClass::ShellSyntax),
                test_observation(ShellClass::ShellSyntax),
            ],
        });
        assert_eq!(assessment.outcome, Outcome::Signature);
        assert_ne!(assessment.confidence, Confidence::Confirmed);
    }

    #[test]
    fn unstable_incomplete_or_status_changed_observations_never_confirm() {
        let unstable = evaluate(&CandidateObservation {
            baseline: Some(plain()),
            control: Some(Observation {
                status: 503,
                ..plain()
            }),
            tests: vec![
                test_observation(ShellClass::ShellSyntax),
                test_observation(ShellClass::ShellSyntax),
            ],
        });
        assert_eq!(unstable.outcome, Outcome::Unstable);
        let incomplete = evaluate(&candidate(vec![
            test_observation(ShellClass::ShellSyntax),
            Observation {
                complete: false,
                body_hash: None,
                ..test_observation(ShellClass::ShellSyntax)
            },
        ]));
        assert_eq!(incomplete.outcome, Outcome::Unassessed);
        let mut changed = test_observation(ShellClass::ShellSyntax);
        changed.status = 500;
        let status = evaluate(&candidate(vec![changed.clone(), changed]));
        assert_eq!(status.outcome, Outcome::Signature);
        assert_ne!(status.confidence, Confidence::Confirmed);
        let mut other = test_observation(ShellClass::ShellSyntax);
        other.body_hash = Some(crate::operations::hash(b"other"));
        let mismatch = evaluate(&candidate(vec![
            test_observation(ShellClass::ShellSyntax),
            other,
        ]));
        assert_ne!(mismatch.confidence, Confidence::Confirmed);
    }

    #[test]
    fn ledger_validation_recomputes_and_rejects_forged_confirmation() {
        let row = Row::assess(
            "/ping",
            "host",
            &candidate(vec![
                test_observation(ShellClass::ShellSyntax),
                test_observation(ShellClass::ShellSyntax),
            ]),
        );
        assert_eq!(row.confidence, Confidence::Confirmed);
        let ledger = Command {
            candidates: 1,
            evaluated: 1,
            omitted: 0,
            confirmed: 1,
            rows: vec![row],
        };
        assert!(ledger.validate(|_| true).is_ok());
        assert!(ledger.validate(|_| false).is_err());
        for mutate in [
            |row: &mut Row| row.tests[1].signature = None,
            |row: &mut Row| row.tests[1].signature = Some(ShellClass::PowerShell),
            |row: &mut Row| row.baseline.as_mut().unwrap().payload_present = true,
            |row: &mut Row| row.evidence_hash = "short".into(),
        ] {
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
            "/ping",
            "host",
            &candidate(vec![
                test_observation(ShellClass::ShellSyntax),
                test_observation(ShellClass::ShellSyntax),
            ]),
        );
        let encoded = serde_json::to_string(&row).unwrap();
        assert!(!encoded.contains("cumo-cmd"));
        assert!(!encoded.contains("Syntax error"));
        assert!(encoded.contains("shell_syntax"));
        let restored: Row = serde_json::from_str(&encoded).unwrap();
        assert_eq!(restored.outcome, row.outcome);
    }
}
