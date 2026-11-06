// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded differential SQL detection for non-mutating GET query inputs.
//!
//! Two independent opt-in families share one pair engine:
//!
//! * **Boolean differential** (`sql_diff_checks`): two logically equivalent "true" probes and
//!   two "false" probes with independent hex markers, plus matched baseline/control markers.
//! * **Time-based differential** (`sql_timing_checks`): two "delay" probes and two "no-delay"
//!   probes with matched controls. Timing alone is never proof of injection.
//!
//! # Interleaved pair order
//!
//! One round sends six probes in a documented interleaved order:
//!
//! * boolean: **T, F, B, C, T', F'**
//! * timing: **D, N, B, C, D', N'**
//!
//! where `B`/`C` are the matched baseline and control markers, `T`/`T'` (or `D`/`D'`) are the
//! two class-positive probes and `F`/`F'` (or `N`/`N'`) are the two class-negative probes.
//! Each probe carries an independent hex marker so a mere echo of one value cannot look like
//! a class separation: the same-class results must be byte-identical in body hash per class.
//!
//! Confirmation requires the whole pattern to reproduce on a second independent probe set
//! (two rounds). A single differing response, one slow response, an echoed probe without class
//! separation, truncation or encoding never confirms.
//!
//! This module never sends a request and never derives a vulnerability beyond a conservative
//! differential ledger. No payload or response body is retained.

use super::{Placement, scope, verification};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::time::Duration;

/// Per-run candidate ceiling; the configuration ceiling is and must remain this low.
const MAX_ROWS: usize = 8;
const MAX_CANDIDATES: usize = 128;
const MAX_BODY_BYTES: usize = 1048576;
const PROBE_HEX_LEN: usize = 16;
/// Rounds required before a differential can be confirmed.
const REQUIRED_ROUNDS: usize = 2;
/// Probes sent per interleaved round (T/F/B/C/T'/F' or D/N/B/C/D'/N').
pub const PROBES_PER_ROUND: usize = 6;

pub const DEFAULT_MAX_SQL_DIFF_CHECKS: usize = 2;
pub const DEFAULT_MAX_SQL_TIMING_CHECKS: usize = 2;

/// Evaluation delay requested by delay probes (milliseconds). Kept under the native
/// transport's 350 ms per-request budget so a delayed response can still complete; a
/// backend that exceeds that budget times out and stays unassessed, never confirmed.
pub const TIMING_DELAY_MS: u64 = 200;
/// A delay observation must exceed the baseline median by this margin (milliseconds).
pub const TIMING_THRESHOLD_MS: u64 = 120;
/// A no-delay observation must stay within this margin of the baseline median (milliseconds).
pub const TIMING_JITTER_MS: u64 = 60;
/// Hard per-candidate wall-clock ceiling across both timing rounds.
pub const PER_CANDIDATE_TIME_CEILING: Duration = Duration::from_secs(20);

/// Which differential family produced a row.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    /// Two true and two false tautology/contradiction probes with independent markers.
    #[default]
    Boolean,
    /// Two delay and two no-delay probes measured against matched controls.
    Timing,
}

/// One interleaved probe round. Field names map to the documented send order
/// **positive_a, negative_a, baseline, control, positive_b, negative_b**:
/// `T, F, B, C, T', F'` for boolean and `D, N, B, C, D', N'` for timing.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Round {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub positive_a: Option<Observation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub negative_a: Option<Observation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<Observation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control: Option<Observation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub positive_b: Option<Observation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub negative_b: Option<Observation>,
}

impl Round {
    fn slots(&self) -> [Option<&Observation>; 6] {
        [
            self.positive_a.as_ref(),
            self.negative_a.as_ref(),
            self.baseline.as_ref(),
            self.control.as_ref(),
            self.positive_b.as_ref(),
            self.negative_b.as_ref(),
        ]
    }

    fn is_complete(&self) -> bool {
        self.slots()
            .iter()
            .all(|slot| slot.is_some_and(|o| o.complete))
    }

    fn any_incomplete(&self) -> bool {
        self.slots()
            .iter()
            .any(|slot| slot.is_none_or(|observation| !observation.complete))
    }
}

/// Context captured by new scans. An absent envelope identifies a legacy report;
/// an envelope without a hash explicitly records unavailable/ambiguous metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
}
impl ResponseContext {
    pub(super) fn observe(response: &crate::native_http::WorkflowResponse) -> Self {
        let unavailable = Self { hash: None };
        if response.ambiguous.contains("content-type") || response.ambiguous.contains("location") {
            return unavailable;
        }
        let media = response.headers.get("content-type").map(|value| {
            value
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        });
        if media.as_ref().is_some_and(|value| {
            value.len() > 128
                || value.split_once('/').is_none_or(|(kind, subtype)| {
                    [kind, subtype].iter().any(|part| {
                        part.is_empty()
                            || !part
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b))
                    })
                })
        }) {
            return unavailable;
        }
        let location = response.headers.get("location");
        if location.is_some_and(|value| value.len() > 8192 || value.chars().any(char::is_control))
            || ((300..400).contains(&response.status) && location.is_none())
        {
            return unavailable;
        }
        // Only a digest is retained: redirect query strings may carry credentials.
        Self {
            hash: Some(crate::operations::hash(
                format!(
                    "cumo-sql-response-context-v1\0{}\0{}\0{}",
                    media.as_deref().unwrap_or("<absent>"),
                    (300..400).contains(&response.status),
                    location.map(|value| value.trim()).unwrap_or("<absent>")
                )
                .as_bytes(),
            )),
        }
    }
}

/// Where a probe value was echoed, plus the measured response time when applicable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_context: Option<ResponseContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_hash: Option<String>,
    pub length: usize,
    pub complete: bool,
    /// Either class payload appeared verbatim in a complete response body. Informational on
    /// probes; a probe echo in baseline/control rejects confirmation.
    #[serde(default, skip_serializing_if = "is_false")]
    pub payload_present: bool,
    /// Measured round-trip milliseconds. Present for timing rows only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Debug, Default)]
pub struct CandidateObservation {
    pub family: Family,
    pub rounds: Vec<Round>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Assessment {
    pub outcome: Outcome,
    pub confidence: Confidence,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Boolean true/false class separation reproduced on two independent rounds.
    BooleanDifferential,
    /// Timing delay/no-delay separation reproduced on two independent rounds.
    TimingDifferential,
    /// Class separation held on some but not every required round.
    PartialDifferential,
    /// A probe was echoed without a stable positive/negative class separation.
    EchoWithoutSeparation,
    /// Stable controls with a difference that does not establish the differential.
    Inconclusive,
    /// Baseline and control differed in status or body hash.
    Unstable,
    /// At least one observation is missing or incomplete.
    Unassessed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Differential behavior observed across two independent rounds. Not exploitation proof.
    Confirmed,
    /// Partial or one-round evidence that establishes no vulnerability.
    Unconfirmed,
    /// The comparison itself was not stable enough to interpret.
    Inconclusive,
    /// Observations were missing, incomplete or limited.
    Unassessed,
}

/// Boolean-class probes. Two logically equivalent true variants and two logically equivalent
/// false variants, each with an independent hex marker. Inert as query values: no stacked
/// query, no DDL/DML, no sleep and no comment-only bypass.
pub fn boolean_payloads(nonce: &str, round: usize) -> (String, String, String, String) {
    let make = |kind: &str, fragment: &str| {
        let digest = crate::operations::hash(format!("{nonce}|{round}|sqld|{kind}").as_bytes());
        format!("cumo-sqld-{}{fragment}", &digest[..PROBE_HEX_LEN])
    };
    (
        make("ta", " and 1=1"),
        make("fa", " and 1=2"),
        make("tb", " and 2=2"),
        make("fb", " and 2=3"),
    )
}

/// Timing-class probes. Two delay variants request a bounded evaluation delay; two no-delay
/// counterparts are plain tautologies with independent markers. Delay shapes stay
/// non-stacked and never issue DDL/DML. Timing alone is never proof of injection.
pub fn timing_payloads(nonce: &str, round: usize) -> (String, String, String, String) {
    let make = |kind: &str, fragment: String| {
        let digest = crate::operations::hash(format!("{nonce}|{round}|sqlt|{kind}").as_bytes());
        format!("cumo-sqlt-{}{fragment}", &digest[..PROBE_HEX_LEN])
    };
    let delay_seconds = format!("{:.1}", TIMING_DELAY_MS as f64 / 1000.0);
    (
        make("da", format!(" and pg_sleep({delay_seconds})")),
        make("na", " and 1=1".into()),
        make("db", format!(" and (select pg_sleep({delay_seconds}))")),
        make("nb", " and 2=2".into()),
    )
}

/// Build the probe path for one observed query input. The route must stay canonical and
/// query-free; the payload is encoded as a value, never as a raw URL fragment.
pub fn probe_path(route: &str, name: &str, payload: &str) -> Option<String> {
    verification::probe_path(route, name, payload)
}

/// Stable, non-sensitive family labels for evidence text, hashes and UI rows.
pub fn family_label(family: Family) -> &'static str {
    match family {
        Family::Boolean => "boolean",
        Family::Timing => "timing",
    }
}

fn assessment(outcome: Outcome, confidence: Confidence) -> Assessment {
    Assessment {
        outcome,
        confidence,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RoundStatus {
    /// Every confirmation gate held for this round.
    Pass,
    /// Complete and stable, but at least one class gate failed.
    Fail,
    /// Baseline and control differed.
    Unstable,
    /// Missing or incomplete observation.
    Incomplete,
}

fn observation_matches(left: &Observation, right: &Observation) -> bool {
    left.status == right.status
        && left.body_hash == right.body_hash
        && left.response_context == right.response_context
}

fn complete_with_hash(observation: &Observation) -> bool {
    observation.complete
        && observation.body_hash.is_some()
        && observation
            .response_context
            .as_ref()
            .is_none_or(|context| context.hash.is_some())
}

fn boolean_round_status(round: &Round) -> RoundStatus {
    let (
        Some(positive_a),
        Some(negative_a),
        Some(baseline),
        Some(control),
        Some(positive_b),
        Some(negative_b),
    ) = (
        round.positive_a.as_ref(),
        round.negative_a.as_ref(),
        round.baseline.as_ref(),
        round.control.as_ref(),
        round.positive_b.as_ref(),
        round.negative_b.as_ref(),
    )
    else {
        return RoundStatus::Incomplete;
    };
    for observation in [
        positive_a, negative_a, baseline, control, positive_b, negative_b,
    ] {
        if !complete_with_hash(observation) {
            return RoundStatus::Incomplete;
        }
    }
    if !observation_matches(baseline, control) {
        return RoundStatus::Unstable;
    }
    if baseline.payload_present || control.payload_present {
        return RoundStatus::Fail;
    }
    // A JSON/HTML or login-redirect switch is a response-context difference, not
    // evidence that SQL boolean classes separated within one comparable resource.
    if [positive_a, negative_a, positive_b, negative_b]
        .iter()
        .any(|observation| observation.response_context != baseline.response_context)
    {
        return RoundStatus::Fail;
    }
    // Independent markers within a class must produce one byte-identical body hash; a
    // differing response is never enough to confirm.
    if !observation_matches(positive_a, positive_b) || !observation_matches(negative_a, negative_b)
    {
        return RoundStatus::Fail;
    }
    if observation_matches(positive_a, negative_a) {
        // Class-separation failure. Echo without separation is distinguished by payload
        // presence so the ledger can report it as inconclusive rather than silent.
        return RoundStatus::Fail;
    }
    // True-class must differ from baseline; false-class must equal baseline.
    if observation_matches(positive_a, baseline) || !observation_matches(negative_a, baseline) {
        return RoundStatus::Fail;
    }
    RoundStatus::Pass
}

fn baseline_median_ms(round: &Round) -> Option<u64> {
    let baseline = round.baseline.as_ref()?.elapsed_ms?;
    let control = round.control.as_ref()?.elapsed_ms?;
    Some(baseline.saturating_add(control) / 2)
}

fn timing_round_status(round: &Round) -> RoundStatus {
    let (
        Some(positive_a),
        Some(negative_a),
        Some(baseline),
        Some(control),
        Some(positive_b),
        Some(negative_b),
    ) = (
        round.positive_a.as_ref(),
        round.negative_a.as_ref(),
        round.baseline.as_ref(),
        round.control.as_ref(),
        round.positive_b.as_ref(),
        round.negative_b.as_ref(),
    )
    else {
        return RoundStatus::Incomplete;
    };
    for observation in [
        positive_a, negative_a, baseline, control, positive_b, negative_b,
    ] {
        if !complete_with_hash(observation) || observation.elapsed_ms.is_none() {
            return RoundStatus::Incomplete;
        }
    }
    if !observation_matches(baseline, control) {
        return RoundStatus::Unstable;
    }
    if baseline.payload_present || control.payload_present {
        return RoundStatus::Fail;
    }
    if [positive_a, negative_a, positive_b, negative_b]
        .iter()
        .any(|observation| {
            observation.status != baseline.status
                || observation.response_context != baseline.response_context
        })
    {
        return RoundStatus::Fail;
    }
    let Some(median) = baseline_median_ms(round) else {
        return RoundStatus::Incomplete;
    };
    let delay_floor = median.saturating_add(TIMING_THRESHOLD_MS);
    let jitter_ceiling = median.saturating_add(TIMING_JITTER_MS);
    let jitter_floor = median.saturating_sub(TIMING_JITTER_MS);
    let (Some(delay_a), Some(delay_b), Some(nodelay_a), Some(nodelay_b)) = (
        positive_a.elapsed_ms,
        positive_b.elapsed_ms,
        negative_a.elapsed_ms,
        negative_b.elapsed_ms,
    ) else {
        return RoundStatus::Incomplete;
    };
    // Never confirm from one slow response: both delay probes must clear the floor and both
    // no-delay probes must stay inside the jitter band.
    if delay_a <= delay_floor || delay_b <= delay_floor {
        return RoundStatus::Fail;
    }
    if nodelay_a > jitter_ceiling
        || nodelay_b > jitter_ceiling
        || nodelay_a < jitter_floor
        || nodelay_b < jitter_floor
    {
        return RoundStatus::Fail;
    }
    RoundStatus::Pass
}

fn echo_without_separation(round: &Round) -> bool {
    let Some(positive_a) = round.positive_a.as_ref() else {
        return false;
    };
    let Some(negative_a) = round.negative_a.as_ref() else {
        return false;
    };
    let echoed = [
        round.positive_a.as_ref(),
        round.negative_a.as_ref(),
        round.positive_b.as_ref(),
        round.negative_b.as_ref(),
        round.baseline.as_ref(),
        round.control.as_ref(),
    ]
    .iter()
    .any(|slot| slot.is_some_and(|observation| observation.payload_present));
    echoed && complete_with_hash(positive_a) && observation_matches(positive_a, negative_a)
}

/// Pure, conservative evaluation. Only a positive/negative class separation that reproduces
/// on two independent rounds can yield [`Confidence::Confirmed`].
///
/// Boolean confirmation requires every one of, in both rounds:
/// 1. All six observations complete with body hashes.
/// 2. Baseline and control complete and identical in status and body hash.
/// 3. Both positive-class responses share one body hash.
/// 4. Both negative-class responses share one body hash.
/// 5. Positive-class differs from negative-class.
/// 6. Positive-class differs from baseline.
/// 7. Negative-class equals baseline.
///
/// Timing confirmation additionally requires both delay probes to exceed the measured
/// baseline median by [`TIMING_THRESHOLD_MS`] and both no-delay probes to stay within
/// [`TIMING_JITTER_MS`] of that median, again in both rounds. Timing alone is never proof.
///
/// Any instability, one differing response, echoed probe without class separation, truncation
/// or encoding can never confirm. A single round is never enough.
pub fn evaluate(candidate: &CandidateObservation) -> Assessment {
    if candidate.rounds.len() < REQUIRED_ROUNDS {
        return if candidate.rounds.iter().any(Round::any_incomplete) || candidate.rounds.is_empty()
        {
            assessment(Outcome::Unassessed, Confidence::Unassessed)
        } else {
            // One complete round is never enough.
            assessment(Outcome::PartialDifferential, Confidence::Unconfirmed)
        };
    }
    if candidate.rounds.len() > REQUIRED_ROUNDS
        || candidate.rounds.iter().any(Round::any_incomplete)
    {
        return assessment(Outcome::Unassessed, Confidence::Unassessed);
    }
    let statuses: Vec<RoundStatus> = candidate
        .rounds
        .iter()
        .map(|round| match candidate.family {
            Family::Boolean => boolean_round_status(round),
            Family::Timing => timing_round_status(round),
        })
        .collect();
    if statuses.contains(&RoundStatus::Unstable) {
        return assessment(Outcome::Unstable, Confidence::Inconclusive);
    }
    if statuses.contains(&RoundStatus::Incomplete) {
        return assessment(Outcome::Unassessed, Confidence::Unassessed);
    }
    let passes = statuses
        .iter()
        .filter(|status| **status == RoundStatus::Pass)
        .count();
    if passes == REQUIRED_ROUNDS {
        let outcome = match candidate.family {
            Family::Boolean => Outcome::BooleanDifferential,
            Family::Timing => Outcome::TimingDifferential,
        };
        return assessment(outcome, Confidence::Confirmed);
    }
    if passes >= 1 {
        return assessment(Outcome::PartialDifferential, Confidence::Unconfirmed);
    }
    if candidate.rounds.iter().any(echo_without_separation) {
        return assessment(Outcome::EchoWithoutSeparation, Confidence::Inconclusive);
    }
    // Class-separation failure and every other non-pass stay inconclusive.
    assessment(Outcome::Inconclusive, Confidence::Inconclusive)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    pub path: String,
    pub name: String,
    pub placement: Placement,
    pub family: Family,
    pub outcome: Outcome,
    pub confidence: Confidence,
    /// Class hashes and (for timing) elapsed milliseconds per interleaved round.
    pub rounds: Vec<Round>,
    pub evidence_hash: String,
}

impl Row {
    pub fn assess(path: &str, name: &str, candidate: &CandidateObservation) -> Self {
        let assessment = evaluate(candidate);
        Self {
            path: path.into(),
            name: name.into(),
            placement: Placement::Query,
            family: candidate.family,
            outcome: assessment.outcome,
            confidence: assessment.confidence,
            rounds: candidate.rounds.clone(),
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
    let legacy = format!(
        "{}:{}:{}:{}:{}:{}",
        observation.status,
        observation.body_hash.as_deref().unwrap_or(""),
        observation.length,
        u8::from(observation.complete),
        u8::from(observation.payload_present),
        observation
            .elapsed_ms
            .map(|ms| ms.to_string())
            .unwrap_or_default()
    );
    match &observation.response_context {
        None => legacy,
        Some(context) => format!(
            "{legacy}:context:{}",
            context.hash.as_deref().unwrap_or("unavailable")
        ),
    }
}

fn evidence(
    path: &str,
    name: &str,
    candidate: &CandidateObservation,
    assessment: Assessment,
) -> String {
    let rounds = candidate
        .rounds
        .iter()
        .map(|round| {
            format!(
                "{}|{}|{}|{}|{}|{}",
                observation_part(&round.positive_a),
                observation_part(&round.negative_a),
                observation_part(&round.baseline),
                observation_part(&round.control),
                observation_part(&round.positive_b),
                observation_part(&round.negative_b),
            )
        })
        .collect::<Vec<_>>()
        .join(";");
    crate::operations::hash(
        format!(
            "{path}\0{name}\0query\0{}\0{rounds}\0{:?}\0{:?}",
            family_label(candidate.family),
            assessment.outcome,
            assessment.confidence
        )
        .as_bytes(),
    )
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SqlDiff {
    /// Eligible GET query insertion points observed in the retained inventory.
    pub candidates: usize,
    /// Rows with complete observations on both interleaved rounds.
    pub evaluated: usize,
    /// Eligible candidates that were not probed because of limits or cancellation.
    pub omitted: usize,
    /// Rows whose two independent rounds confirmed a differential class separation.
    pub confirmed: usize,
    pub rows: Vec<Row>,
}

fn digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn valid_observation(observation: &Observation) -> bool {
    (200..=599).contains(&observation.status)
        && observation.length <= MAX_BODY_BYTES
        && observation.complete == observation.body_hash.is_some()
        && observation
            .body_hash
            .as_ref()
            .is_none_or(|hash| digest(hash))
        && observation.elapsed_ms.is_none_or(|ms| ms <= 60_000)
        && observation.response_context.as_ref().is_none_or(|context| {
            context.hash.as_ref().is_none_or(|hash| digest(hash))
                && (!observation.complete || context.hash.is_some())
        })
}

fn valid_round(round: &Round, family: Family) -> bool {
    // Partial rounds keep whatever observations were collected before a budget or
    // cancellation stop; absent slots stay valid so the recompute can mark them incomplete.
    round.slots().iter().flatten().all(|observation| {
        valid_observation(observation)
            && match family {
                Family::Timing => observation.elapsed_ms.is_some(),
                Family::Boolean => observation.elapsed_ms.is_none(),
            }
    })
}

fn complete(candidate: &CandidateObservation) -> bool {
    candidate.rounds.len() == REQUIRED_ROUNDS && candidate.rounds.iter().all(Round::is_complete)
}

impl SqlDiff {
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
            return Err("Invalid SQL differential envelope".into());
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
            {
                return Err("Invalid SQL differential insertion point".into());
            }
            for round in &row.rounds {
                if !valid_round(round, row.family) {
                    return Err("Invalid SQL differential round observation".into());
                }
            }
            let candidate = CandidateObservation {
                family: row.family,
                rounds: row.rounds.clone(),
            };
            let expected = evaluate(&candidate);
            if row.outcome != expected.outcome
                || row.confidence != expected.confidence
                || row.evidence_hash != evidence(&row.path, &row.name, &candidate, expected)
            {
                return Err("SQL differential outcome differs from its observations".into());
            }
            if complete(&candidate) {
                evaluated += 1;
            }
            if row.confidence == Confidence::Confirmed {
                // Forged confirmed rows fail the recompute above; this only tallies.
                confirmed += 1;
            }
        }
        if self.evaluated != evaluated || self.confirmed != confirmed {
            return Err("SQL differential counters differ from retained rows".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation(seed: &str, complete: bool) -> Observation {
        Observation {
            status: 200,
            response_context: None,
            body_hash: complete.then(|| crate::operations::hash(seed.as_bytes())),
            length: seed.len(),
            complete,
            payload_present: false,
            elapsed_ms: None,
        }
    }

    fn timed(seed: &str, elapsed_ms: u64) -> Observation {
        Observation {
            status: 200,
            response_context: None,
            body_hash: Some(crate::operations::hash(seed.as_bytes())),
            length: seed.len(),
            complete: true,
            payload_present: false,
            elapsed_ms: Some(elapsed_ms),
        }
    }

    /// Matched controls share one body; class probes carry their own bodies and timings.
    fn timing_round(delay_ms: (u64, u64), nodelay_ms: (u64, u64)) -> Round {
        Round {
            positive_a: Some(timed("delay-a", delay_ms.0)),
            negative_a: Some(timed("nodelay-a", nodelay_ms.0)),
            baseline: Some(timed("control", 4)),
            control: Some(timed("control", 6)),
            positive_b: Some(timed("delay-b", delay_ms.1)),
            negative_b: Some(timed("nodelay-b", nodelay_ms.1)),
        }
    }

    fn boolean_round(true_body: &str, false_body: &str) -> Round {
        Round {
            positive_a: Some(observation(true_body, true)),
            negative_a: Some(observation(false_body, true)),
            baseline: Some(observation(false_body, true)),
            control: Some(observation(false_body, true)),
            positive_b: Some(observation(true_body, true)),
            negative_b: Some(observation(false_body, true)),
        }
    }

    fn candidate(family: Family, rounds: Vec<Round>) -> CandidateObservation {
        CandidateObservation { family, rounds }
    }

    #[test]
    fn payloads_are_distinct_inert_and_hex_derived() {
        let (ta, fa, tb, fb) = boolean_payloads("nonce", 1);
        assert_ne!(ta, fa);
        assert_ne!(ta, tb);
        assert_ne!(fa, fb);
        assert!(ta.starts_with("cumo-sqld-"));
        assert!(ta.ends_with(" and 1=1"));
        assert!(tb.ends_with(" and 2=2"));
        assert!(fa.ends_with(" and 1=2"));
        assert!(fb.ends_with(" and 2=3"));
        for payload in [&ta, &fa, &tb, &fb] {
            assert!(!payload.contains(';'));
            let lower = payload.to_ascii_lowercase();
            assert!(!lower.contains("insert"));
            assert!(!lower.contains("update"));
            assert!(!lower.contains("drop"));
            assert!(!lower.contains("sleep"));
            assert!(!lower.contains("waitfor"));
        }
        let (da, na, db, nb) = timing_payloads("nonce", 1);
        assert_ne!(da, na);
        assert_ne!(da, db);
        assert!(da.starts_with("cumo-sqlt-"));
        assert!(da.contains("pg_sleep(0.2)"));
        assert!(db.contains("pg_sleep(0.2)"));
        assert!(na.ends_with(" and 1=1"));
        assert!(nb.ends_with(" and 2=2"));
        for payload in [&da, &na, &db, &nb] {
            assert!(!payload.contains(';'));
        }
        assert!(
            probe_path("/search", "q", &ta)
                .unwrap()
                .starts_with("/search?q=cumo-sqld-")
        );
    }

    #[test]
    fn boolean_differential_confirms_on_two_matching_rounds() {
        let assessment = evaluate(&candidate(
            Family::Boolean,
            vec![
                boolean_round("true", "false"),
                boolean_round("true", "false"),
            ],
        ));
        assert_eq!(
            assessment,
            Assessment {
                outcome: Outcome::BooleanDifferential,
                confidence: Confidence::Confirmed
            }
        );
    }

    fn set_context(round: &mut Round, seed: &str) {
        for observation in [
            &mut round.positive_a,
            &mut round.negative_a,
            &mut round.baseline,
            &mut round.control,
            &mut round.positive_b,
            &mut round.negative_b,
        ]
        .into_iter()
        .flatten()
        {
            observation.response_context = Some(ResponseContext {
                hash: Some(crate::operations::hash(seed.as_bytes())),
            });
        }
    }

    #[test]
    fn response_metadata_separation_cannot_confirm_boolean_or_timing_differentials() {
        let mut round = boolean_round("true", "false");
        set_context(&mut round, "application/json");
        let positive = evaluate(&candidate(
            Family::Boolean,
            vec![round.clone(), round.clone()],
        ));
        assert_eq!(positive.confidence, Confidence::Confirmed);
        for slot in [&mut round.positive_a, &mut round.positive_b] {
            slot.as_mut().unwrap().response_context = Some(ResponseContext {
                hash: Some(crate::operations::hash(b"text/html; login redirect")),
            });
        }
        assert_ne!(
            evaluate(&candidate(Family::Boolean, vec![round.clone(), round])).confidence,
            Confidence::Confirmed
        );
        let mut timing = timing_round((220, 250), (8, 3));
        set_context(&mut timing, "application/json");
        timing.positive_a.as_mut().unwrap().status = 503;
        timing.positive_b.as_mut().unwrap().status = 503;
        assert_ne!(
            evaluate(&candidate(Family::Timing, vec![timing.clone(), timing])).confidence,
            Confidence::Confirmed
        );
    }

    #[test]
    fn response_context_normalizes_media_type_and_never_retains_redirect_values() {
        use crate::native_http::WorkflowResponse;
        let mut response = WorkflowResponse {
            request_wire: Vec::new(),
            response_wire: Vec::new(),
            status: 302,
            collected_bytes: 0,
            headers: std::collections::BTreeMap::from([
                ("content-type".into(), "Text/HTML; charset=UTF-8".into()),
                (
                    "location".into(),
                    "/login?ticket=private-fixture-value".into(),
                ),
            ]),
            ambiguous: Default::default(),
            cookies: vec![],
            body: vec![],
        };
        let context = ResponseContext::observe(&response);
        assert!(context.hash.is_some());
        assert!(
            !serde_json::to_string(&context)
                .unwrap()
                .contains("private-fixture-value")
        );
        response
            .headers
            .insert("content-type".into(), "text/html; charset=ASCII".into());
        assert_eq!(context, ResponseContext::observe(&response));
        response
            .headers
            .insert("location".into(), "/login?ticket=changed".into());
        assert_ne!(context, ResponseContext::observe(&response));
        response.ambiguous.insert("location".into());
        assert!(ResponseContext::observe(&response).hash.is_none());
        response.ambiguous.clear();
        response.headers.remove("location");
        assert!(ResponseContext::observe(&response).hash.is_none());
    }

    #[test]
    fn unavailable_live_metadata_is_explicit_and_cannot_confirm() {
        let mut round = boolean_round("true", "false");
        set_context(&mut round, "application/json");
        let observation = round.positive_a.as_mut().unwrap();
        observation.response_context = Some(ResponseContext { hash: None });
        observation.complete = false;
        observation.body_hash = None;
        let result = evaluate(&candidate(Family::Boolean, vec![round.clone(), round]));
        assert_eq!(result.confidence, Confidence::Unassessed);
    }

    #[test]
    fn legacy_observation_imports_preserve_original_evidence_hash() {
        let candidate = candidate(
            Family::Boolean,
            vec![
                boolean_round("true", "false"),
                boolean_round("true", "false"),
            ],
        );
        let row = Row::assess("/search", "q", &candidate);
        assert_eq!(
            row.evidence_hash,
            "5f9f8a489b1debe8de2b523df6bdeffdaaefad1403f5c293b6fbd1b36a6857aa"
        );
        let encoded = serde_json::to_string(&row).unwrap();
        assert!(!encoded.contains("response_context"));
        let restored: Row = serde_json::from_str(&encoded).unwrap();
        let ledger = SqlDiff {
            candidates: 1,
            evaluated: 1,
            omitted: 0,
            confirmed: 1,
            rows: vec![restored],
        };
        ledger.validate(|_| true).unwrap();
    }

    #[test]
    fn one_round_only_is_unconfirmed() {
        let assessment = evaluate(&candidate(
            Family::Boolean,
            vec![boolean_round("true", "false")],
        ));
        assert_eq!(assessment.outcome, Outcome::PartialDifferential);
        assert_eq!(assessment.confidence, Confidence::Unconfirmed);
    }

    #[test]
    fn class_separation_failure_is_inconclusive() {
        let identical = Round {
            positive_a: Some(observation("same", true)),
            negative_a: Some(observation("same", true)),
            baseline: Some(observation("same", true)),
            control: Some(observation("same", true)),
            positive_b: Some(observation("same", true)),
            negative_b: Some(observation("same", true)),
        };
        let assessment = evaluate(&candidate(
            Family::Boolean,
            vec![identical.clone(), identical],
        ));
        assert_eq!(assessment.outcome, Outcome::Inconclusive);
        assert_eq!(assessment.confidence, Confidence::Inconclusive);
    }

    #[test]
    fn echo_without_separation_is_inconclusive() {
        let mut round = boolean_round("echo", "echo");
        for slot in [
            &mut round.positive_a,
            &mut round.positive_b,
            &mut round.negative_a,
            &mut round.negative_b,
        ] {
            slot.as_mut().unwrap().payload_present = true;
        }
        let assessment = evaluate(&candidate(Family::Boolean, vec![round.clone(), round]));
        assert_eq!(assessment.outcome, Outcome::EchoWithoutSeparation);
        assert_eq!(assessment.confidence, Confidence::Inconclusive);
    }

    #[test]
    fn one_differing_response_within_a_class_never_confirms() {
        let mut round = boolean_round("true", "false");
        round.positive_b = Some(observation("true-other", true));
        let assessment = evaluate(&candidate(Family::Boolean, vec![round.clone(), round]));
        assert_eq!(assessment.outcome, Outcome::Inconclusive);
        assert_ne!(assessment.confidence, Confidence::Confirmed);
    }

    #[test]
    fn partial_second_round_stays_unconfirmed() {
        // The second round collapses the true class onto the false class, so only one of the
        // two independent rounds establishes the differential.
        let mut failing = boolean_round("true", "false");
        failing.positive_a = Some(observation("false", true));
        failing.positive_b = Some(observation("false", true));
        let assessment = evaluate(&candidate(
            Family::Boolean,
            vec![boolean_round("true", "false"), failing],
        ));
        assert_eq!(assessment.outcome, Outcome::PartialDifferential);
        assert_eq!(assessment.confidence, Confidence::Unconfirmed);
    }

    #[test]
    fn unstable_or_incomplete_observations_never_confirm() {
        let mut unstable = boolean_round("true", "false");
        unstable.control = Some(observation("other", true));
        let assessment = evaluate(&candidate(
            Family::Boolean,
            vec![unstable.clone(), unstable],
        ));
        assert_eq!(assessment.outcome, Outcome::Unstable);
        assert_eq!(assessment.confidence, Confidence::Inconclusive);

        let mut incomplete = boolean_round("true", "false");
        incomplete.baseline = Some(observation("true", false));
        let assessment = evaluate(&candidate(
            Family::Boolean,
            vec![incomplete.clone(), incomplete],
        ));
        assert_eq!(assessment.outcome, Outcome::Unassessed);
        assert_eq!(assessment.confidence, Confidence::Unassessed);
    }

    #[test]
    fn timing_differential_confirms_when_both_delay_pairs_clear_the_threshold() {
        // Baseline median is 5 ms; delays must clear 5+120 and no-delays stay within 5±60.
        let round = || timing_round((220, 250), (8, 3));
        let assessment = evaluate(&candidate(Family::Timing, vec![round(), round()]));
        assert_eq!(
            assessment,
            Assessment {
                outcome: Outcome::TimingDifferential,
                confidence: Confidence::Confirmed
            }
        );
    }

    #[test]
    fn timing_jitter_or_single_slow_response_never_confirms() {
        let jitter = || timing_round((220, 250), (200, 3));
        let assessment = evaluate(&candidate(Family::Timing, vec![jitter(), jitter()]));
        assert_eq!(assessment.outcome, Outcome::Inconclusive);
        assert_ne!(assessment.confidence, Confidence::Confirmed);

        let one_slow = || timing_round((220, 8), (8, 3));
        let assessment = evaluate(&candidate(Family::Timing, vec![one_slow(), one_slow()]));
        assert_eq!(assessment.outcome, Outcome::Inconclusive);
        assert_ne!(assessment.confidence, Confidence::Confirmed);
    }

    #[test]
    fn ledger_validation_recomputes_and_rejects_forged_confirmation() {
        let confirmed = candidate(
            Family::Boolean,
            vec![
                boolean_round("true", "false"),
                boolean_round("true", "false"),
            ],
        );
        let row = Row::assess("/search", "q", &confirmed);
        assert_eq!(row.confidence, Confidence::Confirmed);
        let ledger = SqlDiff {
            candidates: 1,
            evaluated: 1,
            omitted: 0,
            confirmed: 1,
            rows: vec![row.clone()],
        };
        assert!(ledger.validate(|_| true).is_ok());
        assert!(ledger.validate(|_| false).is_err());

        let mut forged = ledger.clone();
        forged.rows[0].rounds[0].positive_a = Some(observation("forged", true));
        assert!(forged.validate(|_| true).is_err());

        let mut forged = ledger.clone();
        forged.rows[0].confidence = Confidence::Confirmed;
        forged.rows[0].outcome = Outcome::BooleanDifferential;
        forged.rows[0].rounds.pop();
        forged.evaluated = 0;
        forged.confirmed = 1;
        assert!(forged.validate(|_| true).is_err());

        let mut unconfirmed = Row::assess(
            "/search",
            "q",
            &candidate(Family::Boolean, vec![boolean_round("true", "false")]),
        );
        unconfirmed.outcome = Outcome::BooleanDifferential;
        unconfirmed.confidence = Confidence::Confirmed;
        let forged = SqlDiff {
            candidates: 1,
            evaluated: 0,
            omitted: 0,
            confirmed: 1,
            rows: vec![unconfirmed],
        };
        assert!(forged.validate(|_| true).is_err());

        let mut tampered = ledger.clone();
        tampered.rows[0].evidence_hash = "short".into();
        assert!(tampered.validate(|_| true).is_err());
    }

    #[test]
    fn row_round_trips_without_payload_or_body_bytes() {
        let candidate = candidate(
            Family::Timing,
            vec![
                timing_round((220, 250), (8, 3)),
                timing_round((220, 250), (8, 3)),
            ],
        );
        let row = Row::assess("/search", "q", &candidate);
        let encoded = serde_json::to_string(&row).unwrap();
        assert!(!encoded.contains("cumo-sqld"));
        assert!(!encoded.contains("cumo-sqlt"));
        assert!(!encoded.contains("pg_sleep"));
        assert!(encoded.contains("\"family\":\"timing\""));
        assert!(encoded.contains("elapsed_ms"));
        let restored: Row = serde_json::from_str(&encoded).unwrap();
        assert_eq!(restored.outcome, row.outcome);
        assert_eq!(restored.rounds.len(), 2);
    }
}
