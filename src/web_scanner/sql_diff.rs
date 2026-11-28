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
//! Payload selection is dialect-aware through [`Dialect`]. Boolean probes are inert and
//! non-stacked for every dialect. Timing probes are only emitted where a delay primitive is
//! valid in expression position (MySQL, PostgreSQL); dialects that would require a stacked
//! statement return [`TimingUnsupported`] instead of a destructive payload.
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
//! Confirmation requires the whole pattern to reproduce on every independent probe set (two
//! rounds for boolean, at least three and at most four for timing) and, for timing, the
//! statistical [`timing_signal`] comparator to agree. A single differing response, one slow
//! response, an echoed probe without class separation, truncation or encoding never confirms.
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
pub const REQUIRED_ROUNDS: usize = 2;
/// Minimum independent timing rounds the live sampler must collect before the
/// statistical comparator can confirm anything.
pub const MIN_TIMING_ROUNDS: usize = MIN_TIMING_SAMPLES;
/// Hard internal cap on timing rounds per candidate. The engine may run fewer when the
/// request/time budget cannot complete another round.
pub const MAX_TIMING_ROUNDS: usize = 4;
/// Probes sent per interleaved round (T/F/B/C/T'/F' or D/N/B/C/D'/N').
pub const PROBES_PER_ROUND: usize = 6;

pub const DEFAULT_MAX_SQL_DIFF_CHECKS: usize = 2;
pub const DEFAULT_MAX_SQL_TIMING_CHECKS: usize = 2;

/// Evaluation delay requested by delay probes (milliseconds). A short delay is swamped by
/// network and scheduler jitter, so probes request a multi-second delay and rely on the
/// statistical comparator to separate it from the baseline. This exceeds the historical
/// 350 ms per-request budget, so it depends on the engine raising the active-probe timeout
/// cap; a backend that still times out stays unassessed, never confirmed.
pub const TIMING_DELAY_MS: u64 = 3000;
/// A delay observation must exceed the baseline median by this margin (milliseconds).
pub const TIMING_THRESHOLD_MS: u64 = 120;
/// A no-delay observation must stay within this margin of the baseline median (milliseconds).
pub const TIMING_JITTER_MS: u64 = 60;
/// Hard per-candidate wall-clock ceiling across all timing rounds. It must cover
/// [`MIN_TIMING_ROUNDS`] rounds of two delayed probes each plus network round trips.
pub const PER_CANDIDATE_TIME_CEILING: Duration = Duration::from_secs(30);
const _: () = assert!(
    (MIN_TIMING_ROUNDS as u64) * 2 * TIMING_DELAY_MS < PER_CANDIDATE_TIME_CEILING.as_secs() * 1000
);

// The comparator below is the statistical seam consumed by the live sampler. It is bounded
// to at most [`MAX_TIMING_SAMPLES`] observations per class, matching [`MAX_TIMING_ROUNDS`].
/// Median-to-median margin a delay class must clear before [`timing_signal`] can confirm
/// (milliseconds). This matches the per-round [`TIMING_THRESHOLD_MS`] and stays below the
/// [`TIMING_DELAY_MS`] a probe requests, so a genuine delay remains observable while
/// overlapping distributions do not confirm.
pub const TIMING_SIGNAL_MARGIN_MS: f64 = TIMING_THRESHOLD_MS as f64;
/// Minimum observations required per class by [`timing_signal`].
pub const MIN_TIMING_SAMPLES: usize = 3;
/// Upper bound for a caller-requested per-class sample minimum. Larger requests are clamped
/// so the comparator stays deterministic and bounded by the execution plan.
pub const MAX_TIMING_SAMPLES: usize = 5;
/// Individual delay samples that must each exceed the control maximum. Two are required so a
/// single slow response can never confirm.
const MIN_EXCEEDING_DELAY_SAMPLES: usize = 2;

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

/// SQL dialect assumed by a probe set. The engine can select a table from fingerprinting or
/// an operator override; an unknown dialect stays [`Dialect::Generic`], which only emits
/// payloads that are valid without dialect-specific syntax.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Dialect {
    Mysql,
    Postgresql,
    Mssql,
    Oracle,
    Sqlite,
    #[serde(rename = "h2")]
    H2,
    #[default]
    Generic,
}

/// Why a dialect has no timing probe in this diagnostic phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimingUnsupported {
    /// The dialect exposes no delay primitive in expression position, so a delay probe would
    /// need a statement separator (`;`) or a separate statement. This phase never sends
    /// stacked statements, so no payload is emitted.
    RequiresStackedStatement,
}

impl TimingUnsupported {
    /// Bounded, non-sensitive explanation suitable for evidence limitations.
    pub fn reason(self) -> &'static str {
        match self {
            Self::RequiresStackedStatement => "timing requires stacked statements; not sent",
        }
    }
}

impl std::fmt::Display for TimingUnsupported {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.reason())
    }
}

/// Outcome of the pure statistical timing comparator. Mirrors the vocabulary used by
/// [`Outcome`]/[`Confidence`]: only [`Self::Confirmed`] is positive evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimingAssessment {
    /// Delay median clears the margin and at least two delay samples exceed the control
    /// maximum.
    Confirmed,
    /// Delay and control distributions are indistinguishable; no signal.
    Unconfirmed,
    /// Samples overlap or are too noisy to interpret, but a single sample never confirms.
    Inconclusive,
    /// Too few samples, or invalid measurements, to compare.
    Unassessed,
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

/// Boolean-class probes for a dialect. Two logically equivalent true variants and two
/// logically equivalent false variants, each with an independent hex marker. Inert as query
/// values: no stacked query, no DDL/DML, no sleep and no comment-only bypass.
///
/// The canonical tautology/contradiction shapes (`and 1=1`, `and 1=2`, `and 2=2`, `and 2=3`)
/// are valid in every supported dialect, so no comment or whitespace trick is necessary.
/// Dialect-specific alternations are deliberately omitted: they would add no detection value
/// and every emitted byte must stay provably inert.
pub fn boolean_payloads_for(
    dialect: Dialect,
    nonce: &str,
    round: usize,
) -> (String, String, String, String) {
    let [true_a, false_a, true_b, false_b] = match dialect {
        Dialect::Mysql
        | Dialect::Postgresql
        | Dialect::Mssql
        | Dialect::Oracle
        | Dialect::Sqlite
        | Dialect::H2
        | Dialect::Generic => [" and 1=1", " and 1=2", " and 2=2", " and 2=3"],
    };
    let make = |kind: &str, fragment: &str| {
        let digest = crate::operations::hash(format!("{nonce}|{round}|sqld|{kind}").as_bytes());
        format!("cumo-sqld-{}{fragment}", &digest[..PROBE_HEX_LEN])
    };
    (
        make("ta", true_a),
        make("fa", false_a),
        make("tb", true_b),
        make("fb", false_b),
    )
}

/// Generic boolean probes retained for callers that have no dialect information.
pub fn boolean_payloads(nonce: &str, round: usize) -> (String, String, String, String) {
    boolean_payloads_for(Dialect::Generic, nonce, round)
}

/// Syntactic context a boolean breakout assumes for the observed query slot.
//
// Staged for the differential engine, which must pass the observed original value before it can
// call this; it is exercised by the unit tests until that wiring lands.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BooleanContext {
    /// Numeric or bare value: `<orig> and 1=1`.
    Numeric,
    /// Single-quoted string literal: `<orig>' and '1'='1`.
    SingleQuote,
    /// Double-quoted string literal: `<orig>" and "1"="1`.
    DoubleQuote,
}

#[allow(dead_code)]
impl BooleanContext {
    /// Stable, non-sensitive label for evidence text.
    pub fn label(self) -> &'static str {
        match self {
            Self::Numeric => "numeric",
            Self::SingleQuote => "single_quote",
            Self::DoubleQuote => "double_quote",
        }
    }
}

/// Context-aware boolean probes that preserve the observed `original` value.
///
/// The existing [`boolean_payloads_for`] replaces the whole slot with a reflection marker,
/// which cannot separate true from false in a numeric or string context. These variants keep
/// `original` and append a tautology/contradiction so the slot yields a real differential. A
/// truth-preserving hex marker rides in a trailing string equality so a reflected value still
/// splits the A/B body hashes without a line comment (`--`) or statement separator (`;`).
///
/// The engine does not yet call this; adopting it requires passing the observed original query
/// value into the differential loop (an engine change tracked separately).
#[allow(dead_code)]
pub fn boolean_context_payloads(
    original: &str,
    context: BooleanContext,
    nonce: &str,
    round: usize,
) -> (String, String, String, String) {
    // Each condition is `lhs=rhs`; `lhs` and `rhs` are re-emitted as quoted literals in the
    // string contexts so the comparison is evaluated inside the broken-out string, not as the
    // surrounding literal.
    let make = |kind: &str, lhs: &str, rhs: &str| {
        let digest =
            crate::operations::hash(format!("{nonce}|{round}|sqldc|{context:?}|{kind}").as_bytes());
        let marker = &digest[..PROBE_HEX_LEN];
        match context {
            BooleanContext::Numeric => {
                format!("{original} and {lhs}={rhs} and 'cumo-sqld-{marker}'='cumo-sqld-{marker}'")
            }
            BooleanContext::SingleQuote => format!(
                "{original}' and '{lhs}'='{rhs}' and 'cumo-sqld-{marker}'='cumo-sqld-{marker}"
            ),
            BooleanContext::DoubleQuote => format!(
                "{original}\" and \"{lhs}\"=\"{rhs}\" and \"cumo-sqld-{marker}\"=\"cumo-sqld-{marker}"
            ),
        }
    };
    (
        make("ta", "1", "1"),
        make("fa", "1", "2"),
        make("tb", "2", "2"),
        make("fb", "2", "3"),
    )
}

/// Timing-class probes for a dialect. Two delay variants request a bounded evaluation delay;
/// two no-delay counterparts are plain tautologies with independent markers. Delay shapes stay
/// non-stacked and never issue DDL/DML. Timing alone is never proof of injection.
///
/// MySQL and PostgreSQL expose a delay function in expression position, so no statement
/// separator is needed. MSSQL (`WAITFOR DELAY`), Oracle (`DBMS_LOCK.SLEEP`), SQLite (no delay
/// primitive), H2 and Generic would all require a separate or stacked statement, so they
/// return [`TimingUnsupported`] and no payload is emitted.
pub fn timing_payloads_for(
    dialect: Dialect,
    nonce: &str,
    round: usize,
) -> Result<(String, String, String, String), TimingUnsupported> {
    let make = |kind: &str, fragment: String| {
        let digest = crate::operations::hash(format!("{nonce}|{round}|sqlt|{kind}").as_bytes());
        format!("cumo-sqlt-{}{fragment}", &digest[..PROBE_HEX_LEN])
    };
    let delay_seconds = format!("{:.1}", TIMING_DELAY_MS as f64 / 1000.0);
    match dialect {
        Dialect::Mysql => Ok((
            make("da", format!(" and sleep({delay_seconds})=0")),
            make("na", " and 1=1".into()),
            make("db", format!(" and (select sleep({delay_seconds}))=0")),
            make("nb", " and 2=2".into()),
        )),
        // `pg_sleep` returns `void`, so `and pg_sleep(n)` is a type error that the backend
        // rejects before it sleeps. Wrapping it in a scalar subquery that yields a boolean
        // keeps the delay in expression position without a statement separator.
        Dialect::Postgresql => Ok((
            make(
                "da",
                format!(" and (select 1 from pg_sleep({delay_seconds})) is not null"),
            ),
            make("na", " and 1=1".into()),
            make(
                "db",
                format!(" and (select 1 from pg_sleep({delay_seconds}) limit 1) is not null"),
            ),
            make("nb", " and 2=2".into()),
        )),
        Dialect::Mssql | Dialect::Oracle | Dialect::Sqlite | Dialect::H2 | Dialect::Generic => {
            Err(TimingUnsupported::RequiresStackedStatement)
        }
    }
}

/// PostgreSQL timing probes retained for callers that have no dialect information. This keeps
/// the historical default while [`timing_payloads_for`] exposes the explicit matrix.
pub fn timing_payloads(nonce: &str, round: usize) -> (String, String, String, String) {
    timing_payloads_for(Dialect::Postgresql, nonce, round)
        .expect("PostgreSQL timing probes are always supported")
}

/// Pure statistical timing comparator over matched delay and control classes.
///
/// Rules, all of which must hold before [`TimingAssessment::Confirmed`]:
/// 1. `minimum_samples` is clamped to [`MIN_TIMING_SAMPLES`]..=[`MAX_TIMING_SAMPLES`], and
///    both classes provide at least that many finite, non-negative observations.
/// 2. The delay median exceeds the control median by more than [`TIMING_SIGNAL_MARGIN_MS`].
/// 3. At least [`MIN_EXCEEDING_DELAY_SAMPLES`] individual delay samples exceed the largest
///    control sample.
///
/// A single sample can therefore never confirm. Distributions that overlap or are too noisy
/// return [`TimingAssessment::Inconclusive`]; a clean absence of separation returns
/// [`TimingAssessment::Unconfirmed`]; insufficient or invalid input returns
/// [`TimingAssessment::Unassessed`].
///
/// # Integration point
///
/// [`evaluate`] calls this for a timing candidate whose per-round stability gates all held,
/// using samples produced by [`timing_samples`]. A timing row is only promoted to
/// [`Confidence::Confirmed`] when this comparator also returns
/// [`TimingAssessment::Confirmed`]; fewer than [`MIN_TIMING_SAMPLES`] rounds can never confirm.
pub fn timing_signal(delays: &[f64], controls: &[f64], minimum_samples: usize) -> TimingAssessment {
    let required = minimum_samples.clamp(MIN_TIMING_SAMPLES, MAX_TIMING_SAMPLES);
    if delays.len() < required || controls.len() < required {
        return TimingAssessment::Unassessed;
    }
    if delays
        .iter()
        .chain(controls)
        .any(|sample| !sample.is_finite() || *sample < 0.0)
    {
        return TimingAssessment::Unassessed;
    }
    let (Some(delay_median), Some(control_median)) = (median(delays), median(controls)) else {
        return TimingAssessment::Unassessed;
    };
    let control_max = controls.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let exceeding = delays
        .iter()
        .filter(|sample| **sample > control_max)
        .count();
    let median_clears_margin = delay_median > control_median + TIMING_SIGNAL_MARGIN_MS;
    if median_clears_margin && exceeding >= MIN_EXCEEDING_DELAY_SAMPLES {
        return TimingAssessment::Confirmed;
    }
    if !median_clears_margin && exceeding == 0 {
        return TimingAssessment::Unconfirmed;
    }
    TimingAssessment::Inconclusive
}

/// Median of a non-empty sample set. An even count averages the two middle samples.
fn median(samples: &[f64]) -> Option<f64> {
    if samples.is_empty() {
        return None;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let middle = sorted.len() / 2;
    Some(if sorted.len() % 2 == 1 {
        sorted[middle]
    } else {
        (sorted[middle - 1] + sorted[middle]) / 2.0
    })
}

/// Matched median of the two probes that form one timing class in a round.
fn paired_median(a: Option<&Observation>, b: Option<&Observation>) -> Option<f64> {
    let a = a?.elapsed_ms? as f64;
    let b = b?.elapsed_ms? as f64;
    Some((a + b) / 2.0)
}

/// Extract one delay and one control sample per round from completed observations.
///
/// The delay sample is the median of the two delay probes and the control sample is the
/// median of the two matched no-delay probes. Averaging within a round keeps a single slow
/// observation from dominating while still producing an independent sample per round. At
/// most [`MAX_TIMING_ROUNDS`] rounds are inspected, so the result is bounded regardless of
/// caller input. Malformed or incomplete pairs are skipped rather than guessed.
pub fn timing_samples(rounds: &[Round]) -> (Vec<f64>, Vec<f64>) {
    let mut delays = Vec::with_capacity(rounds.len().min(MAX_TIMING_ROUNDS));
    let mut controls = Vec::with_capacity(rounds.len().min(MAX_TIMING_ROUNDS));
    for round in rounds.iter().take(MAX_TIMING_ROUNDS) {
        let delay = paired_median(round.positive_a.as_ref(), round.positive_b.as_ref());
        let control = paired_median(round.negative_a.as_ref(), round.negative_b.as_ref());
        if let (Some(delay), Some(control)) = (delay, control) {
            delays.push(delay);
            controls.push(control);
        }
    }
    (delays, controls)
}

/// Bounded, non-sensitive timing summary for evidence text. It contains only aggregate
/// timing values and the sample count; response bodies and payloads are never retained.
pub fn timing_evidence(rounds: &[Round]) -> Option<String> {
    let (delays, controls) = timing_samples(rounds);
    let delay_median = median(&delays)?;
    let control_median = median(&controls)?;
    Some(format!(
        "median delay {delay_median:.0} ms vs control {control_median:.0} ms; n={}",
        delays.len().min(controls.len())
    ))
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
/// Timing confirmation additionally requires, on every collected round, both delay probes to
/// exceed the measured baseline median by [`TIMING_THRESHOLD_MS`] and both no-delay probes to
/// stay within [`TIMING_JITTER_MS`] of that median, and then the statistical
/// [`timing_signal`] comparator to agree over at least [`MIN_TIMING_SAMPLES`] rounds. Timing
/// alone is never proof. Fewer than [`MIN_TIMING_SAMPLES`] rounds can never confirm even when
/// every per-round gate held; the row stays unconfirmed and the engine records the limitation.
///
/// Any instability, one differing response, echoed probe without class separation, truncation
/// or encoding can never confirm. A single round is never enough.
pub fn evaluate(candidate: &CandidateObservation) -> Assessment {
    let maximum_rounds = match candidate.family {
        Family::Boolean => REQUIRED_ROUNDS,
        Family::Timing => MAX_TIMING_ROUNDS,
    };
    if candidate.rounds.len() < REQUIRED_ROUNDS {
        return if candidate.rounds.iter().any(Round::any_incomplete) || candidate.rounds.is_empty()
        {
            assessment(Outcome::Unassessed, Confidence::Unassessed)
        } else {
            // One complete round is never enough.
            assessment(Outcome::PartialDifferential, Confidence::Unconfirmed)
        };
    }
    if candidate.rounds.len() > maximum_rounds || candidate.rounds.iter().any(Round::any_incomplete)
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
    // Every round must have passed its own stability gates; a partially separated candidate
    // can never be promoted, regardless of the statistical comparator.
    if passes == statuses.len() {
        match candidate.family {
            Family::Boolean => {
                return assessment(Outcome::BooleanDifferential, Confidence::Confirmed);
            }
            Family::Timing => {
                let (delays, controls) = timing_samples(&candidate.rounds);
                return match timing_signal(&delays, &controls, MIN_TIMING_SAMPLES) {
                    TimingAssessment::Confirmed => {
                        assessment(Outcome::TimingDifferential, Confidence::Confirmed)
                    }
                    // Too few independent samples: keep the pre-comparator conservative
                    // outcome rather than treating a two-sample result as evidence.
                    TimingAssessment::Unassessed => {
                        assessment(Outcome::PartialDifferential, Confidence::Unconfirmed)
                    }
                    TimingAssessment::Unconfirmed | TimingAssessment::Inconclusive => {
                        assessment(Outcome::Inconclusive, Confidence::Inconclusive)
                    }
                };
            }
        }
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
    /// Aggregated timing summary for timing rows only. Never contains payloads or bodies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timing_summary: Option<String>,
    pub evidence_hash: String,
    /// Bounded, redacted exchange for the confirming (or last complete) test probe.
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
            family: candidate.family,
            outcome: assessment.outcome,
            confidence: assessment.confidence,
            rounds: candidate.rounds.clone(),
            timing_summary: (candidate.family == Family::Timing)
                .then(|| timing_evidence(&candidate.rounds))
                .flatten(),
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
    /// Rows with complete observations on every required interleaved round (two for
    /// boolean, at least [`MIN_TIMING_ROUNDS`] for timing).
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

fn maximum_rounds(family: Family) -> usize {
    match family {
        Family::Boolean => REQUIRED_ROUNDS,
        Family::Timing => MAX_TIMING_ROUNDS,
    }
}

fn complete(candidate: &CandidateObservation) -> bool {
    let required = match candidate.family {
        Family::Boolean => REQUIRED_ROUNDS,
        Family::Timing => MIN_TIMING_ROUNDS,
    };
    let rounds = candidate.rounds.len();
    rounds >= required
        && rounds <= maximum_rounds(candidate.family)
        && candidate.rounds.iter().all(Round::is_complete)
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
                || row.rounds.len() > maximum_rounds(row.family)
                || row
                    .http_exchange
                    .as_ref()
                    .is_some_and(|exchange| exchange.validate().is_err())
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
            let expected_summary = (row.family == Family::Timing)
                .then(|| timing_evidence(&candidate.rounds))
                .flatten();
            // Legacy rows predate `timing_summary`; an absent summary stays valid, but a
            // present one must match the recomputed aggregate.
            if row.outcome != expected.outcome
                || row.confidence != expected.confidence
                || (row.timing_summary.is_some() && row.timing_summary != expected_summary)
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
        assert!(da.contains("pg_sleep(3.0)"));
        assert!(db.contains("pg_sleep(3.0)"));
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

    const ALL_DIALECTS: [Dialect; 7] = [
        Dialect::Mysql,
        Dialect::Postgresql,
        Dialect::Mssql,
        Dialect::Oracle,
        Dialect::Sqlite,
        Dialect::H2,
        Dialect::Generic,
    ];

    fn assert_inert(payload: &str) {
        assert!(!payload.contains(';'), "stacked separator in {payload:?}");
        assert!(!payload.contains("--"), "line comment in {payload:?}");
        let lower = payload.to_ascii_lowercase();
        for token in [
            "drop",
            "update",
            "delete",
            "insert",
            "create",
            "alter",
            "exec",
            "waitfor",
            "dbms_lock",
        ] {
            assert!(
                !lower.contains(token),
                "destructive token {token:?} in {payload:?}"
            );
        }
    }

    fn marker(payload: &str, prefix: &str) -> String {
        let start = prefix.len();
        payload[start..start + PROBE_HEX_LEN].to_owned()
    }

    #[test]
    fn dialect_boolean_payloads_are_deterministic_distinct_and_inert() {
        for dialect in ALL_DIALECTS {
            let payloads = boolean_payloads_for(dialect, "nonce", 1);
            assert_eq!(payloads, boolean_payloads_for(dialect, "nonce", 1));
            let (true_a, false_a, true_b, false_b) = &payloads;
            let mut markers = BTreeSet::new();
            for payload in [true_a, false_a, true_b, false_b] {
                assert_inert(payload);
                let lower = payload.to_ascii_lowercase();
                assert!(!lower.contains("sleep"));
                assert!(!lower.contains("benchmark"));
                assert!(payload.starts_with("cumo-sqld-"));
                markers.insert(marker(payload, "cumo-sqld-"));
            }
            assert_eq!(markers.len(), 4, "nonce markers must be independent");
            assert!(true_a.ends_with(" and 1=1"));
            assert!(false_a.ends_with(" and 1=2"));
            assert!(true_b.ends_with(" and 2=2"));
            assert!(false_b.ends_with(" and 2=3"));
            // The marker depends on the nonce and the round.
            assert_ne!(
                boolean_payloads_for(dialect, "nonce", 2),
                boolean_payloads_for(dialect, "nonce", 1)
            );
            assert_ne!(
                boolean_payloads_for(dialect, "other", 1),
                boolean_payloads_for(dialect, "nonce", 1)
            );
        }
        assert_eq!(
            boolean_payloads("nonce", 1),
            boolean_payloads_for(Dialect::Generic, "nonce", 1),
            "the legacy wrapper must keep the Generic matrix"
        );
    }

    #[test]
    fn dialect_timing_payloads_are_inert_or_typed_unsupported() {
        let mysql = timing_payloads_for(Dialect::Mysql, "nonce", 1)
            .expect("MySQL exposes sleep() in expression position");
        let (delay_a, no_delay_a, delay_b, no_delay_b) = &mysql;
        assert!(delay_a.contains("sleep(3.0)=0"));
        assert!(delay_b.contains("sleep(3.0))=0"));
        assert!(!delay_a.contains("pg_sleep"));
        assert!(no_delay_a.ends_with(" and 1=1"));
        assert!(no_delay_b.ends_with(" and 2=2"));
        for payload in [delay_a, no_delay_a, delay_b, no_delay_b] {
            assert_inert(payload);
            assert!(!payload.to_ascii_lowercase().contains("benchmark"));
        }

        let postgres = timing_payloads_for(Dialect::Postgresql, "nonce", 1)
            .expect("PostgreSQL exposes pg_sleep() in expression position");
        let (delay_a, _, delay_b, _) = &postgres;
        // The delay rides in a boolean-valued scalar subquery: `pg_sleep` returns `void`, so a
        // bare `and pg_sleep(n)` would be a type error rather than a delay.
        assert!(delay_a.contains("(select 1 from pg_sleep(3.0)) is not null"));
        assert!(delay_b.contains("(select 1 from pg_sleep(3.0) limit 1) is not null"));
        for payload in [delay_a, delay_b] {
            assert_inert(payload);
            // The MySQL expression form must never leak into the PostgreSQL matrix.
            assert!(!payload.contains(" and sleep("));
        }

        for dialect in [
            Dialect::Mssql,
            Dialect::Oracle,
            Dialect::Sqlite,
            Dialect::H2,
            Dialect::Generic,
        ] {
            let error = timing_payloads_for(dialect, "nonce", 1)
                .expect_err("dialect requires a stacked statement for timing");
            assert_eq!(error, TimingUnsupported::RequiresStackedStatement);
            assert!(error.reason().contains("stacked statements"));
        }

        assert_eq!(
            timing_payloads("nonce", 1),
            timing_payloads_for(Dialect::Postgresql, "nonce", 1)
                .expect("PostgreSQL timing probes are supported"),
            "the legacy wrapper must keep the PostgreSQL matrix"
        );
    }

    #[test]
    fn boolean_context_payloads_keep_the_original_value_and_stay_inert() {
        for context in [
            BooleanContext::Numeric,
            BooleanContext::SingleQuote,
            BooleanContext::DoubleQuote,
        ] {
            let payloads = boolean_context_payloads("42", context, "nonce", 1);
            assert_eq!(payloads, boolean_context_payloads("42", context, "nonce", 1));
            let (true_a, false_a, true_b, false_b) = &payloads;
            let mut markers = BTreeSet::new();
            for payload in [true_a, false_a, true_b, false_b] {
                assert!(payload.starts_with("42"), "original value kept in {payload:?}");
                assert_inert(payload);
                assert!(!payload.to_ascii_lowercase().contains("sleep"));
                let start = payload.find("cumo-sqld-").expect("reflection marker present")
                    + "cumo-sqld-".len();
                markers.insert(payload[start..start + PROBE_HEX_LEN].to_owned());
            }
            assert_eq!(markers.len(), 4, "nonce markers must be independent");
            // A true and a false variant differ only in the injected predicate.
            assert_ne!(true_a, false_a);
            assert_ne!(true_b, false_b);
            assert_ne!(
                boolean_context_payloads("42", context, "nonce", 2),
                payloads
            );
        }
        let numeric = boolean_context_payloads("42", BooleanContext::Numeric, "nonce", 1);
        assert!(numeric.0.contains("42 and 1=1 and "));
        assert!(numeric.1.contains("42 and 1=2 and "));
        let single = boolean_context_payloads("42", BooleanContext::SingleQuote, "nonce", 1);
        assert!(single.0.contains("42' and '1'='1' and "));
        assert!(single.1.contains("42' and '1'='2' and "));
        let double = boolean_context_payloads("42", BooleanContext::DoubleQuote, "nonce", 1);
        assert!(double.0.contains("42\" and \"1\"=\"1\" and "));
        assert_eq!(BooleanContext::SingleQuote.label(), "single_quote");
    }

    #[test]
    fn timing_signal_requires_samples_and_rejects_overlap_or_noise() {
        assert_eq!(
            timing_signal(&[600.0, 650.0, 700.0], &[10.0, 12.0, 11.0], 3),
            TimingAssessment::Confirmed
        );
        // Overlapping distributions: the median does not clear the margin.
        assert_eq!(
            timing_signal(&[500.0, 510.0, 520.0], &[490.0, 500.0, 505.0], 3),
            TimingAssessment::Inconclusive
        );
        // A high control outlier leaves only one delay sample above the control maximum,
        // so a median margin alone must not confirm.
        assert_eq!(
            timing_signal(&[1200.0, 600.0, 600.0], &[10.0, 20.0, 1000.0], 3),
            TimingAssessment::Inconclusive
        );
        // No separation at all is a clean negative, not a confirmation.
        assert_eq!(
            timing_signal(&[10.0, 12.0, 11.0], &[10.0, 12.0, 11.0], 3),
            TimingAssessment::Unconfirmed
        );
        // Fewer than three samples (even when the caller asks for fewer) is unassessed.
        assert_eq!(
            timing_signal(&[600.0, 650.0], &[10.0, 12.0, 11.0], 1),
            TimingAssessment::Unassessed
        );
        // A single slow sample can never confirm.
        assert_eq!(
            timing_signal(&[5000.0], &[10.0], 1),
            TimingAssessment::Unassessed
        );
        // Callers may raise the minimum up to five samples.
        assert_eq!(
            timing_signal(&[600.0, 650.0, 700.0, 620.0], &[10.0, 12.0, 11.0, 13.0], 5),
            TimingAssessment::Unassessed
        );
        // Invalid measurements are unassessed rather than silently confirming.
        assert_eq!(
            timing_signal(&[600.0, f64::NAN, 700.0], &[10.0, 12.0, 11.0], 3),
            TimingAssessment::Unassessed
        );
    }

    #[test]
    fn dialect_serde_names_are_stable() {
        assert_eq!(Dialect::default(), Dialect::Generic);
        assert_eq!(serde_json::to_string(&Dialect::H2).unwrap(), "\"h2\"");
        assert_eq!(
            serde_json::to_string(&Dialect::Postgresql).unwrap(),
            "\"postgresql\""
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
    fn timing_differential_confirms_only_with_three_or_more_clean_samples() {
        // Baseline median is 5 ms; delays must clear 5+120 and no-delays stay within 5±60.
        let round = || timing_round((220, 250), (8, 3));
        let assessment = evaluate(&candidate(Family::Timing, vec![round(), round(), round()]));
        assert_eq!(
            assessment,
            Assessment {
                outcome: Outcome::TimingDifferential,
                confidence: Confidence::Confirmed
            }
        );

        // A fourth independent clean round is still confirmable; the comparator is bounded.
        let assessment = evaluate(&candidate(
            Family::Timing,
            vec![round(), round(), round(), round()],
        ));
        assert_eq!(assessment.confidence, Confidence::Confirmed);
    }

    #[test]
    fn timing_fewer_than_three_samples_never_confirms() {
        let round = || timing_round((220, 250), (8, 3));
        // A single complete round was never enough and still is not.
        let single = evaluate(&candidate(Family::Timing, vec![round()]));
        assert_eq!(single.outcome, Outcome::PartialDifferential);
        assert_eq!(single.confidence, Confidence::Unconfirmed);
        // Two clean rounds pass every per-round stability gate, but two samples are below the
        // comparator minimum and must stay conservatively unconfirmed.
        let two = evaluate(&candidate(Family::Timing, vec![round(), round()]));
        assert_eq!(two.outcome, Outcome::PartialDifferential);
        assert_eq!(two.confidence, Confidence::Unconfirmed);
        assert_ne!(two.confidence, Confidence::Confirmed);
    }

    #[test]
    fn timing_jitter_or_single_slow_response_never_confirms() {
        let jitter = || timing_round((220, 250), (200, 3));
        let assessment = evaluate(&candidate(
            Family::Timing,
            vec![jitter(), jitter(), jitter()],
        ));
        assert_eq!(assessment.outcome, Outcome::Inconclusive);
        assert_ne!(assessment.confidence, Confidence::Confirmed);

        let one_slow = || timing_round((220, 8), (8, 3));
        let assessment = evaluate(&candidate(
            Family::Timing,
            vec![one_slow(), one_slow(), one_slow()],
        ));
        assert_eq!(assessment.outcome, Outcome::Inconclusive);
        assert_ne!(assessment.confidence, Confidence::Confirmed);
    }

    #[test]
    fn timing_uniform_small_delay_never_confirms() {
        // Every probe, including the no-delay probes, carries the same small latency. There is
        // no class separation, so three samples must stay inconclusive.
        let uniform = || timing_round((10, 12), (10, 12));
        let assessment = evaluate(&candidate(
            Family::Timing,
            vec![uniform(), uniform(), uniform()],
        ));
        assert_eq!(assessment.outcome, Outcome::Inconclusive);
        assert_eq!(assessment.confidence, Confidence::Inconclusive);
    }

    #[test]
    fn timing_samples_extract_one_matched_median_per_round_and_bound_volume() {
        let rounds = vec![
            timing_round((220, 250), (8, 3)),
            timing_round((200, 260), (10, 4)),
            timing_round((240, 240), (6, 8)),
            timing_round((220, 250), (8, 3)),
            timing_round((220, 250), (8, 3)),
        ];
        let (delays, controls) = timing_samples(&rounds);
        assert_eq!(delays, vec![235.0, 230.0, 240.0, 235.0]);
        assert_eq!(controls, vec![5.5, 7.0, 7.0, 5.5]);
        // The hard cap bounds extraction even if more rounds are supplied.
        assert_eq!(delays.len(), MAX_TIMING_ROUNDS);
        assert_eq!(controls.len(), MAX_TIMING_ROUNDS);
        assert_eq!(
            timing_signal(&delays, &controls, MIN_TIMING_SAMPLES),
            TimingAssessment::Confirmed
        );

        let summary = timing_evidence(&rounds).unwrap();
        assert_eq!(summary, "median delay 235 ms vs control 6 ms; n=4");
        assert!(!summary.contains("pg_sleep"));
        assert!(!summary.contains("cumo-sqlt"));
    }

    #[test]
    fn timing_comparator_rejects_overlap_and_noise_even_with_enough_samples() {
        // Overlapping distributions with a control outlier: the median margin would pass,
        // but fewer than two individual delay samples exceed the control maximum.
        let (delays, controls) = timing_samples(&[
            timing_round((220, 250), (8, 3)),
            timing_round((130, 140), (290, 310)),
            timing_round((220, 250), (8, 3)),
        ]);
        assert_eq!(delays, vec![235.0, 135.0, 235.0]);
        assert_eq!(controls, vec![5.5, 300.0, 5.5]);
        assert_eq!(
            timing_signal(&delays, &controls, MIN_TIMING_SAMPLES),
            TimingAssessment::Inconclusive
        );
    }

    #[test]
    fn two_round_timing_row_validates_as_unconfirmed() {
        // A budget-limited timing candidate can stop with two complete rounds. It must stay
        // unconfirmed and must not be counted as an evaluated row by the ledger.
        let row = Row::assess(
            "/search",
            "q",
            &candidate(
                Family::Timing,
                vec![
                    timing_round((220, 250), (8, 3)),
                    timing_round((220, 250), (8, 3)),
                ],
            ),
        );
        assert_eq!(row.confidence, Confidence::Unconfirmed);
        let ledger = SqlDiff {
            candidates: 1,
            evaluated: 0,
            omitted: 0,
            confirmed: 0,
            rows: vec![row],
        };
        ledger.validate(|_| true).unwrap();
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
