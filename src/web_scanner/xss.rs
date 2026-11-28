// SPDX-License-Identifier: AGPL-3.0-only
//! Execution-backed reflected and DOM XSS confirmation for anonymous GET query inputs.
//!
//! Each candidate uses two independent, inert payloads whose only action is to call an
//! isolated-browser oracle (`cumoXss`) with a unique bounded hex marker. The oracle records
//! the marker and CSP violations only; it never reads cookies, storage values, DOM text or
//! page data and performs no network I/O. No payload, body, cookie or session value is
//! retained in the report.
//!
//! A confirmed row requires a stable marker-free baseline/control pair, both tests served as
//! complete non-redirect HTML with the baseline status (error pages included) containing the
//! exact payload in an executable markup context, and the
//! oracle observed for BOTH independent markers. A confirmed `dom_executed` row requires the
//! same controls and both markers, but no server reflection: the unique marker executed in
//! the scoped page state. CSP-blocked execution, escaped or attribute-only reflection,
//! one-of-two markers, unstable controls, truncated/encoded bodies, oracle timeouts and
//! renderer failures are never confirmed.

use super::markup::{Context, context_at};
use super::{Config, Endpoint, Placement, policy, scope, verification};
use crate::chromium::{Driver, Fulfillment, Handler, Limits, Snapshot, Stop};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::time::Instant;

/// Per-run candidate ceiling; the configuration ceiling is and must remain this low.
const MAX_ROWS: usize = 4;
const MAX_CANDIDATES: usize = 128;
const MAX_BODY_BYTES: usize = 1048576;
const MARKER_HEX_LEN: usize = 16;
const MAX_SUBRESOURCES: usize = 8;
/// The driver bounds oracle calls independently; these are the handler-side expectations.
const MAX_ORACLE_OBSERVATIONS: usize = 8;

pub const DEFAULT_MAX_XSS_EXECUTION_CHECKS: usize = 2;

/// The global name exposed by the inert bootstrap and used by both payloads.
pub const ORACLE_GLOBAL: &str = "cumoXss";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadKind {
    /// Breaks out of a quoted or unquoted attribute before creating an element.
    AttributeBreak,
    /// Creates an image element directly from a data-state reflection.
    TagContext,
    /// Closes a JavaScript string literal and comments out the remainder.
    ScriptStringBreakout,
    /// Injects a call into an existing or declared inline event handler.
    EventHandlerInjection,
    /// Injects a `javascript:` navigation scheme into a URL attribute.
    UrlScheme,
    /// Creates an alternative inert element (svg/details/math/video/audio) from data state.
    AlternativeTag,
}

/// One inert execution payload. Only the derived marker may appear in evidence; the payload
/// text never leaves the runtime.
#[derive(Clone, Debug)]
pub struct Payload {
    pub kind: PayloadKind,
    pub text: String,
    pub marker: String,
}

/// Two independent payloads with distinct hex markers. The marker is the only value the
/// payload passes to the oracle; the payload itself performs no other action.
pub fn payloads(nonce: &str, index: usize) -> (Payload, Payload) {
    let marker = |kind: &str| {
        crate::operations::hash(format!("{nonce}|{index}|xss|{kind}").as_bytes())[..MARKER_HEX_LEN]
            .to_owned()
    };
    let attribute = marker("attribute");
    let mut tag = marker("tag");
    if attribute == tag {
        // Hash collisions are practically impossible, but independent markers are a hard
        // confirmation rule, so derive a distinct value deterministically.
        tag = crate::operations::hash(format!("{tag}|distinct").as_bytes())[..MARKER_HEX_LEN]
            .to_owned();
    }
    let make = |kind: PayloadKind, marker: String| Payload {
        text: match kind {
            PayloadKind::AttributeBreak => {
                format!("\"><img src=x onerror=\"{ORACLE_GLOBAL}('{marker}')\">")
            }
            PayloadKind::TagContext => {
                format!("<img src=x onerror=\"{ORACLE_GLOBAL}('{marker}')\">")
            }
            // The legacy pair only ever builds the two kinds above.
            _ => unreachable!("legacy payloads use element and attribute kinds only"),
        },
        kind,
        marker,
    };
    let first = make(PayloadKind::AttributeBreak, attribute);
    let second = make(PayloadKind::TagContext, tag);
    debug_assert_eq!(first.kind, PayloadKind::AttributeBreak);
    debug_assert_eq!(second.kind, PayloadKind::TagContext);
    (first, second)
}

/// Alternative element names with an auto-firing trigger where the browser provides one.
const ALTERNATIVE_TAGS: [&str; 5] = ["svg", "details", "math", "video", "audio"];

fn marker_for(nonce: &str, index: usize, context: &str, slot: usize) -> String {
    crate::operations::hash(format!("{nonce}|{index}|xss|{context}|{slot}").as_bytes())
        [..MARKER_HEX_LEN]
        .to_owned()
}

fn unique_markers(nonce: &str, index: usize, context: &str) -> (String, String) {
    let first = marker_for(nonce, index, context, 0);
    let mut second = marker_for(nonce, index, context, 1);
    if first == second {
        // Independent markers are a hard confirmation rule; derive a distinct value
        // deterministically in the practically impossible collision case.
        second = crate::operations::hash(format!("{second}|distinct").as_bytes())[..MARKER_HEX_LEN]
            .to_owned();
    }
    (first, second)
}

fn alternative_payload(tag: &str, marker: &str) -> String {
    match tag {
        "svg" => format!("<svg onload=\"{ORACLE_GLOBAL}('{marker}')\"></svg>"),
        "details" => format!("<details open ontoggle=\"{ORACLE_GLOBAL}('{marker}')\"></details>"),
        "math" => {
            format!(
                "<math><mtext><svg onload=\"{ORACLE_GLOBAL}('{marker}')\"></svg></mtext></math>"
            )
        }
        "video" => {
            format!("<video tabindex=0 autofocus onfocus=\"{ORACLE_GLOBAL}('{marker}')\"></video>")
        }
        _ => {
            format!("<audio tabindex=0 autofocus onfocus=\"{ORACLE_GLOBAL}('{marker}')\"></audio>")
        }
    }
}

/// Two independent nonce-marked payloads selected for the classified context.
///
/// Every payload only calls the inert [`ORACLE_GLOBAL`] with its own marker. The
/// `javascript:` scheme and event-handler forms perform no network I/O, read no cookies,
/// storage or DOM text, and modify nothing beyond the minimal execution trigger.
/// `None` keeps the legacy attribute/tag pair from [`payloads`].
pub fn payloads_for(context: Option<Context>, nonce: &str, index: usize) -> (Payload, Payload) {
    let Some(context) = context else {
        return payloads(nonce, index);
    };
    let key = context.key();
    let (first_marker, second_marker) = unique_markers(nonce, index, key);
    let make = |kind: PayloadKind, marker: String, text: String| Payload { kind, text, marker };
    match context {
        Context::ScriptString => (
            make(
                PayloadKind::ScriptStringBreakout,
                first_marker.clone(),
                format!("\";{ORACLE_GLOBAL}('{first_marker}');//"),
            ),
            make(
                PayloadKind::ScriptStringBreakout,
                second_marker.clone(),
                format!("';{ORACLE_GLOBAL}('{second_marker}');//"),
            ),
        ),
        Context::EventHandler => (
            make(
                PayloadKind::EventHandlerInjection,
                first_marker.clone(),
                format!("{ORACLE_GLOBAL}('{first_marker}')"),
            ),
            make(
                PayloadKind::EventHandlerInjection,
                second_marker.clone(),
                format!(";{ORACLE_GLOBAL}('{second_marker}')"),
            ),
        ),
        Context::Url => (
            make(
                PayloadKind::UrlScheme,
                first_marker.clone(),
                format!("javascript:{ORACLE_GLOBAL}('{first_marker}')"),
            ),
            make(
                PayloadKind::UrlScheme,
                second_marker.clone(),
                format!("javascript:{ORACLE_GLOBAL}('{second_marker}')"),
            ),
        ),
        Context::AttributeDoubleQuoted | Context::AttributeSingleQuoted => {
            let quote = if context == Context::AttributeDoubleQuoted {
                '"'
            } else {
                '\''
            };
            (
                make(
                    PayloadKind::AttributeBreak,
                    first_marker.clone(),
                    format!("{quote}><svg onload=\"{ORACLE_GLOBAL}('{first_marker}')\"></svg>"),
                ),
                make(
                    PayloadKind::AttributeBreak,
                    second_marker.clone(),
                    format!(
                        "{quote}><details open ontoggle=\"{ORACLE_GLOBAL}('{second_marker}')\"></details>"
                    ),
                ),
            )
        }
        Context::AttributeUnquoted => (
            make(
                PayloadKind::AttributeBreak,
                first_marker.clone(),
                format!(" autofocus onfocus=\"{ORACLE_GLOBAL}('{first_marker}')\" "),
            ),
            make(
                PayloadKind::AttributeBreak,
                second_marker.clone(),
                format!(" x onmouseover=\"{ORACLE_GLOBAL}('{second_marker}')\" "),
            ),
        ),
        Context::ElementMarkup => {
            let first_tag = ALTERNATIVE_TAGS[index % ALTERNATIVE_TAGS.len()];
            let second_tag = ALTERNATIVE_TAGS[(index + 1) % ALTERNATIVE_TAGS.len()];
            (
                make(
                    PayloadKind::AlternativeTag,
                    first_marker.clone(),
                    alternative_payload(first_tag, &first_marker),
                ),
                make(
                    PayloadKind::AlternativeTag,
                    second_marker.clone(),
                    alternative_payload(second_tag, &second_marker),
                ),
            )
        }
        Context::Attribute
        | Context::RawText
        | Context::Comment
        | Context::Cdata
        | Context::Other => payloads(nonce, index),
    }
}

/// Whether [`payloads_for`] selects a family specialized for this executable context.
///
/// The generic [`Context::Attribute`] label carries no quote state, so it keeps the legacy
/// pair and is deliberately excluded. Non-executable positions are excluded as well.
pub fn has_targeted_family(context: Context) -> bool {
    matches!(
        context,
        Context::ElementMarkup
            | Context::AttributeDoubleQuoted
            | Context::AttributeSingleQuoted
            | Context::AttributeUnquoted
            | Context::ScriptString
            | Context::EventHandler
            | Context::Url
    )
}

/// Build the probe path for one observed query input. The route must stay canonical and
/// query-free; the payload is encoded as a value, never as a raw URL fragment.
pub fn probe_path(route: &str, name: &str, payload: &str) -> Option<String> {
    verification::probe_path(route, name, payload)
}

/// Conservative verdict for one exact payload occurrence.
///
/// The scanner mirrors the deliberate HTML state machine used by the markup ledger: raw-text
/// elements, comments, CDATA and unterminated constructs are not executable data positions.
/// The most permissive proven position is retained because the browser executes any such
/// occurrence.
pub fn classify(body: &[u8], payload: &str) -> Option<Context> {
    let needle = payload.as_bytes();
    if needle.is_empty() {
        return None;
    }
    let mut contexts = Vec::new();
    let mut index = 0;
    while index + needle.len() <= body.len() {
        if body[index..].starts_with(needle) {
            contexts.push(context_at(body, index));
            index += needle.len();
        } else {
            index += 1;
        }
    }
    if contexts.is_empty() {
        return None;
    }
    if contexts.contains(&Context::ElementMarkup) {
        return Some(Context::ElementMarkup);
    }
    if let Some(context) = contexts
        .iter()
        .copied()
        .find(|context| context.is_executable())
    {
        return Some(context);
    }
    contexts.first().copied()
}

/// Whether the payload kind can execute when the exact bytes start in `context`.
///
/// Each family is only accepted in the position it is generated for. Raw-text (outside a
/// script string), comment, CDATA and unclassified positions are never executable.
pub fn executable(kind: PayloadKind, context: Context) -> bool {
    match kind {
        PayloadKind::AttributeBreak => matches!(
            context,
            Context::ElementMarkup
                | Context::Attribute
                | Context::AttributeDoubleQuoted
                | Context::AttributeSingleQuoted
                | Context::AttributeUnquoted
        ),
        PayloadKind::TagContext | PayloadKind::AlternativeTag => context == Context::ElementMarkup,
        PayloadKind::ScriptStringBreakout => context == Context::ScriptString,
        PayloadKind::EventHandlerInjection => context == Context::EventHandler,
        PayloadKind::UrlScheme => context == Context::Url,
    }
}

fn kind_at(index: usize) -> PayloadKind {
    if index == 0 {
        PayloadKind::AttributeBreak
    } else {
        PayloadKind::TagContext
    }
}

/// The kind a diagnostic generation would have used for this position. Detailed contexts
/// map to their family; the legacy generic labels keep the historical index-based pair.
fn expected_kind(index: usize, context: Context) -> PayloadKind {
    match context {
        Context::ScriptString => PayloadKind::ScriptStringBreakout,
        Context::EventHandler => PayloadKind::EventHandlerInjection,
        Context::Url => PayloadKind::UrlScheme,
        Context::AttributeDoubleQuoted
        | Context::AttributeSingleQuoted
        | Context::AttributeUnquoted => PayloadKind::AttributeBreak,
        _ => kind_at(index),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Both payloads were reflected verbatim in executable contexts and both markers executed.
    Executed,
    /// No server reflection, but both unique markers executed in the scoped page state.
    DomExecuted,
    /// An executable test response recorded a security-policy violation and no marker ran.
    BlockedCsp,
    /// Exactly one of the two independent markers executed.
    PartialExecution,
    /// Both payloads were reflected in executable contexts but the oracle did not fire.
    ReflectedUnexecuted,
    /// A payload was reflected, but the context or execution evidence was insufficient.
    Reflected,
    /// Stable controls without any test payload in the response.
    NotReflected,
    /// A stable comparison whose evidence is internally inconsistent.
    Inconclusive,
    /// Baseline and control differed in status or body hash.
    Unstable,
    /// Observations were missing, incomplete or limited.
    Unassessed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Both independent markers executed with stable controls.
    Confirmed,
    /// Observation exists but never establishes execution.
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
    #[serde(default, skip_serializing_if = "is_false")]
    pub payload_present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<Context>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub oracle_fired: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub csp_violation: bool,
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

/// Pure, conservative evaluation. Only two independently executed markers over a stable
/// marker-free control pair can yield [`Confidence::Confirmed`].
pub fn evaluate(candidate: &CandidateObservation) -> Assessment {
    let (Some(baseline), Some(control)) = (&candidate.baseline, &candidate.control) else {
        return assessment(Outcome::Unassessed, Confidence::Unassessed);
    };
    if !baseline.complete
        || !control.complete
        || baseline.body_hash.is_none()
        || control.body_hash.is_none()
        || candidate.tests.len() != 2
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
        || baseline.context.is_some()
        || control.context.is_some()
        || baseline.oracle_fired
        || control.oracle_fired
        || baseline.csp_violation
        || control.csp_violation
    {
        return assessment(Outcome::Inconclusive, Confidence::Inconclusive);
    }
    // Error pages can reflect too; confirmation needs the baseline status on every test,
    // never a redirect whose body a browser does not render.
    if (300..400).contains(&baseline.status) {
        return assessment(Outcome::Unassessed, Confidence::Unassessed);
    }
    if candidate
        .tests
        .iter()
        .any(|test| test.status != baseline.status)
    {
        return assessment(Outcome::Inconclusive, Confidence::Inconclusive);
    }
    if candidate
        .tests
        .iter()
        .any(|test| test.payload_present && test.body_hash == baseline.body_hash)
    {
        // A response containing the exact payload cannot share a body hash with a
        // marker-free control; such a stored row is internally contradictory.
        return assessment(Outcome::Inconclusive, Confidence::Inconclusive);
    }
    let present = candidate
        .tests
        .iter()
        .filter(|test| test.payload_present)
        .count();
    let fired = candidate
        .tests
        .iter()
        .filter(|test| test.oracle_fired)
        .count();
    let csp = candidate.tests.iter().any(|test| test.csp_violation);
    if csp && fired == 0 {
        return assessment(Outcome::BlockedCsp, Confidence::Unconfirmed);
    }
    if present == 0 {
        return match fired {
            2 => assessment(Outcome::DomExecuted, Confidence::Confirmed),
            1 => assessment(Outcome::PartialExecution, Confidence::Unconfirmed),
            _ => assessment(Outcome::NotReflected, Confidence::Unconfirmed),
        };
    }
    let executable = candidate.tests.iter().enumerate().all(|(index, test)| {
        test.payload_present
            && test
                .context
                .is_some_and(|context| executable(expected_kind(index, context), context))
    });
    if present == 2 && executable {
        return match fired {
            2 => assessment(Outcome::Executed, Confidence::Confirmed),
            1 => assessment(Outcome::PartialExecution, Confidence::Unconfirmed),
            _ => assessment(Outcome::ReflectedUnexecuted, Confidence::Unconfirmed),
        };
    }
    if fired == 2 {
        // Both markers ran but at least one payload was not proven executable from the
        // served bytes (for example attribute-only or escaped reflection). The confirmation
        // rule is conjunctive, so this stays unconfirmed.
        return assessment(Outcome::Reflected, Confidence::Unconfirmed);
    }
    assessment(Outcome::Reflected, Confidence::Unconfirmed)
}

fn assessment(outcome: Outcome, confidence: Confidence) -> Assessment {
    Assessment {
        outcome,
        confidence,
    }
}

/// Recomputable context label. The tag-context test is the primary label; the
/// attribute-break test is used when the tag-context observation has no context.
fn context_label(candidate: &CandidateObservation) -> Option<Context> {
    candidate
        .tests
        .get(1)
        .and_then(|test| test.context)
        .or_else(|| candidate.tests.first().and_then(|test| test.context))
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
    pub context: Option<Context>,
    pub baseline: Option<Observation>,
    pub control: Option<Observation>,
    pub tests: Vec<Observation>,
    pub oracle_observations: usize,
    pub csp_observations: usize,
    pub evidence_hash: String,
    /// Bounded, redacted exchange for the confirming (or last complete) execution probe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_exchange: Option<crate::model::HttpExchange>,
}

impl Row {
    pub fn assess(path: &str, name: &str, candidate: &CandidateObservation) -> Self {
        let assessment = evaluate(candidate);
        let oracle_observations = candidate
            .tests
            .iter()
            .filter(|test| test.oracle_fired)
            .count();
        let csp_observations = candidate
            .tests
            .iter()
            .filter(|test| test.csp_violation)
            .count();
        Self {
            path: path.into(),
            name: name.into(),
            placement: Placement::Query,
            outcome: assessment.outcome,
            confidence: assessment.confidence,
            context: context_label(candidate),
            baseline: candidate.baseline.clone(),
            control: candidate.control.clone(),
            tests: candidate.tests.clone(),
            oracle_observations,
            csp_observations,
            evidence_hash: evidence(
                path,
                name,
                candidate,
                assessment,
                context_label(candidate),
                oracle_observations,
                csp_observations,
            ),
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

fn context_label_name(context: Option<Context>) -> &'static str {
    context.map(Context::key).unwrap_or("")
}

fn observation_part_value(observation: &Observation) -> String {
    format!(
        "{}:{}:{}:{}:{}:{}:{}:{}",
        observation.status,
        observation.body_hash.as_deref().unwrap_or(""),
        observation.length,
        u8::from(observation.complete),
        u8::from(observation.payload_present),
        context_label_name(observation.context),
        u8::from(observation.oracle_fired),
        u8::from(observation.csp_violation)
    )
}

fn evidence(
    path: &str,
    name: &str,
    candidate: &CandidateObservation,
    assessment: Assessment,
    context: Option<Context>,
    oracle_observations: usize,
    csp_observations: usize,
) -> String {
    let tests = candidate
        .tests
        .iter()
        .map(observation_part_value)
        .collect::<Vec<_>>()
        .join(",");
    crate::operations::hash(
        format!(
            "{path}\0{name}\0query\0{}\0{}\0{tests}\0{}\0{oracle_observations}\0{csp_observations}\0{:?}\0{:?}",
            observation_part(&candidate.baseline),
            observation_part(&candidate.control),
            context_label_name(context),
            assessment.outcome,
            assessment.confidence
        )
        .as_bytes(),
    )
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Xss {
    /// Eligible GET query insertion points observed in the retained inventory.
    pub candidates: usize,
    /// Rows with complete baseline, control and both independent test observations.
    pub evaluated: usize,
    /// Eligible candidates that were not probed because of limits or cancellation.
    pub omitted: usize,
    /// Rows where both independent markers executed with stable controls.
    pub confirmed: usize,
    pub rows: Vec<Row>,
}

impl Xss {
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
            return Err("Invalid XSS execution envelope".into());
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
                || row.oracle_observations > MAX_ORACLE_OBSERVATIONS
                || row.csp_observations > MAX_ORACLE_OBSERVATIONS
                || row
                    .http_exchange
                    .as_ref()
                    .is_some_and(|exchange| exchange.validate().is_err())
            {
                return Err("Invalid XSS execution insertion point".into());
            }
            for observation in row.baseline.iter().chain(&row.control) {
                if !valid_observation(observation)
                    || observation.payload_present
                    || observation.context.is_some()
                    || observation.oracle_fired
                    || observation.csp_violation
                {
                    return Err("Invalid XSS control observation".into());
                }
            }
            for test in &row.tests {
                if !valid_observation(test) || test.payload_present != test.context.is_some() {
                    return Err("Invalid XSS test observation".into());
                }
            }
            let candidate = CandidateObservation {
                baseline: row.baseline.clone(),
                control: row.control.clone(),
                tests: row.tests.clone(),
            };
            let expected = evaluate(&candidate);
            let context = context_label(&candidate);
            let oracle_observations = candidate
                .tests
                .iter()
                .filter(|test| test.oracle_fired)
                .count();
            let csp_observations = candidate
                .tests
                .iter()
                .filter(|test| test.csp_violation)
                .count();
            if row.outcome != expected.outcome
                || row.confidence != expected.confidence
                || row.context != context
                || row.oracle_observations != oracle_observations
                || row.csp_observations != csp_observations
                || row.evidence_hash
                    != evidence(
                        &row.path,
                        &row.name,
                        &candidate,
                        expected,
                        context,
                        oracle_observations,
                        csp_observations,
                    )
            {
                return Err("XSS execution outcome differs from its observations".into());
            }
            if complete(&candidate) {
                evaluated += 1;
            }
            if row.confidence == Confidence::Confirmed {
                confirmed += 1;
            }
        }
        if self.evaluated != evaluated || self.confirmed != confirmed {
            return Err("XSS execution counters differ from retained rows".into());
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
            .body_hash
            .as_ref()
            .is_none_or(|hash| digest(hash))
}

fn digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The inert bootstrap installed before any page script runs. It exposes `cumoXss`, accepts
/// only a bounded lowercase hex marker, and reports CSP violations. It never reads DOM text,
/// cookies or storage and performs no network I/O.
#[cfg(test)]
pub fn oracle_bootstrap(binding: &str) -> String {
    crate::chromium::oracle_bootstrap(binding)
}

#[derive(Clone, Debug, Default)]
pub struct Usage {
    pub requests: usize,
    pub bytes: usize,
    pub unknown: usize,
    pub failures: usize,
}

#[derive(Clone, Debug)]
pub struct Execution {
    pub observation: Observation,
    pub usage: Usage,
    pub stop: Option<&'static str>,
    /// Bounded exchange for the navigated document request, when it was complete.
    pub http_exchange: Option<crate::model::HttpExchange>,
}

struct ExecutionHandler<'a> {
    endpoint: Endpoint<'a>,
    config: &'a Config,
    origin: String,
    path: String,
    root: String,
    expected_marker: String,
    payload_text: String,
    deadline: Instant,
    active: &'a mut dyn FnMut() -> bool,
    requests_left: usize,
    bytes_left: usize,
    requests: usize,
    bytes: usize,
    unknown: usize,
    failures: usize,
    subresources: usize,
    document: Option<Observation>,
    document_exchange: Option<crate::model::HttpExchange>,
    reached: bool,
    navigated: bool,
    oracle_fired: bool,
    oracle_observations: usize,
    unexpected_observations: usize,
    csp_violation: bool,
    csp_observations: usize,
    stop: Option<&'static str>,
}

impl ExecutionHandler<'_> {
    fn denied(&mut self, reason: &'static str) {
        if self.stop.is_none() {
            self.stop = Some(reason);
        }
    }
}

/// Label one resource that may be fulfilled for the execution probe.
fn same_origin_path(origin: &str, url: &str) -> Option<String> {
    let rest = url.strip_prefix(origin)?;
    if !rest.starts_with('/') || rest.starts_with("//") || rest.contains(['#', '\\', '\0']) {
        return None;
    }
    if rest.len() > 1024 || !rest.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    Some(rest.into())
}

fn same_path(left: &str, right: &str) -> bool {
    left.len() == right.len()
        && left
            .bytes()
            .zip(right.bytes())
            .all(|(a, b)| a.eq_ignore_ascii_case(&b))
}

impl Handler for ExecutionHandler<'_> {
    fn oracle_binding(&self) -> Option<&'static str> {
        Some(ORACLE_GLOBAL)
    }
    fn oracle(&mut self, marker: &str, csp: bool) {
        if csp {
            if self.csp_observations < MAX_ORACLE_OBSERVATIONS {
                self.csp_observations += 1;
                self.csp_violation = true;
            }
            return;
        }
        if marker == self.expected_marker {
            if self.oracle_observations < MAX_ORACLE_OBSERVATIONS {
                self.oracle_observations += 1;
                self.oracle_fired = true;
            }
        } else {
            self.unexpected_observations += 1;
        }
    }
    fn allow_popups(&self) -> bool {
        false
    }
    fn allow_workers(&self) -> bool {
        false
    }
    fn active(&mut self) -> bool {
        if !(self.active)() {
            self.denied("cancelled");
            return false;
        }
        if Instant::now() >= self.deadline {
            self.denied("deadline");
            return false;
        }
        true
    }
    fn next_navigation(&mut self) -> Option<String> {
        if self.navigated {
            return None;
        }
        self.navigated = true;
        Some(format!("{}{}", self.origin, self.path))
    }
    fn begin_state(&mut self, _sequence: usize, _source: &str) {}
    fn request(
        &mut self,
        url: &str,
        method: &str,
        resource: &str,
        context: &str,
    ) -> Option<Fulfillment> {
        if context == "worker" {
            self.denied("worker_denied");
            return None;
        }
        if method != "GET" {
            self.denied("method_denied");
            return None;
        }
        let relative = same_origin_path(&self.origin, url)?;
        let document = resource == "Document";
        if document {
            if self.document.is_some() {
                self.denied("extra_document");
                return None;
            }
            if !same_path(&relative, &self.path) {
                self.denied("document_scope");
                return None;
            }
        } else {
            if self.subresources >= MAX_SUBRESOURCES {
                self.denied("subresource_limit");
                return None;
            }
            let route = relative.split('?').next().unwrap_or("/");
            if !in_scope(&self.root, route)
                || !policy::allows(self.config, route)
                || relative.contains(['%', '\\', '#'])
            {
                self.denied("subresource_scope");
                return None;
            }
            self.subresources += 1;
        }
        if self.requests >= self.requests_left {
            self.denied("budget");
            return None;
        }
        let remaining = self.bytes_left.saturating_sub(self.bytes);
        if remaining < 1024 {
            self.denied("budget");
            return None;
        }
        let bound = remaining.min(MAX_BODY_BYTES);
        self.requests += 1;
        let endpoint = self.endpoint;
        let deadline = self.deadline;
        let response = crate::native_http::browser_resource(
            endpoint,
            &relative,
            bound,
            deadline,
            &mut *self.active,
        );
        let response = match response {
            Ok(response) => response,
            Err(_) => {
                self.failures += 1;
                self.unknown += bound;
                if self.stop.is_none() {
                    self.stop = Some("transport");
                }
                return None;
            }
        };
        self.bytes += response.collected_bytes;
        if self.bytes > self.bytes_left {
            self.denied("budget");
            return None;
        }
        let encoded = response.ambiguous.contains("content-encoding")
            || response
                .headers
                .get("content-encoding")
                .is_some_and(|value| !value.eq_ignore_ascii_case("identity"));
        let ambiguous = !response.ambiguous.is_empty();
        let redirect =
            (300..400).contains(&response.status) || response.headers.contains_key("location");
        let complete = !encoded && !ambiguous && !redirect;
        let context_hint = if document && complete {
            classify(&response.body, &self.payload_text)
        } else {
            None
        };
        if document {
            self.document = Some(Observation {
                status: response.status,
                body_hash: complete.then(|| crate::operations::hash(&response.body)),
                length: response.body.len(),
                complete,
                payload_present: context_hint.is_some(),
                context: context_hint,
                oracle_fired: false,
                csp_violation: false,
            });
            if complete {
                // The reflected document contains the raw inert payload; retain only the
                // request/response envelope and digest so no payload text is persisted.
                self.document_exchange = Some(super::evidence::build_with_body_policy(
                    "GET", &self.path, &response, false,
                ));
            }
        }
        if !complete {
            self.denied("incomplete");
            return None;
        }
        let mut headers = response
            .headers
            .iter()
            .filter(|(key, _)| {
                ![
                    "connection",
                    "transfer-encoding",
                    "content-length",
                    "keep-alive",
                    "proxy-authenticate",
                    "proxy-authorization",
                    "upgrade",
                    "trailer",
                    "te",
                    "set-cookie",
                    "location",
                    "refresh",
                ]
                .contains(&key.as_str())
            })
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect::<Vec<_>>();
        if document && !headers.iter().any(|(name, _)| name == "content-type") {
            headers.push(("Content-Type".into(), "text/html; charset=utf-8".into()));
        }
        headers.push(("Content-Length".into(), response.body.len().to_string()));
        Some(Fulfillment {
            status: response.status,
            headers,
            body: response.body,
        })
    }
    fn event(&mut self, _source: &str, _url: &str) {}
    fn snapshot(&mut self, _sequence: usize, url: &str, _snapshot: &Snapshot) {
        if same_origin_path(&self.origin, url.split('#').next().unwrap_or(url))
            .is_some_and(|relative| same_path(&relative, &self.path))
        {
            self.reached = true;
        } else {
            self.denied("document_scope");
        }
    }
    fn interaction_allowed(&mut self, _href: &str, _label: &str) -> bool {
        false
    }
}

fn in_scope(root: &str, path: &str) -> bool {
    root.is_empty() || path == root || path.starts_with(&format!("{root}/"))
}

/// Run one isolated renderer for ONE scoped same-origin GET probe URL. The handler only
/// fulfils document/subresource GETs for the exact pinned origin through the native
/// transport; every other origin, method, worker, popup and redirect is denied. The renderer
/// uses the existing egress restriction, watchdog, profile teardown and deadline.
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute(
    endpoint: Endpoint<'_>,
    config: &Config,
    origin: &str,
    root: &str,
    path: &str,
    payload: &Payload,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
    requests_left: usize,
    bytes_left: usize,
) -> Execution {
    let limits = Limits {
        states: 1,
        interactions: 0,
        settle_ms: config.browser.settle_ms,
        memory_mib: config.browser.max_memory_mib,
        cpu_seconds: config.browser.max_cpu_seconds,
    };
    let mut handler = ExecutionHandler {
        endpoint,
        config,
        origin: origin.into(),
        path: path.into(),
        root: root.into(),
        expected_marker: payload.marker.clone(),
        payload_text: payload.text.clone(),
        deadline,
        active,
        requests_left,
        bytes_left,
        requests: 0,
        bytes: 0,
        unknown: 0,
        failures: 0,
        subresources: 0,
        document: None,
        document_exchange: None,
        reached: false,
        navigated: false,
        oracle_fired: false,
        oracle_observations: 0,
        unexpected_observations: 0,
        csp_violation: false,
        csp_observations: 0,
        stop: None,
    };
    let outcome = Driver::run(&mut handler, limits, deadline);
    let mut observation = handler.document.clone().unwrap_or(Observation {
        status: 0,
        body_hash: None,
        length: 0,
        complete: false,
        payload_present: false,
        context: None,
        oracle_fired: false,
        csp_violation: false,
    });
    observation.oracle_fired = handler.oracle_fired;
    observation.csp_violation = handler.csp_violation;
    if !handler.reached || outcome.stop != Stop::Complete {
        // Oracle timeouts and renderer failures never establish a complete observation.
        observation.complete = false;
    }
    Execution {
        observation,
        usage: Usage {
            requests: handler.requests,
            bytes: handler.bytes,
            unknown: handler.unknown,
            failures: handler.failures,
        },
        http_exchange: handler.document_exchange,
        stop: handler.stop.or(match outcome.stop {
            Stop::Complete => None,
            Stop::Cancelled => Some("cancelled"),
            Stop::Deadline => Some("deadline"),
            Stop::Protocol => Some("protocol"),
            Stop::Unsupported(_) => Some("unsupported"),
            Stop::Unavailable => Some("unavailable"),
            Stop::Memory => Some("memory"),
            Stop::Cpu => Some("cpu"),
            Stop::Profile => Some("profile"),
            Stop::ProcessLimit => Some("process_limit"),
            Stop::EventLimit => Some("event_limit"),
            Stop::Initialization => Some("initialization"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation(status: u16, complete: bool) -> Observation {
        Observation {
            status,
            body_hash: complete.then(|| crate::operations::hash(b"stable")),
            length: 6,
            complete,
            payload_present: false,
            context: None,
            oracle_fired: false,
            csp_violation: false,
        }
    }

    fn test_observation(context: Context, oracle: bool, csp: bool) -> Observation {
        Observation {
            status: 200,
            body_hash: Some(crate::operations::hash(b"test")),
            length: 4,
            complete: true,
            payload_present: true,
            context: Some(context),
            oracle_fired: oracle,
            csp_violation: csp,
        }
    }

    #[test]
    fn payloads_use_unique_hex_markers_and_only_the_oracle() {
        let (first, second) = payloads("nonce", 3);
        assert_ne!(first.marker, second.marker);
        for payload in [&first, &second] {
            assert_eq!(payload.marker.len(), MARKER_HEX_LEN);
            assert!(payload.marker.bytes().all(|b| b.is_ascii_hexdigit()));
            assert!(
                payload
                    .text
                    .contains(&format!("cumoXss('{}')", payload.marker))
            );
            for forbidden in [
                "fetch(",
                "XMLHttpRequest",
                "document.cookie",
                "localStorage",
                "sendBeacon",
                "location=",
            ] {
                assert!(!payload.text.contains(forbidden));
            }
        }
        assert!(first.text.starts_with("\"><img"));
        assert!(second.text.starts_with("<img"));
    }

    #[test]
    fn oracle_bootstrap_is_inert_and_bounded() {
        let script = oracle_bootstrap("cumoXss");
        assert!(script.contains("\"cumoXss\""));
        assert!(script.contains("securitypolicyviolation"));
        assert!(script.contains("[0-9a-f]{1,64}"));
        for forbidden in [
            "cookie",
            "localStorage",
            "sessionStorage",
            "document.body",
            "innerHTML",
            "fetch(",
            "XMLHttpRequest",
        ] {
            assert!(!script.contains(forbidden), "{forbidden}");
        }
    }

    #[test]
    fn classifier_reaches_executable_positions_only() {
        let (attribute, tag) = payloads("nonce", 1);
        assert_eq!(
            classify(format!("<div>{}</div>", tag.text).as_bytes(), &tag.text),
            Some(Context::ElementMarkup)
        );
        assert_eq!(
            classify(
                format!("<input value=\"{}\">", attribute.text).as_bytes(),
                &attribute.text
            ),
            // The added quote detail now labels the enclosing double-quoted value; the
            // previous generic label was `attribute`.
            Some(Context::AttributeDoubleQuoted)
        );
        assert_eq!(
            classify(
                format!("<input value=\"{}\">", tag.text).as_bytes(),
                &tag.text
            ),
            Some(Context::AttributeDoubleQuoted)
        );
        assert_eq!(
            classify(
                format!("<script>var v=\"{}\";</script>", tag.text).as_bytes(),
                &tag.text
            ),
            // A script string literal is now distinguished from other raw-text elements.
            Some(Context::ScriptString)
        );
        assert_eq!(
            classify(format!("<!-- {} -->", tag.text).as_bytes(), &tag.text),
            Some(Context::Comment)
        );
        let escaped = "&lt;img src=x onerror=&quot;cumoXss(&#39;x&#39;)&quot;&gt;";
        assert_eq!(classify(escaped.as_bytes(), &tag.text), None);
    }

    #[test]
    fn executable_matrix_is_conservative() {
        assert!(executable(
            PayloadKind::AttributeBreak,
            Context::ElementMarkup
        ));
        assert!(executable(PayloadKind::AttributeBreak, Context::Attribute));
        assert!(!executable(PayloadKind::AttributeBreak, Context::RawText));
        assert!(executable(PayloadKind::TagContext, Context::ElementMarkup));
        assert!(!executable(PayloadKind::TagContext, Context::Attribute));
        assert!(!executable(PayloadKind::TagContext, Context::Comment));
        assert!(!executable(PayloadKind::TagContext, Context::Cdata));
        assert!(!executable(PayloadKind::TagContext, Context::Other));
    }

    #[test]
    fn payload_context_matrix_positives_and_negatives() {
        for context in [
            Context::AttributeDoubleQuoted,
            Context::AttributeSingleQuoted,
            Context::AttributeUnquoted,
        ] {
            assert!(executable(PayloadKind::AttributeBreak, context));
            assert!(!executable(PayloadKind::TagContext, context));
            assert!(!executable(PayloadKind::AlternativeTag, context));
            assert!(!executable(PayloadKind::ScriptStringBreakout, context));
            assert!(!executable(PayloadKind::EventHandlerInjection, context));
            assert!(!executable(PayloadKind::UrlScheme, context));
        }
        assert!(executable(
            PayloadKind::ScriptStringBreakout,
            Context::ScriptString
        ));
        assert!(!executable(
            PayloadKind::ScriptStringBreakout,
            Context::RawText
        ));
        assert!(!executable(
            PayloadKind::ScriptStringBreakout,
            Context::ElementMarkup
        ));
        assert!(executable(
            PayloadKind::EventHandlerInjection,
            Context::EventHandler
        ));
        assert!(!executable(
            PayloadKind::EventHandlerInjection,
            Context::ElementMarkup
        ));
        assert!(executable(PayloadKind::UrlScheme, Context::Url));
        assert!(!executable(PayloadKind::UrlScheme, Context::Attribute));
        assert!(executable(
            PayloadKind::AlternativeTag,
            Context::ElementMarkup
        ));
        assert!(!executable(PayloadKind::AlternativeTag, Context::Url));
        for context in [
            Context::ElementMarkup,
            Context::Attribute,
            Context::AttributeDoubleQuoted,
            Context::AttributeSingleQuoted,
            Context::AttributeUnquoted,
            Context::ScriptString,
            Context::EventHandler,
            Context::Url,
        ] {
            for kind in [
                PayloadKind::AttributeBreak,
                PayloadKind::TagContext,
                PayloadKind::ScriptStringBreakout,
                PayloadKind::EventHandlerInjection,
                PayloadKind::UrlScheme,
                PayloadKind::AlternativeTag,
            ] {
                // The family/context mapping is exact: no payload is accepted outside the
                // position it was generated for.
                assert_eq!(
                    executable(kind, context),
                    match kind {
                        PayloadKind::AttributeBreak => matches!(
                            context,
                            Context::ElementMarkup
                                | Context::Attribute
                                | Context::AttributeDoubleQuoted
                                | Context::AttributeSingleQuoted
                                | Context::AttributeUnquoted
                        ),
                        PayloadKind::TagContext | PayloadKind::AlternativeTag =>
                            context == Context::ElementMarkup,
                        PayloadKind::ScriptStringBreakout => context == Context::ScriptString,
                        PayloadKind::EventHandlerInjection => context == Context::EventHandler,
                        PayloadKind::UrlScheme => context == Context::Url,
                    }
                );
            }
        }
    }

    #[test]
    fn context_payloads_are_deterministic_distinct_and_inert() {
        let contexts = [
            None,
            Some(Context::ElementMarkup),
            Some(Context::Attribute),
            Some(Context::AttributeDoubleQuoted),
            Some(Context::AttributeSingleQuoted),
            Some(Context::AttributeUnquoted),
            Some(Context::ScriptString),
            Some(Context::EventHandler),
            Some(Context::Url),
            Some(Context::RawText),
            Some(Context::Comment),
            Some(Context::Cdata),
            Some(Context::Other),
        ];
        for context in contexts {
            let (first, second) = payloads_for(context, "nonce", 2);
            let (first_again, second_again) = payloads_for(context, "nonce", 2);
            assert_eq!(first.text, first_again.text);
            assert_eq!(second.text, second_again.text);
            assert_eq!(first.marker, first_again.marker);
            assert_eq!(second.marker, second_again.marker);
            assert_ne!(first.marker, second.marker);
            assert_ne!(first.text, second.text);
            for payload in [&first, &second] {
                assert_eq!(payload.marker.len(), MARKER_HEX_LEN);
                assert!(payload.marker.bytes().all(|b| b.is_ascii_hexdigit()));
                assert!(
                    payload
                        .text
                        .contains(&format!("cumoXss('{}')", payload.marker)),
                    "{}",
                    payload.text
                );
                for forbidden in [
                    "http://",
                    "https://",
                    "document.cookie",
                    "fetch(",
                    "XMLHttpRequest",
                    "localStorage",
                    "sessionStorage",
                    "sendBeacon",
                ] {
                    assert!(
                        !payload.text.contains(forbidden),
                        "{}: {}",
                        forbidden,
                        payload.text
                    );
                }
            }
        }
    }

    #[test]
    fn detailed_context_payloads_use_the_expected_family() {
        let (first, second) = payloads_for(Some(Context::ScriptString), "n", 0);
        assert!(first.text.starts_with("\";"));
        assert!(first.text.ends_with(";//"));
        assert!(second.text.starts_with("';"));
        assert_eq!(first.kind, PayloadKind::ScriptStringBreakout);

        let (first, _) = payloads_for(Some(Context::EventHandler), "n", 0);
        assert_eq!(first.kind, PayloadKind::EventHandlerInjection);
        assert!(!first.text.contains('<'));
        assert!(!first.text.contains('>'));

        let (first, _) = payloads_for(Some(Context::Url), "n", 0);
        assert_eq!(first.kind, PayloadKind::UrlScheme);
        assert!(first.text.starts_with("javascript:"));

        let (first, second) = payloads_for(Some(Context::AttributeSingleQuoted), "n", 0);
        assert_eq!(first.kind, PayloadKind::AttributeBreak);
        assert!(first.text.starts_with("'><"));
        assert!(second.text.starts_with("'><"));

        let (first, second) = payloads_for(Some(Context::AttributeUnquoted), "n", 0);
        assert_eq!(first.kind, PayloadKind::AttributeBreak);
        assert!(first.text.starts_with(' '));
        assert!(second.text.starts_with(' '));

        let (first, second) = payloads_for(Some(Context::ElementMarkup), "n", 0);
        assert_eq!(first.kind, PayloadKind::AlternativeTag);
        assert_eq!(second.kind, PayloadKind::AlternativeTag);
        assert!(first.text.starts_with("<svg"));
        assert!(second.text.starts_with("<details"));
        for tag in ["<svg", "<details", "<math", "<video", "<audio"] {
            let generated = (0..ALTERNATIVE_TAGS.len())
                .map(|index| payloads_for(Some(Context::ElementMarkup), "n", index))
                .any(|(first, second)| first.text.starts_with(tag) || second.text.starts_with(tag));
            assert!(generated, "missing alternative tag {tag}");
        }
    }

    #[test]
    fn targeted_families_cover_executable_contexts_only() {
        for context in [
            Context::ElementMarkup,
            Context::AttributeDoubleQuoted,
            Context::AttributeSingleQuoted,
            Context::AttributeUnquoted,
            Context::ScriptString,
            Context::EventHandler,
            Context::Url,
        ] {
            assert!(has_targeted_family(context), "{context:?}");
        }
        for context in [
            // Executable as a label but without a trustworthy quote state.
            Context::Attribute,
            Context::RawText,
            Context::Comment,
            Context::Cdata,
            Context::Other,
        ] {
            assert!(!has_targeted_family(context), "{context:?}");
            let (first, second) = payloads_for(Some(context), "nonce", 2);
            let (legacy_first, legacy_second) = payloads("nonce", 2);
            // No targeted family means the exact legacy pair is preserved.
            assert_eq!(first.text, legacy_first.text);
            assert_eq!(second.text, legacy_second.text);
            assert_eq!(first.marker, legacy_first.marker);
            assert_eq!(second.marker, legacy_second.marker);
        }
    }

    #[test]
    fn script_string_oracle_execution_confirms_only_when_classified() {
        let plain = observation(200, true);
        let confirmed = evaluate(&CandidateObservation {
            baseline: Some(plain.clone()),
            control: Some(plain.clone()),
            tests: vec![
                test_observation(Context::ScriptString, true, false),
                test_observation(Context::ScriptString, true, false),
            ],
        });
        assert_eq!(confirmed.outcome, Outcome::Executed);
        assert_eq!(confirmed.confidence, Confidence::Confirmed);
        let wrong_context = evaluate(&CandidateObservation {
            baseline: Some(plain.clone()),
            control: Some(plain.clone()),
            tests: vec![
                test_observation(Context::ScriptString, true, false),
                test_observation(Context::Comment, true, false),
            ],
        });
        // Both markers fired but one payload was classified in a non-executable comment
        // position, so the conjunctive confirmation rule keeps the row unconfirmed.
        assert_eq!(wrong_context.confidence, Confidence::Unconfirmed);
        let reflected_only = evaluate(&CandidateObservation {
            baseline: Some(plain.clone()),
            control: Some(plain),
            tests: vec![
                test_observation(Context::ScriptString, false, false),
                test_observation(Context::ScriptString, false, false),
            ],
        });
        assert_eq!(reflected_only.outcome, Outcome::ReflectedUnexecuted);
        assert_eq!(reflected_only.confidence, Confidence::Unconfirmed);
    }

    #[test]
    fn both_executed_markers_confirm_and_one_does_not() {
        let plain = observation(200, true);
        let confirmed = evaluate(&CandidateObservation {
            baseline: Some(plain.clone()),
            control: Some(plain.clone()),
            tests: vec![
                test_observation(Context::Attribute, true, false),
                test_observation(Context::ElementMarkup, true, false),
            ],
        });
        assert_eq!(confirmed.outcome, Outcome::Executed);
        assert_eq!(confirmed.confidence, Confidence::Confirmed);
        let one = evaluate(&CandidateObservation {
            baseline: Some(plain.clone()),
            control: Some(plain.clone()),
            tests: vec![
                test_observation(Context::Attribute, true, false),
                test_observation(Context::ElementMarkup, false, false),
            ],
        });
        assert_eq!(one.outcome, Outcome::PartialExecution);
        assert_eq!(one.confidence, Confidence::Unconfirmed);
    }

    #[test]
    fn near_misses_never_confirm() {
        let plain = observation(200, true);
        let attribute_only = evaluate(&CandidateObservation {
            baseline: Some(plain.clone()),
            control: Some(plain.clone()),
            tests: vec![
                test_observation(Context::Attribute, false, false),
                test_observation(Context::Attribute, false, false),
            ],
        });
        assert_eq!(attribute_only.outcome, Outcome::Reflected);
        assert_eq!(attribute_only.confidence, Confidence::Unconfirmed);
        let escaped = evaluate(&CandidateObservation {
            baseline: Some(plain.clone()),
            control: Some(plain.clone()),
            tests: vec![observation(200, true), observation(200, true)],
        });
        assert_eq!(escaped.outcome, Outcome::NotReflected);
        let unstable = evaluate(&CandidateObservation {
            baseline: Some(observation(200, true)),
            control: Some(observation(200, false)),
            tests: vec![test_observation(Context::ElementMarkup, true, false); 2],
        });
        assert_eq!(unstable.outcome, Outcome::Unassessed);
        let differing = evaluate(&CandidateObservation {
            baseline: Some(observation(200, true)),
            control: Some(Observation {
                body_hash: Some(crate::operations::hash(b"other")),
                length: 5,
                ..observation(200, true)
            }),
            tests: vec![test_observation(Context::ElementMarkup, true, false); 2],
        });
        assert_eq!(differing.outcome, Outcome::Unstable);
        assert_eq!(differing.confidence, Confidence::Inconclusive);
    }

    #[test]
    fn csp_blocked_and_dom_execution_are_classified() {
        let plain = observation(200, true);
        let blocked = evaluate(&CandidateObservation {
            baseline: Some(plain.clone()),
            control: Some(plain.clone()),
            tests: vec![
                test_observation(Context::ElementMarkup, false, true),
                test_observation(Context::ElementMarkup, false, true),
            ],
        });
        assert_eq!(blocked.outcome, Outcome::BlockedCsp);
        assert_eq!(blocked.confidence, Confidence::Unconfirmed);
        let dom = evaluate(&CandidateObservation {
            baseline: Some(plain.clone()),
            control: Some(plain.clone()),
            tests: vec![
                Observation {
                    payload_present: false,
                    context: None,
                    oracle_fired: true,
                    ..observation(200, true)
                },
                Observation {
                    payload_present: false,
                    context: None,
                    oracle_fired: true,
                    ..observation(200, true)
                },
            ],
        });
        assert_eq!(dom.outcome, Outcome::DomExecuted);
        assert_eq!(dom.confidence, Confidence::Confirmed);
        let dom_one = evaluate(&CandidateObservation {
            baseline: Some(plain.clone()),
            control: Some(plain.clone()),
            tests: vec![
                Observation {
                    oracle_fired: true,
                    ..observation(200, true)
                },
                observation(200, true),
            ],
        });
        assert_eq!(dom_one.outcome, Outcome::PartialExecution);
        assert_eq!(dom_one.confidence, Confidence::Unconfirmed);
    }

    #[test]
    fn incomplete_encoded_or_status_mismatched_observations_never_confirm() {
        let plain = observation(200, true);
        for test in [
            Observation {
                complete: false,
                body_hash: None,
                ..test_observation(Context::ElementMarkup, true, false)
            },
            Observation {
                status: 500,
                ..test_observation(Context::ElementMarkup, true, false)
            },
        ] {
            let result = evaluate(&CandidateObservation {
                baseline: Some(plain.clone()),
                control: Some(plain.clone()),
                tests: vec![test, test_observation(Context::ElementMarkup, true, false)],
            });
            assert_ne!(result.confidence, Confidence::Confirmed);
        }
    }

    #[test]
    fn executed_reflection_on_a_stable_error_page_confirms_but_redirects_never_do() {
        let tests = |status| {
            vec![
                Observation {
                    status,
                    ..test_observation(Context::Attribute, true, false)
                },
                Observation {
                    status,
                    ..test_observation(Context::ElementMarkup, true, false)
                },
            ]
        };
        let not_found = evaluate(&CandidateObservation {
            baseline: Some(observation(404, true)),
            control: Some(observation(404, true)),
            tests: tests(404),
        });
        assert_eq!(not_found.outcome, Outcome::Executed);
        assert_eq!(not_found.confidence, Confidence::Confirmed);
        let mismatched = evaluate(&CandidateObservation {
            baseline: Some(observation(404, true)),
            control: Some(observation(404, true)),
            tests: tests(500),
        });
        assert_eq!(mismatched.confidence, Confidence::Inconclusive);
        let redirect = evaluate(&CandidateObservation {
            baseline: Some(observation(302, true)),
            control: Some(observation(302, true)),
            tests: tests(302),
        });
        assert_eq!(redirect.confidence, Confidence::Unassessed);
    }

    #[test]
    fn ledger_validation_recomputes_and_rejects_forgery() {
        let plain = observation(200, true);
        let row = Row::assess(
            "/search",
            "q",
            &CandidateObservation {
                baseline: Some(plain.clone()),
                control: Some(plain.clone()),
                tests: vec![
                    test_observation(Context::Attribute, true, false),
                    test_observation(Context::ElementMarkup, true, false),
                ],
            },
        );
        assert_eq!(row.confidence, Confidence::Confirmed);
        let ledger = Xss {
            candidates: 1,
            evaluated: 1,
            omitted: 0,
            confirmed: 1,
            rows: vec![row.clone()],
        };
        assert!(ledger.validate(|_| true).is_ok());
        assert!(ledger.validate(|_| false).is_err());
        let mut forged = ledger.clone();
        forged.rows[0].tests[1] = test_observation(Context::ElementMarkup, false, false);
        assert!(forged.validate(|_| true).is_err());
        let mut tampered = ledger.clone();
        tampered.rows[0].oracle_observations = 0;
        assert!(tampered.validate(|_| true).is_err());
        let mut reassessed = ledger.clone();
        reassessed.rows[0].tests.pop();
        assert!(reassessed.validate(|_| true).is_err());
        let mut hash = ledger;
        hash.rows[0].evidence_hash = "short".into();
        assert!(hash.validate(|_| true).is_err());
    }

    #[test]
    fn row_round_trips_without_payload_or_body_bytes() {
        let plain = observation(200, true);
        let row = Row::assess(
            "/search",
            "q",
            &CandidateObservation {
                baseline: Some(plain.clone()),
                control: Some(plain),
                tests: vec![
                    test_observation(Context::Attribute, true, false),
                    test_observation(Context::ElementMarkup, true, false),
                ],
            },
        );
        let encoded = serde_json::to_string(&row).unwrap();
        assert!(!encoded.contains("cumoXss"));
        assert!(!encoded.contains("<img"));
        let restored: Row = serde_json::from_str(&encoded).unwrap();
        assert_eq!(restored.outcome, row.outcome);
        assert_eq!(restored.evidence_hash, row.evidence_hash);
    }
}
