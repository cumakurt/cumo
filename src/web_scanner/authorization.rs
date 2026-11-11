// SPDX-License-Identifier: AGPL-3.0-only
//! Conservative role/object authorization-expectation ledger over bounded GET requests.
//!
//! Operators declare explicit object expectations: a retained GET path plus the roles that
//! should or should not reach it, and an optional success marker. Nothing is inferred and no
//! object id is guessed. Each declared (expectation, role) pair receives at most one bounded
//! GET through the existing authenticated transport. Classification is strict: a denied role
//! that receives a login/password form, HTTP 401/403 or a retained login-page marker is
//! `denied_observed`; a complete 200 whose body differs from the anonymous/login baseline and
//! carries the declared success marker is `unexpectedly_allowed`. Response similarity alone is
//! never evidence. Missing the declared success marker keeps `unassessed`, not a violation.
//! A confirmed expectation violation never proves data access, privilege escalation, BOLA/IDOR
//! or any other vulnerability. No body, secret, cookie or session id is retained.

use super::{Config, Report, SessionReference, policy, scope};
use crate::{
    native_wire::Endpoint,
    web_sessions::{Binding, Budget, Registry},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

const MAX_ROWS: usize = 8;
const MAX_EXPECTATIONS: usize = 8;
/// Eight fixtures (at most three roles each) plus eight non-object expectations bound the
/// candidate ledger; probes themselves are still capped by `max_authorization_checks`.
const MAX_CANDIDATES: usize = 64;
const MAX_BODY_BYTES: usize = 32768;
const MAX_MARKER_LEN: usize = 128;
const MAX_OBJECTS: usize = 8;
const MAX_OBJECT_ID_LEN: usize = 64;
const MAX_OBJECT_MARKERS: usize = 8;

const OBJECT_RULE: &str = "Authorization object fixtures require a bounded operator label, a selected owner role outside the denied list and one unique bounded marker for the owner and every declared role";

pub const DEFAULT_MAX_AUTHORIZATION_CHECKS: usize = 2;

/// Whether the operator declared the role as allowed or denied for the object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Declaration {
    Allowed,
    Denied,
}

/// Outcome of one (expectation, role) GET observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// A denied role received a login/password form, HTTP 401/403 or a login-page marker.
    DeniedObserved,
    /// An allowed role received a complete 200 carrying the declared success marker.
    AllowedObserved,
    /// A denied role received a complete 200 whose body differs from the anonymous/login
    /// baseline and carries the declared success marker. An expectation violation only.
    UnexpectedlyAllowed,
    /// An allowed role received a denial (401/403 or login form). An expectation violation.
    UnexpectedlyDenied,
    /// Response similarity alone, redirects or an unexplained difference.
    Inconclusive,
    /// Observation missing, incomplete, encoded or the declared success marker is absent.
    Unassessed,
}

/// Evidence strength for one row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// A declared expectation was violated. Access or escalation is unverified.
    Confirmed,
    /// The declared expectation was observed; no violation.
    Unconfirmed,
    /// The comparison itself was not stable enough to interpret.
    Inconclusive,
    /// Observation missing, incomplete or limited.
    Unassessed,
}

/// Operator-declared BOLA/IDOR object fixture. `object_id` is a stable operator label, never an
/// inferred identifier; `markers` maps each probed role to the unique string that proves this
/// specific object's content was returned. Markers are transient comparison inputs and are
/// never serialized into a report or finding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectFixture {
    pub object_id: String,
    pub owner_role: String,
    #[serde(default)]
    pub markers: BTreeMap<String, String>,
}

/// Operator-declared object expectation. Paths are retained GET surfaces; roles must be
/// among the selected session roles; exactly one of allowed/denied is non-empty. The
/// optional object fixtures add BOLA/IDOR evidence without creating a parallel model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expectation {
    pub path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied_roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contains: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub objects: Vec<ObjectFixture>,
}

impl Expectation {
    pub fn validate(&self, session_roles: &BTreeSet<&str>) -> Result<(), String> {
        if self.path.contains('?')
            || scope::normalize(&self.path).as_deref() != Some(self.path.as_str())
            || self.path.len() > 256
            || self.allowed_roles.is_empty() == self.denied_roles.is_empty()
            || self.allowed_roles.len() + self.denied_roles.len() > 3
            || self
                .allowed_roles
                .iter()
                .chain(&self.denied_roles)
                .any(|role| !crate::web_assessment::valid_role_name(role))
            || self
                .allowed_roles
                .iter()
                .chain(&self.denied_roles)
                .any(|role| !session_roles.contains(role.as_str()))
            || self
                .contains
                .as_ref()
                .is_some_and(|marker| !valid_marker(marker))
        {
            return Err(
                "Authorization expectations require a canonical query-free path, one non-empty role list of valid selected session roles and an optional bounded success marker"
                    .into(),
            );
        }
        self.validate_objects(session_roles)
    }

    /// Object fixtures are optional. Their strict validation requires an explicit, bounded,
    /// globally unique operator label and per-role marker so a violation can never rest on an
    /// inferred identifier or on response similarity.
    fn validate_objects(&self, session_roles: &BTreeSet<&str>) -> Result<(), String> {
        if self.objects.len() > MAX_OBJECTS {
            return Err(OBJECT_RULE.into());
        }
        let declared: BTreeSet<&str> = self
            .allowed_roles
            .iter()
            .chain(&self.denied_roles)
            .map(String::as_str)
            .collect();
        let mut object_ids = BTreeSet::new();
        let mut markers = BTreeSet::new();
        for object in &self.objects {
            if !valid_object_label(&object.object_id)
                || !object_ids.insert(object.object_id.as_str())
                || !session_roles.contains(object.owner_role.as_str())
                || self
                    .denied_roles
                    .iter()
                    .any(|role| role == &object.owner_role)
                || object.markers.is_empty()
                || object.markers.len() > MAX_OBJECT_MARKERS
            {
                return Err(OBJECT_RULE.into());
            }
            for (role, marker) in &object.markers {
                if !crate::web_assessment::valid_role_name(role)
                    || !session_roles.contains(role.as_str())
                    || !valid_marker(marker)
                    || !markers.insert(marker.as_str())
                    || self
                        .contains
                        .as_ref()
                        .is_some_and(|contains| !contains.contains(marker))
                {
                    return Err(OBJECT_RULE.into());
                }
            }
            if !object.markers.contains_key(&object.owner_role)
                || declared
                    .iter()
                    .any(|role| !object.markers.contains_key(*role))
            {
                return Err(OBJECT_RULE.into());
            }
        }
        Ok(())
    }
    fn roles(&self) -> impl Iterator<Item = (&str, Declaration)> {
        self.denied_roles
            .iter()
            .map(|role| (role.as_str(), Declaration::Denied))
            .chain(
                self.allowed_roles
                    .iter()
                    .map(|role| (role.as_str(), Declaration::Allowed)),
            )
    }
}

fn valid_marker(marker: &str) -> bool {
    !marker.is_empty() && marker.len() <= MAX_MARKER_LEN && !marker.bytes().any(|b| b == 0)
}

fn valid_object_label(value: &str) -> bool {
    (1..=MAX_OBJECT_ID_LEN).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-.:".contains(&byte))
}

/// Minimal response observation. Bodies, secrets, cookies and session ids are never stored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_hash: Option<String>,
    pub length: usize,
    pub complete: bool,
    /// The response body contains a password input field (login/password form).
    #[serde(default, skip_serializing_if = "is_false")]
    pub login_form: bool,
    /// The declared success marker was found verbatim in a complete response body.
    #[serde(default, skip_serializing_if = "is_false")]
    pub success_marker_present: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Assessment {
    pub outcome: Outcome,
    pub confidence: Confidence,
}

/// Pure, conservative evaluation. Only a declared denied role whose complete 200 body differs
/// from the anonymous/login baseline and carries the declared success marker can yield
/// [`Outcome::UnexpectedlyAllowed`]. Response similarity alone, redirects, login pages and
/// missing markers can never yield a violation.
pub fn evaluate(
    declaration: Declaration,
    observation: &Observation,
    baseline_hash: Option<&str>,
    marker_declared: bool,
) -> Assessment {
    if !observation.complete || observation.body_hash.is_none() {
        return assessment(Outcome::Unassessed, Confidence::Unassessed);
    }
    match declaration {
        Declaration::Denied => {
            if observation.status == 401 || observation.status == 403 || observation.login_form {
                return assessment(Outcome::DeniedObserved, Confidence::Unconfirmed);
            }
            if !(200..=299).contains(&observation.status) {
                return assessment(Outcome::Inconclusive, Confidence::Inconclusive);
            }
            if let Some(baseline) = baseline_hash
                && observation.body_hash.as_deref() == Some(baseline)
            {
                // Identical body to the anonymous/login baseline: response similarity alone.
                return assessment(Outcome::Inconclusive, Confidence::Inconclusive);
            }
            if !marker_declared || !observation.success_marker_present {
                return assessment(Outcome::Unassessed, Confidence::Unassessed);
            }
            if baseline_hash.is_none() {
                // No anonymous baseline to differ from; a violation cannot be confirmed.
                return assessment(Outcome::Unassessed, Confidence::Unassessed);
            }
            assessment(Outcome::UnexpectedlyAllowed, Confidence::Confirmed)
        }
        Declaration::Allowed => {
            if observation.status == 401 || observation.status == 403 || observation.login_form {
                return assessment(Outcome::UnexpectedlyDenied, Confidence::Confirmed);
            }
            if !(200..=299).contains(&observation.status) {
                return assessment(Outcome::Inconclusive, Confidence::Inconclusive);
            }
            if !marker_declared || !observation.success_marker_present {
                return assessment(Outcome::Unassessed, Confidence::Unassessed);
            }
            assessment(Outcome::AllowedObserved, Confidence::Unconfirmed)
        }
    }
}

fn assessment(outcome: Outcome, confidence: Confidence) -> Assessment {
    Assessment {
        outcome,
        confidence,
    }
}

/// Strict BOLA/IDOR object evaluation. A non-owner violation requires, in order: a complete
/// 2xx response, a body different from both the anonymous and any observed login/error
/// baseline, the role-specific object marker verbatim, an existing anonymous baseline and an
/// owner request that already proved the object exists with its own marker. Missing owner
/// proof yields [`Outcome::Unassessed`]; response similarity, login pages, redirects,
/// incomplete bodies and missing markers are never a violation.
pub fn evaluate_object(
    declaration: Declaration,
    observation: &Observation,
    anonymous_baseline: Option<&str>,
    login_baseline: Option<&str>,
    owner_proven: bool,
    marker_declared: bool,
) -> Assessment {
    if !observation.complete || observation.body_hash.is_none() {
        return assessment(Outcome::Unassessed, Confidence::Unassessed);
    }
    let body = observation.body_hash.as_deref();
    let matches_baseline = |baseline: Option<&str>| baseline.is_some_and(|hash| body == Some(hash));
    match declaration {
        Declaration::Denied => {
            if observation.status == 401 || observation.status == 403 || observation.login_form {
                return assessment(Outcome::DeniedObserved, Confidence::Unconfirmed);
            }
            if !(200..=299).contains(&observation.status) {
                return assessment(Outcome::Inconclusive, Confidence::Inconclusive);
            }
            if matches_baseline(anonymous_baseline) || matches_baseline(login_baseline) {
                // Identical anonymous or login/error page: response similarity alone.
                return assessment(Outcome::Inconclusive, Confidence::Inconclusive);
            }
            if !marker_declared || !observation.success_marker_present {
                return assessment(Outcome::Unassessed, Confidence::Unassessed);
            }
            if !owner_proven || anonymous_baseline.is_none() {
                // The owner never proved the object exists, so the non-owner result cannot
                // become a violation.
                return assessment(Outcome::Unassessed, Confidence::Unassessed);
            }
            assessment(Outcome::UnexpectedlyAllowed, Confidence::Confirmed)
        }
        Declaration::Allowed => {
            if observation.status == 401 || observation.status == 403 || observation.login_form {
                return assessment(Outcome::UnexpectedlyDenied, Confidence::Confirmed);
            }
            if !(200..=299).contains(&observation.status) {
                return assessment(Outcome::Inconclusive, Confidence::Inconclusive);
            }
            if !marker_declared || !observation.success_marker_present {
                return assessment(Outcome::Unassessed, Confidence::Unassessed);
            }
            assessment(Outcome::AllowedObserved, Confidence::Unconfirmed)
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    pub path: String,
    pub role: String,
    pub declaration: Declaration,
    pub outcome: Outcome,
    pub confidence: Confidence,
    pub observation: Observation,
    /// Whether the operator declared an explicit success marker for this expectation. For
    /// object rows this is the role-specific object marker.
    pub marker_declared: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_hash: Option<String>,
    /// Stable operator-declared object label. Never an inferred identifier and never a marker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_id: Option<String>,
    /// Body hash of an observed login/error baseline, when one was available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_baseline_hash: Option<String>,
    /// Whether the owner-role request already proved the object exists with its own marker.
    #[serde(default, skip_serializing_if = "is_false")]
    pub owner_proven: bool,
    pub evidence_hash: String,
    /// Bounded exchange of the role probe that produced this row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_exchange: Option<crate::model::HttpExchange>,
}

impl Row {
    pub fn assess(
        path: &str,
        role: &str,
        declaration: Declaration,
        observation: &Observation,
        baseline_hash: Option<&str>,
        marker_declared: bool,
    ) -> Self {
        Self::build(
            path,
            role,
            declaration,
            observation,
            baseline_hash,
            marker_declared,
            None,
            None,
            false,
        )
    }

    /// Build a BOLA/IDOR object row. `object_id` is the operator label only; the marker and
    /// response body stay transient.
    #[allow(clippy::too_many_arguments)]
    pub fn assess_object(
        path: &str,
        role: &str,
        declaration: Declaration,
        observation: &Observation,
        anonymous_baseline: Option<&str>,
        login_baseline: Option<&str>,
        marker_declared: bool,
        object_id: &str,
        owner_proven: bool,
    ) -> Self {
        Self::build(
            path,
            role,
            declaration,
            observation,
            anonymous_baseline,
            marker_declared,
            Some(object_id),
            login_baseline,
            owner_proven,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build(
        path: &str,
        role: &str,
        declaration: Declaration,
        observation: &Observation,
        baseline_hash: Option<&str>,
        marker_declared: bool,
        object_id: Option<&str>,
        login_baseline_hash: Option<&str>,
        owner_proven: bool,
    ) -> Self {
        let assessment = match object_id {
            Some(_) => evaluate_object(
                declaration,
                observation,
                baseline_hash,
                login_baseline_hash,
                owner_proven,
                marker_declared,
            ),
            None => evaluate(declaration, observation, baseline_hash, marker_declared),
        };
        Self {
            path: path.into(),
            role: role.into(),
            declaration,
            outcome: assessment.outcome,
            confidence: assessment.confidence,
            observation: observation.clone(),
            marker_declared,
            baseline_hash: baseline_hash.map(str::to_owned),
            object_id: object_id.map(str::to_owned),
            login_baseline_hash: login_baseline_hash.map(str::to_owned),
            owner_proven,
            evidence_hash: match object_id {
                Some(id) => object_evidence(
                    path,
                    role,
                    declaration,
                    observation,
                    baseline_hash,
                    login_baseline_hash,
                    marker_declared,
                    id,
                    owner_proven,
                    assessment,
                ),
                None => evidence(
                    path,
                    role,
                    declaration,
                    observation,
                    baseline_hash,
                    marker_declared,
                    assessment,
                ),
            },
            http_exchange: None,
        }
    }
}

fn observation_part(observation: &Observation) -> String {
    format!(
        "{}:{}:{}:{}:{}:{}",
        observation.status,
        observation.body_hash.as_deref().unwrap_or(""),
        observation.length,
        u8::from(observation.complete),
        u8::from(observation.login_form),
        u8::from(observation.success_marker_present)
    )
}

fn declaration_label(declaration: Declaration) -> &'static str {
    match declaration {
        Declaration::Allowed => "allowed",
        Declaration::Denied => "denied",
    }
}

/// Evidence hash for a non-object expectation row. Kept byte-for-byte compatible with M8
/// rows written before object fixtures existed.
fn evidence(
    path: &str,
    role: &str,
    declaration: Declaration,
    observation: &Observation,
    baseline_hash: Option<&str>,
    marker_declared: bool,
    assessment: Assessment,
) -> String {
    crate::operations::hash(
        format!(
            "{path}\0{role}\0{}\0{}\0{}\0{}\0{:?}\0{:?}",
            declaration_label(declaration),
            observation_part(observation),
            baseline_hash.unwrap_or(""),
            u8::from(marker_declared),
            assessment.outcome,
            assessment.confidence
        )
        .as_bytes(),
    )
}

#[allow(clippy::too_many_arguments)]
fn object_evidence(
    path: &str,
    role: &str,
    declaration: Declaration,
    observation: &Observation,
    baseline_hash: Option<&str>,
    login_baseline_hash: Option<&str>,
    marker_declared: bool,
    object_id: &str,
    owner_proven: bool,
    assessment: Assessment,
) -> String {
    crate::operations::hash(
        format!(
            "{path}\0{role}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{:?}\0{:?}",
            declaration_label(declaration),
            observation_part(observation),
            baseline_hash.unwrap_or(""),
            login_baseline_hash.unwrap_or(""),
            u8::from(marker_declared),
            object_id,
            u8::from(owner_proven),
            assessment.outcome,
            assessment.confidence
        )
        .as_bytes(),
    )
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authorization {
    /// (expectation, role) pairs considered for this report.
    pub candidates: usize,
    /// Rows with a complete response observation.
    pub evaluated: usize,
    /// Candidates not probed because of limits, budgets or cancellation.
    pub omitted: usize,
    /// Rows whose stored observations recompute to a confirmed expectation violation.
    pub violations: usize,
    pub rows: Vec<Row>,
}

impl Authorization {
    pub(super) fn validate<F>(&self, in_scope: F) -> Result<(), String>
    where
        F: Fn(&str) -> bool,
    {
        if self.rows.len() > MAX_ROWS
            || self.candidates > MAX_CANDIDATES
            || self.omitted > MAX_CANDIDATES
            || self.rows.len() + self.omitted != self.candidates
            || self.evaluated > self.rows.len()
            || self.violations > self.rows.len()
        {
            return Err("Invalid authorization-expectation envelope".into());
        }
        let mut keys = BTreeSet::new();
        let mut evaluated = 0;
        let mut violations = 0;
        for row in &self.rows {
            if !in_scope(&row.path)
                || row.path.contains('?')
                || scope::normalize(&row.path).as_deref() != Some(row.path.as_str())
                || !crate::web_assessment::valid_role_name(&row.role)
                || !digest(&row.evidence_hash)
                || !keys.insert((&row.path, &row.role, row.object_id.as_deref()))
                || row
                    .object_id
                    .as_deref()
                    .is_some_and(|id| !valid_object_label(id))
                || row
                    .http_exchange
                    .as_ref()
                    .is_some_and(|exchange| exchange.validate().is_err())
            {
                return Err("Invalid authorization-expectation row".into());
            }
            if !valid_observation(&row.observation) {
                return Err("Invalid authorization-expectation observation".into());
            }
            if row.baseline_hash.as_ref().is_some_and(|hash| !digest(hash))
                || row
                    .login_baseline_hash
                    .as_ref()
                    .is_some_and(|hash| !digest(hash))
            {
                return Err("Invalid authorization-expectation baseline hash".into());
            }
            let expected = if row.object_id.is_some() {
                // Object rows always carry a role-specific marker, and their outcome is
                // recomputed with the stored owner proof and login/error baseline.
                if !row.marker_declared {
                    return Err("Invalid authorization-expectation object row".into());
                }
                evaluate_object(
                    row.declaration,
                    &row.observation,
                    row.baseline_hash.as_deref(),
                    row.login_baseline_hash.as_deref(),
                    row.owner_proven,
                    row.marker_declared,
                )
            } else {
                if row.login_baseline_hash.is_some() || row.owner_proven {
                    return Err("Invalid authorization-expectation row".into());
                }
                evaluate(
                    row.declaration,
                    &row.observation,
                    row.baseline_hash.as_deref(),
                    row.marker_declared,
                )
            };
            let recomputed = match row.object_id.as_deref() {
                Some(object_id) => object_evidence(
                    &row.path,
                    &row.role,
                    row.declaration,
                    &row.observation,
                    row.baseline_hash.as_deref(),
                    row.login_baseline_hash.as_deref(),
                    row.marker_declared,
                    object_id,
                    row.owner_proven,
                    expected,
                ),
                None => evidence(
                    &row.path,
                    &row.role,
                    row.declaration,
                    &row.observation,
                    row.baseline_hash.as_deref(),
                    row.marker_declared,
                    expected,
                ),
            };
            if row.outcome != expected.outcome
                || row.confidence != expected.confidence
                || row.evidence_hash != recomputed
            {
                return Err(
                    "Authorization-expectation outcome differs from its observations".into(),
                );
            }
            if row.observation.complete {
                evaluated += 1;
            }
            if row.confidence == Confidence::Confirmed {
                violations += 1;
            }
        }
        if self.evaluated != evaluated || self.violations != violations {
            return Err("Authorization-expectation counters differ from retained rows".into());
        }
        Ok(())
    }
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

/// Validate the configuration surface for authorization expectations.
pub fn validate_config(
    enabled: bool,
    max_checks: usize,
    expectations: &[Expectation],
    sessions: &[SessionReference],
) -> Result<(), String> {
    if !(1..=8).contains(&max_checks) {
        return Err("Authorization verification allows a maximum of 1..8 checks".into());
    }
    if expectations.len() > MAX_EXPECTATIONS
        || expectations
            .iter()
            .map(|expectation| &expectation.path)
            .collect::<BTreeSet<_>>()
            .len()
            != expectations.len()
    {
        return Err("Authorization expectations require at most 8 unique paths".into());
    }
    let roles: BTreeSet<&str> = sessions
        .iter()
        .map(|session| session.role.as_str())
        .collect();
    let mut objects = 0usize;
    let mut object_ids = BTreeSet::new();
    let mut markers = BTreeSet::new();
    for expectation in expectations {
        expectation.validate(&roles)?;
        for object in &expectation.objects {
            objects += 1;
            if !object_ids.insert(object.object_id.as_str())
                || object
                    .markers
                    .values()
                    .any(|marker| !markers.insert(marker.as_str()))
            {
                return Err(
                    "Authorization object fixture labels and markers must be unique across expectations"
                        .into(),
                );
            }
        }
    }
    if objects > MAX_OBJECTS {
        return Err("Authorization verification allows at most 8 object fixtures".into());
    }
    if enabled {
        if sessions.len() < 2 {
            return Err(
                "Authorization verification requires at least two distinct session references"
                    .into(),
            );
        }
        if expectations.is_empty() {
            return Err(
                "Authorization verification requires at least one explicit object expectation"
                    .into(),
            );
        }
    }
    Ok(())
}

#[derive(Default)]
struct RoleLedger {
    candidates: usize,
    violations: usize,
    omitted: usize,
    rows: Vec<Row>,
    requests: usize,
    bytes: usize,
    unknown: usize,
}

/// Shared discovery context for post-discovery authorization-expectation checks.
pub struct Context<'a> {
    pub config: &'a Config,
    pub endpoint: Endpoint<'a>,
    pub seed: &'a str,
    pub restricted: bool,
    pub registry: &'a Registry,
    pub observer: &'a dyn Fn(&Binding) -> bool,
}

struct Probe {
    observation: Observation,
    requests: usize,
    bytes: usize,
    unknown: usize,
    exchange: Option<crate::model::HttpExchange>,
}

/// One bounded GET through the existing authenticated transport. Returns `None` when budgets,
/// cancellation, policy or the live session prevent the request. Only transient comparison
/// metadata is retained; bodies are hashed and dropped.
#[allow(clippy::too_many_arguments)]
fn probe(
    config: &Config,
    endpoint: Endpoint<'_>,
    root: &str,
    registry: &Registry,
    reference: &SessionReference,
    remaining_requests: usize,
    remaining_bytes: usize,
    deadline: Instant,
    path: &str,
    marker: Option<&str>,
    active: &mut dyn FnMut() -> bool,
    observer: &dyn Fn(&Binding) -> bool,
) -> Option<Probe> {
    let mut budget = Budget::crawl(remaining_requests, remaining_bytes.max(32768), deadline);
    if !budget.can_collect(MAX_BODY_BYTES) || !active() {
        return None;
    }
    let mut access = registry
        .crawl_access(reference, endpoint, root, &|path| {
            policy::allows(config, path)
        })
        .ok()?;
    let source = access.source().clone();
    let live = access.guard();
    let mut allowed = || live() && active() && observer(&source);
    let before = (budget.requests, budget.bytes, budget.unknown_bytes);
    let response = access
        .fetch(path, MAX_BODY_BYTES, &mut budget, &mut allowed)
        .ok()?;
    let requests = budget.requests - before.0;
    let bytes = budget.bytes - before.1;
    let unknown = budget.unknown_bytes - before.2;
    let complete = !response.ambiguous.contains("content-encoding")
        && response
            .headers
            .get("content-encoding")
            .is_none_or(|value| value.eq_ignore_ascii_case("identity"));
    let login_form = crate::web_sessions::login_response(&response);
    let marker_present = complete
        && marker.is_some_and(|marker| {
            !marker.is_empty()
                && response
                    .body
                    .windows(marker.len())
                    .any(|window| window == marker.as_bytes())
        });
    Some(Probe {
        observation: Observation {
            status: response.status,
            body_hash: complete.then(|| crate::operations::hash(&response.body)),
            length: response.body.len(),
            complete,
            login_form,
            success_marker_present: marker_present,
        },
        requests,
        bytes,
        unknown,
        // Authorization evidence never retains response or request body prefixes.
        exchange: Some(super::evidence::build_with_body_policy(
            "GET", path, &response, false,
        )),
    })
}

/// Account probe requests/bytes as session maintenance so report totals stay reconcilable.
fn account(reports: &mut [Report], role: &str, probe: &Probe) {
    if let Some(report) = reports.iter_mut().find(|report| {
        report
            .session
            .as_ref()
            .is_some_and(|session| session.reference.role == role)
    }) {
        report.requests += probe.requests;
        report.coverage.maintenance_requests += probe.requests;
        report.bytes += probe.bytes;
        report.coverage.maintenance_bytes += probe.bytes;
        report.coverage.unknown_body_reserve += probe.unknown;
        if !probe.observation.complete {
            report.coverage.unknown_body_reserve += probe.observation.length;
        }
    }
}

/// BOLA/IDOR object probes for one expectation. The owner-role request runs first and its
/// marker presence gates every non-owner violation. Each object sends at most one bounded GET
/// per probed role; the owner probe counts toward the shared check limit even when the owner
/// is not a declared role. Suppressed argument count is inherent to threading the shared
/// budget/transport context without duplicating it.
#[allow(clippy::too_many_arguments)]
fn apply_objects(
    reports: &mut [Report],
    config: &Config,
    endpoint: Endpoint<'_>,
    root: &str,
    registry: &Registry,
    observer: &dyn Fn(&Binding) -> bool,
    active: &mut dyn FnMut() -> bool,
    baselines: &BTreeMap<String, String>,
    ledgers: &mut BTreeMap<String, RoleLedger>,
    done: &mut usize,
    max_pairs: usize,
    deadline: Instant,
    remaining_requests: usize,
    remaining_bytes: usize,
    expectation: &Expectation,
) {
    for object in &expectation.objects {
        for (role, _) in expectation.roles() {
            if let Some(ledger) = ledgers.get_mut(role) {
                ledger.candidates += 1;
            }
        }
        // Owner proof first, then every other declared role.
        let mut roles: Vec<(&str, Option<Declaration>)> = vec![(object.owner_role.as_str(), None)];
        for (role, declaration) in expectation.roles() {
            if role == object.owner_role {
                roles[0].1 = Some(declaration);
            } else {
                roles.push((role, Some(declaration)));
            }
        }
        let mut probes: Vec<(&str, Option<Declaration>, Probe)> = Vec::new();
        let mut owner_proven = false;
        for (role, declaration) in roles {
            let Some(ledger) = ledgers.get_mut(role) else {
                continue;
            };
            if *done >= max_pairs {
                if declaration.is_some() {
                    ledger.omitted += 1;
                }
                continue;
            }
            let Some(reference) = config.sessions.iter().find(|session| session.role == role)
            else {
                if declaration.is_some() {
                    ledger.omitted += 1;
                }
                continue;
            };
            let marker = object.markers.get(role).map(String::as_str);
            let Some(probe) = probe(
                config,
                endpoint,
                root,
                registry,
                reference,
                remaining_requests.saturating_sub(ledger.requests),
                remaining_bytes
                    .saturating_sub(ledger.bytes + ledger.unknown)
                    .max(32768),
                deadline,
                &expectation.path,
                marker,
                active,
                observer,
            ) else {
                if declaration.is_some() {
                    ledger.omitted += 1;
                }
                continue;
            };
            ledger.requests += probe.requests;
            ledger.bytes += probe.bytes;
            ledger.unknown += probe.unknown;
            account(reports, role, &probe);
            if role == object.owner_role
                && probe.observation.complete
                && (200..=299).contains(&probe.observation.status)
                && probe.observation.success_marker_present
            {
                owner_proven = true;
            }
            probes.push((role, declaration, probe));
            *done += 1;
        }
        // A login/error baseline observed for this object is an additional requirement, never
        // evidence by itself.
        let login_baseline = probes
            .iter()
            .find(|(_, _, probe)| {
                probe.observation.complete
                    && (200..=299).contains(&probe.observation.status)
                    && probe.observation.login_form
            })
            .and_then(|(_, _, probe)| probe.observation.body_hash.clone());
        let anonymous_baseline = baselines.get(&expectation.path).map(String::as_str);
        for (role, declaration, probe) in probes {
            let Some(declaration) = declaration else {
                continue;
            };
            let Some(ledger) = ledgers.get_mut(role) else {
                continue;
            };
            let mut row = Row::assess_object(
                &expectation.path,
                role,
                declaration,
                &probe.observation,
                anonymous_baseline,
                login_baseline.as_deref(),
                true,
                &object.object_id,
                owner_proven,
            );
            row.http_exchange = probe.exchange.clone();
            if row.confidence == Confidence::Confirmed {
                ledger.violations += 1;
            }
            ledger.rows.push(row);
        }
    }
}

/// Run declared BFLA endpoint/method expectations after discovery.
///
/// Only GET expectations are executed in this increment; POST expectations are rejected by
/// `Config::validate` before this point. A row is confirmed only when a declared denied role
/// receives a complete 2xx carrying its own marker while an allowed role proved the same
/// endpoint and the body differs from the anonymous and any observed login/error baseline.
pub(super) fn apply_bfla(
    reports: &mut [Report],
    context: &Context<'_>,
    active: &mut dyn FnMut() -> bool,
) {
    let Context {
        config,
        endpoint,
        seed,
        restricted,
        registry,
        observer,
    } = *context;
    if !config.bfla_checks || config.sessions.len() < 2 || config.bfla_expectations.is_empty() {
        return;
    }
    let Some(anon) = reports.iter().find(|report| report.session.is_none()) else {
        return;
    };
    let baselines: BTreeMap<String, String> = anon
        .pages
        .iter()
        .filter_map(|page| {
            page.body_hash
                .as_deref()
                .map(|hash| (page.path.clone(), hash.to_owned()))
        })
        .collect();
    let mut observed: BTreeSet<String> = BTreeSet::new();
    for report in reports.iter() {
        for page in &report.pages {
            observed.insert(page.path.clone());
        }
    }
    let Some(root) = scope::Scope::new(
        endpoint.host,
        endpoint.address.port(),
        endpoint.tls,
        seed,
        restricted,
    )
    .map(|scope| scope.root) else {
        return;
    };
    let deadline = Instant::now() + Duration::from_secs(config.max_seconds.min(30));
    let total_requests: usize = reports.iter().map(|report| report.requests).sum();
    let total_bytes: usize = reports
        .iter()
        .map(|report| report.bytes + report.coverage.unknown_body_reserve)
        .sum();
    let remaining_requests = config.max_requests.saturating_sub(total_requests);
    let remaining_bytes = config.max_bytes.saturating_sub(total_bytes);
    let max_pairs = config.max_bfla_checks;
    let mut done = 0usize;
    let mut ledgers: BTreeMap<String, BflaLedger> = config
        .sessions
        .iter()
        .map(|session| (session.role.clone(), BflaLedger::default()))
        .collect();
    for expectation in &config.bfla_expectations {
        let declarations: Vec<(&str, super::authorization_depth::RoleDeclaration)> = expectation
            .allowed_roles
            .iter()
            .map(|role| {
                (
                    role.as_str(),
                    super::authorization_depth::RoleDeclaration::Allowed,
                )
            })
            .chain(std::iter::once((
                expectation.denied_role.as_str(),
                super::authorization_depth::RoleDeclaration::Denied,
            )))
            .collect();
        if !observed.contains(&expectation.path) {
            for (role, _) in &declarations {
                if let Some(ledger) = ledgers.get_mut(*role) {
                    ledger.candidates += 1;
                    ledger.omitted += 1;
                }
            }
            continue;
        }
        let method = match expectation.method {
            super::authorization_depth::BflaMethod::Get => super::authorization_depth::Method::Get,
            super::authorization_depth::BflaMethod::Post { .. } => {
                super::authorization_depth::Method::Post
            }
        };
        let mut probes: Vec<(
            &str,
            super::authorization_depth::RoleDeclaration,
            Option<&str>,
            Probe,
        )> = Vec::new();
        for (role, declaration) in declarations {
            let Some(ledger) = ledgers.get_mut(role) else {
                continue;
            };
            ledger.candidates += 1;
            if done >= max_pairs {
                ledger.omitted += 1;
                continue;
            }
            let Some(reference) = config.sessions.iter().find(|session| session.role == role)
            else {
                ledger.omitted += 1;
                continue;
            };
            let marker = expectation.markers.get(role).map(String::as_str);
            let Some(probe) = probe(
                config,
                endpoint,
                &root,
                registry,
                reference,
                remaining_requests.saturating_sub(ledger.requests),
                remaining_bytes
                    .saturating_sub(ledger.bytes + ledger.unknown)
                    .max(32768),
                deadline,
                &expectation.path,
                marker,
                active,
                observer,
            ) else {
                ledger.omitted += 1;
                continue;
            };
            ledger.requests += probe.requests;
            ledger.bytes += probe.bytes;
            ledger.unknown += probe.unknown;
            account(reports, role, &probe);
            probes.push((role, declaration, marker, probe));
            done += 1;
        }
        let allowed_proven = probes.iter().any(|(_, declaration, _, probe)| {
            *declaration == super::authorization_depth::RoleDeclaration::Allowed
                && probe.observation.complete
                && (200..=299).contains(&probe.observation.status)
                && probe.observation.success_marker_present
        });
        let login_baseline = probes
            .iter()
            .find(|(_, _, _, probe)| {
                probe.observation.complete
                    && (200..=299).contains(&probe.observation.status)
                    && probe.observation.login_form
            })
            .and_then(|(_, _, _, probe)| probe.observation.body_hash.clone());
        let anonymous_baseline = baselines.get(&expectation.path).map(String::as_str);
        for (role, declaration, marker, probe) in probes {
            let observation = super::authorization_depth::Observation {
                status: probe.observation.status,
                body_hash: probe.observation.body_hash.clone(),
                length: probe.observation.length,
                complete: probe.observation.complete,
                login_form: probe.observation.login_form,
                marker_present: probe.observation.success_marker_present,
            };
            let mut row = super::authorization_depth::BflaRow::assess(
                &expectation.path,
                role,
                declaration,
                method,
                &observation,
                anonymous_baseline,
                login_baseline.as_deref(),
                allowed_proven,
                marker.is_some(),
            );
            row.http_exchange = probe.exchange.clone();
            let Some(ledger) = ledgers.get_mut(role) else {
                continue;
            };
            if row.confidence == super::authorization_depth::Confidence::Confirmed {
                ledger.violations += 1;
            }
            ledger.rows.push(row);
        }
    }
    for (role, ledger) in ledgers {
        let evaluated = ledger
            .rows
            .iter()
            .filter(|row| row.observation.complete)
            .count();
        let Some(report) = reports.iter_mut().find(|report| {
            report
                .session
                .as_ref()
                .is_some_and(|session| session.reference.role == role)
        }) else {
            continue;
        };
        report.bfla = Some(super::authorization_depth::Bfla {
            candidates: ledger.candidates,
            evaluated,
            omitted: ledger.omitted,
            violations: ledger.violations,
            rows: ledger.rows,
        });
        let note = "BFLA probes reuse scoped GET transport only; a confirmed violation means a declared role/method expectation was not met and does not establish data access, privilege escalation or BFLA";
        if !report.limitations.iter().any(|text| text == note) && report.limitations.len() < 16 {
            report.limitations.push(note.into());
        }
    }
}

#[derive(Default)]
struct BflaLedger {
    candidates: usize,
    requests: usize,
    bytes: usize,
    unknown: usize,
    omitted: usize,
    violations: usize,
    rows: Vec<super::authorization_depth::BflaRow>,
}

/// Run authorization-expectation checks after discovery.
///
/// Discovery behaviour is unchanged. When `authorization_checks` is disabled the reports are
/// returned exactly as produced by the existing authenticated discovery contexts.
pub fn apply(reports: &mut [Report], context: &Context<'_>, active: &mut dyn FnMut() -> bool) {
    let Context {
        config,
        endpoint,
        seed,
        restricted,
        registry,
        observer,
    } = *context;
    if !config.authorization_checks || config.sessions.len() < 2 {
        return;
    }
    let Some(anon) = reports.iter().find(|report| report.session.is_none()) else {
        return;
    };
    let baselines: BTreeMap<String, String> = anon
        .pages
        .iter()
        .filter_map(|page| {
            page.body_hash
                .as_deref()
                .map(|hash| (page.path.clone(), hash.to_owned()))
        })
        .collect();
    let mut observed: BTreeSet<String> = BTreeSet::new();
    for report in reports.iter() {
        for page in &report.pages {
            observed.insert(page.path.clone());
        }
    }
    let scope_root = scope::Scope::new(
        endpoint.host,
        endpoint.address.port(),
        endpoint.tls,
        seed,
        restricted,
    )
    .map(|scope| scope.root);
    let Some(root) = scope_root else {
        return;
    };
    let deadline = Instant::now() + Duration::from_secs(config.max_seconds.min(30));
    let total_requests: usize = reports.iter().map(|report| report.requests).sum();
    let total_bytes: usize = reports
        .iter()
        .map(|report| report.bytes + report.coverage.unknown_body_reserve)
        .sum();
    let remaining_requests = config.max_requests.saturating_sub(total_requests);
    let remaining_bytes = config.max_bytes.saturating_sub(total_bytes);
    let max_pairs = config.max_authorization_checks.min(MAX_ROWS);
    let mut done = 0usize;
    let mut ledgers: BTreeMap<String, RoleLedger> = config
        .sessions
        .iter()
        .map(|session| (session.role.clone(), RoleLedger::default()))
        .collect();
    for expectation in &config.authorization_expectations {
        if !observed.contains(&expectation.path) {
            for (role, _) in expectation.roles() {
                if let Some(ledger) = ledgers.get_mut(role) {
                    ledger.candidates += 1;
                    ledger.omitted += 1;
                }
            }
            continue;
        }
        if !expectation.objects.is_empty() {
            apply_objects(
                reports,
                config,
                endpoint,
                &root,
                registry,
                observer,
                active,
                &baselines,
                &mut ledgers,
                &mut done,
                max_pairs,
                deadline,
                remaining_requests,
                remaining_bytes,
                expectation,
            );
            continue;
        }
        let marker_declared = expectation.contains.is_some();
        for (role, declaration) in expectation.roles() {
            let Some(ledger) = ledgers.get_mut(role) else {
                continue;
            };
            ledger.candidates += 1;
            if done >= max_pairs {
                ledger.omitted += 1;
                continue;
            }
            let Some(reference) = config.sessions.iter().find(|session| session.role == role)
            else {
                ledger.omitted += 1;
                continue;
            };
            let baseline = baselines.get(&expectation.path).cloned();
            let Some(probe) = probe(
                config,
                endpoint,
                &root,
                registry,
                reference,
                remaining_requests.saturating_sub(ledger.requests),
                remaining_bytes
                    .saturating_sub(ledger.bytes + ledger.unknown)
                    .max(32768),
                deadline,
                &expectation.path,
                expectation.contains.as_deref(),
                active,
                observer,
            ) else {
                ledger.omitted += 1;
                continue;
            };
            ledger.requests += probe.requests;
            ledger.bytes += probe.bytes;
            ledger.unknown += probe.unknown;
            account(reports, role, &probe);
            let mut row = Row::assess(
                &expectation.path,
                role,
                declaration,
                &probe.observation,
                baseline.as_deref(),
                marker_declared,
            );
            row.http_exchange = probe.exchange.clone();
            if row.confidence == Confidence::Confirmed {
                ledger.violations += 1;
            }
            ledger.rows.push(row);
            done += 1;
        }
    }
    for (role, ledger) in ledgers {
        let evaluated = ledger
            .rows
            .iter()
            .filter(|row| row.observation.complete)
            .count();
        let Some(report) = reports.iter_mut().find(|report| {
            report
                .session
                .as_ref()
                .is_some_and(|session| session.reference.role == role)
        }) else {
            continue;
        };
        report.authorization = Some(Authorization {
            candidates: ledger.candidates,
            evaluated,
            omitted: ledger.omitted,
            violations: ledger.violations,
            rows: ledger.rows,
        });
        let note = "Authorization-expectation probes reuse scoped GET transport; a confirmed violation means a declared role/object expectation was not met and does not establish data access, privilege escalation, BOLA/IDOR or any other vulnerability";
        if !report.limitations.iter().any(|text| text == note) && report.limitations.len() < 16 {
            report.limitations.push(note.into());
        }
    }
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
            login_form: false,
            success_marker_present: false,
        }
    }

    fn login_observation() -> Observation {
        Observation {
            status: 200,
            body_hash: Some(crate::operations::hash(b"login")),
            length: 10,
            complete: true,
            login_form: true,
            success_marker_present: false,
        }
    }

    fn success_observation() -> Observation {
        Observation {
            status: 200,
            body_hash: Some(crate::operations::hash(b"secret-object")),
            length: 12,
            complete: true,
            login_form: false,
            success_marker_present: true,
        }
    }

    #[test]
    fn denied_role_with_login_page_is_denied_observed() {
        let assessment = evaluate(
            Declaration::Denied,
            &login_observation(),
            Some(&crate::operations::hash(b"login")),
            true,
        );
        assert_eq!(assessment.outcome, Outcome::DeniedObserved);
        assert_eq!(assessment.confidence, Confidence::Unconfirmed);
    }

    #[test]
    fn denied_role_with_401_or_403_is_denied_observed() {
        for status in [401, 403] {
            let assessment = evaluate(Declaration::Denied, &observation(status, true), None, true);
            assert_eq!(assessment.outcome, Outcome::DeniedObserved);
        }
    }

    #[test]
    fn denied_role_matching_anonymous_baseline_is_inconclusive() {
        let baseline = crate::operations::hash(b"body");
        let mut obs = observation(200, true);
        obs.body_hash = Some(baseline.clone());
        obs.success_marker_present = true;
        let assessment = evaluate(Declaration::Denied, &obs, Some(&baseline), true);
        assert_eq!(assessment.outcome, Outcome::Inconclusive);
        assert_ne!(assessment.outcome, Outcome::UnexpectedlyAllowed);
    }

    #[test]
    fn denied_role_with_marker_and_distinct_body_is_unexpectedly_allowed() {
        let baseline = crate::operations::hash(b"anonymous");
        let obs = success_observation();
        let assessment = evaluate(Declaration::Denied, &obs, Some(&baseline), true);
        assert_eq!(assessment.outcome, Outcome::UnexpectedlyAllowed);
        assert_eq!(assessment.confidence, Confidence::Confirmed);
    }

    #[test]
    fn missing_marker_stays_unassessed_not_a_violation() {
        let baseline = crate::operations::hash(b"anonymous");
        let mut obs = observation(200, true);
        obs.body_hash = Some(crate::operations::hash(b"other"));
        obs.success_marker_present = false;
        let assessment = evaluate(Declaration::Denied, &obs, Some(&baseline), true);
        assert_eq!(assessment.outcome, Outcome::Unassessed);
        assert_ne!(assessment.confidence, Confidence::Confirmed);
    }

    #[test]
    fn no_baseline_never_confirms_unexpectedly_allowed() {
        let obs = success_observation();
        let assessment = evaluate(Declaration::Denied, &obs, None, true);
        assert_eq!(assessment.outcome, Outcome::Unassessed);
    }

    #[test]
    fn incomplete_response_is_unassessed() {
        let mut obs = observation(200, false);
        obs.body_hash = None;
        let assessment = evaluate(Declaration::Denied, &obs, Some("x"), true);
        assert_eq!(assessment.outcome, Outcome::Unassessed);
    }

    #[test]
    fn redirect_is_inconclusive_not_a_violation() {
        let assessment = evaluate(
            Declaration::Denied,
            &observation(302, true),
            Some("x"),
            true,
        );
        assert_eq!(assessment.outcome, Outcome::Inconclusive);
        assert_ne!(assessment.confidence, Confidence::Confirmed);
    }

    #[test]
    fn allowed_role_with_marker_is_allowed_observed() {
        let obs = success_observation();
        let assessment = evaluate(Declaration::Allowed, &obs, None, true);
        assert_eq!(assessment.outcome, Outcome::AllowedObserved);
        assert_eq!(assessment.confidence, Confidence::Unconfirmed);
    }

    #[test]
    fn allowed_role_denied_is_unexpectedly_denied() {
        let assessment = evaluate(Declaration::Allowed, &login_observation(), None, true);
        assert_eq!(assessment.outcome, Outcome::UnexpectedlyDenied);
        assert_eq!(assessment.confidence, Confidence::Confirmed);
    }

    #[test]
    fn ledger_validation_recomputes_and_rejects_forged_violation() {
        let baseline = crate::operations::hash(b"anonymous");
        let obs = success_observation();
        let row = Row::assess(
            "/app/object",
            "user",
            Declaration::Denied,
            &obs,
            Some(&baseline),
            true,
        );
        assert_eq!(row.outcome, Outcome::UnexpectedlyAllowed);
        let ledger = Authorization {
            candidates: 1,
            evaluated: 1,
            omitted: 0,
            violations: 1,
            rows: vec![row.clone()],
        };
        assert!(ledger.validate(|_| true).is_ok());
        assert!(ledger.validate(|_| false).is_err());

        let mut forged = ledger.clone();
        forged.rows[0].observation.success_marker_present = false;
        assert!(forged.validate(|_| true).is_err());

        let mut reassessed = ledger.clone();
        reassessed.rows[0].outcome = Outcome::Unassessed;
        reassessed.rows[0].confidence = Confidence::Unassessed;
        assert!(reassessed.validate(|_| true).is_err());

        let mut tampered_hash = ledger;
        tampered_hash.rows[0].evidence_hash = "short".into();
        assert!(tampered_hash.validate(|_| true).is_err());
    }

    #[test]
    fn expectation_validation_requires_roles_and_unique_paths() {
        let roles: BTreeSet<&str> = ["admin", "user"].into_iter().collect();
        let expectation = Expectation {
            path: "/app/object".into(),
            allowed_roles: vec![],
            denied_roles: vec!["user".into()],
            contains: Some("object-id".into()),
            objects: vec![],
        };
        assert!(expectation.validate(&roles).is_ok());
        let mut bad = expectation.clone();
        bad.allowed_roles = vec!["admin".into()];
        assert!(bad.validate(&roles).is_err());
        let mut unknown = expectation.clone();
        unknown.denied_roles = vec!["ghost".into()];
        assert!(unknown.validate(&roles).is_err());
        let mut query = expectation.clone();
        query.path = "/app/object?id=1".into();
        assert!(query.validate(&roles).is_err());
    }

    fn object_observation(body: &[u8], marker_present: bool) -> Observation {
        Observation {
            status: 200,
            body_hash: Some(crate::operations::hash(body)),
            length: body.len(),
            complete: true,
            login_form: false,
            success_marker_present: marker_present,
        }
    }

    fn object_fixture() -> ObjectFixture {
        ObjectFixture {
            object_id: "invoice-42".into(),
            owner_role: "admin".into(),
            markers: [
                ("admin".to_string(), "invoice-42-owner".to_string()),
                ("user".to_string(), "invoice-42-user".to_string()),
            ]
            .into_iter()
            .collect(),
        }
    }

    #[test]
    fn object_violation_requires_owner_proof_and_distinct_baselines() {
        let observation = object_observation(b"invoice-42-user", true);
        let anonymous = crate::operations::hash(b"anonymous-page");
        let login = crate::operations::hash(b"login-page");
        let confirmed = evaluate_object(
            Declaration::Denied,
            &observation,
            Some(&anonymous),
            Some(&login),
            true,
            true,
        );
        assert_eq!(confirmed.outcome, Outcome::UnexpectedlyAllowed);
        assert_eq!(confirmed.confidence, Confidence::Confirmed);

        // Owner never proved the object exists.
        let unproven = evaluate_object(
            Declaration::Denied,
            &observation,
            Some(&anonymous),
            Some(&login),
            false,
            true,
        );
        assert_eq!(unproven.outcome, Outcome::Unassessed);
        assert_ne!(unproven.confidence, Confidence::Confirmed);

        // Missing role-specific marker.
        let missing = evaluate_object(
            Declaration::Denied,
            &object_observation(b"invoice-42-user", false),
            Some(&anonymous),
            Some(&login),
            true,
            true,
        );
        assert_eq!(missing.outcome, Outcome::Unassessed);

        // Identical to the anonymous baseline: similarity alone.
        let similar = evaluate_object(
            Declaration::Denied,
            &object_observation(b"anonymous-page", true),
            Some(&anonymous),
            Some(&login),
            true,
            true,
        );
        assert_eq!(similar.outcome, Outcome::Inconclusive);

        // Identical to the login/error baseline: never a violation.
        let login_like = evaluate_object(
            Declaration::Denied,
            &object_observation(b"login-page", true),
            Some(&anonymous),
            Some(&login),
            true,
            true,
        );
        assert_eq!(login_like.outcome, Outcome::Inconclusive);
    }

    #[test]
    fn object_rows_reject_forged_owner_proof_in_validation() {
        let anonymous = crate::operations::hash(b"anonymous-page");
        let login = crate::operations::hash(b"login-page");
        let observation = object_observation(b"invoice-42-user", true);
        let row = Row::assess_object(
            "/app/object",
            "user",
            Declaration::Denied,
            &observation,
            Some(&anonymous),
            Some(&login),
            true,
            "invoice-42",
            true,
        );
        assert_eq!(row.outcome, Outcome::UnexpectedlyAllowed);
        let ledger = Authorization {
            candidates: 1,
            evaluated: 1,
            omitted: 0,
            violations: 1,
            rows: vec![row.clone()],
        };
        assert!(ledger.validate(|_| true).is_ok());

        // A row claiming a violation without owner proof is rejected.
        let mut forged = row.clone();
        forged.owner_proven = false;
        let forged_ledger = Authorization {
            candidates: 1,
            evaluated: 1,
            omitted: 0,
            violations: 1,
            rows: vec![forged],
        };
        assert!(forged_ledger.validate(|_| true).is_err());
        // An invalid operator label is rejected.
        let mut invalid_label = row;
        invalid_label.object_id = Some("invoice 42".into());
        let invalid_ledger = Authorization {
            candidates: 1,
            evaluated: 1,
            omitted: 0,
            violations: 1,
            rows: vec![invalid_label],
        };
        assert!(invalid_ledger.validate(|_| true).is_err());
    }

    #[test]
    fn object_fixture_validation_rejects_ambiguous_markers() {
        let roles: BTreeSet<&str> = ["admin", "user", "guest"].into_iter().collect();
        let expectation = Expectation {
            path: "/app/object".into(),
            allowed_roles: vec![],
            denied_roles: vec!["user".into()],
            contains: None,
            objects: vec![object_fixture()],
        };
        assert!(expectation.validate(&roles).is_ok());

        let mut missing_owner = expectation.clone();
        missing_owner.objects[0].markers.remove("admin");
        assert!(missing_owner.validate(&roles).is_err());

        let mut missing_role = expectation.clone();
        missing_role.objects[0].markers.remove("user");
        assert!(missing_role.validate(&roles).is_err());

        let mut duplicate = expectation.clone();
        duplicate.objects[0]
            .markers
            .insert("user".into(), "invoice-42-owner".into());
        assert!(duplicate.validate(&roles).is_err());

        let mut empty = expectation.clone();
        empty.objects[0]
            .markers
            .insert("user".into(), String::new());
        assert!(empty.validate(&roles).is_err());

        let mut unselected_owner = expectation.clone();
        unselected_owner.objects[0].owner_role = "ghost".into();
        assert!(unselected_owner.validate(&roles).is_err());

        let mut owner_denied = expectation.clone();
        owner_denied.denied_roles = vec!["admin".into()];
        assert!(owner_denied.validate(&roles).is_err());

        let mut invalid_label = expectation.clone();
        invalid_label.objects[0].object_id = "invoice 42".into();
        assert!(invalid_label.validate(&roles).is_err());

        let mut marker_outside_contains = expectation;
        marker_outside_contains.contains = Some("success".into());
        assert!(marker_outside_contains.validate(&roles).is_err());
    }

    #[test]
    fn config_validation_rejects_cross_expectation_duplicate_object_markers() {
        let sessions = vec![
            SessionReference {
                id: "a".into(),
                role: "admin".into(),
            },
            SessionReference {
                id: "b".into(),
                role: "user".into(),
            },
        ];
        let expectations = vec![
            Expectation {
                path: "/app/object".into(),
                allowed_roles: vec![],
                denied_roles: vec!["user".into()],
                contains: None,
                objects: vec![object_fixture()],
            },
            Expectation {
                path: "/app/other".into(),
                allowed_roles: vec![],
                denied_roles: vec!["user".into()],
                contains: None,
                objects: vec![object_fixture()],
            },
        ];
        assert!(validate_config(true, 2, &expectations, &sessions).is_err());
    }

    #[test]
    fn config_validation_requires_two_sessions_and_bounded_checks() {
        let sessions = vec![
            SessionReference {
                id: "a".into(),
                role: "admin".into(),
            },
            SessionReference {
                id: "b".into(),
                role: "user".into(),
            },
        ];
        let expectations = vec![Expectation {
            path: "/app/object".into(),
            allowed_roles: vec![],
            denied_roles: vec!["user".into()],
            contains: Some("ok".into()),
            objects: vec![],
        }];
        assert!(validate_config(true, 2, &expectations, &sessions).is_ok());
        assert!(validate_config(true, 1, &expectations, &sessions).is_ok());
        assert!(validate_config(true, 0, &expectations, &sessions).is_err());
        assert!(validate_config(true, 2, &expectations, &sessions[..1]).is_err());
        assert!(validate_config(true, 2, &[], &sessions).is_err());
        assert!(validate_config(false, 2, &[], &[]).is_ok());
    }

    #[test]
    fn row_round_trips_without_body_bytes() {
        let baseline = crate::operations::hash(b"anonymous");
        let obs = success_observation();
        let row = Row::assess(
            "/app/object",
            "user",
            Declaration::Denied,
            &obs,
            Some(&baseline),
            true,
        );
        let encoded = serde_json::to_string(&row).unwrap();
        assert!(!encoded.contains("secret"));
        let restored: Row = serde_json::from_str(&encoded).unwrap();
        assert_eq!(restored.outcome, row.outcome);
    }
}
