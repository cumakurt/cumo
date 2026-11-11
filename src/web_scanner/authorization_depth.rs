// SPDX-License-Identifier: AGPL-3.0-only
//! Conservative authorization-depth ledger over bounded operator-declared fixtures.
//!
//! Three independent declaration families, all GET-primary with strict mutation gating:
//!
//! 1. **BFLA endpoint/method matrix** — one scoped canonical query-free endpoint, the roles
//!    allowed to use it, the single role denied, and a per-role unique success marker.
//!    [`Outcome::UnexpectedlyAllowed`] requires the denied role to receive a complete 200
//!    whose body contains that role's own unique marker verbatim, the response to differ from
//!    both the anonymous baseline and the observed login/error baseline, and at least one
//!    allowed role to have proved the endpoint with its own marker. A missing allowed-role
//!    proof is never a violation.
//! 2. **Mass assignment** — a writable field, an approved form/JSON body fixture, the field's
//!    pre-state value, a unique post-state marker and an explicit restoration program of at
//!    most four same-origin GET/POST steps. Confirmation requires the follow-up GET to carry
//!    the post-state marker and the restoration program to succeed. A failed restoration is
//!    [`Outcome::RestorationRequired`] and never confirmed.
//! 3. **Workflow ordering** — a declared multi-step sequence (at most six steps) with per-step
//!    success markers and explicit `replay:"idempotent"` plus `restore` on every mutation
//!    step. Confirmation requires out-of-order execution to reach a marker state the in-order
//!    run cannot, with restoration verified for every mutation. An out-of-order run that
//!    merely repeats the in-order result is [`Outcome::Inconclusive`].
//!
//! Classification is strict. Response similarity alone is never evidence. No confirmed row is
//! ever produced without the declared proof. Markers, bodies, secrets and cookies are never
//! stored on a row or serialized into a report. Rows recompute their outcome and confidence
//! from stored observations inside [`Bfla::validate`], [`MassAssignment::validate`] and
//! [`WorkflowOrder::validate`]; forged confirmed rows are rejected.

// Self-contained public API for the main session to wire into `web_scanner`/`engine`.
// Until that wiring lands, the exported declarations are intentionally unused in the
// binary target and are exercised by `authorization_depth_tests`.
// BFLA is wired into the engine. Mass assignment and workflow ordering are fully
// implemented and tested but stay engine-blocked because the scanner's authenticated
// transport is GET-only; they are not executed until a mutation-capable transport exists.
#![allow(dead_code)]

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const MAX_MARKER_LEN: usize = 128;
const MAX_LABEL_LEN: usize = 64;
const MAX_FIELD_LEN: usize = 128;
const MAX_VALUE_LEN: usize = 8192;
const MAX_PATH_LEN: usize = 256;
const MAX_FIXTURE_FIELDS: usize = 32;
const MAX_RESTORE_STEPS: usize = 4;
const MAX_WORKFLOW_STEPS: usize = 6;
const MAX_BFLA_ROLES: usize = 3;
const MAX_BFLA_EXPECTATIONS: usize = 8;
const MAX_BFLA_ROWS: usize = MAX_BFLA_EXPECTATIONS * MAX_BFLA_ROLES;
const MAX_MASS_EXPECTATIONS: usize = 4;
const MAX_MASS_ROWS: usize = MAX_MASS_EXPECTATIONS;
const MAX_WORKFLOW_EXPECTATIONS: usize = 4;
const MAX_WORKFLOW_ROWS: usize = MAX_WORKFLOW_EXPECTATIONS;
const MAX_BODY_BYTES: usize = 32768;

/// Default probe ceilings; each family is independently opt-in.
pub const DEFAULT_MAX_BFLA_CHECKS: usize = 2;
pub const DEFAULT_MAX_MASS_ASSIGNMENT_CHECKS: usize = 2;
pub const DEFAULT_MAX_WORKFLOW_ORDER_CHECKS: usize = 2;

const BFLA_RULE: &str = "BFLA expectations require a canonical query-free endpoint, one denied role outside a non-empty allowed-role list of valid session roles, a GET method or a POST with an explicit one-use permit, and one unique bounded success marker for every declared role";
const MASS_RULE: &str = "Mass-assignment expectations require a bounded field name, an approved form or JSON body fixture that assigns the field to the unique post-state marker, a pre-state value, a canonical readback GET path and an explicit restoration program of one to four same-origin steps";
const WORKFLOW_RULE: &str = "Workflow-order expectations require two to six steps with unique bounded success markers; every mutating step must declare replay \"idempotent\" with an explicit restore, and non-mutating steps must not declare replay or restore";
const RESTORE_RULE: &str = "Restoration programs require a canonical start path and one to four same-origin GET/POST steps";

// ---------------------------------------------------------------------------
// Shared assessment model (M8 expectation shape).
// ---------------------------------------------------------------------------

/// Outcome of one declared observation or comparison.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// A denied role received a login/password form, HTTP 401/403 or a login-page marker.
    DeniedObserved,
    /// An allowed role received a complete 2xx carrying its declared success marker.
    AllowedObserved,
    /// A denied role proved the endpoint with its own marker under the BFLA conditions.
    UnexpectedlyAllowed,
    /// Mass assignment: the post-state marker was observed and restoration succeeded.
    MassAssignmentObserved,
    /// Mass assignment: the post-state marker was observed but restoration failed.
    RestorationRequired,
    /// Workflow: out-of-order execution reached a marker state the in-order run cannot.
    UnexpectedOrder,
    /// Response similarity alone, redirects or an unexplained difference.
    Inconclusive,
    /// Observation missing, incomplete or a declared success marker is absent.
    Unassessed,
}

/// Evidence strength for one row. [`Confidence::Confirmed`] is reserved for the three
/// declared-proven cases above and is never produced from response similarity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// A declared expectation was proven violated under its full confirmation conditions.
    Confirmed,
    /// The declared expectation was observed; no violation.
    Unconfirmed,
    /// The comparison itself was not stable enough to interpret.
    Inconclusive,
    /// Observation missing, incomplete or limited.
    Unassessed,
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
    pub marker_present: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Assessment {
    pub outcome: Outcome,
    pub confidence: Confidence,
}

fn assessment(outcome: Outcome, confidence: Confidence) -> Assessment {
    Assessment {
        outcome,
        confidence,
    }
}

fn valid_marker(marker: &str) -> bool {
    !marker.is_empty() && marker.len() <= MAX_MARKER_LEN && !marker.chars().any(char::is_control)
}

fn valid_label(value: &str) -> bool {
    (1..=MAX_LABEL_LEN).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-.:".contains(&byte))
}

fn valid_field_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_FIELD_LEN && !name.chars().any(char::is_control)
}

fn valid_value(value: &str) -> bool {
    value.len() <= MAX_VALUE_LEN && !value.chars().any(char::is_control)
}

/// Retained GET surfaces stay canonical, query-free and bounded.
fn valid_get_path(path: &str) -> bool {
    crate::web_assessment::valid_path(path) && !path.contains('?') && path.len() <= MAX_PATH_LEN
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
}

/// Mask credential-style field names before retention, matching
/// `web_scanner::browser::mask_storage_key`. Values are never accepted here.
pub const MASKED_FIELD_NAME: &str = "[credential]";
pub const HASHED_FIELD_NAME_PREFIX: &str = "field-";

const CREDENTIAL_FIELD_MARKERS: &[&str] = &[
    "token",
    "secret",
    "password",
    "passwd",
    "session",
    "apikey",
    "api_key",
    "authorization",
    "credential",
    "csrf",
];

pub fn mask_field_name(name: &str) -> String {
    let lower = name.to_ascii_lowercase().replace('-', "_");
    if CREDENTIAL_FIELD_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
    {
        return MASKED_FIELD_NAME.into();
    }
    let digest = crate::operations::hash(name.as_bytes());
    format!("{HASHED_FIELD_NAME_PREFIX}{}", &digest[..12])
}

// ---------------------------------------------------------------------------
// Mutation gating: permit, restore, replay (local equivalents; see module docs).
// ---------------------------------------------------------------------------

/// Local equivalent of `web_sessions::browser_login::permit::Permit`. That type is private
/// to `web_sessions` and is not importable from this module. Validation rules match: a
/// scoped path, exactly one of a form field map or a JSON object body, bounded names and
/// values, and no control characters. The caller owns the one-use window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Permit {
    pub path: String,
    pub encoding: Encoding,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<BTreeMap<String, Option<String>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<BTreeMap<String, String>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Encoding {
    Form,
    Json,
}

impl Permit {
    pub fn validate(&self) -> Result<(), String> {
        if !valid_get_path(&self.path) {
            return Err(
                "Mutation permits require a canonical query-free path and one explicit body declaration"
                    .into(),
            );
        }
        match (&self.fields, &self.body) {
            (Some(fields), None) => {
                if fields.is_empty()
                    || fields.len() > MAX_FIXTURE_FIELDS
                    || fields.iter().any(|(key, value)| {
                        !valid_field_name(key)
                            || value.as_ref().is_some_and(|value| !valid_value(value))
                    })
                {
                    return Err("Mutation permits require bounded explicit string fields".into());
                }
            }
            (None, Some(body)) => {
                if self.encoding != Encoding::Json
                    || body.is_empty()
                    || body.len() > MAX_FIXTURE_FIELDS
                    || body
                        .iter()
                        .any(|(key, value)| !valid_field_name(key) || !valid_value(value))
                {
                    return Err("Mutation permits require a bounded JSON object body".into());
                }
            }
            _ => {
                return Err("Mutation permits require exactly one of fields or json body".into());
            }
        }
        Ok(())
    }

    /// Whether the approved fixture assigns `field` to exactly `value`.
    pub fn assigns(&self, field: &str, value: &str) -> bool {
        match (&self.fields, &self.body) {
            (Some(fields), None) => fields
                .get(field)
                .and_then(Option::as_deref)
                .is_some_and(|declared| declared == value),
            (None, Some(body)) => body.get(field).is_some_and(|declared| declared == value),
            _ => false,
        }
    }
}

/// Explicit operator/author declaration that a mutating step may be executed again.
/// Mirrors `web_sessions::browser_login::Replay`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Replay {
    #[default]
    Undeclared,
    Idempotent,
}

/// Explicit restoration instruction that must accompany a replay declaration on a
/// mutating step. Mirrors `web_sessions::browser_login::Restore`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Restore {
    /// The step is safe to run again with no cleanup.
    ReplaySafe,
    /// A bounded same-origin GET/POST program that restores prior observable state.
    RevertWith(RestoreProgram),
}

/// Bounded restoration program. The initial scoped GET is `start`; POSTs reuse the
/// one-use permit mechanism. Mirrors `web_sessions::browser_login::Revert`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreProgram {
    pub start: String,
    pub steps: Vec<RestoreStep>,
}

/// GET/POST restoration actions. No nested declarations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum RestoreStep {
    Navigate { path: String },
    Post { permit: Permit },
}

impl RestoreProgram {
    pub fn validate(&self) -> Result<(), String> {
        if !valid_get_path(&self.start)
            || self.steps.is_empty()
            || self.steps.len() > MAX_RESTORE_STEPS
        {
            return Err(RESTORE_RULE.into());
        }
        for step in &self.steps {
            match step {
                RestoreStep::Navigate { path } => {
                    if !valid_get_path(path) {
                        return Err(RESTORE_RULE.into());
                    }
                }
                RestoreStep::Post { permit } => permit.validate()?,
            }
        }
        Ok(())
    }
}

impl Restore {
    fn validate(&self) -> Result<(), String> {
        match self {
            Restore::ReplaySafe => Ok(()),
            Restore::RevertWith(program) => program.validate(),
        }
    }
}

// ---------------------------------------------------------------------------
// Family 1 — BFLA endpoint/method matrix.
// ---------------------------------------------------------------------------

/// Whether the operator declared the role as allowed or denied for the endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoleDeclaration {
    Allowed,
    Denied,
}

/// GET-primary method. POST requires an explicit one-use permit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub enum BflaMethod {
    Get,
    Post { permit: Permit },
}

/// Stable method label recorded on rows so method-level differences stay separate
/// from role differences. Never carries a permit or body.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    Get,
    Post,
}

impl BflaMethod {
    fn label(&self) -> Method {
        match self {
            BflaMethod::Get => Method::Get,
            BflaMethod::Post { .. } => Method::Post,
        }
    }
}

/// Operator-declared BFLA endpoint/method expectation. `path` is a retained GET surface
/// (canonical, query-free). `markers` maps each probed role to the unique string that proves
/// this specific endpoint's content was returned. Markers are transient comparison inputs
/// and are never serialized into a report or finding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BflaExpectation {
    pub path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_roles: Vec<String>,
    pub denied_role: String,
    pub method: BflaMethod,
    pub markers: BTreeMap<String, String>,
}

impl BflaExpectation {
    pub fn validate(&self, session_roles: &BTreeSet<&str>) -> Result<(), String> {
        if !valid_get_path(&self.path)
            || self.allowed_roles.is_empty()
            || self.allowed_roles.len() + 1 > MAX_BFLA_ROLES
            || self
                .allowed_roles
                .iter()
                .any(|role| role == &self.denied_role)
            || self
                .allowed_roles
                .iter()
                .chain(std::iter::once(&self.denied_role))
                .any(|role| !crate::web_assessment::valid_role_name(role))
            || self
                .allowed_roles
                .iter()
                .chain(std::iter::once(&self.denied_role))
                .any(|role| !session_roles.contains(role.as_str()))
        {
            return Err(BFLA_RULE.into());
        }
        if let BflaMethod::Post { permit } = &self.method {
            permit.validate()?;
        }
        let mut markers = BTreeSet::new();
        for role in self
            .allowed_roles
            .iter()
            .chain(std::iter::once(&self.denied_role))
        {
            let Some(marker) = self.markers.get(role) else {
                return Err(BFLA_RULE.into());
            };
            if !valid_marker(marker) || !markers.insert(marker.as_str()) {
                return Err(BFLA_RULE.into());
            }
        }
        if self.markers.len() != self.allowed_roles.len() + 1 {
            return Err(BFLA_RULE.into());
        }
        Ok(())
    }
}

/// Pure, conservative BFLA evaluation. Only a denied role whose complete 2xx body differs
/// from both the anonymous and the observed login/error baseline, carries the denied role's
/// own unique marker verbatim, and is accompanied by at least one allowed-role proof can
/// yield [`Outcome::UnexpectedlyAllowed`]. Response similarity alone, redirects, login
/// pages, missing markers and a missing allowed-role proof can never yield a violation.
pub fn evaluate_bfla(
    declaration: RoleDeclaration,
    observation: &Observation,
    anonymous_baseline_hash: Option<&str>,
    login_baseline_hash: Option<&str>,
    allowed_proven: bool,
    marker_declared: bool,
) -> Assessment {
    if !observation.complete || observation.body_hash.is_none() {
        return assessment(Outcome::Unassessed, Confidence::Unassessed);
    }
    let body = observation.body_hash.as_deref();
    let matches_baseline = |baseline: Option<&str>| baseline.is_some_and(|hash| body == Some(hash));
    match declaration {
        RoleDeclaration::Denied => {
            if observation.status == 401 || observation.status == 403 || observation.login_form {
                return assessment(Outcome::DeniedObserved, Confidence::Unconfirmed);
            }
            if !(200..=299).contains(&observation.status) {
                return assessment(Outcome::Inconclusive, Confidence::Inconclusive);
            }
            if matches_baseline(anonymous_baseline_hash) || matches_baseline(login_baseline_hash) {
                // Identical anonymous or login/error page: response similarity alone.
                return assessment(Outcome::Inconclusive, Confidence::Inconclusive);
            }
            if !marker_declared || !observation.marker_present {
                return assessment(Outcome::Unassessed, Confidence::Unassessed);
            }
            if !allowed_proven || anonymous_baseline_hash.is_none() {
                // No allowed-role proof, or no anonymous baseline to differ from.
                return assessment(Outcome::Unassessed, Confidence::Unassessed);
            }
            assessment(Outcome::UnexpectedlyAllowed, Confidence::Confirmed)
        }
        RoleDeclaration::Allowed => {
            if observation.status == 401 || observation.status == 403 || observation.login_form {
                return assessment(Outcome::Inconclusive, Confidence::Inconclusive);
            }
            if !(200..=299).contains(&observation.status) {
                return assessment(Outcome::Inconclusive, Confidence::Inconclusive);
            }
            if !marker_declared || !observation.marker_present {
                return assessment(Outcome::Unassessed, Confidence::Unassessed);
            }
            assessment(Outcome::AllowedObserved, Confidence::Unconfirmed)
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
        u8::from(observation.marker_present)
    )
}

fn role_label(declaration: RoleDeclaration) -> &'static str {
    match declaration {
        RoleDeclaration::Allowed => "allowed",
        RoleDeclaration::Denied => "denied",
    }
}

fn method_label(method: Method) -> &'static str {
    match method {
        Method::Get => "get",
        Method::Post => "post",
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BflaRow {
    pub path: String,
    pub role: String,
    pub declaration: RoleDeclaration,
    pub method: Method,
    pub outcome: Outcome,
    pub confidence: Confidence,
    pub observation: Observation,
    pub marker_declared: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anonymous_baseline_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_baseline_hash: Option<String>,
    /// Whether at least one allowed-role request already proved the endpoint with its own marker.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allowed_proven: bool,
    pub evidence_hash: String,
    /// Bounded exchange of the role probe that produced this row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_exchange: Option<crate::model::HttpExchange>,
}

impl BflaRow {
    #[allow(clippy::too_many_arguments)]
    pub fn assess(
        path: &str,
        role: &str,
        declaration: RoleDeclaration,
        method: Method,
        observation: &Observation,
        anonymous_baseline_hash: Option<&str>,
        login_baseline_hash: Option<&str>,
        allowed_proven: bool,
        marker_declared: bool,
    ) -> Self {
        let expected = evaluate_bfla(
            declaration,
            observation,
            anonymous_baseline_hash,
            login_baseline_hash,
            allowed_proven,
            marker_declared,
        );
        Self {
            path: path.into(),
            role: role.into(),
            declaration,
            method,
            outcome: expected.outcome,
            confidence: expected.confidence,
            observation: observation.clone(),
            marker_declared,
            anonymous_baseline_hash: anonymous_baseline_hash.map(str::to_owned),
            login_baseline_hash: login_baseline_hash.map(str::to_owned),
            allowed_proven,
            evidence_hash: bfla_evidence(
                path,
                role,
                declaration,
                method,
                observation,
                anonymous_baseline_hash,
                login_baseline_hash,
                allowed_proven,
                marker_declared,
                expected,
            ),
            http_exchange: None,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn bfla_evidence(
    path: &str,
    role: &str,
    declaration: RoleDeclaration,
    method: Method,
    observation: &Observation,
    anonymous_baseline_hash: Option<&str>,
    login_baseline_hash: Option<&str>,
    allowed_proven: bool,
    marker_declared: bool,
    expected: Assessment,
) -> String {
    crate::operations::hash(
        format!(
            "{path}\0{role}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{:?}\0{:?}",
            role_label(declaration),
            method_label(method),
            observation_part(observation),
            anonymous_baseline_hash.unwrap_or(""),
            login_baseline_hash.unwrap_or(""),
            u8::from(allowed_proven),
            u8::from(marker_declared),
            expected.outcome,
            expected.confidence
        )
        .as_bytes(),
    )
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bfla {
    /// (expectation, role) pairs considered for this report.
    pub candidates: usize,
    /// Rows with a complete response observation.
    pub evaluated: usize,
    /// Candidates not probed because of limits, budgets or cancellation.
    pub omitted: usize,
    /// Rows whose stored observations recompute to a confirmed BFLA violation.
    pub violations: usize,
    pub rows: Vec<BflaRow>,
}

impl Bfla {
    pub fn validate<F>(&self, in_scope: F) -> Result<(), String>
    where
        F: Fn(&str) -> bool,
    {
        if self.rows.len() > MAX_BFLA_ROWS
            || self.candidates > MAX_BFLA_ROWS + MAX_BFLA_ROWS / 2
            || self.omitted > MAX_BFLA_ROWS + MAX_BFLA_ROWS / 2
            || self.rows.len() + self.omitted != self.candidates
            || self.evaluated > self.rows.len()
            || self.violations > self.rows.len()
        {
            return Err("Invalid BFLA envelope".into());
        }
        let mut keys = BTreeSet::new();
        let mut evaluated = 0;
        let mut violations = 0;
        for row in &self.rows {
            if !in_scope(&row.path)
                || !valid_get_path(&row.path)
                || !crate::web_assessment::valid_role_name(&row.role)
                || !digest(&row.evidence_hash)
                || !keys.insert((&row.path, &row.role))
                || row
                    .http_exchange
                    .as_ref()
                    .is_some_and(|exchange| exchange.validate().is_err())
            {
                return Err("Invalid BFLA row".into());
            }
            if !valid_observation(&row.observation) {
                return Err("Invalid BFLA observation".into());
            }
            if row
                .anonymous_baseline_hash
                .as_ref()
                .is_some_and(|hash| !digest(hash))
                || row
                    .login_baseline_hash
                    .as_ref()
                    .is_some_and(|hash| !digest(hash))
            {
                return Err("Invalid BFLA baseline hash".into());
            }
            let expected = evaluate_bfla(
                row.declaration,
                &row.observation,
                row.anonymous_baseline_hash.as_deref(),
                row.login_baseline_hash.as_deref(),
                row.allowed_proven,
                row.marker_declared,
            );
            let recomputed = bfla_evidence(
                &row.path,
                &row.role,
                row.declaration,
                row.method,
                &row.observation,
                row.anonymous_baseline_hash.as_deref(),
                row.login_baseline_hash.as_deref(),
                row.allowed_proven,
                row.marker_declared,
                expected,
            );
            if row.outcome != expected.outcome
                || row.confidence != expected.confidence
                || row.evidence_hash != recomputed
            {
                return Err("BFLA outcome differs from its observations".into());
            }
            if row.confidence == Confidence::Confirmed
                && (row.declaration != RoleDeclaration::Denied
                    || expected.outcome != Outcome::UnexpectedlyAllowed
                    || !row.allowed_proven
                    || !row.observation.marker_present
                    || row.anonymous_baseline_hash.is_none())
            {
                return Err("BFLA confirmed row lacks its declared proof".into());
            }
            if row.observation.complete {
                evaluated += 1;
            }
            if row.confidence == Confidence::Confirmed {
                violations += 1;
            }
        }
        if self.evaluated != evaluated || self.violations != violations {
            return Err("BFLA counters differ from retained rows".into());
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Family 2 — Mass assignment with verified restoration.
// ---------------------------------------------------------------------------

/// Operator-declared mass-assignment expectation. The approved fixture is the sole mutation
/// body; no mutation is eligible without both the fixture and an explicit restoration
/// program. Markers and body values are transient comparison inputs and never serialize.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MassAssignmentExpectation {
    /// Stable operator label.
    pub id: String,
    /// Writable field name being assigned.
    pub field: String,
    /// Approved mutation body fixture (form or JSON). Its path is the mutation surface.
    pub fixture: Permit,
    /// The field's pre-state value.
    pub pre_state: String,
    /// Unique post-state marker expected verbatim in the follow-up GET.
    pub post_marker: String,
    /// Follow-up GET that must contain the post-state marker.
    pub readback_path: String,
    /// Explicit restoration program (bounded same-origin GET/POST, at most four steps).
    pub restore: RestoreProgram,
}

impl MassAssignmentExpectation {
    pub fn validate(&self) -> Result<(), String> {
        if !valid_label(&self.id)
            || !valid_field_name(&self.field)
            || !valid_value(&self.pre_state)
            || !valid_marker(&self.post_marker)
            || !valid_get_path(&self.readback_path)
        {
            return Err(MASS_RULE.into());
        }
        self.fixture.validate()?;
        self.restore.validate()?;
        // The approved fixture must assign the declared field to the post-state marker so
        // the write is fully declared; a fixture that writes anything else is not eligible.
        if !self.fixture.assigns(&self.field, &self.post_marker) {
            return Err(MASS_RULE.into());
        }
        Ok(())
    }
}

/// Pure, conservative mass-assignment evaluation. [`Outcome::MassAssignmentObserved`] with
/// [`Confidence::Confirmed`] requires a complete follow-up GET that carries the post-state
/// marker and a successful restoration program. A failed restoration is
/// [`Outcome::RestorationRequired`] and never confirmed.
pub fn evaluate_mass(
    mutation: &Observation,
    readback: &Observation,
    restored: bool,
    post_marker_declared: bool,
) -> Assessment {
    if !mutation.complete
        || mutation.body_hash.is_none()
        || !readback.complete
        || readback.body_hash.is_none()
    {
        return assessment(Outcome::Unassessed, Confidence::Unassessed);
    }
    if !(200..=299).contains(&mutation.status) || !(200..=299).contains(&readback.status) {
        return assessment(Outcome::Inconclusive, Confidence::Inconclusive);
    }
    if !post_marker_declared || !readback.marker_present {
        return assessment(Outcome::Unassessed, Confidence::Unassessed);
    }
    if !restored {
        // Failed restoration is never confirmed.
        return assessment(Outcome::RestorationRequired, Confidence::Unconfirmed);
    }
    assessment(Outcome::MassAssignmentObserved, Confidence::Confirmed)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MassAssignmentRow {
    pub id: String,
    /// Mutation surface path (retained GET-compatible canonical path).
    pub path: String,
    /// Credential-style names are masked before retention.
    pub field: String,
    pub outcome: Outcome,
    pub confidence: Confidence,
    pub mutation: Observation,
    pub readback: Observation,
    /// Whether the declared restoration program completed successfully.
    pub restored: bool,
    pub post_marker_declared: bool,
    pub evidence_hash: String,
}

impl MassAssignmentRow {
    #[allow(clippy::too_many_arguments)]
    pub fn assess(
        id: &str,
        path: &str,
        field: &str,
        mutation: &Observation,
        readback: &Observation,
        restored: bool,
        post_marker_declared: bool,
    ) -> Self {
        let expected = evaluate_mass(mutation, readback, restored, post_marker_declared);
        let masked = mask_field_name(field);
        Self {
            id: id.into(),
            path: path.into(),
            field: masked.clone(),
            outcome: expected.outcome,
            confidence: expected.confidence,
            mutation: mutation.clone(),
            readback: readback.clone(),
            restored,
            post_marker_declared,
            evidence_hash: mass_evidence(
                id,
                path,
                &masked,
                mutation,
                readback,
                restored,
                post_marker_declared,
                expected,
            ),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn mass_evidence(
    id: &str,
    path: &str,
    masked_field: &str,
    mutation: &Observation,
    readback: &Observation,
    restored: bool,
    post_marker_declared: bool,
    expected: Assessment,
) -> String {
    crate::operations::hash(
        format!(
            "{id}\0{path}\0{masked_field}\0{}\0{}\0{}\0{}\0{:?}\0{:?}",
            observation_part(mutation),
            observation_part(readback),
            u8::from(restored),
            u8::from(post_marker_declared),
            expected.outcome,
            expected.confidence
        )
        .as_bytes(),
    )
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MassAssignment {
    pub candidates: usize,
    pub evaluated: usize,
    pub omitted: usize,
    pub violations: usize,
    pub rows: Vec<MassAssignmentRow>,
}

impl MassAssignment {
    pub fn validate<F>(&self, in_scope: F) -> Result<(), String>
    where
        F: Fn(&str) -> bool,
    {
        if self.rows.len() > MAX_MASS_ROWS
            || self.candidates > MAX_MASS_ROWS * 2
            || self.omitted > MAX_MASS_ROWS * 2
            || self.rows.len() + self.omitted != self.candidates
            || self.evaluated > self.rows.len()
            || self.violations > self.rows.len()
        {
            return Err("Invalid mass-assignment envelope".into());
        }
        let mut keys = BTreeSet::new();
        let mut evaluated = 0;
        let mut violations = 0;
        for row in &self.rows {
            if !valid_label(&row.id)
                || !in_scope(&row.path)
                || !valid_get_path(&row.path)
                || row.field.is_empty()
                || row.field.len() > MAX_FIELD_LEN
                || row.field.chars().any(char::is_control)
                || !digest(&row.evidence_hash)
                || !keys.insert(&row.id)
            {
                return Err("Invalid mass-assignment row".into());
            }
            if !valid_observation(&row.mutation) || !valid_observation(&row.readback) {
                return Err("Invalid mass-assignment observation".into());
            }
            let expected = evaluate_mass(
                &row.mutation,
                &row.readback,
                row.restored,
                row.post_marker_declared,
            );
            let recomputed = mass_evidence(
                &row.id,
                &row.path,
                &row.field,
                &row.mutation,
                &row.readback,
                row.restored,
                row.post_marker_declared,
                expected,
            );
            if row.outcome != expected.outcome
                || row.confidence != expected.confidence
                || row.evidence_hash != recomputed
            {
                return Err("Mass-assignment outcome differs from its observations".into());
            }
            if row.confidence == Confidence::Confirmed
                && (expected.outcome != Outcome::MassAssignmentObserved
                    || !row.restored
                    || !row.readback.marker_present
                    || !row.post_marker_declared)
            {
                return Err("Mass-assignment confirmed row lacks its declared proof".into());
            }
            if row.mutation.complete && row.readback.complete {
                evaluated += 1;
            }
            if row.confidence == Confidence::Confirmed {
                violations += 1;
            }
        }
        if self.evaluated != evaluated || self.violations != violations {
            return Err("Mass-assignment counters differ from retained rows".into());
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Family 3 — Workflow ordering.
// ---------------------------------------------------------------------------

/// One declared workflow step. Mutating steps (POST) require
/// `replay:"idempotent"` and an explicit `restore`; non-mutating steps must declare
/// neither. Mirrors `web_sessions::browser_login::{Replay, Restore}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowStep {
    pub path: String,
    pub method: BflaMethod,
    pub success_marker: String,
    #[serde(default)]
    pub replay: Replay,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore: Option<Restore>,
}

impl WorkflowStep {
    fn is_mutation(&self) -> bool {
        matches!(self.method, BflaMethod::Post { .. })
    }

    fn validate(&self) -> Result<(), String> {
        if !valid_get_path(&self.path) || !valid_marker(&self.success_marker) {
            return Err(WORKFLOW_RULE.into());
        }
        if let BflaMethod::Post { permit } = &self.method {
            permit.validate()?;
        }
        match (self.is_mutation(), self.replay, self.restore.is_some()) {
            (true, Replay::Idempotent, true) => {}
            (false, Replay::Undeclared, false) => {}
            (false, _, true) => {
                // Restore on a non-mutation is rejected.
                return Err(WORKFLOW_RULE.into());
            }
            _ => return Err(WORKFLOW_RULE.into()),
        }
        if let Some(restore) = &self.restore {
            restore.validate()?;
        }
        Ok(())
    }
}

/// Operator-declared workflow sequence. `steps` are executed in order for the baseline run
/// and in `executed_order` for the out-of-order run. Markers are transient and never serialize.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowOrderExpectation {
    /// Stable operator label.
    pub id: String,
    pub steps: Vec<WorkflowStep>,
}

impl WorkflowOrderExpectation {
    pub fn validate(&self) -> Result<(), String> {
        if !valid_label(&self.id) || self.steps.len() < 2 || self.steps.len() > MAX_WORKFLOW_STEPS {
            return Err(WORKFLOW_RULE.into());
        }
        let mut markers = BTreeSet::new();
        for step in &self.steps {
            step.validate()?;
            if !markers.insert(step.success_marker.as_str()) {
                return Err(WORKFLOW_RULE.into());
            }
        }
        Ok(())
    }
}

/// Pure, conservative workflow-order evaluation. [`Outcome::UnexpectedOrder`] with
/// [`Confidence::Confirmed`] requires the in-order run to establish every declared step
/// marker, the out-of-order run to be a genuine non-identity permutation, every mutation
/// restoration to have succeeded, and the out-of-order result to carry a later step's marker
/// while an earlier step's marker is absent — a state the in-order run cannot reach. An
/// out-of-order run that merely repeats the in-order result is [`Outcome::Inconclusive`].
pub fn evaluate_workflow(
    in_order: &[Observation],
    out_of_order: &[Observation],
    executed_order: &[usize],
    restored: bool,
) -> Assessment {
    let count = in_order.len();
    if count == 0 || count != out_of_order.len() || count != executed_order.len() {
        return assessment(Outcome::Unassessed, Confidence::Unassessed);
    }
    let mut seen = vec![false; count];
    for &step in executed_order {
        if step >= count || seen[step] {
            return assessment(Outcome::Unassessed, Confidence::Unassessed);
        }
        seen[step] = true;
    }
    if in_order
        .iter()
        .chain(out_of_order.iter())
        .any(|observation| !observation.complete || observation.body_hash.is_none())
    {
        return assessment(Outcome::Unassessed, Confidence::Unassessed);
    }
    if !restored {
        return assessment(Outcome::RestorationRequired, Confidence::Unconfirmed);
    }
    let in_markers: Vec<bool> = in_order.iter().map(|o| o.marker_present).collect();
    let out_markers: Vec<bool> = out_of_order.iter().map(|o| o.marker_present).collect();
    // The in-order run must establish the declared sequential state.
    if !in_markers.iter().all(|present| *present) {
        return assessment(Outcome::Unassessed, Confidence::Unassessed);
    }
    // The out-of-order run must actually be out-of-order.
    let identity = executed_order
        .iter()
        .enumerate()
        .all(|(position, step)| position == *step);
    if identity {
        return assessment(Outcome::Inconclusive, Confidence::Inconclusive);
    }
    // Unreachable-by-in-order state: a later step's marker present while an earlier
    // step's marker is absent. In-order execution with working prerequisites never
    // produces that pattern once every in-order step succeeded.
    let unreachable = out_markers
        .iter()
        .enumerate()
        .any(|(index, later)| *later && out_markers[..index].iter().any(|earlier| !*earlier));
    if unreachable {
        return assessment(Outcome::UnexpectedOrder, Confidence::Confirmed);
    }
    // Out-of-order merely repeated the in-order result (or a subset without the
    // unreachable pattern): never a violation.
    assessment(Outcome::Inconclusive, Confidence::Inconclusive)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowRow {
    pub id: String,
    pub outcome: Outcome,
    pub confidence: Confidence,
    /// Per-step observations of the in-order run, in declared step order.
    pub in_order: Vec<Observation>,
    /// Per-step observations of the out-of-order run, in declared step order.
    pub out_of_order: Vec<Observation>,
    /// Executed step indices for the out-of-order run (a permutation of 0..n).
    pub executed_order: Vec<usize>,
    /// Whether every mutation step's restoration program succeeded.
    pub restored: bool,
    pub evidence_hash: String,
}

impl WorkflowRow {
    pub fn assess(
        id: &str,
        in_order: &[Observation],
        out_of_order: &[Observation],
        executed_order: &[usize],
        restored: bool,
    ) -> Self {
        let expected = evaluate_workflow(in_order, out_of_order, executed_order, restored);
        Self {
            id: id.into(),
            outcome: expected.outcome,
            confidence: expected.confidence,
            in_order: in_order.to_vec(),
            out_of_order: out_of_order.to_vec(),
            executed_order: executed_order.to_vec(),
            restored,
            evidence_hash: workflow_evidence(
                id,
                in_order,
                out_of_order,
                executed_order,
                restored,
                expected,
            ),
        }
    }
}

fn workflow_evidence(
    id: &str,
    in_order: &[Observation],
    out_of_order: &[Observation],
    executed_order: &[usize],
    restored: bool,
    expected: Assessment,
) -> String {
    let inside = in_order
        .iter()
        .map(observation_part)
        .collect::<Vec<_>>()
        .join(",");
    let outside = out_of_order
        .iter()
        .map(observation_part)
        .collect::<Vec<_>>()
        .join(",");
    let order = executed_order
        .iter()
        .map(usize::to_string)
        .collect::<Vec<_>>()
        .join(",");
    crate::operations::hash(
        format!(
            "{id}\0{inside}\0{outside}\0{order}\0{}\0{:?}\0{:?}",
            u8::from(restored),
            expected.outcome,
            expected.confidence
        )
        .as_bytes(),
    )
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowOrder {
    pub candidates: usize,
    pub evaluated: usize,
    pub omitted: usize,
    pub violations: usize,
    pub rows: Vec<WorkflowRow>,
}

impl WorkflowOrder {
    pub fn validate(&self) -> Result<(), String> {
        if self.rows.len() > MAX_WORKFLOW_ROWS
            || self.candidates > MAX_WORKFLOW_ROWS * 2
            || self.omitted > MAX_WORKFLOW_ROWS * 2
            || self.rows.len() + self.omitted != self.candidates
            || self.evaluated > self.rows.len()
            || self.violations > self.rows.len()
        {
            return Err("Invalid workflow-order envelope".into());
        }
        let mut keys = BTreeSet::new();
        let mut evaluated = 0;
        let mut violations = 0;
        for row in &self.rows {
            if !valid_label(&row.id)
                || !digest(&row.evidence_hash)
                || !keys.insert(&row.id)
                || row.in_order.len() < 2
                || row.in_order.len() > MAX_WORKFLOW_STEPS
                || row.in_order.len() != row.out_of_order.len()
                || row.in_order.len() != row.executed_order.len()
            {
                return Err("Invalid workflow-order row".into());
            }
            for observation in row.in_order.iter().chain(&row.out_of_order) {
                if !valid_observation(observation) {
                    return Err("Invalid workflow-order observation".into());
                }
            }
            let expected = evaluate_workflow(
                &row.in_order,
                &row.out_of_order,
                &row.executed_order,
                row.restored,
            );
            let recomputed = workflow_evidence(
                &row.id,
                &row.in_order,
                &row.out_of_order,
                &row.executed_order,
                row.restored,
                expected,
            );
            if row.outcome != expected.outcome
                || row.confidence != expected.confidence
                || row.evidence_hash != recomputed
            {
                return Err("Workflow-order outcome differs from its observations".into());
            }
            if row.confidence == Confidence::Confirmed
                && (expected.outcome != Outcome::UnexpectedOrder
                    || !row.restored
                    || !row.in_order.iter().all(|o| o.marker_present))
            {
                return Err("Workflow-order confirmed row lacks its declared proof".into());
            }
            if row
                .in_order
                .iter()
                .chain(&row.out_of_order)
                .all(|o| o.complete)
            {
                evaluated += 1;
            }
            if row.confidence == Confidence::Confirmed {
                violations += 1;
            }
        }
        if self.evaluated != evaluated || self.violations != violations {
            return Err("Workflow-order counters differ from retained rows".into());
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Combined section and configuration validation.
// ---------------------------------------------------------------------------

/// Combined authorization-depth report section the main session can embed.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationDepth {
    pub bfla: Bfla,
    pub mass_assignment: MassAssignment,
    pub workflow_order: WorkflowOrder,
}

impl AuthorizationDepth {
    pub fn validate<F>(&self, in_scope: F) -> Result<(), String>
    where
        F: Fn(&str) -> bool,
    {
        self.bfla.validate(&in_scope)?;
        self.mass_assignment.validate(&in_scope)?;
        self.workflow_order.validate()
    }
}

/// Validate the BFLA configuration surface.
pub fn validate_bfla_config(
    enabled: bool,
    max_checks: usize,
    expectations: &[BflaExpectation],
    session_roles: &BTreeSet<&str>,
) -> Result<(), String> {
    if !(1..=8).contains(&max_checks) {
        return Err("BFLA verification allows a maximum of 1..8 checks".into());
    }
    if expectations.len() > MAX_BFLA_EXPECTATIONS
        || expectations
            .iter()
            .map(|expectation| &expectation.path)
            .collect::<BTreeSet<_>>()
            .len()
            != expectations.len()
    {
        return Err("BFLA expectations require at most 8 unique paths".into());
    }
    let mut markers = BTreeSet::new();
    for expectation in expectations {
        if !enabled && !expectations.is_empty() {
            break;
        }
        expectation.validate(session_roles)?;
        for marker in expectation.markers.values() {
            if !markers.insert(marker.as_str()) {
                return Err("BFLA success markers must be unique across expectations".into());
            }
        }
    }
    Ok(())
}

/// Validate the mass-assignment configuration surface.
pub fn validate_mass_config(
    enabled: bool,
    max_checks: usize,
    expectations: &[MassAssignmentExpectation],
) -> Result<(), String> {
    if !(1..=4).contains(&max_checks) {
        return Err("Mass-assignment verification allows a maximum of 1..4 checks".into());
    }
    if expectations.len() > MAX_MASS_EXPECTATIONS
        || expectations
            .iter()
            .map(|expectation| &expectation.id)
            .collect::<BTreeSet<_>>()
            .len()
            != expectations.len()
    {
        return Err("Mass-assignment expectations require at most 4 unique ids".into());
    }
    let mut markers = BTreeSet::new();
    for expectation in expectations {
        if !enabled && !expectations.is_empty() {
            break;
        }
        expectation.validate()?;
        if !markers.insert(expectation.post_marker.as_str()) {
            return Err(
                "Mass-assignment post-state markers must be unique across expectations".into(),
            );
        }
    }
    Ok(())
}

/// Validate the workflow-order configuration surface.
pub fn validate_workflow_config(
    enabled: bool,
    max_checks: usize,
    expectations: &[WorkflowOrderExpectation],
) -> Result<(), String> {
    if !(1..=4).contains(&max_checks) {
        return Err("Workflow-order verification allows a maximum of 1..4 checks".into());
    }
    if expectations.len() > MAX_WORKFLOW_EXPECTATIONS
        || expectations
            .iter()
            .map(|expectation| &expectation.id)
            .collect::<BTreeSet<_>>()
            .len()
            != expectations.len()
    {
        return Err("Workflow-order expectations require at most 4 unique ids".into());
    }
    let mut markers = BTreeSet::new();
    for expectation in expectations {
        if !enabled && !expectations.is_empty() {
            break;
        }
        expectation.validate()?;
        for step in &expectation.steps {
            if !markers.insert(step.success_marker.as_str()) {
                return Err(
                    "Workflow-order success markers must be unique across expectations".into(),
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "authorization_depth_tests.rs"]
mod authorization_depth_tests;
