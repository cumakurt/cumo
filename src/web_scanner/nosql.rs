// SPDX-License-Identifier: AGPL-3.0-only
//! Conservative NoSQL/XML error-signature ledger for non-mutating GET query inputs.
//!
//! Two bounded, syntactically inert NoSQL/XML-metacharacter probes are compared against a
//! matched baseline/control pair. A row is confirmed only when both independent probes yield
//! the same stable database/driver error-class signature, that signature is absent from
//! baseline/control, and every observation is complete and stable. The token list is
//! deliberately separate from `sql.rs`: those tokens describe SQL engines, while this list
//! covers document/database drivers and XML parsers. Echo alone is never confirmation.
//! This is a NoSQL/XML error-disclosure indicator for a query input. It never establishes
//! NoSQL injection, XML external entity processing, exploitation, data access or any other
//! vulnerability. No payload or response body is retained.

use super::{Placement, scope, verification};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Per-run candidate ceiling; the configuration ceiling is and must remain this low.
const MAX_ROWS: usize = 4;
const MAX_CANDIDATES: usize = 128;
const MAX_BODY_BYTES: usize = 1048576;
const PROBE_HEX_LEN: usize = 16;

pub const DEFAULT_MAX_NOSQL_CHECKS: usize = 2;

/// Bounded NoSQL/XML error-class labels. Detection uses the fixed ASCII token list below and
/// never stores response text. These tokens are intentionally distinct from `sql.rs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorClass {
    /// MongoDB / motor / pymongo family.
    Mongo,
    /// Generic document-database operator or cast failures.
    NoSql,
    /// XML parser and DOM/SAX family.
    Xml,
    /// Managed document-database client exceptions.
    Driver,
}

/// Deterministic priority: specific engine/driver strings before generic parse errors.
/// Tokens are matched ASCII case-insensitively at an alphanumeric boundary so `MongoError`
/// cannot fire inside `NotMongoError`.
const ERROR_TOKENS: &[(ErrorClass, &[&str])] = &[
    (
        ErrorClass::Mongo,
        &[
            "MongoError",
            "MongoServerError",
            "MongoException",
            "mongodb.",
            "pymongo.",
            "Cast to ObjectId failed",
        ],
    ),
    (
        ErrorClass::Xml,
        &[
            "SAXParseException",
            "XMLSyntaxError",
            "XML parsing error",
            "xml_parse",
            "JDOM",
            "Document is empty",
        ],
    ),
    (
        ErrorClass::Driver,
        &[
            "BSONObject",
            "BsonSerializationException",
            "MongoClient",
            "E11000",
        ],
    ),
    // Bare "NoSQL" is omitted: the `cumo-nosql-` probe prefix would self-match.
    (ErrorClass::NoSql, &["nosql injection", "Invalid operator"]),
];

/// Where a probe value was echoed, and whether a NoSQL/XML error-class token was observed.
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
    /// Bounded NoSQL/XML error-class label. Never the matched text or body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_class: Option<ErrorClass>,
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
    /// Both probes produced the same stable NoSQL/XML error-class signature absent from controls.
    DatabaseErrorSignature,
    /// A NoSQL/XML error-class signal appeared without meeting every confirmation condition.
    ErrorSignature,
    /// Stable observations with no NoSQL/XML error-class signature in either test.
    NoErrorSignature,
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
    /// Stable NoSQL/XML error-signature reflection for a query input. Injection is unverified.
    Confirmed,
    /// Echo or a partial signature that establishes no vulnerability.
    Unconfirmed,
    /// The comparison itself was not stable enough to interpret.
    Inconclusive,
    /// Observations were missing, incomplete or limited.
    Unassessed,
}

/// Two distinct syntactically inert NoSQL/XML-metacharacter probes. Only the derived hex
/// identifiers stay in memory; the payload bytes are never serialized.
///
/// * `[$ne]=1` — a classic document-database operator shape used as a plain query value.
///   Inert as a value; surfaces driver/operator error text when a backend parses the value
///   as an operator document.
/// * `cumo-nosql-<hex>'"` — a single-quote and double-quote pair after a distinctive hex
///   token. Inert as a query value; surfaces XML/parser or driver error text when a backend
///   interpolates the value into a statement or document.
pub fn payloads(nonce: &str, index: usize) -> (String, String) {
    let make = |variant: &str| {
        let digest = crate::operations::hash(format!("{nonce}|{index}|nosql|{variant}").as_bytes());
        let hex = &digest[..PROBE_HEX_LEN];
        if variant == "a" {
            "[$ne]=1".to_string()
        } else {
            format!("cumo-nosql-{hex}'\"")
        }
    };
    (make("a"), make("b"))
}

/// Build the probe path for one observed query input. The route must stay canonical and
/// query-free; the payload is encoded as a value, never as a raw URL fragment.
pub fn probe_path(route: &str, name: &str, payload: &str) -> Option<String> {
    verification::probe_path(route, name, payload)
}

/// Scan a complete body for a bounded NoSQL/XML error-class token.
///
/// Returns the highest-priority matching class or [`None`]. The matched text is never
/// retained. Incomplete or undecodable observations must not call this in place of the
/// engine's completeness gate; absence on a complete body is the only meaningful negative.
pub fn error_class(body: &[u8]) -> Option<ErrorClass> {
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

/// Pure, conservative evaluation. Only a stable differential NoSQL/XML error-signature pair
/// over a matched baseline/control pair can yield [`Confidence::Confirmed`].
///
/// Confirmation requires every one of:
/// 1. Baseline and control complete and identical in status and body hash.
/// 2. Neither control contains a probe payload.
/// 3. Neither control contains a NoSQL/XML error-class signature.
/// 4. Both tests complete with the baseline status.
/// 5. Both tests byte-identical to each other.
/// 6. Both tests carry the same NoSQL/XML error-class signature.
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
    if baseline.error_class.is_some() || control.error_class.is_some() {
        return if candidate
            .tests
            .iter()
            .any(|test| test.error_class.is_some())
        {
            assessment(Outcome::ErrorSignature, Confidence::Unconfirmed)
        } else {
            assessment(Outcome::Inconclusive, Confidence::Inconclusive)
        };
    }
    let (first, second) = (&candidate.tests[0], &candidate.tests[1]);
    let same_status = first.status == baseline.status && second.status == baseline.status;
    let same_body = first.body_hash == second.body_hash;
    match (first.error_class, second.error_class) {
        (Some(left), Some(right)) if left == right && same_status && same_body => {
            assessment(Outcome::DatabaseErrorSignature, Confidence::Confirmed)
        }
        (Some(_), Some(_)) | (Some(_), None) | (None, Some(_)) => {
            assessment(Outcome::ErrorSignature, Confidence::Unconfirmed)
        }
        (None, None) => {
            if same_body && first.body_hash == baseline.body_hash {
                assessment(Outcome::NoErrorSignature, Confidence::Unconfirmed)
            } else {
                // Echo or unexplained difference without a NoSQL/XML error-class signature.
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
        observation.error_class.map(error_class_label).unwrap_or("")
    )
}

/// Stable, non-sensitive label for evidence text, hashes and UI rows.
pub fn error_class_label(class: ErrorClass) -> &'static str {
    match class {
        ErrorClass::Mongo => "mongo",
        ErrorClass::NoSql => "nosql",
        ErrorClass::Xml => "xml",
        ErrorClass::Driver => "driver",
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
pub struct NoSql {
    /// Eligible GET query insertion points observed in the retained inventory.
    pub candidates: usize,
    /// Rows with complete baseline, control and both independent test observations.
    pub evaluated: usize,
    /// Eligible candidates that were not probed because of limits or cancellation.
    pub omitted: usize,
    /// Rows whose two independent probes confirmed a stable NoSQL/XML error-signature.
    pub confirmed: usize,
    pub rows: Vec<Row>,
}

impl NoSql {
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
            return Err("Invalid NoSQL/XML error-signature envelope".into());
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
                return Err("Invalid NoSQL/XML error-signature insertion point".into());
            }
            for observation in row.baseline.iter().chain(&row.control) {
                if !valid_observation(observation) || observation.payload_present {
                    return Err("Invalid NoSQL/XML error-signature control observation".into());
                }
            }
            for test in &row.tests {
                if !valid_observation(test) {
                    return Err("Invalid NoSQL/XML error-signature test observation".into());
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
                return Err(
                    "NoSQL/XML error-signature outcome differs from its observations".into(),
                );
            }
            if complete(&candidate) {
                evaluated += 1;
            }
            if row.confidence == Confidence::Confirmed {
                confirmed += 1;
            }
        }
        if self.evaluated != evaluated || self.confirmed != confirmed {
            return Err("NoSQL/XML error-signature counters differ from retained rows".into());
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
        && (observation.error_class.is_none() || observation.complete)
        && observation
            .body_hash
            .as_ref()
            .is_none_or(|hash| digest(hash))
}

fn digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

// ---------------------------------------------------------------------------
// MongoDB operator differential matrix (Phase 3)
// ---------------------------------------------------------------------------

/// Maximum accepted length of one MongoDB operator value fragment.
pub const MAX_MONGO_FRAGMENT: usize = 128;
const MONGO_HEX_LEN: usize = 16;

/// Server-side operators accepted by this matrix. `$where`, `$function`, `$accumulator`,
/// `$expr` and every other JavaScript-capable shape are deliberately absent: probes must be
/// pure JSON value comparisons and must never execute code on the backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operator {
    /// Not-equal comparison against a nonce that cannot match stored data.
    Ne,
    /// Greater-than comparison against a nonce.
    Gt,
    /// Anchored literal regular expression around a nonce.
    Regex,
}

impl Operator {
    /// MongoDB query key for this operator.
    pub fn key(self) -> &'static str {
        match self {
            Self::Ne => "$ne",
            Self::Gt => "$gt",
            Self::Regex => "$regex",
        }
    }

    /// Stable, non-sensitive label used in evidence.
    pub fn label(self) -> &'static str {
        match self {
            Self::Ne => "ne",
            Self::Gt => "gt",
            Self::Regex => "regex",
        }
    }
}

/// One inert MongoDB operator probe. The fragment is a JSON *value* fragment, never a full
/// request body, so the caller places it inside the observed document/field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MongoProbe {
    pub operator: Operator,
    /// Per-probe marker (`cumo-mongo-<hex>`), unique per operator and round.
    pub marker: String,
    /// JSON-typed value fragment such as `{"$ne":"cumo-mongo-..."}`.
    pub fragment: String,
}

/// Build the three independent operator probes for one round.
///
/// Each fragment is a single-key JSON object whose value is the probe's own nonce marker.
/// `$regex` is anchored (`^...$`) and contains only the hex marker, so it cannot trigger
/// expensive backtracking. Reruns are deterministic and a different `round` produces a
/// different marker set.
pub fn mongo_payloads(nonce: &str, round: usize) -> [MongoProbe; 3] {
    let make = |operator: Operator| {
        let digest = crate::operations::hash(
            format!("{nonce}|{round}|mongo|{}", operator.label()).as_bytes(),
        );
        let marker = format!("cumo-mongo-{}", &digest[..MONGO_HEX_LEN]);
        let fragment = match operator {
            Operator::Ne => format!("{{\"{}\":\"{marker}\"}}", operator.key()),
            Operator::Gt => format!("{{\"{}\":\"{marker}\"}}", operator.key()),
            Operator::Regex => format!("{{\"{}\":\"^{marker}$\"}}", operator.key()),
        };
        MongoProbe {
            operator,
            marker,
            fragment,
        }
    };
    [
        make(Operator::Ne),
        make(Operator::Gt),
        make(Operator::Regex),
    ]
}

/// Operators that would execute code or evaluate server-side expressions. Rejected both by
/// exact-key validation and by a defensive token scan.
const FORBIDDEN_MONGO_TOKENS: &[&str] = &[
    "$where",
    "$function",
    "$eval",
    "$accumulator",
    "$expr",
    "$jsonschema",
    "javascript",
    "function(",
    "eval(",
];

fn has_forbidden_token(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    FORBIDDEN_MONGO_TOKENS
        .iter()
        .any(|token| lower.contains(token))
}

/// Validate that a probe fragment is bounded, parses as a single-key JSON object carrying the
/// expected operator and its own marker, and contains no code-execution tokens.
pub fn validate_fragment(probe: &MongoProbe) -> bool {
    let prefix = "cumo-mongo-";
    if probe.fragment.len() > MAX_MONGO_FRAGMENT
        || !probe.marker.starts_with(prefix)
        || probe.marker.len() != prefix.len() + MONGO_HEX_LEN
        || !probe.marker[prefix.len()..]
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
        || has_forbidden_token(&probe.fragment)
    {
        return false;
    }
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str(&probe.fragment) else {
        return false;
    };
    if map.len() != 1 {
        return false;
    }
    let Some(serde_json::Value::String(value)) = map.get(probe.operator.key()) else {
        return false;
    };
    match probe.operator {
        Operator::Ne | Operator::Gt => value == &probe.marker,
        Operator::Regex => value == &format!("^{}$", probe.marker),
    }
}

/// Response observation for the MongoDB differential. Only a digest is retained.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MongoResponse {
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_hash: Option<String>,
    pub length: usize,
    pub complete: bool,
    /// The response content type was JSON. Operator differentials are only meaningful in a
    /// JSON context; a non-JSON response stays unassessed.
    pub json: bool,
    /// The probe's own marker was echoed. Echo is not a differential signal.
    #[serde(default, skip_serializing_if = "is_false")]
    pub marker_present: bool,
}

/// One operator probe paired with its response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MongoTest {
    pub operator: Operator,
    pub response: MongoResponse,
}

#[derive(Clone, Debug, Default)]
pub struct MongoCandidateObservation {
    pub baseline: Option<MongoResponse>,
    pub control: Option<MongoResponse>,
    /// Exactly one complete observation per operator in [`Operator`].
    pub tests: Vec<MongoTest>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MongoAssessment {
    pub outcome: MongoOutcome,
    pub confidence: Confidence,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MongoOutcome {
    /// Every operator produced a stable JSON response differing from matched controls.
    OperatorDifferential,
    /// Some but not all operators produced a differential response.
    PartialDifferential,
    /// All operator responses matched the stable controls.
    NoDifferential,
    /// A probe marker was echoed; reflection is not a differential signal.
    EchoWithoutSeparation,
    /// A control or test response was not JSON, so the differential does not apply.
    UnsupportedContext,
    /// Stable context with a difference that does not establish an operator differential.
    Inconclusive,
    /// Baseline and control differed in status or body hash.
    Unstable,
    /// At least one observation is missing or incomplete.
    Unassessed,
}

fn mongo_assessment(outcome: MongoOutcome, confidence: Confidence) -> MongoAssessment {
    MongoAssessment {
        outcome,
        confidence,
    }
}

fn mongo_complete(response: &MongoResponse) -> bool {
    response.complete && response.body_hash.is_some()
}

fn mongo_operator_matrix(tests: &[MongoTest]) -> bool {
    tests.len() == 3
        && [Operator::Ne, Operator::Gt, Operator::Regex]
            .iter()
            .all(|operator| tests.iter().any(|test| test.operator == *operator))
}

/// Pure, conservative evaluation of the MongoDB operator differential.
///
/// A positive result requires every one of:
/// 1. Baseline and control complete, JSON, and identical in status and body hash.
/// 2. No marker echoed by either control or any test.
/// 3. Exactly one complete JSON test per operator.
/// 4. Every test status equal to the stable baseline status.
/// 5. Every operator response hash differs from the control hash.
///
/// A missing/incomplete observation is [`MongoOutcome::Unassessed`]; a non-JSON context is
/// [`MongoOutcome::UnsupportedContext`]; unstable controls are
/// [`MongoOutcome::Unstable`]. Echo, zero or partial separation never confirms.
///
/// The engine calls this once per independent round and feeds the results to
/// [`combine_mongo_rounds`]; a single round can never confirm on its own.
pub fn evaluate_mongo(candidate: &MongoCandidateObservation) -> MongoAssessment {
    let (Some(baseline), Some(control)) = (&candidate.baseline, &candidate.control) else {
        return mongo_assessment(MongoOutcome::Unassessed, Confidence::Unassessed);
    };
    if !mongo_complete(baseline) || !mongo_complete(control) {
        return mongo_assessment(MongoOutcome::Unassessed, Confidence::Unassessed);
    }
    if !baseline.json || !control.json {
        return mongo_assessment(MongoOutcome::UnsupportedContext, Confidence::Unassessed);
    }
    if !mongo_operator_matrix(&candidate.tests) {
        return mongo_assessment(MongoOutcome::Unassessed, Confidence::Unassessed);
    }
    if candidate
        .tests
        .iter()
        .any(|test| !mongo_complete(&test.response))
    {
        return mongo_assessment(MongoOutcome::Unassessed, Confidence::Unassessed);
    }
    if candidate.tests.iter().any(|test| !test.response.json) {
        return mongo_assessment(MongoOutcome::UnsupportedContext, Confidence::Unassessed);
    }
    if baseline.status != control.status || baseline.body_hash != control.body_hash {
        return mongo_assessment(MongoOutcome::Unstable, Confidence::Inconclusive);
    }
    if baseline.marker_present
        || control.marker_present
        || candidate
            .tests
            .iter()
            .any(|test| test.response.marker_present)
    {
        return mongo_assessment(
            MongoOutcome::EchoWithoutSeparation,
            Confidence::Inconclusive,
        );
    }
    if candidate
        .tests
        .iter()
        .any(|test| test.response.status != baseline.status)
    {
        return mongo_assessment(MongoOutcome::Inconclusive, Confidence::Inconclusive);
    }
    let differing = candidate
        .tests
        .iter()
        .filter(|test| test.response.body_hash != baseline.body_hash)
        .count();
    match differing {
        3 => mongo_assessment(MongoOutcome::OperatorDifferential, Confidence::Confirmed),
        0 => mongo_assessment(MongoOutcome::NoDifferential, Confidence::Unconfirmed),
        _ => mongo_assessment(MongoOutcome::PartialDifferential, Confidence::Unconfirmed),
    }
}

/// Combine one or two independent operator-differential rounds into a single assessment.
///
/// A differential is only confirmed when both rounds independently show it. A round that
/// produced no usable comparison (missing, non-JSON, unstable or echoed) keeps the result
/// inconclusive or unassessed, and a single round is always downgraded to `Unconfirmed`.
pub fn combine_mongo_rounds(rounds: &[MongoAssessment]) -> MongoAssessment {
    match rounds {
        [] => mongo_assessment(MongoOutcome::Unassessed, Confidence::Unassessed),
        // One round is never enough to confirm a differential.
        [single] => {
            let confidence = if single.outcome == MongoOutcome::OperatorDifferential {
                Confidence::Unconfirmed
            } else {
                single.confidence
            };
            mongo_assessment(single.outcome, confidence)
        }
        [first, second, ..] => {
            if first.outcome == MongoOutcome::Unassessed
                || second.outcome == MongoOutcome::Unassessed
            {
                return mongo_assessment(MongoOutcome::Unassessed, Confidence::Unassessed);
            }
            if first.outcome == MongoOutcome::UnsupportedContext
                || second.outcome == MongoOutcome::UnsupportedContext
            {
                return mongo_assessment(MongoOutcome::UnsupportedContext, Confidence::Unassessed);
            }
            if first.outcome == MongoOutcome::Unstable || second.outcome == MongoOutcome::Unstable {
                return mongo_assessment(MongoOutcome::Unstable, Confidence::Inconclusive);
            }
            if first.outcome == MongoOutcome::EchoWithoutSeparation
                || second.outcome == MongoOutcome::EchoWithoutSeparation
                || first.outcome == MongoOutcome::Inconclusive
                || second.outcome == MongoOutcome::Inconclusive
            {
                return mongo_assessment(MongoOutcome::Inconclusive, Confidence::Inconclusive);
            }
            match (first.outcome, second.outcome) {
                (MongoOutcome::OperatorDifferential, MongoOutcome::OperatorDifferential) => {
                    mongo_assessment(MongoOutcome::OperatorDifferential, Confidence::Confirmed)
                }
                (MongoOutcome::NoDifferential, MongoOutcome::NoDifferential) => {
                    mongo_assessment(MongoOutcome::NoDifferential, Confidence::Unconfirmed)
                }
                _ => mongo_assessment(MongoOutcome::PartialDifferential, Confidence::Unconfirmed),
            }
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
            payload_present: false,
            error_class: None,
        }
    }

    fn test_observation(class: ErrorClass) -> Observation {
        Observation {
            status: 200,
            body_hash: Some(crate::operations::hash(b"db-error")),
            length: 10,
            complete: true,
            payload_present: false,
            error_class: Some(class),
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
    fn payloads_are_distinct_inert_and_separate_from_sql() {
        let (first, second) = payloads("nonce", 1);
        assert_ne!(first, second);
        assert_eq!(first, "[$ne]=1");
        assert!(second.starts_with("cumo-nosql-"));
        assert!(second.ends_with("'\""));
        assert!(!first.contains(';'));
        assert!(!second.contains(';'));
        assert!(!first.to_ascii_lowercase().contains("insert"));
        assert!(!first.to_ascii_lowercase().contains("sleep"));
        let path = probe_path("/find", "q", &second).unwrap();
        assert!(path.starts_with("/find?q=cumo-nosql-"));
    }

    #[test]
    fn error_class_tokens_are_bounded_and_boundary_safe() {
        assert_eq!(
            error_class(b"MongoError: unknown operator: $ne"),
            Some(ErrorClass::Mongo)
        );
        assert_eq!(
            error_class(b"SAXParseException: unexpected token"),
            Some(ErrorClass::Xml)
        );
        assert_eq!(
            error_class(b"Cast to ObjectId failed for value"),
            Some(ErrorClass::Mongo)
        );
        assert_eq!(
            error_class(b"E11000 duplicate key error"),
            Some(ErrorClass::Driver)
        );
        assert_eq!(error_class(b"NotMongoError"), None);
        assert_eq!(error_class(b"stable page"), None);
        assert_eq!(error_class(b""), None);
    }

    #[test]
    fn stable_pair_with_matching_signatures_confirms() {
        let plain = observation(200, true);
        let assessment = evaluate(&candidate(
            plain.clone(),
            plain,
            vec![
                test_observation(ErrorClass::Mongo),
                test_observation(ErrorClass::Mongo),
            ],
        ));
        assert_eq!(
            assessment,
            Assessment {
                outcome: Outcome::DatabaseErrorSignature,
                confidence: Confidence::Confirmed
            }
        );
    }

    #[test]
    fn one_of_two_signatures_or_mismatched_classes_stay_unconfirmed() {
        let plain = observation(200, true);
        let one = evaluate(&candidate(
            plain.clone(),
            plain.clone(),
            vec![test_observation(ErrorClass::Mongo), observation(200, true)],
        ));
        assert_eq!(one.outcome, Outcome::ErrorSignature);
        assert_eq!(one.confidence, Confidence::Unconfirmed);
        let mixed = evaluate(&candidate(
            plain.clone(),
            plain,
            vec![
                test_observation(ErrorClass::Mongo),
                test_observation(ErrorClass::Xml),
            ],
        ));
        assert_eq!(mixed.outcome, Outcome::ErrorSignature);
        assert_eq!(mixed.confidence, Confidence::Unconfirmed);
    }

    #[test]
    fn echo_without_signature_is_not_evidence() {
        let plain = observation(200, true);
        let mut echoed = observation(200, true);
        echoed.payload_present = true;
        echoed.body_hash = Some(crate::operations::hash(b"echo"));
        let identical = evaluate(&candidate(
            plain.clone(),
            plain.clone(),
            vec![echoed.clone(), echoed.clone()],
        ));
        assert_eq!(identical.outcome, Outcome::Inconclusive);
        assert_ne!(identical.confidence, Confidence::Confirmed);
    }

    #[test]
    fn signature_in_controls_is_not_a_differential() {
        let errored = test_observation(ErrorClass::Mongo);
        let assessment = evaluate(&candidate(
            errored.clone(),
            errored,
            vec![
                test_observation(ErrorClass::Mongo),
                test_observation(ErrorClass::Mongo),
            ],
        ));
        assert_eq!(assessment.outcome, Outcome::ErrorSignature);
        assert_ne!(assessment.confidence, Confidence::Confirmed);
    }

    #[test]
    fn unstable_or_incomplete_observations_never_confirm() {
        let plain = observation(200, true);
        let unstable = evaluate(&candidate(
            plain.clone(),
            observation(200, false),
            vec![
                test_observation(ErrorClass::Mongo),
                test_observation(ErrorClass::Mongo),
            ],
        ));
        assert_eq!(unstable.outcome, Outcome::Unassessed);
        let incomplete = evaluate(&candidate(
            plain.clone(),
            plain.clone(),
            vec![test_observation(ErrorClass::Mongo), observation(200, false)],
        ));
        assert_eq!(incomplete.outcome, Outcome::Unassessed);
        let drifted = evaluate(&candidate(
            plain,
            observation(503, true),
            vec![
                test_observation(ErrorClass::Mongo),
                test_observation(ErrorClass::Mongo),
            ],
        ));
        assert_eq!(drifted.outcome, Outcome::Unstable);
        assert_ne!(drifted.confidence, Confidence::Confirmed);
    }

    #[test]
    fn status_change_blocks_confirmation() {
        let plain = observation(200, true);
        let mut errored = test_observation(ErrorClass::Mongo);
        errored.status = 500;
        let assessment = evaluate(&candidate(
            plain.clone(),
            plain,
            vec![errored.clone(), errored],
        ));
        assert_eq!(assessment.outcome, Outcome::ErrorSignature);
        assert_ne!(assessment.confidence, Confidence::Confirmed);
    }

    #[test]
    fn ledger_validation_recomputes_and_rejects_forged_confirmation() {
        let plain = observation(200, true);
        let row = Row::assess(
            "/find",
            "q",
            &candidate(
                plain.clone(),
                plain.clone(),
                vec![
                    test_observation(ErrorClass::Mongo),
                    test_observation(ErrorClass::Mongo),
                ],
            ),
        );
        assert_eq!(row.confidence, Confidence::Confirmed);
        let ledger = NoSql {
            candidates: 1,
            evaluated: 1,
            omitted: 0,
            confirmed: 1,
            rows: vec![row.clone()],
        };
        assert!(ledger.validate(|_| true).is_ok());
        assert!(ledger.validate(|_| false).is_err());

        let mut forged = ledger.clone();
        forged.rows[0].tests[1].error_class = None;
        assert!(forged.validate(|_| true).is_err());
        let mut forged = ledger.clone();
        forged.rows[0].tests[1].error_class = Some(ErrorClass::Xml);
        assert!(forged.validate(|_| true).is_err());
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
            "/find",
            "q",
            &candidate(
                plain.clone(),
                plain,
                vec![
                    test_observation(ErrorClass::Mongo),
                    test_observation(ErrorClass::Mongo),
                ],
            ),
        );
        let encoded = serde_json::to_string(&row).unwrap();
        assert!(!encoded.contains("cumo-nosql"));
        assert!(!encoded.contains("[$ne]"));
        assert!(encoded.contains("mongo"));
        let restored: Row = serde_json::from_str(&encoded).unwrap();
        assert_eq!(restored.outcome, row.outcome);
    }

    fn mongo_response(tag: &[u8], json: bool, marker_present: bool) -> MongoResponse {
        MongoResponse {
            status: 200,
            body_hash: Some(crate::operations::hash(tag)),
            length: tag.len(),
            complete: true,
            json,
            marker_present,
        }
    }

    fn mongo_candidate(hash: &[u8], tests: Vec<MongoTest>) -> MongoCandidateObservation {
        MongoCandidateObservation {
            baseline: Some(mongo_response(hash, true, false)),
            control: Some(mongo_response(hash, true, false)),
            tests,
        }
    }

    fn mongo_tests(tags: &[&[u8]], json: bool) -> Vec<MongoTest> {
        mongo_payloads("nonce", 1)
            .into_iter()
            .zip(tags)
            .map(|(probe, tag)| MongoTest {
                operator: probe.operator,
                response: mongo_response(tag, json, false),
            })
            .collect()
    }

    #[test]
    fn mongo_payloads_are_deterministic_distinct_and_inert() {
        let first = mongo_payloads("nonce", 1);
        assert_eq!(first, mongo_payloads("nonce", 1));
        assert_ne!(first, mongo_payloads("nonce", 2));
        let markers = first
            .iter()
            .map(|probe| probe.marker.clone())
            .collect::<BTreeSet<_>>();
        assert_eq!(markers.len(), 3);
        for probe in &first {
            assert!(validate_fragment(probe));
            assert!(!probe.fragment.to_ascii_lowercase().contains("$where"));
            assert!(!probe.fragment.contains(';'));
            assert!(!probe.fragment.contains('\n'));
            let parsed: serde_json::Value = serde_json::from_str(&probe.fragment).unwrap();
            let object = parsed.as_object().expect("fragment is a JSON object");
            assert_eq!(object.len(), 1);
            assert!(object.contains_key(probe.operator.key()));
            assert!(probe.fragment.contains(&probe.marker));
        }
        assert_eq!(first[0].operator, Operator::Ne);
        assert_eq!(first[1].operator, Operator::Gt);
        assert_eq!(first[2].operator, Operator::Regex);
        assert_eq!(
            first[0].fragment,
            format!("{{\"$ne\":\"{}\"}}", first[0].marker)
        );
        assert_eq!(
            first[2].fragment,
            format!("{{\"$regex\":\"^{}$\"}}", first[2].marker)
        );
    }

    #[test]
    fn mongo_fragment_validation_rejects_code_execution_and_malformed_shapes() {
        let mut probe = mongo_payloads("nonce", 1)[0].clone();
        probe.fragment = r#"{"$where":"1==1"}"#.into();
        assert!(!validate_fragment(&probe));
        probe.fragment = format!(r#"{{"$ne":"{}","$function":"x"}}"#, probe.marker);
        assert!(!validate_fragment(&probe));
        probe.fragment = format!(r#"{{"$ne":"{}","$eval":"1==1"}}"#, probe.marker);
        assert!(!validate_fragment(&probe));
        probe.fragment = format!(r#"{{"$ne":"{}","$accumulator":"x"}}"#, probe.marker);
        assert!(!validate_fragment(&probe));
        probe.fragment = "not json".into();
        assert!(!validate_fragment(&probe));
        probe.fragment = format!(r#"{{"$ne":"{}"}}"#, "a".repeat(MAX_MONGO_FRAGMENT));
        assert!(!validate_fragment(&probe));
        probe.fragment = format!(r#"{{"$ne":"{}"}}"#, probe.marker);
        assert!(validate_fragment(&probe));
        let mut tampered = mongo_payloads("nonce", 1)[2].clone();
        tampered.fragment = format!(r#"{{"$regex":"{}"}}"#, tampered.marker);
        assert!(
            !validate_fragment(&tampered),
            "unanchored regex must be rejected"
        );
    }

    #[test]
    fn mongo_stable_operator_differential_confirms() {
        let assessment = evaluate_mongo(&mongo_candidate(
            b"plain-json",
            mongo_tests(&[b"ne-diff", b"gt-diff", b"regex-diff"], true),
        ));
        assert_eq!(
            assessment,
            MongoAssessment {
                outcome: MongoOutcome::OperatorDifferential,
                confidence: Confidence::Confirmed
            }
        );
    }

    #[test]
    fn mongo_non_differential_is_unconfirmed() {
        let assessment = evaluate_mongo(&mongo_candidate(
            b"plain-json",
            mongo_tests(&[b"plain-json", b"plain-json", b"plain-json"], true),
        ));
        assert_eq!(assessment.outcome, MongoOutcome::NoDifferential);
        assert_eq!(assessment.confidence, Confidence::Unconfirmed);
    }

    #[test]
    fn mongo_partial_differential_is_unconfirmed() {
        let assessment = evaluate_mongo(&mongo_candidate(
            b"plain-json",
            mongo_tests(&[b"ne-diff", b"plain-json", b"plain-json"], true),
        ));
        assert_eq!(assessment.outcome, MongoOutcome::PartialDifferential);
        assert_eq!(assessment.confidence, Confidence::Unconfirmed);
    }

    #[test]
    fn mongo_non_json_context_is_unassessed() {
        let assessment = evaluate_mongo(&mongo_candidate(
            b"plain-html",
            mongo_tests(&[b"ne-diff", b"gt-diff", b"regex-diff"], false),
        ));
        assert_eq!(assessment.outcome, MongoOutcome::UnsupportedContext);
        assert_eq!(assessment.confidence, Confidence::Unassessed);
    }

    #[test]
    fn mongo_marker_echo_is_not_a_differential() {
        let mut tests = mongo_tests(&[b"ne-diff", b"gt-diff", b"regex-diff"], true);
        tests[1].response.marker_present = true;
        let assessment = evaluate_mongo(&mongo_candidate(b"plain-json", tests));
        assert_eq!(assessment.outcome, MongoOutcome::EchoWithoutSeparation);
        assert_ne!(assessment.confidence, Confidence::Confirmed);
    }

    #[test]
    fn mongo_unstable_or_missing_controls_never_confirm() {
        let mut candidate = mongo_candidate(
            b"plain-json",
            mongo_tests(&[b"ne-diff", b"gt-diff", b"regex-diff"], true),
        );
        candidate.control = Some(mongo_response(b"other-json", true, false));
        assert_eq!(evaluate_mongo(&candidate).outcome, MongoOutcome::Unstable);
        let mut incomplete = mongo_candidate(
            b"plain-json",
            mongo_tests(&[b"ne-diff", b"gt-diff", b"regex-diff"], true),
        );
        incomplete.tests[0].response.complete = false;
        incomplete.tests[0].response.body_hash = None;
        assert_eq!(
            evaluate_mongo(&incomplete).outcome,
            MongoOutcome::Unassessed
        );
        let mut missing_operator = mongo_candidate(
            b"plain-json",
            mongo_tests(&[b"ne-diff", b"gt-diff", b"regex-diff"], true),
        );
        missing_operator.tests[2].operator = Operator::Ne;
        assert_eq!(
            evaluate_mongo(&missing_operator).outcome,
            MongoOutcome::Unassessed
        );
    }

    #[test]
    fn mongo_round_combination_requires_two_independent_differentials() {
        let differential = evaluate_mongo(&mongo_candidate(
            b"plain-json",
            mongo_tests(&[b"ne-diff", b"gt-diff", b"regex-diff"], true),
        ));
        let none = evaluate_mongo(&mongo_candidate(
            b"plain-json",
            mongo_tests(&[b"plain-json", b"plain-json", b"plain-json"], true),
        ));
        let partial = evaluate_mongo(&mongo_candidate(
            b"plain-json",
            mongo_tests(&[b"ne-diff", b"plain-json", b"plain-json"], true),
        ));

        let single = combine_mongo_rounds(&[differential]);
        assert_eq!(single.outcome, MongoOutcome::OperatorDifferential);
        assert_eq!(single.confidence, Confidence::Unconfirmed);

        let both = combine_mongo_rounds(&[differential, differential]);
        assert_eq!(both.outcome, MongoOutcome::OperatorDifferential);
        assert_eq!(both.confidence, Confidence::Confirmed);

        let mixed = combine_mongo_rounds(&[differential, none]);
        assert_eq!(mixed.outcome, MongoOutcome::PartialDifferential);
        assert_eq!(mixed.confidence, Confidence::Unconfirmed);

        let only_partial = combine_mongo_rounds(&[partial, none]);
        assert_eq!(only_partial.outcome, MongoOutcome::PartialDifferential);
        assert_eq!(only_partial.confidence, Confidence::Unconfirmed);

        let stable_none = combine_mongo_rounds(&[none, none]);
        assert_eq!(stable_none.outcome, MongoOutcome::NoDifferential);
        assert_eq!(stable_none.confidence, Confidence::Unconfirmed);

        assert_eq!(
            combine_mongo_rounds(&[]),
            MongoAssessment {
                outcome: MongoOutcome::Unassessed,
                confidence: Confidence::Unassessed
            }
        );
    }

    #[test]
    fn mongo_round_combination_keeps_unusable_contexts_inconclusive() {
        let unsupported = evaluate_mongo(&mongo_candidate(
            b"plain-html",
            mongo_tests(&[b"ne-diff", b"gt-diff", b"regex-diff"], false),
        ));
        let differential = evaluate_mongo(&mongo_candidate(
            b"plain-json",
            mongo_tests(&[b"ne-diff", b"gt-diff", b"regex-diff"], true),
        ));
        let combined = combine_mongo_rounds(&[differential, unsupported]);
        assert_eq!(combined.outcome, MongoOutcome::UnsupportedContext);
        assert_eq!(combined.confidence, Confidence::Unassessed);

        let mut unstable_candidate = mongo_candidate(
            b"plain-json",
            mongo_tests(&[b"ne-diff", b"gt-diff", b"regex-diff"], true),
        );
        unstable_candidate.control = Some(mongo_response(b"other-json", true, false));
        let unstable = evaluate_mongo(&unstable_candidate);
        let combined = combine_mongo_rounds(&[differential, unstable]);
        assert_eq!(combined.outcome, MongoOutcome::Unstable);
        assert_eq!(combined.confidence, Confidence::Inconclusive);

        let mut echoed_candidate = mongo_candidate(
            b"plain-json",
            mongo_tests(&[b"ne-diff", b"gt-diff", b"regex-diff"], true),
        );
        echoed_candidate.tests[0].response.marker_present = true;
        let echoed = evaluate_mongo(&echoed_candidate);
        let combined = combine_mongo_rounds(&[differential, echoed]);
        assert_eq!(combined.outcome, MongoOutcome::Inconclusive);
        assert_ne!(combined.confidence, Confidence::Confirmed);
    }
}
