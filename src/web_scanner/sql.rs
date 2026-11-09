// SPDX-License-Identifier: AGPL-3.0-only
//! Conservative SQL error-signature ledger for non-mutating GET query inputs.
//!
//! Two bounded, syntactically inert SQL-metacharacter probes are compared against a matched
//! baseline/control pair. A row is confirmed only when both independent probes yield the same
//! stable database error-class signature, that signature is absent from baseline/control, and
//! every observation is complete and stable. This is an SQL error-disclosure indicator for a
//! query input. It never establishes SQL injection, exploitation, data access or any other
//! vulnerability. No payload or response body is retained.

use super::{Placement, scope, verification};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Per-run candidate ceiling; the configuration ceiling is and must remain this low.
const MAX_ROWS: usize = 4;
const MAX_CANDIDATES: usize = 128;
const MAX_BODY_BYTES: usize = 1048576;
const PROBE_HEX_LEN: usize = 16;

pub const DEFAULT_MAX_SQL_CHECKS: usize = 2;

/// Bounded database error-class labels. Detection uses the fixed ASCII token list below and
/// never stores response text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorClass {
    /// `SQL syntax` family: server-side statement parsing failed.
    SqlSyntax,
    /// Unclosed or unterminated quotation / string literal.
    UnclosedQuotation,
    /// SQLite driver/engine error text.
    Sqlite,
    /// H2 database driver/engine error text.
    H2,
    /// Oracle `ORA-` family.
    Oracle,
    /// PostgreSQL / libpq / psycopg family.
    Postgres,
    /// MySQL / MariaDB family.
    Mysql,
    /// ODBC diagnostics.
    Odbc,
    /// Managed SQL client exceptions (JDBC/.NET/Npgsql family).
    SqlClient,
}

/// Deterministic priority: more specific engine/driver strings before generic parse errors.
/// Tokens are matched ASCII case-insensitively at an alphanumeric boundary so `ORA-` cannot
/// fire inside `coral-`.
const ERROR_TOKENS: &[(ErrorClass, &[&str])] = &[
    (
        ErrorClass::UnclosedQuotation,
        &[
            "unclosed quotation mark",
            "unterminated quoted string",
            "unterminated string literal",
        ],
    ),
    (
        ErrorClass::Sqlite,
        &[
            "sqlite3.OperationalError",
            "sqlite3::SQLException",
            "sqlite3::",
            "sqlite error",
            "SQLITE_ERROR",
            "SQLITE_NOTADB",
        ],
    ),
    (
        ErrorClass::H2,
        &[
            "org.h2.jdbc",
            "H2 JDBC",
            // H2's statement parser emits exactly this prefix. It is listed before the
            // generic syntax class so an H2 body is attributed to the engine that produced
            // it; the token is bounded and ASCII-boundary matched.
            "Syntax error in SQL statement",
        ],
    ),
    (
        ErrorClass::Oracle,
        &[
            "ORA-",
            "quoted string not properly terminated",
            "sql command not properly ended",
        ],
    ),
    (
        ErrorClass::Postgres,
        &[
            "PG::",
            "psycopg2.",
            "syntax error at or near",
            "PostgreSQL query failed",
        ],
    ),
    (
        ErrorClass::Mysql,
        &[
            "mysql_fetch",
            "MySQLSyntaxErrorException",
            "warning: mysql_",
            "you have an error in your sql",
            "mariadb",
            // Driver-qualified tokens classify MySQL error bodies independently of any
            // time-based probe, so the boolean matrix does not depend on SLEEP/BENCHMARK.
            "com.mysql.jdbc",
            "com.mysql.cj",
        ],
    ),
    (
        ErrorClass::SqlClient,
        &[
            "SQLException",
            "SQLServerException",
            "System.Data.SqlClient",
            "Microsoft.Data.SqlClient",
            "com.microsoft.sqlserver.jdbc",
            "Npgsql.",
            "Microsoft OLE DB Provider for SQL Server",
        ],
    ),
    // The H2-specific "Syntax error in SQL statement" token is owned by `ErrorClass::H2`
    // above, so this class keeps only the generic parse-error token.
    (ErrorClass::SqlSyntax, &["sql syntax"]),
    (ErrorClass::Odbc, &["ODBC", "ODBC SQL Server Driver"]),
];

/// Where a probe value was echoed, and whether a database error-class token was observed.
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
    /// Bounded database error-class label. Never the matched text or body.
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
    /// Both probes produced the same stable SQL error-class signature absent from controls.
    SqlErrorSignature,
    /// A database error-class signal appeared without meeting every confirmation condition.
    ErrorSignature,
    /// Stable observations with no database error-class signature in either test.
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
    /// Stable SQL error-signature reflection for a query input. Injection is unverified.
    Confirmed,
    /// Reflection, echo or a partial signature that establishes no vulnerability.
    Unconfirmed,
    /// The comparison itself was not stable enough to interpret.
    Inconclusive,
    /// Observations were missing, incomplete or limited.
    Unassessed,
}

/// Two distinct syntactically inert SQL-metacharacter probes. Only the derived hex
/// identifiers stay in memory; the payload bytes are never serialized.
///
/// Two distinct quote-breakout probes are used so that a backend which only
/// surfaces a syntax error for an unbalanced quote is still confirmed by both
/// tests. Both carry the same distinctive hex token, so an echoed value is
/// distinguishable from the surrounding page.
///
/// * `cumo-sql-<hex>'"` — a single-quote and double-quote pair after the token.
///   Inert as a query value; surfaces unclosed-quotation / SQL-syntax text when a
///   backend interpolates the value into a statement.
/// * `cumo-sql-<hex>'` — a single unbalanced quote after the token. A second,
///   independently shaped breakout that does not rely on double-quote handling.
///
/// Neither probe is time-based, stacked, boolean-inferential, DDL or DML. Boolean
/// inference is owned by the separate differential family.
pub fn payloads(nonce: &str, index: usize) -> (String, String) {
    let make = |variant: &str| {
        let digest = crate::operations::hash(format!("{nonce}|{index}|sql|{variant}").as_bytes());
        let hex = &digest[..PROBE_HEX_LEN];
        if variant == "a" {
            format!("cumo-sql-{hex}'\"")
        } else {
            format!("cumo-sql-{hex}'")
        }
    };
    (make("a"), make("b"))
}

/// Build the probe path for one observed query input. The route must stay canonical and
/// query-free; the payload is encoded as a value, never as a raw URL fragment.
pub fn probe_path(route: &str, name: &str, payload: &str) -> Option<String> {
    verification::probe_path(route, name, payload)
}

/// Scan a complete body for a bounded database error-class token.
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

/// Pure, conservative evaluation. Only a stable differential SQL error-signature pair over
/// a matched baseline/control pair can yield [`Confidence::Confirmed`].
///
/// Confirmation requires every one of:
/// 1. Baseline and control complete and identical in status and body hash.
/// 2. Neither control contains a probe payload.
/// 3. Neither control contains a database error-class signature.
/// 4. Both tests complete with the same HTTP status as each other.
/// 5. Both tests carry the same database error-class signature.
///
/// The baseline status is deliberately not required to equal the test status: many
/// frameworks render an error-signature page with HTTP 500 while the benign control
/// returns 200. Requiring equal statuses across the two tests keeps a single drifting
/// response from confirming, and requiring the same error class keeps unrelated error
/// pages apart. Byte equality between the two test bodies is not required because the
/// payload itself is commonly echoed inside the error text.
///
/// Echo alone, one of two signatures, a signature already present in controls,
/// mismatched test statuses, unstable tests, encoding or truncation can never confirm.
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
        // Controls already disclose a database error signature, so its absence/presence in
        // the tests is not a meaningful differential. Stay unconfirmed.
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
    let same_test_status = first.status == second.status;
    match (first.error_class, second.error_class) {
        (Some(left), Some(right)) if left == right && same_test_status => {
            assessment(Outcome::SqlErrorSignature, Confidence::Confirmed)
        }
        (Some(_), Some(_)) => assessment(Outcome::ErrorSignature, Confidence::Unconfirmed),
        (Some(_), None) | (None, Some(_)) => {
            assessment(Outcome::ErrorSignature, Confidence::Unconfirmed)
        }
        (None, None) => {
            let same_body = first.body_hash == second.body_hash;
            if same_body && first.body_hash == baseline.body_hash {
                assessment(Outcome::NoErrorSignature, Confidence::Unconfirmed)
            } else {
                // Echo or unexplained difference without a database error-class signature.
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
        ErrorClass::SqlSyntax => "sql_syntax",
        ErrorClass::UnclosedQuotation => "unclosed_quotation",
        ErrorClass::Sqlite => "sqlite",
        ErrorClass::H2 => "h2",
        ErrorClass::Oracle => "oracle",
        ErrorClass::Postgres => "postgres",
        ErrorClass::Mysql => "mysql",
        ErrorClass::Odbc => "odbc",
        ErrorClass::SqlClient => "sql_client",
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
pub struct Sql {
    /// Eligible GET query insertion points observed in the retained inventory.
    pub candidates: usize,
    /// Rows with complete baseline, control and both independent test observations.
    pub evaluated: usize,
    /// Eligible candidates that were not probed because of limits or cancellation.
    pub omitted: usize,
    /// Rows whose two independent probes confirmed a stable SQL error-signature reflection.
    pub confirmed: usize,
    pub rows: Vec<Row>,
}

impl Sql {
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
            return Err("Invalid SQL error-signature envelope".into());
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
                return Err("Invalid SQL error-signature insertion point".into());
            }
            for observation in row.baseline.iter().chain(&row.control) {
                if !valid_observation(observation) || observation.payload_present {
                    return Err("Invalid SQL error-signature control observation".into());
                }
            }
            for test in &row.tests {
                if !valid_observation(test) {
                    return Err("Invalid SQL error-signature test observation".into());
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
                return Err("SQL error-signature outcome differs from its observations".into());
            }
            if complete(&candidate) {
                evaluated += 1;
            }
            if row.confidence == Confidence::Confirmed {
                confirmed += 1;
            }
        }
        if self.evaluated != evaluated || self.confirmed != confirmed {
            return Err("SQL error-signature counters differ from retained rows".into());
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
            body_hash: Some(crate::operations::hash(b"sql-error")),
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
    fn payloads_are_distinct_inert_and_hex_derived() {
        let (first, second) = payloads("nonce", 1);
        assert_ne!(first, second);
        assert!(first.starts_with("cumo-sql-"));
        assert!(first.ends_with("'\""));
        assert!(second.ends_with("'"));
        assert!(!second.ends_with("1=1"));
        assert!(first.contains("'"));
        assert!(second.contains("'"));
        assert!(!first.contains(';'));
        assert!(!second.contains(';'));
        assert!(!first.to_ascii_lowercase().contains("insert"));
        assert!(!second.to_ascii_lowercase().contains("update"));
        assert!(!second.to_ascii_lowercase().contains("drop"));
        assert!(!first.to_ascii_lowercase().contains("sleep"));
        assert!(!second.contains("waitfor"));
        let path = probe_path("/search", "q", &first).unwrap();
        assert!(path.starts_with("/search?q=cumo-sql-"));
        assert!(path.contains("%22") || path.contains("'"));
    }

    #[test]
    fn error_class_tokens_are_bounded_and_boundary_safe() {
        assert_eq!(
            error_class(b"You have an error in your SQL syntax near '''"),
            Some(ErrorClass::Mysql)
        );
        assert_eq!(
            error_class(b"Unclosed quotation mark after the character string 'x'."),
            Some(ErrorClass::UnclosedQuotation)
        );
        assert_eq!(error_class(b"ORA-01756"), Some(ErrorClass::Oracle));
        assert_eq!(error_class(b"coral-01756"), None);
        assert_eq!(
            error_class(b"PG::SyntaxError: syntax error at or near \"'\""),
            Some(ErrorClass::Postgres)
        );
        assert_eq!(
            error_class(b"sqlite3.OperationalError: unrecognized token"),
            Some(ErrorClass::Sqlite)
        );
        assert_eq!(
            error_class(b"Error: SQLITE_ERROR: near \")\""),
            Some(ErrorClass::Sqlite)
        );
        assert_eq!(error_class(b"mysql_fetch_array()"), Some(ErrorClass::Mysql));
        assert_eq!(error_class(b"ODBC Driver 17"), Some(ErrorClass::Odbc));
        assert_eq!(error_class(b"SQL syntax"), Some(ErrorClass::SqlSyntax));
        assert_eq!(error_class(b"stable page"), None);
        assert_eq!(error_class(b""), None);
    }

    #[test]
    fn h2_and_mysql_error_bodies_classify_to_the_right_class() {
        assert_eq!(
            error_class(
                b"org.h2.jdbc.JdbcSQLSyntaxErrorException: Syntax error in SQL statement \"SELECT\""
            ),
            Some(ErrorClass::H2)
        );
        assert_eq!(error_class(b"H2 JDBC Driver"), Some(ErrorClass::H2));
        assert_eq!(
            error_class(b"Syntax error in SQL statement \"SELECT * FROM T\""),
            Some(ErrorClass::H2)
        );
        assert_eq!(
            error_class(b"You have an error in your SQL syntax near '''"),
            Some(ErrorClass::Mysql)
        );
        // Driver-qualified MySQL bodies classify without relying on SLEEP/BENCHMARK text.
        assert_eq!(
            error_class(b"com.mysql.cj.jdbc.exceptions.MysqlDataTruncation"),
            Some(ErrorClass::Mysql)
        );
        assert_eq!(
            error_class(b"com.mysql.jdbc.exceptions.jdbc4.MySQLSyntaxErrorException"),
            Some(ErrorClass::Mysql)
        );
        assert_eq!(error_class_label(ErrorClass::H2), "h2");
    }

    #[test]
    fn cross_dialect_control_bodies_do_not_misclassify() {
        assert_eq!(error_class(b"stable page"), None);
        assert_eq!(error_class(b"H2O is not a database"), None);
        assert_eq!(error_class(b"XH2 JDBC Driver"), None);
        assert_eq!(error_class(b"notorg.h2.jdbc.Driver"), None);
        assert_eq!(
            error_class(b"PostgreSQL query failed"),
            Some(ErrorClass::Postgres)
        );
        assert_eq!(
            error_class(b"sqlite3.OperationalError: unrecognized token"),
            Some(ErrorClass::Sqlite)
        );
        assert_eq!(
            error_class(b"System.Data.SqlClient.SqlException"),
            Some(ErrorClass::SqlClient)
        );
        // An H2 body must never be attributed to MySQL and vice versa.
        assert_ne!(
            error_class(b"org.h2.jdbc.JdbcSQLSyntaxErrorException"),
            Some(ErrorClass::Mysql)
        );
        assert_ne!(
            error_class(b"You have an error in your SQL syntax"),
            Some(ErrorClass::H2)
        );
    }

    #[test]
    fn stable_pair_with_matching_signatures_confirms() {
        let plain = observation(200, true);
        let assessment = evaluate(&candidate(
            plain.clone(),
            plain,
            vec![
                test_observation(ErrorClass::Mysql),
                test_observation(ErrorClass::Mysql),
            ],
        ));
        assert_eq!(
            assessment,
            Assessment {
                outcome: Outcome::SqlErrorSignature,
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
            vec![test_observation(ErrorClass::Mysql), observation(200, true)],
        ));
        assert_eq!(one.outcome, Outcome::ErrorSignature);
        assert_eq!(one.confidence, Confidence::Unconfirmed);
        let mixed = evaluate(&candidate(
            plain.clone(),
            plain,
            vec![
                test_observation(ErrorClass::Mysql),
                test_observation(ErrorClass::Oracle),
            ],
        ));
        assert_eq!(mixed.outcome, Outcome::ErrorSignature);
        assert_eq!(mixed.confidence, Confidence::Unconfirmed);
    }

    #[test]
    fn echo_without_signature_is_not_evidence() {
        let plain = observation(200, true);
        let mut echoed = test_observation(ErrorClass::Mysql);
        echoed.error_class = None;
        echoed.body_hash = Some(crate::operations::hash(b"echo"));
        let identical = evaluate(&candidate(
            plain.clone(),
            plain.clone(),
            vec![echoed.clone(), echoed.clone()],
        ));
        assert_eq!(identical.outcome, Outcome::Inconclusive);
        assert_eq!(identical.confidence, Confidence::Inconclusive);
        let mut other = echoed.clone();
        other.body_hash = Some(crate::operations::hash(b"echo-other"));
        let differ = evaluate(&candidate(plain.clone(), plain, vec![echoed, other]));
        assert_eq!(differ.outcome, Outcome::Inconclusive);
        assert_ne!(differ.confidence, Confidence::Confirmed);
    }

    #[test]
    fn signature_in_controls_is_not_a_differential() {
        let errored = test_observation(ErrorClass::Mysql);
        let assessment = evaluate(&candidate(
            errored.clone(),
            errored,
            vec![
                test_observation(ErrorClass::Mysql),
                test_observation(ErrorClass::Mysql),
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
                test_observation(ErrorClass::Mysql),
                test_observation(ErrorClass::Mysql),
            ],
        ));
        assert_eq!(unstable.outcome, Outcome::Unassessed);
        let incomplete = evaluate(&candidate(
            plain.clone(),
            plain.clone(),
            vec![test_observation(ErrorClass::Mysql), observation(200, false)],
        ));
        assert_eq!(incomplete.outcome, Outcome::Unassessed);
        let drifted = evaluate(&candidate(
            plain,
            observation(503, true),
            vec![
                test_observation(ErrorClass::Mysql),
                test_observation(ErrorClass::Mysql),
            ],
        ));
        assert_eq!(drifted.outcome, Outcome::Unstable);
        assert_ne!(drifted.confidence, Confidence::Confirmed);
    }

    #[test]
    fn matching_error_statuses_confirm_but_drifting_test_statuses_do_not() {
        let plain = observation(200, true);
        let mut errored = test_observation(ErrorClass::Sqlite);
        errored.status = 500;
        // Both tests return the same error page shape, which is the common
        // framework behaviour for a syntax-error disclosure.
        let confirmed = evaluate(&candidate(
            plain.clone(),
            plain.clone(),
            vec![errored.clone(), errored.clone()],
        ));
        assert_eq!(confirmed.outcome, Outcome::SqlErrorSignature);
        assert_eq!(confirmed.confidence, Confidence::Confirmed);
        // A second test that completes with a different status is not stable.
        let mut drifting = errored;
        drifting.status = 502;
        let blocked = evaluate(&candidate(
            plain.clone(),
            plain,
            vec![test_observation(ErrorClass::Sqlite), drifting],
        ));
        assert_eq!(blocked.outcome, Outcome::ErrorSignature);
        assert_ne!(blocked.confidence, Confidence::Confirmed);
    }

    #[test]
    fn error_bodies_that_echo_different_payloads_still_confirm_by_class() {
        let plain = observation(200, true);
        let mut first = test_observation(ErrorClass::Sqlite);
        first.status = 500;
        let mut second = test_observation(ErrorClass::Sqlite);
        second.status = 500;
        second.body_hash = Some(crate::operations::hash(
            b"Error: SQLITE_ERROR: near different-payload",
        ));
        let assessment = evaluate(&candidate(plain.clone(), plain, vec![first, second]));
        assert_eq!(assessment.outcome, Outcome::SqlErrorSignature);
        assert_eq!(assessment.confidence, Confidence::Confirmed);
    }

    #[test]
    fn ledger_validation_recomputes_and_rejects_forged_confirmation() {
        let plain = observation(200, true);
        let row = Row::assess(
            "/search",
            "q",
            &candidate(
                plain.clone(),
                plain.clone(),
                vec![
                    test_observation(ErrorClass::Mysql),
                    test_observation(ErrorClass::Mysql),
                ],
            ),
        );
        assert_eq!(row.confidence, Confidence::Confirmed);
        let ledger = Sql {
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
        forged.rows[0].tests[1].error_class = Some(ErrorClass::Oracle);
        assert!(forged.validate(|_| true).is_err());
        let mut forged = ledger.clone();
        forged.rows[0].baseline.as_mut().unwrap().payload_present = true;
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
            "/search",
            "q",
            &candidate(
                plain.clone(),
                plain,
                vec![
                    test_observation(ErrorClass::Mysql),
                    test_observation(ErrorClass::Mysql),
                ],
            ),
        );
        let encoded = serde_json::to_string(&row).unwrap();
        assert!(!encoded.contains("cumo-sql"));
        assert!(!encoded.contains("SQL syntax"));
        assert!(encoded.contains("mysql"));
        let restored: Row = serde_json::from_str(&encoded).unwrap();
        assert_eq!(restored.outcome, row.outcome);
    }
}
