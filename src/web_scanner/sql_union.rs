// SPDX-License-Identifier: AGPL-3.0-only
//! Nonce-only UNION marker detection (no data extraction).
//!
//! Union probes are deliberately *marker-only*: each payload appends one constant literal
//! column containing a per-probe nonce and never selects a table, column, function or
//! metadata value. Confirmation requires two independent markers to appear in complete,
//! stable responses while matched baseline/control responses contain neither marker. No body
//! is retained; callers report bounded hashes and labels only.
//!
//! Column discovery is bounded to 1..=16 candidate counts in a fixed order. A candidate is
//! only "usable" when its `ORDER BY` probe returns a complete response with the baseline
//! status and no bounded SQL error class; a usable prefix that ends at the first unusable
//! candidate yields the column count. All-usable, empty, non-monotonic or incomplete sequences
//! are inconclusive, and absence of a failure is never treated as a column count. The engine
//! must never promote a single marker to `Confirmed`.

use super::Placement;
use super::sql_diff::Dialect;
use serde::{Deserialize, Serialize};

/// Lowest allowed union column count.
pub const MIN_UNION_COLUMNS: usize = 1;
/// Highest allowed union column count. Column discovery stays bounded; extraction is out of
/// scope for this diagnostic tier.
pub const MAX_UNION_COLUMNS: usize = 16;

/// Fixed, deterministic discovery order. The engine attempts at most these 16 counts for one
/// input, in this order, so a rerun reproduces the same request sequence.
pub const DISCOVERY_COLUMN_COUNTS: [usize; MAX_UNION_COLUMNS] =
    [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

const PROBE_HEX_LEN: usize = 16;

/// One bounded `ORDER BY` discovery observation. Discovery never stores bodies or payloads;
/// `error` records only that a bounded SQL error class was present.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscoveryObservation {
    pub columns: usize,
    pub status: u16,
    pub complete: bool,
    pub error: bool,
}

/// Outcome of the bounded column-count search.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColumnDiscovery {
    Found(usize),
    Inconclusive,
}

/// Inert `ORDER BY` discovery payload. It references one positional column count, no table,
/// column name, function or data value, and contains no stacked statement.
pub fn discovery_payload(columns: usize) -> String {
    let columns = columns.clamp(MIN_UNION_COLUMNS, MAX_UNION_COLUMNS);
    format!("' ORDER BY {columns} -- ")
}

/// Choose the column count from an ordered discovery sequence.
///
/// The caller must supply observations in [`DISCOVERY_COLUMN_COUNTS`] order. A candidate is
/// usable only when it is complete, carries the baseline status and has no bounded SQL error
/// class. The result is the last usable count immediately before the first unusable one.
/// Everything else is [`ColumnDiscovery::Inconclusive`]:
///
/// * an empty or prematurely truncated sequence (the request budget stopped discovery),
/// * an incomplete observation,
/// * a non-canonical order,
/// * the first candidate already unusable (no parseable `ORDER BY` signal), or
/// * every candidate usable (the real count may exceed the bound, so the helper refuses to
///   guess 16).
///
/// A usable prefix is not confirmation of injection; it only permits the nonce-only union
/// tests that follow.
pub fn choose_columns(
    baseline_status: u16,
    observations: &[DiscoveryObservation],
) -> ColumnDiscovery {
    let mut last_usable = None;
    let mut saw_unusable = false;
    for (position, observation) in observations.iter().enumerate() {
        let Some(expected) = DISCOVERY_COLUMN_COUNTS.get(position) else {
            return ColumnDiscovery::Inconclusive;
        };
        if observation.columns != *expected {
            return ColumnDiscovery::Inconclusive;
        }
        if !observation.complete {
            return ColumnDiscovery::Inconclusive;
        }
        let usable = observation.status == baseline_status && !observation.error;
        if usable {
            if saw_unusable {
                // A later success after an error means the sequence is not the monotonic
                // parse boundary discovery relies on.
                return ColumnDiscovery::Inconclusive;
            }
            last_usable = Some(observation.columns);
        } else {
            saw_unusable = true;
        }
    }
    match (last_usable, saw_unusable) {
        (Some(columns), true) => ColumnDiscovery::Found(columns),
        _ => ColumnDiscovery::Inconclusive,
    }
}

/// One inert union probe. `marker` is the only value the response analyzer looks for; the
/// payload text is never serialized into evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnionProbe {
    /// Normalized column count (always within [`MIN_UNION_COLUMNS`]..=[`MAX_UNION_COLUMNS`]).
    pub columns: usize,
    /// Per-probe marker (`cumo-union-<hex>`), unique per probe.
    pub marker: String,
    /// Inert, non-stacked `UNION SELECT` payload with one literal marker column.
    pub payload: String,
}

/// Response observation for one probe. Bodies are never stored; `body_hash` is a digest and
/// `marker_present` records only whether that probe's own marker appeared.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_hash: Option<String>,
    pub length: usize,
    pub complete: bool,
    /// The probe's own marker appeared in this complete body. A marker in baseline/control
    /// rejects confirmation; a marker alone is never evidence of extraction.
    #[serde(default, skip_serializing_if = "is_false")]
    pub marker_present: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Debug, Default)]
pub struct CandidateObservation {
    pub baseline: Option<Observation>,
    pub control: Option<Observation>,
    /// Exactly two independent test observations, each with its own marker.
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
    /// Both independent test markers appeared in complete, stable responses absent from
    /// baseline/control.
    UnionMarker,
    /// Exactly one of the two test markers appeared.
    PartialMarker,
    /// Neither test marker appeared; the union probe produced no marker row.
    NoMarker,
    /// Stable controls that already contain a marker, or another non-differential result.
    Inconclusive,
    /// Baseline and control differed in status or body hash.
    Unstable,
    /// At least one observation is missing or incomplete.
    Unassessed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// A stable marker row for both independent probes. No data extraction is implied.
    Confirmed,
    /// Partial or absent marker evidence that establishes no injection.
    Unconfirmed,
    /// The comparison itself was not stable enough to interpret.
    Inconclusive,
    /// Observations were missing, incomplete or limited.
    Unassessed,
}

fn marker_literal(marker: &str) -> String {
    format!("'{marker}'")
}

/// Build the inert payload for one probe. The selected list is `columns - 1` constant `NULL`
/// values followed by the literal marker, so the payload never references application data,
/// filesystem, network or metadata functions. Only a dialect comment terminator differs.
fn probe_payload(dialect: Dialect, columns: usize, marker: &str) -> String {
    let nulls = "NULL,".repeat(columns.saturating_sub(1));
    let literal = marker_literal(marker);
    // `FROM dual` is required by Oracle; every other supported dialect accepts the plain
    // select list. The comment needs trailing whitespace so MySQL treats `--` as a comment.
    let from = match dialect {
        Dialect::Oracle => " FROM dual",
        Dialect::Mysql
        | Dialect::Postgresql
        | Dialect::Mssql
        | Dialect::Sqlite
        | Dialect::H2
        | Dialect::Generic => "",
    };
    format!("' UNION SELECT {nulls}{literal}{from} -- ")
}

/// Two independent, nonce-only union probes.
///
/// `columns` is clamped to [`MIN_UNION_COLUMNS`]..=[`MAX_UNION_COLUMNS`]. Each probe carries a
/// distinct `cumo-union-<hex>` marker derived from `nonce`, `index` and the probe variant, so a
/// rerun reproduces the same pair and one probe's echo cannot masquerade as the other's.
/// Payloads contain no statement separator, DML/DDL, delay, file/network/metadata function or
/// subquery beyond the constant marker row.
pub fn payloads(
    dialect: Dialect,
    nonce: &str,
    index: usize,
    columns: usize,
) -> (UnionProbe, UnionProbe) {
    let columns = columns.clamp(MIN_UNION_COLUMNS, MAX_UNION_COLUMNS);
    let make = |variant: &str| {
        let digest = crate::operations::hash(format!("{nonce}|{index}|union|{variant}").as_bytes());
        let marker = format!("cumo-union-{}", &digest[..PROBE_HEX_LEN]);
        let payload = probe_payload(dialect, columns, &marker);
        UnionProbe {
            columns,
            marker,
            payload,
        }
    };
    (make("a"), make("b"))
}

/// Pure, conservative evaluation. Only two independent markers on complete, stable responses
/// over a matched baseline/control pair can yield [`Confidence::Confirmed`].
///
/// Confirmation requires every one of:
/// 1. Baseline and control complete with digests and identical status/body hash.
/// 2. Neither control contains a marker.
/// 3. Both tests complete with digests.
/// 4. Both tests contain their own marker.
/// 5. Both tests share the same status.
///
/// One marker, zero markers, a status change, marker already present in controls, unstable
/// controls, truncation or a missing observation never confirms.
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
    if baseline.marker_present || control.marker_present {
        return assessment(Outcome::Inconclusive, Confidence::Inconclusive);
    }
    let marked = candidate
        .tests
        .iter()
        .filter(|test| test.marker_present)
        .count();
    match marked {
        0 => assessment(Outcome::NoMarker, Confidence::Unconfirmed),
        1 => assessment(Outcome::PartialMarker, Confidence::Unconfirmed),
        _ if candidate.tests[0].status != candidate.tests[1].status => {
            assessment(Outcome::PartialMarker, Confidence::Unconfirmed)
        }
        _ => assessment(Outcome::UnionMarker, Confidence::Confirmed),
    }
}

fn assessment(outcome: Outcome, confidence: Confidence) -> Assessment {
    Assessment {
        outcome,
        confidence,
    }
}

/// Bounded ledger row. It stores only status, digest, length and booleans; payload text and
/// response bodies never enter the row.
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
}

impl Row {
    /// `columns` is the discovered count used for the probes, or `None` when discovery was
    /// inconclusive and no union test was sent. It is bound into the evidence digest.
    pub fn assess(
        path: &str,
        name: &str,
        columns: Option<usize>,
        candidate: &CandidateObservation,
    ) -> Self {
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
            evidence_hash: evidence(path, name, columns, candidate, assessment),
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
        u8::from(observation.marker_present)
    )
}

fn evidence(
    path: &str,
    name: &str,
    columns: Option<usize>,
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
            "{path}\0{name}\0query\0{}\0{}\0{}\0{tests}\0{:?}\0{:?}",
            columns.map_or_else(|| "-".into(), |value| value.to_string()),
            observation_part(&candidate.baseline),
            observation_part(&candidate.control),
            assessment.outcome,
            assessment.confidence
        )
        .as_bytes(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_DIALECTS: [Dialect; 7] = [
        Dialect::Mysql,
        Dialect::Postgresql,
        Dialect::Mssql,
        Dialect::Oracle,
        Dialect::Sqlite,
        Dialect::H2,
        Dialect::Generic,
    ];

    fn observed(status: u16, complete: bool, marker_present: bool, tag: &[u8]) -> Observation {
        Observation {
            status,
            body_hash: complete.then(|| crate::operations::hash(tag)),
            length: 64,
            complete,
            marker_present,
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

    fn assert_no_dangerous_tokens(payload: &str) {
        let lower = payload.to_ascii_lowercase();
        assert!(
            !payload.contains(';'),
            "stacked statement separator in {payload}"
        );
        assert!(!payload.contains('\n') && !payload.contains('\r'));
        for forbidden in [
            "drop ",
            "delete ",
            "update ",
            "insert ",
            "alter ",
            "truncate ",
            "create ",
            "exec ",
            "xp_",
            "sleep(",
            "benchmark(",
            "load_file",
            "pg_read",
            "outfile",
            "waitfor",
            "information_schema",
            "metadata",
        ] {
            assert!(
                !lower.contains(forbidden),
                "forbidden token {forbidden} in {payload}"
            );
        }
    }

    fn assert_inert(payload: &str) {
        let lower = payload.to_ascii_lowercase();
        assert_no_dangerous_tokens(payload);
        assert!(
            lower.contains("union select"),
            "not a union probe: {payload}"
        );
        assert!(!lower.contains("from dual from"), "malformed dual clause");
    }

    fn discovery(columns: usize, status: u16, complete: bool, error: bool) -> DiscoveryObservation {
        DiscoveryObservation {
            columns,
            status,
            complete,
            error,
        }
    }

    #[test]
    fn marker_pair_on_stable_controls_confirms() {
        let plain = observed(200, true, false, b"plain");
        let assessment = evaluate(&candidate(
            plain.clone(),
            plain,
            vec![
                observed(200, true, true, b"marker-a"),
                observed(200, true, true, b"marker-b"),
            ],
        ));
        assert_eq!(
            assessment,
            Assessment {
                outcome: Outcome::UnionMarker,
                confidence: Confidence::Confirmed
            }
        );
    }

    #[test]
    fn single_marker_does_not_confirm() {
        let plain = observed(200, true, false, b"plain");
        let assessment = evaluate(&candidate(
            plain.clone(),
            plain,
            vec![
                observed(200, true, true, b"marker-a"),
                observed(200, true, false, b"marker-b"),
            ],
        ));
        assert_eq!(assessment.outcome, Outcome::PartialMarker);
        assert_eq!(assessment.confidence, Confidence::Unconfirmed);
    }

    #[test]
    fn marker_in_controls_is_inconclusive() {
        let tainted = observed(200, true, true, b"plain");
        let assessment = evaluate(&candidate(
            tainted.clone(),
            tainted,
            vec![
                observed(200, true, true, b"marker-a"),
                observed(200, true, true, b"marker-b"),
            ],
        ));
        assert_eq!(assessment.outcome, Outcome::Inconclusive);
        assert_ne!(assessment.confidence, Confidence::Confirmed);
    }

    #[test]
    fn unstable_controls_are_inconclusive() {
        let assessment = evaluate(&candidate(
            observed(200, true, false, b"plain"),
            observed(503, true, false, b"other"),
            vec![
                observed(200, true, true, b"marker-a"),
                observed(200, true, true, b"marker-b"),
            ],
        ));
        assert_eq!(assessment.outcome, Outcome::Unstable);
        assert_eq!(assessment.confidence, Confidence::Inconclusive);
    }

    #[test]
    fn missing_or_incomplete_observations_are_unassessed() {
        let plain = observed(200, true, false, b"plain");
        assert_eq!(
            evaluate(&CandidateObservation::default()).outcome,
            Outcome::Unassessed
        );
        let incomplete_baseline = evaluate(&candidate(
            observed(200, false, false, b"plain"),
            plain.clone(),
            vec![
                observed(200, true, true, b"marker-a"),
                observed(200, true, true, b"marker-b"),
            ],
        ));
        assert_eq!(incomplete_baseline.outcome, Outcome::Unassessed);
        let one_test = evaluate(&candidate(
            plain.clone(),
            plain,
            vec![observed(200, true, true, b"marker-a")],
        ));
        assert_eq!(one_test.outcome, Outcome::Unassessed);
    }

    #[test]
    fn no_marker_is_unconfirmed_not_inconclusive() {
        let plain = observed(200, true, false, b"plain");
        let assessment = evaluate(&candidate(
            plain.clone(),
            plain,
            vec![
                observed(200, true, false, b"one"),
                observed(200, true, false, b"two"),
            ],
        ));
        assert_eq!(assessment.outcome, Outcome::NoMarker);
        assert_eq!(assessment.confidence, Confidence::Unconfirmed);
    }

    #[test]
    fn payloads_are_deterministic_distinct_and_bounded() {
        for dialect in ALL_DIALECTS {
            for requested in [0, 1, 2, 16, 17, 999] {
                let (first, second) = payloads(dialect, "nonce", 7, requested);
                let expected = requested.clamp(MIN_UNION_COLUMNS, MAX_UNION_COLUMNS);
                assert_eq!(first.columns, expected);
                assert_eq!(second.columns, expected);
                assert_ne!(first.marker, second.marker);
                assert!(first.marker.starts_with("cumo-union-"));
                assert!(first.payload.contains(&first.marker));
                assert!(second.payload.contains(&second.marker));
                assert!(!first.payload.contains(&second.marker));
                assert_eq!(
                    first.payload.matches("NULL,").count(),
                    expected.saturating_sub(1)
                );
                assert_inert(&first.payload);
                assert_inert(&second.payload);
                let repeated = payloads(dialect, "nonce", 7, requested);
                assert_eq!(repeated, (first, second));
            }
        }
    }

    #[test]
    fn oracle_uses_dual_and_others_do_not() {
        let (oracle, _) = payloads(Dialect::Oracle, "nonce", 1, 3);
        assert!(oracle.payload.contains("FROM dual -- "));
        for dialect in [
            Dialect::Mysql,
            Dialect::Postgresql,
            Dialect::Mssql,
            Dialect::Sqlite,
            Dialect::H2,
            Dialect::Generic,
        ] {
            let (probe, _) = payloads(dialect, "nonce", 1, 3);
            assert!(!probe.payload.contains("dual"));
        }
    }

    #[test]
    fn bounded_discovery_returns_the_usable_prefix_boundary() {
        let observations = [
            discovery(1, 200, true, false),
            discovery(2, 200, true, false),
            discovery(3, 200, true, false),
            discovery(4, 500, true, true),
        ];
        assert_eq!(
            choose_columns(200, &observations),
            ColumnDiscovery::Found(3)
        );
    }

    #[test]
    fn bounded_discovery_refuses_to_guess() {
        // Every candidate is usable: the real column count may exceed the bound.
        let all_usable =
            DISCOVERY_COLUMN_COUNTS.map(|columns| discovery(columns, 200, true, false));
        assert_eq!(
            choose_columns(200, &all_usable),
            ColumnDiscovery::Inconclusive
        );
        // The first candidate is unusable: absence is not a count.
        assert_eq!(
            choose_columns(200, &[discovery(1, 500, true, true)]),
            ColumnDiscovery::Inconclusive
        );
        // A truncated sequence from a stopped budget cannot be interpreted.
        assert_eq!(
            choose_columns(200, &[discovery(1, 200, true, false)]),
            ColumnDiscovery::Inconclusive
        );
        // A non-canonical or non-monotonic order is rejected instead of repaired.
        assert_eq!(
            choose_columns(200, &[discovery(2, 200, true, false)]),
            ColumnDiscovery::Inconclusive
        );
        assert_eq!(
            choose_columns(
                200,
                &[
                    discovery(1, 200, true, false),
                    discovery(2, 500, true, true),
                    discovery(3, 200, true, false),
                    discovery(4, 500, true, true),
                ]
            ),
            ColumnDiscovery::Inconclusive
        );
        // An incomplete observation is never interpreted.
        assert_eq!(
            choose_columns(
                200,
                &[
                    discovery(1, 200, true, false),
                    discovery(2, 200, false, false),
                    discovery(3, 500, true, true),
                ]
            ),
            ColumnDiscovery::Inconclusive
        );
    }

    #[test]
    fn discovery_payload_is_inert_and_bounded() {
        for columns in [0, 1, 16, 99] {
            let payload = discovery_payload(columns);
            assert_no_dangerous_tokens(&payload);
            assert!(payload.starts_with("' ORDER BY "));
            assert!(payload.ends_with(" -- "));
            assert!(!payload.to_ascii_lowercase().contains("select"));
            let clamped = columns.clamp(MIN_UNION_COLUMNS, MAX_UNION_COLUMNS);
            assert!(payload.contains(&format!("ORDER BY {clamped} ")));
        }
    }

    #[test]
    fn marker_with_status_change_does_not_confirm() {
        let plain = observed(200, true, false, b"plain");
        let assessment = evaluate(&candidate(
            plain.clone(),
            plain,
            vec![
                observed(200, true, true, b"marker-a"),
                observed(500, true, true, b"marker-b"),
            ],
        ));
        assert_eq!(assessment.outcome, Outcome::PartialMarker);
        assert_eq!(assessment.confidence, Confidence::Unconfirmed);
    }

    #[test]
    fn row_round_trips_without_payload_or_body_bytes() {
        let plain = observed(200, true, false, b"plain");
        let row = Row::assess(
            "/item",
            "id",
            Some(3),
            &candidate(
                plain.clone(),
                plain,
                vec![
                    observed(200, true, true, b"marker-a"),
                    observed(200, true, true, b"marker-b"),
                ],
            ),
        );
        assert_eq!(row.confidence, Confidence::Confirmed);
        let encoded = serde_json::to_string(&row).unwrap();
        assert!(!encoded.contains("UNION"));
        assert!(!encoded.contains("cumo-union"));
        assert!(!encoded.contains("plain"));
        let restored: Row = serde_json::from_str(&encoded).unwrap();
        assert_eq!(restored.outcome, row.outcome);
        assert_eq!(restored.tests.len(), 2);
    }
}
