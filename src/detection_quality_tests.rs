// SPDX-License-Identifier: AGPL-3.0-only
//! Offline regression benchmark for the production advisory import and evaluator.
use crate::{
    fingerprint::Fingerprint,
    model::Service,
    vuln_intel::{IndexedCatalog, import_nvd},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const CORPUS: &str = include_str!("../tests/fixtures/applicability-quality.json");

#[derive(Clone, Copy, Debug, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Affected,
    NotAffected,
    Unknown,
    NoReview,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Banner {
    vendor: String,
    product: String,
    version: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    id: String,
    cve: String,
    expected: Outcome,
    #[serde(default)]
    inventory_cpes: Vec<String>,
    banner: Option<Banner>,
}

#[derive(Deserialize)]
struct Corpus {
    cases: Vec<Case>,
}

#[derive(Default, Serialize)]
struct Counts {
    cases: usize,
    exact: usize,
    false_positives: usize,
    false_negatives: usize,
    indeterminate: usize,
    no_review: usize,
    unsupported_certainty: usize,
}

impl Counts {
    fn record(&mut self, expected: Outcome, actual: Outcome) {
        use Outcome::*;
        self.cases += 1;
        self.exact += usize::from(expected == actual);
        self.false_positives +=
            usize::from(matches!(expected, NotAffected | NoReview) && actual == Affected);
        self.false_negatives += usize::from(expected == Affected && actual != Affected);
        self.indeterminate += usize::from(actual == Unknown);
        self.no_review += usize::from(actual == NoReview);
        self.unsupported_certainty +=
            usize::from(expected == Unknown && matches!(actual, Affected | NotAffected));
    }
}

fn service(case: &Case) -> Service {
    let mut fingerprint = Fingerprint {
        inventory_cpes: case.inventory_cpes.clone(),
        ..Default::default()
    };
    if let Some(banner) = &case.banner {
        fingerprint.vendor = Some(banner.vendor.clone());
        fingerprint.product = Some(banner.product.clone());
        fingerprint.version = Some(banner.version.clone());
    }
    Service {
        port: 443,
        protocol: "TCP".into(),
        name: "Offline fixture".into(),
        evidence: "Synthetic metadata".into(),
        basis: "fixture".into(),
        web_pages: vec![],
        desktop_captures: vec![],
        web_probe_error: None,
        fingerprint,
        audit: Default::default(),
        exposure_observations: vec![],
    }
}

#[test]
fn offline_detection_quality() {
    let corpus: Corpus = serde_json::from_str(CORPUS).unwrap();
    let records = import_nvd(CORPUS.as_bytes(), &BTreeSet::new()).unwrap();
    let expected_cves = corpus
        .cases
        .iter()
        .map(|case| case.cve.as_str())
        .collect::<BTreeSet<_>>();
    let loaded_cves = records
        .iter()
        .map(|record| record.cve_id.as_str())
        .collect::<BTreeSet<_>>();
    assert_eq!(loaded_cves, expected_cves, "A fixture advisory was skipped");
    assert!(
        !loaded_cves.is_empty(),
        "An empty corpus cannot pass the gate"
    );
    let mut seen_ids = BTreeSet::new();
    let mut counts = Counts::default();
    let mut differences = Vec::new();
    let catalog = IndexedCatalog::new(records);
    for case in &corpus.cases {
        assert!(
            seen_ids.insert(&case.id),
            "Duplicate fixture ID: {}",
            case.id
        );
        let reviews = catalog.applicability_review(&service(case));
        let mut matching = reviews.iter().filter(|row| row.cve_id == case.cve);
        let review = matching.next();
        let actual = match review.map(|row| row.status) {
            Some("affected") => Outcome::Affected,
            Some("not_affected") => Outcome::NotAffected,
            Some("unknown") => Outcome::Unknown,
            None => Outcome::NoReview,
            Some(status) => panic!("Unexpected applicability status {status:?}"),
        };
        assert!(
            matching.next().is_none(),
            "Duplicate verdict for {} in case {}",
            case.cve,
            case.id
        );
        if let Some(review) = review {
            assert!(!review.reason.is_empty(), "{} has no rationale", case.id);
            if matches!(actual, Outcome::Affected | Outcome::NotAffected) {
                assert!(
                    review
                        .evidence
                        .iter()
                        .any(|item| case.inventory_cpes.contains(item)),
                    "{} asserts a decision without recorded product evidence",
                    case.id
                );
            }
            if actual == Outcome::Unknown
                && matches!(
                    case.id.as_str(),
                    "missing-architecture" | "required-companion-not-observed"
                )
            {
                assert!(
                    !review.missing_criteria.is_empty(),
                    "{} does not explain the missing prerequisite",
                    case.id
                );
            }
        }
        counts.record(case.expected, actual);
        if case.expected != actual {
            differences.push(format!(
                "{}: expected {:?}, got {:?}",
                case.id, case.expected, actual
            ));
        }
    }
    println!(
        "Applicability quality: {}",
        serde_json::to_string(&counts).unwrap()
    );
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}
