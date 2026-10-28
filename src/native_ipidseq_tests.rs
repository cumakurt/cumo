// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::time::Duration;

#[test]
fn fixture_classifier_covers_sequence_classes() {
    assert_eq!(classify_ids(&[7, 7, 7, 7]), SequenceClass::Constant);
    assert_eq!(classify_ids(&[10, 11, 12, 13]), SequenceClass::Incremental);
    assert_eq!(
        classify_ids(&[10, 11, 12, 40, 41]),
        SequenceClass::BrokenIncremental
    );
    assert_eq!(
        classify_ids(&[100, 40000, 200, 50000]),
        SequenceClass::RandomPositive
    );
    assert_eq!(classify_ids(&[1, 2]), SequenceClass::Unknown);
    let row = observed(SequenceClass::Incremental, 4);
    assert_eq!(row.status, "observed");
    assert!(crate::protocol_checks::validate(&[row]));
}

#[test]
fn live_probe_is_honest_without_raw_privileges() {
    let endpoint = Endpoint {
        address: "127.0.0.1:0".parse().unwrap(),
        host: "127.0.0.1",
        interface: "",
        tls: false,
    };
    let rows = probe_on(endpoint, Duration::from_millis(20), &mut || true);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].evidence.contains("privileges"));
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn cancel_returns_no_rows() {
    let endpoint = Endpoint {
        address: "127.0.0.1:0".parse().unwrap(),
        host: "127.0.0.1",
        interface: "",
        tls: false,
    };
    assert!(probe_on(endpoint, Duration::from_millis(20), &mut || false).is_empty());
}
