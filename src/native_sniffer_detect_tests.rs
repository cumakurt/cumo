// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::time::Duration;

#[test]
fn promiscuous_class_patterns_are_risk_indicators() {
    for bits in ["11111111", "111___1_"] {
        let rows = rows_from_pattern(&ArpProbePattern { bits: bits.into() });
        assert_eq!(rows[0].status, "risk_indicator");
        assert_eq!(rows[0].id, ID);
        assert_eq!(rows[0].details["ARP destination-MAC response bits"], [bits]);
        assert!(crate::protocol_checks::validate(&rows));
    }
}

#[test]
fn non_promiscuous_patterns_are_observations() {
    for bits in ["1_____1_", "1_______", "1___1_1_"] {
        let rows = rows_from_pattern(&ArpProbePattern { bits: bits.into() });
        assert_eq!(rows[0].status, "observed");
        assert_ne!(rows[0].status, "risk_indicator");
    }
}

#[test]
fn ambiguous_and_unknown_patterns_stay_unassessed() {
    assert_eq!(
        rows_from_pattern(&ArpProbePattern {
            bits: "1_1___1_".into()
        })[0]
            .status,
        "not_assessed"
    );
    assert_eq!(
        rows_from_pattern(&ArpProbePattern {
            bits: "________".into()
        })[0]
            .status,
        "not_assessed"
    );
    assert!(classify_pattern("bad").is_err());
    assert!(classify_pattern("1111111").is_err());
}

#[test]
fn live_path_without_l2_is_honestly_unassessed() {
    let endpoint = Endpoint {
        address: "192.0.2.10:0".parse().unwrap(),
        host: "192.0.2.10",
        interface: "eth0",
        tls: false,
    };
    let rows = probe_on(endpoint, Duration::from_millis(50), &mut || true);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].evidence.contains("raw Ethernet"));
    assert!(probe_on(endpoint, Duration::from_millis(50), &mut || false).is_empty());
}
