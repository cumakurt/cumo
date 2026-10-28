// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::network_path::{Hop, Report};
use std::time::Duration;

#[test]
fn two_distinct_hops_observe_forwarding_advertisements() {
    let report = Report {
        status: "partial".into(),
        target: "192.0.2.50".into(),
        port: 33435,
        reason: String::new(),
        hops: vec![
            Hop {
                ttl: 1,
                address: Some("192.0.2.1".into()),
                latency_ms: Some(1.0),
                reason: "icmp_type_11_code_0".into(),
            },
            Hop {
                ttl: 2,
                address: Some("192.0.2.2".into()),
                latency_ms: Some(2.0),
                reason: "icmp_type_11_code_0".into(),
            },
        ],
    };
    let row = classify_forwarding(&report);
    assert_eq!(row.status, "observed");
    assert_eq!(
        row.details["Distinct correlated hop advertisements"].len(),
        2
    );
    assert!(crate::protocol_checks::validate(&[row]));
}

#[test]
fn single_hop_or_unavailable_remains_unassessed() {
    let one = Report {
        status: "complete".into(),
        target: "127.0.0.1".into(),
        port: 9,
        reason: String::new(),
        hops: vec![Hop {
            ttl: 1,
            address: Some("127.0.0.1".into()),
            latency_ms: Some(0.2),
            reason: "destination_port_unreachable".into(),
        }],
    };
    assert_eq!(classify_forwarding(&one).status, "not_assessed");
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
