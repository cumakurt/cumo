// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::network_path::{Hop, Report};
use std::time::Duration;

fn endpoint(port: u16) -> Endpoint<'static> {
    Endpoint {
        address: format!("127.0.0.1:{port}").parse().unwrap(),
        host: "127.0.0.1",
        interface: "",
        tls: false,
    }
}

#[test]
fn fixture_path_report_classifies_hops() {
    let report = Report {
        status: "partial".into(),
        target: "192.0.2.10".into(),
        port: 33434,
        reason: String::new(),
        hops: vec![
            Hop {
                ttl: 1,
                address: Some("192.0.2.1".into()),
                latency_ms: Some(1.5),
                reason: "icmp_type_11_code_0".into(),
            },
            Hop {
                ttl: 2,
                address: None,
                latency_ms: None,
                reason: "no_correlated_reply".into(),
            },
        ],
    };
    let row = classify_path(&report);
    assert_eq!(row.id, ID);
    assert_eq!(row.status, "observed");
    assert_eq!(row.details["Non-terminal ICMP samples"], ["1"]);
    assert!(crate::protocol_checks::validate(&[row]));
}

#[test]
fn unavailable_and_invalid_reports_stay_unassessed() {
    let unavailable = Report {
        status: "unavailable".into(),
        target: "127.0.0.1".into(),
        port: 1,
        reason: "Kernel error-queue path probing requires Linux".into(),
        hops: vec![],
    };
    assert_eq!(classify_path(&unavailable).status, "not_assessed");
    let invalid = Report {
        status: "weird".into(),
        target: "not-an-ip".into(),
        port: 0,
        ..Default::default()
    };
    assert_eq!(classify_path(&invalid).status, "not_assessed");
}

#[test]
fn cancel_returns_no_rows() {
    assert!(probe_on(endpoint(0), Duration::from_millis(20), &mut || false).is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn loopback_host_scoped_probe_produces_validated_row() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    drop(socket);
    let rows = probe_on(endpoint(port), Duration::from_millis(150), &mut || true);
    assert_eq!(rows.len(), 1);
    assert!(crate::protocol_checks::validate(&rows));
    assert!(matches!(
        rows[0].status.as_str(),
        "observed" | "not_assessed"
    ));
}
