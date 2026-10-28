// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{net::TcpListener, time::Duration};

fn endpoint(address: std::net::SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "127.0.0.1",
        interface: "",
        tls: false,
    }
}

#[test]
fn fixture_timings_classify_ratio() {
    let flat = classify_timings(&[1.0, 1.1, 1.0, 1.2, 1.0]);
    assert_eq!(flat.status, "observed");
    assert_eq!(flat.details["Congestion-shaped timing"], ["no"]);
    let rising = classify_timings(&[1.0, 2.0, 3.0, 4.0, 5.0]);
    assert_eq!(rising.details["Congestion-shaped timing"], ["yes"]);
    assert!(crate::protocol_checks::validate(&[flat, rising]));
    assert_eq!(classify_timings(&[1.0, 2.0]).status, "not_assessed");
}

#[test]
fn host_scoped_port_zero_is_unassessed() {
    let rows = probe_on(
        endpoint("127.0.0.1:0".parse().unwrap()),
        Duration::from_millis(20),
        &mut || true,
    );
    assert_eq!(rows[0].status, "not_assessed");
}

#[test]
fn live_loopback_samples_validate() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for _ in 0..SAMPLES + 2 {
            let _ = listener.accept();
        }
    });
    let rows = probe_on(endpoint(address), Duration::from_millis(100), &mut || true);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(
        rows[0].details["Connect timing milliseconds"].len(),
        SAMPLES
    );
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn cancel_returns_no_rows() {
    assert!(
        probe_on(
            endpoint("127.0.0.1:9".parse().unwrap()),
            Duration::from_millis(20),
            &mut || false
        )
        .is_empty()
    );
}
