// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::time::Duration;

fn endpoint(address: &str) -> Endpoint<'static> {
    Endpoint {
        address: address.parse().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    }
}

#[test]
fn observed_row_validates() {
    let row = observed(1500, "IPv4");
    assert_eq!(row.status, "observed");
    assert_eq!(row.details["Reported MTU bytes"], ["1500"]);
    assert!(crate::protocol_checks::validate(&[row]));
}

#[test]
fn cancel_returns_no_rows() {
    assert!(
        probe_on(
            endpoint("127.0.0.1:0"),
            Duration::from_millis(20),
            &mut || false
        )
        .is_empty()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn loopback_connected_socket_mtu_is_observed_or_honest() {
    let rows = probe_on(
        endpoint("127.0.0.1:0"),
        Duration::from_millis(100),
        &mut || true,
    );
    assert_eq!(rows.len(), 1);
    assert!(crate::protocol_checks::validate(&rows));
    assert!(matches!(
        rows[0].status.as_str(),
        "observed" | "not_assessed"
    ));
    if rows[0].status == "observed" {
        let mtu: u32 = rows[0].details["Reported MTU bytes"][0].parse().unwrap();
        assert!((68..=65535).contains(&mtu));
    }
}
