// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::Ipv4Addr;
use std::time::Duration;

#[test]
fn fixture_227_parses_helper_port_without_live_bypass_claim() {
    let ad = parse_227_line("227 Entering Passive Mode (192,0,2,8,195,149)\r\n").unwrap();
    assert_eq!(ad.host, Ipv4Addr::new(192, 0, 2, 8));
    assert_eq!(ad.port, (195u16 << 8) | 149);
    let rows = rows_from_fixture(&["227 Entering Passive Mode (192,0,2,8,195,149)"]);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "observed");
    assert!(rows[0].evidence.contains("not live firewall-bypass proof"));
    assert!(rows[0].evidence.contains("no raw Ethernet/IP spoof"));
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn malformed_227_shapes_are_risk_indicators_not_live_proof() {
    let rows = rows_from_fixture(&["227 Entering Passive Mode (1,2,3)"]);
    assert_eq!(rows[0].status, "risk_indicator");
    assert!(rows[0].evidence.contains("not live firewall-bypass proof"));
}

#[test]
fn bad_frames_are_rejected() {
    assert!(parse_227_line("").is_err());
    assert!(parse_227_line("226 Transfer complete").is_err());
    assert!(parse_227_line("227 Entering Passive Mode (999,0,2,8,1,2)").is_err());
    assert!(parse_227_line("227 Entering Passive Mode (1,2,3,4,0,0)").is_err());
}

#[test]
fn live_probe_without_spoof_is_honestly_unassessed() {
    let endpoint = Endpoint {
        address: "192.0.2.10:21".parse().unwrap(),
        host: "192.0.2.10",
        interface: "eth0",
        tls: false,
    };
    let rows = probe_on(endpoint, Duration::from_millis(50), &mut || true);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].evidence.contains("raw Ethernet/IP spoof"));
    assert!(probe_on(endpoint, Duration::from_millis(50), &mut || false).is_empty());
}
