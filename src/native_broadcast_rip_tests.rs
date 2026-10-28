// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn fixture_response(version: u8, address: [u8; 4], metric: u32) -> Vec<u8> {
    let mut bytes = vec![2u8, version, 0, 0];
    bytes.extend(2u16.to_be_bytes()); // AFI IP
    bytes.extend(0u16.to_be_bytes()); // route tag
    bytes.extend(address);
    if version == 2 {
        bytes.extend([255, 255, 255, 0]); // mask
        bytes.extend([0, 0, 0, 0]); // next hop
    } else {
        bytes.extend([0u8; 8]);
    }
    bytes.extend(metric.to_be_bytes());
    bytes
}

#[test]
fn fixture_response_parses_to_observed() {
    let bytes = fixture_response(2, [192, 0, 2, 0], 3);
    let parsed = parse_response(&bytes).expect("valid RIP fixture");
    assert_eq!(parsed.routes.len(), 1);
    assert_eq!(parsed.routes[0].address, Ipv4Addr::new(192, 0, 2, 0));
    assert_eq!(parsed.routes[0].metric, 3);
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), PORT);
    let rows = rows_from_peers(&[(peer, parsed)]);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "observed");
    assert!(rows[0].evidence.contains("advertisements only"));
}

#[test]
fn request_command_or_bad_metric_is_rejected() {
    let mut bad = fixture_response(2, [10, 0, 0, 0], 1);
    bad[0] = 1; // request, not response
    assert!(parse_response(&bad).is_err());
    let mut metric = fixture_response(2, [10, 0, 0, 0], 17);
    assert!(parse_response(&metric).is_err());
    metric = fixture_response(2, [10, 0, 0, 0], 0);
    assert!(parse_response(&metric).is_err());
    assert!(parse_response(&fixture_response(2, [10, 0, 0, 0], 1)[..10]).is_err());
}

#[test]
fn discover_without_peers_is_unassessed() {
    let mut active = || true;
    let mut scope = crate::native_broadcast_scope::Scope {
        interface: "lo",
        window: std::time::Duration::from_millis(10),
        active: &mut active,
    };
    let rows = discover(&mut scope);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "not_assessed");
}

#[test]
fn request_is_bounded_ripv2_full_table_query() {
    let bytes = request();
    assert_eq!(bytes.len(), HEADER + ENTRY);
    assert_eq!(bytes[0], 1);
    assert_eq!(bytes[1], 2);
    assert_eq!(&bytes[bytes.len() - 4..], &16u32.to_be_bytes());
}
