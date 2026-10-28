// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

fn fixture_response(prefix: Ipv6Addr, prefix_len: u8, metric: u8) -> Vec<u8> {
    let mut bytes = vec![2u8, 1, 0, 0];
    bytes.extend(prefix.octets());
    bytes.extend(0u16.to_be_bytes());
    bytes.push(prefix_len);
    bytes.push(metric);
    bytes
}

#[test]
fn fixture_response_parses_to_observed() {
    let prefix = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0);
    let bytes = fixture_response(prefix, 64, 2);
    let routes = parse_response(&bytes).expect("valid RIPng fixture");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].prefix, prefix);
    assert_eq!(routes[0].prefix_len, 64);
    assert_eq!(routes[0].metric, 2);
    let peer = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), PORT);
    let rows = rows_from_peers(&[(peer, routes)]);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "observed");
    assert!(rows[0].evidence.contains("advertisements only"));
}

#[test]
fn malformed_responses_are_rejected() {
    let prefix = Ipv6Addr::LOCALHOST;
    let mut bad = fixture_response(prefix, 64, 1);
    bad[0] = 1;
    assert!(parse_response(&bad).is_err());
    assert!(parse_response(&fixture_response(prefix, 129, 1)).is_err());
    assert!(parse_response(&fixture_response(prefix, 64, 0)).is_err());
    assert!(parse_response(&fixture_response(prefix, 64, 17)).is_err());
    assert!(parse_response(&fixture_response(prefix, 64, 1)[..10]).is_err());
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
fn request_is_bounded_ripng_full_table_query() {
    let bytes = request();
    assert_eq!(bytes.len(), HEADER_LEN + ENTRY_LEN);
    assert_eq!(bytes[0], 1);
    assert_eq!(bytes[1], 1);
    assert_eq!(bytes[bytes.len() - 1], 16);
}
