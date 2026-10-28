// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[test]
fn fixture_version_line_parses_to_observed() {
    let bytes = b"2.462.1|http://jenkins.example.test:8080/|server-fixture|50000";
    let adv = parse_reply(bytes).expect("valid Jenkins fixture");
    assert_eq!(adv.version, "2.462.1");
    assert_eq!(
        adv.url.as_deref(),
        Some("http://jenkins.example.test:8080/")
    );
    let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)), PORT);
    let rows = rows_from_peers(&[(from, adv)]);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].id, ID);
}

#[test]
fn empty_or_binary_reply_is_rejected() {
    assert!(parse_reply(b"").is_err());
    assert!(parse_reply(&[0xff, 0xfe]).is_err());
    assert!(parse_reply(b"\n\n").is_err());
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
