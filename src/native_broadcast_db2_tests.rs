// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[test]
fn fixture_reply_parses_to_observed() {
    let bytes = b"db2host\0DB2INST1\0".to_vec();
    let adv = parse_reply(&bytes).expect("valid DB2 fixture");
    assert_eq!(adv.hostname, "db2host");
    assert_eq!(adv.instance, "DB2INST1");
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)), PORT);
    let rows = rows_from_peers(&[(peer, adv)]);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].id, ID);
}

#[test]
fn malformed_reply_is_rejected() {
    assert!(parse_reply(b"only-host\0").is_err());
    assert!(parse_reply(b"\0\0").is_err());
    assert!(parse_reply(&[0xff, 0xfe]).is_err());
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
