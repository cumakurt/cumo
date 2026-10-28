// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[test]
fn fixture_json_parses_to_observed() {
    let bytes = br#"{"host_int":42,"version":[2,0,57],"displayname":"fixture-pc","port":17500,"namespaces":[1]}"#;
    let peer = parse_peer(bytes).expect("valid Dropbox fixture");
    assert_eq!(peer.host_int, 42);
    assert_eq!(peer.displayname.as_deref(), Some("fixture-pc"));
    let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 40)), PORT);
    let rows = rows_from_peers(&[(from, peer)]);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].id, ID);
}

#[test]
fn missing_host_int_is_rejected() {
    assert!(parse_peer(br#"{"version":[2,0],"port":17500}"#).is_err());
    assert!(parse_peer(br#"{"host_int":0,"version":[2,0],"port":17500}"#).is_err());
    assert!(parse_peer(b"not-json").is_err());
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
