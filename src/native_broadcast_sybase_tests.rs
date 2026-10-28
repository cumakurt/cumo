// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[test]
fn fixture_connection_broadcast_parses_to_observed() {
    let bytes = b"CONNECTION_DemoEngine\0PORT=2638\0";
    let adv = parse_reply(bytes).expect("valid Sybase fixture");
    assert_eq!(adv.name, "DemoEngine");
    assert_eq!(adv.port, Some(2638));
    let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 90)), PORT);
    let rows = rows_from_peers(&[(from, adv)]);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].id, ID);
}

#[test]
fn empty_or_binary_reply_is_rejected() {
    assert!(parse_reply(b"").is_err());
    assert!(parse_reply(&[0xff, 0xfe, 0xfd]).is_err());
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
