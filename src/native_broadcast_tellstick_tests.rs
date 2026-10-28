// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[test]
fn fixture_product_reply_parses_to_observed() {
    let bytes = b"TellStick Net\nABC123\n";
    let adv = parse_reply(bytes).expect("valid TellStick fixture");
    assert_eq!(adv.product, "TellStick Net");
    assert_eq!(adv.identity.as_deref(), Some("ABC123"));
    let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 100)), PORT);
    let rows = rows_from_peers(&[(from, adv)]);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].id, ID);
}

#[test]
fn unrelated_product_is_rejected() {
    assert!(parse_reply(b"SomeOtherDevice\n").is_err());
    assert!(parse_reply(b"").is_err());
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
