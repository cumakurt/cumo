// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[test]
fn fixture_ncp_reply_parses_to_observed() {
    let mut bytes = vec![0x33, 0x33];
    bytes.extend(1u32.to_be_bytes());
    bytes.extend([0u8; 8]);
    let adv = parse_reply(&bytes).expect("valid Novell fixture");
    assert_eq!(adv.signature, 0x3333);
    let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 80)), PORT);
    let rows = rows_from_peers(&[(from, adv)]);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].id, ID);
}

#[test]
fn wrong_signature_is_rejected() {
    assert!(parse_reply(&[0x11, 0x11, 0, 0, 0, 1, 0, 0]).is_err());
    assert!(parse_reply(&[0x33]).is_err());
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
