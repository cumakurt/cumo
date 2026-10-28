// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn fixture_reply(accept_stat: u32) -> Vec<u8> {
    let mut bytes = Vec::new();
    for value in [XID, 1, 0, 0, 0, accept_stat] {
        bytes.extend(value.to_be_bytes());
    }
    bytes
}

#[test]
fn fixture_rpc_reply_parses_to_observed() {
    let adv = parse_reply(&fixture_reply(0)).expect("valid NetWorker fixture");
    assert_eq!(adv.accept_stat, 0);
    let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 70)), PORT);
    let rows = rows_from_peers(&[(from, adv)]);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].id, ID);
}

#[test]
fn mismatched_xid_is_rejected() {
    let mut bad = fixture_reply(0);
    bad[0] ^= 1;
    assert!(parse_reply(&bad).is_err());
    assert!(parse_reply(&fixture_reply(99)).is_err());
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
