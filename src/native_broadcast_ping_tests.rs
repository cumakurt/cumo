// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::Ipv4Addr;

fn fixture_reply(identifier: u16, sequence: u16) -> Vec<u8> {
    let mut bytes = vec![ICMP_ECHO_REPLY, 0, 0, 0];
    bytes.extend(identifier.to_be_bytes());
    bytes.extend(sequence.to_be_bytes());
    bytes.extend(b"fixture");
    bytes
}

#[test]
fn fixture_reply_parses_to_observed() {
    let peer = Ipv4Addr::new(192, 0, 2, 10);
    let adv =
        parse_echo_reply(&fixture_reply(0xC001, 3), 0xC001, 3, peer).expect("valid ping fixture");
    assert_eq!(adv.peer, peer);
    let rows = rows_from_advertisements(&[adv]);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].id, ID);
}

#[test]
fn mismatched_or_broadcast_peer_is_rejected() {
    let bytes = fixture_reply(1, 1);
    assert!(parse_echo_reply(&bytes, 2, 1, Ipv4Addr::new(192, 0, 2, 1)).is_err());
    assert!(parse_echo_reply(&bytes, 1, 1, Ipv4Addr::BROADCAST).is_err());
}

#[test]
fn discover_stays_honest_without_icmp_path() {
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
    assert!(rows[0].evidence.contains("protocol 1"));
}
