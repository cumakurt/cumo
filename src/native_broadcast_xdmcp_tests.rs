// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn peer() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 100)), PORT)
}

fn willing_reply(hostname: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(0u16.to_be_bytes()); // empty authentication name
    body.extend((hostname.len() as u16).to_be_bytes());
    body.extend(hostname);
    body.extend(0u16.to_be_bytes()); // empty status
    let mut packet = vec![0, 1, 0, 5];
    packet.extend((body.len() as u16).to_be_bytes());
    packet.extend(body);
    packet
}

#[test]
fn discover_without_peers_is_unassessed() {
    let mut active = || true;
    let mut scope = crate::native_broadcast_scope::Scope {
        interface: "lo",
        window: std::time::Duration::from_millis(10),
        active: &mut active,
    };
    let rows = super::discover(&mut scope);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "not_assessed");
}

#[test]
fn fixture_willing_reply_is_parsed() {
    let ad = parse_reply(peer(), &willing_reply(b"display-host")).unwrap();
    assert!(ad.willing);
    assert_eq!(ad.hostname.as_deref(), Some("display-host"));
}

#[test]
fn query_opcode_is_rejected() {
    // directed Query opcode 2 must not be accepted as broadcast reply
    let packet = [0, 1, 0, 2, 0, 1, 0];
    assert!(parse_reply(peer(), &packet).is_none());
}
