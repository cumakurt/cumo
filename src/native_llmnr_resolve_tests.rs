// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn peer() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 110)), PORT)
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
fn probe_is_well_formed_llmnr_a_query() {
    let packet = probe(0xabcd);
    assert_eq!(&packet[..2], &[0xab, 0xcd]);
    assert_eq!(packet[12], LABEL.len() as u8);
    assert_eq!(&packet[13..13 + LABEL.len()], LABEL.as_bytes());
}

#[test]
fn fixture_a_answer_is_parsed() {
    let request = probe(0x1111);
    let mut reply = Vec::new();
    reply.extend(0x1111_u16.to_be_bytes());
    reply.extend(0x8000_u16.to_be_bytes());
    reply.extend(1u16.to_be_bytes()); // QDCOUNT
    reply.extend(1u16.to_be_bytes()); // ANCOUNT
    reply.extend([0, 0, 0, 0]);
    reply.extend_from_slice(&request[12..]);
    reply.extend([0xc0, 0x0c]); // exact question owner
    reply.extend(1u16.to_be_bytes());
    reply.extend(1u16.to_be_bytes());
    reply.extend(30u32.to_be_bytes());
    reply.extend(4u16.to_be_bytes());
    reply.extend([192, 0, 2, 110]);
    let ad = parse_reply(&request, peer(), &reply).unwrap();
    assert_eq!(ad.addresses, vec!["192.0.2.110".to_string()]);
}

#[test]
fn uncorrelated_transaction_is_rejected() {
    let request = probe(0x1111);
    let mut reply = request.clone();
    reply[2] = 0x80;
    reply[0] = 0x22;
    assert!(parse_reply(&request, peer(), &reply).is_none());
}
