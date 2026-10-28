// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn peer() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)), PORT)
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
fn probe_bytes_encode_msbrowse_nb_query() {
    let packet = probe(0x1234);
    assert_eq!(&packet[..2], &[0x12, 0x34]);
    assert_eq!(&packet[2..4], &FLAGS.to_be_bytes());
    assert_eq!(packet[12], 32);
    // L1 name is 1 length + 32 encoded + 1 NUL = 34 bytes starting at offset 12.
    assert_eq!(&packet[46..48], &NB_TYPE.to_be_bytes());
}

#[test]
fn fixture_nb_answer_is_parsed() {
    let request = probe(0xabcd);
    // Minimal correlated response: header + pointer question skip via compression + one NB answer.
    let mut reply = Vec::new();
    reply.extend(0xabcd_u16.to_be_bytes());
    reply.extend(0x8400_u16.to_be_bytes()); // response
    reply.extend(0u16.to_be_bytes()); // QDCOUNT 0 (answers only)
    reply.extend(1u16.to_be_bytes()); // ANCOUNT
    reply.extend([0, 0, 0, 0]);
    // name: root label + type/class/ttl/rdlen + rdata
    reply.push(0);
    reply.extend(NB_TYPE.to_be_bytes());
    reply.extend(1u16.to_be_bytes());
    reply.extend(60u32.to_be_bytes());
    reply.extend(6u16.to_be_bytes());
    reply.extend([0x00, 0x00, 192, 0, 2, 20]);
    let ad = parse_reply(&request, peer(), &reply).unwrap();
    assert_eq!(ad.peer, "192.0.2.20");
    assert_eq!(ad.addresses, vec!["192.0.2.20".to_string()]);
}

#[test]
fn uncorrelated_or_query_packets_are_rejected() {
    let request = probe(0xabcd);
    let mut reply = request.clone();
    reply[2] = 0x80;
    assert!(parse_reply(&request, peer(), &reply).is_none());
    let mut other = reply;
    other[0] = 0x00;
    assert!(parse_reply(&request, peer(), &other).is_none());
}
