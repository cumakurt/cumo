// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn fixture_reply(query_id: u32, hops: u8, responder: [u8; 4]) -> Vec<u8> {
    let mut bytes = vec![2u8, 3, hops, 0];
    bytes.extend(query_id.to_be_bytes());
    bytes.extend(responder);
    bytes.extend([0u8; 12]); // source/group/client placeholders
    bytes
}

#[test]
fn fixture_reply_parses_to_observed() {
    let query_id = 0xAABBCCDDu32;
    let bytes = fixture_reply(query_id, 2, [192, 0, 2, 1]);
    let ad = parse_response(&bytes, query_id).expect("valid mtrace2 fixture");
    assert_eq!(ad.hops, 2);
    assert_eq!(ad.responder, Ipv4Addr::new(192, 0, 2, 1));
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), PORT);
    let rows = rows_from_peers(&[(peer, ad)]);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "observed");
    assert!(rows[0].evidence.contains("mtrace2"));
    assert!(rows[0].evidence.contains("advertisements only"));
}

#[test]
fn mismatched_id_or_type_is_rejected() {
    let bytes = fixture_reply(1, 1, [10, 0, 0, 1]);
    assert!(parse_response(&bytes, 2).is_err());
    let mut query = bytes.clone();
    query[1] = 1;
    assert!(parse_response(&query, 1).is_err());
    assert!(parse_response(&bytes[..10], 1).is_err());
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

#[test]
fn request_is_bounded_mtrace2_query() {
    let bytes = request(0x11);
    assert_eq!(bytes.len(), REQUEST_LEN);
    assert_eq!(bytes[0], 2);
    assert_eq!(bytes[1], 1);
}
