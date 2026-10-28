// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::Ipv6Addr;

fn fixture_reply(identifier: u16, sequence: u16, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![129u8, 0, 0, 0];
    bytes.extend(identifier.to_be_bytes());
    bytes.extend(sequence.to_be_bytes());
    bytes.extend(body);
    bytes
}

#[test]
fn fixture_reply_parses_to_observed_without_enqueue() {
    let id = 0x6001;
    let seq = 3;
    let reply = parse_echo_reply(&fixture_reply(id, seq, b"echo"), id, seq).unwrap();
    assert_eq!(reply.payload_len, 4);
    let rows = rows_from_advertisements(&[(Ipv6Addr::LOCALHOST, reply)]);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "observed");
    assert!(rows[0].evidence.contains("NEVER enqueued as scan targets"));
    assert!(rows[0].evidence.contains("no task enqueue"));
}

#[test]
fn mismatched_fields_are_rejected() {
    let bytes = fixture_reply(1, 2, b"x");
    assert!(parse_echo_reply(&bytes, 1, 9).is_err());
    let mut bad = bytes;
    bad[0] = 128;
    assert!(parse_echo_reply(&bad, 1, 2).is_err());
}

#[test]
fn discover_stays_honest_and_documents_no_enqueue() {
    let mut active = || true;
    let mut scope = crate::native_broadcast_scope::Scope {
        interface: "lo",
        window: std::time::Duration::from_millis(10),
        active: &mut active,
    };
    let rows = discover(&mut scope);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].evidence.contains("NEVER enqueued as scan targets"));
    assert!(rows[0].evidence.contains("no task enqueue"));
    assert!(rows[0].evidence.contains("ICMPv6"));
}

#[test]
fn request_builder_is_echo_request() {
    let bytes = request(1, 2, b"hi").unwrap();
    assert_eq!(bytes[0], 128);
}
