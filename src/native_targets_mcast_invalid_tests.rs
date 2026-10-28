// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::Ipv6Addr;

fn fixture_error(icmp_type: u8, code: u8, probe_id: u16) -> Vec<u8> {
    let mut bytes = vec![icmp_type, code, 0, 0];
    bytes.extend(probe_id.to_be_bytes());
    bytes.extend([0u8; 2]);
    bytes
}

#[test]
fn fixture_dest_unreach_parses_to_observed_without_enqueue() {
    let probe = 0x4d01;
    let adv = parse_invalid_dst(&fixture_error(1, 3, probe), probe).unwrap();
    assert_eq!(adv.icmp_type, 1);
    assert_eq!(adv.probe_id, probe);
    let rows = rows_from_advertisements(&[(Ipv6Addr::LOCALHOST, adv)]);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "observed");
    assert!(rows[0].evidence.contains("NEVER enqueued as scan targets"));
    assert!(rows[0].evidence.contains("no task enqueue"));
}

#[test]
fn fixture_param_problem_parses_to_observed_without_enqueue() {
    let probe = 42;
    let adv = parse_invalid_dst(&fixture_error(4, 0, probe), probe).unwrap();
    assert_eq!(adv.icmp_type, 4);
    let rows = rows_from_advertisements(&[(Ipv6Addr::LOCALHOST, adv)]);
    assert_eq!(rows[0].status, "observed");
    assert!(rows[0].evidence.contains("NEVER enqueued as scan targets"));
}

#[test]
fn mismatched_probe_and_bad_types_are_rejected() {
    let bytes = fixture_error(1, 0, 1);
    assert!(parse_invalid_dst(&bytes, 2).is_err());
    let mut bad = bytes;
    bad[0] = 129;
    assert!(parse_invalid_dst(&bad, 1).is_err());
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
