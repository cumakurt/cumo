// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::Ipv6Addr;

fn fixture_mldv1(group: Ipv6Addr) -> Vec<u8> {
    let mut bytes = vec![131u8, 0, 0, 0, 0, 0, 0, 0];
    bytes.extend(group.octets());
    bytes
}

#[test]
fn fixture_mld_parses_to_observed_without_enqueue() {
    let group = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
    let adv = parse_mld_report(&fixture_mldv1(group)).unwrap();
    let rows = rows_from_advertisements(&[(Ipv6Addr::LOCALHOST, adv)]);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "observed");
    assert!(rows[0].evidence.contains("NEVER enqueued as scan targets"));
    assert!(rows[0].evidence.contains("no task enqueue"));
}

#[test]
fn bad_frames_are_rejected() {
    let group = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
    let mut bad = fixture_mldv1(group);
    bad[0] = 128;
    assert!(parse_mld_report(&bad).is_err());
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
