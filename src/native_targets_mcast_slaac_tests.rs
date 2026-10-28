// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::Ipv6Addr;

fn fixture_na(target: Ipv6Addr, flags: u8) -> Vec<u8> {
    let mut bytes = vec![136u8, 0, 0, 0, flags, 0, 0, 0];
    bytes.extend(target.octets());
    bytes
}

#[test]
fn fixture_na_parses_to_observed_without_enqueue() {
    let target = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let adv = parse_neighbor_advert(&fixture_na(target, 0x60)).unwrap();
    assert_eq!(adv.target, target);
    assert!(adv.solicited);
    let rows = rows_from_advertisements(&[(Ipv6Addr::LOCALHOST, adv)]);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "observed");
    assert!(rows[0].evidence.contains("NEVER enqueued as scan targets"));
    assert!(rows[0].evidence.contains("no task enqueue"));
}

#[test]
fn bad_frames_are_rejected() {
    let target = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let mut bad = fixture_na(target, 0);
    bad[0] = 135;
    assert!(parse_neighbor_advert(&bad).is_err());
    let multicast = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
    assert!(parse_neighbor_advert(&fixture_na(multicast, 0)).is_err());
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
