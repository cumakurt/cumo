// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::IpAddr;

#[test]
fn fixture_dump_classifies_addresses_without_enqueue() {
    let dump = b"frame-1 192.0.2.8 2001:db8::1 fe80::2";
    let capture = parse_capture_dump(dump).unwrap();
    assert!(
        capture
            .addresses
            .contains(&IpAddr::V4("192.0.2.8".parse().unwrap()))
    );
    assert!(
        capture
            .addresses
            .contains(&IpAddr::V6("2001:db8::1".parse().unwrap()))
    );
    let rows = rows_from_capture(&capture);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "observed");
    assert!(rows[0].evidence.contains("NEVER enqueued as scan targets"));
    assert!(rows[0].evidence.contains("no task enqueue"));
}

#[test]
fn bad_dumps_are_rejected() {
    assert!(parse_capture_dump(b"").is_err());
    assert!(parse_capture_dump(b"no addresses here").is_err());
    assert!(parse_capture_dump(&[0xff, 0xfe]).is_err());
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
}
