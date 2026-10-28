// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::Ipv4Addr;

fn fixture_hello() -> Vec<u8> {
    let mut bytes = vec![PIM_VERSION_TYPE_HELLO, 0, 0, 0];
    bytes.extend(OPT_HOLDTIME.to_be_bytes());
    bytes.extend(2u16.to_be_bytes());
    bytes.extend(105u16.to_be_bytes());
    bytes.extend(OPT_GENERATION_ID.to_be_bytes());
    bytes.extend(4u16.to_be_bytes());
    bytes.extend(0xA1B2C3D4u32.to_be_bytes());
    bytes.extend(OPT_DR_PRIORITY.to_be_bytes());
    bytes.extend(4u16.to_be_bytes());
    bytes.extend(1u32.to_be_bytes());
    bytes
}

#[test]
fn fixture_hello_parses_to_observed() {
    let adv = parse_hello(&fixture_hello()).expect("valid PIM fixture");
    assert_eq!(adv.holdtime, Some(105));
    assert_eq!(adv.generation_id, Some(0xA1B2C3D4));
    assert_eq!(adv.dr_priority, Some(1));
    let rows = rows_from_advertisements(&[(Ipv4Addr::new(192, 0, 2, 1), adv)]);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].id, ID);
}

#[test]
fn malformed_hello_is_rejected() {
    assert!(parse_hello(&[]).is_err());
    let mut bad = fixture_hello();
    bad[0] = 0x21; // Register
    assert!(parse_hello(&bad).is_err());
}

#[test]
fn discover_stays_honest_without_raw_ip() {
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
    assert!(rows[0].evidence.contains("protocol 103"));
}
