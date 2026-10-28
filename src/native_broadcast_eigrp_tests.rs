// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::Ipv4Addr;

fn fixture_hello(as_number: u32, software: &str) -> Vec<u8> {
    let mut bytes = vec![2, OPCODE_HELLO, 0, 0];
    bytes.extend([0u8; 12]); // flags/seq/ack
    bytes.extend(as_number.to_be_bytes());
    // Parameters TLV (type 1, length 12): K1..K5 + holdtime placeholder
    bytes.extend(TLV_PARAMETERS.to_be_bytes());
    bytes.extend(12u16.to_be_bytes());
    bytes.extend([1, 0, 1, 0, 0, 0, 0, 15]);
    // Software TLV
    let soft = software.as_bytes();
    bytes.extend(TLV_SOFTWARE.to_be_bytes());
    bytes.extend(((4 + soft.len()) as u16).to_be_bytes());
    bytes.extend(soft);
    bytes
}

#[test]
fn fixture_hello_parses_to_observed() {
    let adv = parse_hello(&fixture_hello(100, "fixture-sw")).expect("valid EIGRP fixture");
    assert_eq!(adv.as_number, 100);
    assert_eq!(adv.software.as_deref(), Some("fixture-sw"));
    assert_eq!(adv.k_values, Some([1, 0, 1, 0, 0]));
    let rows = rows_from_advertisements(&[(Ipv4Addr::new(192, 0, 2, 1), adv)]);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].id, ID);
}

#[test]
fn malformed_hello_is_rejected() {
    assert!(parse_hello(&[]).is_err());
    let mut bad = fixture_hello(1, "x");
    bad[1] = 1; // Update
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
    assert!(rows[0].evidence.contains("protocol 88"));
}
