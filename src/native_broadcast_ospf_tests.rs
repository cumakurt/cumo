// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::Ipv4Addr;

fn fixture_hello() -> Vec<u8> {
    let mut bytes = vec![OSPF_VERSION, OSPF_TYPE_HELLO, 0, 0];
    bytes.extend([192, 0, 2, 1]); // router id
    bytes.extend([0, 0, 0, 0]); // area
    bytes.extend([0u8; 12]); // checksum/auth
    bytes.extend([255, 255, 255, 0]); // mask
    bytes.extend(10u16.to_be_bytes()); // hello interval
    bytes.push(0); // options
    bytes.push(1); // priority
    bytes.extend([0u8; 12]); // dead interval + DR + BDR
    bytes.extend([192, 0, 2, 2]); // one neighbor
    let length = bytes.len() as u16;
    bytes[2..4].copy_from_slice(&length.to_be_bytes());
    bytes
}

#[test]
fn fixture_hello_parses_to_observed() {
    let adv = parse_hello(&fixture_hello()).expect("valid OSPF fixture");
    assert_eq!(adv.router_id, Ipv4Addr::new(192, 0, 2, 1));
    assert_eq!(adv.hello_interval, 10);
    assert_eq!(adv.neighbors, vec![Ipv4Addr::new(192, 0, 2, 2)]);
    let rows = rows_from_advertisements(&[(Ipv4Addr::new(192, 0, 2, 1), adv)]);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].id, ID);
}

#[test]
fn malformed_hello_is_rejected() {
    assert!(parse_hello(&[]).is_err());
    let mut bad = fixture_hello();
    bad[1] = 2; // DBD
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
    assert!(rows[0].evidence.contains("protocol 89"));
}
