// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::Ipv4Addr;

fn fixture_neighbors() -> Vec<u8> {
    let mut bytes = vec![0x13, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    bytes.extend([192, 0, 2, 1]); // local
    bytes.push(1); // metric
    bytes.push(1); // threshold
    bytes.push(0x0a); // flags
    bytes.push(1); // one neighbor address follows
    bytes.extend([192, 0, 2, 2]);
    bytes
}

#[test]
fn fixture_neighbors_parse_to_observed() {
    let list = parse_neighbors_reply(&fixture_neighbors()).expect("valid mrinfo fixture");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].local, Ipv4Addr::new(192, 0, 2, 1));
    assert_eq!(list[0].neighbor_count, 1);
    let rows = rows_from_advertisements(&[(Ipv4Addr::new(192, 0, 2, 1), list)]);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "observed");
    assert!(rows[0].evidence.contains("advertisements only"));
}

#[test]
fn malformed_reply_is_rejected() {
    let valid = fixture_neighbors();
    assert!(parse_neighbors_reply(&valid[..4]).is_err());
    let mut bad = valid.clone();
    bad[0] = 0x16;
    assert!(parse_neighbors_reply(&bad).is_err());
    let mut overrun = valid;
    overrun[15] = 5; // claims five neighbors but only one address present
    assert!(parse_neighbors_reply(&overrun).is_err());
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
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].evidence.contains("IGMP/DVMRP"));
}
