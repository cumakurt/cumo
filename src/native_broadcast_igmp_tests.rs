// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::Ipv4Addr;

fn fixture_v2(group: Ipv4Addr) -> Vec<u8> {
    let mut bytes = vec![IGMPV2_REPORT, 0, 0, 0];
    bytes.extend(group.octets());
    bytes
}

fn fixture_v3(group: Ipv4Addr) -> Vec<u8> {
    let mut bytes = vec![IGMPV3_REPORT, 0, 0, 0, 0, 0, 0, 1];
    bytes.push(2); // mode is exclude
    bytes.push(0); // aux
    bytes.extend(0u16.to_be_bytes()); // sources
    bytes.extend(group.octets());
    bytes
}

#[test]
fn fixture_reports_parse_to_observed() {
    let group = Ipv4Addr::new(224, 0, 0, 251);
    let v2 = parse_report(&fixture_v2(group)).expect("IGMPv2 fixture");
    assert_eq!(v2.version_label, "IGMPv2");
    assert_eq!(v2.groups, vec![group]);
    let v3 = parse_report(&fixture_v3(group)).expect("IGMPv3 fixture");
    assert_eq!(v3.version_label, "IGMPv3");
    let rows = rows_from_advertisements(&[(Ipv4Addr::new(192, 0, 2, 1), v3)]);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].id, ID);
}

#[test]
fn malformed_report_is_rejected() {
    assert!(parse_report(&[]).is_err());
    assert!(parse_report(&fixture_v2(Ipv4Addr::new(192, 0, 2, 1))).is_err());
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
    assert!(rows[0].evidence.contains("protocol 2"));
}
