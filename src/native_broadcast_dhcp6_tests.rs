// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::Ipv6Addr;

const XID: [u8; 3] = [0xA1, 0xB2, 0xC3];

fn fixture_advertise() -> Vec<u8> {
    let mut bytes = vec![2]; // Advertise
    bytes.extend(XID);
    // Server Identifier (2): DUID-LL
    bytes.extend([0, 2, 0, 10, 0, 3, 0, 1, 0x02, 0x00, 0x00, 0x50, 0x06, 0x99]);
    // Preference (7)
    bytes.extend([0, 7, 0, 1, 100]);
    bytes
}

#[test]
fn fixture_advertise_parses_to_observed() {
    let solicit = solicit_request(XID);
    assert_eq!(solicit[0], 1);
    assert_eq!(&solicit[1..4], &XID);
    let adv = parse_advertise(&fixture_advertise(), XID).expect("valid DHCPv6 fixture");
    assert_eq!(adv.preference, Some(100));
    assert_eq!(adv.server_duid.len(), 10);
    let rows = rows_from_advertisements(&[(Ipv6Addr::LOCALHOST, adv)]);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].id, ID);
}

#[test]
fn wrong_type_or_xid_is_rejected() {
    let mut bad = fixture_advertise();
    bad[0] = 1; // Solicit
    assert!(parse_advertise(&bad, XID).is_err());
    let mut xid = fixture_advertise();
    xid[1] ^= 1;
    assert!(parse_advertise(&xid, XID).is_err());
}

#[test]
fn discover_stays_honest_without_ipv6_multicast_helper() {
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
    assert!(rows[0].evidence.contains("ff02::1:2"));
}
