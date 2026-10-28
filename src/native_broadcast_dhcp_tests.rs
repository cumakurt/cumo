// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn fixture_offer() -> Vec<u8> {
    let domain = b"example.test";
    let mut bytes = vec![0u8; 240];
    bytes[0] = 2;
    bytes[1] = 1;
    bytes[2] = 6;
    bytes[4..8].copy_from_slice(&XID);
    bytes[16..20].copy_from_slice(&[192, 0, 2, 50]);
    bytes[28..34].copy_from_slice(&CHADDR);
    bytes[236..240].copy_from_slice(&MAGIC_COOKIE);
    bytes.extend([53, 1, 2]); // DHCPOFFER
    bytes.extend([54, 4, 192, 0, 2, 1]); // server id
    bytes.extend([1, 4, 255, 255, 255, 0]); // mask
    bytes.extend([15, domain.len() as u8]);
    bytes.extend(domain);
    bytes.push(255);
    bytes
}

#[test]
fn fixture_offer_parses_to_observed() {
    let offer = parse_offer(&fixture_offer()).expect("valid DHCP fixture");
    assert_eq!(offer.offered, Ipv4Addr::new(192, 0, 2, 50));
    assert_eq!(offer.server, Some(Ipv4Addr::new(192, 0, 2, 1)));
    assert_eq!(offer.domain.as_deref(), Some("example.test"));
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), PORT);
    let rows = rows_from_peers(&[(peer, offer)]);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].id, ID);
    assert!(rows[0].evidence.contains("no DHCPREQUEST"));
}

#[test]
fn mismatched_xid_or_type_is_rejected() {
    let mut bad = fixture_offer();
    bad[4] ^= 1;
    assert!(parse_offer(&bad).is_err());
    let mut nak = fixture_offer();
    // Option 53 (message type) starts immediately after the magic cookie.
    assert_eq!(nak[FIXED_SIZE], 53);
    nak[FIXED_SIZE + 2] = 6; // DHCPNAK
    assert!(parse_offer(&nak).is_err());
}

#[test]
fn discover_without_peers_is_unassessed() {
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
}
