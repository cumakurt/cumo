// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn peer() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)), PORT)
}

fn fixture_payload() -> Vec<u8> {
    let mut bytes = vec![0u8; 12];
    bytes.extend([192, 0, 2, 1]); // ip
    bytes.extend([255, 255, 255, 0]); // mask
    bytes.extend([0x00, 0x06, 0xB1, 0x00, 0x11, 0x22]); // serial
    bytes.extend([14, 1]); // rom 14.1
    bytes.extend([3, 9]); // firmware 3.9
    bytes
}

#[test]
fn discover_without_peers_is_unassessed() {
    let mut active = || true;
    let mut scope = crate::native_broadcast_scope::Scope {
        interface: "lo",
        window: std::time::Duration::from_millis(10),
        active: &mut active,
    };
    let rows = super::discover(&mut scope);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "not_assessed");
}

#[test]
fn fixture_setuptool_payload_is_parsed() {
    let ad = parse_reply(peer(), &fixture_payload()).unwrap();
    assert_eq!(ad.advertised_ip, "192.0.2.1");
    assert_eq!(ad.netmask, "255.255.255.0");
    assert_eq!(ad.serial_hex, "0006B1001122");
    assert_eq!(ad.rom, "14.1");
    assert_eq!(ad.firmware, "3.9");
}

#[test]
fn short_or_unspecified_payloads_are_rejected() {
    assert!(parse_reply(peer(), &[0u8; 20]).is_none());
    let mut bad = fixture_payload();
    bad[12..16].copy_from_slice(&[0, 0, 0, 0]);
    assert!(parse_reply(peer(), &bad).is_none());
}
