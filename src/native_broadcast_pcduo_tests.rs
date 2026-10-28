// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn peer() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 40)), HOST_PORT)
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
fn fixture_hostname_after_nine_byte_prefix() {
    let mut bytes = vec![0u8; 9];
    bytes.extend(b"WIN2K3SRV-1\0");
    let ad = parse_reply("host", peer(), &bytes).unwrap();
    assert_eq!(ad.name, "WIN2K3SRV-1");
    assert_eq!(ad.role, "host");
}

#[test]
fn short_or_non_alnum_names_are_rejected() {
    assert!(parse_reply("host", peer(), &[0u8; 9]).is_none());
    let mut bytes = vec![0u8; 9];
    bytes.extend(b"bad name\0");
    assert!(parse_reply("gateway", peer(), &bytes).is_none());
}
