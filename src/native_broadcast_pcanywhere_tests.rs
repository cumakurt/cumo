// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn peer() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 30)), PORT)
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
fn fixture_nr_reply_extracts_hostname() {
    let mut bytes = b"NRWIN2K3SRV-1".to_vec();
    bytes.extend(b"___AHM_3___\0");
    let ad = parse_reply(peer(), &bytes).unwrap();
    assert_eq!(ad.name, "WIN2K3SRV-1");
    assert_eq!(ad.peer, "192.0.2.30");
}

#[test]
fn non_nr_or_truncated_replies_are_rejected() {
    assert!(parse_reply(peer(), b"NQ").is_none());
    assert!(parse_reply(peer(), b"NRHOST").is_none());
    assert!(parse_reply(peer(), b"XXHOSTAHM_3___\0").is_none());
}
