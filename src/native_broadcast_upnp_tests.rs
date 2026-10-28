// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn peer() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 60)), PORT)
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
fn probe_is_multicast_msearch() {
    let text = String::from_utf8(probe()).unwrap();
    assert!(text.contains("M-SEARCH * HTTP/1.1"));
    assert!(text.contains("239.255.255.250:1900"));
    assert!(text.contains("ssdp:discover"));
    assert!(text.ends_with("\r\n\r\n"));
}

#[test]
fn fixture_ssdp_200_discards_location_body() {
    let reply = b"HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nUSN: uuid:fixture-1\r\nSERVER: Linux/1 UPnP/1.1 Fixture/1\r\nLOCATION: http://192.0.2.60/PRIVATE/device.xml\r\n\r\n";
    let ad = parse_reply(peer(), reply).unwrap();
    assert_eq!(ad.st, "upnp:rootdevice");
    assert_eq!(ad.usn, "uuid:fixture-1");
    assert!(ad.location_present);
    assert!(!format!("{ad:?}").contains("PRIVATE"));
}

#[test]
fn non_200_or_incomplete_replies_are_rejected() {
    assert!(parse_reply(peer(), b"HTTP/1.1 200 OK\r\nST: x\r\n").is_none());
    assert!(parse_reply(peer(), b"HTTP/1.1 500 ERR\r\nST: upnp:rootdevice\r\n\r\n").is_none());
}
