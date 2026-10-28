// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn peer() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), PORT)
}

fn discovered(mac: &str, name: &str, ip: &str, model: &str, version: &str) -> String {
    let mut body = format!("discovered;000;{mac};{name};{ip};x;{model};{version};04/23/2012;end");
    let len = body.len();
    body = format!("discovered;{len};{mac};{name};{ip};x;{model};{version};04/23/2012;end");
    // Digit-width of the length field can change once; stabilize.
    let len = body.len();
    format!("discovered;{len};{mac};{name};{ip};x;{model};{version};04/23/2012;end")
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
fn fixture_discovered_reply_is_parsed() {
    let body = discovered(
        "00:06:8E:00:00:01",
        "Gate-A",
        "192.0.2.10",
        "EH400",
        "2.3.1",
    );
    assert_eq!(body.len().to_string(), body.split(';').nth(1).unwrap());
    let ad = parse_reply(peer(), body.as_bytes()).unwrap();
    assert_eq!(ad.mac, "00:06:8E:00:00:01");
    assert_eq!(ad.name, "Gate-A");
    assert_eq!(ad.ip, "192.0.2.10");
    assert_eq!(ad.model, "EH400");
    assert_eq!(ad.version, "2.3.1");
}

#[test]
fn malformed_length_prefix_and_field_counts_are_rejected() {
    let peer = peer();
    assert!(parse_reply(peer, b"hello").is_none());
    assert!(parse_reply(peer, b"discovered;10;a;b").is_none());
    let bad_len = "discovered;10;00:06:8E:00:00:01;Gate;192.0.2.10;x;EH400;2.3.1;date;end";
    assert!(parse_reply(peer, bad_len.as_bytes()).is_none());
    let bad_ip = discovered("00:06:8E:00:00:01", "Gate-A", "not-an-ip", "EH400", "2.3.1");
    assert!(parse_reply(peer, bad_ip.as_bytes()).is_none());
}
