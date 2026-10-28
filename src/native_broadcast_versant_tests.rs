// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn peer() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 70)), PORT)
}

fn service_reply(xid: u16, url: &str) -> Vec<u8> {
    let lang = "en";
    // Build body after fixed header fields dynamically then patch length.
    let mut body = Vec::new();
    body.push(2);
    body.push(2);
    body.extend([0, 0, 0]); // length placeholder
    body.extend(0u16.to_be_bytes());
    body.extend([0, 0, 0]); // next ext
    body.extend(xid.to_be_bytes());
    body.extend((lang.len() as u16).to_be_bytes());
    body.extend(lang.as_bytes());
    body.extend(0u16.to_be_bytes()); // error
    body.extend(1u16.to_be_bytes()); // url count
    body.push(0); // reserved
    body.extend(120u16.to_be_bytes()); // lifetime
    body.extend((url.len() as u16).to_be_bytes());
    body.extend(url.as_bytes());
    body.push(0); // auth count
    let len = body.len() as u32;
    body[2] = ((len >> 16) & 0xff) as u8;
    body[3] = ((len >> 8) & 0xff) as u8;
    body[4] = (len & 0xff) as u8;
    body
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
fn probe_is_slp_service_request() {
    let packet = probe(1);
    assert_eq!(packet[0], 2);
    assert_eq!(packet[1], 1);
    assert!(String::from_utf8_lossy(&packet).contains(SERVICE_TYPE));
}

#[test]
fn fixture_service_reply_url_is_parsed() {
    let url = "service:odbms.versant:vod://192.0.2.70:5019";
    let reply = service_reply(0x5653, url);
    let ad = parse_reply(0x5653, peer(), &reply).unwrap();
    assert_eq!(ad.url, "192.0.2.70:5019");
}

#[test]
fn xid_mismatch_or_wrong_function_is_rejected() {
    let reply = service_reply(1, "service:odbms.versant:vod://192.0.2.70:5019");
    assert!(parse_reply(2, peer(), &reply).is_none());
    let mut bad = reply;
    bad[1] = 1;
    assert!(parse_reply(1, peer(), &bad).is_none());
}
