// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn peer() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 80)), PORT)
}

fn offer(xid: u32, wpad: &str) -> Vec<u8> {
    let mut packet = vec![0u8; 240];
    packet[0] = 2;
    packet[1] = 1;
    packet[2] = 6;
    packet[4..8].copy_from_slice(&xid.to_be_bytes());
    packet[236..240].copy_from_slice(&MAGIC);
    packet.extend([OPT_MESSAGE_TYPE, 1, DHCPOFFER]);
    packet.extend([OPT_WPAD, wpad.len() as u8]);
    packet.extend(wpad.as_bytes());
    packet.push(OPT_END);
    packet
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
fn probe_requests_option_252() {
    let packet = probe(1);
    assert_eq!(packet[0], 1);
    assert!(
        packet
            .windows(3)
            .any(|w| w == [OPT_PARAM_LIST, 1, OPT_WPAD])
    );
}

#[test]
fn fixture_option_252_is_parsed_without_fetch() {
    let xid = 0x11;
    let reply = offer(xid, "http://wpad.example.invalid/wpad.dat");
    let ad = parse_reply(xid, peer(), &reply).unwrap();
    assert_eq!(ad.wpad_url, "http://wpad.example.invalid/wpad.dat");
}

#[test]
fn wrong_xid_or_missing_option_is_rejected() {
    let reply = offer(1, "http://wpad.example.invalid/wpad.dat");
    assert!(parse_reply(2, peer(), &reply).is_none());
    let mut no_wpad = offer(1, "http://x/");
    // strip option 252 by rebuilding without it
    no_wpad.truncate(240);
    no_wpad.extend([OPT_MESSAGE_TYPE, 1, DHCPOFFER, OPT_END]);
    assert!(parse_reply(1, peer(), &no_wpad).is_none());
}
