// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn fixture_response(name: &str, vendor: &str) -> Vec<u8> {
    let mut blocks = Vec::new();
    let vendor_bytes = vendor.as_bytes();
    blocks.push(2u8);
    blocks.push(1u8);
    blocks.extend((vendor_bytes.len() as u16).to_be_bytes());
    blocks.extend(vendor_bytes);
    if vendor_bytes.len() % 2 == 1 {
        blocks.push(0);
    }
    let name_bytes = name.as_bytes();
    blocks.push(2u8);
    blocks.push(2u8);
    blocks.extend((name_bytes.len() as u16).to_be_bytes());
    blocks.extend(name_bytes);
    if name_bytes.len() % 2 == 1 {
        blocks.push(0);
    }

    let mut bytes = Vec::new();
    bytes.extend(FRAME_ID_IDENTIFY_RES);
    bytes.push(0x05);
    bytes.push(0x01);
    bytes.extend(XID);
    bytes.extend([0x00, 0x00]);
    bytes.extend((blocks.len() as u16).to_be_bytes());
    bytes.extend(blocks);
    bytes
}

#[test]
fn fixture_identify_response_parses_to_observed() {
    let bytes = fixture_response("pn-device-fixture", "FixtureVendor");
    let adv = parse_identify_response(&bytes).expect("valid PROFINET fixture");
    assert_eq!(adv.name_of_station.as_deref(), Some("pn-device-fixture"));
    assert_eq!(adv.device_vendor.as_deref(), Some("FixtureVendor"));
    let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 40)), PORT);
    let rows = rows_from_peers(&[(from, adv)]);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].id, ID);
    assert!(rows[0].evidence.contains("239.255.255.250:34964"));
}

#[test]
fn mismatched_xid_or_frame_is_rejected() {
    let mut bad = fixture_response("n", "v");
    bad[0] = 0xFE;
    bad[1] = 0xFE;
    assert!(parse_identify_response(&bad).is_err());
    let mut xid = fixture_response("n", "v");
    xid[4] ^= 1;
    assert!(parse_identify_response(&xid).is_err());
    assert!(parse_identify_response(&[]).is_err());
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
