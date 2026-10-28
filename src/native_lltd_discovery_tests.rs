// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

fn hello_fixture() -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]); // dst
    frame.extend([0x18, 0xf4, 0x6a, 0x4f, 0xde, 0xa2]); // src
    frame.extend(ETHERTYPE.to_be_bytes());
    frame.extend([1, 1, 0, 1]); // demux: Hello function
    frame.extend([0xff; 6]); // base dst
    frame.extend([0x18, 0xf4, 0x6a, 0x4f, 0xde, 0xa2]); // base src
    frame.extend([0x00, 0x02]); // seq
    frame.extend([0x00, 0x03]); // generation
    frame.extend([0u8; 12]); // mapper addresses
    // TLV IPv4
    frame.push(0x07);
    frame.push(4);
    frame.extend([192, 0, 2, 64]);
    // TLV hostname UTF-16LE "acer-PC"
    let host: Vec<u8> = "acer-PC"
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    frame.push(0x0f);
    frame.push(host.len() as u8);
    frame.extend(host);
    frame.push(0x00); // end
    frame.push(0x00);
    frame
}

#[test]
fn discover_reports_honest_not_assessed_for_ethernet_scope() {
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
    assert!(rows[0].evidence.contains("0x88D9") || rows[0].evidence.contains("88D9"));
}

#[test]
fn fixture_hello_frame_parses_ipv4_and_hostname() {
    let ad = parse_hello_frame(&hello_fixture()).unwrap();
    assert_eq!(ad.mac_src, "18:f4:6a:4f:de:a2");
    assert_eq!(ad.ipv4.as_deref(), Some("192.0.2.64"));
    assert_eq!(ad.hostname.as_deref(), Some("acer-PC"));
}

#[test]
fn wrong_ethertype_or_short_frame_is_rejected() {
    let mut frame = hello_fixture();
    frame[12] = 0x08;
    frame[13] = 0x00;
    assert!(parse_hello_frame(&frame).is_none());
    assert!(parse_hello_frame(&frame[..20]).is_none());
}

#[test]
fn discover_request_fixture_has_lltd_ethertype() {
    let frame = discover_request_frame([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    assert_eq!(u16::from_be_bytes([frame[12], frame[13]]), ETHERTYPE);
    assert_eq!(&frame[14..18], &[1, 1, 0, 0]);
}
