// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

fn connect_ok_bytes() -> Vec<u8> {
    // Minimal synthetic Connect response satisfying parse_connect_response.
    // Body bytes 0..11 are skipped; parser begins at index 12.
    let mut data = vec![0u8; 12];
    data.extend(0u16.to_be_bytes()); // skip length 0
    data.extend(108u16.to_be_bytes());
    data.extend(vec![0u8; 12]);
    for value in ["11.50", "serial", "on_demo"] {
        data.extend(s2(value));
    }
    data.extend(vec![0u8; 14]);
    data.extend(0u16.to_be_bytes()); // skip
    data.extend(0u16.to_be_bytes()); // skip
    data.extend(vec![0u8; 24]);
    data.extend(102u16.to_be_bytes());
    data.extend(vec![0u8; 6]);
    data.extend(0i16.to_be_bytes()); // svc
    data.extend(0i16.to_be_bytes()); // os
    let mut packet = ((data.len() + 2) as u16).to_be_bytes().to_vec();
    packet.extend(data);
    packet
}

#[test]
fn connect_request_embeds_username_without_password_logging_shape() {
    let packet = connect_request("informix", "secret", "nmap_probe").unwrap();
    assert!(
        packet
            .windows(b"informix\0".len())
            .any(|w| w == b"informix\0")
    );
    assert!(
        packet
            .windows(b"nmap_probe\0".len())
            .any(|w| w == b"nmap_probe\0")
    );
}

#[test]
fn parse_connect_ok() {
    let (svc, os, applid) = parse_connect_response(&connect_ok_bytes()).unwrap();
    assert_eq!(svc, 0);
    assert_eq!(os, 0);
    assert_eq!(applid, "on_demo");
}

#[test]
fn parse_connect_deny_svc_error() {
    let mut packet = connect_ok_bytes();
    let len = packet.len();
    packet[len - 4..len - 2].copy_from_slice(&(-951i16).to_be_bytes());
    let (svc, os, _) = parse_connect_response(&packet).unwrap();
    assert_eq!(svc, -951);
    assert_eq!(os, 0);
}

#[test]
fn validate_select_rejects_writers() {
    assert!(validate_select("DELETE FROM systables").is_err());
    assert!(validate_select("SELECT 1; DROP TABLE x").is_err());
    assert!(validate_select("SELECT FIRST 1 tabname FROM systables").is_ok());
}
