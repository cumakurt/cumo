// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_transport_fixture::{bytes, finish, run as fixture};
use std::io::Write;
fn append(bytes: &mut Vec<u8>, offset: usize, value: &[u8]) {
    let cursor = bytes.len() as u16;
    bytes[offset..offset + 2].copy_from_slice(&cursor.to_be_bytes());
    bytes.extend_from_slice(value);
}
fn response() -> Vec<u8> {
    let mut bytes = vec![0; 26];
    bytes[8..10].copy_from_slice(&0x0330u16.to_be_bytes());
    bytes[10] = 7;
    bytes[11..18].copy_from_slice(b"Example");
    append(&mut bytes, 0, b"\x0bExampleType");
    append(&mut bytes, 2, b"\x02\x06AFP3.1\x06AFP3.2");
    append(&mut bytes, 4, b"\x02\x04DHX2\x09DHCAST128");
    append(&mut bytes, 18, b"PRIVATE_SIGNATUR");
    append(
        &mut bytes,
        20,
        b"\x02\x06\x01\xc0\x00\x02\x01\x0e\x04node.invalid",
    );
    append(&mut bytes, 22, b"\x01\x06LDAPv3");
    let mut utf8 = ("Exemplé".len() as u16).to_be_bytes().to_vec();
    utf8.extend("Exemplé".as_bytes());
    append(&mut bytes, 24, &utf8);
    bytes
}
#[test]
fn afp_status_is_correlated_and_never_opens_a_session_or_uses_returned_endpoints() {
    let rows = fixture("AFP", |mut socket| {
        let request = bytes(&mut socket, 18);
        assert_eq!(&request[..2], &[0, 3]);
        assert_eq!(&request[4..], &[0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 15, 0]);
        let body = response();
        let mut header = request[..16].to_vec();
        header[0] = 1;
        header[8..12].copy_from_slice(&(body.len() as u32).to_be_bytes());
        socket.write_all(&header).unwrap();
        for chunk in body.chunks(9) {
            socket.write_all(chunk).unwrap();
        }
        finish(socket);
    });
    assert_eq!(rows[0].status, "observed");
    assert_eq!(
        rows[0].details["AFP version advertisements"],
        ["AFP3.1", "AFP3.2"]
    );
    assert_eq!(
        rows[0].details["User authentication module advertisements"],
        ["DHX2", "DHCAST128"]
    );
    assert_eq!(
        rows[0].details["UTF-8 server name advertisement"],
        ["Exemplé"]
    );
    assert_eq!(
        rows[0].details["Network endpoint advertisements"],
        ["192.0.2.1", "DNS name: node.invalid"]
    );
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("AFP")
    );
}
#[test]
fn afp_offsets_lists_and_encodings_are_bounded_and_nonoverlapping() {
    let good = response();
    assert!(parse(&good).is_ok());
    assert_eq!(macroman(&[0x8e]).unwrap(), "é");
    for length in 0..26 {
        assert!(parse(&good[..length]).is_err());
    }
    let mut overlap = good.clone();
    overlap[..2].copy_from_slice(&10u16.to_be_bytes());
    assert!(parse(&overlap).is_err());
    let mut too_many = good.clone();
    let versions = word(&good, 2).unwrap();
    too_many[versions] = 33;
    assert!(parse(&too_many).is_err());
    let mut invalid_utf8 = good.clone();
    let utf8 = word(&good, 24).unwrap();
    invalid_utf8[utf8 + 2] = 255;
    assert!(parse(&invalid_utf8).is_err());
    let mut invalid_address = good;
    let network = word(&invalid_address, 20).unwrap();
    invalid_address[network + 1] = 5;
    assert!(parse(&invalid_address).is_err());
}

#[test]
fn afp_wrong_request_id_and_numeric_dsi_denial_never_produce_server_inventory() {
    for wrong_id in [false, true] {
        let rows = fixture("AFP", move |mut socket| {
            let request = bytes(&mut socket, 18);
            let mut response = request[..16].to_vec();
            response[0] = 1;
            response[4..8].copy_from_slice(&(-5000i32).to_be_bytes());
            response[8..12].fill(0);
            if wrong_id {
                response[3] ^= 1;
            }
            socket.write_all(&response).unwrap();
            finish(socket);
        });
        assert_eq!(rows[0].status, "not_assessed");
        assert!(!rows[0].details.contains_key("AFP version advertisements"));
        if !wrong_id {
            assert_eq!(rows[0].details["DSI status error code"], ["-5000"]);
        }
    }
}
