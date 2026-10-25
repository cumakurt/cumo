// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_transport_fixture::{bytes, finish, run as fixture};
use std::io::Write;
fn reply() -> Vec<u8> {
    let mut body = vec![0, 0, 0x14, 0x43];
    for (code, value) in [
        (0x1147u16, vec![0xc4, 0xc2, 0xf2]),
        (0x115a, vec![0xe2, 0xd8, 0xd3, 0xf1, 0xf1, 0xf0, 0xf5, 0xf0]),
        (0x116d, vec![0xc3, 0xe4, 0xd4, 0xd6]),
        (0x1199, b"PRIVATE".to_vec()),
    ] {
        body.extend(((value.len() + 4) as u16).to_be_bytes());
        body.extend(code.to_be_bytes());
        body.extend(value);
    }
    let size = body.len() as u16;
    body[..2].copy_from_slice(&size.to_be_bytes());
    let mut wire = (size + 6).to_be_bytes().to_vec();
    wire.extend([0xd0, 2, 0, 1]);
    wire.extend(body);
    wire
}
fn exchange(mut change: impl FnMut(&mut Vec<u8>) + Send + 'static) -> Vec<ResultRow> {
    fixture("DRDA", move |mut socket| {
        let header = bytes(&mut socket, 6);
        assert_eq!(header, [0, 22, 0xd0, 1, 0, 1]);
        let command = bytes(&mut socket, 16);
        assert_eq!(
            command,
            [
                0, 16, 0x10, 0x41, 0, 12, 0x14, 4, 0x14, 3, 0, 7, 0x24, 7, 0, 7
            ]
        );
        let mut reply = reply();
        change(&mut reply);
        socket.write_all(&reply).unwrap();
        finish(socket);
    })
}
#[test]
fn drda_excsat_decodes_cp037_attributes_without_authentication_or_database_access() {
    let rows = exchange(|_| {});
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["Server class advertisement"], ["DB2"]);
    assert_eq!(
        rows[0].details["Server release level advertisement"],
        ["SQL11050"]
    );
    assert_eq!(rows[0].details["Server name advertisement"], ["CUMO"]);
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("DRDA")
    );
}
#[test]
fn drda_rejects_wrong_correlation_chaining_lengths_and_duplicate_attributes() {
    for offset in [2, 3, 5, 7, 8] {
        let rows = exchange(move |reply| reply[offset] ^= 0xff);
        assert_eq!(rows[0].status, "not_assessed");
        assert!(rows[0].details.is_empty());
    }
    let wire = reply();
    let body = &wire[6..];
    for size in 0..body.len() {
        assert!(parse(&body[..size]).is_err());
    }
    let mut duplicate = body.to_vec();
    duplicate.extend([0, 5, 0x11, 0x47, 0xc4]);
    let length = duplicate.len() as u16;
    duplicate[..2].copy_from_slice(&length.to_be_bytes());
    assert!(parse(&duplicate).is_err());
    assert!(text(&[0]).is_err());
}
