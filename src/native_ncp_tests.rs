// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_transport_fixture::{bytes, finish, run as fixture};
use std::{io::Write, net::TcpStream};
fn query(socket: &mut TcpStream, kind: u16, sequence: u8, connection: u16) -> Vec<u8> {
    let head = bytes(socket, 16);
    let length = u32::from_be_bytes(head[4..8].try_into().unwrap()) as usize;
    assert_eq!(&head[..4], &0x446d6454u32.to_be_bytes());
    assert_eq!(head[8..12], 1u32.to_be_bytes());
    let core = bytes(socket, length - 16);
    assert_eq!(
        core[..6],
        [
            kind.to_be_bytes()[0],
            kind.to_be_bytes()[1],
            sequence,
            connection as u8,
            1,
            (connection >> 8) as u8
        ]
    );
    core[6..].to_vec()
}
fn reply(socket: &mut TcpStream, sequence: u8, connection: u16, body: &[u8]) {
    let mut packet = 0x744e6350u32.to_be_bytes().to_vec();
    packet.extend(((16 + body.len()) as u32).to_be_bytes());
    packet.extend([
        0x33,
        0x33,
        sequence,
        connection as u8,
        if sequence == 0 { 0 } else { 1 },
        (connection >> 8) as u8,
        0,
        0,
    ]);
    packet.extend(body);
    socket.write_all(&packet).unwrap();
}
fn info() -> Vec<u8> {
    let mut body = vec![0; 78];
    body[..7].copy_from_slice(b"SERVER1");
    body[48] = 5;
    body[49] = 70;
    body[56] = 7;
    body[70..72].copy_from_slice(&6u16.to_be_bytes());
    body[72..74].copy_from_slice(&50u16.to_be_bytes());
    body[74..76].copy_from_slice(&7u16.to_be_bytes());
    body[76] = 4;
    body[77] = 1;
    body
}
#[test]
fn one_server_information_query_and_destroy_preserve_full_sixteen_bit_slot_number() {
    let rows = fixture("NCP", |mut socket| {
        assert!(query(&mut socket, 0x1111, 0, u16::MAX) == [0]);
        reply(&mut socket, 0, 0x1234, &[]);
        assert_eq!(query(&mut socket, 0x2222, 1, 0x1234), [23, 0, 1, 17]);
        reply(&mut socket, 1, 0x1234, &info());
        assert!(query(&mut socket, 0x5555, 2, 0x1234) == [0]);
        reply(&mut socket, 2, 0x1234, &[]);
        finish(socket);
    });
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["Server name advertisement"], ["SERVER1"]);
    assert_eq!(
        rows[0].details["Product version advertisement"],
        ["6.50 revision 7"]
    );
    assert!(rows[0].details["Cleanup assessment"][0].contains("acknowledged"));
    assert!(!serde_json::to_string(&rows).unwrap().contains("4660"));
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("NCP")
    );
}
#[test]
fn server_info_rejects_invalid_names_truncation_and_booleans_but_discards_c_string_tail() {
    let good = info();
    assert!(identity(&good).is_ok());
    let mut unspecified_tail = good.clone();
    unspecified_tail[8..48].fill(255);
    assert_eq!(
        identity(&unspecified_tail).unwrap()["Server name advertisement"],
        ["SERVER1"]
    );
    for end in 0..78 {
        assert!(identity(&good[..end]).is_err());
    }
    for (at, value) in [(0, 0), (2, 1), (77, 2)] {
        let mut wrong = good.clone();
        wrong[at] = value;
        assert!(identity(&wrong).is_err());
    }
}
#[test]
fn mismatched_sequence_or_reserved_slot_does_not_trigger_metadata_or_destroy() {
    for (sequence, connection) in [(1, 0x1234), (0, u16::MAX)] {
        let rows = fixture("NCP", move |mut socket| {
            query(&mut socket, 0x1111, 0, u16::MAX);
            reply(&mut socket, sequence, connection, &[]);
            finish(socket);
        });
        assert_eq!(rows[0].status, "not_assessed");
        assert_eq!(crate::native_inventory::confirmed_protocol(&rows), None);
    }
}
