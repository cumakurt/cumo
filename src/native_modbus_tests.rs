// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_transport_fixture::{bytes, finish, run as fixture};
use std::io::Write;
fn answer(socket: &mut std::net::TcpStream, first: u8, pdu: &[u8], wrong: bool) {
    let request = bytes(socket, 11);
    assert_eq!(&request[2..], &[0, 0, 0, 5, 1, 0x2b, 0x0e, 2, first]);
    let mut header = request[..2].to_vec();
    if wrong {
        header[0] ^= 1;
    }
    header.extend([0, 0]);
    header.extend(((pdu.len() + 1) as u16).to_be_bytes());
    header.push(1);
    socket.write_all(&header).unwrap();
    socket.write_all(pdu).unwrap();
}
#[test]
fn device_identity_pages_correlate_and_never_read_registers_or_other_units() {
    let rows = fixture("Modbus", |mut socket| {
        answer(
            &mut socket,
            0,
            &[
                0x2b, 0x0e, 2, 2, 255, 2, 2, 0, 3, b'A', b'c', b'm', 1, 2, b'P', b'1',
            ],
            false,
        );
        answer(
            &mut socket,
            2,
            &[0x2b, 0x0e, 2, 2, 0, 0, 1, 2, 3, b'1', b'.', b'0'],
            false,
        );
        finish(socket);
    });
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["Product code"], ["P1"]);
    assert_eq!(rows[0].details["Revision advertisement"], ["1.0"]);
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("Modbus")
    );
}
#[test]
fn device_identity_rejects_duplicate_backward_unknown_truncated_and_inconsistent_objects() {
    for pdu in [
        vec![0x2b, 0x0e, 2, 2, 0, 0, 2, 0, 1, b'A', 0, 1, b'B'],
        vec![0x2b, 0x0e, 2, 2, 255, 0, 1, 0, 1, b'A'],
        vec![0x2b, 0x0e, 2, 2, 0, 0, 1, 7, 1, b'A'],
        vec![0x2b, 0x0e, 2, 2, 0, 0, 1, 0, 5, b'A'],
        vec![0x2b, 0x0e, 2, 1, 0, 0, 1, 3, 1, b'A'],
    ] {
        assert!(page(&pdu, 0).is_err());
    }
    let rows = fixture("Modbus", |mut socket| {
        answer(
            &mut socket,
            0,
            &[
                0x2b, 0x0e, 2, 2, 0, 0, 3, 0, 1, b'A', 1, 1, b'B', 2, 1, b'C',
            ],
            true,
        );
        finish(socket);
    });
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].details.is_empty());
}
#[test]
fn device_identity_exceptions_and_missing_mandatory_objects_never_become_empty_device_inventory() {
    let rows = fixture("Modbus", |mut socket| {
        answer(&mut socket, 0, &[0xab, 1], false);
        finish(socket);
    });
    assert_eq!(rows[0].status, "not_assessed");
    assert_eq!(rows[0].details["Device identification exception"], ["1"]);
    let rows = fixture("Modbus", |mut socket| {
        answer(
            &mut socket,
            0,
            &[0x2b, 0x0e, 2, 2, 0, 0, 1, 0, 1, b'A'],
            false,
        );
        finish(socket);
    });
    assert_eq!(rows[0].status, "not_assessed");
    assert!(!rows[0].details.contains_key("Vendor name"));
}
