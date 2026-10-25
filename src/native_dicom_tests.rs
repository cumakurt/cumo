// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_transport_fixture::{bytes, finish, run as fixture};
use std::io::Write;
fn response() -> Vec<u8> {
    let mut body = vec![0; 68];
    body[1] = 1;
    body.extend(item(0x10, APPLICATION));
    let mut context = vec![1, 0, 0, 0];
    context.extend(item(0x40, IMPLICIT_LE));
    body.extend(item(0x21, &context));
    let mut user = item(0x51, &16384u32.to_be_bytes());
    user.extend(item(0x52, b"2.25.123456789"));
    user.extend(item(0x55, b"EXAMPLE_01"));
    user.extend(item(0x99, b"PRIVATE"));
    body.extend(item(0x50, &user));
    body
}
fn receive_request(socket: &mut std::net::TcpStream) {
    let header = bytes(socket, 6);
    assert_eq!(&header[..2], &[1, 0]);
    let length = u32::from_be_bytes(header[2..].try_into().unwrap()) as usize;
    let body = bytes(socket, length);
    assert_eq!(&body[..4], &[0, 1, 0, 0]);
    assert_eq!(&body[4..20], b"ANY-SCP         ");
    assert_eq!(&body[20..36], b"CUMO            ");
    let fields = items(&body[68..]).unwrap();
    assert_eq!(
        fields.iter().map(|field| field.0).collect::<Vec<_>>(),
        [0x10, 0x20, 0x50]
    );
    assert_eq!(fields[0].1, b"1.2.840.10008.3.1.1.1");
    let context = fields[1].1;
    assert_eq!(&context[..4], &[1, 0, 0, 0]);
    let proposals = items(&context[4..]).unwrap();
    assert_eq!(
        proposals,
        [
            (0x30, b"1.2.840.10008.1.1".as_slice()),
            (0x40, b"1.2.840.10008.1.2".as_slice())
        ]
    );
}
#[test]
fn dicom_association_validates_metadata_and_releases_without_any_dimse_or_data_command() {
    let rows = fixture("DICOM", |mut socket| {
        receive_request(&mut socket);
        socket.write_all(&pdu(2, &response())).unwrap();
        assert_eq!(bytes(&mut socket, 10), [5, 0, 0, 0, 0, 4, 0, 0, 0, 0]);
        socket.write_all(&pdu(6, &[0; 4])).unwrap();
        finish(socket);
    });
    assert_eq!(rows[0].status, "observed");
    assert_eq!(
        rows[0].details["Implementation version advertisement"],
        ["EXAMPLE_01"]
    );
    assert_eq!(
        rows[0].details["Association cleanup"],
        ["A-RELEASE confirmed"]
    );
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("DICOM")
    );
}
#[test]
fn dicom_typed_rejection_does_not_assert_universal_ae_or_data_access_policy() {
    let rows = fixture("DICOM", |mut socket| {
        receive_request(&mut socket);
        socket.write_all(&pdu(3, &[0, 1, 1, 7])).unwrap();
        finish(socket);
    });
    assert_eq!(rows[0].status, "observed");
    assert!(rows[0].details["Association rejection advertisement"][0].contains("reason=7"));
    assert!(!rows[0].details.contains_key("Association outcome"));
    for bad in [
        vec![0, 1, 1, 4],
        vec![0, 1, 2, 7],
        vec![0, 0, 1, 7],
        vec![0, 1, 1],
    ] {
        assert!(rejection(&bad).is_err());
    }
}
#[test]
fn dicom_rejects_duplicate_or_uncorrelated_contexts_and_invalid_uids_but_ignores_reserved_values() {
    let good = response();
    for length in 0..68 {
        assert!(accepted(&good[..length]).is_err());
    }
    let mut reserved = good.clone();
    reserved[2] = 255;
    reserved[4..68].fill(255);
    assert!(accepted(&reserved).is_ok());
    let mut duplicate = good.clone();
    duplicate.extend(item(0x10, APPLICATION));
    assert!(accepted(&duplicate).is_err());
    let mut malformed = good.clone();
    malformed[68 + 2] = 255;
    assert!(accepted(&malformed).is_err());
    for bad in [
        b"1.2.03".as_slice(),
        b"3.2.1",
        b"1.40.1",
        b"1.2.3\0",
        b"1..3",
    ] {
        assert!(uid(bad).is_err());
    }
    let context_at = 68 + 4 + APPLICATION.len();
    let mut wrong = good;
    wrong[context_at + 4] = 3;
    assert!(accepted(&wrong).is_err());
}
