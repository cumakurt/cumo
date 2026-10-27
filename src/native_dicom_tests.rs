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

#[test]
fn inventory_negotiates_all_132_sop_syntax_pairs_without_dimse() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut combinations = std::collections::BTreeSet::new();
        for expected in [
            "1.2.840.10008.1.2",
            "1.2.840.10008.1.2.1",
            "1.2.840.10008.1.2.2",
            "1.2.840.10008.1.2.4.50",
            "1.2.840.10008.1.2.4.70",
            "1.2.840.10008.1.2.5",
        ] {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let header = bytes(&mut socket, 6);
            assert_eq!(&header[..2], &[1, 0]);
            let length = u32::from_be_bytes(header[2..].try_into().unwrap()) as usize;
            let request = bytes(&mut socket, length);
            let fields = items(&request[68..]).unwrap();
            let mut reply = request[..68].to_vec();
            reply.extend(item(0x10, b"1.2.840.10008.3.1.1.1"));
            let mut ids = std::collections::BTreeSet::new();
            for (_, context) in fields.iter().filter(|(kind, _)| *kind == 0x20) {
                assert!(context[0] % 2 == 1 && ids.insert(context[0]));
                let proposals = items(&context[4..]).unwrap();
                assert_eq!(proposals.len(), 2);
                assert_eq!(proposals[0].0, 0x30);
                assert_eq!(proposals[1], (0x40, expected.as_bytes()));
                let sop = std::str::from_utf8(proposals[0].1).unwrap();
                assert!(combinations.insert((sop.to_owned(), expected.to_owned())));
                let mut accepted = vec![context[0], 0, 0, 0];
                accepted.extend(item(0x40, expected.as_bytes()));
                reply.extend(item(0x21, &accepted));
            }
            assert_eq!(ids.len(), 22);
            let mut user = item(0x51, &16384u32.to_be_bytes());
            user.extend(item(0x52, b"2.25.123456789"));
            reply.extend(item(0x50, &user));
            socket.write_all(&pdu(2, &reply)).unwrap();
            assert_eq!(bytes(&mut socket, 10), [5, 0, 0, 0, 0, 4, 0, 0, 0, 0]);
            socket.write_all(&[6, 0, 0, 0, 0, 4, 0, 0, 0, 0]).unwrap();
            finish(socket);
        }
        assert_eq!(combinations.len(), 132);
    });
    let row = inventory(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(3),
        &mut || true,
    )
    .unwrap();
    server.join().unwrap();
    assert_eq!(row.status, "observed");
    assert_eq!(
        row.details
            .keys()
            .filter(|name| name.starts_with("Transfer syntax "))
            .count(),
        6
    );
    for (_, outcomes) in row
        .details
        .iter()
        .filter(|(name, _)| name.starts_with("Transfer syntax "))
    {
        assert_eq!(outcomes.len(), 22);
    }
}
#[test]
fn inventory_rejects_duplicate_missing_and_unoffered_selected_contexts() {
    fn accepted_inventory() -> Vec<u8> {
        let mut body = response();
        // Replace the original singleton context with the full inventory.
        let fields = items(&body[68..])
            .unwrap()
            .into_iter()
            .filter(|(kind, _)| *kind != 0x21)
            .map(|(kind, value)| item(kind, value))
            .collect::<Vec<_>>();
        body.truncate(68);
        for field in fields {
            body.extend(field);
        }
        for id in (1..44).step_by(2) {
            let mut context = vec![id, 0, 0, 0];
            context.extend(item(0x40, b"1.2.840.10008.1.2.1"));
            body.extend(item(0x21, &context));
        }
        body
    }
    let valid = accepted_inventory();
    assert!(inventory_accept(&valid, "1.2.840.10008.1.2.1").is_ok());
    assert!(inventory_accept(&valid, "1.2.840.10008.1.2").is_err());
    let mut duplicate = valid.clone();
    let mut context = vec![1, 0, 0, 0];
    context.extend(item(0x40, b"1.2.840.10008.1.2.1"));
    duplicate.extend(item(0x21, &context));
    assert!(inventory_accept(&duplicate, "1.2.840.10008.1.2.1").is_err());
    assert!(
        inventory_accept(
            &valid[..valid.len() - item(0x21, &context).len()],
            "1.2.840.10008.1.2.1"
        )
        .is_err()
    );
}
