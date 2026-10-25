// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_transport_fixture::{bytes, finish, int, run as fixture};
use std::io::Write;
fn string(value: &str) -> Vec<u8> {
    let mut bytes = (value.len() as u32).to_be_bytes().to_vec();
    bytes.extend(value.as_bytes());
    bytes.resize((bytes.len() + 3) & !3, 0);
    bytes
}
fn packet(kind: u32, message: u32, sequence: u32, error: u32, body: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for field in [1, 0, kind, message, sequence, error] {
        bytes.extend(field.to_be_bytes());
    }
    bytes.extend(body);
    bytes
}
fn send(socket: &mut std::net::TcpStream, body: &[u8]) {
    let split = 13;
    socket.write_all(&(split as u32).to_be_bytes()).unwrap();
    socket.write_all(&body[..split]).unwrap();
    socket
        .write_all(&((body.len() - split) as u32 | 0x80000000).to_be_bytes())
        .unwrap();
    socket.write_all(&body[split..]).unwrap();
}
fn greeting(socket: &mut std::net::TcpStream, version: u32) {
    let mut body = 0u32.to_be_bytes().to_vec();
    body.extend(version.to_be_bytes());
    body.extend(string("PRIVATE_REASON"));
    send(socket, &packet(0, 0x502, 0, 0, &body));
}
fn expect(socket: &mut std::net::TcpStream, sequence: u32, message: u32) {
    let size = int(socket);
    assert_ne!(size & 0x80000000, 0);
    let request = bytes(socket, (size & 0x7fffffff) as usize);
    assert_eq!(&request[..4], &sequence.to_be_bytes());
    assert_eq!(&request[8..12], &0u32.to_be_bytes());
    assert_eq!(&request[12..16], &message.to_be_bytes());
    assert_eq!(&request[16..24], &[0; 8]);
    if message == 0x900 {
        assert_eq!(&request[24..], &4u32.to_be_bytes());
    } else {
        assert_eq!(request.len(), 24);
    }
}
#[test]
fn ndmp_metadata_requires_v4_open_and_only_host_server_commands_with_fragment_assembly() {
    let rows = fixture("NDMP", |mut socket| {
        greeting(&mut socket, 4);
        expect(&mut socket, 1, 0x900);
        send(&mut socket, &packet(1, 0x900, 1, 0, &0u32.to_be_bytes()));
        expect(&mut socket, 2, 0x100);
        let mut host = 0u32.to_be_bytes().to_vec();
        for value in ["node", "Linux", "6.x", "PRIVATE_HOST_ID"] {
            host.extend(string(value));
        }
        send(&mut socket, &packet(1, 0x100, 2, 0, &host));
        expect(&mut socket, 3, 0x108);
        let mut server = 0u32.to_be_bytes().to_vec();
        for value in ["Vendor", "Product", "1.2.3"] {
            server.extend(string(value));
        }
        for value in [2u32, 0, 2] {
            server.extend(value.to_be_bytes());
        }
        send(&mut socket, &packet(1, 0x108, 3, 0, &server));
        expect(&mut socket, 4, 0x105);
        send(&mut socket, &packet(1, 0x105, 4, 0, &filesystem_body(2)));
        finish(socket);
    });
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[1].status, "observed");
    assert!(rows[1].details["Supported capacity advertisements"][0].contains("1099511627776"));
    assert_eq!(rows[0].details["OS type advertisement"], ["Linux"]);
    assert_eq!(rows[0].details["Revision advertisement"], ["1.2.3"]);
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("NDMP")
    );
}
#[test]
fn ndmp_host_denial_keeps_separate_server_metadata_and_never_infers_empty_host_or_os() {
    let rows = fixture("NDMP", |mut socket| {
        greeting(&mut socket, 4);
        expect(&mut socket, 1, 0x900);
        send(&mut socket, &packet(1, 0x900, 1, 0, &0u32.to_be_bytes()));
        expect(&mut socket, 2, 0x100);
        send(&mut socket, &packet(1, 0x100, 2, 4, &[]));
        expect(&mut socket, 3, 0x108);
        let mut body = 0u32.to_be_bytes().to_vec();
        for value in ["V", "P", "R"] {
            body.extend(string(value));
        }
        body.extend(0u32.to_be_bytes());
        send(&mut socket, &packet(1, 0x108, 3, 0, &body));
        expect(&mut socket, 4, 0x105);
        let mut fs = 0u32.to_be_bytes().to_vec();
        fs.extend(0u32.to_be_bytes());
        send(&mut socket, &packet(1, 0x105, 4, 0, &fs));
        finish(socket);
    });
    assert_eq!(rows[0].status, "observed");
    assert!(!rows[0].details.contains_key("OS type advertisement"));
    assert!(rows[0].details["Metadata assessment"][0].contains("status 4"));
}
#[test]
fn ndmp_unsupported_version_wrong_reply_and_invalid_xdr_do_not_produce_identity() {
    let rows = fixture("NDMP", |mut socket| {
        greeting(&mut socket, 3);
        finish(socket);
    });
    assert_eq!(rows[0].status, "not_assessed");
    let rows = fixture("NDMP", |mut socket| {
        greeting(&mut socket, 4);
        expect(&mut socket, 1, 0x900);
        send(&mut socket, &packet(1, 0x900, 999, 0, &0u32.to_be_bytes()));
        finish(socket);
    });
    assert_eq!(rows[0].status, "not_assessed");
    let mut body = 0u32.to_be_bytes().to_vec();
    for value in ["a", "Linux", "6.x", "host"] {
        body.extend(string(value));
    }
    for size in 0..body.len() {
        assert!(metadata(0x100, &body[..size]).is_err());
    }
    let mut wrong = body.clone();
    wrong[9] = 1;
    assert!(metadata(0x100, &wrong).is_err());
}

fn filesystem_body(mask: u32) -> Vec<u8> {
    let mut body = Vec::new();
    for value in [0u32, 1, mask] {
        body.extend(value.to_be_bytes());
    }
    for value in ["ext4", "/public", "PRIVATE_PHYSICAL"] {
        body.extend(string(value));
    }
    for value in [1u64 << 40, 1024, 2048, 3000, 100] {
        body.extend(value.to_be_bytes());
    }
    body.extend(1u32.to_be_bytes());
    body.extend(string("PRIVATE_ENV"));
    body.extend(string("PRIVATE_VALUE"));
    body.extend(string("online"));
    body
}
#[test]
fn ndmp_filesystem_capacity_masks_privacy_and_complete_xdr_are_independent() {
    let body = filesystem_body(2 | 8);
    let row = filesystem_metadata(&body).unwrap();
    assert_eq!(row.status, "observed");
    let values: serde_json::Value =
        serde_json::from_str(&row.details["Supported capacity advertisements"][0]).unwrap();
    assert_eq!(values["total-bytes"], 1u64 << 40);
    assert!(values.get("used-bytes").is_none() && values.get("total-inodes").is_none());
    assert_eq!(values["available-bytes"], 2048);
    assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
    assert!(crate::protocol_checks::validate(&[row]));
    for length in 0..body.len() {
        assert!(filesystem_metadata(&body[..length]).is_err());
    }
    let mut trailing = body;
    trailing.push(0);
    assert!(filesystem_metadata(&trailing).is_err());
    let denied = filesystem_metadata(&4u32.to_be_bytes()).unwrap();
    assert_eq!(denied.status, "not_assessed");
    assert_eq!(denied.details["Filesystem command error code"], ["4"]);
    let mut excessive = 0u32.to_be_bytes().to_vec();
    excessive.extend(65u32.to_be_bytes());
    assert!(filesystem_metadata(&excessive).is_err());
}
#[test]
fn ndmp_filesystem_denial_or_transport_failure_preserves_host_metadata() {
    for wrong_id in [false, true] {
        let rows = fixture("NDMP", move |mut socket| {
            greeting(&mut socket, 4);
            expect(&mut socket, 1, 0x900);
            send(&mut socket, &packet(1, 0x900, 1, 0, &0u32.to_be_bytes()));
            expect(&mut socket, 2, 0x100);
            let mut host = 0u32.to_be_bytes().to_vec();
            for value in ["node", "ExampleOS", "1", "PRIVATE"] {
                host.extend(string(value));
            }
            send(&mut socket, &packet(1, 0x100, 2, 0, &host));
            expect(&mut socket, 3, 0x108);
            send(&mut socket, &packet(1, 0x108, 3, 4, &[]));
            expect(&mut socket, 4, 0x105);
            send(
                &mut socket,
                &packet(
                    1,
                    0x105,
                    if wrong_id { 999 } else { 4 },
                    0,
                    &4u32.to_be_bytes(),
                ),
            );
            finish(socket);
        });
        assert_eq!(rows[0].status, "observed");
        assert_eq!(rows[1].id, "native-ndmp-filesystems");
        assert_eq!(rows[1].status, "not_assessed");
    }
}

#[test]
fn ndmp_broken_metadata_session_prevents_filesystem_request_without_losing_host_result() {
    let rows = fixture("NDMP", |mut socket| {
        greeting(&mut socket, 4);
        expect(&mut socket, 1, 0x900);
        send(&mut socket, &packet(1, 0x900, 1, 0, &0u32.to_be_bytes()));
        expect(&mut socket, 2, 0x100);
        let mut host = 0u32.to_be_bytes().to_vec();
        for value in ["node", "ExampleOS", "1", "PRIVATE"] {
            host.extend(string(value));
        }
        send(&mut socket, &packet(1, 0x100, 2, 0, &host));
        expect(&mut socket, 3, 0x108);
        send(&mut socket, &packet(1, 0x108, 999, 0, &[]));
        finish(socket);
    });
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[1].status, "not_assessed");
    assert_eq!(rows[0].details["Host name advertisement"], ["node"]);
}
#[test]
fn ndmp_display_limits_and_fully_unsupported_capacities_never_fabricate_zeroes() {
    let record = filesystem_body(31 | 0x80000000);
    let mut body = 0u32.to_be_bytes().to_vec();
    body.extend(64u32.to_be_bytes());
    for _ in 0..64 {
        body.extend(&record[8..]);
    }
    let row = filesystem_metadata(&body).unwrap();
    assert_eq!(row.details["Supported capacity advertisements"].len(), 16);
    assert!(row.details["Scope and limits"][0].starts_with("64 returned"));
    let capacity: serde_json::Value =
        serde_json::from_str(&row.details["Supported capacity advertisements"][0]).unwrap();
    assert_eq!(capacity.as_object().unwrap().len(), 1);
    assert!(crate::protocol_checks::validate(&[row]));
}
