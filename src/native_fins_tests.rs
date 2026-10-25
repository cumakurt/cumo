// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_transport_fixture::{bytes, finish, run as fixture};
use std::io::Write;
fn wire(command: u32, error: u32, body: &[u8]) -> Vec<u8> {
    let mut bytes = packet(command, body);
    bytes[12..16].copy_from_slice(&error.to_be_bytes());
    bytes
}
fn metadata(sequence: u8) -> Frame {
    let mut body = vec![0xc0, 0, 2, 0, 17, 0, 0, 34, 0, sequence, 5, 1, 0, 0];
    let start = body.len();
    body.resize(start + 92, 0);
    body[14..27].copy_from_slice(b"Example CPU 1");
    body[34..37].copy_from_slice(b"1.2");
    body[54..61].copy_from_slice(b"PRIVATE");
    body[94..106].copy_from_slice(&[0, 32, 16, 0, 64, 1, 2, 0, 128, 3, 0, 64]);
    Frame {
        command: 2,
        error: 0,
        body,
    }
}
#[test]
fn fins_tcp_uses_assigned_nodes_and_only_the_selected_readonly_cpu_metadata_command() {
    let rows = fixture("FINS/TCP", |mut socket| {
        assert_eq!(
            bytes(&mut socket, 20),
            b"FINS\0\0\0\x0c\0\0\0\0\0\0\0\0\0\0\0\0"
        );
        socket
            .write_all(&wire(1, 0, &[0, 0, 0, 17, 0, 0, 0, 34]))
            .unwrap();
        let request = bytes(&mut socket, 29);
        assert_eq!(&request[..16], b"FINS\0\0\0\x15\0\0\0\x02\0\0\0\0");
        assert_eq!(&request[16..25], &[0x80, 0, 2, 0, 34, 0, 0, 17, 0]);
        assert_eq!(&request[26..], &[5, 1, 0]);
        socket.write_all(&wire(6, 0, &[])).unwrap();
        let response = metadata(request[25]);
        let wire = wire(2, 0, &response.body);
        for chunk in wire.chunks(7) {
            socket.write_all(chunk).unwrap();
        }
        finish(socket);
    });
    assert_eq!(rows[0].status, "observed");
    assert_eq!(
        rows[0].details["Controller model advertisement"],
        ["Example CPU 1"]
    );
    assert!(
        rows[0].details["Area capacity advertisements (raw protocol units)"][0]
            .contains("program_area_size=32")
    );
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("FINS/TCP")
    );
}
#[test]
fn fins_tcp_retains_numeric_negotiation_denial_and_never_sends_a_controller_request_after_it() {
    let rows = fixture("FINS", |mut socket| {
        bytes(&mut socket, 20);
        socket.write_all(&wire(1, 0x22, &[0; 8])).unwrap();
        finish(socket);
    });
    assert_eq!(rows[0].status, "observed");
    assert!(
        rows[0].details["Node negotiation error code advertisement"][0].starts_with("0x00000022")
    );
    assert!(
        !rows[0]
            .details
            .contains_key("Controller model advertisement")
    );
}
#[test]
fn fins_tcp_rejects_wrong_route_sequence_and_unterminated_fields_and_preserves_end_codes() {
    assert!(
        nodes(&Frame {
            command: 1,
            error: 0,
            body: vec![0, 0, 0, 17, 0, 0, 0, 17]
        })
        .is_err()
    );
    let good = metadata(9);
    assert!(controller(&good, 17, 34, 8).is_err());
    assert!(controller(&good, 18, 34, 9).is_err());
    let mut bad = metadata(9);
    bad.body[27] = 0;
    bad.body[28] = b'X';
    assert!(controller(&bad, 17, 34, 9).is_err());
    for length in 0..good.body.len() {
        assert!(
            controller(
                &Frame {
                    command: 2,
                    error: 0,
                    body: good.body[..length].to_vec()
                },
                17,
                34,
                9
            )
            .is_err()
        );
    }
    let mut denied = metadata(9);
    denied.body.truncate(14);
    denied.body[12..14].copy_from_slice(&[0x21, 0x08]);
    let details = controller(&denied, 17, 34, 9).unwrap();
    assert_eq!(
        details["Controller-data end code advertisement"],
        ["0x2108"]
    );
    assert!(!details.contains_key("Controller model advertisement"));
}
