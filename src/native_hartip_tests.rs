// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_transport_fixture::{bytes, finish, run as fixture};
use std::{io::Write, net::TcpStream};
fn request(socket: &mut TcpStream, id: u8, expected: Option<u16>) -> (u16, Vec<u8>) {
    let header = bytes(socket, 8);
    assert_eq!(&header[..4], &[1, 0, id, 0]);
    let seq = u16::from_be_bytes([header[4], header[5]]);
    if let Some(expected) = expected {
        assert_eq!(seq, expected);
    }
    let size = u16::from_be_bytes([header[6], header[7]]) as usize;
    assert!((8..=272).contains(&size));
    (seq, bytes(socket, size - 8))
}
fn reply(socket: &mut TcpStream, id: u8, seq: u16, body: &[u8]) {
    let mut message = frame(id, seq, body);
    message[1] = 1;
    socket.write_all(&message).unwrap();
}
fn pdu() -> Vec<u8> {
    let data = [
        254, 1, 2, 5, 7, 2, 3, 0, 0, 9, 8, 7, 5, 0, 0, 0, 0, 0, 176, 0, 176, 1,
    ];
    let mut pdu = vec![6, 128, 0, 24, 0, 0];
    pdu.extend(data);
    let check = pdu.iter().fold(0u8, |s, b| s ^ b);
    pdu.push(check);
    pdu
}
#[test]
fn selected_session_uses_only_command_zero_then_acknowledged_close_and_discards_unique_ids() {
    let rows = fixture("HART-IP", |mut socket| {
        let (seq, body) = request(&mut socket, 0, None);
        assert_eq!(body, [1, 0, 0, 7, 208]);
        reply(&mut socket, 0, seq, &body);
        let (_, body) = request(&mut socket, 3, Some(seq.wrapping_add(1)));
        assert_eq!(body, [2, 128, 0, 0, 130]);
        reply(&mut socket, 3, seq.wrapping_add(1), &pdu());
        let (_, body) = request(&mut socket, 1, Some(seq.wrapping_add(2)));
        assert!(body.is_empty());
        reply(&mut socket, 1, seq.wrapping_add(2), &[]);
        finish(socket);
    });
    assert_eq!(rows[0].status, "observed");
    assert_eq!(
        rows[0].details["Manufacturer numeric advertisement"],
        ["176"]
    );
    assert_eq!(rows[0].details["Software revision advertisement"], ["3"]);
    assert!(rows[0].details["Cleanup assessment"][0].contains("acknowledged"));
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("HART-IP")
    );
    let serialized = serde_json::to_string(&rows).unwrap();
    assert!(!serialized.contains("090807"));
}
#[test]
fn malformed_command_data_preserves_session_admission_and_sends_only_close() {
    let rows = fixture("HARTIP", |mut socket| {
        let (seq, body) = request(&mut socket, 0, None);
        reply(&mut socket, 0, seq, &body);
        request(&mut socket, 3, Some(seq.wrapping_add(1)));
        let mut wrong = pdu();
        wrong[8] ^= 1;
        reply(&mut socket, 3, seq.wrapping_add(1), &wrong);
        request(&mut socket, 1, Some(seq.wrapping_add(2)));
        reply(&mut socket, 1, seq.wrapping_add(2), &[]);
        finish(socket);
    });
    assert_eq!(rows[0].status, "observed");
    assert!(
        !rows[0]
            .details
            .contains_key("Software revision advertisement")
    );
    assert!(rows[0].details["Read unique identifier assessment"][0].starts_with("Not assessed"));
}
#[test]
fn rejected_or_uncorrelated_session_sends_no_identity_or_cleanup_command() {
    for mismatch in [false, true] {
        let rows = fixture("HART-IP", move |mut socket| {
            let (seq, body) = request(&mut socket, 0, None);
            let mut response = frame(0, if mismatch { seq.wrapping_add(1) } else { seq }, &body);
            response[1] = 1;
            if !mismatch {
                response[3] = 15;
            }
            socket.write_all(&response).unwrap();
            finish(socket);
        });
        assert_eq!(rows[0].status, "not_assessed");
        assert_eq!(crate::native_inventory::confirmed_protocol(&rows), None);
    }
}
#[test]
fn pdu_types_complete_lengths_checksums_status_and_hart_revisions_are_validated() {
    let good = pdu();
    assert!(identity(&good).is_ok());
    for end in 0..good.len() {
        assert!(identity(&good[..end]).is_err());
    }
    for (at, value) in [(0, 2), (1, 0), (2, 20), (3, 23), (4, 1), (6, 0), (10, 8)] {
        let mut wrong = good.clone();
        wrong[at] = value;
        let end = wrong.len() - 1;
        wrong[end] = wrong[..end].iter().fold(0, |s, b| s ^ b);
        assert!(identity(&wrong).is_err());
    }
}
