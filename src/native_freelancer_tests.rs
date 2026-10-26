// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    net::{SocketAddr, UdpSocket},
    time::Duration,
};

fn endpoint(address: SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}

fn response(
    password: bool,
    maximum: u8,
    players: u8,
    name: &[u8],
    pvp: u8,
    new_players: u8,
    description: &[u8],
) -> Vec<u8> {
    let mut bytes = vec![0x00, 0x03, 0xf1, 0x26];
    bytes.extend([0; 12]);
    bytes.push(if password { 0x80 } else { 0x00 });
    bytes.extend([0; 3]);
    bytes.push(maximum + 1);
    bytes.extend([0; 3]);
    bytes.push(players + 1);
    bytes.extend([0; 3]);
    bytes.extend_from_slice(name);
    bytes.extend([0, 0]);
    bytes.extend([pvp, b':', new_players, b':']);
    bytes.extend(b"0:0:0:");
    bytes.extend_from_slice(description);
    bytes.extend([0, 0]);
    bytes
}

fn fixture(reply: Vec<u8>) -> Vec<ResultRow> {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut buffer = [0u8; 64];
        let (size, peer) = socket.recv_from(&mut buffer).unwrap();
        assert_eq!(&buffer[..size], PROBE, "exactly one fixed probe");
        socket.send_to(&reply, peer).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(150)))
            .unwrap();
        assert!(
            socket.recv_from(&mut buffer).is_err(),
            "no retry or follow-up datagram may be sent"
        );
    });
    let rows = run(endpoint(address), Duration::from_millis(500), &mut || true);
    server.join().unwrap();
    assert!(crate::protocol_checks::validate(&rows));
    rows
}

fn assert_not_assessed(rows: &[ResultRow]) {
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "not_assessed");
    assert_eq!(rows[0].severity, "info");
    assert!(rows[0].details.contains_key("Assessment"));
    assert!(rows[0].details["Assessment"][0].len() <= 512);
    assert!(rows[0].evidence.len() <= 1024);
}

#[test]
fn complete_status_reply_is_observed_with_public_fields_only() {
    let rows = fixture(response(
        false,
        225,
        152,
        b"Discovery Freelancer RP 24/7",
        b'1',
        b'1',
        b"This is the official discovery freelancer RP server. Visit www.discoverygc.com",
    ));
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(
        rows[0].details["Advertised server name"],
        ["Discovery Freelancer RP 24/7"]
    );
    assert_eq!(
        rows[0].details["Advertised server description"],
        ["This is the official discovery freelancer RP server. Visit www.discoverygc.com"]
    );
    assert_eq!(
        rows[0].details["Advertised player counts"],
        ["current=152; maximum=225 (unverified server advertisement)"]
    );
    assert_eq!(rows[0].details["Password required"], ["no"]);
    assert_eq!(rows[0].details["Players may harm other players"], ["yes"]);
    assert_eq!(rows[0].details["New players allowed"], ["yes"]);
    assert!(!rows[0].details.contains_key("Description truncation"));
    assert!(rows[0].evidence.contains("unverified"));
    assert!(rows[0].evidence.contains("unicast"));
    assert!(rows[0].evidence.len() <= 1024);
}

#[test]
fn password_bit_and_flags_are_projected_without_invented_values() {
    let rows = fixture(response(true, 10, 3, b"Server", b'0', b'x', b"Description"));
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["Password required"], ["yes"]);
    assert_eq!(rows[0].details["Players may harm other players"], ["no"]);
    assert_eq!(rows[0].details["New players allowed"], ["n/a"]);
    assert_eq!(
        rows[0].details["Advertised player counts"],
        ["current=3; maximum=10 (unverified server advertisement)"]
    );
}

#[test]
fn non_printable_bytes_are_sanitized_and_never_persisted() {
    let rows = fixture(response(
        false,
        4,
        1,
        b"Ser\x01ver\x7fName",
        b'1',
        b'0',
        b"line1\nline2\x1b[31m",
    ));
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["Advertised server name"], ["ServerName"]);
    assert_eq!(
        rows[0].details["Advertised server description"],
        ["line1line2[31m"]
    );
    let saved = serde_json::to_string(&rows).unwrap();
    assert!(!saved.contains('\u{1}'));
    assert!(!saved.contains('\u{1b}'));
    assert!(!saved.contains('\n'));
}

#[test]
fn oversized_description_is_truncated_with_an_explicit_note() {
    let description = "a".repeat(MAX_DESCRIPTION + 64);
    let rows = fixture(response(
        false,
        4,
        1,
        b"Server",
        b'1',
        b'1',
        description.as_bytes(),
    ));
    assert_eq!(rows[0].status, "observed");
    assert_eq!(
        rows[0].details["Advertised server description"][0].len(),
        MAX_DESCRIPTION
    );
    assert!(rows[0].details.contains_key("Description truncation"));
}

#[test]
fn malformed_or_incomplete_replies_are_not_assessed() {
    let valid = response(false, 4, 1, b"Server", b'1', b'1', b"Description");
    let mut wrong_header = valid.clone();
    wrong_header[1] = 0x04;
    let mut zero_maximum = valid.clone();
    zero_maximum[20] = 0;
    let mut players_above_maximum = valid.clone();
    players_above_maximum[20] = 2;
    players_above_maximum[24] = 5;
    let mut missing_tail = valid.clone();
    missing_tail.truncate(valid.len() - 2);
    let mut missing_name_terminator = valid.clone();
    missing_name_terminator.remove(35);
    let mut bad_colons = valid.clone();
    let position = bad_colons.iter().rposition(|byte| *byte == b':').unwrap();
    bad_colons[position] = b'!';
    let mut missing_zero = valid.clone();
    missing_zero.pop();
    for reply in [
        Vec::new(),
        b"\x00\x03\xf1".to_vec(),
        wrong_header,
        zero_maximum,
        players_above_maximum,
        missing_tail,
        missing_name_terminator,
        bad_colons,
        missing_zero,
    ] {
        let rows = fixture(reply);
        assert_not_assessed(&rows);
    }
}

#[test]
fn oversized_reply_is_rejected_before_field_projection() {
    let mut reply = response(false, 4, 1, b"Server", b'1', b'1', b"Description");
    reply.resize(MAX_REPLY + 1, b'x');
    let rows = fixture(reply);
    assert_not_assessed(&rows);
    assert_eq!(rows[0].details["Assessment"], [Error::ByteLimit.reason()]);
}

#[test]
fn cancellation_does_not_send_a_datagram() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    assert!(run(endpoint(address), Duration::from_secs(1), &mut || false).is_empty());
    socket.set_nonblocking(true).unwrap();
    assert!(socket.recv_from(&mut [0; 1]).is_err());
}

#[test]
fn non_unicast_endpoint_is_rejected_before_transport() {
    let rows = run(
        Endpoint {
            address: "239.1.2.3:2302".parse().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || true,
    );
    assert_not_assessed(&rows);
    assert!(rows[0].details["Assessment"][0].contains("Non-unicast"));
}

#[test]
fn udp_adapter_projects_the_observed_status_into_consistent_records() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut buffer = [0u8; 64];
        let (size, peer) = socket.recv_from(&mut buffer).unwrap();
        assert_eq!(&buffer[..size], PROBE, "exactly one fixed probe");
        socket
            .send_to(
                &response(true, 8, 3, b"Public Server", 1, 0, b"Public description"),
                peer,
            )
            .unwrap();
    });
    let observation = probe_on(endpoint(address), Duration::from_millis(500), &mut || true);
    server.join().unwrap();
    assert_eq!(observation.status, "responded");
    assert_eq!(observation.protocol, "Freelancer status advertisement");
    assert!(!observation.records.is_empty());
}
