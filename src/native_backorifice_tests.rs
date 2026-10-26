// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    net::{SocketAddr, UdpSocket},
    time::Duration,
};

fn endpoint(address: SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "selected.invalid",
        interface: "",
        tls: false,
    }
}

/// Plaintext packet builder mirroring the published header layout. The reply
/// payload is appended directly after the type byte.
fn packet(
    magic: &[u8],
    identifier: u32,
    kind: u8,
    payload: &[u8],
    declared: Option<usize>,
) -> Vec<u8> {
    let total = magic.len() + 8 + 1 + payload.len();
    let mut bytes = magic.to_vec();
    bytes.extend_from_slice(&(declared.unwrap_or(total) as u32).to_le_bytes());
    bytes.extend_from_slice(&identifier.to_le_bytes());
    bytes.push(kind);
    bytes.extend_from_slice(payload);
    bytes
}

/// Serves exactly one request and verifies its framing, then asserts that no
/// second datagram is sent.
fn exchange<F>(make_reply: F) -> Vec<ResultRow>
where
    F: FnOnce(&[u8]) -> Vec<u8> + Send + 'static,
{
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut buffer = [0u8; 512];
        let (size, peer) = socket.recv_from(&mut buffer).expect("expected one PING");
        assert_eq!(size, REQUEST_SIZE);
        let request = obfuscate(&buffer[..size]);
        assert_eq!(&request[..MAGIC.len()], &MAGIC[..]);
        assert_eq!(
            u32::from_le_bytes(request[8..12].try_into().unwrap()),
            REQUEST_SIZE as u32
        );
        assert_eq!(request[HEADER - 1], PING);
        assert_eq!(&request[HEADER..], &[0, 0]);
        socket.send_to(&make_reply(&request), peer).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let mut extra = [0u8; 64];
        assert!(
            socket.recv_from(&mut extra).is_err(),
            "exactly one request may be sent"
        );
    });
    let rows = run(endpoint(address), Duration::from_millis(250), &mut || true);
    server.join().unwrap();
    rows
}

#[test]
fn complete_pong_reports_only_the_unverified_version_advertisement() {
    let rows = exchange(|request| {
        let identifier = u32::from_le_bytes(request[12..16].try_into().unwrap());
        obfuscate(&packet(
            MAGIC,
            identifier,
            PING,
            b"!PONG!1.20!PRIVATE_HOST!",
            None,
        ))
    });
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, "native-backorifice-info");
    assert_eq!(rows[0].title, "Back Orifice PING version advertisement");
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["Version advertisement"], ["1.20"]);
    assert!(rows[0].evidence.contains("unverified"));
    assert!(
        !serde_json::to_string(&rows)
            .unwrap()
            .contains("PRIVATE_HOST")
    );
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn truncated_malformed_and_oversized_replies_stay_not_assessed() {
    type CaseFactory = Box<dyn FnOnce(&[u8]) -> Vec<u8> + Send>;
    let cases: Vec<(&str, CaseFactory)> = vec![
        ("short datagram", Box::new(|_| vec![0x2a, 0x21, 0x2a])),
        (
            "wrong magic",
            Box::new(|request| {
                let identifier = u32::from_le_bytes(request[12..16].try_into().unwrap());
                obfuscate(&packet(
                    b"*!*QWTY!",
                    identifier,
                    PING,
                    b"!PONG!1.20!host!",
                    None,
                ))
            }),
        ),
        (
            "error packet type",
            Box::new(|request| {
                let identifier = u32::from_le_bytes(request[12..16].try_into().unwrap());
                obfuscate(&packet(MAGIC, identifier, 0x00, b"!PONG!1.20!host!", None))
            }),
        ),
        (
            "declared size beyond the datagram",
            Box::new(|request| {
                let identifier = u32::from_le_bytes(request[12..16].try_into().unwrap());
                obfuscate(&packet(
                    MAGIC,
                    identifier,
                    PING,
                    b"!PONG!1.20!host!",
                    Some(HEADER + 64),
                ))
            }),
        ),
        (
            "incomplete pong framing",
            Box::new(|request| {
                let identifier = u32::from_le_bytes(request[12..16].try_into().unwrap());
                obfuscate(&packet(MAGIC, identifier, PING, b"!PONG!1.20", None))
            }),
        ),
        (
            "control character in payload",
            Box::new(|request| {
                let identifier = u32::from_le_bytes(request[12..16].try_into().unwrap());
                obfuscate(&packet(
                    MAGIC,
                    identifier,
                    PING,
                    b"!PONG!1.20!PR\x01IVATE!",
                    None,
                ))
            }),
        ),
        ("oversized datagram", Box::new(|_| vec![0u8; MAX_REPLY + 1])),
    ];
    for (name, make_reply) in cases {
        let rows = exchange(make_reply);
        assert_eq!(rows.len(), 1, "case: {name}");
        assert_eq!(rows[0].id, "native-backorifice-info", "case: {name}");
        assert_eq!(rows[0].status, "not_assessed", "case: {name}");
        assert!(
            !serde_json::to_string(&rows).unwrap().contains("PRIVATE"),
            "case: {name}"
        );
        assert!(crate::protocol_checks::validate(&rows), "case: {name}");
    }
}

#[test]
fn cancellation_before_the_network_sends_nothing() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let rows = run(
        endpoint(socket.local_addr().unwrap()),
        Duration::from_millis(250),
        &mut || false,
    );
    assert!(rows.is_empty());
    let mut buffer = [0u8; 32];
    assert!(socket.recv_from(&mut buffer).is_err());
}

#[test]
fn non_unicast_and_tls_endpoints_are_rejected_before_transport() {
    for text in [
        "255.255.255.255:31337",
        "224.0.0.1:31337",
        "0.0.0.0:31337",
        "[ff02::1]:31337",
    ] {
        let rows = run(
            endpoint(text.parse().unwrap()),
            Duration::from_millis(250),
            &mut || true,
        );
        assert_eq!(rows.len(), 1, "address: {text}");
        assert_eq!(rows[0].status, "not_assessed", "address: {text}");
        assert!(
            rows[0].evidence.contains("No packet was sent"),
            "address: {text}"
        );
        assert!(crate::protocol_checks::validate(&rows), "address: {text}");
    }
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let rows = run(
        Endpoint {
            tls: true,
            ..endpoint(socket.local_addr().unwrap())
        },
        Duration::from_millis(250),
        &mut || true,
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(socket.recv_from(&mut [0u8; 1]).is_err());
}

#[test]
fn udp_adapter_projects_the_observed_pong_into_consistent_records() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut buffer = [0u8; 512];
        let (size, peer) = socket.recv_from(&mut buffer).expect("expected one PING");
        let request = obfuscate(&buffer[..size]);
        let identifier = u32::from_le_bytes(request[12..16].try_into().unwrap());
        let reply = obfuscate(&packet(MAGIC, identifier, PING, b"!PONG!1.20!host!", None));
        socket.send_to(&reply, peer).unwrap();
    });
    let observation = probe_on(endpoint(address), Duration::from_millis(250), &mut || true);
    server.join().unwrap();
    assert_eq!(observation.status, "responded");
    assert_eq!(observation.protocol, "Back Orifice PING advertisement");
    assert!(observation.evidence.len() <= 1024);
    assert!(
        observation
            .records
            .iter()
            .any(|record| record.name == "Version advertisement")
    );
    let version = observation
        .records
        .iter()
        .find(|record| record.name == "Version advertisement")
        .unwrap();
    assert!(version.value.starts_with("1.20"));
    assert!(!version.value.contains("!PONG!"));
}

#[test]
fn obfuscation_matches_the_documented_no_password_keystream() {
    assert_eq!(obfuscate(&[0; 5]), [0xe4, 0x42, 0xfb, 0x83, 0x41]);
    let encrypted = obfuscate(b"*!*QWTY?");
    assert_ne!(&encrypted[..], b"*!*QWTY?");
    assert_eq!(obfuscate(&encrypted), b"*!*QWTY?");
}

#[test]
fn a_stale_pong_with_an_unrelated_packet_identifier_is_not_assessed() {
    let rows = exchange(|request| {
        let identifier = u32::from_le_bytes(request[12..16].try_into().unwrap());
        obfuscate(&packet(
            MAGIC,
            identifier.wrapping_add(1),
            PING,
            b"!PONG!1.20!STALE_HOST!",
            None,
        ))
    });
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].details.is_empty());
    assert!(!serde_json::to_string(&rows).unwrap().contains("STALE_HOST"));
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn independent_unfragmented_pong_vector_matches_only_its_little_endian_identifier() {
    // Independently encoded protocol-header vector: fixed ID0x78563412, PING,
    // a complete version/host PONG and the documented no-password byte stream.
    let reply = [
        0xce, 0x63, 0xd1, 0xd2, 0x16, 0xe7, 0x13, 0xcf, 0x08, 0xa5, 0xa5, 0x86, 0xa0, 0x41, 0x1d,
        0xe1, 0xaa, 0x13, 0x08, 0xaa, 0xfd, 0xde, 0xc9, 0x13, 0x5e, 0x76, 0x4f, 0xf8, 0x72, 0x71,
        0xda, 0x01, 0x1b, 0x1a, 0xdd,
    ];
    assert_eq!(parse(&reply, 0x78563412).unwrap(), "1.20");
    assert!(parse(&reply, 0x12345678).is_err());
}
