// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::UdpSocket;
fn tlv(tag: u8, value: &[u8], body: &mut Vec<u8>) {
    body.push(tag);
    body.extend((value.len() as u16).to_be_bytes());
    body.extend(value);
}
fn reply(version: u8) -> Vec<u8> {
    let mut body = Vec::new();
    for (tag, value) in [
        (1, &[2, 1, 2, 3, 4, 5][..]),
        (2, &[2, 1, 2, 3, 4, 5, 192, 0, 2, 7]),
        (3, b"Cumo-fixture.1.2.3"),
        (10, &1234u32.to_be_bytes()),
        (11, b"fixture-router"),
        (12, b"fixture-platform"),
        (6, b"PRIVATE-account"),
        (7, b"PRIVATE-salt"),
        (8, b"PRIVATE-challenge"),
        (13, b"PRIVATE-ssid"),
        (19, b"PRIVATE-serial"),
        (0xee, b"PRIVATE-extension"),
    ] {
        tlv(tag, value, &mut body);
    }
    if version == 2 {
        tlv(21, b"fixture-model", &mut body);
        tlv(22, b"5.9.29", &mut body);
        tlv(27, b"1.2.3", &mut body);
    }
    let mut bytes = vec![version, if version == 1 { 0 } else { 6 }];
    bytes.extend((body.len() as u16).to_be_bytes());
    bytes.extend(body);
    bytes
}
#[test]
fn directed_discovery_retains_typed_metadata_discards_secrets_and_never_follows_addresses() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut bytes = [0; 8192];
        let (size, peer) = socket.recv_from(&mut bytes).unwrap();
        assert_eq!(&bytes[..size], &[1, 0, 0, 0]);
        socket.send_to(&reply(2), peer).unwrap();
        socket.send_to(&reply(1), peer).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        assert!(socket.recv_from(&mut bytes).is_err());
    });
    let observation = probe_on(
        Endpoint {
            address,
            host: "selected.invalid",
            interface: "",
            tls: false,
        },
        Duration::from_secs(2),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(observation.status, "responded");
    assert_eq!(observation.records[0].value, "v1");
    assert!(
        observation
            .records
            .iter()
            .any(|r| r.name == "uptime_seconds_advertisement" && r.value == "1234")
    );
    assert!(
        observation
            .records
            .iter()
            .any(|r| r.value.contains("192.0.2.7"))
    );
    assert!(
        !serde_json::to_string(&observation)
            .unwrap()
            .contains("PRIVATE")
    );
    assert!(
        crate::advanced::validate_report(&crate::advanced::Report {
            udp: vec![observation],
            ..Default::default()
        })
        .is_ok()
    );
}
#[test]
fn v2_fallback_uses_separate_peer_socket_and_labels_controller_requirement_separately() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut bytes = [0; 8192];
        let (size, first) = socket.recv_from(&mut bytes).unwrap();
        assert_eq!(&bytes[..size], &[1, 0, 0, 0]);
        let (size, second) = socket.recv_from(&mut bytes).unwrap();
        assert_eq!(&bytes[..size], &[2, 8, 0, 0]);
        // A fresh socket is used; even if the OS reuses a port, the expected version must match.
        let _ = first;
        socket.send_to(&reply(1), second).unwrap();
        socket.send_to(&reply(2), second).unwrap();
    });
    let observation = probe_on(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(2),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(observation.status, "responded");
    assert!(
        observation
            .records
            .iter()
            .any(|r| r.name == "minimum_controller_version_advertisement" && r.value == "5.9.29")
    );
    assert!(
        observation
            .records
            .iter()
            .any(|r| r.name == "software_version_advertisement" && r.value == "1.2.3")
    );
}
#[test]
fn complete_tlv_framing_duplicate_fields_bounds_and_cancellation_are_enforced() {
    for address in [
        "239.1.2.3:10001",
        "[ff02::1]:10001",
        "255.255.255.255:10001",
        "0.0.0.0:10001",
        "[::]:10001",
    ] {
        let observation = probe_on(
            Endpoint {
                address: address.parse().unwrap(),
                host: "unused.invalid",
                interface: "",
                tls: false,
            },
            Duration::from_secs(1),
            &mut || panic!("non-unicast discovery must stop before transport setup"),
        );
        assert_eq!(observation.status, "unknown");
    }
    let valid = reply(1);
    for length in 0..valid.len() {
        assert!(parse(&valid[..length], 1).is_err());
    }
    for index in [0, 1, 2, 3, 5, 6] {
        let mut bytes = valid.clone();
        bytes[index] ^= 0x80;
        assert!(parse(&bytes, 1).is_err());
    }
    let mut duplicate = valid[4..].to_vec();
    tlv(3, b"duplicate", &mut duplicate);
    let mut bytes = vec![1, 0];
    bytes.extend((duplicate.len() as u16).to_be_bytes());
    bytes.extend(duplicate);
    assert!(parse(&bytes, 1).is_err());
    for value in [&b""[..], b"bad\0value", b"bad\nvalue", &[255]] {
        assert!(text(value).is_err());
    }
    for value in [&[0; 6][..], &[1; 6], &[2; 5]] {
        assert!(mac(value).is_err());
    }
    let mut body = valid[4..].to_vec();
    for index in 0..32 {
        tlv(2, &[2, 1, 2, 3, 4, index, 192, 0, 2, index], &mut body);
    }
    let mut bytes = vec![1, 0];
    bytes.extend((body.len() as u16).to_be_bytes());
    bytes.extend(body);
    let records = parse(&bytes, 1).unwrap();
    assert_eq!(
        records
            .iter()
            .filter(|r| r.name == "interface_address_advertisement")
            .count(),
        16
    );
    assert!(
        records
            .iter()
            .any(|r| r.name == "inventory_coverage" && r.value.contains("33 unique interface"))
    );
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let endpoint = Endpoint {
        address: socket.local_addr().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    };
    assert_eq!(
        probe_on(endpoint, Duration::from_secs(1), &mut || false).status,
        "unknown"
    );
    assert_eq!(
        probe_on(
            Endpoint {
                tls: true,
                ..endpoint
            },
            Duration::from_secs(1),
            &mut || true
        )
        .status,
        "unknown"
    );
    assert!(socket.recv_from(&mut [0; 16]).is_err());
}
