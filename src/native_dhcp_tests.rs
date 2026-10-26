// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{net::UdpSocket, sync::mpsc, time::Duration};

const DOMAIN: &str = "fixture.example";

fn option(code: u8, value: &[u8]) -> Vec<u8> {
    let mut bytes = vec![code, value.len() as u8];
    bytes.extend_from_slice(value);
    bytes
}

fn reply(xid: [u8; 4], chaddr: [u8; 6], op: u8, options: &[Vec<u8>], end: bool) -> Vec<u8> {
    let mut bytes = vec![0; 236];
    bytes[0] = op;
    bytes[1] = 1;
    bytes[2] = 6;
    bytes[4..8].copy_from_slice(&xid);
    bytes[16..20].copy_from_slice(&[192, 0, 2, 50]);
    bytes[28..34].copy_from_slice(&chaddr);
    bytes.extend_from_slice(&MAGIC_COOKIE);
    for item in options {
        bytes.extend_from_slice(item);
    }
    if end {
        bytes.push(255);
    }
    bytes
}

fn offer_options() -> Vec<Vec<u8>> {
    vec![
        option(53, &[2]),
        option(1, &[255, 255, 255, 0]),
        option(3, &[192, 0, 2, 1]),
        option(6, &[192, 0, 2, 53, 192, 0, 2, 54]),
        option(15, DOMAIN.as_bytes()),
        option(28, &[192, 0, 2, 255]),
        option(51, &3600u32.to_be_bytes()),
        option(54, &[192, 0, 2, 1]),
    ]
}

fn endpoint(address: std::net::SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}

fn values<'a>(observation: &'a UdpObservation, name: &str) -> Vec<&'a str> {
    observation
        .records
        .iter()
        .filter(|record| record.name == name)
        .map(|record| record.value.as_str())
        .collect()
}

/// Sends one crafted reply and asserts the client sent exactly one datagram.
fn roundtrip<F>(make: F) -> UdpObservation
where
    F: FnOnce([u8; 4], [u8; 6]) -> Vec<u8> + Send + 'static,
{
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut bytes = [0; 2048];
        let (size, peer) = socket.recv_from(&mut bytes).unwrap();
        assert!((MIN_REQUEST_SIZE..=MAX_REQUEST_SIZE).contains(&size));
        let xid = [bytes[4], bytes[5], bytes[6], bytes[7]];
        let chaddr = [
            bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33],
        ];
        socket.send_to(&make(xid, chaddr), peer).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        assert!(socket.recv_from(&mut bytes).is_err());
    });
    let observation = probe_on(endpoint(address), Duration::from_millis(200), &mut || true);
    server.join().unwrap();
    observation
}

#[test]
fn valid_offer_is_correlated_framed_and_advertises_bounded_configuration() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut bytes = [0; 2048];
        let (size, peer) = socket.recv_from(&mut bytes).unwrap();
        assert!((300..=576).contains(&size));
        assert_eq!(bytes[0], 1);
        assert_eq!(bytes[1], 1);
        assert_eq!(bytes[2], 6);
        assert_eq!(bytes[3], 0);
        assert_eq!(&bytes[8..12], &[0, 0, 0, 0]);
        assert!(bytes[12..28].iter().all(|byte| *byte == 0));
        assert_eq!(&bytes[236..240], &MAGIC_COOKIE);
        assert_eq!(&bytes[240..243], &[53, 1, 1]);
        assert_eq!(&bytes[243..245], &[55, 7]);
        assert_eq!(&bytes[245..252], &PARAMETER_REQUEST_LIST);
        assert_eq!(bytes[252], 255);
        assert!(bytes[253..size].iter().all(|byte| *byte == 0));
        let xid = [bytes[4], bytes[5], bytes[6], bytes[7]];
        let chaddr = [
            bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33],
        ];
        socket
            .send_to(&reply(xid, chaddr, 2, &offer_options(), true), peer)
            .unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        assert!(socket.recv_from(&mut bytes).is_err());
    });
    let observation = probe_on(endpoint(address), Duration::from_millis(200), &mut || true);
    server.join().unwrap();
    assert_eq!(observation.status, "responded");
    assert_eq!(observation.protocol, "DHCP offer advertisement");
    assert_eq!(values(&observation, "offered_address"), ["192.0.2.50"]);
    assert_eq!(values(&observation, "subnet_mask"), ["255.255.255.0"]);
    assert_eq!(values(&observation, "router"), ["192.0.2.1"]);
    assert_eq!(
        values(&observation, "dns_server"),
        ["192.0.2.53", "192.0.2.54"]
    );
    assert_eq!(values(&observation, "domain_name"), [DOMAIN]);
    assert_eq!(values(&observation, "broadcast_address"), ["192.0.2.255"]);
    assert_eq!(values(&observation, "lease_time_seconds"), ["3600"]);
    assert_eq!(values(&observation, "server_identifier"), ["192.0.2.1"]);
    assert!(observation.evidence.len() <= 800);
    assert!(
        crate::advanced::validate_report(&crate::advanced::Report {
            udp: vec![observation],
            ..Default::default()
        })
        .is_ok()
    );
}

#[test]
fn malformed_uncorrelated_and_non_offer_replies_never_report_responded() {
    type Reply = Box<dyn FnOnce([u8; 4], [u8; 6]) -> Vec<u8> + Send>;
    let cases: Vec<(&str, Reply)> = vec![
        (
            "truncated option stream",
            Box::new(|xid, chaddr| reply(xid, chaddr, 2, &[option(53, &[2]), vec![15, 40]], true)),
        ),
        (
            "wrong transaction identifier",
            Box::new(|xid, chaddr| {
                let mut other = xid;
                other[0] ^= 0xff;
                reply(other, chaddr, 2, &offer_options(), true)
            }),
        ),
        (
            "wrong client hardware address",
            Box::new(|xid, chaddr| {
                let mut other = chaddr;
                other[0] ^= 0xff;
                reply(xid, other, 2, &offer_options(), true)
            }),
        ),
        (
            "missing end option",
            Box::new(|xid, chaddr| reply(xid, chaddr, 2, &offer_options(), false)),
        ),
        (
            "bad magic cookie",
            Box::new(|xid, chaddr| {
                let mut bytes = reply(xid, chaddr, 2, &offer_options(), true);
                bytes[236..240].copy_from_slice(&[1, 2, 3, 4]);
                bytes
            }),
        ),
        (
            "DHCPNAK",
            Box::new(|xid, chaddr| reply(xid, chaddr, 2, &[option(53, &[6])], true)),
        ),
        ("zero-length datagram", Box::new(|_, _| Vec::new())),
        (
            "oversized datagram",
            Box::new(|xid, chaddr| {
                let mut bytes = reply(xid, chaddr, 2, &offer_options(), true);
                bytes.resize(MAX_REPLY_SIZE + 1, 0);
                bytes
            }),
        ),
    ];
    for (label, make) in cases {
        let observation = roundtrip(make);
        assert_eq!(observation.status, "unknown", "{label}");
        assert!(observation.records.is_empty(), "{label}");
        assert!(!observation.evidence.is_empty(), "{label}");
        assert!(observation.evidence.len() <= 800, "{label}");
    }
}

#[test]
fn privacy_fields_and_identifiers_are_not_serialized() {
    let (sender, receiver) = mpsc::channel();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut bytes = [0; 2048];
        let (_, peer) = socket.recv_from(&mut bytes).unwrap();
        let xid = [bytes[4], bytes[5], bytes[6], bytes[7]];
        let chaddr = [
            bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33],
        ];
        sender.send((xid, chaddr)).unwrap();
        let mut options = offer_options();
        options.push(option(12, b"PRIVATE-hostname-value"));
        options.push(option(61, b"PRIVATE-client-identifier"));
        options.push(option(60, b"PRIVATE-vendor-class"));
        options.push(option(82, b"PRIVATE-relay-data"));
        socket
            .send_to(&reply(xid, chaddr, 2, &options, true), peer)
            .unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        assert!(socket.recv_from(&mut bytes).is_err());
    });
    let observation = probe_on(endpoint(address), Duration::from_millis(200), &mut || true);
    let (xid, chaddr) = receiver.recv().unwrap();
    server.join().unwrap();
    assert_eq!(observation.status, "responded");
    let serialized = serde_json::to_string(&observation).unwrap();
    assert!(!serialized.contains("PRIVATE"));
    let xid_hex = xid
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let chaddr_hex = chaddr
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert!(!serialized.contains(&xid_hex));
    assert!(!serialized.contains(&chaddr_hex));
    assert!(serialized.len() <= 8192);
}

#[test]
fn cancellation_and_non_unicast_endpoints_send_nothing() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let cancelled = probe_on(
        endpoint(socket.local_addr().unwrap()),
        Duration::from_millis(100),
        &mut || false,
    );
    assert_eq!(cancelled.status, "unknown");
    assert!(cancelled.records.is_empty());
    assert!(socket.recv_from(&mut [0; 32]).is_err());
    for address in ["224.0.0.1:67", "[ff02::1:2]:67", "255.255.255.255:67"] {
        let observation = probe_on(
            endpoint(address.parse().unwrap()),
            Duration::from_millis(100),
            &mut || true,
        );
        assert_eq!(observation.status, "unknown", "{address}");
        assert!(observation.records.is_empty(), "{address}");
        assert!(socket.recv_from(&mut [0; 32]).is_err(), "{address}");
    }
    let tls = probe_on(
        Endpoint {
            tls: true,
            ..endpoint(socket.local_addr().unwrap())
        },
        Duration::from_millis(100),
        &mut || true,
    );
    assert_eq!(tls.status, "unknown");
    assert!(socket.recv_from(&mut [0; 32]).is_err());
}

#[test]
fn probe_and_parser_never_panic_on_malformed_input() {
    for length in [0usize, 1, 4, 16, 236, 239, 240, 241, 300] {
        for byte in [0u8, 1, 0x7f, 0x80, 0xff] {
            let bytes = vec![byte; length];
            assert!(parse(&bytes, [1, 2, 3, 4], [5, 6, 7, 8, 9, 10]).is_err());
        }
    }
    let valid = reply([1, 2, 3, 4], [5, 6, 7, 8, 9, 10], 2, &offer_options(), true);
    for index in 0..valid.len() {
        for mask in [0x01u8, 0x80, 0xff] {
            let mut bytes = valid.clone();
            bytes[index] ^= mask;
            let _ = parse(&bytes, [1, 2, 3, 4], [5, 6, 7, 8, 9, 10]);
        }
    }
    let mut state = 0x1234_5678u32;
    for _ in 0..12 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let length = (state as usize) % 1600;
        let mut bytes = Vec::with_capacity(length);
        for _ in 0..length {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            bytes.push((state >> 24) as u8);
        }
        let observation = roundtrip(move |_, _| bytes);
        assert!(["unknown", "responded"].contains(&observation.status.as_str()));
        assert!(observation.evidence.len() <= 800);
    }
}
