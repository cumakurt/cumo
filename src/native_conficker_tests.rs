// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{net::UdpSocket, time::Duration};

fn endpoint(address: std::net::SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "192.0.2.10",
        interface: "",
        tls: false,
    }
}

#[test]
fn week_seed_and_port_generation_are_deterministic() {
    assert_eq!(week_seed(345_600), 0);
    assert_eq!(week_seed(345_600 + 604_800), 1);
    let ports = generate_ports(Ipv4Addr::new(192, 0, 2, 10), 700);
    assert!(ports.iter().all(|&p| p != 0));
    assert_ne!(ports[0], ports[1]);
    assert_ne!(ports[2], ports[3]);
    assert_eq!(ports, generate_ports(Ipv4Addr::new(192, 0, 2, 10), 700));
}

#[test]
fn cipher_checksum_roundtrip_accepts_fixture_reply() {
    let key1 = 0x1111_2222;
    let key2 = 0x3333_4444;
    let probe = build_probe(key1, key2);
    assert!(probe.len() >= 16);
    // Build a valid reply with the same framing rules.
    let mut plain = Vec::new();
    plain.extend((1u16 | (1u16 << 15)).to_le_bytes());
    plain.extend(0u32.to_le_bytes());
    let sum = p2p_checksum(&plain);
    plain.extend(sum.to_le_bytes());
    let mut reply = Vec::new();
    reply.extend(key1.to_le_bytes());
    reply.extend(key2.to_le_bytes());
    reply.extend(p2p_cipher(&plain, key1, key2));
    assert!(parse_reply(&reply).is_ok());
    reply[12] ^= 0xff;
    assert!(parse_reply(&reply).is_err());
}

#[test]
fn ipv6_and_unrelated_ports_are_unassessed() {
    let v6 = Endpoint {
        address: "[2001:db8::1]:0".parse().unwrap(),
        host: "2001:db8::1",
        interface: "",
        tls: false,
    };
    assert!(
        probe_on(v6, Duration::from_millis(20), &mut || true)[0]
            .evidence
            .contains("IPv4")
    );
    let ports = generate_ports(Ipv4Addr::new(192, 0, 2, 10), current_seed());
    let other = ports[0].wrapping_add(11).max(1);
    let rows = probe_on(
        endpoint(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            other,
        )),
        Duration::from_millis(20),
        &mut || true,
    );
    // May be unassessed (outside candidates) unless collision with udp candidates.
    assert_eq!(rows.len(), 1);
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn live_udp_fixture_marks_risk_on_valid_reply() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let key1: u32 = 0xC011_F1DE;
    let key2: u32 = 0x0B5C_0DED;
    std::thread::spawn(move || {
        socket
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let mut buf = [0u8; 256];
        let (n, peer) = socket.recv_from(&mut buf).unwrap();
        assert!(n >= 16);
        let mut plain = Vec::new();
        plain.extend((1u16 | (1u16 << 15)).to_le_bytes());
        plain.extend(0u32.to_le_bytes());
        let sum = p2p_checksum(&plain);
        plain.extend(sum.to_le_bytes());
        let mut reply = Vec::new();
        reply.extend(key1.to_le_bytes());
        reply.extend(key2.to_le_bytes());
        reply.extend(p2p_cipher(&plain, key1, key2));
        socket.send_to(&reply, peer).unwrap();
    });
    assert!(
        probe_udp(
            Ipv4Addr::LOCALHOST,
            address.port(),
            "",
            Duration::from_millis(300),
            &mut || true
        )
        .unwrap()
    );
    let row = infected(address.port());
    assert_eq!(row.status, "risk_indicator");
    assert!(crate::protocol_checks::validate(&[row]));
}

#[test]
fn cancel_returns_no_rows() {
    assert!(
        probe_on(
            endpoint("192.0.2.10:0".parse().unwrap()),
            Duration::from_millis(20),
            &mut || false
        )
        .is_empty()
    );
}
