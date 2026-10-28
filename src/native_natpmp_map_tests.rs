// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{net::UdpSocket, time::Duration};

fn endpoint(address: std::net::SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "127.0.0.1",
        interface: "",
        tls: false,
    }
}

#[test]
fn fixture_parsers_accept_external_and_map_replies() {
    let external = [0, 128, 0, 0, 0, 0, 0, 42, 192, 0, 2, 10];
    let (result, epoch, wan) = parse_external_reply(&external).unwrap();
    assert_eq!(result, 0);
    assert_eq!(epoch, 42);
    assert_eq!(wan.unwrap().octets(), [192, 0, 2, 10]);
    let map = [0, 130, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0];
    let (op, result, privport, pubport, lifetime) = parse_map_reply(&map).unwrap();
    assert_eq!(op, 130);
    assert_eq!((result, privport, pubport, lifetime), (0, 0, 0, 0));
    assert!(parse_external_reply(&external[..11]).is_err());
    assert!(parse_map_reply(&map[..15]).is_err());
}

#[test]
fn port_gates_send_no_packet() {
    for port in [0u16, 5350, 1900] {
        let rows = probe_on(
            endpoint(format!("127.0.0.1:{port}").parse().unwrap()),
            Duration::from_millis(20),
            &mut || true,
        );
        assert_eq!(rows[0].status, "not_assessed");
    }
}

#[test]
fn live_fixture_peer_observes_lifetime_zero_map() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    // NAT-PMP requires 5351; exercise exchange via Datagram on ephemeral and
    // validate through parse + a rewritten probe using internal exchange after
    // temporarily serving on the ephemeral port by calling exchange directly.
    std::thread::spawn(move || {
        socket
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let mut buf = [0u8; 64];
        let (n, peer) = socket.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], &[0, 0]);
        socket
            .send_to(&[0, 128, 0, 0, 0, 0, 0, 7, 198, 51, 100, 1], peer)
            .unwrap();
        let (n, peer) = socket.recv_from(&mut buf).unwrap();
        assert_eq!(n, 12);
        assert_eq!(buf[1], 2);
        assert_eq!(&buf[8..12], &[0, 0, 0, 0]); // lifetime zero
        socket
            .send_to(&[0, 130, 0, 0, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0], peer)
            .unwrap();
    });
    let row = exchange(endpoint(address), Duration::from_millis(300), &mut || true).unwrap();
    assert_eq!(row.status, "observed");
    assert_eq!(row.details["Map lifetime seconds"], ["0"]);
    assert_eq!(row.details["WAN IPv4 advertisement present"], ["yes"]);
    assert!(!row.evidence.contains("198.51.100.1"));
    assert!(crate::protocol_checks::validate(&[row]));
}

#[test]
fn cancel_returns_no_rows() {
    assert!(
        probe_on(
            endpoint("127.0.0.1:5351".parse().unwrap()),
            Duration::from_millis(20),
            &mut || false
        )
        .is_empty()
    );
}
