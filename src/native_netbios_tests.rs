// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::UdpSocket;
fn response(request: &[u8], kind: u16, body: &[u8]) -> Vec<u8> {
    let mut response = request[..2].to_vec();
    response.extend([0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0]);
    response.extend(&request[12..]);
    response.extend([0xc0, 0x0c]);
    response.extend(kind.to_be_bytes());
    response.extend([0, 1, 0, 0, 0, 0]);
    response.extend((body.len() as u16).to_be_bytes());
    response.extend(body);
    response
}
fn status() -> Vec<u8> {
    let mut body = vec![2];
    let mut name = [b' '; 15];
    name[..4].copy_from_slice(b"NODE");
    for (suffix, flags) in [(0x20, 0x0400u16), (0, 0x8400)] {
        body.extend(name);
        body.push(suffix);
        body.extend(flags.to_be_bytes());
    }
    body.extend([0, 1, 2, 3, 4, 5]);
    body.extend([0; 40]);
    body
}
#[test]
fn netbios_status_and_name_addresses_stay_on_the_original_unicast_peer() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut buffer = [0; 2048];
        let (size, peer) = socket.recv_from(&mut buffer).unwrap();
        let request = &buffer[..size];
        assert_eq!(size, 50);
        assert_eq!(&request[13..15], b"CK");
        assert_eq!(&request[15..45], &[b'A'; 30]);
        let mut invalid = response(request, 0x21, &status());
        invalid[1] ^= 1;
        socket.send_to(&invalid, peer).unwrap();
        socket
            .send_to(&response(request, 0x21, &status()), peer)
            .unwrap();
        let (size, next_peer) = socket.recv_from(&mut buffer).unwrap();
        assert_eq!(peer, next_peer);
        let request = &buffer[..size];
        assert_eq!(&request[46..50], &[0, 0x20, 0, 1]);
        let body = [0, 0, 10, 1, 2, 3, 0, 0, 192, 168, 1, 9];
        socket
            .send_to(&response(request, 0x20, &body), peer)
            .unwrap();
        socket.set_nonblocking(true).unwrap();
        assert_eq!(
            socket.recv_from(&mut buffer).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    });
    let observation = probe_on(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_millis(500),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(observation.status, "responded");
    assert!(
        observation
            .records
            .iter()
            .any(|r| r.name == "address_advertisement" && r.value.starts_with("10.1.2.3"))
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
fn netbios_mismatched_headers_types_compression_loops_and_truncated_statistics_are_rejected() {
    let request = status_query(12);
    let valid = response(&request, 0x21, &status());
    for size in 0..valid.len() {
        assert!(parse(&request, &valid[..size]).is_err());
    }
    for offset in [0, 2, 5, 7, 9, 11, 49, 53] {
        let mut invalid = valid.clone();
        invalid[offset] ^= 0xff;
        assert!(parse(&request, &invalid).is_err());
    }
    let mut invalid = valid.clone();
    invalid[50..52].copy_from_slice(&[0xc0, 50]);
    assert!(parse(&request, &invalid).is_err());
    for size in 0..status().len() {
        assert!(node(&status()[..size]).is_err());
    }
    assert!(addresses(&[&[0, 0, 10, 1, 2]]).is_err());
}
#[test]
fn netbios_second_stage_failure_preserves_node_names_without_inventing_an_empty_interface_list() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut buffer = [0; 2048];
        let (size, peer) = socket.recv_from(&mut buffer).unwrap();
        socket
            .send_to(&response(&buffer[..size], 0x21, &status()), peer)
            .unwrap();
        let (size, peer) = socket.recv_from(&mut buffer).unwrap();
        let mut denied = buffer[..size].to_vec();
        denied[2] = 0x84;
        denied[3] = 3;
        socket.send_to(&denied, peer).unwrap();
    });
    let observation = probe_on(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_millis(500),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(observation.status, "responded");
    assert!(
        observation
            .records
            .iter()
            .any(|r| r.name == "name_advertisement")
    );
    assert!(
        !observation
            .records
            .iter()
            .any(|r| r.name == "address_advertisement")
    );
    assert!(
        observation
            .records
            .iter()
            .any(|r| r.kind == "NetBIOS name addresses" && r.value.contains("response code 3"))
    );
}
#[test]
fn netbios_cancellation_and_unsupported_ipv6_send_no_queries() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let endpoint = Endpoint {
        address: socket.local_addr().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    };
    assert_eq!(
        probe_on(endpoint, Duration::from_millis(1), &mut || false).status,
        "unknown"
    );
    assert_eq!(
        socket.recv_from(&mut [0; 512]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(
        probe_on(
            Endpoint {
                address: "[::1]:137".parse().unwrap(),
                ..endpoint
            },
            Duration::from_millis(1),
            &mut || true
        )
        .status,
        "unknown"
    );
}
