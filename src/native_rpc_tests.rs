// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn words(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|word| word.to_be_bytes()).collect()
}
fn text(bytes: &mut Vec<u8>, value: &str) {
    bytes.extend((value.len() as u32).to_be_bytes());
    bytes.extend(value.as_bytes());
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }
}
fn response(id: u32, version: u32) -> Vec<u8> {
    let mut bytes = words(&[id, 1, 0, 0, 0, 0, 1, 100003, 4]);
    if version == 2 {
        bytes.extend(words(&[6, 2049]));
    } else {
        text(&mut bytes, "tcp6");
        text(&mut bytes, "2001:db8::1.8.1");
        text(&mut bytes, "private-owner");
    }
    bytes.extend(words(&[0]));
    bytes
}
#[test]
fn rpc_dumps_require_complete_correlated_xdr_and_discard_verifier_and_owner() {
    for version in [2, 3, 4] {
        let bytes = response(42, version);
        let Reply::Mappings(mappings) = parse(42, version, &bytes).unwrap() else {
            panic!("expected registrations")
        };
        assert_eq!(mappings.len(), 1);
        assert!(mappings[0].contains("100003"));
        assert!(!mappings[0].contains("private-owner"));
        for end in 0..bytes.len() {
            assert!(parse(42, version, &bytes[..end]).is_err());
        }
        assert!(parse(43, version, &bytes).is_err());
        let mut trailing = bytes.clone();
        trailing.extend([0; 4]);
        assert!(parse(42, version, &trailing).is_err());
    }
    let Reply::Mappings(empty) = parse(42, 2, &words(&[42, 1, 0, 0, 0, 0, 0])).unwrap() else {
        panic!()
    };
    assert!(empty.is_empty());
    for invalid in [
        words(&[42, 1, 0, 0, 0, 0, 2]),
        words(&[42, 1, 0, 0, 401]),
        words(&[42, 1, 0, 0, 0, 2, 4, 2]),
        words(&[42, 1, 0, 0, 0, 0, 1, 100003, 4, 6, 65536, 0]),
        words(&[42, 1, 0, 0, 0, 6]),
    ] {
        assert!(parse(42, 2, &invalid).is_err());
    }
    let mut invalid = words(&[42, 1, 0, 0, 1]);
    invalid.extend([1, 0, 1, 0]);
    invalid.extend(words(&[0, 0]));
    assert!(parse(42, 2, &invalid).is_err());
    let mut oversized = words(&[42, 1, 0, 0, 0, 0]);
    for _ in 0..129 {
        oversized.extend(words(&[1, 100003, 4, 6, 2049]));
    }
    oversized.extend(words(&[0]));
    assert_eq!(parse(42, 2, &oversized).unwrap_err(), Error::ByteLimit);
    let mut invalid = response(42, 4);
    let position = invalid
        .windows(b"2001:db8::1.8.1".len())
        .position(|w| w == b"2001:db8::1.8.1")
        .unwrap();
    invalid[position + 11] = b'9';
    invalid[position + 12] = b'9';
    invalid[position + 13] = b'9';
    assert!(parse(42, 4, &invalid).is_err());
}
#[test]
fn rpc_fallback_only_follows_explicit_unavailability_and_empty_is_explicit() {
    let mut versions = Vec::new();
    let result = assess(
        |id, version| {
            versions.push(version);
            if version != 2 {
                Ok(words(&[id, 1, 0, 0, 0, 2, 2, 2]))
            } else {
                Ok(words(&[id, 1, 0, 0, 0, 0, 0]))
            }
        },
        7,
    )
    .unwrap();
    assert_eq!(versions, [4, 3, 2]);
    assert_eq!(result.status, "observed");
    assert!(result.details["Registrations"][0].contains("no registrations"));
    assert!(crate::protocol_checks::validate(&[result]));
    for reply in [Some(vec![1, 1, 7]), Some(vec![0, 0, 0, 5]), None] {
        let mut calls = 0;
        let result = assess(
            |id, _| {
                calls += 1;
                if let Some(reply) = &reply {
                    let mut bytes = words(&[id, 1]);
                    bytes.extend(words(reply));
                    Ok(bytes)
                } else {
                    Err(Error::Deadline)
                }
            },
            1,
        )
        .unwrap();
        assert_eq!(calls, 1);
        assert_eq!(result.status, "not_assessed");
        assert!(!result.details.contains_key("Registrations"));
    }
}
#[test]
fn tcp_mapper_inventory_uses_only_dump_and_handles_record_fragments() {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut header = [0; 4];
        socket.read_exact(&mut header).unwrap();
        assert_eq!(u32::from_be_bytes(header), 0x8000_0028);
        let mut bytes = [0; 40];
        socket.read_exact(&mut bytes).unwrap();
        let id = u32::from_be_bytes(bytes[..4].try_into().unwrap());
        assert_eq!(bytes.to_vec(), request(id, 4));
        let reply = response(id, 4);
        let split = 17;
        socket.write_all(&(split as u32).to_be_bytes()).unwrap();
        socket.write_all(&reply[..split]).unwrap();
        socket
            .write_all(&((reply.len() - split) as u32 | 0x8000_0000).to_be_bytes())
            .unwrap();
        socket.write_all(&reply[split..]).unwrap();
    });
    let result = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_millis(500),
        &mut || true,
    )
    .unwrap();
    server.join().unwrap();
    assert_eq!(result.status, "observed");
    assert!(crate::protocol_checks::validate(&[result]));
}
#[test]
fn udp_mapper_inventory_matches_transaction_and_never_follows_registrations() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut bytes = [0; 128];
        let (size, peer) = socket.recv_from(&mut bytes).unwrap();
        let id = u32::from_be_bytes(bytes[..4].try_into().unwrap());
        assert_eq!(&bytes[..size], request(id, 4));
        socket
            .send_to(&response(id.wrapping_add(1), 4), peer)
            .unwrap();
        socket.send_to(&response(id, 4), peer).unwrap();
    });
    let result = udp(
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
    assert_eq!(result.status, "responded");
    assert!(
        result
            .records
            .iter()
            .any(|r| r.value.contains("2001:db8::1.8.1"))
    );
    assert!(
        crate::advanced::validate_report(&crate::advanced::Report {
            udp: vec![result],
            ..Default::default()
        })
        .is_ok()
    );
}
#[test]
fn rpc_cancellation_sends_no_dump_request() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let result = udp(
        Endpoint {
            address: socket.local_addr().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_millis(1),
        &mut || false,
    );
    assert_eq!(result.status, "unknown");
    assert!(socket.recv_from(&mut [0; 8]).is_err());
}
