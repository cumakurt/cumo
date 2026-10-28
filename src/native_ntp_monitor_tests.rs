// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    net::UdpSocket,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

// Encode fixtures independently of the production decoder.
fn record(index: u8, v6: bool, big_endian_flag: bool) -> Vec<u8> {
    let mut bytes = vec![0; 72];
    bytes[0..4].copy_from_slice(&15u32.to_be_bytes());
    bytes[4..8].copy_from_slice(&7u32.to_be_bytes());
    bytes[12..16].copy_from_slice(&123u32.to_be_bytes());
    bytes[16..20].copy_from_slice(&[192, 0, 2, index]);
    bytes[20..24].copy_from_slice(&[198, 51, 100, 3]);
    bytes[24..28].copy_from_slice(&1u32.to_be_bytes());
    bytes[28..30].copy_from_slice(&49123u16.to_be_bytes());
    bytes[30..32].copy_from_slice(&[3, 4]);
    if v6 {
        bytes[if big_endian_flag { 35 } else { 32 }] = 1;
        bytes[40..56]
            .copy_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, index]);
        bytes[56..72].copy_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 99]);
    }
    bytes
}
fn response(sequence: u8, more: bool, records: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = vec![if more { 0xd7 } else { 0x97 }, sequence, 3, 42];
    bytes.extend((records.len() as u16).to_be_bytes());
    bytes.extend(72u16.to_be_bytes());
    for record in records {
        bytes.extend(record);
    }
    bytes
}
fn endpoint(address: std::net::SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}
fn server_socket() -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    socket
}
fn request(socket: &UdpSocket) -> std::net::SocketAddr {
    let mut bytes = [0; 1024];
    let (size, source) = socket.recv_from(&mut bytes).unwrap();
    assert_eq!(size, 48);
    assert_eq!(&bytes[..4], &[0x17, 0, 3, 42]);
    assert_eq!(&bytes[4..48], &[0; 44]);
    source
}
fn exchange(replies: Vec<Vec<u8>>) -> Result<ResultRow, Error> {
    let socket = server_socket();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let source = request(&socket);
        for reply in replies {
            socket.send_to(&reply, source).unwrap();
        }
        socket
            .set_read_timeout(Some(Duration::from_millis(80)))
            .unwrap();
        assert!(
            socket.recv_from(&mut [0; 1024]).is_err(),
            "No retry or returned-address request is allowed"
        );
    });
    let result = query(endpoint(address), Duration::from_millis(70), &mut || true);
    server.join().unwrap();
    result
}

#[test]
fn actual_one_request_inventory_decodes_ipv4_and_both_legacy_ipv6_flag_orders() {
    let row = exchange(vec![
        response(0, true, &[record(11, false, false)]),
        response(1, false, &[record(12, true, false), record(13, true, true)]),
    ])
    .unwrap();
    assert_eq!(row.id, "native-ntp-monlist");
    assert_eq!(row.status, "observed");
    assert_eq!(row.severity, "info");
    assert_eq!(row.details["Validated monitor packets"], ["2"]);
    let entries = &row.details["Unverified client advertisements"];
    assert_eq!(entries.len(), 3);
    assert!(entries[0].contains("client=192.0.2.11; source_port=49123"));
    assert!(
        entries[0].contains(
            "destination=198.51.100.3; packets=123; last_seen_seconds=7; mode=3; version=4"
        )
    );
    assert!(entries[1].contains("client=2001:db8::c;"));
    assert!(entries[2].contains("client=2001:db8::d;"));
    assert!(!entries[1].contains("192.0.2.12"));
    assert!(row.details["Inventory boundary"][0].contains("Terminal"));
    assert!(crate::protocol_checks::validate(&[row]));
}

#[test]
fn explicit_legacy_errors_are_not_client_inventory_or_vulnerability_findings() {
    for code in [1u8, 2, 3, 4, 7] {
        let row = exchange(vec![vec![0x97, 0, 3, 42, code << 4, 0, 0, 0]]).unwrap();
        assert_eq!(row.status, "not_assessed");
        assert_eq!(row.details["Legacy monitor error"], [code.to_string()]);
        assert!(!row.details.contains_key("Unverified client advertisements"));
    }
}

#[test]
fn headers_error_semantics_counts_authentication_and_lengths_are_strict() {
    let valid = response(0, false, &[record(1, false, false)]);
    for (offset, value) in [
        (0, 0x17),
        (0, 0x9f),
        (0, 0x96),
        (1, 0x80),
        (1, 1),
        (2, 2),
        (3, 41),
        (4, 0x10),
        (5, 2),
        (5, 0),
        (6, 0x10),
        (7, 32),
    ] {
        let mut malformed = valid.clone();
        malformed[offset] = value;
        assert!(
            matches!(exchange(vec![malformed]), Err(Error::InvalidResponse)),
            "offset={offset} value={value}"
        );
    }
    for length in [0, 7, 8, 79, 81, 509] {
        let mut malformed = valid.clone();
        malformed.resize(length, 0);
        assert!(
            matches!(exchange(vec![malformed]), Err(Error::InvalidResponse)),
            "length={length}"
        );
    }
    for bad in [
        vec![0xd7, 0, 3, 42, 0x40, 0, 0, 0],
        vec![0x97, 0, 3, 42, 0x50, 0, 0, 0],
        vec![0x97, 0, 3, 42, 0x40, 0, 0, 72],
    ] {
        assert!(matches!(exchange(vec![bad]), Err(Error::InvalidResponse)));
    }
}

#[test]
fn malformed_record_invalidates_its_entire_packet() {
    for (offset, value) in [(30, 0), (30, 8), (31, 0), (31, 5), (32, 2)] {
        let mut bad = record(2, false, false);
        bad[offset] = value;
        assert!(matches!(
            exchange(vec![response(0, false, &[record(1, false, false), bad])]),
            Err(Error::InvalidResponse)
        ));
    }
}

#[test]
fn repeated_gapped_or_malformed_later_packets_preserve_only_prior_verified_records() {
    for later in [
        response(0, false, &[record(2, false, false)]),
        response(2, false, &[record(2, false, false)]),
        vec![0x97, 1, 3, 42, 0x40, 0, 0, 0],
    ] {
        let row = exchange(vec![response(0, true, &[record(1, false, false)]), later]).unwrap();
        assert_eq!(row.status, "observed");
        assert_eq!(row.details["Validated monitor packets"], ["1"]);
        assert_eq!(row.details["Unverified client advertisements"].len(), 1);
        assert!(row.details["Inventory boundary"][0].contains("incomplete"));
    }
}

#[test]
fn maximum_packets_entries_and_incomplete_more_flag_are_bounded_without_retry() {
    let mut replies = Vec::new();
    for sequence in 0..8 {
        let records = (0..6)
            .map(|index| record(1 + sequence * 6 + index, false, false))
            .collect::<Vec<_>>();
        replies.push(response(sequence, true, &records));
    }
    let row = exchange(replies).unwrap();
    assert_eq!(row.status, "observed");
    assert_eq!(row.details["Validated monitor packets"], ["8"]);
    assert_eq!(row.details["Unverified client advertisements"].len(), 48);
    assert!(row.details["Inventory boundary"][0].contains("Packet cap"));
    assert!(crate::protocol_checks::validate(&[row]));
    assert!(matches!(
        exchange(vec![vec![0; 8193]]),
        Err(Error::ByteLimit)
    ));
}

#[test]
fn silent_peer_deadline_and_partial_snapshot_timeout_are_explicit() {
    for partial in [false, true] {
        let socket = server_socket();
        let address = socket.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let source = request(&socket);
            if partial {
                socket
                    .send_to(&response(0, true, &[record(1, false, false)]), source)
                    .unwrap();
            }
            socket
                .set_read_timeout(Some(Duration::from_millis(200)))
                .unwrap();
            assert!(socket.recv_from(&mut [0; 1024]).is_err());
        });
        let started = Instant::now();
        let result = query(endpoint(address), Duration::from_millis(20), &mut || true);
        assert!(started.elapsed() < Duration::from_millis(500));
        if partial {
            let row = result.unwrap();
            assert_eq!(row.details["Unverified client advertisements"].len(), 1);
            assert!(row.details["Inventory boundary"][0].contains("budget expired"));
        } else {
            assert!(matches!(result, Err(Error::Deadline)));
        }
        server.join().unwrap();
    }
}

#[test]
fn alternate_source_is_ignored_and_cancellation_stops_the_wait() {
    let socket = server_socket();
    let address = socket.local_addr().unwrap();
    let received = Arc::new(AtomicBool::new(false));
    let flag = received.clone();
    let server = std::thread::spawn(move || {
        let source = request(&socket);
        let other = server_socket();
        other
            .send_to(&response(0, false, &[record(1, false, false)]), source)
            .unwrap();
        flag.store(true, Ordering::SeqCst);
        socket
            .set_read_timeout(Some(Duration::from_millis(150)))
            .unwrap();
        assert!(socket.recv_from(&mut [0; 1024]).is_err());
    });
    let started = Instant::now();
    assert!(matches!(
        query(endpoint(address), Duration::from_secs(1), &mut || !received
            .load(Ordering::SeqCst)),
        Err(Error::Cancelled)
    ));
    assert!(started.elapsed() < Duration::from_millis(500));
    server.join().unwrap();
}

#[test]
fn cancelled_nonunicast_and_tls_profiles_never_send() {
    let socket = server_socket();
    let address = socket.local_addr().unwrap();
    assert!(matches!(
        query(endpoint(address), Duration::from_secs(1), &mut || false),
        Err(Error::Cancelled)
    ));
    assert!(matches!(
        query(
            Endpoint {
                tls: true,
                ..endpoint(address)
            },
            Duration::from_secs(1),
            &mut || true
        ),
        Err(Error::InvalidResponse)
    ));
    for address in ["255.255.255.255:123", "224.0.0.1:123", "0.0.0.0:123"] {
        assert!(matches!(
            query(
                endpoint(address.parse().unwrap()),
                Duration::from_secs(1),
                &mut || true
            ),
            Err(Error::InvalidResponse)
        ));
    }
    socket
        .set_read_timeout(Some(Duration::from_millis(60)))
        .unwrap();
    assert!(socket.recv_from(&mut [0; 1024]).is_err());
}
