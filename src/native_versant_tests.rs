// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::Write,
    net::{SocketAddr, TcpListener},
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

fn configure(socket: &std::net::TcpStream) {
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
}

fn put(record: &mut [u8], offset: usize, value: &[u8]) {
    record[offset..offset + value.len()].copy_from_slice(value);
}

fn database_record(
    size: usize,
    name: &[u8],
    owner: &[u8],
    created: &[u8],
    version: &[u8],
) -> Vec<u8> {
    let mut record = vec![0u8; size];
    put(&mut record, NAME_OFFSET, name);
    put(&mut record, OWNER_OFFSET, owner);
    put(&mut record, CREATED_OFFSET, created);
    put(&mut record, VERSION_OFFSET, version);
    record
}

fn response(count: u32, size: u32, records: &[Vec<u8>]) -> Vec<u8> {
    let mut body = vec![0u8; PREAMBLE_SIZE];
    body.extend_from_slice(&count.to_be_bytes());
    body.extend_from_slice(&size.to_be_bytes());
    for record in records {
        assert_eq!(record.len(), size as usize);
        body.extend_from_slice(record);
    }
    body
}

fn assert_request(request: &[u8], address: SocketAddr) {
    assert_eq!(request.len(), REQUEST_SIZE);
    assert_eq!(&request[..REQUEST_HEADER.len()], &REQUEST_HEADER);
    assert_eq!(&request[36..50], COMMAND);
    assert_eq!(&request[50..55], b"cumo\0");
    assert_eq!(&request[55..61], CLIENT_VERSION);
    assert_eq!(&request[61..64], &[0, 0, 0]);
    assert_eq!(&request[64..80], &REQUEST_TRAILER);
    let peer = format!("{}:{}", address.ip(), address.port());
    let mut at = 80;
    assert_eq!(&request[at..at + peer.len()], peer.as_bytes());
    at += peer.len();
    assert_eq!(request[at], 0);
    at += 1;
    assert_eq!(&request[at..at + 10], &[0; 10]);
    at += 10;
    assert_eq!(&request[at..at + ARGUMENT.len()], ARGUMENT);
    at += ARGUMENT.len();
    assert!(request[at..].iter().all(|byte| *byte == 0));
}

fn fixture(body: Vec<u8>) -> Vec<ResultRow> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        configure(&socket);
        assert_request(
            &crate::native_transport_fixture::bytes(&mut socket, REQUEST_SIZE),
            address,
        );
        socket.write_all(&body).unwrap();
        crate::native_transport_fixture::finish(socket);
        // The pinned request must be the only connection; no OBE port or
        // server-advertised endpoint may be followed.
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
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
    assert!(rows[0].evidence.len() <= 1024);
}

#[test]
fn complete_reference_record_layout_yields_database_names_and_versions_only() {
    let records = [
        database_record(
            1024,
            b"FirstDB",
            b"Administrator",
            b"Sat Mar 03 12:00:02 2012\n",
            b"8.0.2",
        ),
        database_record(
            1024,
            b"SecondDB",
            b"db_owner",
            b"Sat Mar 03 03:44:10 2012\n",
            b"8.0.1",
        ),
    ];
    let rows = fixture(response(2, 1024, &records));
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].severity, "info");
    assert_eq!(rows[0].details["Validated database records"], ["2"]);
    assert_eq!(
        rows[0].details["Advertised databases"],
        [
            "FirstDB; advertised version: 8.0.2 (unverified advertisement)",
            "SecondDB; advertised version: 8.0.1 (unverified advertisement)",
        ]
    );
    assert!(rows[0].details.contains_key("Discarded record fields"));
    assert!(rows[0].details.contains_key("Deferred reference fields"));
    let serialized = serde_json::to_string(&rows).unwrap();
    assert!(!serialized.contains("Administrator"));
    assert!(!serialized.contains("db_owner"));
    assert!(!serialized.contains("Sat Mar 03"));
    assert!(!serialized.contains("C:\\"));
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn display_is_bounded_but_the_full_count_is_reported() {
    let records: Vec<_> = (0..20)
        .map(|index| {
            database_record(
                1024,
                format!("db{index}").as_bytes(),
                b"owner",
                b"Sun Mar 04 02:20:21 2012\n",
                b"8.0.2",
            )
        })
        .collect();
    let rows = fixture(response(20, 1024, &records));
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["Validated database records"], ["20"]);
    assert_eq!(
        rows[0].details["Advertised databases"].len(),
        DISPLAY_RECORDS
    );
    assert!(rows[0].details["Display limit"][0].contains("First 16 of 20"));
}

#[test]
fn truncated_or_malformed_responses_never_produce_a_partial_success() {
    let mut missing_nul = vec![0u8; 1024];
    missing_nul[VERSION_OFFSET..VERSION_OFFSET + 6].copy_from_slice(b"8.0.2\0");
    for byte in &mut missing_nul[NAME_OFFSET..OWNER_OFFSET] {
        *byte = b'A';
    }
    let mut control_name = vec![0u8; 1024];
    put(&mut control_name, NAME_OFFSET, b"bad\x01name");
    put(&mut control_name, VERSION_OFFSET, b"8.0.2");
    let mut empty_version = vec![0u8; 1024];
    put(&mut empty_version, NAME_OFFSET, b"db");
    let mut missing_owner_nul = vec![0u8; 1024];
    put(&mut missing_owner_nul, NAME_OFFSET, b"db");
    put(&mut missing_owner_nul, VERSION_OFFSET, b"8.0.2");
    for byte in &mut missing_owner_nul[OWNER_OFFSET..CREATED_OFFSET] {
        *byte = b'B';
    }
    let cases = [
        vec![],
        vec![0u8; PREAMBLE_SIZE],
        response(0, 1024, &[]),
        response(65, 1024, &[]),
        response(1, 1024, &[]),
        response(1, 663, &[vec![0u8; 663]]),
        response(1, 4097, &[vec![0u8; 4097]]),
        response(64, 4096, &[]),
        response(1, 1024, &[missing_nul]),
        response(1, 1024, &[control_name]),
        response(1, 1024, &[empty_version]),
        response(1, 1024, &[missing_owner_nul]),
    ];
    for body in cases {
        let rows = fixture(body);
        assert_not_assessed(&rows);
    }
}

#[test]
fn cancellation_before_network_never_connects() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let rows = run(endpoint(address), Duration::from_secs(1), &mut || false);
    assert!(rows.is_empty());
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn non_unicast_and_tls_endpoints_are_rejected_before_network() {
    for (address, tls) in [
        ("224.0.0.251:5019".parse().unwrap(), false),
        ("0.0.0.0:5019".parse().unwrap(), false),
        ("127.0.0.1:1".parse().unwrap(), true),
    ] {
        let rows = run(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls,
            },
            Duration::from_secs(1),
            &mut || true,
        );
        assert_not_assessed(&rows);
        assert!(rows[0].details["Assessment"][0].contains("rejected before transport"));
    }
}
