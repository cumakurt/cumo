// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    thread::JoinHandle,
};

const OFFERED_SUITES: [u8; 16] = [
    0x00, 0x2F, 0x00, 0x35, 0x00, 0x3C, 0x00, 0x3D, 0x00, 0x9C, 0x00, 0x9D, 0xC0, 0x13, 0xC0, 0x2F,
];

fn server_hello_message(version: u16, cipher: u16) -> Vec<u8> {
    let mut body = version.to_be_bytes().to_vec();
    body.extend([0x5a; 32]);
    body.push(0);
    body.extend(cipher.to_be_bytes());
    body.push(0);
    let mut message = vec![HANDSHAKE_SERVER_HELLO];
    message.extend((body.len() as u32).to_be_bytes()[1..].to_vec());
    message.extend(body);
    let mut record = vec![RECORD_HANDSHAKE];
    record.extend(TLS10_VERSION.to_be_bytes());
    record.extend((message.len() as u16).to_be_bytes());
    record.extend(message);
    record
}

fn change_cipher_spec_record() -> Vec<u8> {
    vec![RECORD_CCS, 3, 1, 0, 1, CCS_CHANGE_CIPHER_SPEC]
}

fn alert_record(level: u8, description: u8) -> Vec<u8> {
    vec![RECORD_ALERT, 3, 1, 0, 2, level, description]
}

fn read_client_record(stream: &mut TcpStream) -> (u8, u16, Vec<u8>) {
    let mut header = [0; 5];
    stream.read_exact(&mut header).unwrap();
    let version = u16::from_be_bytes([header[1], header[2]]);
    let length = u16::from_be_bytes([header[3], header[4]]) as usize;
    let mut body = vec![0; length];
    stream.read_exact(&mut body).unwrap();
    (header[0], version, body)
}

fn read_client_records(stream: &mut TcpStream) -> [u8; CLIENT_RANDOM_LENGTH] {
    let (content_type, version, body) = read_client_record(stream);
    assert_eq!(content_type, RECORD_HANDSHAKE);
    assert_eq!(version, TLS10_VERSION);
    assert_eq!(body.len(), 59);
    assert_eq!(body[0], HANDSHAKE_CLIENT_HELLO);
    assert_eq!(&body[1..4], &[0, 0, 55]);
    assert_eq!(&body[4..6], &TLS10_VERSION.to_be_bytes());
    let mut random = [0; CLIENT_RANDOM_LENGTH];
    random.copy_from_slice(&body[6..38]);
    assert!(random.iter().any(|byte| *byte != 0));
    assert_eq!(body[38], 0, "session ID must be empty");
    assert_eq!(&body[39..41], &[0, 16], "exactly eight cipher suites");
    assert_eq!(&body[41..57], &OFFERED_SUITES);
    assert_eq!(body[57], 1, "exactly one compression method");
    assert_eq!(body[58], 0, "null compression only");
    assert_eq!(body.len(), 59, "no extensions may follow");

    let (content_type, version, body) = read_client_record(stream);
    assert_eq!(content_type, RECORD_CCS);
    assert_eq!(version, TLS10_VERSION);
    assert_eq!(body, [CCS_CHANGE_CIPHER_SPEC]);

    random
}

fn assert_no_more_client_records(stream: &mut TcpStream) {
    stream
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let mut extra = [0; 5];
    // A reset or timeout is an acceptable end of stream; only readable bytes
    // prove that the client sent a third record.
    if let Ok(count) = stream.read(&mut extra) {
        assert_eq!(
            count, 0,
            "the client sent a third record after ClientHello and ChangeCipherSpec"
        );
    }
}

fn spawn_server(response: Vec<u8>, close_write_side: bool) -> (SocketAddr, JoinHandle<[u8; 32]>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let random = read_client_records(&mut stream);
        stream.write_all(&response).unwrap();
        if close_write_side {
            stream.shutdown(Shutdown::Write).unwrap();
        }
        assert_no_more_client_records(&mut stream);
        random
    });
    (address, server)
}

fn harness(response: Vec<u8>) -> (SocketAddr, JoinHandle<[u8; 32]>) {
    spawn_server(response, false)
}

fn endpoint(address: SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: true,
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn assert_row_limits(row: &ResultRow) {
    assert!(row.evidence.len() <= 1000);
    assert!(row.recommendation.len() <= 300);
    assert!(crate::protocol_checks::validate(std::slice::from_ref(row)));
}

fn assert_error(response: Vec<u8>, expected: Error) {
    let (address, server) = harness(response);
    let result = run(endpoint(address), Duration::from_secs(1), &mut || true);
    assert_eq!(result.err(), Some(expected));
    server.join().unwrap();
}

#[test]
fn early_change_cipher_spec_acceptance_is_observed_without_handshake_completion() {
    let mut response = server_hello_message(TLS10_VERSION, 0x002F);
    response.extend(change_cipher_spec_record());
    let (address, server) = harness(response);
    let row = run(endpoint(address), Duration::from_secs(1), &mut || true).unwrap();
    server.join().unwrap();
    assert_eq!(row.id, "native-ccs-injection");
    assert_eq!(row.title, "Early ChangeCipherSpec acceptance");
    assert_eq!(row.status, "observed");
    assert_eq!(row.severity, "medium");
    assert!(
        row.details["Early ChangeCipherSpec accepted"][0]
            .contains("without receiving ClientKeyExchange or Finished")
    );
    assert_eq!(
        row.details["Selected cipher suite"],
        vec!["TLS_RSA_WITH_AES_128_CBC_SHA (0x002F)"]
    );
    assert!(row.evidence.contains("CVE-2014-0224-class precondition"));
    assert!(row.evidence.contains("not exploitability"));
    assert_row_limits(&row);
}

#[test]
fn first_record_alert_rejection_is_not_assessed_and_does_not_claim_absence() {
    let (address, server) = harness(alert_record(ALERT_LEVEL_FATAL, 40));
    let row = run(endpoint(address), Duration::from_secs(1), &mut || true).unwrap();
    server.join().unwrap();
    assert_eq!(row.status, "not_assessed");
    assert_eq!(row.severity, "info");
    let alert = &row.details["Early alert response"][0];
    assert!(alert.contains("Server rejected an early ChangeCipherSpec with a TLS alert"));
    assert!(alert.contains("level 2"));
    assert!(alert.contains("description 40"));
    assert!(row.evidence.contains("expected hardened behaviour"));
    assert!(row.evidence.contains("does not prove absence"));
    assert_row_limits(&row);
}

#[test]
fn server_hello_then_clean_close_without_change_cipher_spec_is_not_assessed() {
    let (address, server) = spawn_server(server_hello_message(TLS10_VERSION, 0x002F), true);
    let row = run(endpoint(address), Duration::from_secs(1), &mut || true).unwrap();
    server.join().unwrap();
    assert_eq!(row.status, "not_assessed");
    assert_eq!(row.severity, "info");
    assert_eq!(
        row.details["ServerHello assessment"],
        vec!["ServerHello observed without following ChangeCipherSpec"]
    );
    assert!(row.evidence.contains("does not prove absence"));
    assert_row_limits(&row);
}

#[test]
fn truncated_wrong_version_unknown_type_oversize_and_empty_records_are_errors() {
    assert_error(
        vec![RECORD_HANDSHAKE, 3, 1, 0, 64, 2, 0, 0],
        Error::InvalidResponse,
    );
    assert_error(vec![23, 3, 1, 0, 1, 0], Error::InvalidResponse);
    assert_error(
        vec![RECORD_HANDSHAKE, 3, 0, 0, 1, 0],
        Error::InvalidResponse,
    );
    assert_error(vec![RECORD_HANDSHAKE, 3, 1, 0, 0], Error::InvalidResponse);
    assert_error(vec![RECORD_HANDSHAKE, 3, 1, 0x40, 0x01], Error::ByteLimit);
}

#[test]
fn non_unicast_non_tls_and_cancelled_scope_never_connect() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut multicast = endpoint(listener.local_addr().unwrap());
    multicast.address = "239.255.255.250:1900".parse().unwrap();
    assert_eq!(
        run(multicast, Duration::from_secs(1), &mut || panic!(
            "non-unicast endpoint must not be probed"
        ))
        .err(),
        Some(Error::InvalidResponse)
    );

    let mut not_tls = endpoint(listener.local_addr().unwrap());
    not_tls.tls = false;
    assert_eq!(
        run(not_tls, Duration::from_secs(1), &mut || panic!(
            "non-TLS endpoint must not be probed"
        ))
        .err(),
        Some(Error::InvalidResponse)
    );

    assert_eq!(
        run(
            endpoint(listener.local_addr().unwrap()),
            Duration::from_secs(1),
            &mut || false
        )
        .err(),
        Some(Error::Cancelled)
    );
    assert!(listener.accept().is_err());
}

#[test]
fn serialized_row_never_contains_the_fresh_client_random() {
    let mut response = server_hello_message(TLS10_VERSION, 0x0035);
    response.extend(change_cipher_spec_record());
    let (address, server) = harness(response);
    let row = run(endpoint(address), Duration::from_secs(1), &mut || true).unwrap();
    let random = server.join().unwrap();
    let serialized = serde_json::to_string(&row).unwrap();
    let lower = hex_lower(&random);
    assert!(!serialized.contains(&lower));
    assert!(!serialized.contains(&lower.to_uppercase()));
}
