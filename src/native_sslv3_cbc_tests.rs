// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    thread::JoinHandle,
};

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
    record.extend(SSL3_VERSION.to_be_bytes());
    record.extend((message.len() as u16).to_be_bytes());
    record.extend(message);
    record
}

fn alert_record(level: u8, description: u8) -> Vec<u8> {
    vec![RECORD_ALERT, 3, 0, 0, 2, level, description]
}

fn read_client_hello(stream: &mut TcpStream) -> [u8; CLIENT_RANDOM_LENGTH] {
    let mut header = [0; 5];
    stream.read_exact(&mut header).unwrap();
    assert_eq!(header[0], RECORD_HANDSHAKE);
    assert_eq!(&header[1..3], &SSL3_VERSION.to_be_bytes());
    let length = u16::from_be_bytes([header[3], header[4]]) as usize;
    assert_eq!(length, 49);
    let mut body = vec![0; length];
    stream.read_exact(&mut body).unwrap();
    assert_eq!(body[0], HANDSHAKE_CLIENT_HELLO);
    assert_eq!(&body[1..4], &[0, 0, 45]);
    assert_eq!(&body[4..6], &SSL3_VERSION.to_be_bytes());
    let mut random = [0; CLIENT_RANDOM_LENGTH];
    random.copy_from_slice(&body[6..38]);
    assert!(random.iter().any(|byte| *byte != 0));
    assert_eq!(body[38], 0);
    assert_eq!(&body[39..41], &[0, 6]);
    assert_eq!(&body[41..47], &[0x00, 0x0A, 0x00, 0x2F, 0x00, 0x35]);
    assert_eq!(body[47], 1);
    assert_eq!(body[48], 0);
    assert_eq!(body.len(), 49);
    random
}

fn assert_no_more_bytes(stream: &mut TcpStream) {
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut extra = [0; 1];
    match stream.read(&mut extra) {
        Ok(0) => {}
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) => {}
        _ => panic!("the client sent bytes after the single ClientHello record"),
    }
}

fn harness(response: Vec<u8>) -> (std::net::SocketAddr, JoinHandle<[u8; 32]>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let random = read_client_hello(&mut stream);
        stream.write_all(&response).unwrap();
        assert_no_more_bytes(&mut stream);
        random
    });
    (address, server)
}

fn endpoint(address: std::net::SocketAddr) -> Endpoint<'static> {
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

#[test]
fn offered_sslv3_cbc_suite_is_observed_without_handshake_completion() {
    let (address, server) = harness(server_hello_message(SSL3_VERSION, 0x002F));
    let row = run(endpoint(address), Duration::from_secs(1), &mut || true).unwrap();
    server.join().unwrap();
    assert_eq!(row.status, "observed");
    assert_eq!(row.severity, "info");
    assert_eq!(row.id, "native-sslv3-cbc");
    assert_eq!(
        row.details["Selected protocol version"],
        vec!["SSL 3.0 (0x0300)"]
    );
    assert_eq!(
        row.details["Selected cipher suite"],
        vec!["TLS_RSA_WITH_AES_128_CBC_SHA (0x002F)"]
    );
    assert!(row.evidence.len() <= 1000);
    assert!(row.recommendation.len() <= 300);
    assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
}

#[test]
fn fatal_alert_rejection_is_not_assessed_and_does_not_claim_absence() {
    let (address, server) = harness(alert_record(ALERT_LEVEL_FATAL, 40));
    let row = run(endpoint(address), Duration::from_secs(1), &mut || true).unwrap();
    server.join().unwrap();
    assert_eq!(row.status, "not_assessed");
    assert_eq!(row.severity, "info");
    assert!(row.evidence.len() <= 1000);
    assert!(
        row.evidence
            .contains("does not prove absence of SSLv3 elsewhere")
    );
    assert!(row.details["Legacy alert response"][0].contains("description 40"));
    assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
}

#[test]
fn warning_alert_before_server_hello_is_bounded_and_continued() {
    let mut response = alert_record(ALERT_LEVEL_WARNING, 90);
    response.extend(server_hello_message(SSL3_VERSION, 0x000A));
    let (address, server) = harness(response);
    let row = run(endpoint(address), Duration::from_secs(1), &mut || true).unwrap();
    server.join().unwrap();
    assert_eq!(row.status, "observed");
    assert_eq!(
        row.details["Selected cipher suite"],
        vec!["TLS_RSA_WITH_3DES_EDE_CBC_SHA (0x000A)"]
    );
}

#[test]
fn newer_protocol_version_is_not_assessed() {
    let (address, server) = harness(server_hello_message(0x0301, 0x002F));
    let row = run(endpoint(address), Duration::from_secs(1), &mut || true).unwrap();
    server.join().unwrap();
    assert_eq!(row.status, "not_assessed");
    assert_eq!(row.severity, "info");
    assert!(row.details["ServerHello assessment"][0].contains("0x0301"));
    assert!(row.evidence.len() <= 1000);
    assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
}

#[test]
fn unoffered_cipher_selection_is_not_assessed() {
    let (address, server) = harness(server_hello_message(SSL3_VERSION, 0x009C));
    let row = run(endpoint(address), Duration::from_secs(1), &mut || true).unwrap();
    server.join().unwrap();
    assert_eq!(row.status, "not_assessed");
    assert_eq!(row.severity, "info");
    let assessment = &row.details["ServerHello assessment"][0];
    assert!(assessment.contains("0x009C"));
    assert!(assessment.contains("was not offered"));
    assert!(row.evidence.len() <= 1000);
    assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
}

#[test]
fn truncated_oversize_and_malformed_replies_are_errors() {
    let (address, server) = harness(vec![RECORD_HANDSHAKE, 3, 0, 0, 64, 2, 0, 0]);
    assert!(matches!(
        run(endpoint(address), Duration::from_secs(1), &mut || true),
        Err(Error::InvalidResponse)
    ));
    server.join().unwrap();

    let (address, server) = harness(vec![RECORD_HANDSHAKE, 3, 0, 0x40, 0x01]);
    assert!(matches!(
        run(endpoint(address), Duration::from_secs(1), &mut || true),
        Err(Error::ByteLimit)
    ));
    server.join().unwrap();

    let hello = server_hello_message(SSL3_VERSION, 0x002F);
    assert!(classify(RECORD_HANDSHAKE, &[HANDSHAKE_CLIENT_HELLO, 0, 0, 0]).is_err());
    assert!(classify(RECORD_HANDSHAKE, &hello[5..20]).is_err());
    assert!(classify(23, &hello[5..]).is_err());
    assert!(classify(RECORD_ALERT, &[ALERT_LEVEL_FATAL]).is_err());
    assert!(classify(RECORD_ALERT, &[3, 40]).is_err());
    let mut compressed = hello.clone();
    compressed[46] = 1;
    assert!(classify(RECORD_HANDSHAKE, &compressed[5..]).is_err());
}

#[test]
fn non_unicast_and_cancelled_scope_never_connect() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut multicast = endpoint(listener.local_addr().unwrap());
    multicast.address = "239.255.255.250:1900".parse().unwrap();
    assert!(matches!(
        run(multicast, Duration::from_secs(1), &mut || panic!(
            "non-unicast endpoint must not be probed"
        )),
        Err(Error::InvalidResponse)
    ));
    assert!(matches!(
        run(
            endpoint(listener.local_addr().unwrap()),
            Duration::from_secs(1),
            &mut || false
        ),
        Err(Error::Cancelled)
    ));
    assert!(listener.accept().is_err());
}

#[test]
fn serialized_row_never_contains_the_fresh_client_random() {
    let (address, server) = harness(server_hello_message(SSL3_VERSION, 0x0035));
    let row = run(endpoint(address), Duration::from_secs(1), &mut || true).unwrap();
    let random = server.join().unwrap();
    let serialized = serde_json::to_string(&row).unwrap();
    let lower = hex_lower(&random);
    assert!(!serialized.contains(&lower));
    assert!(!serialized.contains(&lower.to_uppercase()));
}
