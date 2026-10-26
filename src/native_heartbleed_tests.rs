// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    thread::JoinHandle,
};

const OVER_READ_SENTINEL: &[u8] = b"SECRET-MEMORY-CONTENT";

fn handshake_record(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut message = vec![kind];
    message.extend((body.len() as u32).to_be_bytes()[1..].to_vec());
    message.extend(body);
    let mut record = vec![RECORD_HANDSHAKE, 3, 3];
    record.extend((message.len() as u16).to_be_bytes());
    record.extend(message);
    record
}

fn server_hello_record(heartbeat: Option<u8>) -> Vec<u8> {
    let mut body = TLS12_VERSION.to_be_bytes().to_vec();
    body.extend([0x5a; CLIENT_RANDOM_LENGTH]);
    body.push(0); // Empty session ID.
    body.extend(0x002F_u16.to_be_bytes());
    body.push(0); // Null compression.
    if let Some(mode) = heartbeat {
        body.extend(5u16.to_be_bytes());
        body.extend(EXTENSION_HEARTBEAT.to_be_bytes());
        body.extend(1u16.to_be_bytes());
        body.push(mode);
    }
    handshake_record(HANDSHAKE_SERVER_HELLO, &body)
}

fn server_hello_done() -> Vec<u8> {
    handshake_record(HANDSHAKE_SERVER_HELLO_DONE, &[])
}

fn alert_record(level: u8, description: u8) -> Vec<u8> {
    vec![RECORD_ALERT, 3, 3, 0, 2, level, description]
}

fn heartbeat_response(payload: &[u8], padding: &[u8]) -> Vec<u8> {
    let mut body = vec![HEARTBEAT_RESPONSE];
    body.extend((payload.len() as u16).to_be_bytes());
    body.extend(payload);
    body.extend(padding);
    let mut record = vec![RECORD_HEARTBEAT, 3, 3];
    record.extend((body.len() as u16).to_be_bytes());
    record.extend(body);
    record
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

fn assert_client_hello(stream: &mut TcpStream) -> [u8; CLIENT_RANDOM_LENGTH] {
    let (content_type, version, body) = read_client_record(stream);
    assert_eq!(content_type, RECORD_HANDSHAKE);
    assert_eq!(version, TLS10_VERSION);
    assert_eq!(body[0], HANDSHAKE_CLIENT_HELLO);
    let declared = u32::from_be_bytes([0, body[1], body[2], body[3]]) as usize;
    assert_eq!(declared, body.len() - 4);
    assert_eq!(&body[4..6], &TLS12_VERSION.to_be_bytes());
    let mut random = [0; CLIENT_RANDOM_LENGTH];
    random.copy_from_slice(&body[6..38]);
    assert!(random.iter().any(|byte| *byte != 0));
    assert_eq!(body[38], 0, "session ID must be empty");
    assert_eq!(
        &body[39..41],
        &((CIPHER_SUITES.len() * 2) as u16).to_be_bytes()
    );
    let mut cursor = 41 + CIPHER_SUITES.len() * 2;
    assert_eq!(body[cursor], 1, "exactly one compression method");
    assert_eq!(body[cursor + 1], 0, "null compression only");
    cursor += 2;
    let extension_length = u16::from_be_bytes([body[cursor], body[cursor + 1]]) as usize;
    assert_eq!(
        extension_length, 23,
        "only selected DNS SNI and heartbeat are offered"
    );
    assert_eq!(cursor + 2 + extension_length, body.len());
    assert_eq!(
        &body[cursor + 2..cursor + 20],
        b"\x00\x00\x00\x0e\x00\x0c\x00\x00\x09localhost"
    );
    cursor += 18;
    assert_eq!(
        &body[cursor + 2..cursor + 4],
        &EXTENSION_HEARTBEAT.to_be_bytes()
    );
    assert_eq!(&body[cursor + 4..cursor + 6], &1u16.to_be_bytes());
    assert_eq!(body[cursor + 6], HEARTBEAT_MODE_ALLOWED);
    random
}

fn assert_heartbeat_request(stream: &mut TcpStream, version: u16) -> Vec<u8> {
    let (content_type, record_version, body) = read_client_record(stream);
    assert_eq!(content_type, RECORD_HEARTBEAT);
    assert_eq!(record_version, version);
    assert_eq!(body[0], HEARTBEAT_REQUEST);
    let declared = u16::from_be_bytes([body[1], body[2]]) as usize;
    assert_eq!(declared, HEARTBEAT_DECLARED_LENGTH);
    assert_eq!(
        declared + 2,
        body.len(),
        "declared payload_length must be one byte past the record body"
    );
    assert_eq!(&body[3..3 + HEARTBEAT_PAYLOAD.len()], &HEARTBEAT_PAYLOAD);
    body[3..].to_vec()
}

fn assert_no_further_records(stream: &mut TcpStream) {
    stream
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let mut extra = [0; 5];
    // A reset, timeout or clean close is an acceptable end of stream; readable
    // bytes prove that the client sent an unrequested further record.
    if let Ok(count) = stream.read(&mut extra) {
        assert_eq!(count, 0, "the client sent a further record");
    }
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

/// One assertable server exchange: read the ClientHello, send `response`, then
/// prove the client sent nothing further.
fn exchange(response: Vec<u8>) -> (SocketAddr, JoinHandle<[u8; CLIENT_RANDOM_LENGTH]>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let random = assert_client_hello(&mut stream);
        stream.write_all(&response).unwrap();
        assert_no_further_records(&mut stream);
        random
    });
    (address, server)
}

fn assert_error(response: Vec<u8>, expected: Error) {
    let (address, server) = exchange(response);
    let result = run(endpoint(address), Duration::from_secs(1), &mut || true);
    assert_eq!(result.err(), Some(expected));
    server.join().unwrap();
}

#[test]
fn oversized_heartbeat_echo_is_a_qualified_indicator_and_memory_bytes_are_not_retained() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let random = assert_client_hello(&mut stream);
        let mut response = server_hello_record(Some(HEARTBEAT_MODE_ALLOWED));
        response.extend(server_hello_done());
        stream.write_all(&response).unwrap();
        let mut echo = assert_heartbeat_request(&mut stream, TLS12_VERSION);
        echo.push(OVER_READ_SENTINEL[0]);
        stream
            .write_all(&heartbeat_response(&echo, &[0xab; 16]))
            .unwrap();
        assert_no_further_records(&mut stream);
        random
    });
    let row = run(endpoint(address), Duration::from_secs(1), &mut || true).unwrap();
    let random = server.join().unwrap();

    assert_eq!(row.id, "native-ssl-heartbleed");
    assert_eq!(row.title, "Oversized TLS heartbeat echo (Heartbleed-class)");
    assert_eq!(row.status, "risk_indicator");
    assert_eq!(row.severity, "high");
    assert!(row.details["Heartbeat response"][0].contains("oversized echo observed"));
    assert_eq!(row.details["Negotiated protocol"], vec!["0x0303"]);
    assert!(row.evidence.contains("CVE-2014-0160-class"));
    assert!(row.evidence.contains("not proof of key compromise"));
    assert_row_limits(&row);

    let serialized = serde_json::to_string(&row).unwrap();
    assert!(!serialized.contains("SECRET-MEMORY-CONTENT"));
    let lower = hex_lower(&random);
    assert!(!serialized.contains(&lower));
    assert!(!serialized.contains(&lower.to_uppercase()));
}

#[test]
fn heartbeat_extension_absence_and_peer_not_allowed_send_no_probe() {
    for (mode, expected) in [
        (None, "did not advertise the heartbeat extension"),
        (
            Some(HEARTBEAT_MODE_NOT_ALLOWED),
            "advertised peer_not_allowed_to_send",
        ),
    ] {
        let mut response = server_hello_record(mode);
        response.extend(server_hello_done());
        let (address, server) = exchange(response);
        let row = run(endpoint(address), Duration::from_secs(1), &mut || true).unwrap();
        server.join().unwrap();
        assert_eq!(row.status, "not_assessed");
        assert_eq!(row.severity, "info");
        assert!(
            row.details["Heartbeat extension"][0].contains(expected),
            "{:?}",
            row.details
        );
        assert!(row.evidence.contains("not proof"));
        assert_row_limits(&row);
    }
}

#[test]
fn handshake_alert_and_incomplete_handshake_are_not_assessed() {
    let (address, server) = exchange(alert_record(ALERT_LEVEL_FATAL, 40));
    let row = run(endpoint(address), Duration::from_secs(1), &mut || true).unwrap();
    server.join().unwrap();
    assert_eq!(row.status, "not_assessed");
    assert!(
        row.details["Handshake alert"][0].contains("description 40"),
        "{:?}",
        row.details
    );
    assert_row_limits(&row);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert_client_hello(&mut stream);
        stream
            .write_all(&server_hello_record(Some(HEARTBEAT_MODE_ALLOWED)))
            .unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        assert_no_further_records(&mut stream);
    });
    let row = run(endpoint(address), Duration::from_secs(1), &mut || true).unwrap();
    server.join().unwrap();
    assert_eq!(row.status, "not_assessed");
    assert!(
        row.details["Handshake assessment"][0].contains("before ServerHelloDone"),
        "{:?}",
        row.details
    );
    assert_row_limits(&row);
}

#[test]
fn heartbeat_rejection_short_echo_and_silence_are_not_assessed_without_retry() {
    // A fatal alert answering the single probe.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert_client_hello(&mut stream);
        let mut response = server_hello_record(Some(HEARTBEAT_MODE_ALLOWED));
        response.extend(server_hello_done());
        stream.write_all(&response).unwrap();
        assert_heartbeat_request(&mut stream, TLS12_VERSION);
        stream
            .write_all(&alert_record(ALERT_LEVEL_FATAL, 40))
            .unwrap();
        assert_no_further_records(&mut stream);
    });
    let row = run(endpoint(address), Duration::from_secs(1), &mut || true).unwrap();
    server.join().unwrap();
    assert_eq!(row.status, "not_assessed");
    assert!(
        row.details["Heartbeat probe alert"][0].contains("description 40"),
        "{:?}",
        row.details
    );
    assert_row_limits(&row);

    // A heartbeat_response that echoes no more than was sent.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert_client_hello(&mut stream);
        let mut response = server_hello_record(Some(HEARTBEAT_MODE_ALLOWED));
        response.extend(server_hello_done());
        stream.write_all(&response).unwrap();
        assert_heartbeat_request(&mut stream, TLS12_VERSION);
        stream
            .write_all(&heartbeat_response(&HEARTBEAT_PAYLOAD, &[0; 16]))
            .unwrap();
        assert_no_further_records(&mut stream);
    });
    let row = run(endpoint(address), Duration::from_secs(1), &mut || true).unwrap();
    server.join().unwrap();
    assert_eq!(row.status, "not_assessed");
    assert!(
        row.details["Heartbeat response"][0].contains("did not exceed"),
        "{:?}",
        row.details
    );
    assert_row_limits(&row);

    // Silence after the single probe.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert_client_hello(&mut stream);
        let mut response = server_hello_record(Some(HEARTBEAT_MODE_ALLOWED));
        response.extend(server_hello_done());
        stream.write_all(&response).unwrap();
        assert_heartbeat_request(&mut stream, TLS12_VERSION);
        std::thread::sleep(Duration::from_millis(400));
        assert_no_further_records(&mut stream);
    });
    let row = run(endpoint(address), Duration::from_secs(1), &mut || true).unwrap();
    server.join().unwrap();
    assert_eq!(row.status, "not_assessed");
    assert!(
        row.details["Heartbeat probe"][0].contains("No heartbeat response"),
        "{:?}",
        row.details
    );
    assert!(row.evidence.contains("silence is consistent"));
    assert_row_limits(&row);
}

#[test]
fn truncated_malformed_and_oversized_records_are_errors() {
    assert_error(
        handshake_record(HANDSHAKE_SERVER_HELLO, &[0; 10]),
        Error::InvalidResponse,
    );
    assert_error(vec![RECORD_HANDSHAKE, 3, 3, 0x40, 0x01], Error::ByteLimit);
    assert_error(vec![RECORD_HANDSHAKE, 3, 3, 0, 0], Error::InvalidResponse);
    assert_error(
        vec![RECORD_ALERT, 3, 3, 0, 3, 2, 40, 0],
        Error::InvalidResponse,
    );
    assert_error(vec![RECORD_HANDSHAKE, 3, 0, 0, 0], Error::InvalidResponse);
    assert_error(
        vec![
            RECORD_HANDSHAKE,
            3,
            3,
            0,
            4,
            HANDSHAKE_SERVER_HELLO,
            0,
            0,
            0,
        ],
        Error::InvalidResponse,
    );
}

#[test]
fn server_hello_and_heartbeat_parsers_reject_partial_or_inconsistent_framing() {
    let valid = server_hello_record(Some(HEARTBEAT_MODE_ALLOWED));
    let body = &valid[9..];
    assert_eq!(
        server_hello(body, true),
        Ok((TLS12_VERSION, HeartbeatOffer::Allowed))
    );
    for length in 0..body.len() {
        // A 38-byte body is itself a valid ServerHello without extensions; any
        // other truncation of the extension-carrying body is malformed.
        if length == 38 {
            assert_eq!(
                server_hello(&body[..length], true),
                Ok((TLS12_VERSION, HeartbeatOffer::Absent))
            );
            continue;
        }
        assert!(
            server_hello(&body[..length], true).is_err(),
            "prefix of {length} bytes must be rejected"
        );
    }
    let mut bad_compression = body.to_vec();
    bad_compression[37] = 1;
    assert!(server_hello(&bad_compression, true).is_err());
    let mut bad_extension_length = body.to_vec();
    bad_extension_length[39] = 4;
    assert!(server_hello(&bad_extension_length, true).is_err());
    let mut unknown_mode = body.to_vec();
    unknown_mode[44] = 3;
    assert!(server_hello(&unknown_mode, true).is_err());
    assert!(alert_body(&[2, 40, 0]).is_err());
    assert_eq!(alert_body(&[2, 40]), Ok((2, 40)));
    assert!(heartbeat_reply(TLS12_VERSION, &[HEARTBEAT_RESPONSE, 0, 5], &[0; 20]).is_err());
    assert!(heartbeat_reply(TLS12_VERSION, &[HEARTBEAT_REQUEST, 0, 0], &[0; 20]).is_err());

    let mut buffer = vec![HANDSHAKE_SERVER_HELLO, 0, 0, 4, 1, 2];
    assert_eq!(take_message(&mut buffer).unwrap(), None);
    buffer.extend([3, 4]);
    assert_eq!(
        take_message(&mut buffer).unwrap(),
        Some((HANDSHAKE_SERVER_HELLO, vec![1, 2, 3, 4]))
    );
    assert!(buffer.is_empty());
}

#[test]
fn oversized_echo_requires_the_exact_requested_length_fresh_prefix_and_padding() {
    let mut sent = HEARTBEAT_PAYLOAD.to_vec();
    sent.extend(0x30..0x40);
    let mut payload = sent.clone();
    payload.push(0x7f); // Synthetic over-read byte; it is not projected.
    let wire = heartbeat_response(&payload, &[0; 16]);
    let row = heartbeat_reply(TLS12_VERSION, &wire[5..], &sent).unwrap();
    assert_eq!(row.status, "risk_indicator");
    assert!(crate::protocol_checks::validate(&[row]));

    // A longer arbitrary reply, a wrong echo, or missing RFC 6520 padding
    // cannot establish the bounded one-byte copy signature.
    for length in [5, 20, 22] {
        let wire = heartbeat_response(&vec![0x42; length], &[0; 16]);
        assert!(heartbeat_reply(TLS12_VERSION, &wire[5..], &sent).is_err());
    }
    let mut wrong_echo = payload.clone();
    wrong_echo[4] ^= 1;
    let wire = heartbeat_response(&wrong_echo, &[0; 16]);
    assert!(heartbeat_reply(TLS12_VERSION, &wire[5..], &sent).is_err());
    let wire = heartbeat_response(&payload, &[0; 15]);
    assert!(heartbeat_reply(TLS12_VERSION, &wire[5..], &sent).is_err());
}

#[test]
fn unoffered_cipher_duplicate_extensions_and_invalid_hello_done_never_trigger_a_probe() {
    let record = server_hello_record(Some(HEARTBEAT_MODE_ALLOWED));
    let mut body = record[9..].to_vec();
    body[35..37].copy_from_slice(&0x1301u16.to_be_bytes());
    assert!(server_hello(&body, true).is_err());
    let mut body = record[9..].to_vec();
    body[38..40].copy_from_slice(&10u16.to_be_bytes());
    body.extend([0, 15, 0, 1, 1]);
    assert!(server_hello(&body, true).is_err());
    assert_error(server_hello_done(), Error::InvalidResponse);
    let mut record = record;
    record.extend(handshake_record(HANDSHAKE_SERVER_HELLO_DONE, &[1]));
    assert_error(record, Error::InvalidResponse);
}

#[test]
fn selected_dns_sni_is_preserved_and_literal_addresses_have_no_sni() {
    assert_eq!(
        sni_name("selected.example.test."),
        Ok(Some("selected.example.test"))
    );
    for host in ["127.0.0.1", "::1", "[::1]"] {
        assert_eq!(sni_name(host), Ok(None));
    }
    for host in [
        "",
        "bad\r\nhost",
        "bad..host",
        "-bad.host",
        "*.example.test",
    ] {
        assert!(sni_name(host).is_err());
    }
    let hello = hello(None).unwrap();
    let extensions = 5 + 4 + 2 + 32 + 1 + 2 + CIPHER_SUITES.len() * 2 + 2;
    assert_eq!(&hello[extensions..], &[0, 5, 0, 15, 0, 1, 1]);

    let mut body = server_hello_record(Some(HEARTBEAT_MODE_ALLOWED))[9..].to_vec();
    body[38..40].copy_from_slice(&9u16.to_be_bytes());
    body.extend([0, 0, 0, 0]);
    assert!(server_hello(&body, false).is_err());
    assert_eq!(
        server_hello(&body, true),
        Ok((TLS12_VERSION, HeartbeatOffer::Allowed))
    );
}

#[test]
fn cancelled_and_out_of_scope_endpoints_never_connect() {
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
