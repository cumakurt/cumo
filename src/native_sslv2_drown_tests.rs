// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{Read, Write};

fn cert() -> Vec<u8> {
    include_str!("native_roca_certificate.hex")
        .trim()
        .as_bytes()
        .chunks_exact(2)
        .map(|value| u8::from_str_radix(std::str::from_utf8(value).unwrap(), 16).unwrap())
        .collect()
}

fn server_hello(cipher_bytes: &[[u8; 3]]) -> Vec<u8> {
    let certificate = cert();
    let mut bytes = vec![4, 0, 1, 0, 2];
    bytes.extend((certificate.len() as u16).to_be_bytes());
    bytes.extend(((cipher_bytes.len() * 3) as u16).to_be_bytes());
    bytes.extend(16u16.to_be_bytes());
    bytes.extend(certificate);
    for cipher in cipher_bytes {
        bytes.extend(cipher);
    }
    bytes.extend(b"PRIVATE-CONN-ID4");
    bytes
}

fn wrap_clear(body: &[u8]) -> Vec<u8> {
    let mut packet = ((body.len() as u16) | 0x8000).to_be_bytes().to_vec();
    packet.extend(body);
    packet
}

fn read_client_hello(stream: &mut std::net::TcpStream, expected_cipher_count: usize) {
    let mut header = [0; 2];
    stream.read_exact(&mut header).unwrap();
    assert_eq!(header[0] & 128, 128);
    let length = u16::from_be_bytes([header[0] & 127, header[1]]) as usize;
    let mut body = vec![0; length];
    stream.read_exact(&mut body).unwrap();
    assert_eq!(body[0], 1);
    assert_eq!(&body[1..3], &[0, 2]);
    assert_eq!(body[4] as usize, expected_cipher_count * 3);
    assert_eq!(body.len(), 9 + expected_cipher_count * 3 + 32);
    assert!(body[body.len() - 32..].iter().any(|b| *b != 0));
}

#[test]
fn export_cipher_serverhello_is_drown_risk_indicator_without_master_key() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        read_client_hello(&mut stream, 7);
        let response = wrap_clear(&server_hello(&[[2, 0, 128], [1, 0, 128]]));
        stream.write_all(&response).unwrap();
        crate::native_transport_fixture::finish(stream);
    });
    let row = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: true,
        },
        Duration::from_secs(1),
        &mut || true,
    )
    .unwrap();
    server.join().unwrap();
    assert_eq!(row.status, "risk_indicator");
    assert_eq!(row.severity, "high");
    assert_eq!(row.id, ID);
    assert!(
        row.details["General-DROWN weak cipher advertisements"]
            .iter()
            .any(|n| n.contains("EXPORT40"))
    );
    assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
    assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
}

#[test]
fn sslv2_without_weak_ciphers_then_forced_rejection_is_not_assessed() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        // First probe: strong-only ServerHello.
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        read_client_hello(&mut stream, 7);
        stream
            .write_all(&wrap_clear(&server_hello(&[[1, 0, 128], [7, 0, 192]])))
            .unwrap();
        crate::native_transport_fixture::finish(stream);
        // Second probe: explicit error for weak-only offer.
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        read_client_hello(&mut stream, 3);
        stream.write_all(&wrap_clear(&[0, 0, 1])).unwrap();
        crate::native_transport_fixture::finish(stream);
    });
    let row = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: true,
        },
        Duration::from_secs(2),
        &mut || true,
    )
    .unwrap();
    server.join().unwrap();
    assert_eq!(row.status, "not_assessed");
    assert!(
        row.details["Selected SSLv2 cipher advertisements"]
            .iter()
            .any(|n| n.contains("RC4_128_WITH_MD5"))
    );
}

#[test]
fn forced_weak_only_acceptance_is_risk_indicator() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        read_client_hello(&mut stream, 7);
        stream
            .write_all(&wrap_clear(&server_hello(&[[1, 0, 128]])))
            .unwrap();
        crate::native_transport_fixture::finish(stream);
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        read_client_hello(&mut stream, 3);
        stream
            .write_all(&wrap_clear(&server_hello(&[[6, 0, 64]])))
            .unwrap();
        crate::native_transport_fixture::finish(stream);
    });
    let row = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: true,
        },
        Duration::from_secs(2),
        &mut || true,
    )
    .unwrap();
    server.join().unwrap();
    assert_eq!(row.status, "risk_indicator");
    assert!(
        row.details["Observation scope"]
            .iter()
            .any(|line| line.contains("Second ClientHello"))
    );
}

#[test]
fn modern_tls_alert_and_non_tls_scope_never_storm() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut query = [0; 64];
        stream.read_exact(&mut query).unwrap();
        stream.write_all(&[21, 3, 3, 0, 2, 2, 70]).unwrap();
        crate::native_transport_fixture::finish(stream);
    });
    assert!(matches!(
        run(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: true
            },
            Duration::from_secs(1),
            &mut || true
        ),
        Err(Error::InvalidResponse)
    ));
    server.join().unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = Endpoint {
        address: listener.local_addr().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    };
    assert!(run(endpoint, Duration::from_secs(1), &mut || panic!("scope")).is_err());
    assert!(matches!(
        run(
            Endpoint {
                tls: true,
                ..endpoint
            },
            Duration::from_secs(1),
            &mut || false
        ),
        Err(Error::Cancelled)
    ));
    assert!(listener.accept().is_err());
}

#[test]
fn parse_rejects_unoffered_ciphers_and_partial_bodies() {
    let valid = server_hello(&[[2, 0, 128]]);
    assert!(matches!(
        parse_hello(&valid, &ALL_CIPHERS).unwrap(),
        HelloOutcome::ServerHello { .. }
    ));
    for length in 0..valid.len() {
        assert!(parse_hello(&valid[..length], &ALL_CIPHERS).is_err());
    }
    let mut unknown = valid.clone();
    unknown[11 + cert().len()..11 + cert().len() + 3].copy_from_slice(&[0, 0, 0]);
    assert!(parse_hello(&unknown, &ALL_CIPHERS).is_err());
    assert!(matches!(
        parse_hello(&[0, 0, 1], &ALL_CIPHERS).unwrap(),
        HelloOutcome::ErrorCode(1)
    ));
}
