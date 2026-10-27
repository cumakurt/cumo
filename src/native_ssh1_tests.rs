// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{BufRead, BufReader, Write};
fn packet() -> Vec<u8> {
    include_str!("native_ssh1_packet.hex")
        .trim()
        .as_bytes()
        .chunks_exact(2)
        .map(|value| u8::from_str_radix(std::str::from_utf8(value).unwrap(), 16).unwrap())
        .collect()
}
#[test]
fn legacy_advertisement_requires_complete_crc_and_public_key_fields_and_never_sends_session_key_or_user()
 {
    for identification in [
        "SSH-1.5-fixture PRIVATE-comment",
        "SSH-1.99-fixture PRIVATE-comment",
    ] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            stream
                .write_all(format!("PRIVATE-prebanner\r\n{identification}\r\n").as_bytes())
                .unwrap();
            let mut line = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            assert_eq!(line, "SSH-1.5-Cumo_0.1\r\n");
            for chunk in packet().chunks(3) {
                stream.write_all(chunk).unwrap();
            }
            crate::native_transport_fixture::finish(stream);
        });
        let row = run(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            Duration::from_secs(1),
            &mut || true,
        )
        .unwrap();
        server.join().unwrap();
        assert_eq!(row.status, "risk_indicator");
        assert_eq!(row.severity, "high");
        assert_eq!(row.details["Server RSA key-size advertisement"], ["512"]);
        assert_eq!(row.details["Host RSA key-size advertisement"], ["768"]);
        let encoded = serde_json::to_string(&row).unwrap();
        assert!(!encoded.contains("PRIVATE") && !encoded.contains("SECRET42"));
        assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
        let mut service = crate::model::Service {
            port: 22,
            protocol: "TCP".into(),
            name: "SSH".into(),
            evidence: String::new(),
            basis: String::new(),
            web_pages: vec![],
            web_probe_error: None,
            desktop_captures: Vec::new(),
            fingerprint: Default::default(),
            audit: Default::default(),
            exposure_observations: vec![],
        };
        service.fingerprint.protocol_checks.push(row);
        let findings = crate::protocol_checks::findings("fixture.invalid", &service);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].finding_type, "risk_indicator");
        assert!(findings[0].vulnerability_id.is_none());
        assert!(findings[0].cvss_score.is_none());
    }
}
#[test]
fn modern_identification_sends_no_legacy_request_and_does_not_assert_policy_proof() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream
            .write_all(b"SSH-2.0-fixture PRIVATE-comment\r\n")
            .unwrap();
        crate::native_transport_fixture::finish(stream);
    });
    let row = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || true,
    )
    .unwrap();
    server.join().unwrap();
    assert_eq!(row.status, "observed");
    assert_eq!(row.severity, "info");
    assert!(row.details["Legacy protocol assessment"][0].contains("not proof"));
    assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
}
#[test]
fn legacy_checksum_padding_mpints_key_sizes_and_exact_payload_boundaries_are_enforced() {
    assert_eq!(crc32(b"123456789"), 0x2dfd2d88);
    assert_eq!(crc32(&(0..=255u8).collect::<Vec<_>>()), 0x2493092b);
    let bytes = packet();
    let length = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
    let valid = payload(length, &bytes[4..]).unwrap();
    assert!(public_key(valid).is_ok());
    for size in 0..bytes.len() - 4 {
        assert!(payload(length, &bytes[4..4 + size]).is_err());
    }
    for offset in [4, 8, 16, bytes.len() - 1] {
        let mut changed = bytes.clone();
        changed[offset] ^= 1;
        assert!(payload(length, &changed[4..]).is_err());
    }
    for size in 0..valid.len() {
        assert!(public_key(&valid[..size]).is_err());
    }
    let mut changed = valid.to_vec();
    changed[0] = 3;
    assert!(public_key(&changed).is_err());
    changed = valid.to_vec();
    changed[9..13].copy_from_slice(&513u32.to_be_bytes());
    assert!(public_key(&changed).is_err());
    let mut extra = valid.to_vec();
    extra.push(0);
    assert!(public_key(&extra).is_err());
    for value in [&[0, 8, 1][..], &[0, 0], &[0, 9, 0, 1]] {
        assert!(mpint(&mut &value[..], 2, 64).is_err());
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    assert!(matches!(
        run(
            Endpoint {
                address: listener.local_addr().unwrap(),
                host: "localhost",
                interface: "",
                tls: false
            },
            Duration::from_secs(1),
            &mut || false
        ),
        Err(Error::Cancelled)
    ));
    assert!(listener.accept().is_err());
}
