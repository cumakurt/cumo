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
fn response() -> Vec<u8> {
    let certificate = cert();
    let mut bytes = vec![4, 0, 1, 0, 2];
    bytes.extend((certificate.len() as u16).to_be_bytes());
    bytes.extend(6u16.to_be_bytes());
    bytes.extend(16u16.to_be_bytes());
    bytes.extend(certificate);
    bytes.extend([1, 0, 128, 7, 0, 192]);
    bytes.extend(b"PRIVATE-CONN-ID4");
    bytes
}
#[test]
fn complete_legacy_hello_is_an_indicator_without_master_key_cipher_selection_or_application_bytes()
{
    for three_byte in [false, true] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut header = [0; 2];
            stream.read_exact(&mut header).unwrap();
            assert_eq!(header[0] & 128, 128);
            let length = u16::from_be_bytes([header[0] & 127, header[1]]) as usize;
            let mut body = vec![0; length];
            stream.read_exact(&mut body).unwrap();
            assert_eq!(&body[..9], &[1, 0, 2, 0, 21, 0, 0, 0, 32]);
            assert_eq!(
                &body[9..30],
                &[
                    1, 0, 128, 2, 0, 128, 3, 0, 128, 4, 0, 128, 5, 0, 128, 6, 0, 64, 7, 0, 192
                ]
            );
            assert_eq!(body.len(), 62);
            assert!(body[30..].iter().any(|byte| *byte != 0));
            let response = response();
            let mut packet = if three_byte {
                (response.len() as u16).to_be_bytes().to_vec()
            } else {
                ((response.len() as u16) | 0x8000).to_be_bytes().to_vec()
            };
            if three_byte {
                packet.push(0);
            }
            packet.extend(response);
            for chunk in packet.chunks(7) {
                stream.write_all(chunk).unwrap();
            }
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
        assert_eq!(row.details["Selected SSLv2 cipher advertisements"].len(), 2);
        assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
        assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
    }
}
#[test]
fn hello_rejects_resume_mismatched_lengths_unoffered_ciphers_bad_certificates_and_partial_replies()
{
    let valid = response();
    assert!(outcome(&valid).is_ok());
    for length in 0..valid.len() {
        assert!(outcome(&valid[..length]).is_err());
    }
    for offset in [0, 1, 2, 3, 4, 5, 7, 9] {
        let mut bytes = valid.clone();
        bytes[offset] ^= 1;
        assert!(outcome(&bytes).is_err());
    }
    let certlen = cert().len();
    let mut duplicate = valid.clone();
    duplicate[11 + certlen + 3..11 + certlen + 6].copy_from_slice(&[1, 0, 128]);
    assert!(outcome(&duplicate).is_err());
    let mut unknown = valid.clone();
    unknown[11 + certlen..11 + certlen + 3].copy_from_slice(&[0, 0, 0]);
    assert!(outcome(&unknown).is_err());
    let mut badcert = valid.clone();
    badcert[11] = 0;
    assert!(outcome(&badcert).is_err());
    let denied = outcome(&[0, 0, 1]).unwrap();
    assert_eq!(denied.status, "not_assessed");
    assert_eq!(denied.severity, "info");
}
#[test]
fn modern_tls_alert_and_unsupported_scope_never_trigger_retry_fallback_or_more_bytes() {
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
    assert!(
        run(endpoint, Duration::from_secs(1), &mut || panic!(
            "direct TLS scope required"
        ))
        .is_err()
    );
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
fn direct_tls_scope_excludes_starttls_only_evidence_stale_pages_cancelled_detection_and_proxies() {
    let mut service:crate::model::Service=serde_json::from_value(serde_json::json!({"port":443,"protocol":"TCP","name":"TLS","basis":"fixture","evidence":"fixture"})).unwrap();
    assert!(!applicable(&service, ""));
    service.fingerprint.certificate = Some(Default::default());
    assert!(!applicable(&service, ""));
    service.fingerprint.service_detection = Some(crate::service_probe::Detection {
        transport: "tls".into(),
        status: "unknown".into(),
        ..Default::default()
    });
    assert!(applicable(&service, ""));
    assert!(!applicable(&service, "http://proxy.invalid:8080"));
    service
        .fingerprint
        .service_detection
        .as_mut()
        .unwrap()
        .status = "cancelled".into();
    assert!(!applicable(&service, ""));
    service.fingerprint.service_detection = None;
    service.web_pages.push(crate::model::WebPage {
        url: "https://fixture.invalid/".into(),
        scheme: "https".into(),
        status_code: 200,
        content_type: "text/html".into(),
        title: String::new(),
        screenshot: None,
        screenshot_error: None,
        authenticated: false,
    });
    assert!(applicable(&service, ""));
    service.web_probe_error = Some("current fetch failed".into());
    assert!(!applicable(&service, ""));
    service
        .fingerprint
        .protocol_checks
        .push(outcome(&response()).unwrap());
    let findings = crate::protocol_checks::findings("fixture.invalid", &service);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].finding_type, "risk_indicator");
    assert!(findings[0].vulnerability_id.is_none());
    assert!(findings[0].cvss_score.is_none());
}
