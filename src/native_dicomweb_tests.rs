// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    time::{Duration, Instant},
};

fn endpoint(address: SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}

struct Reply {
    status: u16,
    content_type: &'static str,
    body: &'static str,
}

/// Serve one bounded HTTP response per expected candidate root.
fn fixture(replies: Vec<Reply>) -> (SocketAddr, std::thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut requests = Vec::new();
        for reply in replies {
            let mut socket = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            Instant::now() < deadline,
                            "fixture never received a request"
                        );
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(error) => panic!("fixture accept failed: {error}"),
                }
            };
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                socket.read_exact(&mut byte).unwrap();
                head.push(byte[0]);
                assert!(head.len() < 8192);
            }
            requests.push(String::from_utf8(head).unwrap());
            write!(
                socket,
                "HTTP/1.1 {} Fixture\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                reply.status,
                reply.content_type,
                reply.body.len(),
                reply.body
            )
            .unwrap();
            socket.shutdown(std::net::Shutdown::Write).ok();
        }
        requests
    });
    (address, handle)
}

const QIDO_BODY: &str = concat!(
    "[{\"00100010\":{\"vr\":\"PN\",\"Value\":[{\"Alphabetic\":\"SECRET^PATIENT\"}]},",
    "\"00100020\":{\"vr\":\"LO\",\"Value\":[\"SECRETID\"]},",
    "\"00080020\":{\"vr\":\"DA\",\"Value\":[\"20240115\"]},",
    "\"00081030\":{\"vr\":\"LO\",\"Value\":[\"SECRET DESCRIPTION\"]},",
    "\"00080061\":{\"vr\":\"CS\",\"Value\":[\"CT\",\"MR\"]},",
    "\"00201206\":{\"vr\":\"IS\",\"Value\":[\"4\"]},",
    "\"0020000D\":{\"vr\":\"UI\",\"Value\":[\"1.2.3.4.5\"]}},",
    "{\"00100010\":{\"vr\":\"PN\",\"Value\":[{\"Alphabetic\":\"OTHER^PATIENT\"}]},",
    "\"00080061\":{\"vr\":\"CS\",\"Value\":[\"MR\"]}}]"
);

#[test]
fn qido_study_array_is_classified_with_counts_and_types_only() {
    let (address, server) = fixture(vec![Reply {
        status: 200,
        content_type: "application/dicom+json",
        body: QIDO_BODY,
    }]);
    let rows = run(endpoint(address), Duration::from_secs(1), &mut || true);
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with("GET /dicom-web/studies?limit=21 HTTP/1.1\r\n"));
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.id, ID);
    assert_eq!(row.status, "risk_indicator");
    assert_eq!(row.severity, "low");
    assert_eq!(row.details["Study objects returned"], ["2"]);
    assert_eq!(row.details["Modality types"], ["CT, MR"]);
    assert_eq!(
        row.details["Identifier-bearing attributes"],
        ["PatientName present; PatientID present"]
    );
    assert!(row.details["Other study attributes"][0].contains("StudyDate present"));
    assert!(crate::protocol_checks::validate(&rows));
    let encoded = serde_json::to_string(&rows).unwrap();
    for secret in [
        "SECRET^PATIENT",
        "OTHER^PATIENT",
        "SECRETID",
        "SECRET DESCRIPTION",
        "20240115",
        "1.2.3.4.5",
    ] {
        assert!(!encoded.contains(secret), "retained value: {secret}");
    }
}

#[test]
fn malformed_or_truncated_qido_payload_is_not_reported_as_an_endpoint() {
    assert!(summarize(Some("application/dicom+json"), b"[").is_none());
    assert!(summarize(Some("application/dicom+json"), b"{\"x\":1}").is_none());
    assert!(summarize(Some("application/dicom+json"), b"[{\"x\":1}]").is_none());
    assert!(summarize(None, b"<html></html>").is_none());
    assert!(summarize(Some("application/dicom+json"), b"[]").is_some());
    let mut too_many = Vec::new();
    too_many.push(b'[');
    for index in 0..=REQUEST_LIMIT {
        if index > 0 {
            too_many.push(b',');
        }
        too_many.extend_from_slice(b"{\"00080061\":{\"vr\":\"CS\",\"Value\":[\"CT\"]}}");
    }
    too_many.push(b']');
    let summary = summarize(Some("application/dicom+json"), &too_many).unwrap();
    assert!(summary.truncated);
    assert_eq!(summary.objects, SAMPLE_LIMIT);

    // Every candidate root returns a 200 response whose JSON body is truncated.
    let replies = (0..ROOTS.len())
        .map(|_| Reply {
            status: 200,
            content_type: "application/dicom+json",
            body: "[{\"00080061\":",
        })
        .collect();
    let (address, server) = fixture(replies);
    let rows = run(endpoint(address), Duration::from_secs(1), &mut || true);
    assert!(server.join().unwrap().len() <= ROOTS.len());
    assert!(rows.is_empty());
}

#[test]
fn authentication_required_is_reported_without_probing_a_credential() {
    let replies = (0..ROOTS.len())
        .map(|_| Reply {
            status: 401,
            content_type: "application/json",
            body: "{}",
        })
        .collect();
    let (address, server) = fixture(replies);
    let rows = run(endpoint(address), Duration::from_secs(1), &mut || true);
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), ROOTS.len());
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].details["Interpretation"][0].contains("not established"));
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn web_probe_rejects_non_unicast_and_cancellation_before_any_connection() {
    let rows = run(
        endpoint("224.0.0.1:4242".parse().unwrap()),
        Duration::from_secs(1),
        &mut || true,
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].evidence.contains("not a unicast"));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let rows = run(endpoint(address), Duration::from_secs(1), &mut || false);
    assert!(rows.is_empty());
    assert!(matches!(
        listener.accept(),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
    ));
}

#[test]
fn modality_tokens_are_bounded_protocol_codes_not_free_text() {
    assert!(modality_token("CT"));
    assert!(modality_token("MR"));
    assert!(modality_token("OT"));
    assert!(!modality_token(""));
    assert!(!modality_token("ct"));
    assert!(!modality_token("SECRET^PATIENT"));
    assert!(!modality_token("A-very-long-modality-code"));
}
