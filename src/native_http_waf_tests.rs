// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    time::Duration,
};

struct FixtureReply {
    status: u16,
    content_type: &'static str,
    body: &'static str,
    location: Option<&'static str>,
}

impl FixtureReply {
    fn text(status: u16, body: &'static str) -> Self {
        Self {
            status,
            content_type: "text/plain",
            body,
            location: None,
        }
    }
}

fn fixture(
    replies: Vec<Option<FixtureReply>>,
) -> (SocketAddr, std::thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let mut requests = Vec::new();
        for reply in replies {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                socket.read_exact(&mut byte).unwrap();
                header.push(byte[0]);
                assert!(header.len() < 4096);
            }
            requests.push(String::from_utf8(header).unwrap());
            if let Some(reply) = reply {
                let location = reply
                    .location
                    .map(|value| format!("Location: {value}\r\n"))
                    .unwrap_or_default();
                write!(
                    socket,
                    "HTTP/1.1 {} Fixture\r\nContent-Type: {}\r\nContent-Length: {}\r\n{location}Set-Cookie: PRIVATE_COOKIE=FAKE_SESSION_VALUE\r\nConnection: close\r\n\r\n{}",
                    reply.status,
                    reply.content_type,
                    reply.body.len(),
                    reply.body
                )
                .unwrap();
            }
        }
        listener.set_nonblocking(true).unwrap();
        std::thread::sleep(Duration::from_millis(150));
        assert!(listener.accept().is_err());
        requests
    });
    (address, handle)
}

fn invoke(address: SocketAddr) -> Vec<ResultRow> {
    run(
        Endpoint {
            address,
            host: "selected.example.test",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || true,
    )
}

#[test]
fn blocking_marker_status_is_reported_as_an_observation() {
    let (address, server) = fixture(vec![
        Some(FixtureReply::text(200, "ok")),
        Some(FixtureReply::text(403, "denied")),
    ]);
    let rows = invoke(address);
    server.join().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, "native-http-waf-response-filter");
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].severity, "info");
    assert!(rows[0].details["Baseline outcome"][0].contains("HTTP 200"));
    assert!(rows[0].details["Marker outcome"][0].contains("HTTP 403"));
    assert!(rows[0].details["Comparison"][0].contains("filtering"));
    assert!(rows[0].details["Comparison"][0].contains("discarded"));
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn vendor_phrase_on_successful_marker_body_is_reported() {
    let (address, server) = fixture(vec![
        Some(FixtureReply::text(200, "ok")),
        Some(FixtureReply::text(200, "Access denied by security policy")),
    ]);
    let rows = invoke(address);
    server.join().unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].details["Comparison"][0].contains("vendor/interstitial"));
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn identical_successful_bodies_are_not_reported() {
    let (address, server) = fixture(vec![
        Some(FixtureReply::text(200, "same body")),
        Some(FixtureReply::text(200, "same body")),
    ]);
    let rows = invoke(address);
    server.join().unwrap();
    assert!(rows.is_empty());
}

#[test]
fn different_successful_body_without_vendor_phrase_is_not_reported() {
    let (address, server) = fixture(vec![
        Some(FixtureReply::text(200, "baseline body")),
        Some(FixtureReply::text(200, "different body, no vendor phrase")),
    ]);
    let rows = invoke(address);
    server.join().unwrap();
    assert!(rows.is_empty());
}

#[test]
fn failed_baseline_stops_before_the_marker_request() {
    let (address, server) = fixture(vec![None]);
    let rows = invoke(address);
    let requests = server.join().unwrap();
    assert!(rows.is_empty());
    assert_eq!(requests.len(), 1);
}

#[test]
fn request_sequence_uses_only_two_inert_get_queries() {
    let (address, server) = fixture(vec![
        Some(FixtureReply::text(200, "one")),
        Some(FixtureReply::text(200, "two")),
    ]);
    let rows = invoke(address);
    let requests = server.join().unwrap();
    assert!(rows.is_empty());
    assert_eq!(requests.len(), 2);
    assert!(requests[0].starts_with("GET /?cumo_probe=baseline HTTP/1.1\r\n"));
    assert!(requests[1].starts_with("GET /?cumo_probe=%3Ccumo-inert-marker%3E HTTP/1.1\r\n"));
    for request in &requests {
        assert!(!request.contains("Authorization:"));
        assert!(!request.contains("Cookie:"));
        assert!(!request.contains("POST "));
    }
    let marker = &requests[1];
    assert!(marker.contains("cumo-inert-marker"));
    for forbidden in ["<script", "'", "\"", "../", "%00", "OR 1=1", "\r\nX-"] {
        assert!(!marker.contains(forbidden), "{forbidden}");
    }
    assert!(!marker.contains("\r\n\r\n\r\n"));
    assert_eq!(marker.matches("\r\n").count(), 7);
}

#[test]
fn differing_successful_bodies_do_not_leak_cookie_or_session_values() {
    let (address, server) = fixture(vec![
        Some(FixtureReply::text(200, "ok")),
        Some(FixtureReply::text(
            200,
            "Access denied by security policy; session=FAKE_SESSION_VALUE",
        )),
    ]);
    let rows = invoke(address);
    server.join().unwrap();
    assert_eq!(rows.len(), 1);
    let persisted = serde_json::to_string(&rows).unwrap();
    assert!(!persisted.contains("FAKE_SESSION_VALUE"));
    assert!(!persisted.contains("PRIVATE_COOKIE"));
}

#[test]
fn differing_redirect_location_is_reported() {
    let (address, server) = fixture(vec![
        Some(FixtureReply {
            status: 302,
            content_type: "text/html",
            body: "",
            location: Some("https://selected.example.test/home"),
        }),
        Some(FixtureReply {
            status: 302,
            content_type: "text/html",
            body: "",
            location: Some("https://selected.example.test/interstitial"),
        }),
    ]);
    let rows = invoke(address);
    server.join().unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].details["Comparison"][0].contains("Location differs"));
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn identical_redirect_location_is_not_reported() {
    let (address, server) = fixture(vec![
        Some(FixtureReply {
            status: 302,
            content_type: "text/html",
            body: "",
            location: Some("https://selected.example.test/home"),
        }),
        Some(FixtureReply {
            status: 302,
            content_type: "text/html",
            body: "",
            location: Some("https://selected.example.test/home"),
        }),
    ]);
    let rows = invoke(address);
    server.join().unwrap();
    assert!(rows.is_empty());
}

#[test]
fn cancellation_never_opens_a_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let rows = run(
        Endpoint {
            address,
            host: "selected.example.test",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || false,
    );
    assert!(rows.is_empty());
    assert!(listener.accept().is_err());
}
