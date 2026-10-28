// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    time::Duration,
};

const FIXTURE_TOKEN: &str = "cumoStru";

fn content_type_of(request: &str) -> String {
    request
        .lines()
        .find_map(|line| {
            let lower = line.to_ascii_lowercase();
            lower.strip_prefix("content-type:").and_then(|_| {
                line.split_once(':')
                    .map(|(_, value)| value.trim().to_string())
            })
        })
        .unwrap_or_default()
}

fn serve(
    expected_requests: usize,
    handler: impl Fn(&str, &str) -> (u16, Vec<(String, String)>) + Send + 'static,
) -> (SocketAddr, std::thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let mut requests = Vec::new();
        for _ in 0..expected_requests {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                if socket.read_exact(&mut byte).is_err() {
                    break;
                }
                header.push(byte[0]);
                assert!(header.len() < 4096);
            }
            let request = String::from_utf8(header).unwrap();
            assert!(
                !request.to_ascii_lowercase().contains("content-length:"),
                "GET Content-Type probe must not send a body"
            );
            let content_type = content_type_of(&request);
            requests.push(request.clone());
            let (status, extra_headers) = handler(&request, &content_type);
            let mut response =
                format!("HTTP/1.1 {status} Fixture\r\nContent-Length: 0\r\nConnection: close\r\n");
            for (name, value) in extra_headers {
                response.push_str(&format!("{name}: {value}\r\n"));
            }
            response.push_str("\r\n");
            socket.write_all(response.as_bytes()).unwrap();
        }
        requests
    });
    (address, handle)
}

fn invoke(address: SocketAddr) -> Vec<ResultRow> {
    assess(
        Endpoint {
            address,
            host: "selected.example.test",
            interface: "",
            tls: false,
        },
        FIXTURE_TOKEN,
        Duration::from_secs(2),
        &mut || true,
    )
}

#[test]
fn matching_probe_header_after_clean_control_is_risk_indicator() {
    let expected_probe = probe_content_type(FIXTURE_TOKEN).unwrap();
    let probe_type = expected_probe.clone();
    let (address, server) = serve(2, move |_request, content_type| {
        if content_type == CONTROL_CONTENT_TYPE {
            assert!(!content_type.contains("%{#"));
            (200, vec![])
        } else if content_type == probe_type {
            assert!(content_type.contains("%{#"));
            assert!(!content_type.contains("ProcessBuilder"));
            assert!(!content_type.contains("Runtime"));
            (200, vec![("X-Check-Struts".into(), FIXTURE_TOKEN.into())])
        } else {
            panic!("unexpected Content-Type: {content_type}");
        }
    });
    let rows = invoke(address);
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(requests[0].starts_with("GET / "));
    assert!(requests[1].starts_with("GET / "));
    assert_eq!(content_type_of(&requests[0]), CONTROL_CONTENT_TYPE);
    assert!(!content_type_of(&requests[0]).contains("%{#"));
    assert_eq!(content_type_of(&requests[1]), expected_probe);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, "native-http-struts-content-type");
    assert_eq!(rows[0].status, "risk_indicator");
    assert_eq!(rows[0].severity, "medium");
}

#[test]
fn control_echoing_header_stays_not_assessed() {
    let (address, server) = serve(1, move |_request, content_type| {
        assert_eq!(content_type, CONTROL_CONTENT_TYPE);
        (200, vec![("X-Check-Struts".into(), FIXTURE_TOKEN.into())])
    });
    let rows = invoke(address);
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].details["Outcome"][0].contains("already set"));
}

#[test]
fn probe_without_matching_header_stays_not_assessed() {
    let expected_probe = probe_content_type(FIXTURE_TOKEN).unwrap();
    let (address, server) = serve(2, move |_request, content_type| {
        assert!(
            content_type == CONTROL_CONTENT_TYPE || content_type == expected_probe,
            "unexpected Content-Type: {content_type}"
        );
        (200, vec![])
    });
    let rows = invoke(address);
    server.join().unwrap();
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].details["Outcome"][0].contains("not established"));
}

#[test]
fn probe_wrong_token_stays_not_assessed() {
    let expected_probe = probe_content_type(FIXTURE_TOKEN).unwrap();
    let (address, server) = serve(2, move |_request, content_type| {
        if content_type == CONTROL_CONTENT_TYPE {
            (200, vec![])
        } else if content_type == expected_probe {
            (200, vec![("X-Check-Struts".into(), "otherTok".into())])
        } else {
            panic!("unexpected Content-Type: {content_type}");
        }
    });
    let rows = invoke(address);
    server.join().unwrap();
    assert_eq!(rows[0].status, "not_assessed");
}

#[test]
fn module_source_has_no_processbuilder_or_runtime() {
    let source = include_str!("native_http_struts_content_type.rs");
    assert!(!source.contains("ProcessBuilder"));
    assert!(!source.contains("getRuntime"));
    assert!(!source.contains("java.lang.Runtime"));
    assert!(!source.contains("/bin/sh"));
    assert!(!source.contains("cmd.exe"));
    let probe = probe_content_type(FIXTURE_TOKEN).unwrap();
    assert!(!probe.contains("ProcessBuilder"));
    assert!(!probe.contains("Runtime"));
}

#[test]
fn probe_content_type_matches_nmap_shape() {
    let value = probe_content_type(FIXTURE_TOKEN).unwrap();
    assert_eq!(
        value,
        "%{#context['com.opensymphony.xwork2.dispatcher.HttpServletResponse'].addHeader('X-Check-Struts', 'cumoStru')}.multipart/form-data"
    );
    assert!(probe_content_type("short").is_none());
    assert!(probe_content_type("toolong99").is_none());
    assert!(probe_content_type("bad!tokn").is_none());
}
