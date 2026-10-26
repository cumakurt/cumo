// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

fn document() -> Vec<u8> {
    b"<html><title>Python: OVSAgentServer Document</title><body>PRIVATE_CONFIGURATION</body></html>"
        .to_vec()
}

fn error(message: &str) -> Vec<u8> {
    format!("<html><title>Error response</title><body><h1>Error response</h1><p>Error code 403.</p><p>{message}</p><p>PRIVATE_ERROR_CONTEXT</p></body></html>").into_bytes()
}

#[test]
fn visible_root_document_reports_only_a_qualified_22_family_candidate() {
    let result = assess_get("/", 200, &document()).unwrap();
    assert_eq!(result.id, ID);
    assert_eq!(result.status, "observed");
    assert_eq!(
        result.details["Candidate agent family (heuristic)"],
        ["2.2-compatible document pattern (unverified)"]
    );
    assert_eq!(
        result.details["Exact advertised interface document"],
        [DOCUMENT]
    );
    assert!(result.evidence.contains("not an installed release"));
    assert!(
        !serde_json::to_string(&result)
            .unwrap()
            .contains("PRIVATE_CONFIGURATION")
    );
    assert!(crate::protocol_checks::validate(&[result]));
    assert!(assess("/", std::str::from_utf8(&document()).unwrap()).is_some());
}

#[test]
fn document_requires_exact_scope_status_and_one_real_visible_heading() {
    for html in [
        "<script>Python: OVSAgentServer Document</script>",
        "<!--<title>Python: OVSAgentServer Document</title>-->",
        "<div data-title='Python: OVSAgentServer Document'>Other</div>",
        "<title>Python: Other Document</title>",
        "<title>Python: OVSAgentServer Document</title><h1>Python: OVSAgentServer Document</h1>",
    ] {
        assert!(assess_get("/", 200, html.as_bytes()).is_none());
    }
    for path in ["/other", "/RPC2", "/?token=PRIVATE"] {
        assert!(assess_get(path, 200, &document()).is_none());
        assert!(!needs_introspection(path, 501));
    }
    for status in [201, 301, 403, 500, 501] {
        assert!(assess_get("/", status, &document()).is_none());
    }
    assert!(needs_introspection("/", 501));
    assert!(!needs_introspection("/", 200));
    assert!(!needs_introspection("/", 405));
}

#[test]
fn exact_access_error_wording_distinguishes_qualified_30_family_candidates() {
    for (message, family) in [
        (
            "Message: Unauthorized HTTP Access Attempt from ('198.51.100.21', 45678)!.",
            "3.0-compatible access-error pattern (unverified)",
        ),
        (
            "Message: Unauthorized access attempt from ('192.0.2.30', 30001)!.",
            "3.0.1-compatible access-error pattern (unverified)",
        ),
    ] {
        let result = assess_rpc("/", 403, &error(message)).unwrap();
        assert_eq!(result.id, ID);
        assert_eq!(result.status, "observed");
        assert_eq!(result.severity, "info");
        assert_eq!(
            result.details["Candidate agent family (heuristic)"],
            [family]
        );
        let saved = serde_json::to_string(&result).unwrap();
        for secret in [
            "PRIVATE",
            "198.51.100.21",
            "192.0.2.30",
            "45678",
            "30001",
            "Unauthorized HTTP Access Attempt from",
        ] {
            assert!(!saved.contains(secret));
        }
        assert!(crate::protocol_checks::validate(&[result]));
    }
}

#[test]
fn malformed_or_ambiguous_source_tuples_never_create_version_candidates() {
    for message in [
        "Message: Unauthorized HTTP Access Attempt from ('999.1.2.3', 1234)!.",
        "Message: Unauthorized HTTP Access Attempt from ('192.0.2.1', 0)!.",
        "Message: Unauthorized HTTP Access Attempt from ('192.0.2.1', 65536)!.",
        "Message: Unauthorized HTTP Access Attempt from ('192.0.2.1', -1)!.",
        "Message: Unauthorized HTTP Access Attempt from ('192.0.2.1', 1234)!extra.",
        "Message: Unauthorized HTTP Access Attempt from ('192.0.2.1', 1234)!",
        "Message: Unauthorized HTTP Access Attempt from ('example.test', 1234)!.",
        "Message: Unauthorized HTTP Access Attempt from ('2001:db8::1', 1234)!.",
        "Message: Unauthorized HTTP Access Attempt from ('224.0.0.1', 1234)!.",
        "Message: Unauthorized HTTP Access Attempt from ('0.0.0.0', 1234)!.",
        "Message: Unauthorized Access Attempt from ('192.0.2.1', 1234)!.",
        "Message: Unauthorized access attempt from ('192.0.2.1', 1234)!. suffix",
    ] {
        assert!(assess_rpc("/", 403, &error(message)).is_none(), "{message}");
    }
    let message = "Message: Unauthorized access attempt from ('192.0.2.1', 1234)!.";
    for body in [
        format!("<p>{message}</p><p>{message}</p>"),
        format!(
            "<p>{message}</p><p>Message: Unauthorized HTTP Access Attempt from ('192.0.2.1', 1234)!.</p>"
        ),
    ] {
        assert!(assess_rpc("/", 403, body.as_bytes()).is_none());
    }
}

#[test]
fn hidden_error_literals_wrong_status_and_wrong_resource_are_not_patterns() {
    let message = "Message: Unauthorized access attempt from ('192.0.2.1', 1234)!.";
    for body in [
        format!("<!--{message}-->"),
        format!("<script>{message}</script>"),
        format!("<div title=\"{message}\">Unrelated</div>"),
        "<p>Error code 403. Authentication required</p>".into(),
    ] {
        assert!(assess_rpc("/", 403, body.as_bytes()).is_none());
    }
    let body = error(message);
    for status in [200, 401, 404, 500, 501] {
        assert!(assess_rpc("/", status, &body).is_none());
    }
    for path in ["/RPC2", "/other", "/?token=PRIVATE"] {
        assert!(assess_rpc(path, 403, &body).is_none());
    }
}

#[test]
fn invalid_utf8_oversized_or_unsupported_html_never_produces_a_pattern() {
    for body in [
        vec![0xff],
        vec![b' '; BODY_LIMIT + 1],
        b"<template>Message: Unauthorized access attempt from ('192.0.2.1', 1234)!.</template>"
            .to_vec(),
    ] {
        assert!(assess_get("/", 200, &body).is_none());
        assert!(assess_rpc("/", 403, &body).is_none());
    }
}

#[test]
fn production_http_diagnostics_gate_one_fixed_introspection_post_after_root_get_501() {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        time::{Duration, Instant},
    };
    for (rpc_status, message, expected_family) in [
        (
            403,
            "Message: Unauthorized HTTP Access Attempt from ('198.51.100.21', 45678)!.",
            Some("3.0-compatible access-error pattern (unverified)"),
        ),
        (
            403,
            "Message: Unauthorized access attempt from ('192.0.2.30', 30001)!.",
            Some("3.0.1-compatible access-error pattern (unverified)"),
        ),
        (403, "Message: Access denied.", None),
        (
            401,
            "Message: Unauthorized HTTP Access Attempt from ('198.51.100.21', 45678)!.",
            None,
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let peer = listener.try_clone().unwrap();
        let rpc_body = error(message);
        let server = std::thread::spawn(move || {
            peer.set_nonblocking(true).unwrap();
            let mut posts = 0;
            for method in ["HEAD", "GET", "OPTIONS", "POST"] {
                let deadline = Instant::now() + Duration::from_secs(5);
                let mut socket = loop {
                    match peer.accept() {
                        Ok((socket, _)) => break socket,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(
                                Instant::now() < deadline,
                                "missing gated {method} diagnostic"
                            );
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) => panic!("HTTP fixture accept failed: {error}"),
                    }
                };
                socket.set_nonblocking(false).unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    socket.read_exact(&mut byte).unwrap();
                    head.push(byte[0]);
                    assert!(head.len() <= 8192);
                }
                let text = std::str::from_utf8(&head).unwrap();
                assert!(text.starts_with(&format!("{method} / HTTP/1.1\r\n")));
                assert!(text.contains(&format!("Host: selected.invalid:{}\r\n", address.port())));
                let mut length = None;
                for line in text.lines().skip(1) {
                    let lower = line.to_ascii_lowercase();
                    assert!(!lower.starts_with("authorization:"));
                    assert!(!lower.starts_with("cookie:"));
                    if let Some(value) = lower.strip_prefix("content-length:") {
                        assert!(length.is_none());
                        length = Some(value.trim().parse::<usize>().unwrap());
                    }
                }
                let (status, payload): (u16, &[u8]) = match method {
                    "HEAD" => (501, &[]),
                    "GET" => (
                        501,
                        b"<html><title>Error response</title><p>Unsupported method GET.</p></html>",
                    ),
                    "OPTIONS" => (200, &[]),
                    "POST" => {
                        posts += 1;
                        assert!(
                            text.to_ascii_lowercase()
                                .contains("content-type: text/xml\r\n")
                        );
                        let length = length.unwrap();
                        assert!((1..=512).contains(&length));
                        let mut body = vec![0; length];
                        socket.read_exact(&mut body).unwrap();
                        let xml = crate::native_xml::parse(&body).unwrap();
                        assert_eq!(xml.name, "methodCall");
                        assert!(xml.uri.is_empty());
                        assert_eq!(xml.children.len(), 2);
                        let name = xml.child("", "methodName").unwrap();
                        assert_eq!(name.scalar(), Some("system.listMethods"));
                        let params = xml.child("", "params").unwrap();
                        assert!(params.children.is_empty());
                        assert!(params.text.trim().is_empty());
                        (rpc_status, &rpc_body)
                    }
                    _ => unreachable!(),
                };
                if method != "POST" {
                    assert!(length.is_none_or(|length| length == 0));
                }
                write!(socket, "HTTP/1.1 {status} Fixture\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", payload.len()).unwrap();
                socket.write_all(payload).unwrap();
            }
            assert_eq!(posts, 1);
        });
        let rows = crate::native_http::run(
            address,
            "http://selected.invalid/",
            "http",
            "",
            Duration::from_secs(1),
            false,
            || true,
        );
        server.join().unwrap();
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        let candidate = rows.iter().find(|row| row.id == ID);
        if let Some(family) = expected_family {
            let candidate = candidate.unwrap();
            assert_eq!(candidate.status, "observed");
            assert_eq!(
                candidate.details["Candidate agent family (heuristic)"],
                [family]
            );
            assert_eq!(
                crate::native_inventory::confirmed_protocol(std::slice::from_ref(candidate)),
                None
            );
            let saved = serde_json::to_string(candidate).unwrap();
            for value in ["PRIVATE", "198.51.100.21", "192.0.2.30", "45678", "30001"] {
                assert!(!saved.contains(value));
            }
        } else {
            assert!(candidate.is_none());
        }
        assert!(crate::protocol_checks::validate(&rows));
    }
}
