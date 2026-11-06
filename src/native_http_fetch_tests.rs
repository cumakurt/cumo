// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    thread,
};

fn accept(listener: &TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match listener.accept() {
            Ok((socket, _)) => {
                socket.set_nonblocking(false).unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                socket
                    .set_write_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                return socket;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "HTTP fixture received no connection"
                );
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("HTTP fixture accept failed: {error}"),
        }
    }
}

fn serve(
    listener: &TcpListener,
    expected_path: &str,
    status: u16,
    content_type: &str,
    body: &[u8],
) {
    let mut socket = accept(listener);
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        socket.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
        assert!(head.len() < 4096);
    }
    let request = String::from_utf8(head).unwrap();
    assert!(
        request.starts_with(&format!("GET {expected_path} HTTP/1.1\r\n")),
        "{request}"
    );
    assert!(!request.contains("Authorization:"));
    assert!(!request.contains("Cookie:"));
    if status == 0 {
        socket.write_all(body).unwrap();
        return;
    }
    write!(
        socket,
        "HTTP/1.1 {status} Fixture\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .unwrap();
    socket.write_all(body).unwrap();
}

fn endpoint(address: std::net::SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}

#[test]
fn explicit_paths_receive_only_bounded_get_metadata_and_never_retain_bodies() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        serve(
            &listener,
            "/report.txt",
            200,
            "text/plain; charset=utf-8",
            b"PRIVATE_BODY",
        );
        serve(
            &listener,
            "/missing.bin",
            404,
            "application/octet-stream",
            b"",
        );
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err());
    });
    let rows = run(
        endpoint(address),
        &["/report.txt".into(), "/missing.bin".into()],
        Duration::from_secs(1),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "observed");
    let outcomes = &rows[0].details["Selected GET outcomes"];
    assert_eq!(outcomes.len(), 2);
    assert!(outcomes[0].contains("HTTP 200"));
    assert!(outcomes[0].contains("content-type text/plain"));
    assert!(outcomes[0].contains("12 response bytes"));
    assert!(outcomes[1].contains("HTTP 404"));
    let serialized = serde_json::to_string(&rows).unwrap();
    assert!(!serialized.contains("PRIVATE_BODY"));
    assert!(!serialized.contains("PRIVATE"));
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn truncated_or_malformed_response_is_unassessed_without_body_data() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        serve(
            &listener,
            "/truncated.txt",
            0,
            "",
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n\r\nPRIVATE_SHORT",
        );
    });
    let rows = run(
        endpoint(address),
        &["/truncated.txt".into()],
        Duration::from_secs(1),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].details["Selected GET outcomes"][0].contains("not assessed"));
    let serialized = serde_json::to_string(&rows).unwrap();
    assert!(!serialized.contains("PRIVATE"));
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn cancellation_and_invalid_scope_never_open_a_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let rows = run(
        endpoint(address),
        &["/report.txt".into()],
        Duration::from_secs(1),
        &mut || false,
    );
    assert_eq!(rows[0].status, "not_assessed");
    assert!(listener.accept().is_err());
    let rows = run(
        endpoint(address),
        &["/../report.txt".into()],
        Duration::from_secs(1),
        &mut || panic!("invalid scope reached activity"),
    );
    assert_eq!(rows[0].status, "not_assessed");
    assert!(
        run(
            endpoint(address),
            &[],
            Duration::from_secs(1),
            &mut || panic!("empty scope reached activity")
        )
        .is_empty()
    );
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn non_unicast_endpoint_is_rejected_before_activity_or_network() {
    let rows = run(
        Endpoint {
            address: "224.0.0.1:80".parse().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        &["/report.txt".into()],
        Duration::from_secs(1),
        &mut || panic!("non-unicast endpoint reached activity"),
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn media_type_projection_is_normalized_and_bounded() {
    assert_eq!(media_type(Some("Text/Plain; charset=utf-8")), "text/plain");
    assert_eq!(media_type(None), "unreported");
    assert_eq!(media_type(Some("text/html\r\nX: y")), "unreported");
    assert_eq!(media_type(Some(&"a".repeat(129))), "unreported");
    for value in [
        "text",
        "text/plain/extra",
        "text/<script>",
        "/plain",
        "text/",
    ] {
        assert_eq!(media_type(Some(value)), "unreported");
    }
    assert_eq!(
        media_type(Some("application/problem+json")),
        "application/problem+json"
    );
}

#[test]
fn redirects_never_contact_returned_locations_or_persist_private_headers() {
    let returned = TcpListener::bind("127.0.0.1:0").unwrap();
    returned.set_nonblocking(true).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let location = format!(
        "http://{}/PRIVATE_PATH?token=PRIVATE_TOKEN",
        returned.local_addr().unwrap()
    );
    let server = thread::spawn(move || {
        let response = format!(
            "HTTP/1.1 302 Found\r\nLocation: {location}\r\nSet-Cookie: PRIVATE_COOKIE\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        serve(&listener, "/selected", 0, "", response.as_bytes());
    });
    let rows = run(
        endpoint(address),
        &["/selected".into()],
        Duration::from_secs(1),
        &mut || true,
    );
    server.join().unwrap();
    assert!(returned.accept().is_err());
    assert_eq!(rows[0].status, "observed");
    assert!(rows[0].details["Selected GET outcomes"][0].contains("HTTP 302"));
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn selected_https_keeps_tls_instead_of_sending_a_plaintext_get() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut socket = accept(&listener);
        let mut header = [0u8; 5];
        socket.read_exact(&mut header).unwrap();
        assert_eq!(&header[..2], &[22, 3]);
        let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
        assert!((4..=16384).contains(&length));
        let mut hello = vec![0u8; length];
        socket.read_exact(&mut hello).unwrap();
        assert_eq!(hello[0], 1);
    });
    let rows = run(
        Endpoint {
            tls: true,
            ..endpoint(address)
        },
        &["/selected".into()],
        Duration::from_secs(1),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(rows[0].status, "not_assessed");
    assert!(crate::protocol_checks::validate(&rows));
}

/// Serve one raw HTTP response and close. Used to prove how a stale
/// `Content-Length` is treated for discovery pages versus probes.
fn serve_raw(listener: &TcpListener, expected_path: &str, raw: Vec<u8>) {
    let mut socket = accept(listener);
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        socket.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
        assert!(head.len() < 4096);
    }
    assert!(
        String::from_utf8_lossy(&head).starts_with(&format!("GET {expected_path} HTTP/1.1\r\n"))
    );
    socket.write_all(&raw).unwrap();
    let _ = socket.shutdown(std::net::Shutdown::Both);
}

#[test]
fn discovery_pages_tolerate_a_bounded_content_length_shortfall_at_eof() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        serve_raw(
            &listener,
            "/listing/",
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 2048\r\nConnection: close\r\n\r\n<html><title>listing directory /listing/</title><a href=\"a\">a</a></html>".to_vec(),
        );
        serve_raw(
            &listener,
            "/huge-shortfall/",
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 900000\r\nConnection: close\r\n\r\n<html>short</html>".to_vec(),
        );
    });
    let page = crate::native_http::crawl_resource(
        endpoint(address),
        "/listing/",
        65536,
        Instant::now() + Duration::from_secs(2),
        &mut || true,
    )
    .expect("bounded shortfall is accepted for discovery");
    assert_eq!(page.status, 200);
    assert!(String::from_utf8_lossy(&page.body).contains("listing directory"));
    // A large shortfall remains unassessed even for discovery.
    assert!(
        crate::native_http::crawl_resource(
            endpoint(address),
            "/huge-shortfall/",
            1_048_576,
            Instant::now() + Duration::from_secs(2),
            &mut || true,
        )
        .is_err()
    );
    server.join().unwrap();
}

#[test]
fn injected_probes_stay_strict_about_content_length() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        serve_raw(
            &listener,
            "/probe",
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2048\r\nConnection: close\r\n\r\nshort".to_vec(),
        );
    });
    assert!(
        crate::native_http::workflow_resource(
            endpoint(address),
            "/probe",
            "GET",
            Instant::now() + Duration::from_secs(2),
            &mut || true,
        )
        .is_err()
    );
    server.join().unwrap();
}
