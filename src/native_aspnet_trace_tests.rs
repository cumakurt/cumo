// SPDX-License-Identifier: AGPL-3.0-only
use super::run;
use crate::native_wire::Endpoint;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    thread,
    time::{Duration, Instant},
};

const TIMEOUT: Duration = Duration::from_secs(1);

fn endpoint(address: SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}

fn read_request(socket: &mut TcpStream) -> Vec<u8> {
    let mut request = Vec::new();
    let mut block = [0u8; 1024];
    while request.len() < 8192 {
        let count = socket.read(&mut block).unwrap();
        if count == 0 {
            break;
        }
        request.extend_from_slice(&block[..count]);
        if request.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    request
}

fn assert_trace_request(socket: &mut TcpStream) {
    let request = read_request(socket);
    assert!(
        request.starts_with(b"GET /trace.axd HTTP/1.1\r\n"),
        "unexpected request line: {:?}",
        String::from_utf8_lossy(&request)
    );
    let text = String::from_utf8_lossy(&request).to_ascii_lowercase();
    assert!(
        text.contains("\r\nhost: "),
        "request carried no Host header"
    );
}

fn respond(
    socket: &mut TcpStream,
    status: &str,
    content_type: Option<&str>,
    body: &[u8],
    tolerate_disconnect: bool,
) {
    let mut head = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(value) = content_type {
        head.push_str(&format!("Content-Type: {value}\r\n"));
    }
    head.push_str("\r\n");
    let result = socket
        .write_all(head.as_bytes())
        .and_then(|()| socket.write_all(body));
    match result {
        Ok(()) => {}
        Err(error)
            if tolerate_disconnect
                && matches!(
                    error.kind(),
                    std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                ) => {}
        Err(error) => panic!("fixture write failed: {error}"),
    }
}

/// Accepts exactly one connection, runs the handler, then fails when any
/// follow-up request, connection or still-open client connection is observed.
fn serve(
    handler: impl FnOnce(&mut TcpStream) + Send + 'static,
) -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        let accept_deadline = Instant::now() + Duration::from_secs(5);
        let (mut socket, _) = loop {
            match listener.accept() {
                Ok(accepted) => break accepted,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < accept_deadline,
                        "fixture never received a connection"
                    );
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("fixture accept failed: {error}"),
            }
        };
        socket.set_nonblocking(false).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        handler(&mut socket);
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        match socket.read(&mut [0u8; 64]) {
            Ok(0) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) => {}
            Ok(count) => panic!("unexpected follow-up request of {count} bytes"),
            Err(error) => panic!("client left the connection open: {error}"),
        }
        listener.set_nonblocking(true).unwrap();
        let window = Instant::now() + Duration::from_millis(100);
        while Instant::now() < window {
            match listener.accept() {
                Ok(_) => panic!("unexpected second connection"),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("fixture accept failed: {error}"),
            }
        }
    });
    (address, handle)
}

fn trace_body(extra: &str) -> Vec<u8> {
    format!("<html><body><h1>APPLICATION TRACE</h1><h2>Request DETAILS</h2>{extra}</body></html>")
        .into_bytes()
}

#[test]
fn trace_page_with_both_markers_is_a_low_configuration_exposure_observation() {
    let (address, server) = serve(|socket| {
        assert_trace_request(socket);
        respond(
            socket,
            "200 OK",
            Some("text/html; charset=utf-8"),
            &trace_body(""),
            false,
        );
    });
    let rows = run(endpoint(address), TIMEOUT, &mut || true);
    server.join().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, "native-http-aspnet-trace");
    assert_eq!(rows[0].title, "ASP.NET trace page exposure");
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].severity, "low");
    assert!(rows[0].details.len() <= 4);
    assert!(rows[0].evidence.len() <= 900);
    assert!(rows[0].recommendation.len() <= 300);
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn page_missing_the_second_marker_is_not_reported() {
    let (address, server) = serve(|socket| {
        assert_trace_request(socket);
        respond(
            socket,
            "200 OK",
            Some("text/html"),
            b"<html><body>Application Trace</body></html>",
            false,
        );
    });
    let rows = run(endpoint(address), TIMEOUT, &mut || true);
    server.join().unwrap();
    assert!(rows.is_empty());
}

#[test]
fn non_html_media_type_is_not_reported_even_with_markers() {
    let (address, server) = serve(|socket| {
        assert_trace_request(socket);
        respond(
            socket,
            "200 OK",
            Some("application/octet-stream"),
            &trace_body(""),
            false,
        );
    });
    let rows = run(endpoint(address), TIMEOUT, &mut || true);
    server.join().unwrap();
    assert!(rows.is_empty());
}

#[test]
fn error_statuses_are_not_reported() {
    for status in ["404 Not Found", "500 Internal Server Error"] {
        let (address, server) = serve(move |socket| {
            assert_trace_request(socket);
            respond(socket, status, Some("text/html"), &trace_body(""), false);
        });
        let rows = run(endpoint(address), TIMEOUT, &mut || true);
        server.join().unwrap();
        assert!(rows.is_empty(), "unexpected rows for {status}");
    }
}

#[test]
fn serialized_row_discards_body_cookies_and_credentials() {
    let secret_body = trace_body("<p>sessionid=FAKE-SESSION-9f3c; password=FAKE-PASSWORD-7a1c</p>");
    let (address, server) = serve(move |socket| {
        assert_trace_request(socket);
        respond(socket, "200 OK", Some("text/html"), &secret_body, false);
    });
    let rows = run(endpoint(address), TIMEOUT, &mut || true);
    server.join().unwrap();
    assert_eq!(rows.len(), 1);
    let serialized = serde_json::to_string(&rows[0]).unwrap();
    assert!(!serialized.contains("FAKE-SESSION-9f3c"));
    assert!(!serialized.contains("FAKE-PASSWORD-7a1c"));
}

#[test]
fn body_beyond_the_inspection_limit_is_not_reported() {
    let mut body = vec![b'a'; 65536];
    body.extend_from_slice(b"Application Trace Request Details");
    let (address, server) = serve(move |socket| {
        assert_trace_request(socket);
        respond(socket, "200 OK", Some("text/html"), &body, true);
    });
    let rows = run(endpoint(address), TIMEOUT, &mut || true);
    server.join().unwrap();
    assert!(rows.is_empty());
}

#[test]
fn cancelled_run_never_opens_a_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let rows = run(
        endpoint(listener.local_addr().unwrap()),
        TIMEOUT,
        &mut || false,
    );
    assert!(rows.is_empty());
    thread::sleep(Duration::from_millis(100));
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
