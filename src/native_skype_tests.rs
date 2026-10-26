// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::Write,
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

fn configure(socket: &std::net::TcpStream) {
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
}

/// Serves the first probe and, when requested, a second connection. The second
/// accept is bounded so a regression that skips the probe fails instead of
/// hanging the test.
fn fixture(first: &[u8], second: Option<&[u8]>) -> Vec<ResultRow> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let first = first.to_vec();
    let second = second.map(<[u8]>::to_vec);
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        configure(&socket);
        assert_eq!(
            crate::native_transport_fixture::bytes(&mut socket, HTTP_PROBE.len()).as_slice(),
            HTTP_PROBE
        );
        socket.write_all(&first).unwrap();
        crate::native_transport_fixture::finish(socket);
        let Some(second) = second else {
            return;
        };
        listener.set_nonblocking(true).unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        let (mut socket, _) = loop {
            match listener.accept() {
                Ok(accepted) => break accepted,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < until,
                        "client never opened the second bounded probe"
                    );
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("fixture accept failed: {error}"),
            }
        };
        socket.set_nonblocking(false).unwrap();
        configure(&socket);
        assert_eq!(
            crate::native_transport_fixture::bytes(&mut socket, RANDOM_PROBE.len()).as_slice(),
            RANDOM_PROBE
        );
        socket.write_all(&second).unwrap();
        crate::native_transport_fixture::finish(socket);
    });
    let rows = run(endpoint(address), Duration::from_millis(500), &mut || true);
    server.join().unwrap();
    assert!(crate::protocol_checks::validate(&rows));
    rows
}

fn assert_not_assessed(rows: &[ResultRow]) {
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "not_assessed");
    assert_eq!(rows[0].severity, "info");
    assert!(rows[0].details.contains_key("Assessment"));
    assert!(rows[0].evidence.len() <= 1024);
}

#[test]
fn exact_sentinel_and_binary_random_reply_match_the_reference_heuristic() {
    let rows = fixture(HTTP_SENTINEL, Some(b"\x00\x01\x02SECRETabcdef"));
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].severity, "info");
    assert!(rows[0].details["HTTP sentinel"][0].contains("Exact 26-byte"));
    assert!(
        rows[0].details["Random-data response"][0]
            .contains("3 non-text bytes; raw bytes discarded")
    );
    assert!(rows[0].details["Detected signature"][0].contains("reference Skype v2 heuristic"));
    assert!(!serde_json::to_string(&rows).unwrap().contains("SECRET"));
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn whitespace_is_not_counted_as_a_non_text_marker() {
    let rows = fixture(HTTP_SENTINEL, Some(b"\t\n\r \x7f\x80\x81abcdefgh"));
    assert_eq!(rows[0].status, "observed");
    assert!(rows[0].details["Random-data response"][0].contains("3 non-text bytes"));
}

#[test]
fn wrong_incomplete_or_non_matching_sentinel_is_not_assessed() {
    for first in [
        b"HTTP/1.0 404 Not Found\r\n".as_slice(),
        b"HTTP/1.1 404 Not Found\r\n\r\n",
        b"HTTP/1.0 200 OK\r\n\r\nHTTP",
        b"",
        b"\xff\xfe\xfd\xfc\xfb\xfa\xf9\xf8\xf7\xf6\xf5\xf4\xf3\xf2\xf1\xf0\xef\xee\xed\xec\xeb\xea\xe9\xe8\xe7\xe6",
    ] {
        let rows = fixture(first, None);
        assert_not_assessed(&rows);
        assert!(
            !serde_json::to_string(&rows)
                .unwrap()
                .contains("HTTP/1.0 200")
        );
    }
}

#[test]
fn printable_echo_short_or_insufficiently_binary_reply_is_not_assessed() {
    for second in [
        b"random data\r\n\r\n".as_slice(),
        b"\x00\x01abcdefghijklm",
        b"\x00\x01",
        b"",
    ] {
        let rows = fixture(HTTP_SENTINEL, Some(second));
        assert_not_assessed(&rows);
    }
}

#[test]
fn cancellation_before_network_never_connects() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let rows = run(endpoint(address), Duration::from_secs(1), &mut || false);
    assert!(rows.is_empty());
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn non_unicast_and_tls_endpoints_are_rejected_before_network() {
    for (address, tls) in [
        ("224.0.0.251:5353".parse().unwrap(), false),
        ("0.0.0.0:80".parse().unwrap(), false),
        ("127.0.0.1:1".parse().unwrap(), true),
    ] {
        let rows = run(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls,
            },
            Duration::from_secs(1),
            &mut || true,
        );
        assert_not_assessed(&rows);
        assert!(rows[0].details["Assessment"][0].contains("rejected before transport"));
    }
}
