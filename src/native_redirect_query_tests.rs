// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    thread::{self, JoinHandle},
    time::Instant,
};

const SELECTED_URI: &str = "/return?state=a%2Fb%3DPRIVATE&next=%2Fhome&mode=1";
const ORIGIN: &str = "redirect-origin.example.test";

fn endpoint(address: SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: ORIGIN,
        interface: "",
        tls: false,
    }
}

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
                    "redirect fixture received no connection"
                );
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("redirect fixture accept failed: {error}"),
        }
    }
}

fn request(socket: &mut TcpStream) -> String {
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        socket.read_exact(&mut byte).unwrap();
        header.push(byte[0]);
        assert!(header.len() <= 8192);
    }
    String::from_utf8(header).unwrap()
}

fn submitted_destination(request: &str) -> String {
    let first = request.lines().next().unwrap();
    let uri = first
        .strip_prefix("GET ")
        .unwrap()
        .strip_suffix(" HTTP/1.1")
        .unwrap();
    let encoded = uri
        .strip_prefix("/return?state=a%2Fb%3DPRIVATE&next=")
        .unwrap()
        .strip_suffix("&mode=1")
        .unwrap();
    let nonce = encoded
        .strip_prefix("https%3A%2F%2Fcumo-redirect-")
        .unwrap()
        .strip_suffix(".invalid%2F")
        .unwrap();
    assert_eq!(nonce.len(), 32);
    assert!(nonce.bytes().all(|byte| byte.is_ascii_hexdigit()));
    format!("https://cumo-redirect-{nonce}.invalid/")
}

fn fixture(
    response: impl FnOnce(&str) -> Vec<u8> + Send + 'static,
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut socket = accept(&listener);
        let request = request(&mut socket);
        assert!(request.contains(&format!("\r\nHost: {ORIGIN}:{}\r\n", address.port())));
        let lower = request.to_ascii_lowercase();
        for forbidden in [
            "\r\nauthorization:",
            "\r\nproxy-authorization:",
            "\r\ncookie:",
        ] {
            assert!(!lower.contains(forbidden));
        }
        socket.write_all(&response(&request)).unwrap();
        let _ = socket.shutdown(Shutdown::Write);
        match socket.read(&mut [0]) {
            Ok(0) => (),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::NotConnected
                ) => {}
            result => panic!("unexpected repeated request: {result:?}"),
        }
        assert!(listener.accept().is_err(), "a second connection was opened");
    });
    (address, server)
}

fn reply(status: u16, location: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status} Fixture\r\nLocation: {location}\r\nSet-Cookie: PRIVATE_COOKIE\r\nContent-Length: 12\r\nConnection: close\r\n\r\nPRIVATE_BODY"
    )
    .into_bytes()
}

fn invoke(address: SocketAddr) -> Vec<ResultRow> {
    run(
        endpoint(address),
        SELECTED_URI,
        Duration::from_secs(1),
        &mut || true,
    )
}

#[test]
fn one_selected_get_verifies_a_fresh_destination_without_retaining_private_context() {
    let (address, server) = fixture(|request| reply(302, &submitted_destination(request)));
    let rows = invoke(address);
    server.join().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "risk_indicator");
    assert_eq!(rows[0].severity, "low");
    assert_eq!(rows[0].details["Selected parameter"], ["next"]);
    assert_eq!(rows[0].details["Observed HTTP status"], ["302"]);
    assert!(crate::protocol_checks::validate(&rows));
    let saved = serde_json::to_string(&rows).unwrap();
    for private in ["PRIVATE", "cumo-redirect-", "state=", "/return?"] {
        assert!(!saved.contains(private), "retained {private}");
    }
}

#[test]
fn fixed_allowlisted_destinations_and_partial_canary_matches_do_not_qualify() {
    for mode in 0..3 {
        let (address, server) = fixture(move |request| {
            let canary = submitted_destination(request);
            let location = match mode {
                0 => "https://approved.example.test/done".into(),
                1 => canary.replace(".invalid/", ".invalid.example.test/"),
                _ => format!("{canary}?extra=1"),
            };
            reply(302, &location)
        });
        let rows = invoke(address);
        server.join().unwrap();
        assert_eq!(rows[0].status, "observed");
        assert_eq!(rows[0].severity, "info");
        assert!(crate::protocol_checks::validate(&rows));
        let saved = serde_json::to_string(&rows).unwrap();
        assert!(!saved.contains("approved.example.test"));
        assert!(!saved.contains("cumo-redirect-"));
    }
}

#[test]
fn a_location_header_without_a_redirect_status_is_not_acceptance() {
    let (address, server) = fixture(|request| reply(200, &submitted_destination(request)));
    let rows = invoke(address);
    server.join().unwrap();
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["Observed HTTP status"], ["200"]);
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn malformed_truncated_and_duplicate_location_responses_remain_unassessed() {
    for mode in 0..4 {
        let (address, server) = fixture(move |request| {
            let canary = submitted_destination(request);
            match mode {
                0 => format!("HTTP/1.1 302 Found\r\nLocation: {canary}\r\nLocation: {canary}\r\nContent-Length: 0\r\n\r\n"),
                1 => format!("HTTP/1.1 302 Found\r\nLocation: {canary}\r\nContent-Length: 100\r\n\r\nPRIVATE_SHORT"),
                2 => format!("HTTP/1.1 302 Found\r\nLocation: {canary}\r\n"),
                _ => format!("HTTP/1.1 302 Found\r\nLocation: {canary}\nInjected: PRIVATE\r\nContent-Length: 0\r\n\r\n"),
            }.into_bytes()
        });
        let rows = invoke(address);
        server.join().unwrap();
        assert_eq!(rows[0].status, "not_assessed", "mode {mode}");
        assert!(crate::protocol_checks::validate(&rows));
        assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    }
}

#[test]
fn strict_query_scope_skips_before_activity_or_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = endpoint(listener.local_addr().unwrap());
    for uri in [
        "/return",
        "/return?state=x",
        "/return?next=x&NEXT=y",
        "/return?next=x&n%65xt=y",
        "/return?next=x&url=y",
        "/return?next=x&state=a+b",
        "/return?next=x;state=y",
        "/return?next=x&state=a%3Bb",
        "/return?next=x&state=%0d%0aPRIVATE",
        "/return?next=%ZZ",
        "/return?next=x&state",
        "/return?next=x&state=1&state=2",
        "/return?next=x#fragment",
        "//other.example/return?next=x",
        "/../return?next=x",
        "/return?next=x&&state=y",
    ] {
        assert!(
            run(endpoint, uri, Duration::from_secs(1), &mut || panic!(
                "invalid query reached activity: {uri}"
            ))
            .is_empty()
        );
    }
    let oversized_field = format!("/return?next=x&state={}", "a".repeat(513));
    assert!(
        run(
            endpoint,
            &oversized_field,
            Duration::from_secs(1),
            &mut || panic!("oversized query field reached activity")
        )
        .is_empty()
    );
    assert!(listener.accept().is_err());
}

#[test]
fn replacement_preserves_other_query_bytes_and_encoded_parameter_name() {
    let selected = selected_query("/return?state=a%2Fb%3DPRIVATE&n%65xt=%2Fhome&mode=1").unwrap();
    let rewritten = request_uri(&selected, "https://canary.invalid/").unwrap();
    assert_eq!(selected.redirect_key, "next");
    assert_eq!(
        rewritten,
        "/return?state=a%2Fb%3DPRIVATE&n%65xt=https%3A%2F%2Fcanary.invalid%2F&mode=1"
    );
    // Each field must respect the shared decoder's 512-byte limit; exercise the
    // whole rewritten URI limit using several individually valid fields.
    let mut original = "/return?next=x".to_owned();
    for index in 0..4 {
        let key = format!("&state{index}=");
        let remaining = MAX_URI - 8 - original.len() - key.len();
        original.push_str(&key);
        original.push_str(&"a".repeat(remaining.min(500)));
    }
    assert_eq!(original.len(), MAX_URI - 8);
    let selected = selected_query(&original).unwrap();
    assert!(request_uri(&selected, "https://canary.invalid/").is_none());
}

#[test]
fn cancelled_and_non_unicast_scopes_never_open_a_transport() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let rows = run(
        endpoint(listener.local_addr().unwrap()),
        SELECTED_URI,
        Duration::from_secs(1),
        &mut || false,
    );
    assert_eq!(rows[0].status, "not_assessed");
    for address in ["0.0.0.0:80", "224.0.0.1:80", "255.255.255.255:80"] {
        let rows = run(
            endpoint(address.parse().unwrap()),
            SELECTED_URI,
            Duration::from_secs(1),
            &mut || panic!("non-unicast scope reached activity"),
        );
        assert_eq!(rows[0].status, "not_assessed");
        assert!(crate::protocol_checks::validate(&rows));
    }
    assert!(listener.accept().is_err());
}

#[test]
fn existing_https_uses_the_selected_sni_and_never_downgrades_to_plaintext() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut socket = accept(&listener);
        let mut record = [0u8; 5];
        socket.read_exact(&mut record).unwrap();
        assert_eq!(&record[..2], &[22, 3]);
        let length = usize::from(u16::from_be_bytes([record[3], record[4]]));
        assert!((4..=16384).contains(&length));
        let mut hello = vec![0u8; length];
        socket.read_exact(&mut hello).unwrap();
        assert_eq!(hello[0], 1);
        assert!(
            hello
                .windows(ORIGIN.len())
                .any(|bytes| bytes == ORIGIN.as_bytes())
        );
        socket.shutdown(Shutdown::Both).unwrap();
        assert!(listener.accept().is_err());
    });
    let rows = run(
        Endpoint {
            tls: true,
            ..endpoint(address)
        },
        SELECTED_URI,
        Duration::from_secs(1),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(rows[0].status, "not_assessed");
    assert!(crate::protocol_checks::validate(&rows));
}
