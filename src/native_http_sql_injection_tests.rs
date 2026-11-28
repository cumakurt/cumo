// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    time::Duration,
};

fn serve(replies: Vec<(u16, &'static [u8])>) -> (SocketAddr, std::thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let mut requests = Vec::new();
        for (status, body) in replies {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                socket.read_exact(&mut byte).unwrap();
                header.push(byte[0]);
                assert!(header.len() < 8192);
            }
            requests.push(
                String::from_utf8(header)
                    .unwrap()
                    .lines()
                    .next()
                    .unwrap_or("")
                    .into(),
            );
            write!(
                socket,
                "HTTP/1.1 {status} Fixture\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            socket.write_all(body).unwrap();
        }
        requests
    });
    (address, handle)
}

fn invoke(address: SocketAddr, path: &str) -> Vec<ResultRow> {
    run(
        Endpoint {
            address,
            host: "selected.example.test",
            interface: "",
            tls: false,
        },
        path,
        Duration::from_secs(1),
        &mut || true,
    )
}

#[test]
fn validate_path_allows_empty_and_rejects_quotes() {
    assert!(validate_path("").is_ok());
    assert!(validate_path("/cumo_sqli_probe?id=1").is_ok());
    assert!(validate_path("/x?id=1'or").is_err());
    assert!(validate_path("/../escape").is_err());
}

#[test]
fn boolean_differential_is_risk_indicator() {
    // baseline, numeric true #1, numeric true #2, numeric false. The numeric context already
    // indicates, so the single-quote context is never probed.
    let (address, server) = serve(vec![
        (200, b" baseresponse1234567890"),
        (200, b" baseresponse1234567890"),
        (200, b" baseresponse1234567890"),
        (200, b"short"),
    ]);
    let rows = invoke(address, "");
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 4);
    assert!(requests[0].contains("/cumo_sqli_probe?id=1 "));
    assert!(requests[1].contains("AND+1%3D1"));
    assert!(requests[2].contains("AND+1%3D1"));
    assert!(requests[3].contains("AND+1%3D2"));
    assert_eq!(rows[0].status, "risk_indicator");
}

#[test]
fn single_quote_context_is_risk_indicator() {
    // Numeric context shows no split (all identical), but the single-quote context does.
    let (address, server) = serve(vec![
        (200, b"baseline-body"),
        (200, b"baseline-body"),
        (200, b"baseline-body"),
        (200, b"baseline-body"),
        (200, b"baseline-body"),
        (200, b"baseline-body"),
        (200, b"false-differs"),
    ]);
    let rows = invoke(address, "/app?id=1");
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 7);
    assert!(requests[4].contains("%27+AND+%271%27%3D%271"));
    assert!(requests[6].contains("%27+AND+%271%27%3D%272"));
    assert_eq!(rows[0].status, "risk_indicator");
}

#[test]
fn unstable_true_probe_stays_not_assessed() {
    // The two true probes disagree, so no stable boolean split is established in either context.
    let (address, server) = serve(vec![
        (200, b"baseline-body"),
        (200, b"baseline-body"),
        (200, b"true-drifted"),
        (200, b"false-body"),
        (200, b"baseline-body"),
        (200, b"true-drifted"),
        (200, b"false-body"),
    ]);
    let rows = invoke(address, "/app?id=1");
    server.join().unwrap();
    assert_eq!(rows[0].status, "not_assessed");
}

#[test]
fn matching_responses_stay_not_assessed() {
    // Every probe in both contexts returns the same body: baseline + numeric(3) + quote(3).
    let (address, server) = serve(vec![(200, b"same"); 7]);
    let rows = invoke(address, "/app?id=1");
    server.join().unwrap();
    assert_eq!(rows[0].status, "not_assessed");
}

#[test]
fn oversized_body_is_compared_on_prefix_hash() {
    // Bodies beyond 64 KiB must not fail the check; a differing prefix still splits true/false.
    let big_true: &'static [u8] = vec![b'a'; 70000].leak();
    let big_false: &'static [u8] = {
        let mut body = vec![b'a'; 70000];
        body[0] = b'b';
        body.leak()
    };
    let (address, server) = serve(vec![
        (200, big_true),
        (200, big_true),
        (200, big_true),
        (200, big_false),
    ]);
    let rows = invoke(address, "/app?id=1");
    server.join().unwrap();
    assert_eq!(rows[0].status, "risk_indicator");
}
