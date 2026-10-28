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
    let (address, server) = serve(vec![
        (200, b" baseresponse1234567890"),
        (200, b" baseresponse1234567890"),
        (200, b"short"),
    ]);
    let rows = invoke(address, "");
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 3);
    assert!(requests[0].contains("/cumo_sqli_probe?id=1 "));
    assert!(requests[1].contains("AND+1%3D1"));
    assert!(requests[2].contains("AND+1%3D2"));
    assert_eq!(rows[0].status, "risk_indicator");
}

#[test]
fn matching_responses_stay_not_assessed() {
    let (address, server) = serve(vec![(200, b"same"), (200, b"same"), (200, b"same")]);
    let rows = invoke(address, "/app?id=1");
    server.join().unwrap();
    assert_eq!(rows[0].status, "not_assessed");
}
