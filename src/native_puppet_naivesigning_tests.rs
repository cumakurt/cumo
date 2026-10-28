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
            let request = String::from_utf8(header).unwrap();
            if request.contains("Content-Length:") {
                let length = request
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix("Content-Length:")
                            .map(str::trim)
                            .and_then(|value| value.parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                let mut payload = vec![0; length];
                if length > 0 {
                    socket.read_exact(&mut payload).unwrap();
                }
                assert!(payload.starts_with(b"-----BEGIN CERTIFICATE REQUEST-----"));
            }
            requests.push(request.lines().next().unwrap_or("").into());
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

fn invoke(address: SocketAddr) -> Vec<ResultRow> {
    run(
        Endpoint {
            address,
            host: "puppet.example.test",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || true,
    )
}

#[test]
fn selected_matches_puppet_ports() {
    assert!(selected(8140, ""));
    assert!(selected(443, "PUPPETCA"));
    assert!(!selected(80, "HTTP"));
}

#[test]
fn autosign_certificate_is_risk_indicator_with_delete_cleanup() {
    let (address, server) = serve(vec![
        (200, b"submitted"),
        (
            200,
            b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        ),
        (204, b""),
    ]);
    let rows = invoke(address);
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 3);
    assert!(requests[0].starts_with("PUT /puppet-ca/v1/certificate_request/"));
    assert!(requests[1].starts_with("GET /puppet-ca/v1/certificate/"));
    assert!(requests[2].starts_with("DELETE /puppet-ca/v1/certificate/"));
    assert_eq!(rows[0].status, "risk_indicator");
    assert!(rows[0].details["Cleanup disposition"][0].contains("cleanup succeeded"));
}

#[test]
fn unsigned_certificate_stays_not_assessed() {
    let (address, server) = serve(vec![(200, b"submitted"), (404, b"missing")]);
    let rows = invoke(address);
    server.join().unwrap();
    assert_eq!(rows[0].status, "not_assessed");
}
