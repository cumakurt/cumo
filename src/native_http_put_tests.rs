// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    time::Duration,
};

fn serve(
    replies: Vec<(u16, Option<&'static [u8]>)>,
) -> (SocketAddr, std::thread::JoinHandle<Vec<String>>) {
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
                assert!(header.len() < 4096);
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
                assert_eq!(payload, PROBE_BODY);
            }
            requests.push(request.lines().next().unwrap_or("").into());
            let body = body.unwrap_or(b"");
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
fn validate_path_rejects_traversal_and_queries() {
    assert!(validate_path("/cumo_put_probe.txt").is_ok());
    assert!(validate_path("/a").is_ok());
    assert!(validate_path("").is_err());
    assert!(validate_path("/../escape").is_err());
    assert!(validate_path("/path?query=1").is_err());
    assert!(validate_path(&format!("/{}", "a".repeat(129))).is_err());
}

#[test]
fn successful_put_is_observed_and_attempts_delete_cleanup() {
    let (address, server) = serve(vec![(201, Some(b"stored")), (204, None)]);
    let rows = invoke(address, "/cumo_put_probe.txt");
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(requests[0].starts_with("PUT /cumo_put_probe.txt "));
    assert!(requests[1].starts_with("DELETE /cumo_put_probe.txt "));
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "observed");
    assert!(rows[0].details["Cleanup disposition"][0].contains("cleanup succeeded"));
    assert!(!serde_json::to_string(&rows).unwrap().contains("stored"));
}

#[test]
fn denied_put_stays_not_assessed() {
    let (address, server) = serve(vec![(405, None)]);
    let rows = invoke(address, "/cumo_put_probe.txt");
    server.join().unwrap();
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].details["Outcome"][0].contains("denied"));
}
