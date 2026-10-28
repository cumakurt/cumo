// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    time::Duration,
};

fn serve(
    expected_requests: usize,
    handler: impl Fn(&str) -> (u16, &'static str) + Send + 'static,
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
                assert_eq!(payload, b"{}");
            }
            let line = request.lines().next().unwrap_or("");
            requests.push(line.into());
            let path = line.split_whitespace().nth(1).unwrap_or("");
            let (status, body) = handler(path);
            write!(
                socket,
                "HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len(),
                body = body
            )
            .unwrap();
        }
        requests
    });
    (address, handle)
}

fn invoke(address: SocketAddr) -> Vec<ResultRow> {
    run(
        Endpoint {
            address,
            host: "selected.example.test",
            interface: "",
            tls: false,
        },
        Duration::from_secs(2),
        &mut || true,
    )
}

#[test]
fn post_success_after_controls_is_risk_indicator() {
    let posts = r#"[{"id":7,"date":"2017-04-21T12:00:00"}]"#;
    let (address, server) = serve(3, move |path| {
        if path.starts_with("/index.php/wp-json/wp/v2/posts/7/") {
            (200, "{}")
        } else if path == POSTS_PATH {
            (200, posts)
        } else if path == MISSING_PATH {
            (404, r#"{"code":"rest_no_route"}"#)
        } else {
            (404, "{}")
        }
    });
    let rows = invoke(address);
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 3);
    assert_eq!(rows[0].status, "risk_indicator");
    assert_eq!(rows[0].severity, "medium");
    assert!(!serde_json::to_string(&rows).unwrap().contains("2017-04-21"));
}

#[test]
fn catchall_missing_path_prevents_risk_indicator() {
    let posts = r#"[{"id":3,"date":"2018-01-01T00:00:00"}]"#;
    let (address, server) = serve(2, move |path| {
        if path == POSTS_PATH || path == MISSING_PATH {
            (200, posts)
        } else {
            (404, "{}")
        }
    });
    let rows = invoke(address);
    server.join().unwrap();
    assert_eq!(rows[0].status, "observed");
    assert!(rows[0].details["Outcome"][0].contains("catch-all"));
}

#[test]
fn missing_path_failure_stays_not_assessed() {
    let posts = r#"[{"id":7,"date":"2017-04-21T12:00:00"}]"#;
    let (address, server) = serve(1, move |path| {
        assert_eq!(path, POSTS_PATH);
        (200, posts)
    });
    let rows = invoke(address);
    let _ = server.join();
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].details["Bounded exchanges"][1].contains("not assessed"));
}

#[test]
fn query_component_percent_encodes_spaces() {
    assert_eq!(
        query_component("2017-04-21T12:00:00"),
        "2017-04-21T12:00:00"
    );
    assert_eq!(query_component("a b"), "a%20b");
}
