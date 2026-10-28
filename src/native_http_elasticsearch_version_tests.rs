// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    time::Duration,
};

fn serve(body: &'static str, status: u16) -> (SocketAddr, std::thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let mut requests = Vec::new();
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
        assert!(
            !request.to_ascii_lowercase().contains("groovy"),
            "request must not mention groovy"
        );
        assert!(
            !request.contains("_search"),
            "request must not mention _search"
        );
        assert!(
            !request.to_ascii_lowercase().contains("script_fields"),
            "request must not mention script_fields"
        );
        let line = request.lines().next().unwrap_or("").to_string();
        requests.push(line);
        write!(
            socket,
            "HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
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
fn parse_semver_accepts_strict_triples() {
    assert_eq!(
        parse_semver("1.3.7"),
        Some(SemVer {
            major: 1,
            minor: 3,
            patch: 7
        })
    );
    assert!(parse_semver("1.3").is_none());
    assert!(parse_semver("1.3.7.0").is_none());
    assert!(parse_semver("01.3.7").is_none());
    assert!(parse_semver("1.3.7-beta").is_none());
    assert!(parse_semver("").is_none());
}

#[test]
fn version_1_3_7_is_risk_indicator() {
    let (address, server) = serve(
        r#"{"version":{"number":"1.3.7"},"tagline":"You Know, for Search"}"#,
        200,
    );
    let rows = invoke(address);
    let requests = server.join().unwrap();
    assert_eq!(requests, vec!["GET / HTTP/1.1".to_string()]);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "risk_indicator");
    assert_eq!(rows[0].severity, "medium");
    assert!(rows[0].details["Advertised version"][0].contains("1.3.7"));
    // Full root body (tagline) must not be retained after version parse.
    let encoded = serde_json::to_string(&rows).unwrap();
    assert!(!encoded.contains("You Know, for Search"));
}

#[test]
fn version_1_4_2_is_risk_indicator() {
    let (address, server) = serve(r#"{"version":{"number":"1.4.2"}}"#, 200);
    let rows = invoke(address);
    let requests = server.join().unwrap();
    assert_eq!(requests, vec!["GET / HTTP/1.1".to_string()]);
    assert_eq!(rows[0].status, "risk_indicator");
}

#[test]
fn version_outside_window_is_observed() {
    for body in [
        r#"{"version":{"number":"1.4.3"}}"#,
        r#"{"version":{"number":"2.0.0"}}"#,
        r#"{"version":{"number":"1.2.9"}}"#,
    ] {
        let (address, server) = serve(body, 200);
        let rows = invoke(address);
        server.join().unwrap();
        assert_eq!(rows[0].status, "observed", "body={body}");
        assert!(
            rows[0].details["Outcome"][0].contains("outside the historical"),
            "body={body}"
        );
    }
}

#[test]
fn missing_version_is_not_assessed() {
    let (address, server) = serve(r#"{"tagline":"You Know, for Search"}"#, 200);
    let rows = invoke(address);
    let requests = server.join().unwrap();
    assert_eq!(requests, vec!["GET / HTTP/1.1".to_string()]);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].details["Outcome"][0].contains("version.number"));
}

#[test]
fn malformed_version_is_not_assessed() {
    let (address, server) = serve(r#"{"version":{"number":"1.4"}}"#, 200);
    let rows = invoke(address);
    server.join().unwrap();
    assert_eq!(rows[0].status, "not_assessed");
}

#[test]
fn window_bounds() {
    assert!(in_cve_window(parse_semver("1.3.0").unwrap()));
    assert!(in_cve_window(parse_semver("1.3.7").unwrap()));
    assert!(in_cve_window(parse_semver("1.4.0").unwrap()));
    assert!(in_cve_window(parse_semver("1.4.2").unwrap()));
    assert!(!in_cve_window(parse_semver("1.2.9").unwrap()));
    assert!(!in_cve_window(parse_semver("1.3.8").unwrap()));
    assert!(!in_cve_window(parse_semver("1.4.3").unwrap()));
    assert!(!in_cve_window(parse_semver("2.0.0").unwrap()));
}
