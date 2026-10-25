// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{BufRead, BufReader, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
const ROOT: &str = r#"{"componentsVersion":{"ns_server":"7.6.2-1-enterprise","kernel":"8.0","sasl":"4.0"},"implementationVersion":"7.6.2-1-enterprise","isAdminCreds":true,"uuid":"PRIVATE","pools":[{"name":"default","uri":"http://192.0.2.44/PRIVATE","streamingUri":"/PRIVATE"}],"settings":{"password":"PRIVATE"}}"#;
fn node(index: usize) -> Value {
    serde_json::json!({"hostname":format!("node{index}.invalid:8091"),"version":"7.6.2-1-enterprise","os":"x86_64-unknown-linux-gnu","status":"healthy","uptime":"1234","memoryTotal":4096,"memoryFree":2048,"services":["kv","n1ql"],"otpNode":"PRIVATE","password":"PRIVATE","ports":{"PRIVATE":1234}})
}
fn cluster(count: usize) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"nodes":(0..count).map(node).collect::<Vec<_>>(),"controllers":{"PRIVATE":"/PRIVATE"},"bucketNames":["PRIVATE"]})).unwrap()
}
#[test]
fn cluster_versions_and_node_advertisements_discard_identities_secrets_and_returned_resources() {
    let mut row = unavailable();
    update(
        &mut row,
        "/pools",
        200,
        Some("application/json"),
        None,
        ROOT.as_bytes(),
    );
    assert_eq!(row.status, "observed");
    assert!(permits_nodes(&row));
    assert_eq!(
        row.details["Implementation version advertisement"],
        ["7.6.2-1-enterprise"]
    );
    update(
        &mut row,
        "/pools/default",
        200,
        Some("application/json"),
        None,
        &cluster(2),
    );
    assert_eq!(row.details["Validated node count"], ["2"]);
    assert_eq!(
        row.details["Node identity advertisements"],
        ["#1 node0.invalid:8091", "#2 node1.invalid:8091"]
    );
    assert_eq!(
        row.details["Node role advertisements"],
        ["#1 kv, n1ql", "#2 kv, n1ql"]
    );
    assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
    assert!(crate::protocol_checks::validate(&[row]));
    assert!(advertised("Couchbase Server/7.6"));
    assert!(advertised("Membase Server"));
    for value in [
        "NotCouchbase Server",
        "Couchbase Server-spoof",
        "Membase Servers",
    ] {
        assert!(!advertised(value));
    }
}
#[test]
fn failures_and_duplicate_json_never_become_empty_inventory_and_prior_cluster_metadata_survives() {
    for (status, mime, body) in [
        (403, Some("application/json"), b"PRIVATE".as_slice()),
        (200, Some("text/html"), ROOT.as_bytes()),
        (
            200,
            Some("application/json"),
            br#"{"componentsVersion":{},"pools":[]}"#,
        ),
        (200, Some("application/json"), br#"{"pools":[],"pools":[]}"#),
    ] {
        let mut row = unavailable();
        update(&mut row, "/pools", status, mime, None, body);
        assert_eq!(row.status, "not_assessed");
        assert!(!permits_nodes(&row));
        assert!(!row.details.contains_key("Advertised visible pool count"));
    }
    let mut row = unavailable();
    update(
        &mut row,
        "/pools",
        200,
        Some("application/json"),
        None,
        ROOT.as_bytes(),
    );
    update(
        &mut row,
        "/pools/default",
        401,
        Some("application/json"),
        None,
        b"PRIVATE auth response",
    );
    assert_eq!(row.status, "observed");
    assert!(!row.details.contains_key("Validated node count"));
    assert!(row.details["Node assessment"][0].contains("401"));
    assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
    let mut direct = unavailable();
    update(
        &mut direct,
        "/pools/default",
        200,
        Some("application/json"),
        None,
        &cluster(1),
    );
    assert_eq!(direct.status, "not_assessed");
    update(
        &mut direct,
        "/pools/default",
        200,
        Some("application/json"),
        Some("Couchbase Server"),
        &cluster(1),
    );
    assert_eq!(direct.status, "observed");
    for end in 0..ROOT.len() {
        assert!(
            crate::native_json::parse(&ROOT.as_bytes()[..end])
                .and_then(|value| pools(&value).ok())
                .is_none()
        );
    }
}
#[test]
fn bounded_node_lists_preserve_complete_cores_and_mark_invalid_optional_or_later_fields() {
    let mut values = vec![node(0), node(1)];
    values[0]["uptime"] = Value::from("PRIVATE");
    values[0]["services"] = Value::from("PRIVATE");
    values[1]["hostname"] = Value::from("http://PRIVATE/path");
    let details = nodes(&serde_json::json!({"nodes":values})).unwrap();
    assert_eq!(details["Validated node count"], ["1"]);
    assert!(
        details["Node optional/remaining assessment"]
            .iter()
            .any(|note| note.starts_with("Remaining nodes"))
    );
    assert!(!serde_json::to_string(&details).unwrap().contains("PRIVATE"));
    let value = crate::native_json::parse(&cluster(65)).unwrap();
    let details = nodes(&value).unwrap();
    assert_eq!(details["Validated node count"], ["64"]);
    assert_eq!(details["Node identity advertisements"].len(), 16);
    let mut duplicate = vec![node(0), node(0)];
    duplicate[1]["version"] = Value::from("8.0");
    assert_eq!(
        nodes(&serde_json::json!({"nodes":duplicate})).unwrap()["Validated node count"],
        ["1"]
    );
    assert_eq!(
        nodes(&serde_json::json!({"nodes":[]})).unwrap()["Validated node count"],
        ["0"]
    );
    assert!(nodes(&serde_json::json!({"nodes":[{}]})).is_err());
}
#[test]
fn explicit_metadata_urls_keep_their_path_query_and_never_expand_to_a_returned_pool() {
    for path in ["/pools?token=PRIVATE", "/pools/default?token=PRIVATE"] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let worker = std::thread::spawn(move || {
            for method in ["HEAD", "OPTIONS", "GET"] {
                let (socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut input = BufReader::new(socket);
                let mut line = String::new();
                input.read_line(&mut line).unwrap();
                assert_eq!(line, format!("{method} {path} HTTP/1.1\r\n"));
                loop {
                    line.clear();
                    assert!(input.read_line(&mut line).unwrap() > 0);
                    if line == "\r\n" {
                        break;
                    }
                    assert!(!line.starts_with("Authorization:"));
                }
                let body = if method != "GET" {
                    vec![]
                } else if path.starts_with("/pools/default") {
                    cluster(1)
                } else {
                    ROOT.as_bytes().to_vec()
                };
                let mut socket = input.into_inner();
                socket.write_all(format!("HTTP/1.1 200 OK\r\nServer: Couchbase Server\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes()).unwrap();
                socket.write_all(&body).unwrap();
            }
            listener.set_nonblocking(true).unwrap();
            assert!(listener.accept().is_err());
        });
        let rows = crate::native_http::run(
            address,
            &format!("http://selected.invalid{path}"),
            "http",
            "",
            Duration::from_secs(1),
            false,
            || true,
        );
        worker.join().unwrap();
        assert!(crate::protocol_checks::validate(&rows));
        let row = rows
            .iter()
            .find(|row| row.id == "native-couchbase-http-info")
            .unwrap();
        assert_eq!(row.status, "observed");
        assert!(!serde_json::to_string(row).unwrap().contains("PRIVATE"));
        assert_eq!(
            row.details.contains_key("Validated node count"),
            path.starts_with("/pools/default")
        );
    }
}
#[test]
fn bare_host_uses_two_fixed_metadata_paths_and_preserves_root_when_node_access_is_denied() {
    for denied in [false, true] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let finished = done.clone();
        let worker = std::thread::spawn(move || {
            let mut paths = Vec::new();
            let until = Instant::now() + Duration::from_secs(8);
            while !finished.load(Ordering::Relaxed) && Instant::now() < until {
                let (socket, _) = match listener.accept() {
                    Ok(socket) => socket,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(error) => panic!("fixture accept {error}"),
                };
                socket
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                let mut input = BufReader::new(socket);
                let mut first = String::new();
                input.read_line(&mut first).unwrap();
                let fields = first.split_ascii_whitespace().collect::<Vec<_>>();
                let method = fields[0];
                let path = fields[1];
                paths.push((method.to_owned(), path.to_owned()));
                let mut line = String::new();
                let mut length = 0;
                loop {
                    line.clear();
                    assert!(input.read_line(&mut line).unwrap() > 0);
                    if line == "\r\n" {
                        break;
                    }
                    assert!(!line.starts_with("Authorization:"));
                    if let Some(value) = line.strip_prefix("Content-Length: ") {
                        length = value.trim().parse::<usize>().unwrap();
                        assert!(length < 8192);
                    }
                }
                let mut discard = vec![0; length];
                std::io::Read::read_exact(&mut input, &mut discard).unwrap();
                let (code, body) = match (method, path) {
                    ("HEAD" | "OPTIONS", "/") => (200, vec![]),
                    ("GET", "/pools") => (200, ROOT.as_bytes().to_vec()),
                    ("GET", "/pools/default") if denied => (403, b"PRIVATE denial".to_vec()),
                    ("GET", "/pools/default") => (200, cluster(1)),
                    _ => (404, vec![]),
                };
                let mut socket = input.into_inner();
                socket.write_all(format!("HTTP/1.1 {code} Fixture\r\nServer: Couchbase Server\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes()).unwrap();
                socket.write_all(&body).unwrap();
            }
            paths
        });
        let rows = crate::native_http::run(
            address,
            "selected.invalid",
            "http",
            "",
            Duration::from_secs(1),
            false,
            || true,
        );
        done.store(true, Ordering::Relaxed);
        let paths = worker.join().unwrap();
        assert_eq!(paths.iter().filter(|(_, path)| path == "/pools").count(), 1);
        assert_eq!(
            paths
                .iter()
                .filter(|(_, path)| path == "/pools/default")
                .count(),
            1
        );
        assert!(!paths.iter().any(|(_, path)| path.contains("PRIVATE")
            || path.contains("buckets")
            || path.contains("Streaming")));
        assert!(crate::protocol_checks::validate(&rows));
        let row = rows
            .iter()
            .find(|row| row.id == "native-couchbase-http-info")
            .unwrap();
        assert_eq!(row.status, "observed");
        assert_eq!(row.details.contains_key("Validated node count"), !denied);
        if denied {
            assert!(row.details["Node assessment"][0].contains("403"));
        }
        assert_eq!(row.details["Metadata request outcomes"].len(), 2);
        assert!(!serde_json::to_string(row).unwrap().contains("PRIVATE"));
    }
}
