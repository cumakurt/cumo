// SPDX-License-Identifier: AGPL-3.0-only
//! Real loopback HTTP boundary, with no scanner, scheduler or intelligence worker.
use super::*;
use std::{fs, net::Shutdown, sync::Arc};

fn exchange(engine: &Arc<engine::Engine>, build: impl FnOnce(&str) -> String) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let host = address.to_string();
    let request = build(&host);
    let engine = engine.clone();
    let worker = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        serve(&mut socket, &engine, &host, "fixture-session-token").unwrap();
    });
    let mut client = TcpStream::connect(address).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client.write_all(request.as_bytes()).unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let mut bytes = Vec::new();
    client.read_to_end(&mut bytes).unwrap();
    worker.join().unwrap();
    String::from_utf8(bytes).unwrap()
}
#[test]
fn http_mutations_require_token_origin_and_unambiguous_framing() {
    let root = std::env::temp_dir().join(operations::id("cumo-http-boundary"));
    let engine = engine::Engine::open(&root).unwrap();
    let body = r#"{"name":"HTTP fixture","targets":"192.0.2.10","ports":"22","nuclei":false}"#;
    for (headers, expected) in [
        ("", 403),
        (
            "X-Cumo-Token: fixture-session-token\r\nOrigin: https://example.invalid\r\n",
            403,
        ),
        (
            "X-Cumo-Token: fixture-session-token\r\nSec-Fetch-Site: cross-site\r\n",
            403,
        ),
        (
            "X-Cumo-Token: fixture-session-token\r\nTransfer-Encoding: chunked\r\n",
            400,
        ),
        (
            "X-Cumo-Token: fixture-session-token\r\nContent-Length: 1\r\n",
            400,
        ),
    ] {
        let response = exchange(&engine, |host| {
            format!(
                "POST /api/tasks HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{headers}\r\n{body}",
                body.len()
            )
        });
        assert!(
            response.starts_with(&format!("HTTP/1.1 {expected}")),
            "{response}"
        );
    }
    assert!(
        engine
            .resolve(None)
            .unwrap()
            .1
            .lock()
            .unwrap()
            .workspace
            .tasks
            .is_empty()
    );
    let response = exchange(&engine, |host| {
        format!(
            "POST /api/tasks HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nX-Cumo-Token: fixture-session-token\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    });
    assert!(response.starts_with("HTTP/1.1 200"));
    let (_, store) = engine.resolve(None).unwrap();
    assert_eq!(store.lock().unwrap().workspace.tasks[0].status, "queued");
    assert!(store.lock().unwrap().active_tasks.is_empty());
    drop(store);
    drop(engine);
    fs::remove_dir_all(root).unwrap();
}
#[test]
fn http_rejects_foreign_hosts_and_oversized_bodies_without_starting_work() {
    let root = std::env::temp_dir().join(operations::id("cumo-http-limits"));
    let engine = engine::Engine::open(&root).unwrap();
    let foreign = exchange(&engine, |_| {
        "GET /api/state HTTP/1.1\r\nHost: foreign.invalid\r\n\r\n".into()
    });
    assert!(foreign.starts_with("HTTP/1.1 403"));
    let large = exchange(&engine, |host| {
        format!(
            "POST /api/tasks HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY + 1
        )
    });
    assert!(large.starts_with("HTTP/1.1 413"));
    let page = exchange(&engine, |host| {
        format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n")
    });
    assert!(page.starts_with("HTTP/1.1 200"));
    assert!(page.contains("frame-ancestors 'none'"));
    assert!(page.contains("X-Content-Type-Options: nosniff"));
    drop(engine);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn server_binding_accepts_only_loopback_addresses() {
    for address in ["127.0.0.1", "127.0.0.2", "::1"] {
        assert!(parse_loopback_address(address).is_ok());
    }
    for address in [
        "0.0.0.0",
        "::",
        "192.168.52.104",
        "example.com",
        "127.0.0.1:8362",
    ] {
        assert!(parse_loopback_address(address).is_err());
    }
}
