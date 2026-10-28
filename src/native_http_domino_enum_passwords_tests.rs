// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    time::Duration,
};

fn audit(user: &str, pass: &str) -> AuditConfig {
    AuditConfig {
        enabled: true,
        factory_defaults: false,
        dictionary_source: "custom".into(),
        max_attempts: 1,
        usernames: vec![user.into()],
        passwords: vec![pass.into()],
        ..Default::default()
    }
}

fn serve(bodies: Vec<&'static str>) -> (SocketAddr, std::thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let mut requests = Vec::new();
        for body in bodies {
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
                String::from_utf8_lossy(&header)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .into(),
            );
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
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
            host: "domino.example.test",
            interface: "",
            tls: false,
        },
        &audit("Jim Brass", "fixture-secret"),
        Duration::from_secs(1),
        &mut || true,
    )
}

#[test]
fn document_links_are_bounded_and_normalized() {
    let body = r#"<a href="./People/Jim?OpenDocument">Jim</a><a href="/names.nsf/People/Sara?OpenDocument">Sara</a>"#;
    let links = document_links(body);
    assert_eq!(links.len(), 2);
    assert!(links.iter().all(|l| l.contains("OpenDocument")));
}

#[test]
fn person_advertisement_redacts_hash() {
    let body = r#"<input name="FullName" type="text" value="Jim Brass"><input name="HTTPPassword" type="text" value="(GYvlbOz2idzni5peJUdD)">"#;
    let ad = person_advertisement(body).unwrap();
    assert_eq!(ad, format!("Jim Brass: {REDACTED}"));
    assert!(!ad.contains("GYvlbOz2idzni5peJUdD"));
}

#[test]
fn view_and_document_flow_redacts_hashes() {
    let view = r#"<html><a href="./People/Jim?OpenDocument">Jim</a></html>"#;
    let person = r#"<input name="FullName" value="Jim Brass"><input name="HTTPPassword" value="(GYvlbOz2idzni5peJUdD)">"#;
    let (address, server) = serve(vec![view, person]);
    let rows = invoke(address);
    let requests = server.join().unwrap();
    assert!(requests[0].starts_with("GET /names.nsf/People?OpenView "));
    assert!(requests[1].contains("OpenDocument"));
    assert_eq!(rows[0].status, "risk_indicator");
    assert_eq!(
        rows[0].details["Password advertisements"],
        vec![format!("Jim Brass: {REDACTED}")]
    );
    let encoded = serde_json::to_string(&rows).unwrap();
    assert!(!encoded.contains("GYvlbOz2idzni5peJUdD"));
    assert!(!encoded.contains("fixture-secret"));
}

#[test]
fn unauthorized_stays_not_assessed() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            socket.read_exact(&mut byte).unwrap();
            header.push(byte[0]);
        }
        write!(
            socket,
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"Domino\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
    });
    let rows = invoke(address);
    assert_eq!(rows[0].status, "not_assessed");
}
