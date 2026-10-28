// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::TcpListener,
    thread,
};

fn audit() -> AuditConfig {
    AuditConfig {
        enabled: true,
        factory_defaults: false,
        dictionary_source: "custom".into(),
        protocols: vec![],
        usernames: vec!["fixture-user".into()],
        passwords: vec!["fixture-secret".into()],
        max_attempts: 1,
        ..Default::default()
    }
}

fn pack_str(value: &str) -> Vec<u8> {
    let mut out = Vec::new();
    if value.len() <= 31 {
        out.push(0xa0 + value.len() as u8);
    } else {
        out.push(0xda);
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(value.as_bytes());
    out
}

fn pack_map(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut out = vec![0x80 + pairs.len() as u8];
    for (key, value) in pairs {
        out.extend(pack_str(key));
        out.extend(pack_str(value));
    }
    out
}

fn http_response(body: &[u8]) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: binary/message-pack\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .as_bytes()
    .iter()
    .chain(body)
    .copied()
    .collect()
}

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

fn read_request(socket: &mut std::net::TcpStream) -> Vec<u8> {
    let mut request = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let read = socket.read(&mut buf).unwrap();
        if read == 0 {
            break;
        }
        request.extend_from_slice(&buf[..read]);
        if let Some(header_end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
            let headers = &request[..header_end];
            let length = headers
                .split(|byte| *byte == b'\n')
                .filter_map(|line| {
                    let line = line.strip_suffix(b"\r").unwrap_or(line);
                    line.strip_prefix(b"Content-Length: ")
                        .and_then(|value| std::str::from_utf8(value).ok())
                        .and_then(|value| value.trim().parse::<usize>().ok())
                })
                .next()
                .unwrap_or(0);
            let body_start = header_end + 4;
            while request.len() < body_start + length {
                let read = socket.read(&mut buf).unwrap();
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&buf[..read]);
            }
            break;
        }
    }
    request
}

fn request_body(request: &[u8]) -> &[u8] {
    let body_start = request
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|idx| idx + 4)
        .unwrap();
    &request[body_start..]
}

fn peer(
    login: Vec<u8>,
    version: Option<Vec<u8>>,
) -> (std::net::SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let task = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let request = read_request(&mut socket);
        for method in FORBIDDEN {
            assert!(
                !request
                    .windows(method.len())
                    .any(|w| w == method.as_bytes()),
                "forbidden method bytes sent: {method}"
            );
        }
        assert!(request.starts_with(b"POST /api/ HTTP/1.1"));
        assert!(
            request
                .windows(b"binary/message-pack".len())
                .any(|w| w == b"binary/message-pack")
        );
        assert_eq!(
            request_body(&request),
            encode_auth("fixture-user", "fixture-secret").unwrap()
        );
        socket.write_all(&http_response(&login)).unwrap();
        if let Some(version_body) = version {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let request = read_request(&mut socket);
            for method in FORBIDDEN {
                assert!(
                    !request
                        .windows(method.len())
                        .any(|w| w == method.as_bytes())
                );
            }
            assert_eq!(
                request_body(&request),
                encode_method_call("core.version", TOKEN.as_bytes()).unwrap()
            );
            socket.write_all(&http_response(&version_body)).unwrap();
        }
    });
    (address, task)
}

#[test]
fn successful_login_and_version_observed_without_token_or_password_in_json() {
    let login = pack_map(&[("result", "success"), ("token", TOKEN)]);
    let version = pack_map(&[
        ("version", "6.4.0-dev"),
        ("ruby", "3.2.2 x86_64-linux"),
        ("api", "1.0"),
    ]);
    let (address, server) = peer(login, Some(version));
    let config = audit();
    let row = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        &config,
        Duration::from_secs(2),
        &mut || true,
    )
    .remove(0);
    server.join().unwrap();
    assert_eq!(row.status, "observed");
    assert_eq!(
        row.details["Metasploit framework version advertisement"],
        ["6.4.0-dev"]
    );
    let json = serde_json::to_string(&row).unwrap();
    assert!(!json.contains(TOKEN));
    assert!(!json.contains("fixture-secret"));
    assert!(crate::protocol_checks::validate(&[row]));
}

#[test]
fn auth_failure_is_not_assessed_and_never_requests_version() {
    let login = pack_map(&[
        ("error", "true"),
        ("error_message", "Invalid User ID or Password"),
    ]);
    let (address, server) = peer(login, None);
    let row = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        &audit(),
        Duration::from_secs(2),
        &mut || true,
    )
    .remove(0);
    server.join().unwrap();
    assert_eq!(row.status, "not_assessed");
    assert!(
        !row.details
            .contains_key("Metasploit framework version advertisement")
    );
}

#[test]
fn cancellation_before_connect_is_not_assessed() {
    let row = run(
        Endpoint {
            address: "127.0.0.1:1".parse().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        &audit(),
        Duration::from_secs(1),
        &mut || false,
    )
    .remove(0);
    assert_eq!(row.status, "not_assessed");
    assert!(row.details["Assessment"][0].contains("cancelled"));
}

#[test]
fn validate_audit_and_selected_port_service_gates() {
    assert!(validate_audit(&audit()).is_ok());
    let mut bad = audit();
    bad.factory_defaults = true;
    assert!(validate_audit(&bad).is_err());
    assert!(selected(55553, ""));
    assert!(selected(443, "metasploit-msgrpc"));
    assert!(!selected(443, "https"));
}
