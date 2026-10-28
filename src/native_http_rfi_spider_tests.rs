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
                assert!(header.len() < 4096);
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

fn invoke(address: SocketAddr) -> Vec<ResultRow> {
    run(
        Endpoint {
            address,
            host: "selected.example.test",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || true,
    )
}

#[test]
fn token_reflection_after_clean_control_is_risk_indicator() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let mut requests = Vec::new();
        for round in 0..2 {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                socket.read_exact(&mut byte).unwrap();
                header.push(byte[0]);
            }
            let request = String::from_utf8(header).unwrap();
            let line = request.lines().next().unwrap_or("").to_string();
            requests.push(line.clone());
            let body = if round == 0 {
                b"ok".to_vec()
            } else {
                let token = line
                    .split("rfi-")
                    .nth(1)
                    .and_then(|rest| rest.split(['&', ' ', '%']).next())
                    .unwrap_or("missing");
                format!("included:{token}").into_bytes()
            };
            write!(
                socket,
                "HTTP/1.1 200 Fixture\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            socket.write_all(&body).unwrap();
        }
        requests
    });
    let rows = invoke(address);
    let requests = handle.join().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(requests[0].starts_with("GET /cumo_rfi_probe "));
    assert!(requests[1].contains("file=http"));
    assert_eq!(rows[0].status, "risk_indicator");
}

#[test]
fn no_reflection_stays_not_assessed() {
    let (address, server) = serve(vec![(200, b"ok"), (200, b"still ok")]);
    let rows = invoke(address);
    server.join().unwrap();
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].details["Outcome"][0].contains("not established"));
}
