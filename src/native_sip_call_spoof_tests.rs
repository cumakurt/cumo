// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{net::UdpSocket, time::Duration};

#[test]
fn invite_then_cancel_is_observed() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut requests = Vec::new();
        for _ in 0..2 {
            let mut buf = [0u8; 4096];
            let (len, peer) = socket.recv_from(&mut buf).unwrap();
            let text = String::from_utf8_lossy(&buf[..len]).to_string();
            requests.push(text.lines().next().unwrap_or("").to_string());
            let call_id = text
                .lines()
                .find_map(|line| line.strip_prefix("Call-ID: ").map(str::trim))
                .unwrap_or("");
            let via = text
                .lines()
                .find_map(|line| line.strip_prefix("Via: ").map(str::trim))
                .unwrap_or("");
            let from = text
                .lines()
                .find_map(|line| line.strip_prefix("From: ").map(str::trim))
                .unwrap_or("");
            let method = if text.starts_with("INVITE ") {
                "INVITE"
            } else {
                "CANCEL"
            };
            let status = if method == "INVITE" { 100 } else { 200 };
            let reply = format!(
                "SIP/2.0 {status} Fixture\r\nVia: {via}\r\nFrom: {from}\r\nTo: <sip:cumo-probe@127.0.0.1>;tag=server\r\nCall-ID: {call_id}\r\nCSeq: 1 {method}\r\nContent-Length: 0\r\n\r\n"
            );
            let _ = socket.send_to(reply.as_bytes(), peer);
            if method == "INVITE" {
                // Also send a final response so client can finish invite wait quickly.
                let final_reply = format!(
                    "SIP/2.0 180 Ringing\r\nVia: {via}\r\nFrom: {from}\r\nTo: <sip:cumo-probe@127.0.0.1>;tag=server\r\nCall-ID: {call_id}\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
                );
                let _ = socket.send_to(final_reply.as_bytes(), peer);
            }
        }
        requests
    });
    let rows = run(
        Endpoint {
            address,
            host: "127.0.0.1",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || true,
    );
    let requests = handle.join().unwrap();
    assert!(requests[0].starts_with("INVITE "));
    assert!(requests.iter().any(|line| line.starts_with("CANCEL ")));
    assert_eq!(rows[0].status, "observed");
    assert!(rows[0].details["Bounded exchanges"][0].contains("INVITE"));
}

#[test]
fn tls_endpoint_is_not_assessed_without_packet() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let rows = run(
        Endpoint {
            address: socket.local_addr().unwrap(),
            host: "127.0.0.1",
            interface: "",
            tls: true,
        },
        Duration::from_secs(1),
        &mut || true,
    );
    assert_eq!(rows[0].status, "not_assessed");
    assert!(socket.recv(&mut [0; 64]).is_err());
}
