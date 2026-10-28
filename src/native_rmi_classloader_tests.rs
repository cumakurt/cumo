// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::TcpListener,
    time::Duration,
};

fn serve(reply: &[u8]) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let reply = reply.to_vec();
    let handle = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buf = vec![0u8; 4096];
        let _ = socket.read(&mut buf);
        socket.write_all(&reply).unwrap();
    });
    (address, handle)
}

fn invoke(address: std::net::SocketAddr) -> Vec<ResultRow> {
    run(
        Endpoint {
            address,
            host: "rmi.example.test",
            interface: "",
            tls: false,
        },
        Duration::from_secs(2),
        &mut || true,
    )
}

#[test]
fn probe_uses_local_file_annotation_only() {
    let packet = probe();
    assert!(
        packet
            .windows(b"file:./dummy.jar".len())
            .any(|w| w == b"file:./dummy.jar")
    );
    assert!(!packet.windows(7).any(|w| w == b"http://"));
    assert!(!packet.windows(8).any(|w| w == b"https://"));
}

#[test]
fn missing_disabled_marker_is_risk_indicator() {
    let mut reply = vec![0x51, 0xac, 0xed, 0x00, 0x05];
    reply.extend(b"java.rmi.UnmarshalException: something else");
    let (address, server) = serve(&reply);
    let rows = invoke(address);
    server.join().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "risk_indicator");
}

#[test]
fn disabled_marker_is_observed_safe_class() {
    let mut reply = vec![0x51, 0xac, 0xed, 0x00, 0x05];
    reply.extend(b"java.lang.ClassNotFoundException: RMI class loader disabled");
    let (address, server) = serve(&reply);
    let rows = invoke(address);
    server.join().unwrap();
    assert_eq!(rows[0].status, "observed");
    assert!(
        rows[0]
            .details
            .get("Class loader marker")
            .unwrap()
            .iter()
            .any(|v| v.contains(DISABLED))
    );
}
