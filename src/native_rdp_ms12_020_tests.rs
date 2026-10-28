// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    time::Duration,
};

fn read_tpkt(socket: &mut TcpStream) -> Vec<u8> {
    let mut head = [0u8; 4];
    socket.read_exact(&mut head).unwrap();
    let size = u16::from_be_bytes([head[2], head[3]]) as usize;
    let mut packet = head.to_vec();
    packet.resize(size, 0);
    socket.read_exact(&mut packet[4..]).unwrap();
    packet
}

fn attach_confirm(user: u16) -> Vec<u8> {
    let mut packet = vec![0x03, 0x00, 0x00, 0x0c, 0x02, 0xf0, 0x80, 0x2e, 0x00];
    packet.extend(user.to_be_bytes());
    packet.push(0);
    packet
}

fn join_reply(ok: bool) -> Vec<u8> {
    if ok {
        vec![
            0x03, 0x00, 0x00, 0x0c, 0x02, 0xf0, 0x80, 0x3e, 0x00, 0x00, 0x00, 0x00,
        ]
    } else {
        vec![
            0x03, 0x00, 0x00, 0x0c, 0x02, 0xf0, 0x80, 0x3f, 0x00, 0x00, 0x00, 0x00,
        ]
    }
}

fn fixture(free_channel: bool) -> (SocketAddr, std::thread::JoinHandle<usize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut connections = 1usize;
        assert_eq!(read_tpkt(&mut socket), CONNECTION_REQUEST);
        socket.write_all(CLASSIC_CONFIRM).unwrap();
        assert_eq!(read_tpkt(&mut socket), CONNECT_INITIAL);
        assert_eq!(read_tpkt(&mut socket), USER_REQUEST);
        socket.write_all(&attach_confirm(1)).unwrap();
        assert_eq!(read_tpkt(&mut socket), USER_REQUEST);
        socket.write_all(&attach_confirm(2)).unwrap();
        let join = read_tpkt(&mut socket);
        assert_eq!(&join[..8], CHANNEL_JOIN_PREFIX);
        assert_eq!(&join[8..10], &1u16.to_be_bytes());
        assert_eq!(&join[10..12], &1003u16.to_be_bytes()); // 2 + 1001
        socket.write_all(&join_reply(free_channel)).unwrap();
        if free_channel {
            let cleanup = read_tpkt(&mut socket);
            assert_eq!(&cleanup[..8], CHANNEL_JOIN_PREFIX);
            assert_eq!(&cleanup[8..10], &2u16.to_be_bytes());
            socket.write_all(&join_reply(true)).unwrap();
        }
        // Ensure the client never opens a second storm connection.
        listener.set_nonblocking(true).unwrap();
        if listener.accept().is_ok() {
            connections += 1;
        }
        connections
    });
    (address, handle)
}

fn invoke(address: SocketAddr) -> Vec<ResultRow> {
    run(
        Endpoint {
            address,
            host: "rdp.example.test",
            interface: "",
            tls: false,
        },
        Duration::from_secs(2),
        &mut || true,
    )
}

#[test]
fn free_channel_success_is_ms12_020_risk() {
    let (address, server) = fixture(true);
    let rows = invoke(address);
    let connections = server.join().unwrap();
    assert_eq!(connections, 1);
    assert!(connections <= MAX_CONNECTIONS);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, "native-rdp-ms12-020");
    assert_eq!(rows[0].status, "risk_indicator");
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn rejected_cross_user_join_is_observed() {
    let (address, server) = fixture(false);
    let rows = invoke(address);
    let connections = server.join().unwrap();
    assert_eq!(connections, 1);
    assert_eq!(rows[0].status, "observed");
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn source_forbids_channel_storm() {
    let source = include_str!("native_rdp_ms12_020.rs");
    assert!(source.contains("MAX_CONNECTIONS: usize = 2"));
    assert!(source.contains("FREE_CHANNEL_OK"));
    assert!(!source.contains("for _ in 0..100"));
}
