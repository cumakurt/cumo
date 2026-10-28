// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

fn read_request(socket: &mut TcpStream) -> Vec<u8> {
    let mut frame = [0; 4];
    socket.read_exact(&mut frame).unwrap();
    assert_eq!(frame[0], 0);
    let size = u32::from_be_bytes(frame) as usize;
    assert!(size <= MAX_SMB);
    let mut packet = vec![0; size];
    socket.read_exact(&mut packet).unwrap();
    packet
}

fn send(socket: &mut TcpStream, packet: &[u8]) {
    let mut frame = (packet.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(packet);
    socket.write_all(&frame).unwrap();
}

fn response(command: u8, status: u32, tid: u16, uid: u16, mid: u16) -> Vec<u8> {
    let mut packet = vec![0; SMB_HEADER];
    packet[..4].copy_from_slice(SMB1_MAGIC);
    packet[4] = command;
    packet[5..9].copy_from_slice(&status.to_le_bytes());
    packet[9] = 0x98;
    packet[10..12].copy_from_slice(&FLAGS2.to_le_bytes());
    packet[24..26].copy_from_slice(&tid.to_le_bytes());
    packet[28..30].copy_from_slice(&uid.to_le_bytes());
    packet[30..32].copy_from_slice(&mid.to_le_bytes());
    packet
}

fn negotiate_response() -> Vec<u8> {
    let mut packet = response(NEGOTIATE, 0, 0, 0, 1);
    packet.push(17);
    packet.extend([0u8; 34]);
    packet[33..35].copy_from_slice(&0u16.to_le_bytes());
    packet.extend([0u8, 0u8]);
    packet
}

fn session_response(uid: u16) -> Vec<u8> {
    let mut packet = response(SESSION_SETUP, 0, 0, uid, 1);
    packet.push(4);
    packet.extend([0xff, 0, 0, 0, 0, 0, 0, 0]);
    packet.extend([0u8, 0u8]);
    packet
}

fn tree_response(tid: u16) -> Vec<u8> {
    let mut packet = response(TREE_CONNECT, 0, tid, 0x1234, 1);
    packet.push(4);
    packet.extend([0xff, 0, 0, 0, 0, 0, 0, 0]);
    packet.extend([0u8, 0u8]);
    packet
}

fn transaction_response(status: u32) -> Vec<u8> {
    let mut packet = response(TRANSACTION, status, 0x5678, 0x1234, 1);
    packet[14..22].copy_from_slice(b"SECRETS!");
    packet.push(0);
    packet.extend([0u8, 0u8]);
    packet
}

fn assert_transaction(packet: &[u8], server: &str) {
    assert_eq!(packet[4], TRANSACTION);
    assert_eq!(packet[32], 16);
    assert_eq!(word(packet, 33).unwrap(), 0);
    assert_eq!(word(packet, 53).unwrap(), 74);
    assert_eq!(packet[59], 2);
    assert_eq!(word(packet, 61).unwrap(), PEEK_NAMED_PIPE);
    assert_eq!(word(packet, 63).unwrap(), 0);
    assert_eq!(word(packet, 65).unwrap(), 7);
    assert_eq!(&packet[67..74], b"\\PIPE\\\0");
    assert_eq!(packet.len(), 74);
    let _ = server;
}

fn fixture(status: u32) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = address.ip().to_string();
    let handle = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let _negotiate = read_request(&mut socket);
        send(&mut socket, &negotiate_response());
        let _session = read_request(&mut socket);
        send(&mut socket, &session_response(0x1234));
        let tree = read_request(&mut socket);
        assert_eq!(tree[4], TREE_CONNECT);
        send(&mut socket, &tree_response(0x5678));
        let transaction = read_request(&mut socket);
        assert_transaction(&transaction, &server);
        send(&mut socket, &transaction_response(status));
        crate::native_transport_fixture::finish(socket);
    });
    (address, handle)
}

fn test_run(address: std::net::SocketAddr) -> Vec<ResultRow> {
    match exchange(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || true,
    ) {
        Ok(Reply::Risk) => vec![risk()],
        Ok(Reply::Patched { status }) => vec![patched(status)],
        Ok(Reply::Other { status }) => vec![unassessed(&format!(
            "TRANSACTION reply status 0x{status:08x} is neither the unpatched nor a patched-class signal"
        ))],
        Err(Failure::Wire(Error::Cancelled)) => Vec::new(),
        Err(Failure::Wire(error)) => vec![unassessed(error.reason())],
        Err(Failure::Refused(reason)) => vec![unassessed(&reason)],
    }
}

#[test]
fn insuff_server_resources_is_a_qualified_ms17_risk_indicator() {
    let (address, server) = fixture(STATUS_INSUFF_SERVER_RESOURCES);
    let rows = test_run(address);
    server.join().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, "native-smb-ms17-010");
    assert_eq!(rows[0].status, "risk_indicator");
    assert_eq!(rows[0].severity, "high");
    assert!(rows[0].details["Transaction status"][0].contains("0xc0000205"));
    let report = serde_json::to_string(&rows).unwrap();
    assert!(!report.contains("SECRETS"));
}

#[test]
fn access_denied_and_invalid_handle_are_patched_class_observations() {
    for status in [STATUS_ACCESS_DENIED, STATUS_INVALID_HANDLE] {
        let (address, server) = fixture(status);
        let rows = test_run(address);
        server.join().unwrap();
        assert_eq!(rows[0].status, "observed");
        assert_ne!(rows[0].status, "risk_indicator");
        assert!(rows[0].details["Transaction status"][0].contains(&format!("0x{status:08x}")));
    }
}

#[test]
fn other_transaction_status_stays_unassessed() {
    let (address, server) = fixture(0xc000_0001);
    let rows = test_run(address);
    server.join().unwrap();
    assert_eq!(rows[0].status, "not_assessed");
}

#[test]
fn non_445_tls_and_cancel_send_no_probe() {
    assert_eq!(
        run(
            Endpoint {
                address: "127.0.0.1:139".parse().unwrap(),
                host: "localhost",
                interface: "",
                tls: false,
            },
            Duration::from_secs(1),
            &mut || true,
        )[0]
        .status,
        "not_assessed"
    );
    assert_eq!(
        run(
            Endpoint {
                address: "127.0.0.1:445".parse().unwrap(),
                host: "localhost",
                interface: "",
                tls: true,
            },
            Duration::from_secs(1),
            &mut || true,
        )[0]
        .status,
        "not_assessed"
    );
    assert!(
        run(
            Endpoint {
                address: "127.0.0.1:445".parse().unwrap(),
                host: "localhost",
                interface: "",
                tls: false,
            },
            Duration::from_secs(1),
            &mut || false,
        )
        .is_empty()
    );
}
