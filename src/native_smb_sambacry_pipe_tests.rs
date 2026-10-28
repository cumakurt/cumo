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

fn nt_create_response(status: u32) -> Vec<u8> {
    let mut packet = response(NT_CREATE, status, 0x5678, 0x1234, 1);
    if status == 0 {
        packet.push(34);
        packet.extend([0xff, 0, 0, 0]);
        packet.push(0); // oplock
        packet.extend(0x40u16.to_le_bytes()); // FID
        packet.extend(vec![0u8; 64]);
        packet.extend([0u8, 0u8]);
    } else {
        packet.push(0);
        packet.extend([0u8, 0u8]);
    }
    packet
}

fn close_response() -> Vec<u8> {
    let mut packet = response(CLOSE, 0, 0x5678, 0x1234, 1);
    packet.push(0);
    packet.extend([0u8, 0u8]);
    packet
}

fn assert_nt_create(packet: &[u8]) {
    assert_eq!(packet[4], NT_CREATE);
    assert!(
        packet
            .windows(b"/cumo_sambacry_probe".len())
            .any(|w| w == b"/cumo_sambacry_probe"),
        "NT_CREATE must target the slash pipe probe name"
    );
    assert!(
        !packet.windows(3).any(|w| w == b".so"),
        "probe must never carry a shared-library upload"
    );
}

fn fixture(status: u32) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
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
        let create = read_request(&mut socket);
        assert_nt_create(&create);
        send(&mut socket, &nt_create_response(status));
        if status == 0 {
            let close = read_request(&mut socket);
            assert_eq!(close[4], CLOSE);
            send(&mut socket, &close_response());
        }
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
        Ok(Reply::Risk { status, opened }) => vec![risk(status, opened)],
        Ok(Reply::Patched { status }) => vec![patched(status)],
        Ok(Reply::Other { status }) => vec![unassessed(&format!(
            "NT_CREATE reply status 0x{status:08x} is neither the unpatched nor a patched-class signal"
        ))],
        Err(Failure::Wire(Error::Cancelled)) => Vec::new(),
        Err(Failure::Wire(error)) => vec![unassessed(error.reason())],
        Err(Failure::Refused(reason)) => vec![unassessed(&reason)],
    }
}

#[test]
fn object_name_not_found_is_unpatched_class_risk_indicator() {
    let (address, server) = fixture(STATUS_OBJECT_NAME_NOT_FOUND);
    let rows = test_run(address);
    server.join().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, "native-smb-sambacry-pipe");
    assert_eq!(rows[0].status, "risk_indicator");
    assert!(rows[0].details["NT_CREATE status"][0].contains("0xc0000034"));
    let report = serde_json::to_string(&rows).unwrap();
    assert!(!report.contains(".so"));
}

#[test]
fn object_name_invalid_is_patched_class_observation() {
    let (address, server) = fixture(STATUS_OBJECT_NAME_INVALID);
    let rows = test_run(address);
    server.join().unwrap();
    assert_eq!(rows[0].status, "observed");
    assert_ne!(rows[0].status, "risk_indicator");
    assert!(rows[0].details["NT_CREATE status"][0].contains("0xc0000033"));
}

#[test]
fn unexpected_open_is_risk_and_closes_fid() {
    let (address, server) = fixture(0);
    let rows = test_run(address);
    server.join().unwrap();
    assert_eq!(rows[0].status, "risk_indicator");
    assert!(rows[0].details["NT_CREATE status"][0].contains("unexpected open"));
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
