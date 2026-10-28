// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

fn read_request(socket: &mut TcpStream) -> Vec<u8> {
    let mut frame = [0; 4];
    socket.read_exact(&mut frame).unwrap();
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

fn nt_create_response(fid: u16) -> Vec<u8> {
    let mut packet = response(NT_CREATE, 0, 0x5678, 0x1234, 1);
    packet.push(34); // WordCount
    packet.push(0xff); // AndX
    packet.push(0);
    packet.extend(0u16.to_le_bytes());
    packet.push(0); // oplock
    packet.extend(fid.to_le_bytes());
    packet.extend(vec![0u8; 64]);
    packet.extend([0u8, 0u8]);
    packet
}

fn write_response() -> Vec<u8> {
    let mut packet = response(WRITE_ANDX, 0, 0x5678, 0x1234, 1);
    packet.push(6);
    packet.push(0xff);
    packet.push(0);
    packet.extend(0u16.to_le_bytes());
    packet.extend(64u16.to_le_bytes()); // count
    packet.extend([0u8; 8]);
    packet.extend([0u8, 0u8]);
    packet
}

fn read_response(payload: &[u8]) -> Vec<u8> {
    // READ_ANDX response WordCount 12 → 24 parameter bytes then ByteCount.
    let data_offset = (SMB_HEADER + 1 + 24 + 2) as u16;
    let mut packet = response(READ_ANDX, 0, 0x5678, 0x1234, 1);
    packet.push(12);
    packet.push(0xff);
    packet.push(0);
    packet.extend(0u16.to_le_bytes()); // AndXOffset
    packet.extend(0u16.to_le_bytes()); // Remaining
    packet.extend(0u16.to_le_bytes()); // DataCompactionMode
    packet.extend(0u16.to_le_bytes()); // Reserved
    packet.extend((payload.len() as u16).to_le_bytes()); // DataLength
    packet.extend(data_offset.to_le_bytes());
    packet.extend(0u16.to_le_bytes()); // DataLengthHigh
    packet.extend(0u32.to_le_bytes()); // Reserved2
    packet.extend([0u8; 4]); // pad to 24 parameter bytes
    assert_eq!(packet.len(), SMB_HEADER + 1 + 24);
    packet.extend(0u16.to_le_bytes()); // ByteCount placeholder
    while packet.len() < data_offset as usize {
        packet.push(0);
    }
    assert_eq!(packet.len(), data_offset as usize);
    packet.extend(payload);
    let byte_count = (packet.len() - (SMB_HEADER + 1 + 24 + 2)) as u16;
    packet[SMB_HEADER + 1 + 24..SMB_HEADER + 1 + 26].copy_from_slice(&byte_count.to_le_bytes());
    packet
}

fn close_response() -> Vec<u8> {
    let mut packet = response(CLOSE, 0, 0x5678, 0x1234, 1);
    packet.push(0);
    packet.extend([0u8, 0u8]);
    packet
}

fn bind_ack_bytes() -> Vec<u8> {
    // Layout matching parse_bind_ack: address len at 24..26; result at aligned offset 28.
    let mut full = vec![5, 0, 12, 3, 0x10, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0];
    full.extend([0xb8, 0x10, 0xb8, 0x10, 0, 0, 0, 0]);
    full.extend([0, 0]); // addr len 0
    while full.len() < 28 {
        full.push(0);
    }
    full.extend([0, 0, 0, 0]); // acceptance
    full.extend(NDR32);
    let size = full.len() as u16;
    full[8..10].copy_from_slice(&size.to_le_bytes());
    full
}

fn version_response_bytes() -> Vec<u8> {
    let stub = [0x4c, 0x04, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00];
    let mut p = vec![5, 0, 2, 3, 0x10, 0, 0, 0];
    p.extend(((24 + stub.len()) as u16).to_le_bytes());
    p.extend([0, 0]);
    p.extend(2u32.to_le_bytes());
    p.extend((stub.len() as u32).to_le_bytes());
    p.extend([0, 0, 0, 0]);
    p.extend(stub);
    p
}

fn infected_fixture() -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let _ = read_request(&mut socket);
        send(&mut socket, &negotiate_response());
        let _ = read_request(&mut socket);
        send(&mut socket, &session_response(0x1234));
        let _ = read_request(&mut socket);
        send(&mut socket, &tree_response(0x5678));
        // First pipe open
        let create = read_request(&mut socket);
        assert_eq!(create[4], NT_CREATE);
        assert!(create.windows(8).any(|w| w == b"\\browser"));
        send(&mut socket, &nt_create_response(0x40));
        let write = read_request(&mut socket);
        assert_eq!(write[4], WRITE_ANDX);
        // Must be bind (ptype 11), never get-executable opnum 4.
        assert!(write.windows(3).any(|w| w == [5, 0, 11]));
        // Bind is ptype 11; executable-download opnum 4 must not appear as a call.
        assert!(
            !write
                .windows(24)
                .any(|w| w[0..3] == [5, 0, 0] && w[22..24] == [4, 0])
        );
        send(&mut socket, &write_response());
        let _ = read_request(&mut socket);
        send(&mut socket, &read_response(&bind_ack_bytes()));
        let write = read_request(&mut socket);
        assert_eq!(write[4], WRITE_ANDX);
        // GET_VERSION request ptype 0
        assert!(write.windows(3).any(|w| w == [5, 0, 0]));
        send(&mut socket, &write_response());
        let _ = read_request(&mut socket);
        send(&mut socket, &read_response(&version_response_bytes()));
        let _ = read_request(&mut socket); // close
        send(&mut socket, &close_response());
        crate::native_transport_fixture::finish(socket);
    });
    (address, handle)
}

#[test]
fn bind_ack_and_version_parsers_accept_fixtures() {
    parse_bind_ack(&bind_ack_bytes()).unwrap();
    let stub = parse_version_stub(&version_response_bytes()).unwrap();
    assert_eq!(stub.len(), 8);
    assert_eq!(format_version(&stub), "4c:04:00:00:01:00:00:00");
}

#[test]
fn oversized_version_stub_is_rejected() {
    let mut huge = version_response_bytes();
    huge.extend(vec![0u8; 64]);
    let size = huge.len() as u16;
    huge[8..10].copy_from_slice(&size.to_le_bytes());
    assert!(parse_version_stub(&huge).is_err());
}

#[test]
fn infected_fixture_is_risk_indicator_without_executable_download() {
    let (address, server) = infected_fixture();
    // Port must be 445 for run(); rebind helper by calling exchange via temporary listener on 445 is hard.
    // Exercise through exchange directly on the ephemeral port.
    let rows = match exchange(
        Endpoint {
            address,
            host: "127.0.0.1",
            interface: "",
            tls: false,
        },
        Duration::from_secs(2),
        &mut || true,
    ) {
        Ok(Reply::Infected { pipe, version }) => vec![infected(&pipe, &version)],
        Ok(Reply::Clean) => vec![clean()],
        Err(Failure::Wire(Error::Cancelled)) => Vec::new(),
        Err(Failure::Wire(error)) => vec![unassessed(error.reason())],
        Err(Failure::Refused(reason)) => vec![unassessed(&reason)],
    };
    server.join().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "risk_indicator");
    assert!(rows[0].details["GET_VERSION advertisement"][0].contains("4c:04"));
    let encoded = serde_json::to_string(&rows).unwrap();
    assert!(!encoded.to_lowercase().contains("executable download"));
    assert!(
        rows[0]
            .evidence
            .contains("opnum 4 (GET_EXECUTABLE) was never sent")
    );
    assert!(crate::protocol_checks::validate(&rows));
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
