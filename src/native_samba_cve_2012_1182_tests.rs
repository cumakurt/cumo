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

fn nt_create_ok() -> Vec<u8> {
    let mut packet = response(NT_CREATE, 0, 0x5678, 0x1234, 1);
    packet.push(34);
    packet.extend([0xff, 0, 0, 0]);
    packet.push(0);
    packet.extend(0x40u16.to_le_bytes());
    packet.extend(vec![0u8; 64]);
    packet.extend([0u8, 0u8]);
    packet
}

fn write_response() -> Vec<u8> {
    let mut packet = response(WRITE_ANDX, 0, 0x5678, 0x1234, 1);
    packet.push(6);
    packet.extend([0xff, 0, 0, 0]);
    packet.extend(0u16.to_le_bytes());
    packet.extend([0u8; 8]);
    packet.extend([0u8, 0u8]);
    packet
}

fn read_response(payload: &[u8]) -> Vec<u8> {
    let data_offset = (SMB_HEADER + 1 + 24 + 2) as u16;
    let mut packet = response(READ_ANDX, 0, 0x5678, 0x1234, 1);
    packet.push(12);
    packet.extend([0xff, 0, 0, 0]);
    packet.extend(0u16.to_le_bytes()); // Available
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

fn bind_ack_bytes() -> Vec<u8> {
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

fn fault_pdu() -> Vec<u8> {
    let mut body = vec![0, 0, 0, 0];
    body.extend([0, 0]);
    body.extend([0, 0]);
    body.extend(0x1c00_0003u32.to_le_bytes());
    rpc_packet(3, 2, &body)
}

fn fixture(mode: u8) -> Vec<ResultRow> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert_eq!(read_request(&mut socket)[4], NEGOTIATE);
        send(&mut socket, &negotiate_response());
        assert_eq!(read_request(&mut socket)[4], SESSION_SETUP);
        send(&mut socket, &session_response(0x1234));
        assert_eq!(read_request(&mut socket)[4], TREE_CONNECT);
        send(&mut socket, &tree_response(0x5678));
        let create = read_request(&mut socket);
        assert_eq!(create[4], NT_CREATE);
        assert!(create.windows(b"samr".len()).any(|w| w == b"samr"));
        send(&mut socket, &nt_create_ok());
        let bind_write = read_request(&mut socket);
        assert_eq!(bind_write[4], WRITE_ANDX);
        assert!(bind_write.windows(3).any(|w| w == [5, 0, 11]));
        send(&mut socket, &write_response());
        assert_eq!(read_request(&mut socket)[4], READ_ANDX);
        send(&mut socket, &read_response(&bind_ack_bytes()));
        let call_write = read_request(&mut socket);
        assert_eq!(call_write[4], WRITE_ANDX);
        assert!(
            call_write
                .windows(4)
                .any(|w| w == ELEVATED_NUM_SIDS.to_le_bytes()),
            "must carry elevated num_sids once"
        );
        assert_eq!(
            call_write
                .windows(4)
                .filter(|w| **w == ELEVATED_NUM_SIDS.to_le_bytes())
                .count(),
            1
        );
        match mode {
            0 => {
                // Unpatched class: abrupt drop while the client awaits the WRITE reply.
                // Do not call finish() — that half-close waits for the peer and deadlocks.
                drop(socket);
            }
            _ => {
                send(&mut socket, &write_response());
                assert_eq!(read_request(&mut socket)[4], READ_ANDX);
                send(&mut socket, &read_response(&fault_pdu()));
                let _ = read_request(&mut socket); // CLOSE
                crate::native_transport_fixture::finish(socket);
            }
        }
    });
    // Call exchange directly: run() refuses non-445 ports used by the local fixture.
    let rows = match exchange(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_millis(800),
        &mut || true,
    ) {
        Ok(Reply::Risk) => vec![risk()],
        Ok(Reply::Patched) => vec![patched()],
        Err(Failure::Wire(Error::Cancelled)) => Vec::new(),
        Err(Failure::Wire(error)) => vec![unassessed(error.reason())],
        Err(Failure::Refused(reason)) => vec![unassessed(&reason)],
    };
    server.join().unwrap();
    assert!(crate::protocol_checks::validate(&rows));
    rows
}

#[test]
fn disconnect_after_elevated_num_sids_is_risk() {
    let rows = fixture(0);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, "native-samba-cve-2012-1182");
    assert_eq!(rows[0].status, "risk_indicator");
}

#[test]
fn msrpc_fault_after_elevated_num_sids_is_observed() {
    let rows = fixture(1);
    assert_eq!(rows[0].status, "observed");
}

#[test]
fn non_445_port_is_not_assessed() {
    let rows = run(
        Endpoint {
            address: "127.0.0.1:1445".parse().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_millis(200),
        &mut || true,
    );
    assert_eq!(rows[0].status, "not_assessed");
}

#[test]
fn source_sends_one_elevated_request_without_shell() {
    let source = include_str!("native_samba_cve_2012_1182.rs");
    assert!(source.contains("ELEVATED_NUM_SIDS: u32 = 4096"));
    assert!(source.contains("GET_ALIAS_MEMBERSHIP"));
    assert!(source.contains("rpc_get_alias_membership()"));
    assert!(!source.contains("for _ in 0..100"));
    assert!(!source.contains("/bin/sh"));
}
