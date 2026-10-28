// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    time::Duration,
};

fn endpoint(address: SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}

fn read_pdu(socket: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut header = [0; 6];
    socket.read_exact(&mut header).unwrap();
    let length = u32::from_be_bytes(header[2..].try_into().unwrap()) as usize;
    let mut body = vec![0; length];
    socket.read_exact(&mut body).unwrap();
    (header[0], body)
}

fn accepted_response() -> Vec<u8> {
    let mut body = vec![0; 68];
    body[1] = 1;
    body[4..20].fill(b' ');
    body[4..11].copy_from_slice(b"ANY-SCP");
    body[20..36].fill(b' ');
    body[20..24].copy_from_slice(b"CUMO");
    body.extend(item(0x10, APPLICATION));
    let mut context = vec![1, 0, 0, 0];
    context.extend(item(0x40, IMPLICIT_LE));
    body.extend(item(0x21, &context));
    let mut user = item(0x51, &16384u32.to_be_bytes());
    user.extend(item(0x52, b"2.25.123456789"));
    user.extend(item(0x55, b"FIXTURE_01"));
    body.extend(item(0x50, &user));
    pdu(2, &body)
}

fn response_command(field: u16, status: u16) -> Vec<u8> {
    command(&[
        (0x0000, 0x0002, padded(SECONDARY_CAPTURE, 0)),
        (0x0000, 0x0100, field.to_le_bytes().to_vec()),
        (0x0000, 0x0120, 1u16.to_le_bytes().to_vec()),
        (0x0000, 0x0800, 0x0101u16.to_le_bytes().to_vec()),
        (0x0000, 0x0900, status.to_le_bytes().to_vec()),
    ])
}

fn pdata(command: &[u8]) -> Vec<u8> {
    let mut pdv = vec![1, 0x03];
    pdv.extend_from_slice(command);
    let mut body = (pdv.len() as u32).to_be_bytes().to_vec();
    body.extend(pdv);
    pdu(4, &body)
}

#[test]
fn successful_store_attempts_ndelete_cleanup() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert_eq!(read_pdu(&mut socket).0, 1);
        socket.write_all(&accepted_response()).unwrap();
        assert_eq!(read_pdu(&mut socket).0, 4); // store command
        socket
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let _ = read_pdu(&mut socket); // optional store dataset PDU
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket
            .write_all(&pdata(&response_command(0x8001, 0)))
            .unwrap();
        assert_eq!(read_pdu(&mut socket).0, 4); // delete
        socket
            .write_all(&pdata(&response_command(0x8150, 0)))
            .unwrap();
        assert_eq!(read_pdu(&mut socket).0, 5);
        socket.write_all(&pdu(6, &[0; 4])).unwrap();
    });
    let rows = run(endpoint(address), Duration::from_secs(1), &mut || true);
    handle.join().unwrap();
    assert_eq!(rows[0].status, "observed");
    assert!(rows[0].details["Cleanup disposition"][0].contains("cleanup succeeded"));
}

#[test]
fn denied_store_skips_cleanup() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let _ = read_pdu(&mut socket);
        socket.write_all(&accepted_response()).unwrap();
        let _ = read_pdu(&mut socket);
        socket
            .write_all(&pdata(&response_command(0x8001, 0xC000)))
            .unwrap();
        let _ = read_pdu(&mut socket); // release
        let _ = socket.write_all(&pdu(6, &[0; 4]));
    });
    let rows = run(endpoint(address), Duration::from_secs(1), &mut || true);
    handle.join().unwrap();
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].details["Outcome"][0].contains("denied"));
}
