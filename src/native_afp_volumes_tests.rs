// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::collections::BTreeMap;
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
};
fn status() -> ResultRow {
    ResultRow {
        id: "native-afp-server-info".into(),
        status: "observed".into(),
        details: BTreeMap::from([
            ("AFP version advertisements".into(), vec!["AFP3.2".into()]),
            (
                "User authentication module advertisements".into(),
                vec!["No User Authent".into()],
            ),
        ]),
        ..Default::default()
    }
}
fn request(socket: &mut TcpStream, command: u8) -> (u16, Vec<u8>) {
    let mut head = [0; 16];
    socket.read_exact(&mut head).unwrap();
    assert_eq!(head[..2], [0, command]);
    assert_eq!(head[4..8], [0; 4]);
    assert_eq!(head[12..], [0; 4]);
    let len = u32::from_be_bytes(head[8..12].try_into().unwrap()) as usize;
    assert!(len < 256);
    let mut body = vec![0; len];
    socket.read_exact(&mut body).unwrap();
    (u16::from_be_bytes([head[2], head[3]]), body)
}
fn response(socket: &mut TcpStream, command: u8, id: u16, code: i32, body: &[u8]) {
    let mut packet = frame(command, id, body);
    packet[0] = 1;
    packet[4..8].copy_from_slice(&code.to_be_bytes());
    socket.write_all(&packet).unwrap();
}
#[test]
fn opted_in_advertised_guest_session_lists_only_names_then_logs_out_and_closes() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (id, body) = request(&mut socket, 4);
        assert_eq!(body, [1, 4, 0, 0, 4, 0]);
        response(&mut socket, 4, id, 0, &[0, 4, 0, 1, 0, 0]);
        let (next, body) = request(&mut socket, 2);
        assert_eq!(next, id.wrapping_add(1));
        assert_eq!(body, b"\x12\x06AFP3.2\x0fNo User Authent");
        response(&mut socket, 2, next, 0, &[]);
        let (next, body) = request(&mut socket, 2);
        assert_eq!(next, id.wrapping_add(2));
        assert_eq!(body, [16, 0]);
        response(
            &mut socket,
            2,
            next,
            0,
            b"\0\0\0\0\x02\0\x06Public\x80\x08Archived",
        );
        let (next, body) = request(&mut socket, 2);
        assert_eq!(next, id.wrapping_add(3));
        assert_eq!(body, [20, 0]);
        response(&mut socket, 2, next, 0, &[]);
        let (next, body) = request(&mut socket, 1);
        assert_eq!(next, id.wrapping_add(4));
        assert!(body.is_empty());
        crate::native_transport_fixture::finish(socket);
    });
    let row = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        &status(),
        Duration::from_secs(1),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(row.status, "observed");
    assert_eq!(
        row.details["Returned guest-visible volume-name advertisements"].len(),
        2
    );
    assert!(row.details["Cleanup assessment"][0].contains("logout acknowledged"));
    assert!(crate::protocol_checks::validate(&[row]));
}
#[test]
fn absent_advertisement_opt_in_requirements_and_cancellation_never_start_guest_login() {
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let endpoint = Endpoint {
        address: socket.local_addr().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    };
    let mut missing = status();
    missing
        .details
        .remove("User authentication module advertisements");
    assert_eq!(
        run(endpoint, &missing, Duration::from_secs(1), &mut || true).status,
        "not_assessed"
    );
    assert!(socket.accept().is_err());
    assert_eq!(
        run(endpoint, &status(), Duration::from_secs(1), &mut || false).status,
        "not_assessed"
    );
    assert!(socket.accept().is_err());
    let mut options = crate::advanced::Options {
        extended_checks: false,
        ..Default::default()
    };
    assert!(!options.afp_guest_inventory);
    options.afp_guest_inventory = true;
    assert!(crate::advanced::validate(&options).is_err());
    options.extended_checks = true;
    assert!(crate::advanced::validate(&options).is_ok());
}
#[test]
fn guest_denial_never_triggers_volume_or_named_user_request() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (id, _) = request(&mut socket, 4);
        response(&mut socket, 4, id, 0, &[0, 4, 0, 1, 0, 0]);
        let (id, _) = request(&mut socket, 2);
        response(&mut socket, 2, id, -5000, &[]);
        crate::native_transport_fixture::finish(socket);
    });
    let row = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        &status(),
        Duration::from_secs(1),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(row.status, "not_assessed");
    assert_eq!(row.details["Guest login code"], ["-5000"]);
    assert!(
        !row.details
            .contains_key("Returned guest-visible volume-name advertisements")
    );
}
#[test]
fn truncated_oversized_duplicate_and_invalid_volume_records_do_not_create_an_empty_result() {
    assert_eq!(volumes(b"\0\0\0\0\0").unwrap().len(), 0);
    for bytes in [b"\0\0\0\0\x01\0\x06Public".as_slice()] {
        assert_eq!(
            volumes(bytes).unwrap(),
            ["Public: password-protected advertisement false"]
        );
        for end in 0..bytes.len() {
            assert!(volumes(&bytes[..end]).is_err());
        }
    }
    for bytes in [
        b"\0\0\0\0\x02\0\x01A\0\x01A".as_slice(),
        b"\0\0\0\0\x01\x40\x01A",
        b"\0\0\0\0\x41",
    ] {
        assert!(volumes(bytes).is_err());
    }
}
