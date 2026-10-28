// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;

fn fixture(mode: u8) -> Vec<ResultRow> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket.write_all(b"220 Fixture FTP\r\n").unwrap();
        let mut input = BufReader::new(socket.try_clone().unwrap());
        let mut command = String::new();
        input.read_line(&mut command).unwrap();
        assert_eq!(command, "USER opie\r\n");
        socket.write_all(b"331 need password\r\n").unwrap();
        command.clear();
        input.read_line(&mut command).unwrap();
        assert_eq!(command.as_bytes(), LONG_USER);
        match mode {
            0 => {
                // Crash/close class: drop without reply.
            }
            2 => {
                socket.write_all(b"not an ftp reply\r\n").unwrap();
            }
            _ => {
                socket.write_all(b"530 Login incorrect\r\n").unwrap();
            }
        }
        crate::native_transport_fixture::finish(socket);
    });
    let rows = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(2),
        &mut || true,
    );
    server.join().unwrap();
    assert!(crate::protocol_checks::validate(&rows));
    rows
}

#[test]
fn drop_after_long_user_is_libopie_risk() {
    let rows = fixture(0);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, "native-ftp-libopie");
    assert_eq!(rows[0].status, "risk_indicator");
}

#[test]
fn complete_5xx_after_long_user_is_observed() {
    let rows = fixture(1);
    assert_eq!(rows[0].status, "observed");
}

#[test]
fn malformed_line_after_long_user_is_not_a_crash_indicator() {
    let rows = fixture(2);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(!rows[0].evidence.contains("dropped or closed"));
}

#[test]
fn source_sends_one_long_user_without_shell() {
    let source = include_str!("native_ftp_libopie.rs");
    assert!(source.contains("LONG_USER"));
    assert!(!source.to_ascii_lowercase().contains("bin/sh"));
    assert!(!source.contains("SITE EXEC"));
}
