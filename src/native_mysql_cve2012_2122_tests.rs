// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

fn greeting_payload() -> Vec<u8> {
    // Protocol-10 greeting with mysql_native_password; challenge is synthetic.
    let flags = 0x0008_aa00_u32;
    let mut bytes = b"\x0a5.5.21\0".to_vec();
    bytes.extend(7_u32.to_le_bytes());
    bytes.extend(b"12345678");
    bytes.push(0);
    bytes.extend((flags as u16).to_le_bytes());
    bytes.push(45);
    bytes.extend(2_u16.to_le_bytes());
    bytes.extend(((flags >> 16) as u16).to_le_bytes());
    bytes.push(21);
    bytes.extend([0; 10]);
    bytes.extend(b"abcdefghijkl\0");
    bytes.extend(b"mysql_native_password\0");
    bytes
}

fn send_packet(socket: &mut TcpStream, sequence: u8, payload: &[u8]) {
    let mut frame = (payload.len() as u32).to_le_bytes()[..3].to_vec();
    frame.push(sequence);
    frame.extend_from_slice(payload);
    socket.write_all(&frame).unwrap();
}

fn read_packet(socket: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut header = [0u8; 4];
    socket.read_exact(&mut header).unwrap();
    let size =
        usize::from(header[0]) | (usize::from(header[1]) << 8) | (usize::from(header[2]) << 16);
    let mut payload = vec![0; size];
    socket.read_exact(&mut payload).unwrap();
    (header[3], payload)
}

fn fixture(accept_on: u32) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        for attempt in 1..=MAX_ATTEMPTS {
            let Ok((mut socket, _)) = listener.accept() else {
                break;
            };
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            send_packet(&mut socket, 0, &greeting_payload());
            let (seq, login) = read_packet(&mut socket);
            assert_eq!(seq, 1);
            assert!(login.windows(4).any(|w| w == b"root"));
            assert!(
                !login
                    .windows(WRONG_SECRET.len())
                    .any(|w| w == WRONG_SECRET.as_bytes())
            );
            // Error packet retains no hash material in our replies.
            if attempt == accept_on {
                send_packet(&mut socket, 2, &[0x00, 0, 0, 2, 0, 0, 0]); // OK
            } else {
                // ERR access denied; short body without hash/user dump
                let mut err = vec![0xff, 0x15, 0x04];
                err.extend(b"#28000");
                err.extend(b"x");
                send_packet(&mut socket, 2, &err);
            }
            let _ = socket.shutdown(std::net::Shutdown::Both);
            if attempt == accept_on {
                break;
            }
        }
    });
    (address, handle)
}

#[test]
fn greeting_parser_keeps_scramble_and_plugin_without_secrets() {
    let payload = greeting_payload();
    let (scramble, plugin, charset) = parse_greeting(&payload).unwrap();
    assert_eq!(scramble.len(), 20);
    assert_eq!(plugin, "mysql_native_password");
    assert_eq!(charset, 45);
    let report = format!("{scramble:?}");
    assert!(!report.is_empty());
}

#[test]
fn correlate_requires_denied_before_accepted() {
    assert_eq!(
        correlate_attempts(&[
            AuthOutcome::Denied,
            AuthOutcome::Denied,
            AuthOutcome::Accepted
        ]),
        Some(3)
    );
    assert_eq!(correlate_attempts(&[AuthOutcome::Accepted]), None);
    assert_eq!(
        correlate_attempts(&[AuthOutcome::Denied, AuthOutcome::Unsupported]),
        None
    );
    assert_eq!(correlate_attempts(&[AuthOutcome::Denied; 10]), None);
}

#[test]
fn fixture_bypass_after_denials_is_risk_indicator() {
    let (address, server) = fixture(3);
    let rows = run(
        Endpoint {
            address,
            host: "127.0.0.1",
            interface: "",
            tls: false,
        },
        Duration::from_secs(2),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "risk_indicator");
    assert!(rows[0].details["Attempt budget"][0].contains("3"));
    let encoded = serde_json::to_string(&rows).unwrap();
    assert!(!encoded.contains(WRONG_SECRET));
    assert!(!encoded.contains('*'));
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn all_denied_stays_unassessed_without_hash_dump() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for _ in 0..8 {
            let Ok((mut socket, _)) = listener.accept() else {
                break;
            };
            send_packet(&mut socket, 0, &greeting_payload());
            let _ = read_packet(&mut socket);
            let mut err = vec![0xff, 0x15, 0x04];
            err.extend(b"#28000x");
            send_packet(&mut socket, 2, &err);
        }
    });
    let rows = run(
        Endpoint {
            address,
            host: "127.0.0.1",
            interface: "",
            tls: false,
        },
        Duration::from_millis(300),
        &mut || true,
    );
    let _ = server.join();
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].evidence.contains("denied"));
    assert!(!serde_json::to_string(&rows).unwrap().contains('*'));
}

#[test]
fn tls_and_cancel_send_no_probe() {
    assert_eq!(
        run(
            Endpoint {
                address: "127.0.0.1:3306".parse().unwrap(),
                host: "127.0.0.1",
                interface: "",
                tls: true,
            },
            Duration::from_millis(50),
            &mut || true,
        )[0]
        .status,
        "not_assessed"
    );
    assert!(
        run(
            Endpoint {
                address: "127.0.0.1:3306".parse().unwrap(),
                host: "127.0.0.1",
                interface: "",
                tls: false,
            },
            Duration::from_millis(50),
            &mut || false,
        )
        .is_empty()
    );
}
