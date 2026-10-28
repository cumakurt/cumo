// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{Read, Write};
use std::net::TcpListener;

fn fixture(mode: u8) -> (Vec<ResultRow>, Vec<u8>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket
            .write_all(b"220 ProFTPD 1.3.3a Server ready\r\n")
            .unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            match socket.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.ends_with(b"\n") || buf.len() > 20_000 {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        match mode {
            0 => {}
            _ => {
                let _ = socket.write_all(b"500 Invalid command\r\n");
            }
        }
        crate::native_transport_fixture::finish(socket);
        buf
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
    let seen = server.join().unwrap();
    assert!(crate::protocol_checks::validate(&rows));
    (rows, seen)
}

#[test]
fn drop_after_iac_probe_is_risk() {
    let (rows, seen) = fixture(0);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, "native-ftp-cve2010-4221");
    assert_eq!(rows[0].status, "risk_indicator");
    assert!(seen.windows(2).any(|w| w == IAC_PAIR));
    assert!(seen.windows(FILLER.len()).any(|w| w == FILLER));
    assert!(!seen.windows(4).any(|w| w == b"\x90\x90\x90\x90"));
}

#[test]
fn complete_5xx_after_iac_probe_is_observed() {
    let (rows, _) = fixture(1);
    assert_eq!(rows[0].status, "observed");
}

#[test]
fn source_has_single_bounded_probe_without_shell() {
    let source = include_str!("native_ftp_cve2010_4221.rs");
    assert!(source.contains("IAC_COUNT: usize = 4069"));
    assert!(!source.contains("/bin/sh"));
    assert!(!source.contains("\\x90\\x90"));
    assert!(source.contains("No shellcode") || source.contains("no shellcode"));
}
