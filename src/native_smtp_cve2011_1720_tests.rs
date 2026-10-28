// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{Read, Write};

fn fixture(script: impl FnOnce(std::net::TcpStream) + Send + 'static) -> Vec<ResultRow> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        script(stream);
    });
    let rows = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || true,
    );
    server.join().unwrap();
    assert!(crate::protocol_checks::validate(&rows));
    rows
}

fn read_line(stream: &mut std::net::TcpStream) -> String {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte).unwrap();
        if byte[0] == b'\n' {
            break;
        }
        if byte[0] != b'\r' {
            buf.push(byte[0]);
        }
    }
    String::from_utf8(buf).unwrap()
}

#[test]
fn postfix_with_cyrus_auth_is_risk_indicator_and_aborts_without_second_auth() {
    let rows = fixture(|mut stream| {
        stream
            .write_all(b"220 mail.example ESMTP Postfix\r\n")
            .unwrap();
        assert_eq!(read_line(&mut stream), "EHLO cumo.invalid");
        stream
            .write_all(b"250-mail.example\r\n250-STARTTLS\r\n250 AUTH CRAM-MD5 PLAIN LOGIN\r\n")
            .unwrap();
        let auth = read_line(&mut stream);
        assert_eq!(auth, "AUTH CRAM-MD5");
        stream
            .write_all(b"334 PDEyMzQ1Njc4OTBhYmNkZWY+\r\n")
            .unwrap();
        assert_eq!(read_line(&mut stream), "*");
        stream.write_all(b"501 Authentication aborted\r\n").unwrap();
        // Client must QUIT after one AUTH abort; no second AUTH/kill probe.
        assert_eq!(read_line(&mut stream), "QUIT");
        crate::native_transport_fixture::finish(stream);
    });
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "risk_indicator");
    assert_eq!(rows[0].id, ID);
    assert!(
        rows[0].details["Cyrus-associated AUTH mechanisms"]
            .iter()
            .any(|m| m == "CRAM-MD5")
    );
    assert!(
        !serde_json::to_string(&rows[0])
            .unwrap()
            .contains("password")
    );
}

#[test]
fn non_postfix_greeting_is_not_assessed() {
    let rows = fixture(|mut stream| {
        stream
            .write_all(b"220 mail.example ESMTP ExampleSMTP\r\n")
            .unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let mut buf = [0u8; 64];
        let _ = stream.read(&mut buf);
        crate::native_transport_fixture::finish(stream);
    });
    assert_eq!(rows[0].status, "not_assessed");
}

#[test]
fn postfix_plain_login_only_is_not_assessed() {
    let rows = fixture(|mut stream| {
        stream
            .write_all(b"220 mail.example ESMTP Postfix\r\n")
            .unwrap();
        assert_eq!(read_line(&mut stream), "EHLO cumo.invalid");
        stream
            .write_all(b"250-mail.example\r\n250 AUTH PLAIN LOGIN\r\n")
            .unwrap();
        assert_eq!(read_line(&mut stream), "QUIT");
        crate::native_transport_fixture::finish(stream);
    });
    assert_eq!(rows[0].status, "not_assessed");
    assert!(
        rows[0]
            .evidence
            .contains("no Cyrus-associated AUTH mechanisms")
    );
}

#[test]
fn cancel_before_connect_yields_failed_row() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let rows = run(
        Endpoint {
            address: listener.local_addr().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || false,
    );
    assert_eq!(rows[0].status, "not_assessed");
    assert!(listener.accept().is_err());
}
