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

fn assert_no_mail_commands(stream: &mut std::net::TcpStream) {
    stream
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let mut extra = [0u8; 128];
    match stream.read(&mut extra) {
        Ok(0) => {}
        Ok(n) => {
            let text = std::str::from_utf8(&extra[..n]).unwrap_or("");
            assert!(
                !text.to_ascii_uppercase().contains("MAIL")
                    && !text.to_ascii_uppercase().contains("RCPT")
                    && !text.to_ascii_uppercase().contains("DATA")
                    && !text.contains("DKIM-Signature"),
                "unexpected mail/DKIM client bytes: {text:?}"
            );
        }
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) => {}
        Err(error) => panic!("unexpected read error: {error}"),
    }
}

#[test]
fn exim_472_window_is_risk_indicator_without_mail_delivery() {
    let rows = fixture(|mut stream| {
        stream
            .write_all(b"220 mx.example ESMTP Exim 4.72\r\n")
            .unwrap();
        assert_eq!(read_line(&mut stream), "EHLO cumo.invalid");
        stream
            .write_all(b"250-mx.example Hello\r\n250-SIZE\r\n250 HELP\r\n")
            .unwrap();
        let quit = read_line(&mut stream);
        assert!(quit.starts_with("QUIT"));
        assert_no_mail_commands(&mut stream);
        crate::native_transport_fixture::finish(stream);
    });
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "risk_indicator");
    assert_eq!(rows[0].id, ID);
    assert!(
        rows[0].details["Exim version advertisement"]
            .iter()
            .any(|v| v.contains("4.72"))
    );
}

#[test]
fn exim_476_and_non_exim_are_not_assessed() {
    let rows = fixture(|mut stream| {
        stream
            .write_all(b"220 mx.example ESMTP Exim 4.76\r\n")
            .unwrap();
        assert_eq!(read_line(&mut stream), "EHLO cumo.invalid");
        stream.write_all(b"250-mx.example\r\n250 HELP\r\n").unwrap();
        let _ = read_line(&mut stream);
        assert_no_mail_commands(&mut stream);
        crate::native_transport_fixture::finish(stream);
    });
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].evidence.contains("outside the 4.70-4.75 window"));

    let rows = fixture(|mut stream| {
        stream
            .write_all(b"220 mx.example ESMTP Postfix\r\n")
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
fn parse_exim_version_accepts_patch_and_rejects_garbage() {
    assert_eq!(
        parse_exim_version("mx ESMTP Exim 4.75"),
        Some((4, 75, "4.75".into()))
    );
    assert_eq!(
        parse_exim_version("Exim 4.70.1 ready"),
        Some((4, 70, "4.70".into()))
    );
    assert!(parse_exim_version("Postfix ESMTP").is_none());
    assert!(parse_exim_version("Exim next").is_none());
}

#[test]
fn dkim_capability_line_is_recorded_when_present() {
    let rows = fixture(|mut stream| {
        stream
            .write_all(b"220 mx.example ESMTP Exim 4.71\r\n")
            .unwrap();
        assert_eq!(read_line(&mut stream), "EHLO cumo.invalid");
        stream
            .write_all(b"250-mx.example\r\n250-DKIM\r\n250 HELP\r\n")
            .unwrap();
        let _ = read_line(&mut stream);
        assert_no_mail_commands(&mut stream);
        crate::native_transport_fixture::finish(stream);
    });
    assert_eq!(rows[0].status, "risk_indicator");
    assert!(
        rows[0].details["DKIM-related EHLO advertisements"]
            .iter()
            .any(|line| line.to_ascii_uppercase().contains("DKIM"))
    );
}
