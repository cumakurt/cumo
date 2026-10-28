// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::auth::AuditConfig;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

fn audit() -> AuditConfig {
    AuditConfig {
        enabled: true,
        factory_defaults: false,
        usernames: vec!["mmouse".into()],
        passwords: vec!["fixture-pass".into()],
        ..Default::default()
    }
}

#[test]
fn connect_and_run_frames_are_rs_delimited() {
    let connect = connect_request("secret");
    assert!(connect.ends_with(&[END]));
    assert!(connect.windows(1).any(|b| b == [SEP]));
    assert!(std::str::from_utf8(&connect).unwrap().contains("CONNECT"));
    let run = run_request("/Applications/Calculator.app");
    assert!(run.starts_with(b"SENDPROGRAMACTION"));
    assert!(run.windows(3).any(|w| w == b"RUN"));
}

#[test]
fn parse_connected_requires_mac_yes() {
    assert!(parse_connected("CONNECTED\x1eYES\x1eMAC\x1eextra").is_ok());
    assert!(parse_connected("CONNECTED\x1eNO\x1eMAC").is_err());
    assert!(parse_connected("CONNECTED\x1eYES\x1eWIN").is_err());
}

#[test]
fn factory_defaults_block_without_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut bad = audit();
    bad.factory_defaults = true;
    let rows = run(
        Endpoint {
            address: format!("127.0.0.1:{port}").parse().unwrap(),
            host: "127.0.0.1",
            interface: "",
            tls: false,
        },
        &bad,
        "/bin/true",
        Duration::from_millis(200),
        &mut || true,
    );
    assert_eq!(rows[0].status, "not_assessed");
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn fixture_peer_completes_run_exchange() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
        let mut buf = [0u8; 512];
        let n = stream.read(&mut buf).unwrap_or(0);
        assert!(buf[..n].windows(7).any(|w| w == b"CONNECT"));
        stream
            .write_all(b"CONNECTED\x1eYES\x1eMAC\x1eok\x04")
            .unwrap();
        // Drain SETOPTION frames then emit SWITCHMODE.
        let _ = stream.read(&mut buf);
        let _ = stream.read(&mut buf);
        stream
            .write_all(b"SWITCHMODE\x1eo\x1ea1\x1ea2\x1ep\x04")
            .unwrap();
        let n = stream.read(&mut buf).unwrap_or(0);
        assert!(buf[..n].windows(8).any(|w| w == b"SWITCHED"));
        let n = stream.read(&mut buf).unwrap_or(0);
        assert!(buf[..n].windows(17).any(|w| w == b"SENDPROGRAMACTION"));
        stream.write_all(b"ACK\x1eok\x04").unwrap();
    });
    let rows = run(
        Endpoint {
            address: format!("127.0.0.1:{port}").parse().unwrap(),
            host: "127.0.0.1",
            interface: "",
            tls: false,
        },
        &audit(),
        "/Applications/Calculator.app",
        Duration::from_secs(2),
        &mut || true,
    );
    handle.join().unwrap();
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(
        rows[0].details.get("Advertised platform"),
        Some(&vec!["MAC".into()])
    );
}
