// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::TcpListener,
    time::Duration,
};

fn endpoint(address: std::net::SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "127.0.0.1",
        interface: "",
        tls: false,
    }
}

#[test]
fn host_scoped_and_non_canonical_ports_send_no_packet() {
    for port in [0u16, 80, 5900] {
        let rows = probe_on(
            endpoint(format!("127.0.0.1:{port}").parse().unwrap()),
            Duration::from_millis(20),
            &mut || true,
        );
        assert_eq!(rows[0].status, "not_assessed");
        assert!(crate::protocol_checks::validate(&rows));
    }
}

#[test]
fn fixture_uid_pid_advertisements_parse_strictly() {
    assert_eq!(
        parse_process_advertisement(b"uid=501&pid=270").unwrap(),
        (501, 270)
    );
    assert_eq!(
        parse_process_advertisement(b"prefix uid=0&pid=1 trailing").unwrap(),
        (0, 1)
    );
    for bad in [
        &b""[..],
        b"uid=abc&pid=1",
        b"uid=1",
        b"pid=1",
        b"uid=1&pid=",
        &[0xff, 0xfe][..],
    ] {
        assert!(parse_process_advertisement(bad).is_err());
    }
}

#[test]
fn live_fixture_peer_returns_process_advertisement() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        // Serve enough connections for the allowlist; answer Finder only.
        for _ in 0..APPS.len() {
            let Ok((mut socket, _)) = listener.accept() else {
                break;
            };
            socket
                .set_read_timeout(Some(Duration::from_millis(200)))
                .unwrap();
            let mut buf = [0u8; 128];
            let n = socket.read(&mut buf).unwrap_or(0);
            if n >= 4 && &buf[..4] == b"PPCT" {
                socket.write_all(b"OK").unwrap();
                let n = socket.read(&mut buf).unwrap_or(0);
                if n > 10 && buf.windows(6).any(|w| w == b"Finder") {
                    socket.write_all(b"uid=501&pid=274").unwrap();
                } else {
                    socket.write_all(b"missing").unwrap();
                }
            }
        }
    });
    // Direct Session path via query_one (port gate bypassed for fixture).
    let pair = query_one(
        endpoint(address),
        Duration::from_millis(300),
        &mut || true,
        "Finder",
    )
    .unwrap()
    .unwrap();
    assert_eq!(pair, (501, 274));
    let row = observed(vec!["application=Finder; uid=501; pid=274".into()]);
    assert_eq!(row.status, "observed");
    assert!(crate::protocol_checks::validate(&[row]));
}

#[test]
fn application_inquiry_rejects_oversized_names() {
    assert!(application_inquiry("").is_err());
    assert!(application_inquiry(&"a".repeat(65)).is_err());
    let packet = application_inquiry("Finder").unwrap();
    assert!(packet.windows(6).any(|w| w == b"Finder"));
}

#[test]
fn cancel_returns_no_rows() {
    assert!(
        probe_on(
            endpoint("127.0.0.1:3031".parse().unwrap()),
            Duration::from_millis(20),
            &mut || false,
        )
        .is_empty()
    );
}
