// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_wire::Endpoint;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    time::{Duration, Instant},
};

const OFFERS: [u8; 15] = [
    255, 251, 24, 255, 251, 0, 255, 253, 0, 255, 251, 25, 255, 253, 25,
];

fn endpoint(address: SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}

/// Encodes the invariant Latin EBCDIC subset used by the TN3270 projection.
fn ebcdic(text: &str) -> Vec<u8> {
    text.bytes()
        .map(|byte| match byte {
            b' ' => 0x40,
            b'0'..=b'9' => 0xf0 + (byte - b'0'),
            b'A'..=b'I' => 0xc1 + (byte - b'A'),
            b'J'..=b'R' => 0xd1 + (byte - b'J'),
            b'S'..=b'Z' => 0xe2 + (byte - b'S'),
            _ => 0x40,
        })
        .collect()
}

/// One complete Erase/Write record with a write-control character.
fn record(text: &str) -> Vec<u8> {
    let mut bytes = vec![0xf5, 0xc3];
    bytes.extend(ebcdic(text));
    bytes
}

fn accept(listener: &TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match listener.accept() {
            Ok((socket, _)) => {
                socket.set_nonblocking(false).unwrap();
                return socket;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "missing TN3270 production dispatch"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("TN3270 accept failed: {error}"),
        }
    }
}

fn negotiate(socket: &mut TcpStream, payload: &[u8]) {
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut offers = [0u8; 15];
    socket.read_exact(&mut offers).unwrap();
    assert_eq!(offers, OFFERS);
    socket
        .write_all(&[255, 253, 24, 255, 250, 24, 1, 255, 240])
        .unwrap();
    let mut terminal = [0u8; 16];
    socket.read_exact(&mut terminal).unwrap();
    assert_eq!(&terminal, b"\xff\xfa\x18\x00IBM-3278-2\xff\xf0");
    socket
        .write_all(&[255, 251, 25, 255, 253, 25, 255, 251, 0, 255, 253, 0])
        .unwrap();
    for chunk in payload.chunks(7) {
        socket.write_all(chunk).unwrap();
    }
    socket.write_all(&[255, 239]).unwrap();
    // The source screen and CICS projection must not send terminal input.
    match socket.read(&mut [0u8; 64]) {
        Ok(0) => (),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::NotConnected
            ) => {}
        result => panic!("unexpected TN3270 client data: {result:?}"),
    }
}

fn fixture(payload: Vec<u8>) -> Vec<ResultRow> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = listener.try_clone().unwrap();
    let server = std::thread::spawn(move || {
        let mut socket = accept(&peer);
        negotiate(&mut socket, &payload);
    });
    let rows =
        crate::native_inventory::run(endpoint(address), "TN3270", Duration::from_secs(1), || true);
    server.join().unwrap();
    // Keep the listener alive until dispatch returns, so a second connection
    // cannot hide behind a refused connection or a peer thread exit race.
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert!(crate::protocol_checks::validate(&rows));
    rows
}

#[test]
fn cics_signon_context_reuses_one_production_screen_without_terminal_input() {
    let rows = fixture(record("DFHCE3549 SIGNON TO CICS PRIVATEUSER"));
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].id, "native-tn3270-initial-screen");
    let cics = &rows[1];
    assert_eq!(cics.id, ID);
    assert_eq!(cics.status, "observed");
    assert_eq!(cics.severity, "info");
    let markers = &cics.details["CICS display indicators"];
    assert!(markers.contains(&"DFHCE CICS message identifier prefix".to_owned()));
    assert!(markers.contains(&"CICS product name".to_owned()));
    assert!(markers.contains(&"sign-on panel wording".to_owned()));
    assert!(cics.details.contains_key("Unsupported inventory"));
    assert!(cics.evidence.contains("CEMT"));
    assert!(cics.evidence.contains("No AID"));
    let saved = serde_json::to_string(cics).unwrap();
    assert!(!saved.contains("PRIVATEUSER"));
    assert!(!saved.contains("DFHCE3549 SIGNON"));
}

#[test]
fn cesn_or_cesl_transaction_marker_is_sufficient_without_the_product_name() {
    for text in [
        "CESN SIGNON PANEL",
        "CESL SIGNON PANEL",
        "DFHCE3547 SECURITY ENABLED",
    ] {
        let rows = fixture(record(text));
        assert_eq!(rows.len(), 2, "text {text}");
        assert_eq!(rows[1].id, ID);
        assert_eq!(rows[1].status, "observed");
    }
}

#[test]
fn unrelated_screen_keeps_only_the_original_tn3270_row() {
    for text in ["CICS APPLICATIONS MENU", "VTAM LOGON PANEL", "TSO LOGON"] {
        let rows = fixture(record(text));
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, "native-tn3270-initial-screen");
        assert_eq!(rows[0].status, "observed");
    }
}

#[test]
fn private_non_display_markers_cannot_create_cics_context() {
    let mut payload = record("VTAM LOGON PANEL");
    // Start a hidden field on row 2; restore visible fields on row 3.
    payload.extend([0x11, 0, 80, 0x1d, 0x4c]);
    payload.extend(ebcdic("CESN SIGNON CICS PRIVATEUSER"));
    payload.extend([0x11, 0, 160, 0x1d, 0x40]);
    let rows = fixture(payload);
    assert_eq!(rows.len(), 1);
    let saved = serde_json::to_string(&rows).unwrap();
    assert!(!saved.contains("PRIVATEUSER"));
    assert!(!saved.contains("CESN"));
}

#[test]
fn malformed_display_does_not_create_a_cics_row() {
    let rows = fixture(vec![0xf5, 0xc3, 0x29]); // Unsupported 3270 order.
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, "native-tn3270-initial-screen");
    assert_eq!(rows[0].status, "not_assessed");
}

#[test]
fn incomplete_negotiation_does_not_create_a_cics_row() {
    for payload in [
        vec![255, 254, 24],
        vec![255, 239],
        vec![0xf5, 0xc3, 0xc1],
        vec![255, 250, 24, 1, 255, 240],
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let peer = listener.try_clone().unwrap();
        let server = std::thread::spawn(move || {
            let mut socket = accept(&peer);
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut offers = [0u8; 15];
            socket.read_exact(&mut offers).unwrap();
            assert_eq!(offers, OFFERS);
            let _ = socket.write_all(&payload);
            let _ = socket.shutdown(std::net::Shutdown::Write);
            // A reset is valid when the client rejects unread malformed bytes.
            match socket.read(&mut [0u8; 64]) {
                Ok(0) => (),
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::NotConnected
                    ) => {}
                result => {
                    panic!("unexpected terminal input after malformed negotiation: {result:?}")
                }
            }
        });
        let rows = crate::native_inventory::run(
            endpoint(address),
            "TN3270",
            Duration::from_secs(1),
            || true,
        );
        server.join().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, "native-tn3270-initial-screen");
        assert_eq!(rows[0].status, "not_assessed");
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert!(crate::protocol_checks::validate(&rows));
    }
}

#[test]
fn cancelled_production_batch_opens_no_display_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let rows = crate::native_inventory::run(
        endpoint(listener.local_addr().unwrap()),
        "TN3270",
        Duration::from_secs(1),
        || false,
    );
    assert!(rows.is_empty());
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn unrelated_failed_or_missing_display_rows_never_produce_cics_context() {
    let valid = ResultRow {
        id: "native-tn3270-initial-screen".into(),
        status: "observed".into(),
        details: std::collections::BTreeMap::from([(
            TN3270_SCREEN.into(),
            vec!["CESN SIGNON CICS".into()],
        )]),
        ..Default::default()
    };
    assert!(from_screen(&valid).is_some());
    let mut wrong = valid.clone();
    wrong.id = "native-telnet-info".into();
    assert!(from_screen(&wrong).is_none());
    wrong = valid.clone();
    wrong.status = "not_assessed".into();
    assert!(from_screen(&wrong).is_none());
    wrong = valid;
    wrong.details.clear();
    assert!(from_screen(&wrong).is_none());
}
