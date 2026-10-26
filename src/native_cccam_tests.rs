// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    time::Duration,
};

// Passing sample for the reference chi-square screen; a fixed fixture value
// keeps the test deterministic.
const RANDOM_GREETING: [u8; 16] = [
    0x9f, 0x3a, 0x7c, 0x1e, 0x54, 0xb8, 0xd2, 0x06, 0xe1, 0xf7, 0x0a, 0x3c, 0x6d, 0x92, 0x4b, 0x58,
];

// Also passes the screen and embeds `SECRET` to verify that raw greeting text is
// never persisted.
const MARKED_GREETING: [u8; 16] = [
    0x2c, 0xde, 0xd6, 0x23, 0x7b, 0x2e, 0xd9, 0x1e, 0x3f, 0x72, b'S', b'E', b'C', b'R', b'E', b'T',
];

fn endpoint(address: SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}

fn accept(listener: &TcpListener) -> std::net::TcpStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        match listener.accept() {
            Ok((socket, _)) => {
                socket.set_nonblocking(false).unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                socket
                    .set_write_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                return socket;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "expected greeting trial connection"
                );
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(error) => panic!("greeting fixture accept failed: {error}"),
        }
    }
}

fn fixture(greetings: Vec<Vec<u8>>, inventory: bool) -> Vec<ResultRow> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for greeting in greetings {
            let mut socket = accept(&listener);
            let _ = socket.write_all(&greeting);
            // Half-close makes the idle/EOF condition deterministic, and the
            // client must close without writing any authentication bytes.
            crate::native_transport_fixture::finish(socket);
        }
    });
    let rows = if inventory {
        crate::native_inventory::run(
            endpoint(address),
            "CCCAM",
            Duration::from_millis(500),
            || true,
        )
    } else {
        run(endpoint(address), Duration::from_millis(500), &mut || true)
    };
    server.join().unwrap();
    assert!(crate::protocol_checks::validate(&rows));
    rows
}

fn assert_not_assessed(rows: &[ResultRow]) {
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "not_assessed");
    assert_eq!(rows[0].severity, "info");
    assert!(rows[0].details.contains_key("Assessment"));
    assert!(rows[0].details["Assessment"][0].len() <= 512);
    assert!(rows[0].evidence.len() <= 1024);
}

#[test]
fn two_distinct_random_greetings_satisfy_only_the_low_confidence_heuristic_via_inventory() {
    let rows = fixture(
        vec![RANDOM_GREETING.to_vec(), MARKED_GREETING.to_vec()],
        true,
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].severity, "info");
    assert!(rows[0].details["Greeting framing"][0].contains("each yielded exactly 16"));
    assert!(rows[0].details["Randomness screening"][0].contains("differed between connections"));
    assert!(rows[0].details["Service identity"][0].contains("Low-confidence"));
    for required in [
        "unicast",
        "low-confidence",
        "never retained",
        "vulnerability",
    ] {
        assert!(
            rows[0].evidence.contains(required),
            "evidence must state {required:?}"
        );
    }
}

#[test]
fn raw_greeting_bytes_and_embedded_text_are_never_persisted() {
    let rows = fixture(
        vec![MARKED_GREETING.to_vec(), RANDOM_GREETING.to_vec()],
        false,
    );
    assert_eq!(rows[0].status, "observed");
    let saved = serde_json::to_string(&rows).unwrap();
    assert!(!saved.contains("SECRET"));
    assert!(!saved.contains("2cded623"));
    assert!(!saved.contains("Greeting bytes"));
}

#[test]
fn non_random_sixteen_byte_responses_are_not_assessed() {
    for greeting in [
        b"Welcome to CCcam".to_vec(),
        b"0123456789abcdef".to_vec(),
        b"HTTP/1.1 200 OK\r".to_vec(),
        vec![b'A'; 16],
        vec![0; 16],
    ] {
        let rows = fixture(vec![greeting], false);
        assert_not_assessed(&rows);
    }
}

#[test]
fn short_or_trailing_data_is_not_assessed() {
    for greeting in [
        Vec::new(),
        b"short".to_vec(),
        vec![0x9f; 15],
        [RANDOM_GREETING.as_slice(), b"\0"].concat(),
    ] {
        let rows = fixture(vec![greeting], false);
        assert_not_assessed(&rows);
    }
}

#[test]
fn cancellation_before_network_returns_no_rows_and_never_connects() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    assert!(run(endpoint(address), Duration::from_secs(1), &mut || false).is_empty());
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn non_unicast_and_tls_endpoints_are_rejected_before_transport() {
    for address in [
        "239.1.2.3:12000".parse().unwrap(),
        "255.255.255.255:12000".parse().unwrap(),
        "0.0.0.0:12000".parse().unwrap(),
    ] {
        let rows = run(endpoint(address), Duration::from_secs(1), &mut || true);
        assert_not_assessed(&rows);
        assert!(rows[0].details["Assessment"][0].contains("Non-unicast"));
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let rows = run(
        Endpoint {
            tls: true,
            ..endpoint(address)
        },
        Duration::from_secs(1),
        &mut || true,
    );
    assert_not_assessed(&rows);
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn screening_matches_the_reference_grouping_rules() {
    assert!(looks_random(&RANDOM_GREETING));
    assert!(looks_random(&MARKED_GREETING));
    assert!(!looks_random(b"Welcome to CCcam"));
    assert!(!looks_random(&[b'A'; 16]));
    assert!(!looks_random(&[0; 16]));
    assert!(!looks_random(&RANDOM_GREETING[..15]));
    assert!(!looks_random(&[]));
}

#[test]
fn two_identical_random_looking_greetings_are_rejected_as_a_constant_response() {
    let rows = fixture(
        vec![RANDOM_GREETING.to_vec(), RANDOM_GREETING.to_vec()],
        false,
    );
    assert_not_assessed(&rows);
    assert!(rows[0].details["Assessment"][0].contains("identical greetings"));
}

#[test]
fn a_good_first_trial_cannot_hide_a_partial_or_neighboring_second_protocol() {
    for second in [
        Vec::new(),
        RANDOM_GREETING[..8].to_vec(),
        b"HTTP/1.1 200 OK\r".to_vec(),
        [MARKED_GREETING.as_slice(), b"extra"].concat(),
    ] {
        let rows = fixture(vec![RANDOM_GREETING.to_vec(), second], false);
        assert_not_assessed(&rows);
        let saved = serde_json::to_string(&rows).unwrap();
        assert!(!saved.contains("SECRET"));
        assert!(!saved.contains("HTTP/1.1"));
    }
}

#[test]
fn cancellation_during_the_second_passive_trial_closes_without_sending_credentials() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let active = Arc::new(AtomicBool::new(true));
    let server_active = Arc::clone(&active);
    let server = std::thread::spawn(move || {
        let mut first = accept(&listener);
        first.write_all(&RANDOM_GREETING).unwrap();
        crate::native_transport_fixture::finish(first);
        let mut second = accept(&listener);
        server_active.store(false, Ordering::SeqCst);
        // Holding the second trial silent forces it to consult cancellation.
        match second.read(&mut [0; 64]) {
            Ok(0) => (),
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => (),
            result => panic!("passive trial sent unexpected data: {result:?}"),
        }
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err(), "no third trial is permitted");
    });
    let rows = run(endpoint(address), Duration::from_millis(500), &mut || {
        active.load(Ordering::SeqCst)
    });
    server.join().unwrap();
    assert!(rows.is_empty());
}
