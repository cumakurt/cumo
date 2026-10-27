// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

fn endpoint(address: std::net::SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}
fn fixture(server: impl FnOnce(TcpStream) + Send + 'static) -> ResultRow {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let task = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        server(socket);
    });
    let rows = run(endpoint(address), Duration::from_millis(250), || true);
    assert!(crate::protocol_checks::validate(&rows));
    task.join().unwrap();
    rows.into_iter().next().unwrap()
}
fn greeting(socket: &mut TcpStream, minor: u16) {
    socket
        .write_all(format!("RFB 003.{minor:03}\n").as_bytes())
        .unwrap();
    let mut reply = [0; 12];
    socket.read_exact(&mut reply).unwrap();
    let expected = if [7, 8].contains(&minor) { minor } else { 3 };
    assert_eq!(&reply, format!("RFB 003.{expected:03}\n").as_bytes());
}
fn eof(socket: &mut TcpStream) {
    match socket.read(&mut [0; 32]) {
        Ok(0) => (),
        // Rejecting a malformed header can leave unread peer bytes at close.
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => (),
        result => panic!("No framebuffer, input or authentication bytes may follow: {result:?}"),
    }
}
fn initialization(name: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend(1024u16.to_be_bytes());
    bytes.extend(768u16.to_be_bytes());
    bytes.extend([32, 24, 0, 1]);
    for _ in 0..3 {
        bytes.extend(255u16.to_be_bytes());
    }
    bytes.extend([16, 8, 0, 0, 0, 0]);
    bytes.extend((name.len() as u32).to_be_bytes());
    bytes.extend(name);
    bytes
}
fn none(socket: &mut TcpStream, minor: u16) {
    greeting(socket, minor);
    if [7, 8].contains(&minor) {
        socket.write_all(&[2, 2, 1]).unwrap();
        let mut selection = [0];
        socket.read_exact(&mut selection).unwrap();
        assert_eq!(selection, [1]);
        if minor == 8 {
            socket.write_all(&[0; 4]).unwrap();
        }
    } else {
        socket.write_all(&1u32.to_be_bytes()).unwrap();
    }
    let mut shared = [0];
    socket.read_exact(&mut shared).unwrap();
    assert_eq!(shared, [1]);
}

#[test]
fn all_supported_versions_initialize_shared_desktops_without_requesting_pixels() {
    for minor in [3, 5, 7, 8, 889] {
        let row = fixture(move |mut socket| {
            none(&mut socket, minor);
            socket
                .write_all(&initialization(b"Fixture desktop"))
                .unwrap();
            eof(&mut socket);
        });
        assert_eq!(row.status, "observed");
        assert_eq!(row.id, "native-vnc-title");
        assert_eq!(
            row.details["Desktop title (untrusted, sanitized)"],
            ["Fixture desktop"]
        );
        assert_eq!(row.details["Framebuffer dimensions"], ["1024 x 768"]);
        assert!(row.details["Pixel format advertisement"][0].contains("RGB maxima 255/255/255"));
    }
}
#[test]
fn authentication_and_inner_tls_requirements_never_trigger_a_selector_or_client_init() {
    for (minor, types) in [(3, vec![0, 0, 0, 2]), (7, vec![1, 2]), (8, vec![2, 19, 18])] {
        let row = fixture(move |mut socket| {
            greeting(&mut socket, minor);
            socket.write_all(&types).unwrap();
            eof(&mut socket);
        });
        assert_eq!(row.status, "not_assessed");
        assert!(row.details["Assessment"][0].contains("required"));
        assert!(
            !row.details
                .contains_key("Desktop title (untrusted, sanitized)")
        );
    }
}
#[test]
fn malformed_advertisements_do_not_initialize() {
    for types in [vec![2, 1, 1], vec![1, 0], vec![65], vec![1]] {
        let row = fixture(move |mut socket| {
            greeting(&mut socket, 8);
            socket.write_all(&types).unwrap();
            // Truncated lists close without waiting for the deadline.
            socket.shutdown(std::net::Shutdown::Write).unwrap();
            eof(&mut socket);
        });
        assert_eq!(row.status, "not_assessed");
    }
    for banner in [b"RFB 004.008\n", b"RFB 003.x08\n", b"RFB 003.002\n"] {
        let row = fixture(move |mut socket| {
            socket.write_all(banner).unwrap();
            eof(&mut socket);
        });
        assert_eq!(row.status, "not_assessed");
    }
}
#[test]
fn server_init_rejects_invalid_formats_truncation_and_oversized_names() {
    let base = initialization(b"title");
    let mut cases = Vec::new();
    for (index, value) in [
        (0, 0),
        (4, 24),
        (5, 33),
        (6, 2),
        (7, 2),
        (8, 1),
        (14, 32),
        (15, 16),
    ] {
        let mut bytes = base.clone();
        bytes[index] = value;
        if index == 0 {
            bytes[1] = 0;
        }
        cases.push(bytes);
    }
    let mut oversized = base[..24].to_vec();
    oversized[20..24].copy_from_slice(&4097u32.to_be_bytes());
    cases.extend([oversized, base[..23].to_vec(), base[..26].to_vec()]);
    for bytes in cases {
        let row = fixture(move |mut socket| {
            none(&mut socket, 8);
            socket.write_all(&bytes).unwrap();
            socket.shutdown(std::net::Shutdown::Write).unwrap();
            eof(&mut socket);
        });
        assert_eq!(row.status, "not_assessed");
        assert!(
            !row.details
                .contains_key("Desktop title (untrusted, sanitized)")
        );
    }
}
#[test]
fn names_are_bounded_sanitized_and_not_interpreted_as_protocol_or_terminal_content() {
    let mut name = b"title\0\n\x1b[31m".to_vec();
    name.extend("\u{202e}".as_bytes());
    name.extend([0xff]);
    name.resize(4096, b'x');
    let row = fixture(move |mut socket| {
        none(&mut socket, 8);
        socket.write_all(&initialization(&name)).unwrap();
        eof(&mut socket);
    });
    assert_eq!(row.status, "observed");
    let title = &row.details["Desktop title (untrusted, sanitized)"][0];
    assert!(title.len() <= 512);
    assert!(!title.chars().any(char::is_control));
    assert!(!title.contains('\u{202e}'));
    assert!(title.ends_with("[truncated]"));
}
#[test]
fn refusal_and_none_rejection_discard_remote_reason() {
    for after_selection in [false, true] {
        let row = fixture(move |mut socket| {
            greeting(&mut socket, 8);
            if after_selection {
                socket.write_all(&[1, 1]).unwrap();
                let mut selected = [0];
                socket.read_exact(&mut selected).unwrap();
                assert_eq!(selected, [1]);
                socket.write_all(&1u32.to_be_bytes()).unwrap();
            } else {
                socket.write_all(&[0]).unwrap();
            }
            socket.write_all(&14u32.to_be_bytes()).unwrap();
            socket.write_all(b"private reason").unwrap();
            eof(&mut socket);
        });
        assert_eq!(row.status, "not_assessed");
        assert!(
            !serde_json::to_string(&row)
                .unwrap()
                .contains("private reason")
        );
    }
}
#[test]
fn cancellation_before_connect_and_during_a_stalled_exchange_is_bounded() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let rows = run(
        endpoint(listener.local_addr().unwrap()),
        Duration::from_millis(20),
        || false,
    );
    assert_eq!(rows[0].status, "not_assessed");
    assert!(listener.accept().is_err());
    listener.set_nonblocking(false).unwrap();
    let allowed = Arc::new(AtomicBool::new(true));
    let server_allowed = Arc::clone(&allowed);
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        greeting(&mut socket, 8);
        server_allowed.store(false, Ordering::SeqCst);
        eof(&mut socket);
    });
    let rows = run(endpoint(address), Duration::from_millis(250), || {
        allowed.load(Ordering::SeqCst)
    });
    assert_eq!(rows[0].details["Assessment"], ["Diagnostic cancelled"]);
    server.join().unwrap();
}
#[test]
fn stalled_peer_expires_and_configured_tls_never_falls_back_to_plain_rfb() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        eof(&mut socket);
    });
    let rows = run(endpoint(address), Duration::from_millis(10), || true);
    assert_eq!(
        rows[0].details["Assessment"],
        ["Diagnostic time budget expired"]
    );
    server.join().unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut bytes = [0; 1024];
        let count = socket.read(&mut bytes).unwrap();
        assert!(!bytes[..count].windows(4).any(|part| part == b"RFB "));
    });
    let rows = run(
        Endpoint {
            tls: true,
            ..endpoint(address)
        },
        Duration::from_millis(50),
        || true,
    );
    assert_eq!(rows[0].status, "not_assessed");
    server.join().unwrap();
}

#[test]
fn configured_dispatch_keeps_base_inventory_and_runs_one_pinned_title_exchange() {
    for allow_none in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut inventory, _) = listener.accept().unwrap();
            inventory
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            greeting(&mut inventory, 7);
            inventory
                .write_all(if allow_none { &[1, 1] } else { &[1, 2] })
                .unwrap();
            eof(&mut inventory);

            let (mut title, _) = listener.accept().unwrap();
            title
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            if allow_none {
                none(&mut title, 7);
                title
                    .write_all(&initialization(b"Dispatched desktop"))
                    .unwrap();
            } else {
                greeting(&mut title, 7);
                title.write_all(&[1, 2]).unwrap();
            }
            eof(&mut title);
        });
        let rows = crate::native_inventory::run_configured(
            Endpoint {
                host: "pinned.invalid",
                ..endpoint(address)
            },
            "VNC",
            &crate::advanced::Options::default(),
            &[],
            &crate::auth::AuditConfig::default(),
            Duration::from_millis(250),
            || true,
        );
        server.join().unwrap();
        assert!(crate::protocol_checks::validate(&rows));
        assert!(
            rows.iter()
                .any(|row| row.id == "native-vnc-info" && row.status == "observed")
        );
        let titles: Vec<_> = rows.iter().filter(|row| row.id == ID).collect();
        assert_eq!(titles.len(), 1);
        assert_eq!(
            titles[0].status,
            if allow_none {
                "observed"
            } else {
                "not_assessed"
            }
        );
        if allow_none {
            assert_eq!(
                titles[0].details["Desktop title (untrusted, sanitized)"],
                ["Dispatched desktop"]
            );
        } else {
            assert!(titles[0].details["Assessment"][0].contains("required"));
        }
    }
}
