// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn fixture(
    reply: &'static [u8],
    dynamic: bool,
    allow: bool,
    cancel: bool,
) -> Result<ResultRow, Error> {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = server.local_addr().unwrap();
    let transfer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let allowed = if allow {
        vec![transfer.local_addr().unwrap().port()]
    } else {
        vec![]
    };
    let handler = std::thread::spawn(move || {
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut bytes = [0; 1024];
        let (size, client) = server.recv_from(&mut bytes).unwrap();
        assert_eq!(
            &bytes[..size],
            b"\x00\x01boot.img\x00octet\x00blksize\x008\x00tsize\x000\x00"
        );
        let socket = if dynamic { &transfer } else { &server };
        socket.send_to(reply, client).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(150)))
            .unwrap();
        match socket.recv_from(&mut bytes) {
            Ok((size, peer)) => {
                assert!(cancel);
                assert_eq!(peer, client);
                assert_eq!(&bytes[..size], b"\x00\x05\x00\x00Inventory stopped\x00");
            }
            Err(_) => assert!(!cancel),
        }
        assert!(socket.recv_from(&mut bytes).is_err());
    });
    let result = run(
        Endpoint {
            address,
            host: "selected.invalid",
            interface: "",
            tls: false,
        },
        Duration::from_millis(250),
        &["boot.img".into()],
        &allowed,
        &mut || true,
    );
    handler.join().unwrap();
    result
}
#[test]
fn selected_data_is_cancelled_without_ack_or_contents_retention() {
    let row = fixture(b"\x00\x03\x00\x01PRIVATE", false, false, true).unwrap();
    assert_eq!(row.status, "observed");
    assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
}
#[test]
fn dynamic_transfer_port_requires_explicit_scope_and_never_receives_ack() {
    let row = fixture(
        b"\x00\x06blksize\x008\x00tsize\x00123\x00",
        true,
        true,
        true,
    )
    .unwrap();
    assert!(row.details["boot.img"][0].contains("existence/size unverified"));
    let row = fixture(b"\x00\x03\x00\x01PRIVATE", true, false, false).unwrap();
    assert_eq!(row.status, "not_assessed");
}
#[test]
fn errors_are_not_collapsed_into_missing_files() {
    for (reply, expected) in [
        (b"\x00\x05\x00\x01PRIVATE\x00".as_slice(), "missing"),
        (b"\x00\x05\x00\x02PRIVATE\x00", "access denied"),
    ] {
        let row = fixture(reply, false, false, false).unwrap();
        assert!(row.details["boot.img"][0].contains(expected));
        assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
    }
}
#[test]
fn malformed_packets_and_unrequested_options_are_rejected() {
    for reply in [
        b"\x00\x03\x00\x02wrong".as_slice(),
        b"\x00\x05\x00\x01unterminated",
        b"\x00\x06blksize\x001024\x00",
        b"\x00\x06timeout\x001\x00",
        b"\x00\x06tsize\x001\x00tsize\x002\x00",
        b"\x00\x06\x00",
    ] {
        assert!(response(reply).is_err());
    }
    assert!(fixture(b"\x00\x03\x00\x02wrong", false, false, false).is_err());
}
#[test]
fn invalid_options_and_cancelled_requests_emit_nothing() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let endpoint = Endpoint {
        address: socket.local_addr().unwrap(),
        host: "selected.invalid",
        interface: "",
        tls: false,
    };
    for name in [
        "../secret",
        "/absolute",
        "a/../b",
        "bad\x00name",
        "a\\b",
        "",
    ] {
        assert!(
            run(
                endpoint,
                Duration::from_millis(10),
                &[name.into()],
                &[],
                &mut || true
            )
            .is_err()
        );
    }
    assert_eq!(
        run(
            endpoint,
            Duration::from_millis(10),
            &["boot.img".into()],
            &[],
            &mut || false
        )
        .unwrap_err(),
        Error::Cancelled
    );
    assert!(socket.recv_from(&mut [0; 1]).is_err());
}
#[test]
fn configuration_validation_allows_disabled_scope_and_rejects_duplicate_ports_and_names() {
    assert!(validate(&[], &[]).is_ok());
    assert!(
        validate(
            &["boot.img".into(), "folder/boot.img".into()],
            &[1234, 1235]
        )
        .is_ok()
    );
    assert!(validate(&["boot.img".into(), "boot.img".into()], &[]).is_err());
    assert!(validate(&[], &[1234, 1234]).is_err());
    assert!(validate(&[], &[0]).is_err());
    assert!(validate(&[], &(1..=17).collect::<Vec<_>>()).is_err());
    let names: Vec<_> = (0..9).map(|index| format!("boot{index}.img")).collect();
    assert!(validate(&names, &[]).is_err());
}
#[test]
fn first_filename_evidence_survives_later_timeout_or_malformed_reply() {
    for malformed in [false, true] {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            socket
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let mut bytes = [0; 256];
            let (_, first) = socket.recv_from(&mut bytes).unwrap();
            socket
                .send_to(b"\x00\x05\x00\x01PRIVATE\x00", first)
                .unwrap();
            let (_, second) = socket.recv_from(&mut bytes).unwrap();
            assert_ne!(first.port(), second.port());
            if malformed {
                socket.send_to(b"\x00\x03\x00\x02PRIVATE", second).unwrap();
            }
        });
        let row = run(
            Endpoint {
                address,
                host: "selected.invalid",
                interface: "",
                tls: false,
            },
            Duration::from_millis(40),
            &["first.img".into(), "second.img".into()],
            &[],
            &mut || true,
        )
        .unwrap();
        server.join().unwrap();
        assert_eq!(row.status, "observed");
        assert!(row.details["first.img"][0].contains("missing"));
        assert!(row.details["Query coverage"][0].contains("Incomplete filename exchange"));
        assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
    }
}
#[test]
fn first_data_advertisement_survives_cancellation_before_cleanup() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let (sent, received) = std::sync::mpsc::channel();
    let server = std::thread::spawn(move || {
        let mut bytes = [0; 256];
        let (_, client) = socket.recv_from(&mut bytes).unwrap();
        socket.send_to(b"\x00\x03\x00\x01PRIVATE", client).unwrap();
        sent.send(()).unwrap();
    });
    let mut calls = 0;
    let row = run(
        Endpoint {
            address,
            host: "selected.invalid",
            interface: "",
            tls: false,
        },
        Duration::from_millis(200),
        &["first.img".into()],
        &[],
        &mut || {
            calls += 1;
            if calls == 3 {
                received.recv_timeout(Duration::from_secs(1)).unwrap();
            }
            calls < 4
        },
    )
    .unwrap();
    server.join().unwrap();
    assert_eq!(row.status, "observed");
    assert!(row.details["first.img"][0].contains("cleanup not completed"));
    assert!(row.details["Query coverage"][0].contains("cancelled"));
}
