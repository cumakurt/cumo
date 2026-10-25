// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_transport_fixture::{bytes, finish, run as fixture};
use std::io::Write;
#[test]
fn t3_text_handshake_retains_metadata_without_sending_objects_or_authentication() {
    let rows = fixture("T3", |mut socket| {
        assert_eq!(
            bytes(&mut socket, b"t3 12.2.1\nAS:2048\nHL:19\n\n".len()),
            b"t3 12.2.1\nAS:2048\nHL:19\n\n"
        );
        socket
            .write_all(b"HELO:14.1.1.0.false\nAS:2048\nHL:19\nMS:10000000\n\n")
            .unwrap();
        finish(socket);
    });
    assert_eq!(rows[0].status, "observed");
    assert_eq!(
        rows[0].details["Server version advertisement"],
        ["14.1.1.0"]
    );
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("T3")
    );
}
#[test]
fn t3_distinct_offers_do_not_turn_reflection_into_installed_version() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for offer in ["12.2.1", "10.3.6"] {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let request = format!("t3 {offer}\nAS:2048\nHL:19\n\n");
            assert_eq!(bytes(&mut socket, request.len()), request.as_bytes());
            socket
                .write_all(format!("HELO:{offer}.0.false\nAS:2048\nHL:19\n\n").as_bytes())
                .unwrap();
            finish(socket);
        }
    });
    let rows = crate::native_inventory::run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        "T3",
        Duration::from_secs(2),
        || true,
    );
    server.join().unwrap();
    assert!(crate::protocol_checks::validate(&rows));
    assert_eq!(rows[0].status, "observed");
    assert!(!rows[0].details.contains_key("Server version advertisement"));
    assert!(rows[0].details["Version assessment"][0].contains("reflected"));
}
#[test]
fn t3_rejects_incomplete_duplicate_or_invalid_headers_and_discards_error_text() {
    for response in [
        b"HELO:14.1.1\nAS:2048\n".as_slice(),
        b"HELO:14.1.1\nAS:2048\nAS:3\nHL:19\n\n",
        b"HELO:14.1.1\nAS:2048\nHL:0\n\n",
        b"HELO:14.1\nAS:2048\nHL:19\n\n",
        b"HTTP/1.1 200 OK\r\n\r\n",
    ] {
        let rows = fixture("T3", move |mut socket| {
            bytes(&mut socket, b"t3 12.2.1\nAS:2048\nHL:19\n\n".len());
            socket.write_all(response).unwrap();
            finish(socket);
        });
        assert_eq!(rows[0].status, "not_assessed");
    }
    let rows = fixture("T3", |mut socket| {
        bytes(&mut socket, b"t3 12.2.1\nAS:2048\nHL:19\n\n".len());
        socket.write_all(b"LGIN:PRIVATE_ERROR\n").unwrap();
        finish(socket);
    });
    assert_eq!(rows[0].details["Handshake status"], ["LGIN"]);
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
}
