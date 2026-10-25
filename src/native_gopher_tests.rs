// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{Read, Write};

fn fixture(reply: Vec<u8>) -> Vec<ResultRow> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut selector = [0; 2];
        socket.read_exact(&mut selector).unwrap();
        assert_eq!(selector, *b"\r\n");
        socket.write_all(&reply).unwrap();
        // Rejected oversized replies may reset before the fixture half-close.
        crate::native_transport_fixture::finish(socket);
    });
    let rows = crate::native_inventory::run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        "Gopher",
        Duration::from_millis(500),
        || true,
    );
    server.join().unwrap();
    assert!(crate::protocol_checks::validate(&rows));
    rows
}

#[test]
fn menu_is_complete_typed_and_inert_with_separate_error_and_information_records() {
    let rows = fixture(b"iINFORMATION_DISCARDED\t\t(NULL)\t0\r\n0<script>alert(1)</script>\t/etc/passwd\t127.0.0.2\t7000\r\n1Folder\t/root\thost.invalid\t70\t+\r\nhWeb\tURL:https://host.invalid/\thost.invalid\t443\r\n3Unavailable\t\t(NULL)\t0\r\n.\r\n".to_vec());
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["Validated menu records"], ["5"]);
    assert_eq!(rows[0].details["Resource advertisements"], ["3"]);
    assert_eq!(rows[0].details["Informational records"], ["1"]);
    assert_eq!(rows[0].details["Error records"], ["1"]);
    assert_eq!(
        rows[0].details["Server error advertisements"],
        ["Unavailable"]
    );
    assert!(
        rows[0].details["Menu entries"][0]
            .contains("selector=/etc/passwd; host=127.0.0.2; port=7000")
    );
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("Gopher")
    );
    assert!(
        !serde_json::to_string(&rows)
            .unwrap()
            .contains("INFORMATION_DISCARDED")
    );
}

#[test]
fn malformed_or_unterminated_menu_never_retains_a_partial_success() {
    for reply in [
        b"0File\t/path\thost\t70\r\n".as_slice(),
        b"0File\t/path\thost\t70\n.\r\n",
        b"0File\t/path\thost\t70\r\nmalformed\r\n.\r\n",
        b"0File\t/path\thost\t65536\r\n.\r\n",
        b"0File\t/path\thost\t0\r\n.\r\n",
        b"0File\t/path\t\t70\r\n.\r\n",
        b"0File\t/path\thost\t+70\r\n.\r\n",
        b"0File\t/path\thost\t70\0\r\n.\r\n",
        b"0File\t/path\thost\t70\textra\x01\r\n.\r\n",
        b"\xffFile\t/path\thost\t70\r\n.\r\n",
        b"HTTP/1.1 200 OK\r\n\r\n",
    ] {
        let rows = fixture(reply.to_vec());
        assert_eq!(rows[0].status, "not_assessed");
        assert!(rows[0].details.is_empty());
        assert_eq!(crate::native_inventory::confirmed_protocol(&rows), None);
    }
}

#[test]
fn empty_menu_and_error_only_menu_do_not_imply_public_file_access() {
    let rows = fixture(b".\r\n".to_vec());
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["Resource advertisements"], ["0"]);
    assert_eq!(crate::native_inventory::confirmed_protocol(&rows), None);
    let rows = fixture(b"3Denied\t\t\t0\r\n.\r\n".to_vec());
    assert_eq!(rows[0].details["Error records"], ["1"]);
    assert!(rows[0].details["Menu entries"].is_empty());
}

#[test]
fn display_limit_requires_the_rest_of_the_menu_to_be_valid_and_terminated() {
    let mut reply = "0File\t/file\thost.invalid\t70\r\n".repeat(40);
    reply.push_str(".\r\n");
    let rows = fixture(reply.into_bytes());
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["Resource advertisements"], ["40"]);
    assert_eq!(rows[0].details["Menu entries"].len(), 32);
    assert!(rows[0].details.contains_key("Display limit"));
    for reply in [
        "0File\t/file\thost.invalid\t70\r\n".repeat(129) + ".\r\n",
        "0File\t/file\thost.invalid\t70\r\n".repeat(40) + "invalid\r\n.\r\n",
        format!("0{}\t/file\thost\t70\r\n.\r\n", "x".repeat(129)),
        format!("0File\t/file\thost\t70\t{}\r\n.\r\n", "x".repeat(1024)),
        format!(
            "{}.\r\n",
            format!(
                "0{}\t{}\t{}\t70\r\n",
                "x".repeat(128),
                "y".repeat(192),
                "z".repeat(128)
            )
            .repeat(40)
        ),
    ] {
        let rows = fixture(reply.into_bytes());
        assert_eq!(rows[0].status, "not_assessed");
        assert!(rows[0].details.is_empty());
    }
}

#[test]
fn gopher_cancellation_does_not_open_a_connection() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = Endpoint {
        address: listener.local_addr().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    };
    assert!(matches!(
        run(endpoint, Duration::from_secs(1), &mut || false),
        Err(Error::Cancelled)
    ));
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
