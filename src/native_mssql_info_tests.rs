// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
};
fn reply(socket: &mut TcpStream, body: &[u8], fragmented: bool) {
    if fragmented {
        let first = body.len() / 2;
        let mut packet = vec![4, 0];
        packet.extend(((first + 8) as u16).to_be_bytes());
        packet.extend([0, 4, 1, 0]);
        packet.extend(&body[..first]);
        socket.write_all(&packet).unwrap();
        let mut packet = vec![4, 1];
        packet.extend(((body.len() - first + 8) as u16).to_be_bytes());
        packet.extend([0, 4, 2, 0]);
        packet.extend(&body[first..]);
        socket.write_all(&packet).unwrap();
    } else {
        let mut packet = vec![4, 1];
        packet.extend(((body.len() + 8) as u16).to_be_bytes());
        packet.extend([0, 4, 1, 0]);
        packet.extend(body);
        socket.write_all(&packet).unwrap();
    }
}
fn fixture(body: Vec<u8>, fragmented: bool) -> ResultRow {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut request = [0; 26];
        socket.read_exact(&mut request).unwrap();
        assert_eq!(
            request,
            [
                0x12, 1, 0, 26, 0, 0, 1, 0, 0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 255, 1, 0, 0, 0, 0, 0,
                2
            ]
        );
        reply(&mut socket, &body, fragmented);
        crate::native_transport_fixture::finish(socket);
    });
    let row = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(2),
        &mut || true,
    );
    server.join().unwrap();
    row
}
#[test]
fn prelogin_inventory_retains_revision_release_and_required_tls_without_login() {
    for encryption in [0, 1, 2, 3] {
        let row = fixture(
            vec![
                0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 255, 13, 0, 0x18, 0x9c, 0, 2, encryption,
            ],
            true,
        );
        assert_eq!(row.status, "observed");
        assert_eq!(row.id, "native-mssql-instance-inventory");
        assert_eq!(row.details["Version advertisement"], ["13.0.6300.2"]);
        assert!(
            row.details["Release mapping"][0].contains("SQL Server 2016")
                && row.details["Release mapping"][0].contains("SP3 base build")
        );
        assert!(
            row.details["Pre-login encryption response"][0].starts_with(&format!("{encryption};"))
        );
        assert!(crate::protocol_checks::validate(&[row]));
    }
}
#[test]
fn prelogin_inventory_does_not_guess_unknown_update_levels() {
    let row = fixture(
        vec![
            0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 255, 16, 0, 0x10, 0, 0, 99, 3,
        ],
        false,
    );
    assert_eq!(row.details["Version advertisement"], ["16.0.4096.99"]);
    assert!(row.details["Release mapping"][0].contains("SQL Server 2022"));
    assert!(row.details["Release mapping"][0].contains("level not established"));
}
#[test]
fn malformed_prelogin_offsets_duplicates_missing_version_and_encryption_are_unassessed() {
    for body in [
        vec![
            0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 255, 13, 0, 0x18, 0x9c, 0, 2, 4,
        ],
        vec![
            0, 0, 11, 0, 6, 1, 0, 15, 0, 1, 255, 13, 0, 0x18, 0x9c, 0, 2, 3,
        ],
        vec![
            0, 0, 11, 0, 6, 0, 0, 17, 0, 1, 255, 13, 0, 0x18, 0x9c, 0, 2, 3,
        ],
        vec![1, 0, 6, 0, 1, 255, 3],
        vec![0, 0, 6, 0, 6, 255, 13, 0, 0x18, 0x9c, 0, 2],
    ] {
        let row = fixture(body, false);
        assert_eq!(row.status, "not_assessed");
        assert!(!row.details.contains_key("Version advertisement"));
    }
}
#[test]
fn cancelled_and_multicast_sql_inventory_never_connect() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    };
    assert_eq!(
        run(endpoint, Duration::from_secs(1), &mut || false).status,
        "not_assessed"
    );
    assert_eq!(
        run(
            Endpoint {
                address: "224.0.0.1:1433".parse().unwrap(),
                ..endpoint
            },
            Duration::from_secs(1),
            &mut || true
        )
        .status,
        "not_assessed"
    );
    assert!(listener.accept().is_err());
}
