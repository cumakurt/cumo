// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{Read, Write};
#[test]
fn complete_ident_replies_require_correlated_ports_and_preserve_identifier_whitespace() {
    let good = b"113, 41000 : USERID : UNIX, US-ASCII:reader\r\n";
    assert!(
        matches!(parse(good,(113,41000)).unwrap(),Reply::Owner{identifier:Some(id),..}if id=="reader")
    );
    assert!(matches!(
        parse(b"113,41000:USERID:UNIX: reader\r\n", (113, 41000)).unwrap(),
        Reply::Owner {
            identifier: None,
            bytes: 7,
            ..
        }
    ));
    assert_eq!(
        parse(b"113,41000:ERROR:HIDDEN-USER\r\n", (113, 41000)).unwrap(),
        Reply::Error("HIDDEN-USER".into())
    );
    for cut in 0..good.len() {
        assert!(parse(&good[..cut], (113, 41000)).is_err());
    }
    assert!(parse(good, (113, 41001)).is_err());
    for bad in [
        b"113,41000:ERROR:made-up\r\n".as_slice(),
        b"113,41000:USERID:UNIX:\r\n".as_slice(),
        b"113,41000:USERID:UNIX,ASCII,UTF8:reader\r\n".as_slice(),
        b"113,41000:USERID:UNIX:bad\0name\r\n".as_slice(),
    ] {
        assert!(parse(bad, (113, 41000)).is_err());
    }
}
#[test]
fn live_dispatch_queries_only_the_owned_control_pair_then_invalid_pair_and_discards_synthetic_identity()
 {
    for synthetic in [false, true] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for index in 0..2 {
                let (mut socket, peer) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut bytes = Vec::new();
                while !bytes.ends_with(b"\r\n") {
                    let mut byte = [0];
                    socket.read_exact(&mut byte).unwrap();
                    bytes.push(byte[0]);
                    assert!(bytes.len() < 64);
                }
                let expected = if index == 0 {
                    format!("{}, {}\r\n", address.port(), peer.port())
                } else {
                    "0, 0\r\n".into()
                };
                assert_eq!(bytes, expected.as_bytes());
                let ports = if index == 0 {
                    format!("{},{}", address.port(), peer.port())
                } else {
                    "0,0".into()
                };
                let suffix = if index == 0 {
                    "USERID:UNIX:reader"
                } else if synthetic {
                    "USERID:OTHER:PRIVATE_SYNTHETIC_ID"
                } else {
                    "ERROR:INVALID-PORT"
                };
                write!(socket, "{ports}:{suffix}\r\n").unwrap();
                crate::native_transport_fixture::finish(socket);
            }
        });
        let rows = crate::native_inventory::run(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            "IDENT",
            Duration::from_secs(1),
            || true,
        );
        server.join().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].status, "observed");
        assert_eq!(
            rows[1].status,
            if synthetic {
                "risk_indicator"
            } else {
                "observed"
            }
        );
        assert!(crate::protocol_checks::validate(&rows));
        assert!(
            !serde_json::to_string(&rows)
                .unwrap()
                .contains("PRIVATE_SYNTHETIC_ID")
        );
    }
}
#[test]
fn unsupported_or_cancelled_owned_query_never_enables_invalid_pair_followup() {
    let rows = run(
        Endpoint {
            address: "127.0.0.1:1".parse().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || false,
    );
    assert!(rows.iter().all(|r| r.status == "not_assessed"));
    assert!(crate::protocol_checks::validate(&rows));
}
