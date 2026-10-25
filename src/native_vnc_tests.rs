// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{Read, Write};
#[test]
fn rfb_banners_are_bounded_and_unsupported_or_malformed_versions_are_unassessed() {
    for minor in [3u16, 5, 7, 8, 889] {
        let bytes = format!("RFB 003.{minor:03}\n");
        assert_eq!(version(bytes.as_bytes()).unwrap(), (3, minor));
        for end in 0..12 {
            assert!(version(&bytes.as_bytes()[..end]).is_err());
        }
    }
    for bytes in [
        b"RFB 004.008\n",
        b"RFB 003.002\n",
        b"RFB 003.x08\n",
        b"RFB 003.008 ",
        b"RFB 003/008\n",
    ] {
        assert!(version(bytes).is_err());
    }
}
fn fixture(version: &'static str, types: Vec<u8>, extension: Option<Vec<u8>>) -> ResultRow {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket.write_all(version.as_bytes()).unwrap();
        let mut selected = [0; 12];
        socket.read_exact(&mut selected).unwrap();
        let expected = if version == "RFB 003.005\n" {
            "RFB 003.003\n"
        } else {
            version
        };
        assert_eq!(&selected, expected.as_bytes());
        socket.write_all(&types).unwrap();
        if let Some(extension) = extension {
            let mut kind = [0];
            socket.read_exact(&mut kind).unwrap();
            assert_eq!(kind, [19]);
            socket.write_all(&[0, 2]).unwrap();
            let mut version = [0; 2];
            socket.read_exact(&mut version).unwrap();
            assert_eq!(version, [0, 2]);
            socket.write_all(&extension).unwrap();
        }
        let mut next = [0; 16];
        assert_eq!(socket.read(&mut next).unwrap(), 0);
    });
    let result = crate::native_inventory::run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        "VNC",
        Duration::from_millis(500),
        || true,
    )
    .remove(0);
    assert_eq!(
        crate::native_inventory::confirmed_protocol(std::slice::from_ref(&result)),
        if result.status == "observed" {
            Some("VNC")
        } else {
            None
        }
    );
    server.join().unwrap();
    result
}
#[test]
fn classic_and_modern_security_lists_do_not_select_none_or_send_client_init() {
    for (banner, types) in [
        ("RFB 003.003\n", vec![0, 0, 0, 1]),
        ("RFB 003.005\n", vec![0, 0, 0, 2]),
        ("RFB 003.007\n", vec![2, 1, 2]),
        ("RFB 003.008\n", vec![3, 1, 2, 30]),
    ] {
        let result = fixture(banner, types, None);
        assert_eq!(result.status, "observed");
        assert!(result.details.contains_key("Security type advertisements"));
        assert!(crate::protocol_checks::validate(&[result]));
    }
}
#[test]
fn vencrypt_lists_subtypes_but_never_selects_authentication_or_starts_inner_tls() {
    let mut extension = vec![0, 4];
    for kind in [256u32, 257, 261, 264] {
        extension.extend(kind.to_be_bytes());
    }
    let result = fixture("RFB 003.008\n", vec![2, 1, 19], Some(extension));
    assert_eq!(result.status, "observed");
    assert!(
        result.details["VeNCrypt 0.2 subtype advertisements"]
            .iter()
            .any(|value| value == "264: X509SASL (not selected)")
    );
    assert!(crate::protocol_checks::validate(&[result]));
    for extension in [
        vec![1],
        vec![0, 0],
        vec![0, 2, 0, 0, 1, 1, 0, 0, 1, 1],
        vec![0, 1, 0, 0, 0, 19],
    ] {
        let result = fixture("RFB 003.008\n", vec![1, 19], Some(extension));
        assert_eq!(result.status, "observed");
        assert!(result.details.contains_key("VeNCrypt assessment"));
        assert!(
            !result
                .details
                .contains_key("VeNCrypt 0.2 subtype advertisements")
        );
    }
}
#[test]
fn denied_and_inconsistent_base_lists_are_not_positive_authentication_results() {
    for types in [vec![2, 1, 1], vec![1, 0], {
        let mut bytes = vec![0];
        bytes.extend(14u32.to_be_bytes());
        bytes.extend(b"private reason");
        bytes
    }] {
        let result = fixture("RFB 003.008\n", types, None);
        assert_eq!(result.status, "not_assessed");
        assert!(
            !serde_json::to_string(&result)
                .unwrap()
                .contains("private reason")
        );
    }
}
#[test]
fn vnc_cancellation_never_connects() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let row = run(
        Endpoint {
            address: listener.local_addr().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_millis(20),
        &mut || false,
    );
    assert_eq!(row.status, "not_assessed");
    assert!(listener.accept().is_err());
}

#[test]
fn unsupported_vencrypt_version_preserves_base_metadata_and_sends_no_continuation() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket.write_all(b"RFB 003.008\n").unwrap();
        let mut version = [0; 12];
        socket.read_exact(&mut version).unwrap();
        socket.write_all(&[1, 19]).unwrap();
        let mut selected = [0];
        socket.read_exact(&mut selected).unwrap();
        assert_eq!(selected, [19]);
        socket.write_all(&[0, 1]).unwrap();
        assert_eq!(socket.read(&mut [0; 8]).unwrap(), 0);
    });
    let row = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_millis(500),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(row.status, "observed");
    assert!(row.details.contains_key("VeNCrypt assessment"));
    assert!(
        !row.details
            .contains_key("VeNCrypt 0.2 subtype advertisements")
    );
    assert!(crate::protocol_checks::validate(&[row]));
}
