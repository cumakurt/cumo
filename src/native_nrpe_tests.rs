// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_transport_fixture::{bytes, finish, run as fixture};
use std::io::Write;
fn vector(version: Version) -> Vec<u8> {
    let text = match version {
        Version::V2 => include_str!("native_nrpe_v2_packet.hex"),
        Version::V4 => include_str!("native_nrpe_v4_packet.hex"),
    };
    text.trim()
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}
fn check_request(socket: &mut std::net::TcpStream, version: Version) {
    let v2 = matches!(version, Version::V2);
    let request = bytes(socket, if v2 { 1036 } else { 28 });
    assert_eq!(&request[..4], &[0, version.number() as u8, 0, 1]);
    assert_eq!(
        &request[4..8],
        &if v2 { 0xd4673f00u32 } else { 0x4356e60bu32 }.to_be_bytes()
    );
    assert_eq!(&request[8..10], &[0, 0]);
    let at = if v2 { 10 } else { 16 };
    if !v2 {
        assert_eq!(&request[10..16], &[0, 0, 0, 0, 0, 12]);
    }
    assert_eq!(&request[at..at + 12], b"_NRPE_CHECK\0");
    assert!(request[at + 12..].iter().all(|b| *b == 0));
}
#[test]
fn nrpe_independent_crc_vectors_and_explicit_profiles_decode_only_built_in_version() {
    assert_eq!(checksum(b"123456789"), 0xcbf43926);
    for (protocol, version) in [("NRPE-TCP", Version::V4), ("NRPE-V2-TCP", Version::V2)] {
        let rows = fixture(protocol, move |mut socket| {
            check_request(&mut socket, version);
            socket.write_all(&vector(version)).unwrap();
            finish(socket);
        });
        assert_eq!(rows[0].status, "observed");
        assert_eq!(rows[0].details["Daemon version advertisement"], ["4.1.0"]);
        assert_eq!(
            crate::native_inventory::confirmed_transport(&rows),
            Some("tcp")
        );
        assert_eq!(
            crate::native_inventory::confirmed_protocol(&rows),
            Some("NRPE")
        );
    }
}
#[test]
fn nrpe_crc_type_length_termination_and_alignment_are_required_before_metadata() {
    for version in [Version::V2, Version::V4] {
        let valid = vector(version);
        for end in 0..valid.len() {
            assert!(metadata(&valid[..end], version).is_err(), "truncated {end}");
        }
        for at in [0, 2, 4, 8, 10, valid.len() - 1] {
            let mut bytes = valid.clone();
            bytes[at] ^= 1;
            assert!(metadata(&bytes, version).is_err());
        }
        let mut bytes = valid.clone();
        bytes.push(0);
        assert!(metadata(&signed(bytes), version).is_err());
        let mut bytes = valid.clone();
        bytes[2..4].copy_from_slice(&1u16.to_be_bytes());
        assert!(metadata(&signed(bytes), version).is_err());
        if matches!(version, Version::V4) {
            for length in [0u32, 4097, u32::MAX] {
                let mut bytes = valid.clone();
                bytes[12..16].copy_from_slice(&length.to_be_bytes());
                assert!(metadata(&signed(bytes), version).is_err());
            }
            let mut bytes = valid.clone();
            bytes[11] = 1;
            assert!(metadata(&signed(bytes), version).is_err());
            let mut bytes = valid.clone();
            *bytes.last_mut().unwrap() = 1;
            assert!(metadata(&signed(bytes), version).is_err());
        } else {
            let mut bytes = valid.clone();
            bytes[10..1034].fill(b'X');
            assert!(metadata(&signed(bytes), version).is_err());
        }
    }
}
#[test]
fn nrpe_denials_and_non_version_output_are_discarded_without_plugin_or_shell_follow_up() {
    for (code, body) in [
        (0, b"PRIVATE_PLUGIN_OUTPUT".as_slice()),
        (1, b"NRPE v4.1.0"),
        (2, b"PRIVATE_PLUGIN_OUTPUT"),
        (3, b"NRPE: Command _NRPE_CHECK not defined"),
    ] {
        let rows = fixture("NRPE-TCP", move |mut socket| {
            check_request(&mut socket, Version::V4);
            let mut response = vec![0, 4, 0, 2, 0, 0, 0, 0, 0, code, 0, 0];
            response.extend(((body.len() + 1) as u32).to_be_bytes());
            response.extend(body);
            response.push(0);
            socket.write_all(&signed(response)).unwrap();
            finish(socket);
        });
        assert_eq!(rows[0].status, "not_assessed");
        assert_eq!(rows[0].details["Result code"], [code.to_string()]);
        assert!(
            !serde_json::to_string(&rows)
                .unwrap()
                .contains("PRIVATE_PLUGIN_OUTPUT")
        );
        assert_eq!(crate::native_inventory::confirmed_protocol(&rows), None);
    }
}
#[test]
fn nrpe_unsupported_versions_and_oversized_headers_never_downgrade_or_retry() {
    for version in [2, 3, 4] {
        let rows = fixture("NRPE-TCP", move |mut socket| {
            check_request(&mut socket, Version::V4);
            let mut response = vec![0, version, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0];
            response.extend(4097u32.to_be_bytes());
            socket.write_all(&response).unwrap();
            finish(socket);
        });
        assert_eq!(rows[0].status, "not_assessed");
    }
}
#[test]
fn nrpe_cancelled_or_multicast_does_not_connect() {
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let endpoint = Endpoint {
        address: socket.local_addr().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    };
    assert!(matches!(
        run(endpoint, Version::V4, Duration::from_secs(1), &mut || false),
        Err(Error::Cancelled)
    ));
    assert!(matches!(
        run(
            Endpoint {
                address: "224.0.0.1:5666".parse().unwrap(),
                ..endpoint
            },
            Version::V4,
            Duration::from_secs(1),
            &mut || true
        ),
        Err(Error::InvalidResponse)
    ));
    assert!(socket.accept().is_err());
}

#[test]
fn configured_nrpe_checks_send_exact_name_without_arguments_and_decode_crc_framed_result() {
    use std::io::Read;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut header = [0; 16];
        socket.read_exact(&mut header).unwrap();
        assert_eq!(&header[..4], &[0, 4, 0, 1]);
        let length = u32::from_be_bytes(header[12..16].try_into().unwrap()) as usize;
        assert_eq!(length, 11);
        assert_eq!(bytes(&mut socket, length), b"check_load\0");
        // Independently construct the wire response; known CRC32 primitive
        // is also checked against the public 123456789 vector above.
        let output = b"OK - load 0.02\0";
        let mut response = vec![0, 4, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0];
        response.extend((output.len() as u32).to_be_bytes());
        response.extend(output);
        socket.write_all(&signed(response)).unwrap();
        finish(socket);
    });
    let row = configured(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Version::V4,
        &["check_load".into()],
        Duration::from_secs(2),
        &mut || true,
    )
    .unwrap();
    server.join().unwrap();
    assert_eq!(
        row.details["check_load"],
        ["plugin result 0: OK - load 0.02"]
    );
    assert!(crate::protocol_checks::validate(&[row]));
    for name in ["check_load!1", "x;y", "$(id)", "check load", ""] {
        assert!(
            configured(
                Endpoint {
                    address,
                    host: "localhost",
                    interface: "",
                    tls: false
                },
                Version::V4,
                &[name.into()],
                Duration::from_secs(1),
                &mut || true
            )
            .is_err()
        );
    }
}
