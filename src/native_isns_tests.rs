// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_transport_fixture::{bytes, finish, run};
use std::{io::Write, net::TcpStream};
fn payload(key: u32, entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut value = vec![0; 4];
    attribute(&mut value, key, &[]);
    attribute(&mut value, 0, &[]);
    for (first, second) in entries {
        attribute(&mut value, key, first);
        attribute(&mut value, key + 1, second);
    }
    value
}
fn portal(port: u32) -> (Vec<u8>, Vec<u8>) {
    (
        "::ffff:192.0.2.5"
            .parse::<Ipv6Addr>()
            .unwrap()
            .octets()
            .to_vec(),
        port.to_be_bytes().to_vec(),
    )
}
fn node(name: &str, roles: u32) -> (Vec<u8>, Vec<u8>) {
    (
        format!("{name}\0").into_bytes(),
        roles.to_be_bytes().to_vec(),
    )
}
fn reply(socket: &mut TcpStream, id: u16, sequence: u16, flags: u16, payload: &[u8]) {
    let mut header = Vec::new();
    for word in [1, 0x8002, payload.len() as u16, flags, id, sequence] {
        header.extend(word.to_be_bytes());
    }
    socket.write_all(&header).unwrap();
    socket.write_all(payload).unwrap();
}
fn query(socket: &mut TcpStream, key: u32) -> (u16, String) {
    let header = bytes(socket, 12);
    assert_eq!(&header[..4], &[0, 1, 0, 2]);
    assert_eq!(&header[6..8], &[0x8c, 0]);
    assert_eq!(&header[10..12], &[0, 0]);
    let body = bytes(
        socket,
        u16::from_be_bytes(header[4..6].try_into().unwrap()) as usize,
    );
    let values = attributes(&body).unwrap();
    assert_eq!(values.len(), 5);
    assert_eq!(values[0].0, 32);
    let source = text(values[0].1, 223).unwrap().to_owned();
    assert!(source.starts_with("iqn.2026-10.invalid.cumo:discovery-"));
    assert!(crate::native_iscsi::valid_name(&source));
    assert_eq!(
        &values[1..],
        &[
            (key, &[][..]),
            (0, &[][..]),
            (key, &[][..]),
            (key + 1, &[][..])
        ]
    );
    (
        u16::from_be_bytes(header[8..10].try_into().unwrap()),
        source,
    )
}
#[test]
fn typed_records_keep_port_roles_and_independent_lists_without_guessing_relationships() {
    let portals = payload(16, &[portal(3260), portal(0x10000 | 3260), portal(0)]);
    let values = records(&portals[4..], 16).unwrap();
    assert_eq!(values.len(), 3);
    assert!(values[0].contains("192.0.2.5; port 3260/tcp"));
    assert!(values[1].contains("3260/udp"));
    assert!(values[2].contains("implicit canonical"));
    let nodes = payload(
        32,
        &[
            node("iqn.2020-01.invalid.cumo:disk0", 7),
            node("eui.0011223344556677", 1),
        ],
    );
    let values = records(&nodes[4..], 32).unwrap();
    assert!(values[0].ends_with("target, initiator, control"));
    assert_eq!(records(&payload(32, &[])[4..], 32).unwrap().len(), 0);
    for key in [16, 32] {
        let entry = if key == 16 {
            portal(3260)
        } else {
            node("naa.0011223344556677", 3)
        };
        let valid = payload(
            key,
            &[
                entry.clone(),
                if key == 16 {
                    portal(3261)
                } else {
                    node("naa.0011223344556678", 1)
                },
            ],
        );
        let mut first = Vec::new();
        attribute(&mut first, key, &entry.0);
        attribute(&mut first, key + 1, &entry.1);
        for end in 5..valid.len() {
            if end != 20 && end != 20 + first.len() {
                assert!(records(&valid[4..end], key).is_err(), "truncation {end}");
            }
        }
        assert!(records(&payload(key, &[entry.clone(), entry])[4..], key).is_err());
    }
    for bad in [
        portal(0x20000 | 3260),
        portal(0x10000),
        (vec![0; 4], vec![0; 4]),
    ] {
        assert!(records(&payload(16, &[bad])[4..], 16).is_err());
    }
    for bad in [
        node("iqn.BAD", 1),
        node("eui.0011223344556677", 8),
        node("eui.0011223344556677", 0),
    ] {
        assert!(records(&payload(32, &[bad])[4..], 32).is_err());
    }
    let mut wrong_padding = payload(32, &[node("eui.0011223344556677", 1)]);
    // The padded string must not hide a second identity or other data after its first NUL.
    let start = 4 + 16 + 8;
    wrong_padding[start + 21] = b'X';
    assert!(records(&wrong_padding[4..], 32).is_err());
    let large = (0..65)
        .map(|i| node(&format!("iqn.2020-01.invalid.cumo:disk{i}"), 1))
        .collect::<Vec<_>>();
    assert!(matches!(
        records(&payload(32, &large)[4..], 32),
        Err(Error::ByteLimit)
    ));
}
#[test]
fn same_socket_queries_reassemble_split_tlvs_and_preserve_results_when_later_query_fails() {
    for mode in 0..6 {
        let rows = run("iSNS", move |mut socket| {
            let (id, source) = query(&mut socket, 16);
            let first = if mode == 4 {
                payload(16, &[])
            } else {
                payload(16, &[portal(3260), portal(0x10000 | 3260)])
            };
            if mode == 1 {
                // No control-node identity or automatic registration is used after Source Unknown.
                let mut denied = 6u32.to_be_bytes().to_vec();
                attribute(&mut denied, 34, b"PRIVATE\0");
                reply(&mut socket, id, 0, 0x4c00, &denied);
                finish(socket);
                return;
            }
            // Split inside the first portal TLV value, on the required four-byte PDU boundary.
            if mode == 4 {
                reply(&mut socket, id, 0, 0x4c00, &first);
            } else {
                reply(&mut socket, id, 0, 0x4400, &first[..24]);
                reply(&mut socket, id, 1, 0x4800, &first[24..]);
            }
            let (next, same_source) = query(&mut socket, 32);
            assert_eq!(next, id.wrapping_add(1));
            assert_eq!(same_source, source);
            let nodes = if mode == 5 {
                payload(
                    32,
                    &(0..64)
                        .map(|i| node(&format!("iqn.2020-01.invalid.cumo:disk{i}"), 1))
                        .collect::<Vec<_>>(),
                )
            } else {
                payload(32, &[node("iqn.2020-01.invalid.cumo:disk0", 3)])
            };
            if mode == 2 {
                reply(&mut socket, next.wrapping_add(1), 0, 0x4c00, &nodes);
            } else if mode == 3 {
                reply(&mut socket, next, 0, 0x4c00, &8u32.to_be_bytes());
            } else {
                reply(&mut socket, next, 0, 0x4c00, &nodes);
            }
            finish(socket);
        });
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.id, "native-isns-info");
        assert_eq!(
            row.status,
            if mode == 1 {
                "not_assessed"
            } else {
                "observed"
            }
        );
        let json = serde_json::to_string(row).unwrap();
        assert!(!json.contains("PRIVATE"));
        assert!(!json.contains("iqn.2026-10.invalid.cumo:discovery-"));
        if mode == 1 {
            assert!(!row.details.contains_key("Validated Portal count"));
        } else {
            assert_eq!(
                row.details["Validated Portal count"],
                [if mode == 4 { "0" } else { "2" }]
            );
        }
        assert_eq!(
            row.details.contains_key("Validated Node count"),
            mode == 0 || mode == 4 || mode == 5
        );
        if mode == 5 {
            assert_eq!(row.details["Validated Node count"], ["64"]);
            assert_eq!(row.details["Displayed Node records"].len(), 16);
        }
        assert!(row.evidence.len() <= 1024);
    }
}
#[test]
fn response_profile_rejects_uncorrelated_headers_before_reading_any_payload() {
    for (word, value) in [
        (0, 2),
        (1, 0x8001),
        (2, 65532),
        (2, 0),
        (2, 3),
        (3, 0xcc00),
        (3, 0x6c00),
        (3, 0x4800),
        (4, 999),
        (5, 1),
    ] {
        let rows = run("ISNS", move |mut socket| {
            let (id, _) = query(&mut socket, 16);
            let mut header = [1u16, 0x8002, 4, 0x4c00, id, 0];
            header[word] = if word == 4 {
                id.wrapping_add(value)
            } else {
                value
            };
            socket
                .write_all(
                    &header
                        .into_iter()
                        .flat_map(u16::to_be_bytes)
                        .collect::<Vec<_>>(),
                )
                .unwrap();
            finish(socket);
        });
        assert_eq!(rows[0].status, "not_assessed");
        assert!(!rows[0].details.contains_key("Validated Portal count"));
    }
}
#[test]
fn fragment_and_reassembly_budgets_stop_without_followup_queries() {
    for oversized in [false, true] {
        let rows = run("iSNS", move |mut socket| {
            let (id, _) = query(&mut socket, 16);
            if oversized {
                reply(&mut socket, id, 0, 0x4400, &vec![0; LIMIT]);
                let mut header = Vec::new();
                for word in [1u16, 0x8002, 4, 0x4800, id, 1] {
                    header.extend(word.to_be_bytes());
                }
                // The declared extra four bytes exceed the budget; no payload must be awaited.
                socket.write_all(&header).unwrap();
            } else {
                for seq in 0..8 {
                    reply(
                        &mut socket,
                        id,
                        seq,
                        if seq == 0 { 0x4400 } else { 0x4000 },
                        &[0; 4],
                    );
                }
            }
            finish(socket);
        });
        assert_eq!(rows[0].status, "not_assessed");
        assert!(!rows[0].details.contains_key("Validated Portal count"));
        assert!(!rows[0].details.contains_key("Validated Node count"));
    }
}
#[test]
fn cancellation_and_non_unicast_endpoints_do_not_connect() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = Endpoint {
        address: listener.local_addr().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    };
    assert!(matches!(
        super::run(endpoint, Duration::from_secs(1), &mut || false),
        Err(Error::Cancelled)
    ));
    assert!(matches!(
        super::run(
            Endpoint {
                address: "239.1.2.3:3205".parse().unwrap(),
                ..endpoint
            },
            Duration::from_secs(1),
            &mut || true
        ),
        Err(Error::InvalidResponse)
    ));
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
