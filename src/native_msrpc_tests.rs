// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{Read, Write};
fn align(bytes: &mut Vec<u8>) {
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }
}
fn floor(out: &mut Vec<u8>, lhs: &[u8], rhs: &[u8]) {
    out.extend((lhs.len() as u16).to_le_bytes());
    out.extend(lhs);
    out.extend((rhs.len() as u16).to_le_bytes());
    out.extend(rhs);
}
fn example_tower_at(port: u16, address: [u8; 4]) -> Vec<u8> {
    let mut bytes = 5u16.to_le_bytes().to_vec();
    let mut interface = vec![13];
    interface.extend([
        8, 0x83, 0xaf, 0xe1, 0x1f, 0x5d, 0xc9, 0x11, 0x91, 0xa4, 8, 0, 0x2b, 0x14, 0xa0, 0xfa,
    ]);
    interface.extend([3, 0]);
    floor(&mut bytes, &interface, &[0, 0]);
    let mut transfer = vec![13];
    transfer.extend([
        4, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 8, 0, 0x2b, 0x10, 0x48, 0x60,
    ]);
    transfer.extend([2, 0]);
    floor(&mut bytes, &transfer, &[0, 0]);
    floor(&mut bytes, &[11], &[0, 0]);
    floor(&mut bytes, &[7], &port.to_be_bytes());
    floor(&mut bytes, &[9], &address);
    bytes
}
fn example_page(handle: [u8; 20], port: Option<u16>, status: u32) -> Vec<u8> {
    example_page_at(handle, port, status, [192, 0, 2, 99])
}
fn example_page_at(handle: [u8; 20], port: Option<u16>, status: u32, address: [u8; 4]) -> Vec<u8> {
    let mut bytes = handle.to_vec();
    bytes.extend(u32::from(port.is_some()).to_le_bytes());
    for value in [1, 0, u32::from(port.is_some())] {
        bytes.extend(value.to_le_bytes());
    }
    if let Some(port) = port {
        bytes.extend([0x5a; 16]);
        bytes.extend(0x1234u32.to_le_bytes());
        bytes.extend(0u32.to_le_bytes());
        let label = b"private-label\0";
        bytes.extend((label.len() as u32).to_le_bytes());
        bytes.extend(label);
        align(&mut bytes);
        let tower = example_tower_at(port, address);
        for _ in 0..2 {
            bytes.extend((tower.len() as u32).to_le_bytes());
        }
        bytes.extend(tower);
        align(&mut bytes);
    }
    bytes.extend(status.to_le_bytes());
    bytes
}
fn wire(kind: u8, flags: u8, call: u32, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![5, 0, kind, flags, 16, 0, 0, 0];
    bytes.extend(((body.len() + 16) as u16).to_le_bytes());
    bytes.extend([0, 0]);
    bytes.extend(call.to_le_bytes());
    bytes.extend(body);
    bytes
}
fn acknowledgment() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(4096u16.to_le_bytes());
    body.extend(4096u16.to_le_bytes());
    body.extend(123u32.to_le_bytes());
    body.extend(4u16.to_le_bytes());
    body.extend(b"135\0");
    align(&mut body);
    body.extend([1, 0, 0, 0, 0, 0, 0, 0]);
    body.extend([
        4, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 8, 0, 0x2b, 0x10, 0x48, 0x60,
    ]);
    body.extend(2u32.to_le_bytes());
    body
}
fn reply(call: u32, stub: &[u8], flags: u8) -> Vec<u8> {
    let mut body = (stub.len() as u32).to_le_bytes().to_vec();
    body.extend([0; 4]);
    body.extend(stub);
    wire(2, flags, call, &body)
}
fn read_request(socket: &mut std::net::TcpStream, kind: u8) -> (u32, Vec<u8>) {
    let mut head = [0; 16];
    socket.read_exact(&mut head).unwrap();
    assert_eq!(&head[..8], &[5, 0, kind, 3, 16, 0, 0, 0]);
    assert_eq!(&head[10..12], &[0, 0]);
    let size = usize::from(u16::from_le_bytes([head[8], head[9]]));
    assert!((16..=4096).contains(&size));
    let mut body = vec![0; size - 16];
    socket.read_exact(&mut body).unwrap();
    (u32::from_le_bytes(head[12..].try_into().unwrap()), body)
}
fn bound_peer(listener: std::net::TcpListener) -> (std::net::TcpStream, u32) {
    let (mut socket, _) = listener.accept().unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let (call, body) = read_request(&mut socket, 11);
    assert_eq!(body.len(), 56);
    assert_eq!(&body[..4], &[0, 16, 0, 16]);
    assert_eq!(&body[4..8], &[0; 4]);
    assert_eq!(&body[8..16], &[1, 0, 0, 0, 0, 0, 1, 0]);
    assert_eq!(
        &body[16..32],
        &[
            8, 0x83, 0xaf, 0xe1, 0x1f, 0x5d, 0xc9, 0x11, 0x91, 0xa4, 8, 0, 0x2b, 0x14, 0xa0, 0xfa
        ]
    );
    assert_eq!(&body[32..36], &[3, 0, 0, 0]);
    socket
        .write_all(&wire(12, 3, call, &acknowledgment()))
        .unwrap();
    (socket, call)
}
fn endpoint(address: std::net::SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}

#[test]
fn endpoint_page_validates_ndr_counts_tower_lengths_annotations_and_discarded_identity_fields() {
    let mut handle = [7; 20];
    handle[..4].fill(0);
    let bytes = example_page(handle, Some(49152), 0);
    let parsed = page(&bytes).unwrap();
    assert_eq!(parsed.handle, handle);
    let value = parsed.entry.unwrap();
    assert!(value.contains("e1af8308-5d1f-11c9-91a4-08002b14a0fa v3.0"));
    assert!(value.contains("TCP port 49152"));
    assert!(!value.contains("private-label"));
    assert!(!value.contains("192.0.2.99"));
    assert!(!value.contains("5a5a5a5a"));
    for cut in 0..bytes.len() {
        assert!(page(&bytes[..cut]).is_err(), "cut {cut}");
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(page(&trailing).is_err());
    for at in [20, 24, 28, 32] {
        let mut invalid = bytes.clone();
        invalid[at..at + 4].copy_from_slice(&2u32.to_le_bytes());
        assert!(page(&invalid).is_err());
    }
    let mut invalid = bytes.clone();
    invalid[52..56].fill(0);
    assert!(page(&invalid).is_err());
    let mut invalid = bytes.clone();
    invalid[60..64].copy_from_slice(&65u32.to_le_bytes());
    assert!(page(&invalid).is_err());
    assert!(
        page(&example_page([0; 20], None, NO_MORE_ENTRIES))
            .unwrap()
            .entry
            .is_none()
    );
    assert!(page(&example_page(handle, None, NO_MORE_ENTRIES)).is_err());
    assert!(page(&example_page([0; 20], None, 0)).is_err());
}
#[test]
fn bind_acceptance_requires_single_exact_ndr32_context_and_complete_secondary_address() {
    let body = acknowledgment();
    assert!(
        bind_accepted(&Fragment {
            kind: 12,
            flags: 3,
            body: body.clone()
        })
        .is_ok()
    );
    for cut in 0..body.len() {
        assert!(
            bind_accepted(&Fragment {
                kind: 12,
                flags: 3,
                body: body[..cut].to_vec()
            })
            .is_err()
        );
    }
    for (at, value) in [(16, 2), (20, 1), (24, 1), (40, 1)] {
        let mut invalid = body.clone();
        invalid[at] = value;
        assert!(
            bind_accepted(&Fragment {
                kind: 12,
                flags: 3,
                body: invalid
            })
            .is_err()
        );
    }
    assert!(
        bind_accepted(&Fragment {
            kind: 13,
            flags: 3,
            body
        })
        .is_err()
    );
}
#[test]
fn private_wire_lookup_observes_four_one_entry_pages_reassembles_fragments_then_frees_its_cursor() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, mut previous) = bound_peer(listener);
        let mut handle = [9; 20];
        handle[..4].fill(0);
        for index in 0..4 {
            let (call, body) = read_request(&mut socket, 0);
            assert_eq!(call, previous.wrapping_add(1));
            previous = call;
            assert_eq!(&body[..8], &[40, 0, 0, 0, 0, 0, 2, 0]);
            assert_eq!(
                &body[8..24],
                &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]
            );
            assert_eq!(&body[24..44], if index == 0 { &[0; 20] } else { &handle });
            assert_eq!(&body[44..], &[1, 0, 0, 0]);
            let stub = example_page(handle, Some(49152 + index), 0);
            if index == 1 {
                let split = 37;
                socket.write_all(&reply(call, &stub[..split], 1)).unwrap();
                socket.write_all(&reply(call, &stub[split..], 2)).unwrap();
            } else {
                socket.write_all(&reply(call, &stub, 3)).unwrap();
            }
        }
        let (call, body) = read_request(&mut socket, 0);
        assert_eq!(call, previous.wrapping_add(1));
        assert_eq!(&body[..8], &[20, 0, 0, 0, 0, 0, 4, 0]);
        assert_eq!(&body[8..], &handle);
        socket.write_all(&reply(call, &[0; 24], 3)).unwrap();
        assert_eq!(socket.read(&mut [0; 64]).unwrap(), 0);
    });
    let row = run(endpoint(address), Duration::from_secs(1), &mut || true);
    server.join().unwrap();
    assert_eq!(row.status, "observed");
    assert_eq!(row.details["Endpoint advertisements"].len(), 4);
    assert!(row.details["Enumeration scope"][0].contains("4 complete pages"));
    assert!(row.details["Cursor cleanup"][0].contains("Explicit handle free completed"));
    assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
    let saved = serde_json::to_string(&row).unwrap();
    assert!(!saved.contains("private-label"));
    assert!(!saved.contains("192.0.2.99"));
}
#[test]
fn inventory_dispatch_registers_a_validated_msrpc_endpoint_advertisement() {
    // Advertised endpoints point at live loopback listeners so a regression that
    // follows returned towers is observable instead of silently connecting away.
    let returned_endpoints = (0..4)
        .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
        .collect::<Vec<_>>();
    let advertised_ports = returned_endpoints
        .iter()
        .map(|listener| listener.local_addr().unwrap().port())
        .collect::<Vec<_>>();
    let trapped_ports = advertised_ports.clone();
    let rows = crate::native_transport_fixture::run("MSRPC", move |mut socket| {
        let (call, body) = read_request(&mut socket, 11);
        assert_eq!(body.len(), 56);
        assert_eq!(&body[..4], &[0, 16, 0, 16]);
        socket
            .write_all(&wire(12, 3, call, &acknowledgment()))
            .unwrap();
        let mut previous = call;
        let mut handle = [9; 20];
        handle[..4].fill(0);
        for (index, port) in trapped_ports.iter().enumerate() {
            let (call, body) = read_request(&mut socket, 0);
            assert_eq!(call, previous.wrapping_add(1));
            previous = call;
            // One-entry requests: stub length 40, operation 2 and a single count/maximum.
            assert_eq!(&body[..8], &[40, 0, 0, 0, 0, 0, 2, 0]);
            assert_eq!(&body[24..44], if index == 0 { &[0; 20] } else { &handle });
            let stub = example_page_at(handle, Some(*port), 0, [127, 0, 0, 1]);
            socket.write_all(&reply(call, &stub, 3)).unwrap();
        }
        let (call, body) = read_request(&mut socket, 0);
        assert_eq!(call, previous.wrapping_add(1));
        assert_eq!(&body[..8], &[20, 0, 0, 0, 0, 0, 4, 0]);
        assert_eq!(&body[8..], &handle);
        socket.write_all(&reply(call, &[0; 24], 3)).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_millis(200);
        for listener in &returned_endpoints {
            listener.set_nonblocking(true).unwrap();
            loop {
                match listener.accept() {
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        if std::time::Instant::now() >= deadline {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    other => panic!("returned endpoint was connected to: {other:?}"),
                }
            }
        }
        socket.shutdown(std::net::Shutdown::Write).unwrap();
    });
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, "native-msrpc-endpoint-map");
    assert_eq!(rows[0].status, "observed");
    assert!(crate::protocol_checks::validate(&rows));
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("MSRPC")
    );
    let advertisements = &rows[0].details["Endpoint advertisements"];
    assert_eq!(advertisements.len(), 4);
    for (advertisement, port) in advertisements.iter().zip(&advertised_ports) {
        assert!(advertisement.contains("e1af8308-5d1f-11c9-91a4-08002b14a0fa v3.0"));
        assert!(advertisement.contains(&format!("TCP port {port}")));
        assert!(advertisement.contains("advertisement only"));
    }
    assert!(
        rows[0].details["Enumeration scope"][0]
            .contains("4 complete pages; one entry requested per page")
    );
    assert!(rows[0].details["Cursor cleanup"][0].contains("Explicit handle free completed"));
    let saved = serde_json::to_string(&rows).unwrap();
    assert!(!saved.contains("private-label"));
    assert!(!saved.contains("127.0.0.1"));
}
#[test]
fn malformed_later_page_keeps_prior_advertisement_and_still_releases_returned_cursor() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = bound_peer(listener);
        let mut handle = [11; 20];
        handle[..4].fill(0);
        let (call, _) = read_request(&mut socket, 0);
        socket
            .write_all(&reply(call, &example_page(handle, Some(12345), 0), 3))
            .unwrap();
        let (call, _) = read_request(&mut socket, 0);
        let mut invalid = example_page(handle, Some(12346), 0);
        invalid[52..56].fill(0);
        socket.write_all(&reply(call, &invalid, 3)).unwrap();
        let (call, body) = read_request(&mut socket, 0);
        assert_eq!(&body[6..8], &[4, 0]);
        assert_eq!(&body[8..], &handle);
        socket.write_all(&reply(call, &[0; 24], 3)).unwrap();
        assert_eq!(socket.read(&mut [0; 1]).unwrap(), 0);
    });
    let row = run(endpoint(address), Duration::from_secs(1), &mut || true);
    server.join().unwrap();
    assert_eq!(row.status, "observed");
    assert_eq!(row.details["Endpoint advertisements"].len(), 1);
    assert!(row.details.contains_key("Remaining enumeration"));
    assert!(row.details["Cursor cleanup"][0].contains("completed"));
}
#[test]
fn correlated_empty_map_or_denial_is_not_a_globally_secure_or_absent_service_claim() {
    for status in [NO_MORE_ENTRIES, 5] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = bound_peer(listener);
            let (call, _) = read_request(&mut socket, 0);
            socket
                .write_all(&reply(call, &example_page([0; 20], None, status), 3))
                .unwrap();
            assert_eq!(socket.read(&mut [0; 1]).unwrap(), 0);
        });
        let row = run(endpoint(address), Duration::from_secs(1), &mut || true);
        server.join().unwrap();
        assert_eq!(
            row.status,
            if status == NO_MORE_ENTRIES {
                "observed"
            } else {
                "not_assessed"
            }
        );
        assert!(row.details["Endpoint advertisements"].is_empty());
    }
}
#[test]
fn cancellation_and_non_unicast_or_unsupported_tls_never_start_transport() {
    let row = run(
        endpoint("127.0.0.1:9".parse().unwrap()),
        Duration::from_secs(1),
        &mut || false,
    );
    assert_eq!(row.status, "not_assessed");
    for address in ["0.0.0.0:135", "224.0.0.1:135", "[ff02::1]:135"] {
        let row = run(
            endpoint(address.parse().unwrap()),
            Duration::from_secs(1),
            &mut || panic!("unsupported peer must not enter transport"),
        );
        assert_eq!(row.status, "not_assessed");
    }
    let row = run(
        Endpoint {
            tls: true,
            ..endpoint("127.0.0.1:135".parse().unwrap())
        },
        Duration::from_secs(1),
        &mut || panic!("unsupported TLS profile must not enter transport"),
    );
    assert_eq!(row.status, "not_assessed");
}
