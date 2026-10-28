// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    net::UdpSocket,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

// Independent fixture encoder: no production request/response/tower encoder is used.
fn add_floor(bytes: &mut Vec<u8>, left: &[u8], right: &[u8]) {
    bytes.extend((left.len() as u16).to_le_bytes());
    bytes.extend(left);
    bytes.extend((right.len() as u16).to_le_bytes());
    bytes.extend(right);
}
fn fixture_page(pnio: bool, handle: [u8; 20]) -> Vec<u8> {
    let mut body = handle.to_vec();
    for number in [1u32, 1, 0, 1] {
        body.extend(number.to_le_bytes());
    }
    body.extend([0x66; 16]);
    body.extend(7u32.to_le_bytes());
    body.extend(0u32.to_le_bytes());
    let annotation = b"Fixture device 1234 HW1 V2.3.4\0";
    body.extend((annotation.len() as u32).to_le_bytes());
    body.extend(annotation);
    while !body.len().is_multiple_of(4) {
        body.push(0);
    }
    let mut tower = 5u16.to_le_bytes().to_vec();
    let interface: [u8; 19] = if pnio {
        [
            13, 1, 0, 160, 222, 151, 108, 209, 17, 130, 113, 0, 160, 36, 66, 223, 125, 1, 0,
        ]
    } else {
        [
            13, 8, 131, 175, 225, 31, 93, 201, 17, 145, 164, 8, 0, 43, 20, 160, 250, 3, 0,
        ]
    };
    add_floor(&mut tower, &interface, &[0, 0]);
    add_floor(
        &mut tower,
        &[
            13, 4, 93, 136, 138, 235, 28, 201, 17, 159, 232, 8, 0, 43, 16, 72, 96, 2, 0,
        ],
        &[0, 0],
    );
    add_floor(&mut tower, &[10], &[0, 0]);
    // Advertised endpoint is deliberately unrelated to the selected local fixture.
    add_floor(&mut tower, &[8], &[0x88, 0x94]);
    add_floor(&mut tower, &[9], &[203, 0, 113, 99]);
    body.extend((tower.len() as u32).to_le_bytes());
    body.extend((tower.len() as u32).to_le_bytes());
    body.extend(tower);
    while !body.len().is_multiple_of(4) {
        body.push(0);
    }
    body.extend(0u32.to_le_bytes());
    body
}
fn fixture_wire(request: &[u8], body: &[u8]) -> Vec<u8> {
    assert_eq!(request.len(), 156);
    assert_eq!(&request[..7], &[4, 0, 32, 0, 16, 0, 0]);
    assert_eq!(&request[8..24], &[0; 16]);
    assert_eq!(
        &request[24..40],
        &[
            8, 131, 175, 225, 31, 93, 201, 17, 145, 164, 8, 0, 43, 20, 160, 250
        ]
    );
    assert_eq!(&request[60..64], &[3, 0, 0, 0]);
    assert_eq!(
        &request[68..80],
        &[2, 0, 255, 255, 255, 255, 76, 0, 0, 0, 0, 0]
    );
    assert_eq!(&request[80..88], &[0, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(&request[88..104], &[0; 16]);
    assert_eq!(&request[104..108], &[2, 0, 0, 0]);
    assert_eq!(
        &request[108..128],
        &[
            1, 0, 160, 222, 151, 108, 209, 17, 130, 113, 0, 160, 36, 66, 223, 125, 1, 0, 0, 0
        ]
    );
    assert_eq!(&request[128..132], &[2, 0, 0, 0]);
    assert_eq!(&request[152..156], &[1, 0, 0, 0]);
    let mut wire = vec![0; 80];
    wire[..7].copy_from_slice(&[4, 2, 40, 0, 16, 0, 0]);
    wire[24..56].copy_from_slice(&request[24..56]);
    wire[56..60].copy_from_slice(&42u32.to_le_bytes());
    wire[60..70].copy_from_slice(&request[60..70]);
    wire[70..74].fill(0xff);
    wire[74..76].copy_from_slice(&(body.len() as u16).to_le_bytes());
    wire.extend(body);
    wire
}
fn endpoint(address: std::net::SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}
fn one_reply(mutate: impl FnOnce(&mut Vec<u8>) + Send + 'static) -> Result<ResultRow, Error> {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut bytes = [0; 1024];
        let (size, source) = socket.recv_from(&mut bytes).unwrap();
        let mut reply = fixture_wire(&bytes[..size], &fixture_page(true, [0; 20]));
        mutate(&mut reply);
        socket.send_to(&reply, source).unwrap();
    });
    let result = query(endpoint(address), Duration::from_millis(100), &mut || true);
    server.join().unwrap();
    result
}

#[test]
fn genuine_udp_pnio_annotation_and_tower_are_inventory_only() {
    let row = one_reply(|_| {}).unwrap();
    assert_eq!(row.status, "observed");
    assert_eq!(row.details["Advertised UDP port"], ["34964"]);
    assert_eq!(
        row.details["Unverified device annotation"],
        ["Fixture device 1234 HW1 V2.3.4"]
    );
    assert!(!format!("{row:?}").contains("203.0.113.99"));
}

#[test]
fn actual_epm_page_precedes_pnio_on_the_same_peer_and_activity() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut bytes = [0; 1024];
        let (size, source) = socket.recv_from(&mut bytes).unwrap();
        let activity = bytes[40..56].to_vec();
        assert_eq!(&bytes[64..68], &[0; 4]);
        assert_eq!(&bytes[132..152], &[0; 20]);
        socket
            .send_to(
                &fixture_wire(&bytes[..size], &fixture_page(false, [9; 20])),
                source,
            )
            .unwrap();
        let (size, next_source) = socket.recv_from(&mut bytes).unwrap();
        assert_eq!(source, next_source);
        assert_eq!(&bytes[40..56], activity);
        assert_eq!(&bytes[64..68], &[1, 0, 0, 0]);
        assert_eq!(&bytes[132..152], &[9; 20]);
        socket
            .send_to(
                &fixture_wire(&bytes[..size], &fixture_page(true, [0; 20])),
                source,
            )
            .unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(80)))
            .unwrap();
        assert!(socket.recv_from(&mut bytes).is_err());
    });
    let row = query(endpoint(address), Duration::from_millis(100), &mut || true).unwrap();
    assert_eq!(row.status, "observed");
    assert_eq!(row.details["Lookup pages"], ["2"]);
    server.join().unwrap();
}

#[test]
fn udp_header_correlation_lengths_auth_and_fragments_are_rejected() {
    for offset in [0, 1, 3, 4, 5, 6, 7, 8, 24, 40, 60, 64, 68, 74, 76, 78, 79] {
        assert!(
            matches!(
                one_reply(move |wire| wire[offset] ^= 1),
                Err(Error::InvalidResponse)
            ),
            "offset {offset}"
        );
    }
    for flags in [1, 2, 4, 0x10, 0x40, 0x80] {
        assert!(matches!(
            one_reply(move |wire| wire[2] |= flags),
            Err(Error::InvalidResponse)
        ));
    }
    assert!(matches!(
        one_reply(|wire| {
            wire.pop();
        }),
        Err(Error::InvalidResponse)
    ));
    assert!(matches!(
        one_reply(|wire| {
            wire.push(0);
        }),
        Err(Error::InvalidResponse)
    ));
}

#[test]
fn ndr_counts_annotation_bounds_tower_lengths_and_protocol_ids_are_checked() {
    // Absolute body offsets: count20, max24, offset28, actual32,
    // object36, pointer52, annotation offset56, length60, text64.
    for body_offset in [20, 24, 28, 32, 56, 60] {
        assert!(
            matches!(
                one_reply(move |wire| {
                    wire[80 + body_offset..84 + body_offset].copy_from_slice(&99u32.to_le_bytes());
                }),
                Err(Error::InvalidResponse)
            ),
            "body offset {body_offset}"
        );
    }
    assert!(matches!(
        one_reply(|wire| wire[132..136].fill(0)),
        Err(Error::InvalidResponse)
    ));
    assert!(matches!(
        one_reply(|wire| wire[80 + 64] = b'\n'),
        Err(Error::InvalidResponse)
    ));
    assert!(matches!(
        one_reply(|wire| {
            let length = u32::from_le_bytes(wire[140..144].try_into().unwrap()) as usize;
            wire[144 + length - 1] = b'x';
        }),
        Err(Error::InvalidResponse)
    ));
    for needle in [
        vec![13, 1, 0, 160, 222],
        vec![13, 4, 93, 136, 138],
        vec![1, 0, 10, 2, 0],
        vec![1, 0, 8, 2, 0],
        vec![1, 0, 9, 4, 0],
    ] {
        assert!(matches!(
            one_reply(move |wire| {
                let at = wire
                    .windows(needle.len())
                    .position(|w| w == needle)
                    .unwrap();
                wire[at + if needle[0] == 13 { 1 } else { 2 }] ^= 1;
            }),
            Err(Error::InvalidResponse)
        ));
    }
}

#[test]
fn empty_rejected_lookup_is_not_metadata_or_device_identity() {
    let result = one_reply(|wire| {
        wire.truncate(80);
        let mut body = vec![0; 20];
        for value in [0u32, 1, 0, 0, 1753] {
            body.extend(value.to_le_bytes());
        }
        wire[74..76].copy_from_slice(&(body.len() as u16).to_le_bytes());
        wire.extend(body);
    })
    .unwrap();
    assert_eq!(result.status, "not_assessed");
    assert!(!result.details.contains_key("Unverified device annotation"));
}

#[test]
fn lookup_page_cap_and_server_boot_changes_are_enforced_over_udp() {
    for change_boot in [false, true] {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let address = socket.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut bytes = [0; 1024];
            for sequence in 0..if change_boot { 2 } else { 3 } {
                let (size, source) = socket.recv_from(&mut bytes).unwrap();
                assert_eq!(
                    u32::from_le_bytes(bytes[64..68].try_into().unwrap()),
                    sequence
                );
                let mut reply = fixture_wire(&bytes[..size], &fixture_page(false, [9; 20]));
                if change_boot && sequence == 1 {
                    reply[56..60].copy_from_slice(&43u32.to_le_bytes());
                }
                socket.send_to(&reply, source).unwrap();
            }
            socket
                .set_read_timeout(Some(Duration::from_millis(80)))
                .unwrap();
            assert!(socket.recv_from(&mut bytes).is_err());
        });
        let result = query(endpoint(address), Duration::from_millis(100), &mut || true);
        if change_boot {
            assert!(matches!(result, Err(Error::InvalidResponse)));
        } else {
            let row = result.unwrap();
            assert_eq!(row.status, "not_assessed");
            assert_eq!(row.details["Lookup pages"], ["3"]);
            assert!(!row.details.contains_key("Unverified device annotation"));
        }
        server.join().unwrap();
    }
}

#[test]
fn oversized_datagram_is_stopped_by_the_shared_transport_byte_cap() {
    assert!(matches!(
        one_reply(|wire| wire.resize(8193, 0)),
        Err(Error::ByteLimit)
    ));
}

#[test]
fn different_udp_source_cannot_inject_a_correlated_response_and_wait_is_cancellable() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let received = Arc::new(AtomicBool::new(false));
    let signalled = received.clone();
    let server = std::thread::spawn(move || {
        let mut bytes = [0; 1024];
        let (size, source) = socket.recv_from(&mut bytes).unwrap();
        let wrong_source = UdpSocket::bind("127.0.0.1:0").unwrap();
        wrong_source
            .send_to(
                &fixture_wire(&bytes[..size], &fixture_page(true, [0; 20])),
                source,
            )
            .unwrap();
        signalled.store(true, Ordering::SeqCst);
        // Keep the selected peer alive while the client checks cancellation.
        socket
            .set_read_timeout(Some(Duration::from_millis(150)))
            .unwrap();
        assert!(socket.recv_from(&mut bytes).is_err());
    });
    let started = Instant::now();
    assert!(matches!(
        query(endpoint(address), Duration::from_secs(1), &mut || !received
            .load(Ordering::SeqCst)),
        Err(Error::Cancelled)
    ));
    assert!(started.elapsed() < Duration::from_millis(500));
    server.join().unwrap();
}

#[test]
fn cancelled_and_nonunicast_targets_never_send_and_silent_peer_has_a_deadline() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(80)))
        .unwrap();
    let target = endpoint(socket.local_addr().unwrap());
    assert!(matches!(
        query(target, Duration::from_secs(1), &mut || false),
        Err(Error::Cancelled)
    ));
    for address in ["255.255.255.255:34964", "224.0.0.1:34964", "0.0.0.0:34964"] {
        assert!(matches!(
            query(
                endpoint(address.parse().unwrap()),
                Duration::from_millis(10),
                &mut || true
            ),
            Err(Error::InvalidResponse)
        ));
    }
    let mut bytes = [0; 1024];
    assert!(socket.recv_from(&mut bytes).is_err());
    let started = Instant::now();
    assert!(matches!(
        query(target, Duration::from_millis(10), &mut || true),
        Err(Error::Deadline)
    ));
    assert!(started.elapsed() < Duration::from_millis(500));
}
