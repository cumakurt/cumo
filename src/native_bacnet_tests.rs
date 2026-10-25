// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
const OBJECT: u32 = DEVICE | 12345;
fn frame(apdu: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x81, 0x0a];
    bytes.extend(((apdu.len() + 6) as u16).to_be_bytes());
    bytes.extend([1, 0]);
    bytes.extend(apdu);
    bytes
}
fn response(request: &[u8], value: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x30, request[8], 12, 0x0c];
    bytes.extend(OBJECT.to_be_bytes());
    bytes.extend([0x19, request[16], 0x3e]);
    bytes.extend(value);
    bytes.push(0x3f);
    frame(&bytes)
}
fn object_response(request: &[u8]) -> Vec<u8> {
    let mut value = vec![0xc4];
    value.extend(OBJECT.to_be_bytes());
    response(request, &value)
}
fn string_value(encoding: u8, text: &[u8]) -> Vec<u8> {
    let length = text.len() + 1;
    let mut bytes = if length < 5 {
        vec![0x70 | length as u8]
    } else {
        vec![0x75, length as u8]
    };
    bytes.push(encoding);
    bytes.extend(text);
    bytes
}
#[test]
fn bacnet_readproperty_validates_device_property_invoke_and_complete_value() {
    let request = packet(42, WILDCARD, 75);
    assert_eq!(
        request,
        [
            0x81, 10, 0, 17, 1, 4, 0, 5, 42, 12, 12, 2, 63, 255, 255, 25, 75
        ]
    );
    let reply = object_response(&request);
    let observation = classify(47808, &request, &reply).unwrap();
    assert_eq!(observation.protocol, "BACnet/IP");
    assert_eq!(observation.records[0].value, "12345");
    for end in 0..reply.len() {
        assert!(parse(&request, &reply[..end]).is_none());
    }
    assert!(parse(&packet(43, WILDCARD, 75), &reply).is_none());
    assert!(parse(&packet(42, DEVICE | 999, 75), &reply).is_none());
    assert!(parse(&packet(42, WILDCARD, 120), &reply).is_none());
    for (at, value) in [
        (0, 0x82),
        (1, 0x0b),
        (4, 2),
        (5, 0x80),
        (6, 0x38),
        (8, 13),
        (18, 0x2e),
        (19, 0xb4),
        (22, 0x4f),
    ] {
        let mut invalid = reply.clone();
        invalid[at] = value;
        assert!(
            parse(&request, &invalid).is_none(),
            "accepted mutation at {at}"
        );
    }
    let mut extra = reply.clone();
    extra.push(0);
    let length = extra.len() as u16;
    extra[2..4].copy_from_slice(&length.to_be_bytes());
    assert!(parse(&request, &extra).is_none());
}
#[test]
fn bacnet_typed_strings_numbers_and_failures_do_not_invent_identity() {
    let request = packet(7, OBJECT, 121);
    for (encoding, bytes, expected) in [
        (0, b"Cumo fixture".as_slice(), "Cumo fixture"),
        (4, b"\0T\0e\0s\0t".as_slice(), "Test"),
        (3, b"\0\0\0A".as_slice(), "A"),
        (5, b"caf\xe9".as_slice(), "café"),
    ] {
        let reply = parse(
            &request,
            &response(&request, &string_value(encoding, bytes)),
        )
        .unwrap();
        let Reply::Value { value, .. } = reply else {
            panic!("expected value")
        };
        assert_eq!(value, expected);
    }
    for (encoding, bytes) in [
        (0, b"bad\xff".as_slice()),
        (4, b"\xd8\0".as_slice()),
        (3, b"\0\x11\0\0".as_slice()),
        (0, b"bad\0text".as_slice()),
    ] {
        assert!(
            parse(
                &request,
                &response(&request, &string_value(encoding, bytes))
            )
            .is_none()
        );
    }
    let Reply::Value { value, .. } = parse(
        &request,
        &response(&request, &string_value(2, b"secret raw bytes")),
    )
    .unwrap() else {
        panic!()
    };
    assert_eq!(value, "Not decoded: unsupported character encoding 2");
    let vendor = packet(8, OBJECT, 120);
    let Reply::Value { value, .. } = parse(&vendor, &response(&vendor, &[0x22, 4, 0xd2])).unwrap()
    else {
        panic!()
    };
    assert_eq!(value, "1234");
    assert!(parse(&vendor, &response(&vendor, &[0x23, 1, 0, 0])).is_none());
    let failure = frame(&[0x50, 7, 12, 0x91, 2, 0x91, 32]);
    let Reply::Failure(reason) = parse(&request, &failure).unwrap() else {
        panic!()
    };
    assert!(reason.contains("class 2, code 32"));
    for kind in [0x60, 0x71] {
        assert!(matches!(
            parse(&request, &frame(&[kind, 7, 9])),
            Some(Reply::Failure(_))
        ));
    }
    assert!(parse(&request, &frame(&[0x50, 7, 12, 0x91, 2])).is_none());
}
#[test]
fn bacnet_routed_npdu_is_bounded_metadata_and_never_a_new_destination() {
    let request = packet(11, WILDCARD, 75);
    let original = object_response(&request);
    let mut routed = original[..6].to_vec();
    routed[5] = 0x28;
    routed.extend([0, 3, 1, 8, 0, 4, 1, 9, 255]);
    routed.extend(&original[6..]);
    let length = routed.len() as u16;
    routed[2..4].copy_from_slice(&length.to_be_bytes());
    assert!(parse(&request, &routed).is_some());
    for at in [8, 12] {
        let mut bad = routed.clone();
        bad[at] = 255;
        assert!(parse(&request, &bad).is_none());
    }
}
#[test]
fn bacnet_native_inventory_sends_nine_readproperty_requests_to_one_peer() {
    use std::net::UdpSocket;
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut first_peer = None;
        let mut first_invoke = None;
        for (index, (property, _)) in PROPERTIES.iter().enumerate() {
            let mut bytes = [0; 128];
            let (length, peer) = socket.recv_from(&mut bytes).unwrap();
            let request = &bytes[..length];
            assert_eq!(request.len(), 17);
            assert_eq!(request[16], *property);
            if let Some(first) = first_peer {
                assert_eq!(peer, first);
            } else {
                first_peer = Some(peer);
            }
            if let Some(first) = first_invoke {
                assert_eq!(request[8], u8::wrapping_add(first, index as u8));
            } else {
                first_invoke = Some(request[8]);
            }
            assert_eq!(
                u32::from_be_bytes(request[11..15].try_into().unwrap()),
                if index == 0 { WILDCARD } else { OBJECT }
            );
            let reply = match *property {
                75 => object_response(request),
                120 => response(request, &[0x22, 4, 0xd2]),
                58 => frame(&[0x50, request[8], 12, 0x91, 2, 0x91, 32]),
                _ => response(request, &string_value(0, b"Synthetic device metadata")),
            };
            let mut stale = reply.clone();
            stale[7] = stale[7].wrapping_sub(1);
            socket.send_to(&stale, peer).unwrap();
            socket.send_to(&reply, peer).unwrap();
        }
    });
    let records = inventory(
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
    assert_eq!(records.len(), 9);
    assert_eq!(records[0].value, "12345");
    assert_eq!(records[1].value, "1234");
    assert_eq!(records[8].name, "location_assessment");
    assert!(records[8].value.contains("code 32"));
}
#[test]
fn bacnet_cancelled_inventory_sends_nothing_and_retains_an_explicit_limitation() {
    let records = inventory(
        Endpoint {
            address: "127.0.0.1:9".parse().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_millis(1),
        &mut || false,
    );
    assert_eq!(records.len(), 1);
    assert!(records[0].value.contains("cancelled"));
}
