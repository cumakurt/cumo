// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{io::Write, net::TcpStream};

fn initiate_reply(supported: bool) -> Vec<u8> {
    let mut services = vec![3, if supported { 0x20 } else { 0 }];
    services.resize(12, 0);
    let detail = joined([number(0x80, 1), tlv(0x81, &[5, 0, 0]), tlv(0x82, &services)]);
    tlv(
        0xa9,
        &joined([
            number(0x80, 4096),
            number(0x81, 1),
            number(0x82, 1),
            number(0x83, 5),
            tlv(0xa4, &detail),
        ]),
    )
}
fn accept_presentation(supported: bool) -> Vec<u8> {
    let aare = tlv(
        0x61,
        &joined([
            tlv(0xa1, &tlv(6, &[0x28, 0xca, 0x22, 2, 3])),
            tlv(0xa2, &number(2, 0)),
            tlv(0xa3, &tlv(0xa1, &number(2, 0))),
            tlv(
                0xbe,
                &tlv(
                    0x28,
                    &joined([number(2, 3), tlv(0xa0, &initiate_reply(supported))]),
                ),
            ),
        ]),
    );
    let accepted = || tlv(0x30, &joined([number(0x80, 0), tlv(0x81, &[0x51, 1])]));
    let normal = joined([
        tlv(0x83, &[0, 0, 0, 1]),
        tlv(0xa5, &joined([accepted(), accepted()])),
        presentation(1, &aare),
    ]);
    tlv(
        0x31,
        &joined([tlv(0xa0, &number(0x80, 1)), tlv(0xa2, &normal)]),
    )
}
fn identify_reply(invoke: u32) -> Vec<u8> {
    let identity = joined([
        tlv(0x80, b"Fixture vendor"),
        tlv(0x81, b"Fixture model"),
        tlv(0x82, b"1.2.3"),
        tlv(0xa3, &tlv(6, &[0x28, 0xca, 0x22, 2, 1])),
    ]);
    tlv(0xa1, &joined([number(2, invoke), tlv(0xa2, &identity)]))
}
#[test]
fn request_semantics_are_identify_only_without_authentication_or_process_data() {
    let request = associate_request();
    let cp = fields(single(&request, 0x31).unwrap()).unwrap();
    let normal = fields(field(&cp, 0xa2).unwrap()).unwrap();
    assert_eq!(field(&normal, 0x81).unwrap(), &[0, 0, 0, 1]);
    let mut contexts = Der {
        bytes: field(&normal, 0xa4).unwrap(),
        at: 0,
    };
    for (id, syntax) in [(1, vec![0x52, 1, 0, 1]), (3, vec![0x28, 0xca, 0x22, 2, 1])] {
        let mut entry = Der {
            bytes: contexts.expected(0x30).unwrap(),
            at: 0,
        };
        assert_eq!(unsigned(entry.expected(2).unwrap()).unwrap(), id);
        assert_eq!(entry.expected(6).unwrap(), syntax);
        assert_eq!(
            single(entry.expected(0x30).unwrap(), 6).unwrap(),
            &[0x51, 1]
        );
        entry.done().unwrap();
    }
    contexts.done().unwrap();
    let encoded = tlv(0x61, field(&normal, 0x61).unwrap());
    let aarq = fields(single(presentation_payload(&encoded, 1).unwrap(), 0x60).unwrap()).unwrap();
    assert_eq!(aarq.len(), 2); // No authentication, titles or credentials.
    assert_eq!(
        single(field(&aarq, 0xa1).unwrap(), 6).unwrap(),
        &[0x28, 0xca, 0x22, 2, 3]
    );
    let external = fields(single(field(&aarq, 0xbe).unwrap(), 0x28).unwrap()).unwrap();
    assert_eq!(unsigned(field(&external, 2).unwrap()).unwrap(), 3);
    let initiate = fields(single(field(&external, 0xa0).unwrap(), 0xa8).unwrap()).unwrap();
    assert_eq!(unsigned(field(&initiate, 0x80).unwrap()).unwrap(), 4096);
    assert_eq!(unsigned(field(&initiate, 0x81).unwrap()).unwrap(), 1);
    let detail = fields(field(&initiate, 0xa4).unwrap()).unwrap();
    assert_eq!(field(&detail, 0x81).unwrap(), &[5, 0, 0]);
    let services = field(&detail, 0x82).unwrap();
    assert_eq!(services[0], 3);
    assert_eq!(services[1], 0x20);
    assert!(services[2..].iter().all(|b| *b == 0));
}
#[test]
fn association_and_identity_require_complete_layers_contexts_limits_and_fresh_invoke() {
    let accepted = accept_presentation(true);
    assert_eq!(
        association(&accepted).unwrap(),
        Negotiated {
            max_pdu: 4096,
            identify: true
        }
    );
    assert!(!association(&accept_presentation(false)).unwrap().identify);
    for end in 0..accepted.len() {
        assert!(
            association(&accepted[..end]).is_err(),
            "association cut {end}"
        );
    }
    let response = identify_reply(19);
    let details = identity(&response, 19).unwrap();
    assert_eq!(details["Vendor advertisement"], ["Fixture vendor"]);
    assert_eq!(details["Revision advertisement"], ["1.2.3"]);
    assert_eq!(details["Abstract syntax advertisement count"], ["1"]);
    assert!(identity(&response, 20).is_err());
    for end in 0..response.len() {
        assert!(identity(&response[..end], 19).is_err());
    }
    let malformed = tlv(
        0xa1,
        &joined([
            number(2, 19),
            tlv(
                0xa2,
                &joined([
                    tlv(0x80, b"Fixture"),
                    tlv(0x81, b"bad\0model"),
                    tlv(0x82, b"1"),
                ]),
            ),
        ]),
    );
    assert!(identity(&malformed, 19).is_err());
    let duplicate = tlv(
        0xa1,
        &joined([
            number(2, 19),
            tlv(
                0xa2,
                &joined([
                    tlv(0x80, b"Fixture"),
                    tlv(0x80, b"other"),
                    tlv(0x81, b"model"),
                    tlv(0x82, b"1"),
                ]),
            ),
        ]),
    );
    assert!(identity(&duplicate, 19).is_err());
    assert!(identity(&[0xa1, 0x80, 0, 0], 19).is_err());
    assert!(presentation_payload(&presentation(1, &response), 3).is_err());
    assert!(bits(&[3, 1], 11).is_err());
    assert!(connection_confirm(&[6, 0xd0, 0, 8, 0, 1, 0], 7).is_err());
    assert!(session_payload(&session_item(14, &session_item(193, b"payload")), 14).is_err());
}
fn read_packet(socket: &mut TcpStream) -> Vec<u8> {
    let mut header = [0; 4];
    socket.read_exact(&mut header).unwrap();
    assert_eq!(&header[..2], &[3, 0]);
    let size = usize::from(u16::from_be_bytes([header[2], header[3]]));
    assert!((7..=4096).contains(&size));
    let mut body = vec![0; size - 4];
    socket.read_exact(&mut body).unwrap();
    body
}
fn read_transport_message(socket: &mut TcpStream) -> Vec<u8> {
    let mut result = Vec::new();
    loop {
        let body = read_packet(socket);
        assert_eq!(&body[..2], &[2, 0xf0]);
        assert!(body.len() <= 128);
        result.extend(&body[3..]);
        assert!(result.len() < 8192);
        match body[2] {
            128 => return result,
            0 => {}
            _ => panic!("unexpected TPDU sequence"),
        }
    }
}
fn write_transport_message(socket: &mut TcpStream, bytes: &[u8]) {
    let count = bytes.len().div_ceil(97);
    for (index, part) in bytes.chunks(97).enumerate() {
        let mut body = vec![2, 0xf0, if index + 1 == count { 128 } else { 0 }];
        body.extend(part);
        socket.write_all(&tpkt(&body)).unwrap();
    }
}
fn serve_identify_exchange(mut socket: TcpStream, wrong_invoke: bool) {
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let cr = read_packet(&mut socket);
    assert_eq!(cr[1], 0xe0);
    assert_eq!(&cr[2..4], &[0, 0]);
    let parameters = session_fields(&cr[7..]).unwrap();
    assert_eq!(field(&parameters, 0xc1).unwrap(), &[0, 1]);
    assert_eq!(field(&parameters, 0xc2).unwrap(), &[0, 1]);
    let mut confirm = vec![6, 0xd0];
    confirm.extend(&cr[4..6]);
    confirm.extend([0, 1, 0]);
    socket.write_all(&tpkt(&confirm)).unwrap(); // No size option -> 128-byte default.
    let association = read_transport_message(&mut socket);
    assert_eq!(association[0], 13);
    assert!(session_payload(&association, 13).is_ok());
    let connect_accept = joined([
        session_item(5, &joined([session_item(19, &[0]), session_item(22, &[2])])),
        session_item(20, &[0, 2]),
        session_item(52, &[0, 1]),
        session_item(193, &accept_presentation(true)),
    ]);
    write_transport_message(&mut socket, &session_item(14, &connect_accept));
    let request = read_transport_message(&mut socket);
    let mut confirmed = Der {
        bytes: single(mms_payload(&request).unwrap(), 0xa0).unwrap(),
        at: 0,
    };
    let invoke = unsigned(confirmed.expected(2).unwrap()).unwrap();
    assert_ne!(invoke, 0);
    assert!(confirmed.expected(0x82).unwrap().is_empty());
    confirmed.done().unwrap();
    write_transport_message(
        &mut socket,
        &data(
            &identify_reply(if wrong_invoke { invoke ^ 1 } else { invoke }),
            3,
        ),
    );
    if !wrong_invoke {
        let conclude = read_transport_message(&mut socket);
        assert!(
            single(mms_payload(&conclude).unwrap(), 0x8b)
                .unwrap()
                .is_empty()
        );
        write_transport_message(&mut socket, &data(&tlv(0x8c, &[]), 3));
        let finish = read_transport_message(&mut socket);
        let release = presentation_payload(session_payload(&finish, 9).unwrap(), 1).unwrap();
        assert_eq!(
            unsigned(single(single(release, 0x62).unwrap(), 0x80).unwrap()).unwrap(),
            0
        );
        let reply = presentation(1, &tlv(0x63, &[]));
        write_transport_message(&mut socket, &session_item(10, &session_item(193, &reply)));
    }
    assert_eq!(socket.read(&mut [0; 64]).unwrap(), 0);
}
#[test]
fn private_wire_exchange_identifies_with_fragmentation_and_releases_without_any_variable_operation()
{
    for wrong_invoke in [false, true] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let peer = std::thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            serve_identify_exchange(socket, wrong_invoke);
        });
        let row = run(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            Duration::from_secs(1),
            &mut || true,
        );
        peer.join().unwrap();
        assert_eq!(
            row.status,
            if wrong_invoke {
                "not_assessed"
            } else {
                "observed"
            }
        );
        if !wrong_invoke {
            assert!(
                row.details["Cleanup"][0]
                    .starts_with("MMS Conclude and ACSE/session release completed")
            );
        } else {
            assert!(!row.details.contains_key("Vendor advertisement"));
        }
        assert!(crate::protocol_checks::validate(&[row]));
    }
}
#[test]
fn inventory_dispatch_registers_a_validated_mms_identity_after_complete_association() {
    let rows = crate::native_transport_fixture::run("MMS", |socket| {
        serve_identify_exchange(socket, false)
    });
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, "native-mms-identify");
    assert_eq!(rows[0].status, "observed");
    assert!(crate::protocol_checks::validate(&rows));
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("MMS")
    );
    assert_eq!(rows[0].details["Vendor advertisement"], ["Fixture vendor"]);
    assert_eq!(rows[0].details["Model advertisement"], ["Fixture model"]);
    assert_eq!(rows[0].details["Revision advertisement"], ["1.2.3"]);
    let saved = serde_json::to_string(&rows).unwrap();
    assert!(!saved.contains("\\u0003\\u0000"));
    assert!(!saved.contains("\\u0002\\u00f0"));
}
#[test]
fn unicast_scope_and_cancellation_precede_network_activity() {
    let row = run(
        Endpoint {
            address: "224.0.0.1:102".parse().unwrap(),
            host: "unused",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || panic!("non-unicast profile must not enter transport"),
    );
    assert_eq!(row.status, "not_assessed");
    let row = run(
        Endpoint {
            address: "127.0.0.1:9".parse().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || false,
    );
    assert_eq!(row.status, "not_assessed");
    assert!(!row.details.contains_key("Vendor advertisement"));
}
