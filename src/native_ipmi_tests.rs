// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn response(query: &[u8], code: u8, data: &[u8]) -> Vec<u8> {
    let mut body = vec![0x81, 0x1c, 0x63, 0x20, query[18], query[19], code];
    body.extend_from_slice(data);
    body.push(
        0u8.wrapping_sub(
            body[3..]
                .iter()
                .fold(0u8, |sum, byte| sum.wrapping_add(*byte)),
        ),
    );
    let mut packet = vec![6, 0, 255, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, body.len() as u8];
    packet.extend(body);
    packet
}
fn assert_request(query: &[u8], command: u8, data: &[u8]) {
    assert_eq!(&query[..13], &[6, 0, 255, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(query[13] as usize, query.len() - 14);
    assert_eq!(&query[14..18], &[0x20, 0x18, 0xc8, 0x81]);
    assert_eq!(query[18] & 3, 0);
    assert_eq!(query[19], command);
    assert_eq!(&query[20..query.len() - 1], data);
    assert_eq!(
        query[17..]
            .iter()
            .fold(0u8, |sum, byte| sum.wrapping_add(*byte)),
        0
    );
}
#[test]
fn ipmi_sessionless_capabilities_and_device_id_are_pinned_and_never_authenticate() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let server = std::thread::spawn(move || {
        let mut bytes = [0; 1024];
        let (length, peer) = socket.recv_from(&mut bytes).unwrap();
        let query = &bytes[..length];
        assert_request(query, 0x38, &[0x8e, 4]);
        let sequence = query[18];
        socket
            .send_to(
                &response(query, 0, &[1, 0x97, 0x04, 3, 0x57, 1, 0, 0]),
                peer,
            )
            .unwrap();
        let (length, source) = socket.recv_from(&mut bytes).unwrap();
        let query = &bytes[..length];
        assert_eq!(source, peer);
        assert_request(query, 1, &[]);
        assert_ne!(sequence, query[18]);
        socket
            .send_to(
                &response(
                    query,
                    0,
                    &[1, 2, 3, 0x25, 0x02, 0x81, 0x57, 1, 0, 0x34, 0x12],
                ),
                peer,
            )
            .unwrap();
    });
    let observation = probe_on(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(observation.status, "responded");
    assert_eq!(observation.protocol, "IPMI");
    assert!(observation.records.iter().any(|record|record.name=="firmware_version_advertisement"&&record.value=="3.25"));
    assert!(
        observation
            .records
            .iter()
            .any(|record| record.name == "product_identifier_advertisement"
                && record.value == "4660")
    );
    assert!(
        !observation
            .records
            .iter()
            .any(|record| record.value.contains("login succeeded"))
    );
}
#[test]
fn ipmi_legacy_retry_requires_explicit_extended_rejection_and_preserves_later_denial() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let server = std::thread::spawn(move || {
        let mut bytes = [0; 1024];
        let mut old = None;
        for (data, code) in [([0x8e, 4], 0xcc), ([0x0e, 4], 0x81)] {
            let (length, peer) = socket.recv_from(&mut bytes).unwrap();
            let query = &bytes[..length];
            assert_request(query, 0x38, &data);
            if let Some((previous, sequence)) = old {
                assert_eq!(previous, peer);
                assert_ne!(sequence, query[18]);
            }
            old = Some((peer, query[18]));
            socket.send_to(&response(query, code, &[]), peer).unwrap();
        }
    });
    let observation = probe_on(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(observation.status, "responded");
    assert!(
        observation
            .records
            .iter()
            .any(|record| record.name == "capability_completion_code"
                && record.value.starts_with("0x81"))
    );
    assert!(
        !observation
            .records
            .iter()
            .any(|record| record.name == "device_id_advertisement")
    );
}
#[test]
fn ipmi_checksums_session_and_sequence_are_required_and_invalid_bcd_never_becomes_a_version() {
    let query = request(Query::Capabilities(true), 7);
    let good = response(&query, 0, &[1, 0x97, 4, 3, 0, 0, 0, 0]);
    assert!(parse(&good, Query::Capabilities(true), 7).is_ok());
    for index in [0, 3, 4, 5, 9, 13, 14, 15, 16, 17, 18, 19, good.len() - 1] {
        let mut bad = good.clone();
        bad[index] ^= 1;
        assert!(
            parse(&bad, Query::Capabilities(true), 7).is_err(),
            "index={index}"
        );
    }
    assert!(parse(&good, Query::Capabilities(true), 8).is_err());
    assert!(parse(&good, Query::DeviceId, 7).is_err());
    assert!(capability(&[1, 0, 0]).is_err());
    assert!(device(&[1, 2, 3, 0xfa, 2, 0, 0, 0, 0, 0, 0]).is_err());
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let observation = probe_on(
        Endpoint {
            address: socket.local_addr().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || false,
    );
    assert_eq!(observation.status, "unknown");
    assert_eq!(observation.records[0].value, "Diagnostic cancelled");
}

#[test]
fn cipher_suite_records_require_complete_packed_unique_typed_algorithm_lists() {
    let suites = [
        0xc0, 0, 0, 0x40, 0x80, 0xc0, 17, 3, 0x44, 0x81, 0xc1, 0x80, 0x57, 1, 0, 1, 0x41, 0x81,
    ];
    let (rows, zero) = cipher_suites(&suites).unwrap();
    assert!(zero);
    assert_eq!(rows.len(), 3);
    assert!(rows[2].contains("OEM_IANA=Some(343)"));
    for cut in 1..suites.len() {
        if ![5, 10].contains(&cut) {
            assert!(cipher_suites(&suites[..cut]).is_err(), "cut {cut}");
        }
    }
    for bad in [
        vec![0xc0, 0, 1, 0x40, 0x80],
        vec![0xc0, 0, 0, 0x41, 0x80],
        vec![0xc0, 128, 0, 0x40, 0x80],
        vec![0xc0, 1, 0, 0x80, 0x40],
        vec![0xc0, 1, 0, 0x40, 0x40, 0x80],
        vec![0xc2, 1, 0, 0x40, 0x80],
        vec![0xc0, 1, 0, 0x40, 0x80, 0xc0, 1, 0, 0x40, 0x80],
    ] {
        assert!(cipher_suites(&bad).is_err());
    }
    assert!(!cipher_suites(&[0xc0, 17, 3, 0x44, 0x81]).unwrap().1);
}
#[test]
fn cipher_zero_advertisement_handles_split_records_but_rejected_session_is_not_activation() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let server = std::thread::spawn(move || {
        let suites = [
            0xc0, 0, 0, 0x40, 0x80, 0xc0, 17, 3, 0x44, 0x81, 0xc1, 0x80, 0x57, 1, 0, 1, 0x41, 0x81,
        ];
        let mut previous = None;
        let mut sequences = std::collections::BTreeSet::new();
        for index in 0..4 {
            let mut bytes = [0; 128];
            let (size, peer) = socket.recv_from(&mut bytes).unwrap();
            let query = &bytes[..size];
            if let Some(previous) = previous {
                assert_eq!(peer, previous);
            }
            previous = Some(peer);
            assert!(sequences.insert(query[18]));
            let data = match index {
                0 => {
                    assert_request(query, 0x38, &[0x8e, 4]);
                    vec![1, 0x80, 4, 2, 0, 0, 0, 0]
                }
                1 => {
                    assert_request(query, 1, &[]);
                    vec![1, 2, 3, 0x25, 0x02, 0x81, 0x57, 1, 0, 0x34, 0x12]
                }
                page => {
                    assert_request(query, 0x54, &[0x0e, 0, 0x80 + (page - 2) as u8]);
                    let start = (page - 2) * 16;
                    let mut data = vec![1];
                    data.extend_from_slice(&suites[start..(start + 16).min(suites.len())]);
                    data
                }
            };
            socket.send_to(&response(query, 0, &data), peer).unwrap();
        }
        let mut bytes = [0; 128];
        let (size, peer) = socket.recv_from(&mut bytes).unwrap();
        assert_eq!(Some(peer), previous);
        assert_eq!(size, 48);
        assert_eq!(&bytes[..6], &[6, 0, 255, 7, 6, 0x10]);
        assert_eq!(&bytes[17..20], &[1, 0, 0]);
        // Independent RMCP+ Open Session denial: insufficient resources/status 1.
        let mut rejection = vec![6, 0, 255, 7, 6, 0x11];
        rejection.extend([0; 8]);
        rejection.extend([8, 0, bytes[16], 1, 0, 0]);
        rejection.extend(&bytes[20..24]);
        socket.send_to(&rejection, peer).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        assert!(socket.recv_from(&mut bytes).is_err());
    });
    let observation = probe_on(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(observation.status, "responded");
    assert!(
        observation
            .records
            .iter()
            .any(|r| r.name == "native-ipmi-cipher-suites/status" && r.value == "risk_indicator")
    );
    assert_eq!(
        observation
            .records
            .iter()
            .filter(|r| r.name == "cipher_suite_advertisement")
            .count(),
        3
    );
    assert!(
        observation
            .records
            .iter()
            .any(|r| r.name == "cipher_suite_assessment"
                && r.value.contains("not proof of authentication bypass"))
    );
    assert!(observation.records.iter().any(|record| record.name
        == "native-ipmi-cipher-zero/status"
        && record.value == "observed"));
    assert!(
        !observation
            .records
            .iter()
            .any(|record| record.name == "native-ipmi-cipher-zero/status"
                && record.value == "risk_indicator")
    );
    assert!(
        crate::advanced::validate_report(&crate::advanced::Report {
            udp: vec![observation],
            ..Default::default()
        })
        .is_ok()
    );
}

#[test]
fn non_unicast_ipmi_is_rejected_before_transport_or_cancellation_callback() {
    for address in ["239.1.2.3:623", "255.255.255.255:623", "[::]:623"] {
        let observation = probe_on(
            Endpoint {
                address: address.parse().unwrap(),
                host: "unused",
                interface: "",
                tls: false,
            },
            Duration::from_secs(1),
            &mut || panic!("non-unicast transport"),
        );
        assert_eq!(observation.status, "unknown");
    }
}
