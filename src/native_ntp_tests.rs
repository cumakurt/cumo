// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn packet(sequence: u16, offset: u16, more: bool, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x26, 0x82 | if more { 0x20 } else { 0 }];
    bytes.extend(sequence.to_be_bytes());
    bytes.extend([0, 0, 0, 0]);
    bytes.extend(offset.to_be_bytes());
    bytes.extend((body.len() as u16).to_be_bytes());
    bytes.extend(body);
    bytes
}
#[test]
fn ntp_variables_handle_quoted_commas_and_reject_malformed_or_duplicate_values() {
    let records=variables(b"version=\"ntpd fixture, build 1\",\r\nprocessor=\"x86_64\",system=\"Fixture OS\",stratum=2,refid=192.0.2.1,private=\"discard-me\"\n\0\0").unwrap();
    assert!(records.iter().any(|r| r.value == "ntpd fixture, build 1"));
    assert!(
        !serde_json::to_string(&records)
            .unwrap()
            .contains("discard-me")
    );
    for invalid in [
        b"version=\"truncated".as_slice(),
        b"version=one,version=two",
        b"stratum=17",
        b"stratum=-1",
        b"=empty-name",
        b"version=\"line\nbreak\"",
        b"version=unquoted\"quote\"",
        b"version=one,,system=two",
        b"version=\"a\"b\"c\"",
    ] {
        assert!(
            variables(invalid).is_err(),
            "accepted {}",
            String::from_utf8_lossy(invalid)
        );
    }
}
#[test]
fn ntp_mode6_requires_complete_nonoverlapping_consistent_fragments() {
    let mut assembly = Assembly::default();
    let first = b"version=\"fixture\", ";
    let last = b"stratum=3\n";
    assert!(
        assembly
            .accept(7, &packet(8, 0, false, b"wrong"))
            .unwrap()
            .is_none()
    );
    assert!(
        assembly
            .accept(7, &packet(7, first.len() as u16, false, last))
            .unwrap()
            .is_none()
    );
    let Some(Collected::Metadata(records)) =
        assembly.accept(7, &packet(7, 0, true, first)).unwrap()
    else {
        panic!("expected complete metadata")
    };
    assert!(
        records
            .iter()
            .any(|r| r.name == "stratum" && r.value == "3")
    );
    for invalid in [
        packet(7, 0, true, b""),
        {
            let mut p = packet(7, 0, false, b"version=one");
            p[1] = 0x83;
            p
        },
        {
            let mut p = packet(7, 0, false, b"version=one");
            p[6] = 1;
            p
        },
        {
            let mut p = packet(7, 0, false, b"version=one");
            p.push(1);
            p
        },
        packet(7, 0, false, &vec![0; 513]),
    ] {
        assert!(Assembly::default().accept(7, &invalid).is_err());
    }
    let mut assembly = Assembly::default();
    assembly.accept(7, &packet(7, 0, true, first)).unwrap();
    assert!(assembly.accept(7, &packet(7, 1, false, last)).is_err());
    assert!(assembly.accept(7, &packet(7, 0, false, first)).is_err());
    let mut assembly = Assembly::default();
    assembly.accept(7, &packet(7, 0, true, first)).unwrap();
    let mut changed = packet(7, first.len() as u16, false, last);
    changed[5] = 1;
    assert!(assembly.accept(7, &changed).is_err());
    let mut bytes = packet(7, 0, false, b"version=one");
    bytes[1] |= 0x40;
    bytes[4] = 1;
    assert!(matches!(
        Assembly::default().accept(7, &bytes).unwrap(),
        Some(Collected::Error(256))
    ));
}
#[test]
fn pinned_ntp_sends_only_one_selected_readvar_and_preserves_explicit_denial() {
    for error in [false, true] {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let address = socket.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut bytes = [0; 256];
            let (size, peer) = socket.recv_from(&mut bytes).unwrap();
            let sequence = u16::from_be_bytes([bytes[2], bytes[3]]);
            assert_eq!(&bytes[..size], request(sequence));
            assert!(size.is_multiple_of(8));
            let mut response = packet(sequence, 0, false, b"version=\"fixture\",stratum=3\n");
            if error {
                response[1] |= 0x40;
                response[4] = 1;
            }
            socket.send_to(&response, peer).unwrap();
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
        if error {
            assert_eq!(records.len(), 1);
            assert!(records[0].value.contains("error code 1"));
        } else {
            assert!(records.iter().any(|r| r.value == "fixture"));
        }
        assert!(
            crate::advanced::validate_report(&crate::advanced::Report {
                udp: vec![crate::advanced::UdpObservation {
                    port: 123,
                    protocol: "NTP".into(),
                    status: "responded".into(),
                    records,
                    evidence: "Correlated fixture".into()
                }],
                ..Default::default()
            })
            .is_ok()
        );
    }
}
#[test]
fn cancellation_sends_no_ntp_control_request() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let records = inventory(
        Endpoint {
            address: socket.local_addr().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_millis(1),
        &mut || false,
    );
    assert!(records[0].value.contains("cancelled"));
    assert!(socket.recv_from(&mut [0; 8]).is_err());
}

#[test]
fn clock_metadata_preserves_era_ambiguity_and_requires_matching_valid_server_reply() {
    let mut query = vec![0; 48];
    query[0] = 0x23;
    query[40..48].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let mut reply = vec![0; 48];
    reply[0] = 0x24;
    reply[1] = 2;
    reply[24..32].copy_from_slice(&query[40..48]);
    reply[32..40].copy_from_slice(&[255, 255, 255, 255, 0, 0, 0, 1]);
    let records = time_records(&query, &reply).unwrap();
    assert!(records.iter().any(|r| r.name == "receive_timestamp"
        && r.value.contains("4294967295")
        && r.value.contains("era unspecified")));
    for (at, value) in [(0, 4), (0, 0x23), (1, 17), (24, 0)] {
        let mut invalid = reply.clone();
        invalid[at] = value;
        assert!(time_records(&query, &invalid).is_none());
    }
    for end in 0..48 {
        assert!(time_records(&query, &reply[..end]).is_none());
    }
    reply[1] = 0;
    reply[12..16].copy_from_slice(b"RATE");
    assert!(
        time_records(&query, &reply)
            .unwrap()
            .iter()
            .any(|r| r.name == "kiss_or_unspecified_reference" && r.value == "RATE")
    );
}
