// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::TcpListener,
};

#[test]
fn mx_txt_and_cname_records_require_complete_correlated_rdata() {
    let zone = owner("example.test");
    let mut mx = 10u16.to_be_bytes().to_vec();
    mx.extend(encoded(&owner("mail.example.test")));
    for (kind, body) in [
        (15, mx),
        (16, b"\x03one\x03two".to_vec()),
        (5, encoded(&owner("alias.example.test"))),
    ] {
        let request = query(&zone, kind, false).unwrap();
        let bytes = response(&request, &[record(&zone, kind, &body)], 0);
        let reply = parse(&request, &bytes, &zone, kind, true).unwrap();
        match &reply.answers[0].value {
            Value::Mx(n, host) => {
                assert_eq!(*n, 10);
                assert_eq!(display(host).unwrap(), "mail.example.test");
            }
            Value::Txt(parts) => assert_eq!(parts, &["one", "two"]),
            Value::Name(host) => assert_eq!(display(host).unwrap(), "alias.example.test"),
            _ => panic!("typed record missing"),
        }
        for end in 0..bytes.len() {
            assert!(parse(&request, &bytes[..end], &zone, kind, true).is_err());
        }
    }
    let request = query(&zone, 16, false).unwrap();
    let bytes = response(&request, &[record(&zone, 16, b"\x09short")], 0);
    assert!(parse(&request, &bytes, &zone, 16, true).is_err());
    let request = query(&zone, 15, false).unwrap();
    let bytes = response(&request, &[record(&zone, 15, &[0, 0, 0])], 0);
    assert!(matches!(
        parse(&request, &bytes, &zone, 15, true).unwrap().answers[0].value,
        Value::Mx(0, _)
    ));
}

#[test]
fn udp_record_inventory_retains_denial_codes_without_inventing_answers() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let server = std::thread::spawn(move || {
        let mut bytes = [0; 8192];
        for code in [0, 3, 5] {
            let (length, peer) = socket.recv_from(&mut bytes).unwrap();
            assert_eq!(bytes[2] & 1, 0);
            socket
                .send_to(&response(&bytes[..length], &[], code), peer)
                .unwrap();
        }
    });
    let row = records(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        "example.test",
        &["MX".into(), "TXT".into(), "CNAME".into()],
        true,
        Duration::from_millis(500),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(row.status, "observed");
    assert!(row.details["TXT"][0].contains("RCODE=3"));
    assert!(row.details["CNAME"][0].contains("RCODE=5"));
    assert!(crate::protocol_checks::validate(&[row]));
}
fn encoded(name: &Name) -> Vec<u8> {
    let mut out = vec![];
    for label in name {
        out.push(label.len() as u8);
        out.extend(label);
    }
    out.push(0);
    out
}
fn record(name: &Name, kind: u16, body: &[u8]) -> Vec<u8> {
    let mut out = encoded(name);
    out.extend(kind.to_be_bytes());
    out.extend([0, 1, 0, 0, 0, 60]);
    out.extend((body.len() as u16).to_be_bytes());
    out.extend(body);
    out
}
fn response(request: &[u8], answers: &[Vec<u8>], code: u8) -> Vec<u8> {
    let mut at = 12;
    crate::native_dnssd::name(request, &mut at).unwrap();
    at += 4;
    let mut out = request[..at].to_vec();
    out[2] = 0x84;
    out[3] = code;
    out[6..8].copy_from_slice(&(answers.len() as u16).to_be_bytes());
    out[10..12].fill(0);
    for answer in answers {
        out.extend(answer);
    }
    out
}
fn soa(zone: &Name) -> Vec<u8> {
    let mut body = encoded(&owner("ns.example.test"));
    body.extend(encoded(&owner("hostmaster.example.test")));
    for number in [42u32, 3600, 600, 86400, 60] {
        body.extend(number.to_be_bytes());
    }
    record(zone, 6, &body)
}
#[test]
fn explicit_zone_validation_excludes_implicit_guesses_addresses_and_injection() {
    for zone in ["example.test", "EXAMPLE.test.", ""] {
        assert!(validate_zone(zone).is_ok());
    }
    for zone in [
        "localhost",
        "127.0.0.1",
        "a..test",
        "_ldap.test",
        "a.test/path",
        "a.test\r\n",
        "-a.test",
        "é.test",
    ] {
        assert!(validate_zone(zone).is_err());
    }
    let options = crate::advanced::Options {
        dns_zone: "example.test".into(),
        extended_checks: false,
        ..Default::default()
    };
    assert!(crate::advanced::validate(&options).is_err());
}
#[test]
fn exact_question_ids_whole_packets_and_backward_only_compression_are_required() {
    let zone = owner("example.test");
    let request = query(&zone, 1, false).unwrap();
    let good = response(&request, &[record(&zone, 1, &[192, 0, 2, 5])], 0);
    assert_eq!(
        parse(&request, &good, &zone, 1, true)
            .unwrap()
            .answers
            .len(),
        1
    );
    for length in 0..good.len() {
        assert!(parse(&request, &good[..length], &zone, 1, true).is_err());
    }
    let mut wrong = good.clone();
    wrong[0] ^= 1;
    assert!(parse(&request, &wrong, &zone, 1, true).is_err());
    let mut wrong = good.clone();
    wrong.push(0);
    assert!(parse(&request, &wrong, &zone, 1, true).is_err());
    let mut wrong = good;
    wrong[12..14].copy_from_slice(&[0xc0, 12]);
    assert!(parse(&request, &wrong, &zone, 1, true).is_err());
}
#[test]
fn all_eight_profiles_use_only_pinned_peer_nonrecursive_queries_and_fixed_prefixes() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let zone = owner("example.test");
        for index in 0..15 {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut size = [0; 2];
            socket.read_exact(&mut size).unwrap();
            let mut request = vec![0; u16::from_be_bytes(size) as usize];
            socket.read_exact(&mut request).unwrap();
            assert_eq!(&request[2..4], &[0, 0]);
            let mut at = 12;
            let name = crate::native_dnssd::name(&request, &mut at).unwrap();
            let kind = word(&request, at).unwrap();
            let expected = [1, 28, 6, 2, 33, 33, 33, 33, 1, 12, 1, 252, 47, 51, 50];
            // Twelve existing scoped requests plus one NSEC and two NSEC3 questions.
            if index >= 15 {
                panic!("unexpected target expansion");
            }
            assert_eq!(kind, expected[index]);
            if (4..8).contains(&index) {
                assert!(name.ends_with(&zone));
                assert_eq!(name.len(), zone.len() + 2);
            }
            let answers = match kind {
                1 => vec![record(&name, 1, &[127, 0, 0, 1])],
                28 => vec![record(
                    &name,
                    28,
                    &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                )],
                6 => vec![soa(&zone)],
                2 => vec![record(&zone, 2, &encoded(&owner("ns.example.test")))],
                33 => {
                    let mut data = vec![0, 0, 0, 100, 1, 133];
                    data.extend(encoded(&owner("dc.example.test")));
                    vec![record(&name, 33, &data)]
                }
                12 => vec![record(&name, 12, &encoded(&owner("ns.example.test")))],
                252 => vec![soa(&zone), record(&zone, 1, &[192, 0, 2, 9]), soa(&zone)],
                47 => {
                    assert_eq!(name, zone);
                    let mut data = encoded(&zone);
                    data.extend([0, 6, 0, 0, 0, 0, 0, 1]);
                    vec![record(&zone, 47, &data)]
                }
                51 => {
                    assert_eq!(name, zone);
                    vec![record(&zone, 51, &[1, 0, 0, 0, 0])]
                }
                50 => {
                    assert_eq!(name[0], b"jbas736chung3bb701jkjdhqkqlhvug7");
                    assert_eq!(&name[1..], zone.as_slice());
                    let mut data = vec![1, 0, 0, 0, 0, 20];
                    data.extend([
                        0x9a, 0xd5, 0xc3, 0x8c, 0xcc, 0x8f, 0xaf, 1, 0xad, 0x67, 0, 0x67, 0x49,
                        0xb6, 0x3a, 0xa6, 0xab, 0x1f, 0xfa, 7,
                    ]);
                    data.extend([0, 1, 0x62]);
                    vec![record(&name, 50, &data)]
                }
                _ => panic!("unexpected query"),
            };
            let mut reply = response(&request, &answers, 0);
            if index == 8 {
                assert_eq!(&request[request.len() - 7..], &[0, 1, 24, 0, 192, 0, 2]);
                reply[11] = 1;
                reply.extend([
                    0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 11, 0, 8, 0, 7, 0, 1, 24, 0, 192, 0, 2,
                ]);
            }
            socket
                .write_all(&(reply.len() as u16).to_be_bytes())
                .unwrap();
            socket.write_all(&reply).unwrap();
        }
    });
    let rows = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        "example.test",
        Duration::from_secs(1),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(rows.len(), 8);
    assert!(rows.iter().all(|r| r.status == "observed"), "{:?}", rows);
    assert!(crate::protocol_checks::validate(&rows));
    assert!(rows[1].details["SOA primary listed in selected NS answer"][0] == "true");
    assert!(rows[4].details["Selected-peer confirmation"][0].ends_with("true"));
    assert!(rows[5].details["Transfer response"][0].starts_with("Matching opening/closing"));
}
#[test]
fn echoed_ecs_must_match_fixed_documentation_prefix() {
    let zone = owner("example.test");
    let request = query(&zone, 1, true).unwrap();
    let mut reply = response(&request, &[], 0);
    reply[11] = 1;
    reply.extend([
        0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 11, 0, 8, 0, 7, 0, 1, 24, 25, 192, 0, 2,
    ]);
    assert!(parse(&request, &reply, &zone, 1, true).is_err());
    let len = reply.len();
    reply[len - 4] = 0;
    assert!(parse(&request, &reply, &zone, 1, true).is_ok());
    reply[len - 1] = 3;
    assert!(parse(&request, &reply, &zone, 1, true).is_err());
}
#[test]
fn disabled_and_cancelled_zone_checks_send_no_query() {
    let endpoint = Endpoint {
        address: "127.0.0.1:9".parse().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    };
    assert!(run(endpoint, "", Duration::from_secs(1), &mut || true).is_empty());
    let rows = run(
        endpoint,
        "example.test",
        Duration::from_secs(1),
        &mut || false,
    );
    assert_eq!(rows.len(), 8);
    assert!(rows.iter().all(|r| r.status == "not_assessed"));
}

#[test]
fn zone_transfer_requires_matching_apex_boundaries_and_never_accepts_foreign_owners() {
    for variant in 0..4 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut size = [0; 2];
            socket.read_exact(&mut size).unwrap();
            let mut request = vec![0; u16::from_be_bytes(size) as usize];
            socket.read_exact(&mut request).unwrap();
            let zone = owner("example.test");
            let mut ending = soa(&zone);
            if variant == 1 {
                let last = ending.len() - 1;
                ending[last] ^= 1;
            }
            let answers = match variant {
                0 => vec![soa(&zone)],
                1 => vec![soa(&zone), ending],
                2 => vec![
                    soa(&zone),
                    record(&owner("foreign.test"), 1, &[192, 0, 2, 5]),
                    ending,
                ],
                _ => vec![],
            };
            let reply = response(&request, &answers, if variant == 3 { 5 } else { 0 });
            socket
                .write_all(&(reply.len() as u16).to_be_bytes())
                .unwrap();
            socket.write_all(&reply).unwrap();
        });
        let result = axfr(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            &owner("example.test"),
            Instant::now() + Duration::from_secs(1),
            &mut || true,
        );
        server.join().unwrap();
        if variant == 3 {
            assert!(
                result.unwrap()["Transfer response"][0].contains("code 5; no transfer inventory")
            );
        } else {
            assert!(result.is_err());
        }
    }
}
#[test]
fn zone_transfer_supports_correlated_multiframe_soa_boundaries_with_optional_later_question() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut size = [0; 2];
        socket.read_exact(&mut size).unwrap();
        let mut request = vec![0; u16::from_be_bytes(size) as usize];
        socket.read_exact(&mut request).unwrap();
        let zone = owner("example.test");
        let first = response(
            &request,
            &[soa(&zone), record(&zone, 1, &[192, 0, 2, 5])],
            0,
        );
        socket
            .write_all(&(first.len() as u16).to_be_bytes())
            .unwrap();
        socket.write_all(&first).unwrap();
        let mut second = request[..12].to_vec();
        second[2] = 0x84;
        second[3] = 0;
        second[4..6].fill(0);
        second[6..8].copy_from_slice(&1u16.to_be_bytes());
        second.extend(soa(&zone));
        socket
            .write_all(&(second.len() as u16).to_be_bytes())
            .unwrap();
        socket.write_all(&second).unwrap();
    });
    let result = axfr(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        &owner("example.test"),
        Instant::now() + Duration::from_secs(1),
        &mut || true,
    )
    .unwrap();
    server.join().unwrap();
    assert!(result["Transfer response"][0].contains("3 records"));
}
