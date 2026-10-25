// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::UdpSocket;
fn labels(value: &str) -> Name {
    value
        .split('.')
        .map(|part| part.as_bytes().to_vec())
        .collect()
}
fn wire_name(value: &Name) -> Vec<u8> {
    let mut output = Vec::new();
    for part in value {
        output.push(part.len() as u8);
        output.extend(part);
    }
    output.push(0);
    output
}
fn rr(owner: &Name, kind: u16, body: &[u8], alive: bool) -> Vec<u8> {
    let mut out = wire_name(owner);
    out.extend(kind.to_be_bytes());
    out.extend(1u16.to_be_bytes());
    out.extend(if alive { 10u32 } else { 0u32 }.to_be_bytes());
    out.extend((body.len() as u16).to_be_bytes());
    out.extend(body);
    out
}
fn response(question: &[u8], answers: Vec<Vec<u8>>, additional: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = question[..2].to_vec();
    out.extend([0x84, 0, 0, 1]);
    out.extend((answers.len() as u16).to_be_bytes());
    out.extend([0, 0]);
    out.extend((additional.len() as u16).to_be_bytes());
    out.extend(&question[12..]);
    for record in answers.into_iter().chain(additional) {
        out.extend(record);
    }
    out
}
fn instance(owner: &Name, id: &[u8]) -> Name {
    std::iter::once(id.to_vec()).chain(owner.clone()).collect()
}
fn srv(owner: &Name, port: u16, alive: bool) -> Vec<u8> {
    let mut body = vec![0, 2, 0, 3];
    body.extend(port.to_be_bytes());
    body.extend(wire_name(&labels("PRIVATE-host.local")));
    rr(owner, 33, &body, alive)
}
fn assert_report(observation: &UdpObservation) {
    assert!(
        crate::advanced::validate_report(&crate::advanced::Report {
            udp: vec![observation.clone()],
            ..Default::default()
        })
        .is_ok()
    );
    assert!(
        !serde_json::to_string(observation)
            .unwrap()
            .contains("PRIVATE")
    );
}
#[test]
fn dnssd_raw_labels_correlated_questions_compression_and_additional_scope_preserve_metadata() {
    let owner = labels("_http._tcp.local");
    let question = query(&owner, 0x1234);
    assert_eq!(&question[..12], &[0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    let first = instance(&owner, b"PRIVATE.instance.with.dots");
    let unrelated = instance(&owner, b"PRIVATE-unrelated");
    let mut txt = vec![17];
    txt.extend(b"token=PRIVATE_TXT");
    let mut answer = rr(&owner, 12, &wire_name(&first), true);
    // Use an independent backward pointer to the echoed owner for this PTR RR owner.
    answer.splice(..wire_name(&owner).len(), [0xc0, 12]);
    let bytes = response(
        &question,
        vec![answer],
        vec![
            srv(&first, 8080, true),
            srv(&unrelated, 9999, true),
            rr(&first, 16, &txt, true),
        ],
    );
    let rows = parse(&bytes, &owner, 0x1234).unwrap();
    let records = instance_summary(&rows, &owner);
    let text = serde_json::to_string(&records).unwrap();
    assert!(text.contains("1 distinct matching"));
    assert!(text.contains("8080/2/3"));
    assert!(text.contains("1 TXT records/1 strings"));
    assert!(!text.contains("9999"));
    assert!(!text.contains("PRIVATE"));
    for end in 0..bytes.len() {
        assert!(
            parse(&bytes[..end], &owner, 0x1234).is_err(),
            "truncated {end}"
        );
    }
    assert!(parse(&bytes, &owner, 0x1235).is_err());
    assert!(parse(&bytes, &labels("_ssh._tcp.local"), 0x1234).is_err());
}
#[test]
fn dnssd_strict_dns_framing_rejects_truncation_flags_pointers_and_rdata_trailing_bytes() {
    let question = query(&meta(), 42);
    let advertised = labels("_http._tcp.local");
    let bytes = response(
        &question,
        vec![rr(&meta(), 12, &wire_name(&advertised), true)],
        vec![],
    );
    for flags in [0x8600u16, 0x8403, 0x8500, 0x0400, 0x8c00] {
        let mut invalid = bytes.clone();
        invalid[2..4].copy_from_slice(&flags.to_be_bytes());
        assert!(parse(&invalid, &meta(), 42).is_err());
    }
    let mut extra = bytes.clone();
    extra.push(0);
    assert!(parse(&extra, &meta(), 42).is_err());
    let mut body = wire_name(&advertised);
    body.push(1);
    assert!(
        parse(
            &response(&question, vec![rr(&meta(), 12, &body, true)], vec![]),
            &meta(),
            42
        )
        .is_err()
    );
    for pointer in [[0xc0, 0x0c], [0xc0, 0xff], [0xc0, 0]] {
        let mut invalid = bytes.clone();
        invalid[12..14].copy_from_slice(&pointer);
        assert!(parse(&invalid, &meta(), 42).is_err());
    }
    let mut flush = rr(&meta(), 12, &wire_name(&advertised), true);
    let at = wire_name(&meta()).len() + 2;
    flush[at] = 0x80;
    assert!(parse(&response(&question, vec![flush], vec![]), &meta(), 42).is_err());
    let mut invalid = bytes.clone();
    invalid[6..8].copy_from_slice(&65u16.to_be_bytes());
    assert!(parse(&invalid, &meta(), 42).is_err());
    assert!(
        parse(
            &response(
                &question,
                vec![],
                vec![rr(&advertised, 16, &[5, 1, 2], true)]
            ),
            &meta(),
            42
        )
        .is_err()
    );
    assert!(
        parse(
            &response(
                &question,
                vec![],
                vec![rr(&advertised, 33, &[0, 0, 0, 0, 0, 80, 0, 1], true)]
            ),
            &meta(),
            42
        )
        .is_err()
    );
}
#[test]
fn dnssd_supported_local_service_types_and_goodbye_records_do_not_expand_lookup_names() {
    for value in ["_http._tcp.local", "_ipp._tcp.local", "_123a._udp.local"] {
        assert!(service(&labels(value)).is_some());
    }
    for value in [
        "_http._tcp.other",
        "_http._tcp.evil.local",
        "_http._other.local",
        "_no--name._tcp.local",
        "_123._tcp.local",
        "_abcdefghijklmnop._tcp.local",
    ] {
        assert!(service(&labels(value)).is_none());
    }
    let mut dotted = labels("_http._tcp.local");
    dotted[0] = b"_http._tcp".to_vec();
    assert!(service(&dotted).is_none());
    let question = query(&meta(), 1);
    let rows = parse(
        &response(
            &question,
            vec![
                rr(&meta(), 12, &wire_name(&labels("_http._tcp.local")), false),
                rr(&meta(), 12, &wire_name(&labels("_http._tcp.other")), true),
            ],
            vec![],
        ),
        &meta(),
        1,
    )
    .unwrap();
    let (types, omitted) = types(&rows);
    assert!(types.is_empty());
    assert_eq!(omitted, 1);
}
#[test]
fn dnssd_legacy_srv_targets_must_be_uncompressed_and_empty_txt_needs_one_empty_string() {
    let owner = labels("_http._tcp.local");
    let question = query(&owner, 44);
    let target = instance(&owner, b"PRIVATE-instance");
    let empty = response(&question, vec![], vec![rr(&target, 16, &[], true)]);
    assert!(parse(&empty, &owner, 44).is_err());
    let valid = response(&question, vec![], vec![rr(&target, 16, &[0], true)]);
    assert!(parse(&valid, &owner, 44).is_ok());
    let compressed = response(
        &question,
        vec![],
        vec![rr(&target, 33, &[0, 0, 0, 0, 0, 80, 0xc0, 12], true)],
    );
    assert!(parse(&compressed, &owner, 44).is_err());
    let plain = response(&question, vec![], vec![srv(&target, 80, true)]);
    assert!(parse(&plain, &owner, 44).is_ok());
}
fn udp_fixture(mode: usize, exclude_printers: bool) -> UdpObservation {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut buffer = [0; 8192];
        let (size, client) = socket.recv_from(&mut buffer).unwrap();
        let question = &buffer[..size];
        let mut at = 12;
        assert_eq!(name(question, &mut at).unwrap(), meta());
        assert_eq!(&question[2..12], &[0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&question[at..], &[0, 12, 0, 1]);
        let types = if mode == 2 {
            Vec::new()
        } else if mode == 3 {
            (0..12)
                .map(|i| labels(&format!("_svc{i}._tcp.local")))
                .collect()
        } else {
            vec![
                labels("_ipp._tcp.local"),
                labels("_http._tcp.local"),
                labels("_ssh._tcp.local"),
            ]
        };
        let answers = types
            .iter()
            .map(|owner| rr(&meta(), 12, &wire_name(owner), true))
            .collect();
        let mut reply = response(question, answers, vec![]);
        if mode == 4 {
            reply[1] ^= 1;
        }
        socket.send_to(&reply, client).unwrap();
        if mode != 4 {
            for owner in types
                .iter()
                .filter(|name| !exclude_printers || !printer(name))
                .take(8)
            {
                let (size, peer) = socket.recv_from(&mut buffer).unwrap();
                assert_eq!(peer, client);
                let question = &buffer[..size];
                let mut at = 12;
                assert_eq!(name(question, &mut at).unwrap(), *owner);
                assert_eq!(&question[at..], &[0, 12, 0, 1]);
                assert_eq!(&question[2..4], &[0, 0]);
                if mode == 1 && owner == &labels("_ssh._tcp.local") {
                    let mut malformed = response(question, vec![], vec![]);
                    malformed[2] |= 2;
                    socket.send_to(&malformed, client).unwrap();
                    continue;
                }
                let target = instance(owner, b"PRIVATE-instance");
                let answers = vec![rr(owner, 12, &wire_name(&target), true)];
                socket
                    .send_to(
                        &response(
                            question,
                            answers,
                            vec![
                                srv(&target, 8080, true),
                                rr(&target, 16, b"\x07PRIVATE", true),
                            ],
                        ),
                        client,
                    )
                    .unwrap();
            }
        }
        assert!(
            socket.recv_from(&mut buffer).is_err(),
            "no extra instance, host, application, printer or ninth type request"
        );
    });
    let observation = probe_on(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        exclude_printers,
        Duration::from_millis(400),
        &mut || true,
    );
    server.join().unwrap();
    assert_report(&observation);
    observation
}
#[test]
fn dnssd_two_stage_unicast_limits_printer_exclusion_and_partial_failures_are_independent() {
    for mode in 0..5 {
        let observation = udp_fixture(mode, true);
        assert_eq!(
            observation.status,
            if mode == 4 { "unknown" } else { "responded" }
        );
        if mode <= 1 {
            assert!(
                observation
                    .records
                    .iter()
                    .any(|r| r.name == "coverage" && r.value.contains("1 printer types excluded"))
            );
            assert!(
                observation
                    .records
                    .iter()
                    .any(|r| r.name == "srv_parameter_advertisements" && r.value.contains("8080"))
            );
            assert!(
                observation
                    .records
                    .iter()
                    .any(|r| r.name == "instance_assessment")
                    == (mode == 1)
            );
        }
        if mode == 3 {
            assert!(
                observation.records.iter().any(|r| r.name == "coverage"
                    && r.value.contains("4 other supported types not queried"))
            );
        }
    }
    let observation = udp_fixture(0, false);
    assert!(
        observation
            .records
            .iter()
            .any(|r| r.name == "service_type" && r.value == "_ipp._tcp.local")
    );
}
#[test]
fn dnssd_cancellation_multicast_and_tls_do_not_send_requests() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let endpoint = Endpoint {
        address: socket.local_addr().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    };
    let cancelled = probe_on(endpoint, false, Duration::from_millis(100), &mut || false);
    assert!(cancelled.records[0].value.contains("cancelled"));
    for endpoint in [
        Endpoint {
            tls: true,
            ..endpoint
        },
        Endpoint {
            address: "224.0.0.251:5353".parse().unwrap(),
            ..endpoint
        },
    ] {
        assert_eq!(
            probe_on(endpoint, false, Duration::from_millis(100), &mut || true).status,
            "unknown"
        );
    }
    assert!(socket.recv_from(&mut [0; 64]).is_err());
}
