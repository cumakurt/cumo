// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
const ID: &str = "urn:uuid:ebebebeb-1234-4567-89ab-000000000000";
fn matched(index: usize) -> String {
    format!(
        "<d:ProbeMatch><a:EndpointReference><a:Address>urn:uuid:00000000-0000-4000-8000-{index:012x}</a:Address></a:EndpointReference><d:Types xmlns:p=\"urn:fixture:device\">p:Device p:Printer p:Scanner p:Hidden</d:Types><d:Scopes>urn:PRIVATE:room urn:PRIVATE:user</d:Scopes><d:XAddrs>http://192.0.2.44/PRIVATE?token=PRIVATE</d:XAddrs><d:MetadataVersion>7</d:MetadataVersion></d:ProbeMatch>"
    )
}
fn response(profile: Profile, id: &str, matches: &str) -> String {
    format!(
        "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:a=\"{}\" xmlns:d=\"{}\"><s:Header><a:Action>{}/ProbeMatches</a:Action><a:MessageID>urn:PRIVATE:message</a:MessageID><a:RelatesTo>{id}</a:RelatesTo><a:To>{}</a:To><d:AppSequence InstanceId=\"4\" MessageNumber=\"8\" SequenceId=\"urn:PRIVATE:sequence\"/></s:Header><s:Body><d:ProbeMatches>{matches}</d:ProbeMatches></s:Body></s:Envelope>",
        profile.addressing, profile.discovery, profile.discovery, profile.anonymous
    )
}
fn assert_records(records: &[Record]) {
    let report = UdpObservation {
        port: 3702,
        status: "responded".into(),
        protocol: "WS-Discovery".into(),
        records: records.to_vec(),
        evidence: String::new(),
    };
    assert!(
        crate::advanced::validate_report(&crate::advanced::Report {
            udp: vec![report],
            ..Default::default()
        })
        .is_ok()
    );
    assert!(!serde_json::to_string(records).unwrap().contains("PRIVATE"));
}
#[test]
fn correlated_descriptions_expand_types_and_discard_private_identities_addresses_and_scopes() {
    for profile in PROFILES {
        let valid = response(profile, ID, &[matched(1), matched(2)].concat());
        let records = decode(valid.as_bytes(), profile, ID).unwrap();
        assert_records(&records);
        assert!(
            records
                .iter()
                .any(|r| r.name == "validated_match_count" && r.value == "2")
        );
        assert!(
            records
                .iter()
                .any(|r| r.name == "match_1_type_1" && r.value == "{urn:fixture:device}Device")
        );
        assert!(
            records
                .iter()
                .any(|r| r.name == "match_2_unique_type_count" && r.value == "4")
        );
        assert!(!records.iter().any(|r| r.name.ends_with("type_4")));
        for end in 0..valid.len() {
            assert!(
                decode(&valid.as_bytes()[..end], profile, ID).is_err(),
                "truncated {end}"
            );
        }
        assert!(decode(valid.as_bytes(), profile, "urn:uuid:unrelated").is_err());
        let empty = decode(response(profile, ID, "").as_bytes(), profile, ID).unwrap();
        assert!(
            empty
                .iter()
                .any(|r| r.name == "validated_match_count" && r.value == "0")
        );
        let spaced = valid
            .replace("p:Device p:Printer", "p:Device\n p:Printer")
            .replace(
                "urn:PRIVATE:room urn:PRIVATE:user",
                "urn:PRIVATE:room\n urn:PRIVATE:user",
            );
        assert!(decode(spaced.as_bytes(), profile, ID).is_ok());
    }
}
#[test]
fn schema_namespaces_headers_and_unsigned_values_require_complete_unambiguous_framing() {
    let profile = PROFILES[0];
    let valid = response(profile, ID, &matched(1));
    for invalid in [
        valid.replace("http://www.w3.org/2003/05/soap-envelope", "urn:wrong:soap"),
        valid.replace(profile.addressing, PROFILES[1].addressing),
        valid.replace("/ProbeMatches</a:Action>", "/Hello</a:Action>"),
        valid.replace("<a:RelatesTo>", "<a:RelatesTo>wrong"),
        valid.replace(
            "</s:Header>",
            "<a:RelatesTo>urn:PRIVATE</a:RelatesTo></s:Header>",
        ),
        valid.replace("<d:ProbeMatches>", "<d:ProbeMatches/><d:ProbeMatches>"),
        valid.replace("</s:Header>", "<d:Security>PRIVATE</d:Security></s:Header>"),
        valid.replace("InstanceId=\"4\"", "InstanceId=\"4294967296\""),
        valid.replace("<d:MetadataVersion>7", "<d:MetadataVersion>-1"),
        valid.replace("<d:MetadataVersion>7</d:MetadataVersion>", ""),
        valid.replace("p:Device", "missing:Device"),
        valid.replace(
            "<s:Envelope",
            "<!DOCTYPE s [<!ENTITY e SYSTEM 'file:///PRIVATE'>]><s:Envelope",
        ),
    ] {
        assert!(decode(invalid.as_bytes(), profile, ID).is_err());
    }
    assert!(decode(valid.as_bytes(), PROFILES[1], ID).is_err());
}
#[test]
fn later_invalid_or_excessive_matches_preserve_completed_records_with_explicit_incomplete_coverage()
{
    let profile = PROFILES[1];
    for matches in [
        [matched(1), matched(1)].concat(),
        [matched(1), matched(2).replace("p:Device", "unbound:Device")].concat(),
        (0..17).map(|index| format!("<d:ProbeMatch><a:EndpointReference><a:Address>urn:fixture:{index}</a:Address></a:EndpointReference><d:MetadataVersion>0</d:MetadataVersion></d:ProbeMatch>")).collect::<String>(),
    ] {
        let records = decode(response(profile, ID, &matches).as_bytes(), profile, ID).unwrap();
        assert_records(&records);
        assert!(records.iter().any(|r| r.name == "coverage" && r.value.starts_with("Incomplete")));
        assert!(records.iter().any(|r| r.name == "remaining_match_assessment"));
        assert!(records.iter().any(|r| r.name == "validated_match_count" && matches!(r.value.as_str(), "1" | "16")));
        assert!(!records.iter().any(|r| r.name.starts_with("match_5_")));
    }
}
#[test]
fn two_fresh_unicast_profiles_reject_wrong_peer_and_nonce_and_preserve_one_failed_profile() {
    use std::net::UdpSocket;
    for second_fails in [false, true] {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let address = socket.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut bytes = [0; 8192];
            let mut ids = BTreeSet::new();
            for (index, profile) in PROFILES.into_iter().enumerate() {
                let (length, peer) = socket.recv_from(&mut bytes).unwrap();
                let text = std::str::from_utf8(&bytes[..length]).unwrap();
                assert!(!text.contains("Resolve"));
                assert!(!text.contains("http://192.0.2.44"));
                assert!(text.contains(if index == 0 {
                    "http://schemas.xmlsoap.org/ws/2005/04/discovery"
                } else {
                    "http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01"
                }));
                let root = crate::native_xml::parse(&bytes[..length]).unwrap();
                let header = required(&root, SOAP, "Header").unwrap();
                let id =
                    scalar(required(header, profile.addressing, "MessageID").unwrap()).unwrap();
                assert_eq!(id.len(), 45);
                assert!(id.starts_with("urn:uuid:"));
                assert_eq!(id.as_bytes()[23], b'4');
                assert!(ids.insert(id.to_owned()));
                let probe = required(
                    required(&root, SOAP, "Body").unwrap(),
                    profile.discovery,
                    "Probe",
                )
                .unwrap();
                assert_eq!(probe.children.len(), if index == 0 { 1 } else { 0 });
                if index == 0 {
                    assert_eq!(
                        required(probe, profile.discovery, "Types")
                            .unwrap()
                            .expanded_name("p:Device"),
                        Some(("http://schemas.xmlsoap.org/ws/2006/02/devprof", "Device"))
                    );
                }
                let reply = response(profile, id, &matched(1));
                // A complete correlated reply from another source socket must be ignored.
                UdpSocket::bind("127.0.0.1:0")
                    .unwrap()
                    .send_to(reply.as_bytes(), peer)
                    .unwrap();
                let wrong = response(profile, "urn:uuid:wrong-request", &matched(2));
                socket.send_to(wrong.as_bytes(), peer).unwrap();
                if index == 1 && second_fails {
                    socket.send_to(wrong.as_bytes(), peer).unwrap();
                    socket.send_to(wrong.as_bytes(), peer).unwrap();
                } else {
                    socket.send_to(reply.as_bytes(), peer).unwrap();
                }
            }
            socket
                .set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
            assert!(socket.recv_from(&mut bytes).is_err());
        });
        let observation = probe_on(
            Endpoint {
                address,
                host: "selected.invalid",
                interface: "",
                tls: false,
            },
            Duration::from_secs(1),
            &mut || true,
        );
        server.join().unwrap();
        assert_eq!(observation.status, "responded");
        assert_eq!(observation.protocol, "WS-Discovery");
        assert!(observation.evidence.len() <= 1024);
        assert_records(&observation.records);
        assert_eq!(
            observation
                .records
                .iter()
                .filter(|r| r.name == "validated_match_count")
                .count(),
            if second_fails { 1 } else { 2 }
        );
        assert_eq!(
            observation
                .records
                .iter()
                .any(|r| r.name == "profile_assessment"),
            second_fails
        );
    }
}
#[test]
fn non_unicast_tls_cancellation_and_printer_exclusion_send_no_discovery_datagrams() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let endpoint = Endpoint {
        address: socket.local_addr().unwrap(),
        host: "selected.invalid",
        interface: "",
        tls: false,
    };
    assert_eq!(
        probe_on(endpoint, Duration::from_secs(1), &mut || false).status,
        "unknown"
    );
    for address in [
        "239.255.255.250:3702",
        "255.255.255.255:3702",
        "[ff02::c]:3702",
        "[::]:3702",
    ] {
        assert_eq!(
            probe_on(
                Endpoint {
                    address: address.parse().unwrap(),
                    ..endpoint
                },
                Duration::from_secs(1),
                &mut || panic!("must reject before transport")
            )
            .status,
            "unknown"
        );
    }
    assert_eq!(
        probe_on(
            Endpoint {
                tls: true,
                ..endpoint
            },
            Duration::from_secs(1),
            &mut || panic!("unsupported TLS must not connect")
        )
        .status,
        "unknown"
    );
    let excluded = crate::native_udp::probe_on(
        Endpoint {
            address: "127.0.0.1:3702".parse().unwrap(),
            ..endpoint
        },
        &crate::advanced::Options {
            extended_checks: true,
            exclude_printers: true,
            ..Default::default()
        },
        Duration::from_secs(1),
        &mut || panic!("excluded printer candidate must not enter transport"),
    );
    assert_eq!(excluded.protocol, "UDP (excluded)");
    assert!(socket.recv_from(&mut [0; 16]).is_err());
}
