// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
const COMMUNITY: &str = "FIXTURE_COMMUNITY_DO_NOT_PERSIST";
fn packet(id: u32, bindings: &[(Oid, Value)]) -> Vec<u8> {
    let mut list = Vec::new();
    for (oid, value) in bindings {
        let mut binding = encode_oid(oid);
        binding.extend(match value {
            Value::Text(s) => tlv(4, s.as_bytes()),
            Value::Number(n) => integer(u32::try_from(*n).unwrap()),
            Value::End => tlv(130, &[]),
            Value::Ignored => tlv(6, &[0, 0]),
        });
        list.extend(tlv(48, &binding));
    }
    let mut body = integer(id);
    body.extend(integer(0));
    body.extend(integer(0));
    body.extend(tlv(48, &list));
    let mut message = integer(1);
    message.extend(tlv(4, COMMUNITY.as_bytes()));
    message.extend(tlv(162, &body));
    tlv(48, &message)
}
fn request_id(bytes: &[u8], bulk: bool) -> u32 {
    let mut root = Ber { bytes, at: 0 };
    let mut msg = Ber {
        bytes: root.take(48).unwrap(),
        at: 0,
    };
    assert_eq!(number(msg.take(2).unwrap()), Some(1));
    assert_eq!(msg.take(4).unwrap(), COMMUNITY.as_bytes());
    let mut pdu = Ber {
        bytes: msg.take(if bulk { 165 } else { 160 }).unwrap(),
        at: 0,
    };
    let id = number(pdu.take(2).unwrap()).unwrap();
    assert_eq!(number(pdu.take(2).unwrap()), Some(0));
    assert_eq!(number(pdu.take(2).unwrap()), Some(if bulk { 8 } else { 0 }));
    id as u32
}
fn values(profile: &Profile) -> Vec<(Oid, Value)> {
    profile
        .columns
        .iter()
        .map(|column| {
            let mut oid = profile.root.to_vec();
            oid.push(*column);
            if profile.text_column == 0 {
                oid.extend([127, 0, 0, 1, 2525, 0, 0, 0, 0, 0]);
            } else if profile.root.starts_with(&[1, 3, 6, 1, 4, 1, 77]) {
                oid.extend([7, 70, 105, 120, 116, 117, 114, 101]);
            } else {
                oid.push(7);
            }
            (
                oid,
                if *column == profile.text_column {
                    Value::Text(
                        if profile.root.starts_with(&[1, 3, 6, 1, 4, 1, 77]) {
                            "Fixture"
                        } else {
                            "Fixture advertisement"
                        }
                        .into(),
                    )
                } else {
                    Value::Number(1)
                },
            )
        })
        .collect()
}
#[test]
fn fresh_successful_snmp_audit_collects_fixed_metadata_without_replaying_credentials() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut buffer = [0; 8192];
        let (size, peer) = socket.recv_from(&mut buffer).unwrap();
        let id = request_id(&buffer[..size], false);
        socket
            .send_to(
                &packet(
                    id,
                    &[(
                        vec![1, 3, 6, 1, 2, 1, 1, 1, 0],
                        Value::Text("Fixture system description".into()),
                    )],
                ),
                peer,
            )
            .unwrap();
        for profile in &PROFILES {
            let (size, same) = socket.recv_from(&mut buffer).unwrap();
            assert_eq!(same, peer);
            let id = request_id(&buffer[..size], true);
            socket.send_to(&packet(id, &values(profile)), peer).unwrap();
        }
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        assert!(socket.recv_from(&mut buffer).is_err());
    });
    let probe = crate::advanced::UdpObservation {
        port: address.port(),
        status: "responded".into(),
        protocol: "SNMPv3".into(),
        ..Default::default()
    };
    let service = crate::auth::snmp_udp_service(&probe).unwrap();
    let config = crate::auth::AuditConfig {
        enabled: true,
        factory_defaults: false,
        dictionary_source: "custom".into(),
        protocols: vec!["snmp".into()],
        usernames: vec!["fixture_user".into()],
        passwords: vec![COMMUNITY.into()],
        max_attempts: 1,
        delay_ms: 2000,
        ..Default::default()
    };
    let (report, rows) = crate::auth::audit_service_with_evidence(
        "127.0.0.1",
        &service,
        &config,
        &BTreeMap::new(),
        &|| true,
        &|_, _| {},
    );
    let accepted = !report.matches.is_empty();
    let served = server.join();
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    served.unwrap();
    assert!(accepted);
    assert_eq!(rows.len(), 8);
    assert!(rows.iter().all(|row| row.status == "observed"));
    assert!(crate::protocol_checks::validate(&rows));
    assert!(!serde_json::to_string(&rows).unwrap().contains(COMMUNITY));
    assert!(!serde_json::to_string(&rows).unwrap().contains("127.0.0.1"));
}
#[test]
fn snmp_frames_and_column_indexes_reject_forgery_duplicates_bad_types_and_secret_reflection() {
    let good = packet(7, &values(&PROFILES[0]));
    assert!(response(&good, COMMUNITY, 7).is_some());
    for length in 0..good.len() {
        assert!(response(&good[..length], COMMUNITY, 7).is_none());
    }
    assert!(response(&good, COMMUNITY, 8).is_none());
    assert!(response(&good, "wrong", 7).is_none());
    let reflected = packet(
        7,
        &[(
            vec![1, 3, 6, 1, 2, 1, 1, 1, 0],
            Value::Text(COMMUNITY.into()),
        )],
    );
    assert!(matches!(
        response(&reflected, COMMUNITY, 7).unwrap()[0].1,
        Value::Ignored
    ));
    let mut duplicates = values(&PROFILES[0]);
    let mut conflict = duplicates[0].clone();
    conflict.1 = Value::Text("different".into());
    duplicates.push(conflict);
    assert!(project(&PROFILES[0], duplicates).is_none());
    let mut wrong = values(&PROFILES[0]);
    wrong[0].1 = Value::Number(1);
    assert!(project(&PROFILES[0], wrong).is_none());
    let mut wrong = values(&PROFILES[3]);
    wrong[0].0.push(1);
    assert!(project(&PROFILES[3], wrong).is_none());
    for bytes in [
        vec![0x30, 0x80, 0, 0],
        vec![0x30, 0x81, 0x00],
        vec![0x30, 0x82, 0, 0x80],
    ] {
        assert!(response(&bytes, COMMUNITY, 7).is_none());
    }
}
#[test]
fn snmp_partial_views_caps_and_cancellation_do_not_imply_complete_or_empty_tables() {
    for profile in &PROFILES {
        let mut pairs = Vec::new();
        for index in 1..=24 {
            let mut row = values(profile);
            for (oid, value) in &mut row {
                let last = oid.len() - 1;
                if profile.root.starts_with(&[1, 3, 6, 1, 4, 1, 77]) {
                    oid[last] = 64 + index;
                    if let Value::Text(text) = value {
                        *text = format!("Fixtur{}", char::from_u32(64 + index).unwrap());
                    }
                } else {
                    oid[last] = index;
                }
            }
            pairs.extend(row);
        }
        let projected = project(profile, pairs).unwrap();
        assert!(projected.details["Scope and limits"][0].starts_with("24 distinct"));
        assert_eq!(
            projected.details["Returned metadata advertisements"].len(),
            16
        );
        assert!(crate::protocol_checks::validate(&[projected]));
    }
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let rows = run(
        &socket,
        COMMUNITY,
        &[],
        1,
        Instant::now() + Duration::from_secs(1),
        &mut || false,
    );
    assert_eq!(rows.len(), 8);
    assert!(rows.iter().all(|row| row.status == "not_assessed"));
    let mut bytes = [0; 1];
    assert!(socket.recv_from(&mut bytes).is_err());
}

#[test]
fn udp_audit_scope_requires_a_response_and_projection_preserves_state_without_credentials() {
    let mut probe = crate::advanced::UdpObservation {
        port: 161,
        status: "unknown".into(),
        protocol: "SNMPv3".into(),
        ..Default::default()
    };
    assert!(crate::auth::snmp_udp_service(&probe).is_none());
    probe.status = "responded".into();
    let service = crate::auth::snmp_udp_service(&probe).unwrap();
    assert_eq!(service.protocol, "UDP");
    let (report, rows) = crate::auth::audit_service_with_evidence(
        "127.0.0.1",
        &service,
        &crate::auth::AuditConfig::default(),
        &BTreeMap::new(),
        &|| true,
        &|_, _| {},
    );
    assert_eq!(report.attempts, 0);
    assert!(rows.is_empty());
    let rows = vec![project(&PROFILES[0], values(&PROFILES[0])).unwrap()];
    let projected = udp_records(&rows, [1, 1, 0], 64);
    assert!(
        projected
            .iter()
            .any(|record| record.name == "native-snmp-interfaces/status"
                && record.value == "observed")
    );
    assert!(
        !serde_json::to_string(&projected)
            .unwrap()
            .contains(COMMUNITY)
    );
    assert!(udp_records(&rows, [1, 1, 0], 2).len() <= 2);
}

#[test]
fn transport_deduplication_never_turns_an_explicit_snmp_only_selection_into_all_protocols() {
    let only = crate::auth::AuditConfig {
        enabled: true,
        protocols: vec!["snmp".into()],
        ..Default::default()
    };
    let selected = crate::auth::without_snmp(&only);
    assert!(!selected.enabled);
    assert!(selected.protocols.is_empty());
    let all = crate::auth::AuditConfig {
        enabled: true,
        protocols: vec![],
        ..Default::default()
    };
    let selected = crate::auth::without_snmp(&all);
    assert!(selected.enabled);
    assert!(!selected.protocols.is_empty());
    assert!(!selected.protocols.contains(&"snmp".into()));
    let mixed = crate::auth::AuditConfig {
        enabled: true,
        protocols: vec!["snmp".into(), "ssh".into()],
        ..Default::default()
    };
    let selected = crate::auth::without_snmp(&mixed);
    assert!(selected.enabled);
    assert_eq!(selected.protocols, ["ssh"]);
}

#[test]
fn bulk_column_endings_discard_other_syntax_without_erasing_prior_valid_rows() {
    for profile in [&PROFILES[1], &PROFILES[2]] {
        let mut entries = values(profile);
        let mut outside = profile.root.to_vec();
        outside.extend([3, 7]);
        entries.push((outside, Value::Ignored));
        let decoded = response(&packet(7, &entries), COMMUNITY, 7).unwrap();
        let row = project(profile, decoded).unwrap();
        assert_eq!(row.status, "observed");
        assert!(row.details["Scope and limits"][0].contains("1 outside"));
        assert!(crate::protocol_checks::validate(&[row]));
        let end = project(profile, vec![(vec![1, 3, 6, 1, 2, 1], Value::End)]).unwrap();
        assert_eq!(end.status, "not_assessed");
    }
}

#[test]
fn lan_manager_string_indexes_names_and_states_are_checked_without_retaining_paths() {
    for profile in &PROFILES[4..] {
        assert_eq!(
            project(profile, values(profile)).unwrap().status,
            "observed"
        );
        let mut wrong = values(profile);
        wrong[0].0.push(0);
        assert!(project(profile, wrong).is_none());
        let mut wrong = values(profile);
        wrong[0].1 = Value::Text("Different".into());
        assert!(project(profile, wrong).is_none());
        let mut outside = values(profile);
        let mut path_oid = profile.root.to_vec();
        path_oid.extend([99, 7, 70, 105, 120, 116, 117, 114, 101]);
        outside.push((path_oid, Value::Text("discarded/private/path".into())));
        assert!(
            !serde_json::to_string(&project(profile, outside).unwrap())
                .unwrap()
                .contains("discarded/private/path")
        );
    }
}
