// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn service(port: u16, protocol: &str) -> Service {
    let mut service:Service=serde_json::from_value(json!({"port":port,"protocol":"TCP","name":protocol,"evidence":"Synthetic saved fixture","basis":"Fixture"})).unwrap();
    service.fingerprint.service_detection = Some(crate::service_probe::Detection {
        protocol: protocol.into(),
        status: "confirmed".into(),
        transport: if protocol == "HTTPS" { "tls" } else { "tcp" }.into(),
        ..Default::default()
    });
    service
}
fn selector(task: &str, host: &str, port: u16, transport: &str) -> Selection {
    Selection {
        task_id: task.into(),
        host: host.into(),
        port,
        transport: transport.into(),
    }
}
fn certificate_info() -> crate::tls::CertificateInfo {
    crate::tls::CertificateInfo {
        sha256: "AA:".repeat(31) + "AA",
        subject: "PRIVATE_SUBJECT".into(),
        issuer: "PRIVATE_ISSUER".into(),
        not_before: None,
        not_after: None,
        name_match: None,
        ..Default::default()
    }
}
fn ssh(service: &mut Service) {
    service
        .fingerprint
        .protocol_checks
        .push(crate::protocol_checks::ResultRow {
            id: "native-ssh-hostkey".into(),
            status: "observed".into(),
            details: BTreeMap::from([(
                "SHA-256 fingerprint".into(),
                vec![format!(
                    "SHA256:{}",
                    crate::digest::base64_encode(&[17; 32]).trim_end_matches('=')
                )],
            )]),
            ..Default::default()
        });
}
fn fixture() -> (Workspace, Request) {
    let mut w: Workspace =
        serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
    w.tasks.truncate(1);
    let task = &mut w.tasks[0];
    task.id = "new".into();
    task.created_at = 20;
    task.finished_at = Some(30);
    task.assets.truncate(1);
    let asset = &mut task.assets[0];
    asset.host = "192.0.2.1".into();
    asset.discovery = Default::default();
    asset.services = vec![service(8443, "HTTPS"), service(22, "SSH")];
    asset.services[0].fingerprint.certificate = Some(certificate_info());
    ssh(&mut asset.services[1]);
    asset.services[0].audit.attempts = 5;
    asset.services[0].audit.errors = vec!["PRIVATE_ERROR".into()];
    asset.services[0].audit.matches = vec![crate::auth::CredentialMatch {
        protocol: "snmp".into(),
        username: "PRIVATE_USERNAME".into(),
        password_index: 777,
        dictionary_profile: Some("PRIVATE_DICTIONARY".into()),
        factory_profile: None,
        cookie_names: vec!["PRIVATE_COOKIE".into()],
    }];
    asset.discovery.udp = vec![
        crate::advanced::UdpObservation {
            port: 22,
            status: "responded".into(),
            protocol: "UDP (unverified)".into(),
            records: vec![],
            evidence: String::new(),
        },
        crate::advanced::UdpObservation {
            port: 161,
            status: "unknown".into(),
            protocol: "UDP".into(),
            records: vec![],
            evidence: String::new(),
        },
    ];
    let mut second = asset.clone();
    second.host = "192.0.2.2".into();
    second.discovery = Default::default();
    second.services = vec![service(443, "HTTPS"), service(2222, "SSH")];
    second.services[0].fingerprint.certificate = Some(certificate_info());
    ssh(&mut second.services[1]);
    second.services[1].audit.attempts = 2;
    task.assets.push(second);
    let mut old = task.clone();
    old.id = "old".into();
    old.created_at = 1;
    old.finished_at = Some(5);
    old.assets.truncate(1);
    old.assets[0].services.truncate(1);
    old.assets[0].services[0]
        .fingerprint
        .certificate
        .as_mut()
        .unwrap()
        .sha256 = "bb".repeat(32);
    w.tasks.push(old);
    let request = Request {
        state_endpoints: Vec::new(),
        endpoints: vec![
            selector("new", "192.0.2.1", 8443, "TCP"),
            selector("new", "192.0.2.1", 22, "TCP"),
            selector("new", "192.0.2.2", 443, "TCP"),
            selector("new", "192.0.2.2", 2222, "TCP"),
            selector("new", "192.0.2.1", 22, "UDP"),
            selector("old", "192.0.2.1", 8443, "TCP"),
            selector("new", "192.0.2.1", 161, "UDP"),
        ],
    };
    (w, request)
}
#[test]
fn saved_analysis_uses_latest_logical_endpoints_and_separates_responding_udp_from_tcp() {
    let (w, request) = fixture();
    let before = serde_json::to_string(&w).unwrap();
    let result = analyze(&w, request).unwrap();
    assert_eq!(result["scope"]["requested"], 7);
    assert_eq!(result["scope"]["matched"], 6);
    assert_eq!(result["scope"]["selected_latest"], 5);
    assert_eq!(result["scope"]["historical_records_omitted"], 1);
    assert_eq!(result["scope"]["unmatched"], 1);
    assert_eq!(result["reverse_index"]["total_groups"], 5);
    assert_eq!(result["duplicates"]["total_groups"], 2);
    assert_eq!(result["nondefault_ports"]["total_records"], 2);
    let groups = result["reverse_index"]["groups"].as_array().unwrap();
    assert!(
        groups
            .iter()
            .any(|g| g["port"] == 22 && g["transport"] == "TCP")
    );
    assert!(
        groups
            .iter()
            .any(|g| g["port"] == 22 && g["transport"] == "UDP")
    );
    for group in result["duplicates"]["groups"].as_array().unwrap() {
        assert_eq!(group["endpoint_count"], 2);
        assert_eq!(group["host_count"], 2);
        assert!(
            !group["endpoints"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["selection"] == 5)
        );
    }
    assert_eq!(serde_json::to_string(&w).unwrap(), before);
}
#[test]
fn saved_analysis_never_emits_credentials_private_certificate_fields_or_unconfirmed_port_hints() {
    let (mut w, request) = fixture();
    w.tasks[0].assets[0].services[0]
        .fingerprint
        .service_detection = None;
    w.tasks[0].assets[0].services[0].fingerprint.service_name = Some("HTTPS".into());
    let result = analyze(&w, request).unwrap();
    assert_eq!(result["nondefault_ports"]["total_records"], 1);
    assert_eq!(result["credential_summary"]["attempt_records"], 7);
    assert_eq!(result["credential_summary"]["accepted_records"], 1);
    assert_eq!(result["credential_summary"]["error_records"], 1);
    // The wall-clock field can legitimately contain "777" at this epoch, so the
    // index-leak check must inspect the deterministic payload only.
    let mut payload = result.clone();
    payload
        .as_object_mut()
        .expect("analysis object")
        .remove("calculated_at");
    let json = serde_json::to_string(&payload).unwrap();
    assert!(!json.contains("PRIVATE"));
    assert!(!json.contains("777"));
    assert!(!json.contains("password_index"));
    let (_, mut request) = fixture();
    request.endpoints.truncate(1);
    let raw = "https://selected.invalid/PRIVATE_PATH?token=PRIVATE_QUERY";
    w.tasks[0].assets[0].host = raw.into();
    request.endpoints[0].host = raw.into();
    let json = serde_json::to_string(&analyze(&w, request).unwrap()).unwrap();
    assert!(json.contains("selected.invalid"));
    assert!(!json.contains("PRIVATE"));
}
#[test]
fn saved_analysis_rejects_invalid_scope_and_preserves_explicit_display_limits() {
    let (mut w, mut request) = fixture();
    request.endpoints.truncate(1);
    let mut duplicate = request.endpoints.clone();
    duplicate.push(duplicate[0].clone());
    assert!(
        analyze(
            &w,
            Request {
                state_endpoints: Vec::new(),
                endpoints: duplicate
            }
        )
        .is_err()
    );
    assert!(
        analyze(
            &w,
            Request {
                state_endpoints: Vec::new(),
                endpoints: vec![request.endpoints[0].clone(); 10001]
            }
        )
        .is_err()
    );
    for invalid in [
        Selection {
            port: 0,
            ..request.endpoints[0].clone()
        },
        Selection {
            transport: "ICMP".into(),
            ..request.endpoints[0].clone()
        },
        Selection {
            host: "PRIVATE\n".into(),
            ..request.endpoints[0].clone()
        },
    ] {
        assert!(
            analyze(
                &w,
                Request {
                    state_endpoints: Vec::new(),
                    endpoints: vec![invalid]
                }
            )
            .is_err()
        );
    }
    let empty = analyze(
        &w,
        Request {
            state_endpoints: Vec::new(),
            endpoints: vec![],
        },
    )
    .unwrap();
    assert_eq!(empty["scope"]["selected_latest"], 0);
    assert_eq!(empty["duplicates"]["total_groups"], 0);
    let template = w.tasks[0].assets[0].clone();
    w.tasks[0].assets.clear();
    let mut selected = Vec::new();
    for index in 1..=120 {
        let mut asset = template.clone();
        asset.host = format!("192.0.2.{index}");
        asset.services.truncate(1);
        asset.services[0].port = 10000 + index;
        asset.services[0].audit = Default::default();
        asset.discovery = Default::default();
        selected.push(selector("new", &asset.host, 10000 + index, "TCP"));
        w.tasks[0].assets.push(asset);
    }
    let result = analyze(
        &w,
        Request {
            state_endpoints: Vec::new(),
            endpoints: selected,
        },
    )
    .unwrap();
    assert_eq!(result["reverse_index"]["total_groups"], 120);
    assert_eq!(
        result["reverse_index"]["groups"].as_array().unwrap().len(),
        100
    );
    assert_eq!(result["duplicates"]["groups"][0]["endpoint_count"], 120);
    assert_eq!(
        result["duplicates"]["groups"][0]["endpoints"]
            .as_array()
            .unwrap()
            .len(),
        16
    );
    assert_eq!(result["nondefault_ports"]["total_records"], 120);
    assert_eq!(
        result["nondefault_ports"]["records"]
            .as_array()
            .unwrap()
            .len(),
        100
    );
}
#[test]
fn saved_analysis_does_not_merge_dns_and_ip_aliases_or_accept_malformed_fingerprint_or_secret_protocol_text()
 {
    let (mut w, request) = fixture();
    w.tasks[0].assets[0].services[0]
        .fingerprint
        .certificate
        .as_mut()
        .unwrap()
        .sha256 = "PRIVATE_BAD_HASH".into();
    w.tasks[0].assets[0].services[1].fingerprint.protocol_checks[0]
        .details
        .insert(
            "SHA-256 fingerprint".into(),
            vec!["SHA256:PRIVATE_BAD_HASH".into()],
        );
    w.tasks[0].assets[0].services[0].audit.matches[0].protocol = "PRIVATE_COMMUNITY".into();
    let result = analyze(&w, request).unwrap();
    assert_eq!(result["duplicates"]["total_groups"], 0);
    assert_eq!(
        result["credential_summary"]["protocols"][0]["protocol"],
        "other recorded audit protocol"
    );
    assert!(!serde_json::to_string(&result).unwrap().contains("PRIVATE"));
    let mut second = w.tasks[0].assets[0].clone();
    second.host = "example.invalid".into();
    second.services[0].fingerprint.resolved_address = Some("192.0.2.1".into());
    w.tasks[0].assets.push(second);
    let result = analyze(
        &w,
        Request {
            state_endpoints: Vec::new(),
            endpoints: vec![
                selector("new", "192.0.2.1", 8443, "TCP"),
                selector("new", "example.invalid", 8443, "TCP"),
            ],
        },
    )
    .unwrap();
    assert_eq!(result["scope"]["selected_latest"], 2);
    assert_eq!(result["reverse_index"]["groups"][0]["host_count"], 2);
}
#[test]
fn saved_analysis_equal_latest_times_preserve_selection_order_and_expose_ambiguity() {
    let (mut w, mut request) = fixture();
    w.tasks[1].finished_at = w.tasks[0].finished_at;
    request.endpoints = vec![
        selector("old", "192.0.2.1", 8443, "TCP"),
        selector("new", "192.0.2.1", 8443, "TCP"),
    ];
    let result = analyze(&w, request).unwrap();
    assert_eq!(result["scope"]["ambiguous_timestamp_endpoints"], 1);
    assert_eq!(
        result["reverse_index"]["groups"][0]["endpoints"][0]["task_id"],
        "old"
    );
    w.tasks[0].finished_at = Some(31);
    let result = analyze(
        &w,
        Request {
            state_endpoints: Vec::new(),
            endpoints: vec![
                selector("old", "192.0.2.1", 8443, "TCP"),
                selector("new", "192.0.2.1", 8443, "TCP"),
            ],
        },
    )
    .unwrap();
    assert_eq!(result["scope"]["ambiguous_timestamp_endpoints"], 0);
    assert_eq!(
        result["reverse_index"]["groups"][0]["endpoints"][0]["task_id"],
        "new"
    );
}
#[test]
fn explicit_recorded_state_scope_keeps_unknown_closed_errors_and_source_indexes_separate() {
    let (mut w, mut request) = fixture();
    request.endpoints.retain(|s| s.transport == "TCP");
    request.state_endpoints = vec![
        selector("new", "192.0.2.1", 161, "udp"),
        selector("new", "192.0.2.1", 69, "UDP"),
    ];
    w.tasks[0].assets[0]
        .discovery
        .udp
        .push(crate::advanced::UdpObservation {
            port: 69,
            status: "closed".into(),
            protocol: "UDP".into(),
            records: vec![],
            evidence: "PRIVATE error details discarded".into(),
        });
    let count = request.endpoints.len();
    let result = analyze(&w, request).unwrap();
    assert_eq!(result["scope"]["selected_latest"], 4);
    assert_eq!(result["scope"]["state_requested"], 2);
    let groups = result["recorded_states"]["groups"].as_array().unwrap();
    let unknown = groups
        .iter()
        .find(|g| g["recorded_state"] == "unknown")
        .unwrap();
    assert_eq!(unknown["endpoints"][0]["selection"], count);
    assert_eq!(unknown["endpoints"][0]["port"], 161);
    assert!(groups.iter().any(|g| g["recorded_state"] == "closed"));
    assert!(
        !result["reverse_index"]["groups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["port"] == 69 || g["port"] == 161)
    );
    assert!(!result.to_string().contains("PRIVATE error details"));
    let (_, mut duplicate) = fixture();
    duplicate.state_endpoints = vec![duplicate.endpoints[0].clone()];
    assert!(analyze(&w, duplicate).is_err());
}
#[test]
fn clock_offsets_use_unique_supported_saved_advertisements_and_signed_descriptive_medians() {
    let (mut w, request) = fixture();
    let row = |value: &str| crate::protocol_checks::ResultRow {
        id: "native-http-date".into(),
        status: "observed".into(),
        details: BTreeMap::from([
            (
                "Difference from request start seconds".into(),
                vec![value.into()],
            ),
            (
                "PRIVATE ignored time context".into(),
                vec!["PRIVATE".into()],
            ),
        ]),
        ..Default::default()
    };
    w.tasks[0].assets[0].services[0]
        .fingerprint
        .protocol_checks
        .push(row("-1"));
    w.tasks[0].assets[1].services[0]
        .fingerprint
        .protocol_checks
        .push(row("0"));
    let result = analyze(&w, request).unwrap();
    assert_eq!(result["clock_offsets"]["total_records"], 2);
    assert_eq!(result["clock_offsets"]["median_advertised_seconds"], "-0.5");
    assert_eq!(result["clock_offsets"]["minimum_advertised_seconds"], -1);
    assert!(!result["clock_offsets"].to_string().contains("PRIVATE"));
    for value in [
        "+1",
        "-0",
        "01",
        "1.0",
        "315576000001",
        "PRIVATE",
        "999999999999999999999",
    ] {
        let mut service = service(80, "HTTP");
        service.fingerprint.protocol_checks.push(row(value));
        assert!(offset(&service).is_none());
    }
    let mut values = [1, 2];
    assert_eq!(median(&mut values).as_deref(), Some("1.5"));
    assert!(median(&mut []).is_none());
}
