// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::auth::AuditConfig;

#[test]
fn validate_brute_rejects_factory_defaults() {
    let audit = AuditConfig {
        enabled: true,
        factory_defaults: true,
        dictionary_source: "custom".into(),
        usernames: vec!["a".into()],
        passwords: vec!["b".into()],
        ..Default::default()
    };
    assert!(validate_brute_audit(&audit, false).is_err());
}

#[test]
fn classify_line_accept_and_deny() {
    assert_eq!(classify_line_response("+OK"), AttemptClass::Accepted);
    assert_eq!(classify_line_response("-ERR"), AttemptClass::Denied);
    assert_eq!(
        classify_line_response("+OK ready\r\n-ERR auth failed\r\n"),
        AttemptClass::Denied
    );
    assert_eq!(
        classify_line_response("+OK ready\r\n+OK logged in\r\n"),
        AttemptClass::Accepted
    );
}

#[test]
fn summary_row_redacts_passwords() {
    let spec = &all_specs()[0];
    let row = summary_row(spec, 1, 0, 0);
    let json = serde_json::to_string(&row.details).unwrap();
    assert!(json.contains(REDACTED));
    assert!(!json.to_ascii_lowercase().contains("password\":"));
}

#[test]
fn registry_has_seventy_four_behaviors() {
    assert_eq!(spec_count(), 74);
}

#[test]
fn unsupported_backend_does_not_send_credentials() {
    let spec = all_specs()
        .iter()
        .find(|s| matches!(s.backend, Backend::Unsupported(_)))
        .expect("unsupported specs");
    let audit = AuditConfig {
        enabled: true,
        factory_defaults: false,
        dictionary_source: "custom".into(),
        usernames: vec!["user".into()],
        passwords: vec!["secret-password-value".into()],
        max_attempts: 1,
        ..Default::default()
    };
    let options = crate::advanced::Options::default();
    let endpoint = crate::native_wire::Endpoint {
        address: "127.0.0.1:9".parse().unwrap(),
        host: "127.0.0.1",
        interface: "",
        tls: false,
    };
    let row = run_spec(spec, endpoint, "127.0.0.1", &audit, &options, &mut || true);
    assert_eq!(row.status, "not_assessed");
    let blob = format!("{:?}{:?}", row.evidence, row.details);
    assert!(!blob.contains("secret-password-value"));
    assert!(blob.contains(REDACTED) || row.evidence.contains("credential"));
}

#[test]
fn special_unwired_stays_not_assessed_without_secret_leak() {
    let spec = all_specs()
        .iter()
        .find(|s| matches!(s.backend, Backend::Special(SpecialKind::Oracle)))
        .expect("oracle special");
    let audit = AuditConfig {
        enabled: true,
        factory_defaults: false,
        dictionary_source: "custom".into(),
        usernames: vec!["scott".into()],
        passwords: vec!["tiger-secret".into()],
        max_attempts: 1,
        ..Default::default()
    };
    let options = crate::advanced::Options::default();
    let endpoint = crate::native_wire::Endpoint {
        address: "127.0.0.1:1521".parse().unwrap(),
        host: "127.0.0.1",
        interface: "",
        tls: false,
    };
    let row = run_spec(spec, endpoint, "127.0.0.1", &audit, &options, &mut || true);
    assert_eq!(row.status, "not_assessed");
    assert!(row.evidence.contains("not wired") || row.evidence.contains("credential"));
    assert!(!format!("{row:?}").contains("tiger-secret"));
}
