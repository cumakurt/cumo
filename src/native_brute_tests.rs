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
}

#[test]
fn summary_row_redacts_passwords() {
    let spec = &all_specs()[0];
    let row = summary_row(spec, 1, 0, 0);
    let json = serde_json::to_string(&row.details).unwrap();
    assert!(json.contains(REDACTED));
}

#[test]
fn registry_has_seventy_four_behaviors() {
    assert_eq!(spec_count(), 74);
}
