// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::auth::AuditConfig;

#[test]
fn validate_requires_single_audit_pair() {
    let audit = AuditConfig {
        enabled: true,
        factory_defaults: false,
        usernames: vec!["informix".into(), "extra".into()],
        passwords: vec!["x".into()],
        ..Default::default()
    };
    assert!(validate_audit(&audit).is_err());
}

#[test]
fn validate_accepts_one_pair() {
    let audit = AuditConfig {
        enabled: true,
        factory_defaults: false,
        usernames: vec!["informix".into()],
        passwords: vec!["informix".into()],
        ..Default::default()
    };
    assert!(validate_audit(&audit).is_ok());
}

#[test]
fn sql_is_schema_only_select() {
    assert!(SQL.to_ascii_uppercase().contains("SYSTABLES"));
    assert!(SQL.to_ascii_uppercase().contains("SYSCOLUMNS"));
    assert!(!SQL.to_ascii_uppercase().contains("SELECT *"));
}
