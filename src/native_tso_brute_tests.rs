// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::auth::AuditConfig;

fn audit(users: &[&str], passwords: &[&str]) -> AuditConfig {
    AuditConfig {
        enabled: true,
        factory_defaults: false,
        dictionary_source: "custom".into(),
        usernames: users.iter().map(|s| (*s).into()).collect(),
        passwords: passwords.iter().map(|s| (*s).into()).collect(),
        ..Default::default()
    }
}

#[test]
fn validate_rejects_digit_leading_userid() {
    assert!(validate_audit(&audit(&["1ADMIN"], &["x"])).is_err());
}

#[test]
fn validate_accepts_seven_char_tso_ids() {
    assert!(validate_audit(&audit(&["IBMUSER", "COOL"], &["secret"])).is_ok());
}

#[test]
fn validate_rejects_more_than_eight_pairs() {
    let users: Vec<_> = (0..9).map(|i| format!("USER{i}")).collect();
    let refs: Vec<_> = users.iter().map(|s| s.as_str()).collect();
    assert!(validate_audit(&audit(&refs, &["x"])).is_err());
}

#[test]
fn classify_invalid_userid_marker() {
    assert_eq!(
        classify_user_panel("IKJ56420I USERID COOL NOT AUTHORIZED TO USE TSO"),
        Some(Outcome::InvalidUser)
    );
}

#[test]
fn classify_skips_already_logged_on_without_kick() {
    assert_eq!(
        classify_pass_panel("IKJ56425I LOGON REJECTED USER ALREADY LOGGED ON TO SYSTEM"),
        Outcome::SkippedLoggedOn
    );
}

#[test]
fn classify_accepted_ready_panel() {
    assert_eq!(classify_pass_panel("READY"), Outcome::Accepted);
}

#[test]
fn classify_bad_password_marker() {
    assert_eq!(
        classify_pass_panel("IKJ56421I PASSWORD NOT AUTHORIZED FOR USERID"),
        Outcome::BadPassword
    );
}
