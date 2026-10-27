// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn certificate() -> CertificateInfo {
    CertificateInfo {
        sha256: "ab".repeat(32),
        sha1: "cd".repeat(20),
        public_key_sha256: "ef".repeat(32),
        ..Default::default()
    }
}
#[test]
fn validates_types_octet_separators_and_unique_bounded_database() {
    for prefix in ["cert-sha256", "spki-sha256", "cert-sha1"] {
        let n = if prefix == "cert-sha1" { 20 } else { 32 };
        let rule = format!("{prefix}:{}", "AB:".repeat(n).trim_end_matches(':'));
        assert!(validate(std::slice::from_ref(&rule)).is_ok());
        assert!(validate(&[rule, format!("{prefix}:{}", "ab".repeat(n))]).is_err());
    }
    for invalid in [
        "",
        "sha256:abcd",
        "cert-sha256:private-key",
        "cert-sha1:00",
        "spki-sha256:https://peer.invalid",
        "cert-sha1:00\n",
    ] {
        assert!(validate(&[invalid.into()]).is_err());
    }
    let malformed = format!("cert-sha256:{}:", "ab".repeat(32));
    assert!(validate(&[malformed]).is_err());
    assert!(validate(&vec![format!("cert-sha256:{}", "ab".repeat(32)); 129]).is_err());
}
#[test]
fn exact_certificate_and_spki_matches_are_typed_qualified_risk() {
    let cert = certificate();
    for (kind, digest) in [
        ("cert-sha256", &cert.sha256),
        ("cert-sha1", &cert.sha1),
        ("spki-sha256", &cert.public_key_sha256),
    ] {
        let row = assess(&cert, &[format!("{kind}:{}", digest.to_ascii_uppercase())]);
        assert_eq!(row.status, "risk_indicator");
        assert!(row.evidence.contains("operator-supplied"));
        assert!(row.evidence.contains("does not prove"));
        assert!(crate::protocol_checks::validate(&[row]));
    }
    let rule = format!("spki-sha256:{}", cert.sha256);
    assert_eq!(assess(&cert, &[rule]).status, "observed");
}
#[test]
fn renewals_can_share_a_public_key_without_sharing_certificate_digest() {
    let first = certificate();
    let second = CertificateInfo {
        sha256: "12".repeat(32),
        sha1: "34".repeat(20),
        ..first.clone()
    };
    let rules = [
        format!("cert-sha256:{}", first.sha256),
        format!("spki-sha256:{}", first.public_key_sha256),
    ];
    assert_eq!(
        assess(&first, &rules).details["Operator-list matches"].len(),
        2
    );
    let row = assess(&second, &rules);
    assert_eq!(row.details["Operator-list matches"].len(), 1);
    assert!(row.details["Operator-list matches"][0].starts_with("spki-sha256:"));
}
#[test]
fn absent_digest_or_database_is_not_clean_and_legacy_metadata_stays_readable() {
    let legacy: CertificateInfo = serde_json::from_str("{}").unwrap();
    assert!(legacy.valid_metadata());
    let rules = [format!("spki-sha256:{}", "ab".repeat(32))];
    assert_eq!(assess(&legacy, &rules).status, "not_assessed");
    assert_eq!(assess(&certificate(), &[]).status, "not_assessed");
    let invalid = CertificateInfo {
        public_key_sha256: "not hex".into(),
        ..certificate()
    };
    assert!(!invalid.valid_metadata());
    assert_eq!(assess(&invalid, &rules).status, "not_assessed");
    let restored: CertificateInfo =
        serde_json::from_slice(&serde_json::to_vec(&certificate()).unwrap()).unwrap();
    assert_eq!(restored.public_key_sha256, certificate().public_key_sha256);
}
