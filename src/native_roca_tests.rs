// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn hex(value: &str) -> Vec<u8> {
    assert!(value.len().is_multiple_of(2));
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|bytes| u8::from_str_radix(std::str::from_utf8(bytes).unwrap(), 16).unwrap())
        .collect()
}
fn cert() -> Vec<u8> {
    hex(include_str!("native_roca_certificate.hex").trim())
}
#[test]
fn roca_matches_independent_public_positive_negative_and_residue_only_false_positive_vectors() {
    let vectors: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("native_roca_vectors.json")).unwrap();
    for vector in vectors {
        let modulus = hex(vector["modulus"].as_str().unwrap());
        let expected = vector["matches"].as_bool().unwrap();
        assert_eq!(
            fingerprint(&modulus).unwrap(),
            expected,
            "{}",
            vector["source"]
        );
        if matches!(
            vector["source"].as_str(),
            Some("synthetic-crt-inconsistent")
        ) {
            assert!(
                PRIMES
                    .iter()
                    .all(|prime| logarithm(&modulus, *prime).is_some())
            );
            assert!(
                !fingerprint(&modulus).unwrap(),
                "independent residue membership alone must not become a ROCA match"
            );
        }
    }
}
#[test]
fn roca_certificate_key_analysis_is_offline_bounded_and_never_claims_private_key_recovery() {
    let row = certificate(&cert());
    assert_eq!(row.status, "risk_indicator");
    assert_eq!(row.severity, "high");
    assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
    assert!(row.evidence.contains("no factorization"));
    assert!(row.evidence.contains("CVE-2017-15361"));
    let unsupported = certificate(b"not DER");
    assert_eq!(unsupported.status, "not_assessed");
    for modulus in [
        vec![],
        vec![1; 63],
        vec![1; 2049],
        vec![0; 256],
        vec![2; 256],
    ] {
        assert!(fingerprint(&modulus).is_err());
    }
    assert!(modulus_row(&[0xff; 64], 2).is_err());
}

#[test]
fn roca_negative_der_integer_is_unassessed_and_positive_findings_remain_key_risk_indicators() {
    let certificate = cert();
    let (modulus, exponent) = crate::native_certificate::rsa_key(&certificate)
        .unwrap()
        .unwrap();
    assert_eq!(exponent, 65537);
    let at = certificate
        .windows(modulus.len())
        .position(|bytes| bytes == modulus)
        .unwrap();
    let mut negative_integer = certificate.clone();
    // DER uses a sign-padding zero only when the modulus's high bit requires it.
    let integer_start = if certificate[at - 1] == 0 { at - 1 } else { at };
    negative_integer[integer_start] |= 0x80;
    assert_eq!(super::certificate(&negative_integer).status, "not_assessed");
    let row = super::certificate(&certificate);
    let mut service = crate::model::Service {
        port: 443,
        protocol: "TCP".into(),
        name: "HTTPS".into(),
        evidence: String::new(),
        basis: String::new(),
        web_pages: vec![],
        web_probe_error: None,
        desktop_captures: Vec::new(),
        fingerprint: Default::default(),
        audit: Default::default(),
        exposure_observations: vec![],
    };
    service.fingerprint.protocol_checks.push(row);
    let findings = crate::protocol_checks::findings("example.invalid", &service);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].finding_type, "risk_indicator");
    assert_eq!(findings[0].confidence, "public_key_fingerprint");
    assert_eq!(
        findings[0].vulnerability_id.as_deref(),
        Some("CVE-2017-15361")
    );
    assert!(findings[0].evidence.contains("modulus SHA-256"));
    service.fingerprint.protocol_checks[0] = super::certificate(&negative_integer);
    assert!(crate::protocol_checks::findings("example.invalid", &service).is_empty());
}
