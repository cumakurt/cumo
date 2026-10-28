// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::time::Duration;

fn kvp(key: &str, value: &str) -> Vec<u8> {
    marshal_kvp(key, value)
}

/// Build a PreAuth DATA body with a synthetic AUTH_VFR_DATA of the given length.
fn preauth_response(vfr_len: usize) -> Vec<u8> {
    let salt: String = "A".repeat(vfr_len);
    let mut body = vec![0, 0]; // flags
    body.push(0);
    body.push(2); // two KVPs
    body.push(0); // nmap layout padding before KVPs at index 5
    body.extend(kvp("AUTH_VFR_DATA", &salt));
    body.extend(kvp("AUTH_SESSKEY", "00"));
    body
}

#[test]
fn vfr_length_twenty_is_existing_advertisement() {
    assert_eq!(classify_vfr_length(20), VfrClass::ExistingAdvertisement);
    assert_eq!(classify_vfr_length(2), VfrClass::AbsentOrUnknown);
    assert_eq!(classify_vfr_length(0), VfrClass::AbsentOrUnknown);
}

#[test]
fn parse_preauth_returns_length_only_and_discards_salt() {
    let body = preauth_response(20);
    assert_eq!(parse_preauth_vfr_length(&body).unwrap(), 20);
    let short = preauth_response(2);
    assert_eq!(parse_preauth_vfr_length(&short).unwrap(), 2);
    let encoded = format!("{body:?}");
    // Parser result never returns the salt bytes—only length.
    assert!(parse_preauth_vfr_length(&body).ok().is_none_or(|n| n == 20));
    let _ = encoded;
}

#[test]
fn fixture_classifier_risk_requires_controls_and_candidate() {
    let rows = rows_from_vfr_lengths(2, &[("SCOTT".into(), 20), ("NOBODY".into(), 2)], 2);
    assert_eq!(rows[0].status, "risk_indicator");
    assert_eq!(rows[0].id, ID);
    assert!(crate::protocol_checks::validate(&rows));
    let encoded = serde_json::to_string(&rows).unwrap();
    assert!(!encoded.contains("AAAA"));
    assert!(!encoded.contains("sesskey"));
}

#[test]
fn fixture_classifier_without_existing_stays_observed() {
    let rows = rows_from_vfr_lengths(2, &[("NOBODY".into(), 2)], 2);
    assert_eq!(rows[0].status, "observed");
    assert_ne!(rows[0].status, "risk_indicator");
}

#[test]
fn long_control_salt_prevents_risk() {
    let rows = rows_from_vfr_lengths(20, &[("SCOTT".into(), 20)], 2);
    assert_eq!(rows[0].status, "not_assessed");
}

#[test]
fn connect_and_preauth_builders_are_bounded() {
    let packet = connect_packet("192.0.2.10", 1521, "ORCL").unwrap();
    assert_eq!(packet[4], 1);
    assert!(packet.len() < 600);
    let body = preauth_body("scott").unwrap();
    assert!(body.windows(5).any(|w| w == b"scott"));
    assert!(!body.windows(8).any(|w| w == b"password"));
}

#[test]
fn missing_sid_and_cancel_send_no_probe() {
    let endpoint = Endpoint {
        address: "127.0.0.1:1521".parse().unwrap(),
        host: "127.0.0.1",
        interface: "",
        tls: false,
    };
    assert_eq!(
        run(endpoint, "", &[], Duration::from_millis(50), &mut || true)[0].status,
        "not_assessed"
    );
    assert!(
        run(
            endpoint,
            "ORCL",
            &[],
            Duration::from_millis(50),
            &mut || false
        )
        .is_empty()
    );
}

#[test]
fn candidate_validation_bounds() {
    assert!(validate_candidates(&["scott".into()]).is_ok());
    assert!(validate_candidates(&["bad user".into()]).is_err());
    assert!(validate_candidates(&vec!["u".into(); 9]).is_err());
    assert!(validate_sid("ORCL").is_ok());
    assert!(validate_sid("").is_err());
}
