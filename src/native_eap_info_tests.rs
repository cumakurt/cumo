// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

fn fixture_identity(code: u8, identifier: u8, identity: &str) -> Vec<u8> {
    let mut eap = vec![code, identifier];
    let eap_len = 5 + identity.len();
    eap.extend((eap_len as u16).to_be_bytes());
    eap.push(1); // Identity type
    eap.extend(identity.as_bytes());
    let mut bytes = vec![1u8, 0]; // EAPOL v1, EAP
    bytes.extend((eap.len() as u16).to_be_bytes());
    bytes.extend(eap);
    bytes
}

#[test]
fn fixture_identity_parses_to_observed() {
    let payload = fixture_identity(2, 7, "user@fixture");
    let eap = parse_eap_identity(&payload).expect("valid EAP fixture");
    assert_eq!(eap.eap_code, 2);
    assert_eq!(eap.identifier, 7);
    assert_eq!(eap.identity.as_deref(), Some("user@fixture"));
    let rows = rows_from_advertisements(&[("01:80:c2:00:00:03".into(), eap)]);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "observed");
    assert!(rows[0].evidence.contains("no credential"));
}

#[test]
fn malformed_identity_is_rejected() {
    let valid = fixture_identity(1, 1, "x");
    assert!(parse_eap_identity(&valid[..5]).is_err());
    let mut bad_type = valid.clone();
    // EAP type at offset 4 (EAPOL) + 4 = 8
    bad_type[8] = 4; // MD5
    assert!(parse_eap_identity(&bad_type).is_err());
    let mut bad_code = valid;
    bad_code[4] = 3; // Success
    assert!(parse_eap_identity(&bad_code).is_err());
}

#[test]
fn discover_stays_honest_without_ethernet_path() {
    let mut active = || true;
    let mut scope = crate::native_broadcast_scope::Scope {
        interface: "lo",
        window: std::time::Duration::from_millis(10),
        active: &mut active,
    };
    let rows = discover(&mut scope);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].evidence.contains("0x888E"));
}
