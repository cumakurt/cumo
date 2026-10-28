// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

fn fixture_pado(service: &str, ac: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    let service_bytes = service.as_bytes();
    payload.extend(TAG_SERVICE_NAME.to_be_bytes());
    payload.extend((service_bytes.len() as u16).to_be_bytes());
    payload.extend(service_bytes);
    let ac_bytes = ac.as_bytes();
    payload.extend(TAG_AC_NAME.to_be_bytes());
    payload.extend((ac_bytes.len() as u16).to_be_bytes());
    payload.extend(ac_bytes);
    payload.extend(TAG_END.to_be_bytes());
    payload.extend(0u16.to_be_bytes());

    let mut bytes = vec![PPPOE_VERSION_TYPE, CODE_PADO, 0, 0];
    bytes.extend((payload.len() as u16).to_be_bytes());
    bytes.extend(payload);
    bytes
}

#[test]
fn fixture_pado_parses_to_observed() {
    let adv = parse_pado(&fixture_pado("internet", "ac-fixture")).expect("valid PPPoE fixture");
    assert_eq!(adv.service_name.as_deref(), Some("internet"));
    assert_eq!(adv.ac_name.as_deref(), Some("ac-fixture"));
    let rows = rows_from_advertisements(&[("ff:ff:ff:ff:ff:ff".into(), adv)]);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].id, ID);
}

#[test]
fn malformed_pado_is_rejected() {
    assert!(parse_pado(&[]).is_err());
    let mut bad = fixture_pado("s", "ac");
    bad[1] = 0x09; // PADI
    assert!(parse_pado(&bad).is_err());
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
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].evidence.contains("0x8863"));
}
