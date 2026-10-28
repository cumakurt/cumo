// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

fn fixture_response(tag: u32, config: &str) -> Vec<u8> {
    let mut bytes = vec![0x18, 0x00]; // ver=1, response bit set
    bytes.extend(0x0001u16.to_be_bytes()); // major
    bytes.push(0x00); // minor
    bytes.push(0x01); // Config command
    bytes.extend(tag.to_be_bytes());
    bytes.extend(32u16.to_be_bytes()); // buffer count
    bytes.extend(0x0102u16.to_be_bytes()); // firmware
    bytes.push(16); // sector count
    bytes.push(0x00); // aflags
    bytes.extend((config.len() as u16).to_be_bytes());
    bytes.extend(config.as_bytes());
    bytes
}

#[test]
fn fixture_config_response_parses_to_observed() {
    let payload = fixture_response(0xAABBCCDD, "shelf-fixture");
    let adv = parse_config_response(&payload).expect("valid AoE fixture");
    assert_eq!(adv.major, 1);
    assert_eq!(adv.config, "shelf-fixture");
    let rows = rows_from_advertisements(&[("aa:bb:cc:dd:ee:ff".into(), adv)]);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "observed");
    assert!(rows[0].evidence.contains("advertisements only"));
}

#[test]
fn malformed_config_response_is_rejected() {
    let valid = fixture_response(1, "ok");
    assert!(parse_config_response(&valid[..10]).is_err());
    let mut no_response_bit = valid.clone();
    no_response_bit[0] = 0x10;
    assert!(parse_config_response(&no_response_bit).is_err());
    let mut bad_command = valid.clone();
    bad_command[5] = 0x00;
    assert!(parse_config_response(&bad_command).is_err());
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
    assert!(rows[0].evidence.contains("0x88A2"));
}
