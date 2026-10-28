// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn reply(sequence: u16, text: &[u8]) -> Vec<u8> {
    let mut bytes = b"BJNP".to_vec();
    bytes.extend([1 | 0x80, 0x30, 0, 0]);
    bytes.extend(sequence.to_be_bytes());
    bytes.extend([0, 0]);
    bytes.extend(((text.len() + 2) as u32).to_be_bytes());
    bytes.extend(((text.len() + 2) as u16).to_be_bytes());
    bytes.extend(text);
    bytes
}

#[test]
fn fixture_identity_parses_to_observed() {
    let bytes = reply(SEQUENCE, b"MFG:Fixture;MDL:Model;DES:Demo;VER:1.0;");
    let identity = parse_identity(&bytes, SEQUENCE).expect("valid BJNP fixture");
    assert_eq!(identity.manufacturer, "Fixture");
    assert_eq!(identity.model, "Model");
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), PORT);
    let rows = rows_from_peers(&[(peer, identity)]);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].id, ID);
    assert!(rows[0].evidence.contains("advertisements only"));
}

#[test]
fn wrong_sequence_or_magic_is_rejected() {
    let valid = reply(SEQUENCE, b"MFG:Fixture;MDL:Model;");
    assert!(parse_identity(&valid, SEQUENCE.wrapping_add(1)).is_err());
    let mut bad = valid.clone();
    bad[0] = b'X';
    assert!(parse_identity(&bad, SEQUENCE).is_err());
    assert!(parse_identity(&valid[..12], SEQUENCE).is_err());
}

#[test]
fn discover_without_peers_is_unassessed() {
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
}
