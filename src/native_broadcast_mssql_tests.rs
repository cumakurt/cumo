// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn response(body: &str) -> Vec<u8> {
    let mut bytes = vec![5];
    bytes.extend((body.len() as u16).to_le_bytes());
    bytes.extend(body.as_bytes());
    bytes
}

#[test]
fn fixture_ssrp_parses_to_observed() {
    let body =
        "ServerName;SQLHOST;InstanceName;MSSQLSERVER;IsClustered;No;Version;16.0.1000.1;tcp;1433;;";
    let instances = parse_instances(&response(body)).expect("valid SSRP fixture");
    assert_eq!(instances.len(), 1);
    assert_eq!(instances[0].instance, "MSSQLSERVER");
    assert_eq!(instances[0].tcp_port, Some(1433));
    let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 60)), PORT);
    let rows = rows_from_peers(&[(from, instances)]);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].id, ID);
}

#[test]
fn wrong_type_or_length_is_rejected() {
    assert!(parse_instances(&[3, 0, 0]).is_err());
    let body = "ServerName;SQLHOST;InstanceName;APP;IsClustered;No;Version;16.0.1000.1;;";
    let mut bytes = response(body);
    bytes[1] = 0; // corrupt length
    assert!(parse_instances(&bytes).is_err());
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
