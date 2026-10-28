// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[test]
fn fixture_advertisements_yield_observed() {
    let ads = vec![
        BroadcastAdvertisement {
            from: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 137),
            length: 64,
        },
        BroadcastAdvertisement {
            from: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)), 138),
            length: 128,
        },
    ];
    let rows = rows_from_advertisements(&ads);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "observed");
    assert!(rows[0].evidence.contains("advertisements only"));
    assert!(rows[0].evidence.contains("no solicit"));
}

#[test]
fn empty_capture_is_unassessed() {
    let rows = rows_from_advertisements(&[]);
    assert_eq!(rows[0].status, "not_assessed");
    assert_eq!(rows[0].id, ID);
}

#[test]
fn discover_quiet_window_is_unassessed() {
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

#[test]
fn cancelled_scope_is_unassessed() {
    let mut active = || false;
    let mut scope = crate::native_broadcast_scope::Scope {
        interface: "lo",
        window: std::time::Duration::from_millis(10),
        active: &mut active,
    };
    let rows = discover(&mut scope);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].evidence.contains("cancelled"));
}
