// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn fixture_ptr_reply() -> Vec<u8> {
    // Transaction 0, response, qd=0, an=1
    let mut bytes = vec![0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
    // owner: _services._dns-sd._udp.local
    for part in [b"_services".as_slice(), b"_dns-sd", b"_udp", b"local"] {
        bytes.push(part.len() as u8);
        bytes.extend(part);
    }
    bytes.push(0);
    bytes.extend([0, 12]); // PTR
    bytes.extend([0, 1]); // IN
    bytes.extend([0, 0, 0, 120]); // TTL
    // rdata: _http._tcp.local
    let mut rdata = Vec::new();
    for part in [b"_http".as_slice(), b"_tcp", b"local"] {
        rdata.push(part.len() as u8);
        rdata.extend(part);
    }
    rdata.push(0);
    bytes.extend((rdata.len() as u16).to_be_bytes());
    bytes.extend(rdata);
    bytes
}

#[test]
fn fixture_ptr_parses_to_observed() {
    let services = parse_service_types(&fixture_ptr_reply()).expect("valid DNS-SD fixture");
    assert_eq!(services.len(), 1);
    assert_eq!(services[0].name, "_http._tcp.local");
    let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 30)), PORT);
    let rows = rows_from_services(from, &services);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].id, ID);
}

#[test]
fn query_response_without_ptr_is_rejected() {
    let mut bytes = fixture_ptr_reply();
    // Flip rtype PTR(12) to A(1)
    let ptr_at = bytes.windows(2).position(|w| w == [0, 12]).unwrap();
    bytes[ptr_at + 1] = 1;
    assert!(parse_service_types(&bytes).is_err());
}

#[test]
fn discover_without_peers_is_unassessed() {
    let mut active = || true;
    let mut scope = crate::native_broadcast_scope::Scope {
        interface: "lo",
        window: std::time::Duration::from_millis(10),
        active: &mut active,
    };
    // The injected collector never opens a socket, so a local mDNS responder
    // (for example avahi on UDP/5353) cannot turn this "no peers" case into an
    // observed row.
    let rows = discover_with_collector(&mut scope, |_, destination, packet| {
        assert_eq!(destination, SocketAddr::new(IpAddr::V4(MDNS), PORT));
        assert_eq!(packet, meta_query().as_slice());
        Ok(Vec::new())
    });
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "not_assessed");
}
