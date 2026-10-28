// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn peer() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 90)), PORT)
}

fn matches(message_id: &str) -> String {
    format!(
        "<s:Envelope xmlns:s=\"{SOAP}\" xmlns:a=\"{ADDRESSING}\" xmlns:d=\"{DISCOVERY}\">\
         <s:Header><a:Action>{DISCOVERY}/ProbeMatches</a:Action>\
         <a:MessageID>urn:uuid:reply</a:MessageID>\
         <a:RelatesTo>{message_id}</a:RelatesTo></s:Header>\
         <s:Body><d:ProbeMatches><d:ProbeMatch>\
         <a:EndpointReference><a:Address>urn:uuid:PRIVATE</a:Address></a:EndpointReference>\
         <d:Types xmlns:p=\"urn:fixture\">p:Device p:Printer</d:Types>\
         <d:XAddrs>http://192.0.2.90/PRIVATE</d:XAddrs>\
         <d:MetadataVersion>1</d:MetadataVersion>\
         </d:ProbeMatch></d:ProbeMatches></s:Body></s:Envelope>"
    )
}

#[test]
fn discover_without_peers_is_unassessed() {
    let mut active = || true;
    let mut scope = crate::native_broadcast_scope::Scope {
        interface: "lo",
        window: std::time::Duration::from_millis(10),
        active: &mut active,
    };
    let rows = super::discover(&mut scope);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "not_assessed");
}

#[test]
fn correlated_probe_matches_count_types_and_discard_xaddrs() {
    let id = "urn:uuid:fixture";
    let ad = parse_reply(id, peer(), matches(id).as_bytes()).unwrap();
    assert!(ad.relates_ok);
    assert_eq!(ad.type_count, 2);
    assert_eq!(ad.xaddrs_discarded, 1);
    assert!(!format!("{ad:?}").contains("PRIVATE"));
}

#[test]
fn uncorrelated_relates_to_is_rejected() {
    assert!(
        parse_reply(
            "urn:uuid:other",
            peer(),
            matches("urn:uuid:fixture").as_bytes()
        )
        .is_none()
    );
}
