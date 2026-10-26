// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{SocketAddr, TcpListener};

fn endpoint(address: SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: true,
    }
}

#[test]
fn deferral_row_is_explicit_valid_and_retains_no_ticket_or_session_identifier() {
    let row = run(
        endpoint("127.0.0.1:1".parse().unwrap()),
        Duration::from_secs(1),
        &mut || true,
    )
    .unwrap();
    assert_eq!(row.id, "native-tls-ticketbleed");
    assert_eq!(row.title, "Ticketbleed (CVE-2016-9244) not assessed");
    assert_eq!(row.status, "not_assessed");
    assert_eq!(row.severity, "info");
    assert!(row.details.is_empty());
    assert!(row.evidence.contains("Deferred by design"));
    assert!(row.evidence.contains("No connection, record, ticket"));
    assert!(row.evidence.contains("not evidence of absence or presence"));
    assert!(row.evidence.len() <= 1024);
    assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
    let serialized = serde_json::to_string(&row).unwrap();
    assert!(!serialized.contains("PRIVATE"));
    assert!(!serialized.contains("session-id"));
}

#[test]
fn deferral_never_opens_a_transport() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let row = run(
        endpoint(listener.local_addr().unwrap()),
        Duration::from_secs(1),
        &mut || true,
    )
    .unwrap();
    assert_eq!(row.status, "not_assessed");
    assert!(listener.accept().is_err());
}

#[test]
fn non_unicast_non_tls_and_cancelled_scope_is_rejected_without_connecting() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();

    let mut multicast = endpoint(listener.local_addr().unwrap());
    multicast.address = "239.255.255.250:1900".parse().unwrap();
    assert_eq!(
        run(multicast, Duration::from_secs(1), &mut || panic!(
            "non-unicast endpoint must not be probed"
        ))
        .err(),
        Some(Error::InvalidResponse)
    );

    let mut not_tls = endpoint(listener.local_addr().unwrap());
    not_tls.tls = false;
    assert_eq!(
        run(not_tls, Duration::from_secs(1), &mut || panic!(
            "non-TLS endpoint must not be probed"
        ))
        .err(),
        Some(Error::InvalidResponse)
    );

    assert_eq!(
        run(
            endpoint(listener.local_addr().unwrap()),
            Duration::from_secs(1),
            &mut || false
        )
        .err(),
        Some(Error::Cancelled)
    );
    assert!(listener.accept().is_err());
}
