// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_transport_fixture::{bytes, finish};
use std::{
    io::{Read, Write},
    net::TcpStream,
};
fn base() -> ResultRow {
    ResultRow {
        id: "native-vnc-info".into(),
        status: "observed".into(),
        details: BTreeMap::from([
            ("Negotiated RFB version".into(), vec!["3.8".into()]),
            (
                "Security type advertisements".into(),
                vec!["2: VNC Authentication".into()],
            ),
        ]),
        ..Default::default()
    }
}
fn exchange(mut socket: TcpStream, mode: u8) {
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    if mode == 6 {
        socket.write_all(b"RFB 003.007\n").unwrap();
        finish(socket);
        return;
    }
    socket.write_all(b"RFB 003.008\n").unwrap();
    assert_eq!(bytes(&mut socket, 12), b"RFB 003.008\n");
    match mode {
        7 => socket.write_all(&[2, 1, 2]).unwrap(),
        8 => socket.write_all(&[0]).unwrap(),
        9 => socket.write_all(&[2, 2, 2]).unwrap(),
        10 => socket.write_all(&[1, 19]).unwrap(),
        _ => socket.write_all(&[1, 2]).unwrap(),
    }
    if mode >= 7 {
        finish(socket);
        return;
    }
    assert_eq!(bytes(&mut socket, 1), [1]);
    match mode {
        0 => {
            socket.write_all(&[0; 4]).unwrap();
            // Keep the connection open: the client must wait briefly, then close without ClientInit.
            assert_eq!(socket.read(&mut [0; 1]).unwrap(), 0);
            return;
        }
        1 => {
            socket.write_all(&[0, 0, 0, 1, 0, 0, 0, 7]).unwrap();
            socket.write_all(b"PRIVATE").unwrap();
        }
        2 => socket.write_all(&[0, 0, 0, 1, 0, 0, 0, 7, 1]).unwrap(),
        3 => socket.write_all(&[0; 16]).unwrap(), // A challenge-like zero prefix is not a four-byte result.
        4 => socket.write_all(&[0, 0, 0, 2]).unwrap(),
        _ => socket.write_all(&[0; 3]).unwrap(),
    }
    finish(socket);
}
fn fixture(mode: u8) -> ResultRow {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        exchange(socket, mode);
    });
    let row = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Instant::now() + Duration::from_secs(1),
        &mut || true,
    );
    server.join().unwrap();
    assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
    assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
    row
}
#[test]
fn vnc_unoffered_none_acceptance_is_an_indicator_and_never_initializes_the_desktop() {
    let row = fixture(0);
    assert_eq!(row.status, "risk_indicator");
    assert_eq!(row.severity, "high");
    assert_eq!(row.details["Unoffered None result code"], ["0"]);
    let mut service = crate::model::Service {
        port: 5900,
        protocol: "tcp".into(),
        name: "VNC".into(),
        evidence: String::new(),
        basis: String::new(),
        web_pages: vec![],
        web_probe_error: None,
        desktop_captures: Vec::new(),
        fingerprint: Default::default(),
        audit: Default::default(),
        exposure_observations: vec![],
    };
    service.fingerprint.protocol_checks.push(row);
    let findings = crate::protocol_checks::findings("127.0.0.1", &service);
    assert_eq!(findings.len(), 1);
    assert_eq!(
        findings[0].vulnerability_id.as_deref(),
        Some("CVE-2006-2369")
    );
    assert_eq!(findings[0].finding_type, "risk_indicator");
}
#[test]
fn vnc_explicit_complete_rejection_is_separate_from_truncation_challenge_or_changed_profile() {
    let rejected = fixture(1);
    assert_eq!(rejected.status, "observed");
    assert_eq!(rejected.severity, "info");
    assert!(rejected.details["Enforcement assessment"][0].contains("explicitly rejected"));
    for mode in 2..=10 {
        let row = fixture(mode);
        assert_eq!(row.status, "not_assessed", "mode {mode}");
        assert!(!row.details.contains_key("Related vulnerability"));
    }
}
#[test]
fn vnc_enforcement_candidate_requires_supported_successful_password_only_capabilities() {
    let supported = base();
    assert!(candidate(&supported));
    let mut row = supported.clone();
    row.status = "not_assessed".into();
    assert!(!candidate(&row));
    let mut row = supported.clone();
    row.id = "native-other".into();
    assert!(!candidate(&row));
    for values in [
        vec![],
        vec!["1: None (advertised only)".into()],
        vec!["2: VNC Authentication".into(), "19: VeNCrypt".into()],
    ] {
        let mut row = supported.clone();
        row.details
            .insert("Security type advertisements".into(), values);
        assert!(!candidate(&row));
    }
    for version in ["3.3", "3.7", "3.9"] {
        let mut row = supported.clone();
        row.details
            .insert("Negotiated RFB version".into(), vec![version.into()]);
        assert!(!candidate(&row));
    }
}
#[test]
fn vnc_inventory_gates_a_second_pinned_exchange_and_preserves_the_capability_row() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket.write_all(b"RFB 003.008\n").unwrap();
        assert_eq!(bytes(&mut socket, 12), b"RFB 003.008\n");
        socket.write_all(&[1, 2]).unwrap();
        finish(socket);
        let (socket, _) = listener.accept().unwrap();
        exchange(socket, 1);
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err());
    });
    let rows = crate::native_inventory::run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        "VNC",
        Duration::from_secs(1),
        || true,
    );
    server.join().unwrap();
    assert!(crate::protocol_checks::validate(&rows));
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].id, "native-vnc-info");
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[1].id, "native-vnc-unoffered-none");
    assert_eq!(rows[1].status, "observed");
}
#[test]
fn vnc_cancelled_or_exhausted_followup_stays_unassessed_without_new_connections() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = Endpoint {
        address: listener.local_addr().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    };
    for row in [
        run(
            endpoint,
            Instant::now() + Duration::from_secs(1),
            &mut || false,
        ),
        run(
            endpoint,
            Instant::now() - Duration::from_millis(1),
            &mut || true,
        ),
    ] {
        assert_eq!(row.status, "not_assessed");
    }
    assert!(listener.accept().is_err());
}
#[test]
fn quiet_check_restores_overall_deadline_and_rejects_invalid_window() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert_eq!(bytes(&mut socket, 1), [1]);
        socket.write_all(&[2]).unwrap();
        finish(socket);
    });
    let mut active = || true;
    let mut session = Session::connect(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Instant::now() + Duration::from_secs(1),
        &mut active,
    )
    .unwrap();
    assert!(matches!(
        session.expect_quiet(Duration::from_millis(101)),
        Err(Error::InvalidResponse)
    ));
    session.expect_quiet(Duration::from_millis(20)).unwrap();
    session.send(&[1]).unwrap();
    assert_eq!(session.exact(1).unwrap(), [2]);
    drop(session);
    server.join().unwrap();
}
