// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
};

fn endpoint(address: SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}

fn run_fixture(reply: Vec<u8>) -> Vec<ResultRow> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        // The client may reject a bounded reply before taking every byte.
        let _ = socket.write_all(&reply);
        crate::native_transport_fixture::finish(socket);
    });
    let rows = run(endpoint(address), Duration::from_millis(500), &mut || true);
    server.join().unwrap();
    assert!(crate::protocol_checks::validate(&rows));
    rows
}

fn assert_not_assessed(rows: &[ResultRow]) {
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert_eq!(row.status, "not_assessed");
        assert_eq!(row.severity, "info");
        assert!(row.details.contains_key("Assessment"));
        assert!(row.evidence.len() <= 1024);
        assert!(!row.evidence.contains('\0'));
    }
}

#[test]
fn inventory_dispatch_reaches_netbus_for_the_protocol_alias() {
    for protocol in ["NetBus", "NETBUS"] {
        let rows = crate::native_transport_fixture::run(protocol, |mut socket| {
            socket.write_all(b"NetBus 1.70\r").unwrap();
            crate::native_transport_fixture::finish(socket);
        });
        assert_eq!(rows.len(), 2, "{protocol}");
        assert_eq!(rows[0].id, "native-netbus-info");
        assert_eq!(rows[0].status, "observed");
        assert_eq!(
            crate::native_inventory::confirmed_protocol(&rows),
            Some("NetBus")
        );
    }
}

#[test]
fn complete_banner_observes_both_rows_with_a_strict_version_token() {
    let rows = run_fixture(b"NetBus 1.70\r".to_vec());
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].id, "native-netbus-info");
    assert_eq!(rows[1].id, "native-netbus-version");
    for row in &rows {
        assert_eq!(row.status, "observed");
        assert_eq!(row.severity, "info");
        assert_eq!(
            row.details["Advertised version token"],
            ["1.70 (unverified banner advertisement)"]
        );
        assert!(row.details["Banner framing"][0].contains("128 bytes"));
        assert!(row.evidence.contains("unverified"));
        assert!(row.evidence.contains("unicast"));
        assert!(row.evidence.len() <= 1024);
    }
    assert!(rows[0].details.contains_key("Authenticated inventory"));
    assert!(rows[1].details.contains_key("Honeypot discrimination"));
    assert!(!rows[1].details["Honeypot discrimination"][0].is_empty());
}

#[test]
fn no_command_authentication_or_password_line_is_sent() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket.write_all(b"NetBus 1.70\r").unwrap();
        // The client must close without sending a greeting response, an
        // authentication line or any Get* request.
        let mut extra = [0u8; 64];
        assert_eq!(socket.read(&mut extra).unwrap(), 0);
    });
    let rows = run(endpoint(address), Duration::from_millis(500), &mut || true);
    server.join().unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|row| row.status == "observed"));
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn raw_banner_text_identifiers_and_serials_are_never_persisted() {
    let rows = run_fixture(b"NetBus 1.70 SERIAL-ABC123 C:\\Program Files\\private\r".to_vec());
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|row| row.status == "observed"));
    assert_eq!(
        rows[0].details["Advertised version token"],
        ["1.70 (unverified banner advertisement)"]
    );
    let serialized = serde_json::to_string(&rows).unwrap();
    for discarded in ["SERIAL-ABC123", "Program Files", "private"] {
        assert!(
            !serialized.contains(discarded),
            "banner text {discarded:?} must not be persisted"
        );
    }
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn non_version_or_ambiguous_tokens_are_discarded_while_the_banner_stays_observed() {
    for (reply, expected) in [
        (
            b"NetBus\r".to_vec(),
            "No strict dotted-numeric version token advertised",
        ),
        (
            b"NetBus Pro 9\r".to_vec(),
            "No strict dotted-numeric version token advertised",
        ),
        (
            b"NetBus 1.70.0.0.0\r".to_vec(),
            "No strict dotted-numeric version token advertised",
        ),
        (
            b"NetBus 1.\r".to_vec(),
            "No strict dotted-numeric version token advertised",
        ),
        (
            b"NetBus 0000001.2\r".to_vec(),
            "No strict dotted-numeric version token advertised",
        ),
    ] {
        let rows = run_fixture(reply);
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|row| row.status == "observed"));
        assert_eq!(rows[0].details["Advertised version token"], [expected]);
    }
}

#[test]
fn malformed_truncated_and_oversized_banners_are_not_assessed() {
    let oversized = [vec![b'A'; 129], vec![b'\r']].concat();
    for reply in [
        b"HTTP/1.1 200 OK\r".to_vec(),
        b"netbus 1.70\r".to_vec(),
        b"\r".to_vec(),
        b"NetBus 1.70\nSECRET\r".to_vec(),
        b"NetBus 1.70\0\r".to_vec(),
        b"NetBus \xff\r".to_vec(),
        b"NetBus".to_vec(),
        oversized,
    ] {
        let rows = run_fixture(reply);
        assert_not_assessed(&rows);
    }
}

#[test]
fn cancellation_before_network_returns_no_rows_and_never_connects() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    assert!(run(endpoint(address), Duration::from_secs(1), &mut || false).is_empty());
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn non_unicast_and_tls_endpoints_are_rejected_before_transport() {
    for address in [
        "224.0.0.1:12345".parse().unwrap(),
        "255.255.255.255:12345".parse().unwrap(),
        "0.0.0.0:12345".parse().unwrap(),
    ] {
        let rows = run(endpoint(address), Duration::from_secs(1), &mut || true);
        assert_not_assessed(&rows);
        assert!(rows[0].details["Assessment"][0].contains("rejected before transport"));
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let rows = run(
        Endpoint {
            tls: true,
            ..endpoint(address)
        },
        Duration::from_secs(1),
        &mut || true,
    );
    assert_not_assessed(&rows);
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn scope_evidence_states_bounds_and_unverified_advertisements() {
    let rows = run_fixture(b"NetBus 1.70\r".to_vec());
    for row in &rows {
        for required in [
            "One TCP connection",
            "unicast",
            "128 bytes",
            "not retained",
            "unverified",
            "vulnerability",
        ] {
            assert!(
                row.evidence.contains(required),
                "evidence must state {required:?}"
            );
        }
    }
}

#[test]
fn version_projection_rules_are_strict_and_bounded() {
    assert_eq!(version_token("NetBus 1.70"), Some("1.70"));
    assert_eq!(version_token("NetBus  1"), Some("1"));
    assert_eq!(version_token("NetBus 1.2.3.4"), Some("1.2.3.4"));
    assert_eq!(version_token("NetBus"), None);
    assert_eq!(version_token("NetBus "), None);
    assert_eq!(version_token("NetBus 1."), None);
    assert_eq!(version_token("NetBus .1"), None);
    assert_eq!(version_token("NetBus 1..2"), None);
    assert_eq!(version_token("NetBus 1.2.3.4.5"), None);
    assert_eq!(version_token("NetBus 1234567"), None);
    assert_eq!(version_token("NetBus 1a"), None);
    assert_eq!(version_token("Netbus 1.70"), None);
}

#[test]
fn configured_netbus_inventory_uses_one_credential_and_fixed_read_commands_redacting_setup_secret()
{
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket.write_all(b"NetBus 1.70\r").unwrap();
        for (request, response) in [
            ("Password;1;selected-secret\r", "Access;1\r"),
            (
                "GetInfo\r",
                "Info;Program path: C:\\Patch.exe|Clients: 1|\r",
            ),
            (
                "GetSetup\r",
                "Setup;12345;1;returned-secret;to@example.invalid;from@example.invalid;smtp.invalid\r",
            ),
            ("GetACL\r", "ACLList;127.0.0.1|\r"),
            ("GetApps\r", "AppNames;Example application|\r"),
            ("GetVolume\r", "Volume;0;10;20\r"),
        ] {
            let mut wire = vec![0; request.len()];
            socket.read_exact(&mut wire).unwrap();
            assert_eq!(wire, request.as_bytes());
            socket.write_all(response.as_bytes()).unwrap();
        }
        crate::native_transport_fixture::finish(socket);
    });
    let row = configured(
        endpoint(address),
        "selected-secret",
        Duration::from_secs(2),
        &mut || true,
    )
    .unwrap();
    server.join().unwrap();
    assert_eq!(row.status, "observed");
    let json = serde_json::to_string(&row).unwrap();
    assert!(json.contains("Example application") && json.contains("127.0.0.1"));
    for secret in [
        "selected-secret",
        "returned-secret",
        "to@example.invalid",
        "smtp.invalid",
    ] {
        assert!(!json.contains(secret));
    }
    assert!(crate::protocol_checks::validate(&[row]));
}

fn access_fixture(outcomes: [&'static [u8]; 2]) -> Result<ResultRow, Error> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for (index, outcome) in outcomes.into_iter().enumerate() {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            socket.write_all(b"NetBus 1.70\r").unwrap();
            let mut request = Vec::new();
            loop {
                let mut b = [0];
                socket.read_exact(&mut b).unwrap();
                request.push(b[0]);
                if b[0] == b'\r' {
                    break;
                }
            }
            assert_eq!(
                request,
                if index == 0 {
                    b"Password;1;\r".as_slice()
                } else {
                    b"Password;1; \r".as_slice()
                }
            );
            socket.write_all(outcome).unwrap();
            let mut extra = [0];
            assert_eq!(socket.read(&mut extra).unwrap(), 0);
        }
    });
    let result = anonymous_access(endpoint(address), Duration::from_secs(2), &mut || true);
    server.join().unwrap();
    result
}
#[test]
fn independent_access_sessions_distinguish_bypass_empty_and_denied() {
    for (outcomes, status, text) in [
        (
            [b"Access;1\r".as_slice(), b"Access;1\r".as_slice()],
            "risk_indicator",
            "Two distinct",
        ),
        (
            [b"Access;1\r".as_slice(), b"Access;0\r".as_slice()],
            "risk_indicator",
            "Empty credential",
        ),
        (
            [b"Access;0\r".as_slice(), b"Access;1\r".as_slice()],
            "risk_indicator",
            "Single-space",
        ),
        (
            [b"Access;0\r".as_slice(), b"Access;0\r".as_slice()],
            "observed",
            "Both fixed",
        ),
    ] {
        let row = access_fixture(outcomes).unwrap();
        assert_eq!(row.status, status);
        assert!(row.details["Authentication outcomes"][0].contains(text));
        assert!(crate::protocol_checks::validate(&[row]));
    }
}
#[test]
fn access_cancel_and_unsupported_tls_never_connect() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let ep = endpoint(listener.local_addr().unwrap());
    assert!(matches!(
        anonymous_access(ep, Duration::from_secs(1), &mut || false),
        Err(Error::Cancelled)
    ));
    assert!(
        anonymous_access(
            Endpoint { tls: true, ..ep },
            Duration::from_secs(1),
            &mut || true
        )
        .is_err()
    );
    assert!(listener.accept().is_err());
}
#[test]
fn access_ambiguous_acceptance_is_not_success() {
    assert!(access_fixture([b"Access;0\r", b"Access;1;extra\r"]).is_err());
}

#[test]
fn demonstrated_empty_access_survives_incomplete_second_probe() {
    let row = access_fixture([b"Access;1\r", b"Access;1;extra\r"]).unwrap();
    assert_eq!(row.status, "risk_indicator");
    assert!(row.details["Authentication outcomes"][0].contains("bypass not established"));
    assert!(row.details.contains_key("Second probe"));
}
