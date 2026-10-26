// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    time::Duration,
};

const VERSION_PAYLOAD: &str = "VERSION = 7.8.02\nBUILD = DBMServer 7.8.02   Build 021-121-242-175\nOS = UNIX\nINSTROOT = /opt/sdb/MaxDB\nSYSNAME = Linux 3.0.0-12-generic #20-Ubuntu SMP Fri Oct 7 14:56:25 UTC 2011\nLOGON = SUPERSECRET\nCODE = 123456\nSDBDBM_IPCLOCATION = 10.1.2.3\n";
const DATABASE_PAYLOAD: &str = "MAXDB  \t /opt/sdb/MaxDB \t 7.8.02.21\t fast \t running \nMAXDB\t/opt/sdb/MaxDB\t7.8.02.21\tquick\toffline\n";

fn endpoint(address: SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}

fn frame(body: &[u8]) -> Vec<u8> {
    // The reference length prefix counts the whole packet, including itself.
    let mut framed = ((body.len() + 2) as u16).to_le_bytes().to_vec();
    framed.extend_from_slice(body);
    framed
}

fn response(payload: &str, ok: bool) -> Vec<u8> {
    // Full packet offsets: 2-byte length prefix, 22 header bytes, `OK` at
    // offsets 24..26 and payload from offset 27, as parsed by the reference.
    let mut body = vec![0u8; 22];
    body.extend_from_slice(if ok { b"OK\n" } else { b"ER\n" });
    body.extend_from_slice(payload.as_bytes());
    frame(&body)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Handshake,
    Version,
    Database,
}

fn read_request(socket: &mut TcpStream, expected: &[u8]) {
    let mut request = vec![0; expected.len()];
    socket.read_exact(&mut request).unwrap();
    assert_eq!(request, expected);
}

fn fixture(stage: Stage, staged_reply: Vec<u8>) -> Vec<ResultRow> {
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
        read_request(&mut socket, &HANDSHAKE);
        if stage == Stage::Handshake {
            let _ = socket.write_all(&staged_reply);
            crate::native_transport_fixture::finish(socket);
            return;
        }
        let _ = socket.write_all(&response("", true));
        read_request(&mut socket, &DBM_VERSION);
        if stage == Stage::Version {
            let _ = socket.write_all(&staged_reply);
            crate::native_transport_fixture::finish(socket);
            return;
        }
        let _ = socket.write_all(&response(VERSION_PAYLOAD, true));
        read_request(&mut socket, &DB_ENUM);
        let _ = socket.write_all(&staged_reply);
        crate::native_transport_fixture::finish(socket);
    });
    let rows = run(endpoint(address), Duration::from_millis(500), &mut || true);
    server.join().unwrap();
    assert!(crate::protocol_checks::validate(&rows));
    rows
}

fn assert_not_assessed(rows: &[ResultRow]) {
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "not_assessed");
    assert_eq!(rows[0].severity, "info");
    assert!(rows[0].details.contains_key("Assessment"));
    assert!(rows[0].details["Assessment"][0].len() <= 512);
    assert!(rows[0].evidence.len() <= 1024);
}

#[test]
fn complete_version_and_database_inventory_is_observed() {
    let rows = fixture(Stage::Database, response(DATABASE_PAYLOAD, true));
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].severity, "info");
    assert_eq!(
        rows[0].details["Advertised version"],
        ["7.8.02 (unverified advertisement)"]
    );
    assert_eq!(
        rows[0].details["Advertised build"],
        ["DBMServer 7.8.02   Build 021-121-242-175 (unverified advertisement)"]
    );
    assert_eq!(
        rows[0].details["Advertised OS"],
        ["UNIX (unverified advertisement)"]
    );
    assert_eq!(
        rows[0].details["Advertised installation root"],
        ["/opt/sdb/MaxDB (unverified advertisement)"]
    );
    assert_eq!(
        rows[0].details["Advertised system name"],
        [
            "Linux 3.0.0-12-generic #20-Ubuntu SMP Fri Oct 7 14:56:25 UTC 2011 (unverified advertisement)"
        ]
    );
    assert_eq!(rows[0].details["Database records"], ["2"]);
    assert_eq!(
        rows[0].details["Database inventory"],
        [
            "instance=MAXDB; path=/opt/sdb/MaxDB; version=7.8.02.21; kernel=fast; state=running",
            "instance=MAXDB; path=/opt/sdb/MaxDB; version=7.8.02.21; kernel=quick; state=offline",
        ]
    );
    for required in ["unicast", "unverified", "never persisted", "vulnerability"] {
        assert!(
            rows[0].evidence.contains(required),
            "evidence must state {required:?}"
        );
    }
}

#[test]
fn non_allowlisted_version_fields_and_raw_packets_are_never_persisted() {
    let rows = fixture(Stage::Database, response(DATABASE_PAYLOAD, true));
    let saved = serde_json::to_string(&rows).unwrap();
    for private in ["SUPERSECRET", "123456", "10.1.2.3", "5a000000"] {
        assert!(
            !saved.contains(private),
            "private source text persisted: {private}"
        );
    }
    let details = serde_json::to_string(&rows[0].details).unwrap();
    for private in ["LOGON", "CODE", "INSTANCE", "SDBDBM_IPCLOCATION"] {
        assert!(
            !details.contains(private),
            "non-allowlisted field persisted: {private}"
        );
    }
}

#[test]
fn empty_inventory_is_observed_with_zero_records() {
    let rows = fixture(Stage::Database, response("", true));
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["Database records"], ["0"]);
    assert!(rows[0].details["Database inventory"].is_empty());
}

#[test]
fn truncated_frames_and_handshake_replies_are_not_assessed() {
    for staged_reply in [Vec::new(), vec![40, 0, 0, 0], vec![0xff, 0xff], vec![1, 0]] {
        let rows = fixture(Stage::Handshake, staged_reply);
        assert_not_assessed(&rows);
    }
    for stage in [Stage::Version, Stage::Database] {
        let rows = fixture(stage, vec![40, 0, 0, 0]);
        assert_not_assessed(&rows);
    }
}

#[test]
fn malformed_or_incomplete_version_fields_are_not_assessed() {
    for payload in [
        "VERSION = 7.8.02\n",
        "VERSION = 7.8.02\nBUILD = build\nOS = UNIX\nINSTROOT = /opt\nSYSNAME = \n",
        "VERSION = 7.8.02\nBUILD = build\nOS = UNIX\nINSTROOT = /opt\nSYSNAME = Linux\nVERSION = 9.9\n",
        "VERSION = 7.8.02\nBUILD = bad\u{1}\nOS = UNIX\nINSTROOT = /opt\nSYSNAME = Linux\n",
        "VERSION = 7.8.02\nBUILD = build\nOS = UNIX\nINSTROOT = /opt\nSYSNAME = Lin\0ux\n",
    ] {
        let rows = fixture(Stage::Version, response(payload, true));
        assert_not_assessed(&rows);
    }
}

#[test]
fn malformed_database_rows_or_missing_ok_are_not_assessed() {
    for payload in [
        "MAXDB /opt 7.8 fast running\n",
        "MAXDB\t/opt\t7.8\tfast\n",
        "MAXDB\t/opt\t7.8\tfast\trunning\textra\n",
        "MAXDB\t\t7.8\tfast\trunning\n",
    ] {
        let rows = fixture(Stage::Database, response(payload, true));
        assert_not_assessed(&rows);
    }
    let rows = fixture(Stage::Database, response(DATABASE_PAYLOAD, false));
    assert_not_assessed(&rows);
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
        "239.1.2.3:7210".parse().unwrap(),
        "255.255.255.255:7210".parse().unwrap(),
        "0.0.0.0:7210".parse().unwrap(),
    ] {
        let rows = run(endpoint(address), Duration::from_secs(1), &mut || true);
        assert_not_assessed(&rows);
        assert!(rows[0].details["Assessment"][0].contains("Non-unicast"));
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
fn field_projection_matches_the_reference_line_rules() {
    assert_eq!(split_field("VERSION = 7.8.02"), Some(("VERSION", "7.8.02")));
    assert_eq!(split_field("BUILD = a   b"), Some(("BUILD", "a   b")));
    assert_eq!(split_field("KEY= value"), Some(("KEY", "value")));
    assert_eq!(split_field("KEY =value"), None);
    assert_eq!(split_field("KEY = "), Some(("KEY", "")));
    assert_eq!(split_field("A B = value"), None);
    assert_eq!(split_field("not a field"), None);
    assert_eq!(
        database_record("MAXDB\t/opt/sdb\t7.8.02.21\tfast\trunning").unwrap(),
        "instance=MAXDB; path=/opt/sdb; version=7.8.02.21; kernel=fast; state=running"
    );
    assert!(database_record("MAXDB\t/opt\t7.8\tfast").is_err());
}
