// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Cursor, Read, Write},
    net::TcpListener,
    sync::{Arc, Mutex},
};

struct Fixture {
    response: Cursor<Vec<u8>>,
    sent: Arc<Mutex<Vec<u8>>>,
}

impl Read for Fixture {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        self.response.read(b)
    }
}

impl Write for Fixture {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.sent.lock().unwrap().extend(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn packet(sequence: &mut u8, body: &[u8], out: &mut Vec<u8>) {
    out.extend([body.len() as u8, (body.len() >> 8) as u8, 0, *sequence]);
    out.extend(body);
    *sequence = sequence.wrapping_add(1);
}

fn string(value: &str, out: &mut Vec<u8>) {
    assert!(value.len() < 251);
    out.push(value.len() as u8);
    out.extend(value.as_bytes());
}

fn result(rows: &[Vec<Option<&str>>]) -> Vec<u8> {
    let mut response = Vec::new();
    let mut seq = 1;
    packet(&mut seq, &[COLUMNS.len() as u8], &mut response);
    for name in COLUMNS {
        let mut column = Vec::new();
        for value in ["def", "", "", "", name, ""] {
            string(value, &mut column);
        }
        column.extend([12, 45, 0, 160, 0, 0, 0, 253, 0, 0, 0, 0, 0]);
        packet(&mut seq, &column, &mut response);
    }
    packet(&mut seq, &[254, 0, 0, 2, 0], &mut response);
    for row in rows {
        let mut body = Vec::new();
        for value in row {
            if let Some(value) = value {
                string(value, &mut body);
            } else {
                body.push(251);
            }
        }
        packet(&mut seq, &body, &mut response);
    }
    packet(&mut seq, &[254, 0, 0, 2, 0], &mut response);
    response
}

fn execute(response: Vec<u8>, active: &mut dyn FnMut() -> bool) -> (ResultRow, bool, Vec<u8>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let control = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (_peer, _) = listener.accept().unwrap();
    let sent = Arc::new(Mutex::new(Vec::new()));
    let mut fixture = Fixture {
        response: Cursor::new(response),
        sent: sent.clone(),
    };
    let (row, healthy) = run_on_session(
        &mut fixture,
        &control,
        "fixture-secret",
        Instant::now() + Duration::from_secs(5),
        active,
    );
    (row, healthy, sent.lock().unwrap().clone())
}

fn assert_no_hash_secrets(encoded: &str) {
    assert!(!encoded.contains("*ABCDEF"));
    assert!(!encoded.contains("*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19"));
    assert!(!encoded.contains("caching_sha2_password_hash_material"));
    assert!(!encoded.contains("$A$005$abcdefghijklmnopqrstuv"));
    assert!(!encoded.contains("fixture-secret"));
    assert!(
        !encoded
            .split(|c: char| !c.is_ascii_hexdigit())
            .any(|part| part.len() >= 32)
    );
}

#[test]
fn redacted_projection_never_retains_mysql_hash_bytes() {
    let projected = project(vec![
        vec![
            Some("alice".into()),
            Some("%".into()),
            Some("mysql_native_password".into()),
            Some("*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19".into()),
        ],
        vec![
            Some("bob".into()),
            Some("localhost".into()),
            Some("caching_sha2_password".into()),
            Some("caching_sha2_password_hash_material".into()),
        ],
        vec![
            Some("carol".into()),
            Some("127.0.0.1".into()),
            Some("mysql_native_password".into()),
            Some("*ABCDEF0123456789ABCDEF0123456789ABCDEF01".into()),
        ],
    ])
    .unwrap();
    assert_eq!(projected.len(), 3);
    let encoded = projected.join("\n");
    assert!(encoded.contains("[redacted]"));
    assert!(encoded.contains("mysql_native_password"));
    assert!(encoded.contains("caching_sha2_password"));
    assert_no_hash_secrets(&encoded);
}

#[test]
fn fixture_session_redacts_hash_material_in_serde_export() {
    let response = result(&[
        vec![
            Some("alice"),
            Some("%"),
            Some("mysql_native_password"),
            Some("*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19"),
        ],
        vec![
            Some("bob"),
            Some("localhost"),
            Some("caching_sha2_password"),
            Some("$A$005$abcdefghijklmnopqrstuv"),
        ],
    ]);
    let (row, healthy, sent) = execute(response, &mut || true);
    assert!(healthy);
    assert_eq!(row.status, "observed");
    assert_eq!(row.id, ID);
    assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
    let persisted = serde_json::to_string(&row).unwrap();
    assert!(persisted.contains("[redacted]"));
    assert!(persisted.contains("\"Returned account count\""));
    assert_no_hash_secrets(&persisted);
    assert!(sent.windows(QUERY.len()).any(|w| w == QUERY.as_bytes()));
}

#[test]
fn permission_denial_keeps_not_assessed_without_server_text() {
    let mut response = vec![];
    let mut seq = 1;
    packet(
        &mut seq,
        b"\xff\x76\x04#42000private hash denial",
        &mut response,
    );
    let (row, healthy, _) = execute(response, &mut || true);
    assert!(healthy);
    assert_eq!(row.status, "not_assessed");
    let encoded = serde_json::to_string(&row).unwrap();
    assert!(!encoded.contains("private hash denial"));
    assert!(encoded.contains("1142") || encoded.contains("error code"));
}

#[test]
fn gate_rejects_incomplete_audit_without_network() {
    let endpoint = Endpoint {
        address: "127.0.0.1:3306".parse().unwrap(),
        host: "127.0.0.1",
        interface: "",
        tls: false,
    };
    let rows = run(
        endpoint,
        &AuditConfig::default(),
        Duration::from_millis(20),
        &mut || false,
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(!rows[0].evidence.contains("mysql.user hash inventory"));
    assert!(crate::protocol_checks::validate(&rows));
}
