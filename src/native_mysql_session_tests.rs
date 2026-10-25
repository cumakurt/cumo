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
fn result(profile: &Profile, rows: &[Vec<Option<&str>>]) -> Vec<u8> {
    let mut response = Vec::new();
    let mut seq = 1;
    packet(&mut seq, &[profile.columns.len() as u8], &mut response);
    for name in profile.columns {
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
fn execute(response: Vec<u8>, active: &mut dyn FnMut() -> bool) -> (Vec<ResultRow>, bool, Vec<u8>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let control = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (_peer, _) = listener.accept().unwrap();
    let sent = Arc::new(Mutex::new(Vec::new()));
    let mut fixture = Fixture {
        response: Cursor::new(response),
        sent: sent.clone(),
    };
    let (rows, healthy) = run(
        &mut fixture,
        &control,
        "fixture-secret",
        Instant::now() + Duration::from_secs(5),
        active,
    );
    let bytes = sent.lock().unwrap().clone();
    (rows, healthy, bytes)
}
#[test]
fn five_fixed_queries_have_typed_bounded_results_and_redact_configuration_paths() {
    let mut response = result(&PROFILES[0], &[vec![Some("inventory")]]);
    response.extend(result(
        &PROFILES[1],
        &[vec![Some("reader"), Some("localhost")]],
    ));
    response.extend(result(
        &PROFILES[2],
        &[
            vec![Some("secure_file_priv"), Some("/private/export")],
            vec![Some("local_infile"), Some("OFF")],
        ],
    ));
    response.extend(result(&PROFILES[3], &[]));
    response.extend(result(
        &PROFILES[4],
        &[vec![Some("8.4.1"), None, Some("1")]],
    ));
    let (rows, healthy, sent) = execute(response, &mut || true);
    assert!(healthy);
    assert_eq!(rows.len(), 5);
    assert!(rows.iter().all(|r| r.status == "observed"));
    assert!(crate::protocol_checks::validate(&rows));
    let persisted = serde_json::to_string(&rows).unwrap();
    assert!(!persisted.contains("/private/export"));
    assert!(!persisted.contains("fixture-secret"));
    assert!(persisted.contains("directory restricted"));
    assert!(persisted.contains("null"));
    let mut at = 0;
    for profile in &PROFILES {
        let size = usize::from(sent[at]) | (usize::from(sent[at + 1]) << 8);
        assert_eq!(&sent[at + 3..at + 5], &[0, 3]);
        assert_eq!(&sent[at + 5..at + 4 + size], profile.query.as_bytes());
        at += size + 4;
    }
    assert_eq!(at, sent.len());
}
#[test]
fn permission_denial_is_local_to_query_and_does_not_expose_server_message() {
    let mut response = vec![];
    let mut seq = 1;
    packet(
        &mut seq,
        b"\xff\x76\x04#42000private denial body",
        &mut response,
    );
    for p in &PROFILES[1..] {
        response.extend(result(p, &[]));
    }
    let (rows, healthy, _) = execute(response, &mut || true);
    assert!(healthy);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[1..].iter().all(|r| r.status == "observed"));
    assert!(
        !serde_json::to_string(&rows)
            .unwrap()
            .contains("private denial")
    );
}
#[test]
fn local_infile_wrong_sequence_and_truncation_stop_all_following_queries() {
    for response in [
        vec![1, 0, 0, 1, 251],
        vec![1, 0, 0, 2, 1],
        vec![10, 0, 0, 1, 1],
    ] {
        let (rows, healthy, sent) = execute(response, &mut || true);
        assert!(!healthy);
        assert!(rows.iter().all(|r| r.status == "not_assessed"));
        assert_eq!(sent.len(), PROFILES[0].query.len() + 5);
    }
}
#[test]
fn cancellation_sends_no_metadata_query() {
    let (rows, healthy, sent) = execute(vec![], &mut || false);
    assert!(!healthy);
    assert!(sent.is_empty());
    assert!(rows.iter().all(|r| r.status == "not_assessed"));
}
#[test]
fn canonical_lengths_null_and_complete_rows_are_enforced() {
    assert_eq!(length(&[252, 250, 0], &mut 0), Err(Failure::Invalid));
    assert_eq!(length(&[253, 255, 255, 0], &mut 0), Err(Failure::Invalid));
    assert_eq!(length(&[255], &mut 0), Err(Failure::Invalid));
    assert_eq!(values(&[251], 1, ""), Ok(vec![None]));
    assert_eq!(values(&[251, 0], 1, ""), Err(Failure::Invalid));
    let mut reflected = vec![];
    string("reflected fixture-secret body", &mut reflected);
    assert_eq!(
        values(&reflected, 1, "fixture-secret"),
        Err(Failure::Invalid)
    );
    assert_eq!(eof(&[254, 0, 0, 8, 0]), Err(Failure::Invalid));
}
#[test]
fn unexpected_configuration_keys_and_duplicate_variables_are_not_retained() {
    for rows in [
        vec![vec![Some("password".into()), Some("value".into())]],
        vec![vec![Some("version".into()), Some("8".into())]; 2],
    ] {
        assert_eq!(project(&PROFILES[2], rows), Err(Failure::Invalid));
    }
}

#[test]
fn configured_empty_secret_indicator_preserves_transport_and_contains_no_identity_or_secret() {
    for secure in [false, true] {
        let row = empty_secret(secure);
        assert_eq!(row.id, "native-mysql-empty-password");
        assert_eq!(row.status, "risk_indicator");
        assert!(row.details.is_empty());
        assert!(row.evidence.contains(if secure {
            "verified TLS"
        } else {
            "TCP without TLS"
        }));
        assert!(crate::protocol_checks::validate(&[row]));
    }
}
