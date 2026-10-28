// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{io::Cursor as Input, net::TcpListener};

fn wide(value: &str, out: &mut Vec<u8>) {
    out.extend(value.encode_utf16().flat_map(u16::to_le_bytes));
}

fn metadata(columns: &[&str]) -> Vec<u8> {
    let mut bytes = vec![0x81, columns.len() as u8, 0];
    for alias in columns {
        bytes.extend([
            0,
            0,
            0,
            0,
            1,
            0,
            0xe7,
            0,
            2,
            9,
            4,
            0xd0,
            0,
            0,
            alias.len() as u8,
        ]);
        // nvarchar maximum length 512 bytes (0x0200 little-endian already in bytes above as 0,2)
        wide(alias, &mut bytes);
    }
    bytes
}

fn done(status: u16, count: u64) -> Vec<u8> {
    let mut bytes = vec![0xfd];
    bytes.extend(status.to_le_bytes());
    bytes.extend([0, 0]);
    bytes.extend(count.to_le_bytes());
    bytes
}

fn result_row(values: &[Option<&str>], nbc: bool) -> Vec<u8> {
    assert_eq!(COLUMNS.len(), values.len());
    let mut bytes = metadata(COLUMNS);
    bytes.push(if nbc { 0xd2 } else { 0xd1 });
    if nbc {
        bytes.push(
            values
                .iter()
                .enumerate()
                .fold(0, |bits, (i, v)| bits | (u8::from(v.is_none()) << i)),
        );
    }
    for value in values {
        match value {
            Some(value) => {
                bytes.extend((value.encode_utf16().count() as u16 * 2).to_le_bytes());
                wide(value, &mut bytes);
            }
            None if !nbc => bytes.extend(u16::MAX.to_le_bytes()),
            _ => {}
        }
    }
    bytes.extend(done(0x10, 1));
    bytes
}

fn multi_result(rows: &[&[Option<&str>]]) -> Vec<u8> {
    let mut bytes = metadata(COLUMNS);
    for values in rows {
        assert_eq!(COLUMNS.len(), values.len());
        bytes.push(0xd1);
        for value in *values {
            match value {
                Some(value) => {
                    bytes.extend((value.encode_utf16().count() as u16 * 2).to_le_bytes());
                    wide(value, &mut bytes);
                }
                None => bytes.extend(u16::MAX.to_le_bytes()),
            }
        }
    }
    bytes.extend(done(0x10, rows.len() as u64));
    bytes
}

fn error(number: u32) -> Vec<u8> {
    let mut body = number.to_le_bytes().to_vec();
    body.extend([1, 14]);
    let text = "private hash error text";
    body.extend((text.len() as u16).to_le_bytes());
    wide(text, &mut body);
    body.extend([0, 0]);
    body.extend(1u32.to_le_bytes());
    let mut bytes = vec![0xaa];
    bytes.extend((body.len() as u16).to_le_bytes());
    bytes.extend(body);
    bytes.extend(done(2, 0));
    bytes
}

fn frame(body: &[u8]) -> Vec<u8> {
    let size = body.len() + 8;
    let mut bytes = vec![4, 1, (size >> 8) as u8, size as u8, 0, 47, 1, 0];
    bytes.extend(body);
    bytes
}

struct Fixture {
    input: Input<Vec<u8>>,
    output: Vec<u8>,
}

impl Read for Fixture {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        self.input.read(b)
    }
}

impl Write for Fixture {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.output.extend(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn execute(
    input: Vec<u8>,
    supported: bool,
    active: &mut dyn FnMut() -> bool,
) -> (ResultRow, Vec<u8>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let control = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (_peer, _) = listener.accept().unwrap();
    let mut fixture = Fixture {
        input: Input::new(input),
        output: vec![],
    };
    let row = run_on_session(
        &mut fixture,
        &control,
        "fixture-secret",
        Instant::now() + Duration::from_secs(5),
        active,
        supported,
    );
    (row, fixture.output)
}

fn assert_no_hash_secrets(encoded: &str) {
    assert!(!encoded.contains("0x0100AABBCCDDEEFF"));
    assert!(!encoded.contains("0x0200DEADBEEFCAFEBABE"));
    assert!(!encoded.contains("AABBCCDDEEFF00112233445566778899"));
    assert!(!encoded.contains("fixture-secret"));
    assert!(
        !encoded
            .split(|c: char| !c.is_ascii_hexdigit())
            .any(|part| part.len() >= 32)
    );
}

#[test]
fn redacted_projection_never_retains_mssql_hash_bytes() {
    let projected = project(vec![
        BTreeMap::from([
            ("login_name".into(), Some("sa".into())),
            ("login_type".into(), Some("SQL_LOGIN".into())),
            (
                "password_hash".into(),
                Some("0x0100AABBCCDDEEFF00112233445566778899AABB".into()),
            ),
        ]),
        BTreeMap::from([
            ("login_name".into(), Some("app".into())),
            ("login_type".into(), Some("SQL_LOGIN".into())),
            (
                "password_hash".into(),
                Some("0x0200DEADBEEFCAFEBABE0011223344556677".into()),
            ),
        ]),
    ])
    .unwrap();
    let encoded = projected.join("\n");
    assert!(encoded.contains("[redacted]"));
    assert!(encoded.contains("sql_hash_v1"));
    assert!(encoded.contains("sql_hash_v2"));
    assert_no_hash_secrets(&encoded);
}

#[test]
fn fixture_session_redacts_hash_material_in_serde_export() {
    let input = frame(&multi_result(&[
        &[
            Some("sa"),
            Some("SQL_LOGIN"),
            Some("0x0100AABBCCDDEEFF00112233445566778899AABB"),
        ],
        &[
            Some("app"),
            Some("SQL_LOGIN"),
            Some("0x0200DEADBEEFCAFEBABE0011223344556677"),
        ],
    ]));
    let (row, output) = execute(input, true, &mut || true);
    assert_eq!(row.status, "observed");
    assert_eq!(row.id, ID);
    assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
    let persisted = serde_json::to_string(&row).unwrap();
    assert!(persisted.contains("[redacted]"));
    assert!(persisted.contains("Returned login count"));
    assert_no_hash_secrets(&persisted);
    assert!(output.windows(4).any(|w| w == [1, 1, output[2], output[3]]));
}

#[test]
fn permission_denial_keeps_not_assessed_without_server_text() {
    let (row, _) = execute(frame(&error(229)), true, &mut || true);
    assert_eq!(row.status, "not_assessed");
    let encoded = serde_json::to_string(&row).unwrap();
    assert!(!encoded.contains("private hash error text"));
    assert!(encoded.contains("229"));
}

#[test]
fn unsupported_login_layout_stays_not_assessed() {
    let (row, output) = execute(
        frame(&result_row(
            &[Some("sa"), Some("SQL_LOGIN"), Some("0x01")],
            false,
        )),
        false,
        &mut || true,
    );
    assert_eq!(row.status, "not_assessed");
    assert!(output.is_empty());
}

#[test]
fn gate_rejects_incomplete_audit_without_network() {
    let endpoint = Endpoint {
        address: "127.0.0.1:1433".parse().unwrap(),
        host: "127.0.0.1",
        interface: "",
        tls: true,
    };
    let rows = run(
        endpoint,
        &AuditConfig::default(),
        Duration::from_millis(20),
        &mut || false,
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(!rows[0].evidence.contains("sys.sql_logins hash inventory"));
    assert!(crate::protocol_checks::validate(&rows));
}
