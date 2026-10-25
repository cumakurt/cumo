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
            1,
            9,
            4,
            0xd0,
            0,
            0,
            alias.len() as u8,
        ]);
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
fn result(profile: &Profile, values: &[Option<&str>], nbc: bool) -> Vec<u8> {
    assert_eq!(profile.columns.len(), values.len());
    let mut bytes = metadata(profile.columns);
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
fn error(number: u32) -> Vec<u8> {
    let mut body = number.to_le_bytes().to_vec();
    body.extend([1, 14]);
    let text = "private error text";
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
) -> (Vec<ResultRow>, Vec<u8>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let control = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (_peer, _) = listener.accept().unwrap();
    let mut fixture = Fixture {
        input: Input::new(input),
        output: vec![],
    };
    let rows = run(
        &mut fixture,
        &control,
        "fixture-secret",
        Instant::now() + Duration::from_secs(5),
        active,
        supported,
    );
    (rows, fixture.output)
}
#[test]
fn four_fixed_queries_preserve_nullable_rows_and_one_query_denial_without_raw_error_text() {
    let mut input = frame(&result(
        &PROFILES[0],
        &[Some("clr enabled"), Some("0")],
        false,
    ));
    input.extend(frame(&result(&PROFILES[1], &[Some("master"), None], true)));
    input.extend(frame(&error(229)));
    input.extend(frame(&result(
        &PROFILES[3],
        &[Some("dbo"), Some("inventory"), Some("BASE TABLE")],
        true,
    )));
    let (rows, output) = execute(input, true, &mut || true);
    assert_eq!(
        rows.iter().map(|r| r.status.as_str()).collect::<Vec<_>>(),
        ["observed", "observed", "not_assessed", "observed"]
    );
    assert!(rows[2].evidence.contains("229"));
    let encoded = serde_json::to_string(&rows).unwrap();
    assert!(!encoded.contains("private error text"));
    assert!(!encoded.contains("fixture-secret"));
    assert!(
        rows[1]
            .details
            .values()
            .flatten()
            .any(|v| v.contains("null"))
    );
    // Independently inspect the outgoing wire layout and fixed SQL allowlist.
    let mut at = 0;
    for profile in &PROFILES {
        let size = u16::from_be_bytes([output[at + 2], output[at + 3]]) as usize;
        let request = &output[at..at + size];
        assert_eq!(&request[..2], &[1, 1]);
        assert_eq!(&request[8..18], &[22, 0, 0, 0, 18, 0, 0, 0, 2, 0]);
        assert_eq!(&request[18..26], &[0; 8]);
        assert_eq!(&request[26..30], &[1, 0, 0, 0]);
        let sql = String::from_utf16(
            &request[30..]
                .chunks_exact(2)
                .map(|p| u16::from_le_bytes([p[0], p[1]]))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert_eq!(sql, profile.sql);
        assert!(sql.starts_with("SELECT "));
        at += size;
    }
    assert_eq!(at, output.len());
}
#[test]
fn every_truncation_additional_result_wrong_alias_type_status_and_secret_reflection_is_rejected() {
    let valid = result(&PROFILES[0], &[Some("clr enabled"), Some("0")], false);
    assert!(decode(&valid, &PROFILES[0], "fixture-secret").is_ok());
    for end in 0..valid.len() {
        assert!(
            decode(&valid[..end], &PROFILES[0], "fixture-secret").is_err(),
            "cut {end}"
        );
    }
    let mut extra = valid.clone();
    extra.extend(done(0, 0));
    assert!(decode(&extra, &PROFILES[0], "").is_err());
    for status in [1, 4, 0x20, 0x40, 0x80, 0x200, 2, 0x100] {
        let mut changed = valid[..valid.len() - 13].to_vec();
        changed.extend(done(status, 1));
        assert!(
            decode(&changed, &PROFILES[0], "").is_err(),
            "status {status}"
        );
    }
    for offset in [1, 9, 11, 17] {
        let mut changed = valid.clone();
        changed[offset] ^= 0x40;
        assert!(
            decode(&changed, &PROFILES[0], "").is_err(),
            "offset {offset}"
        );
    }
    assert!(
        decode(
            &result(&PROFILES[0], &[Some("fixture-secret"), Some("0")], false),
            &PROFILES[0],
            "fixture-secret"
        )
        .is_err()
    );
    let bad_utf16 = result(&PROFILES[0], &[Some("x"), Some("0")], false);
    let mut bad_utf16 = bad_utf16;
    let row = metadata(PROFILES[0].columns).len();
    bad_utf16[row + 3..row + 5].copy_from_slice(&0xd800u16.to_le_bytes());
    assert!(decode(&bad_utf16, &PROFILES[0], "").is_err());
}
#[test]
fn malformed_response_cancellation_and_unsupported_negotiation_suppress_remaining_queries() {
    let (rows, output) = execute(frame(&[0x81, 0, 0]), true, &mut || true);
    assert!(rows.iter().all(|r| r.status == "not_assessed"));
    assert_eq!(output, batch(PROFILES[0].sql));
    for supported in [true, false] {
        let (rows, output) = execute(vec![], supported, &mut || false);
        assert!(rows.iter().all(|r| r.status == "not_assessed"));
        assert!(output.is_empty());
    }
    let row = empty_secret();
    assert_eq!(row.status, "risk_indicator");
    assert!(row.details.is_empty());
}
#[test]
fn message_requires_complete_bounded_correlated_response_and_consistent_spid() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let control = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (_peer, _) = listener.accept().unwrap();
    for mut bytes in [frame(&[1]), frame(&[1]), frame(&[1]), frame(&[1])] {
        // Wrong packet type, unsupported status and insufficient budget are
        // tested independently below using the same public message reader.
        for (index, value, budget) in [(0, 0x12, 100), (1, 2, 100), (2, 0xff, 100), (0, 4, 8)] {
            let original = bytes[index];
            bytes[index] = value;
            let mut fixture = Fixture {
                input: Input::new(bytes.clone()),
                output: vec![],
            };
            let mut active = || true;
            let mut io = Stream::new(
                &mut fixture,
                &control,
                Instant::now() + Duration::from_secs(1),
                &mut active,
            );
            assert!(message(&mut io, &mut { budget }).is_err());
            bytes[index] = original;
        }
    }
    let mut bytes = frame(&[1, 2]);
    bytes[1] = 0;
    let mut second = frame(&[3]);
    second[5] = 48;
    bytes.extend(second);
    let mut fixture = Fixture {
        input: Input::new(bytes),
        output: vec![],
    };
    let mut active = || true;
    let mut io = Stream::new(
        &mut fixture,
        &control,
        Instant::now() + Duration::from_secs(1),
        &mut active,
    );
    assert!(message(&mut io, &mut 32768).is_err());
}
#[test]
fn metadata_layout_requires_complete_unique_74_loginack_and_final_done() {
    let ack = [0xad, 10, 0, 1, 0x74, 0, 0, 4, 0, 16, 0, 0, 0];
    let mut bytes = ack.to_vec();
    bytes.extend(done(0, 0));
    assert!(login_supports_metadata(&bytes));
    assert!(!login_supports_metadata(&ack));
    for end in 0..bytes.len() {
        assert!(!login_supports_metadata(&bytes[..end]));
    }
    let mut older = bytes.clone();
    older[7] = 3;
    assert!(!login_supports_metadata(&older));
    let mut duplicate = ack.to_vec();
    duplicate.extend(&bytes);
    assert!(!login_supports_metadata(&duplicate));
}
