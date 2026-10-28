// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::auth::AuditConfig;

fn le32(value: u32) -> [u8; 4] {
    value.to_le_bytes()
}
fn utf16_bytes(value: &str) -> Vec<u8> {
    value
        .encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect()
}
fn align8(bytes: &mut Vec<u8>) {
    while !bytes.len().is_multiple_of(8) {
        bytes.push(0);
    }
}
fn perf_fixture() -> Vec<u8> {
    let header = 48usize;
    let name = utf16_bytes("explorer");
    let mut object = Vec::new();
    // Placeholder object header; lengths patched after body is known.
    object.extend([0u8; 40]);
    // counters: placeholder title 6 size 8, pid title 784 size 4
    object.extend(le32(6));
    object.extend(le32(8));
    object.extend(le32(784));
    object.extend(le32(4));
    let definition = object.len();
    let detail = definition;
    let instance_header = 32usize;
    let instance_start = object.len();
    object.extend(le32(0)); // instance length placeholder
    object.extend(le32(0));
    object.extend(le32(name.len() as u32));
    object.extend(le32(instance_header as u32));
    object.extend([0u8; 16]);
    object.extend(&name);
    while !(object.len() - instance_start).is_multiple_of(8) {
        object.push(0);
    }
    let instance_len = object.len() - instance_start;
    object[instance_start..instance_start + 4].copy_from_slice(&le32(instance_len as u32));
    object.extend(le32(0)); // unused first counter (8 bytes)
    object.extend(le32(0));
    object.extend(le32(4242)); // pid
    align8(&mut object);
    let object_len = object.len();
    object[0..4].copy_from_slice(&le32(object_len as u32));
    object[4..8].copy_from_slice(&le32(definition as u32));
    object[8..12].copy_from_slice(&le32(230));
    object[24..28].copy_from_slice(&le32(detail as u32));
    object[28..32].copy_from_slice(&le32(2));
    object[32..36].copy_from_slice(&le32(1));
    let total = header + object_len;
    let mut block = Vec::new();
    // Signature is four UTF-16 code units without a terminator.
    block.extend(b"P\0E\0R\0F\0");
    block.extend(le32(1));
    block.extend(le32(1));
    block.extend(le32(0));
    block.extend(le32(total as u32));
    block.extend(le32(header as u32));
    block.extend(le32(1));
    block.extend(le32(0xffffffff));
    while block.len() < header {
        block.push(0);
    }
    block.extend(object);
    assert_eq!(block.len(), total);
    block
}

#[test]
fn process_perf_fixture_projects_name_and_pid() {
    let entries = parse_processes(&perf_fixture()).unwrap();
    assert_eq!(entries, vec!["explorer; pid=4242".to_string()]);
}

#[test]
fn process_parser_rejects_bad_signature_and_limits() {
    let mut bad = perf_fixture();
    bad[0] = b'X';
    assert!(parse_processes(&bad).is_err());
    assert!(parse_processes(&[]).is_err());
    assert!(parse_processes(&vec![0; MAX_VALUE + 1]).is_err());
}

#[test]
fn registry_string_and_dword_helpers_validate_shapes() {
    assert_eq!(reg_sz(&utf16_bytes("Windows")).unwrap(), "Windows");
    assert!(reg_sz(b"x").is_err());
    assert_eq!(reg_dword(&1u32.to_le_bytes()).unwrap(), 1);
    assert!(reg_dword(&[1, 2]).is_err());
}

#[test]
fn query_reply_parses_bounded_payload_and_rejects_oversize() {
    let mut body = Vec::new();
    body.extend(words(&[0x20000, 1])); // type REG_SZ
    let payload = utf16_bytes("lab");
    body.extend(words(&[
        0x20004,
        payload.len() as u32,
        0,
        payload.len() as u32,
    ]));
    body.extend(&payload);
    while !body.len().is_multiple_of(4) {
        body.push(0);
    }
    body.extend(words(&[0x20008, payload.len() as u32]));
    body.extend(words(&[0x2000c, payload.len() as u32]));
    body.extend(words(&[0]));
    let (kind, data) = query_reply(&body).unwrap();
    assert_eq!(kind, 1);
    assert_eq!(reg_sz(&data).unwrap(), "lab");
    let mut over = Vec::new();
    over.extend(words(&[0x20000, 1]));
    over.extend(words(&[0x20004, (MAX_VALUE as u32) + 1, 0, 4]));
    over.extend(le32(1));
    over.extend(words(&[0x20008, 4]));
    over.extend(words(&[0x2000c, 4]));
    over.extend(words(&[0]));
    assert!(query_reply(&over).is_err());
}

#[test]
fn credential_and_factory_gates_leave_rows_unassessed() {
    let endpoint = Endpoint {
        address: "127.0.0.1:445".parse().unwrap(),
        host: "127.0.0.1",
        interface: "",
        tls: false,
    };
    let mut audit = AuditConfig {
        enabled: true,
        factory_defaults: true,
        usernames: vec!["operator".into()],
        passwords: vec!["secret".into()],
        ..Default::default()
    };
    let rows = run(endpoint, &audit, Duration::from_millis(20), &mut || true);
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|row| row.status == "not_assessed"));
    audit.factory_defaults = false;
    audit.usernames.clear();
    let rows = run(endpoint, &audit, Duration::from_millis(20), &mut || true);
    assert!(rows.iter().all(|row| row.status == "not_assessed"));
}

#[test]
fn cancellation_keeps_unassessed_without_panic() {
    let endpoint = Endpoint {
        address: "127.0.0.1:445".parse().unwrap(),
        host: "127.0.0.1",
        interface: "",
        tls: false,
    };
    let audit = AuditConfig {
        enabled: true,
        factory_defaults: false,
        usernames: vec!["operator".into()],
        passwords: vec!["secret".into()],
        ..Default::default()
    };
    let rows = run(endpoint, &audit, Duration::from_millis(20), &mut || false);
    assert!(crate::protocol_checks::validate(&rows));
    assert!(rows.iter().all(|row| row.status == "not_assessed"));
}

#[test]
fn projected_secrets_are_redacted() {
    let audit = AuditConfig {
        passwords: vec!["secret-value".into()],
        ..Default::default()
    };
    let out = project(vec!["name=secret-value".into()], &audit);
    assert_eq!(out, vec!["name=[REDACTED]".to_string()]);
}
