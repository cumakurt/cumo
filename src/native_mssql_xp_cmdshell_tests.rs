// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::auth::AuditConfig;
use std::time::Duration;

fn audit() -> AuditConfig {
    AuditConfig {
        enabled: true,
        factory_defaults: false,
        usernames: vec!["sa".into()],
        passwords: vec!["fixture-only".into()],
        ..Default::default()
    }
}

#[test]
fn exec_sql_escapes_quotes() {
    assert_eq!(exec_sql("whoami"), "EXEC xp_cmdshell 'whoami'");
    assert_eq!(exec_sql("echo 'x'"), "EXEC xp_cmdshell 'echo ''x'''");
}

#[test]
fn collect_output_lines_from_independent_row_fixture() {
    // COLMETADATA one nvarchar column "output" + one ROW "nt authority\\system" + DONE
    let mut bytes = vec![0x81, 0x01, 0x00];
    bytes.extend([0, 0, 0, 0]); // usertype
    bytes.extend([0x09, 0x00]); // flags
    bytes.push(0xe7); // nvarchar
    bytes.extend(64u16.to_le_bytes()); // max
    bytes.extend([0; 5]); // collation
    let name: Vec<u8> = "output".encode_utf16().flat_map(u16::to_le_bytes).collect();
    bytes.push((name.len() / 2) as u8);
    bytes.extend(name);
    bytes.push(0xd1);
    let value: Vec<u8> = "nt authority\\system"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    bytes.extend((value.len() as u16).to_le_bytes());
    bytes.extend(value);
    bytes.push(0xfd);
    bytes.extend([0x10, 0x00]); // status has count
    bytes.extend([0, 0]);
    bytes.extend(1u64.to_le_bytes());
    let (lines, error) = collect_output_lines(&bytes).unwrap();
    assert_eq!(lines, ["nt authority\\system"]);
    assert!(error.is_none());
    let redacted = project_output(&lines.join("\n"), Some(&audit()));
    assert_eq!(redacted, ["nt authority\\system"]);
}

#[test]
fn factory_defaults_block_without_network() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut bad = audit();
    bad.factory_defaults = true;
    let rows = run(
        Endpoint {
            address: format!("127.0.0.1:{port}").parse().unwrap(),
            host: "127.0.0.1",
            interface: "",
            tls: true,
        },
        &bad,
        "whoami",
        Duration::from_millis(200),
        &mut || true,
    );
    assert_eq!(rows[0].status, "not_assessed");
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
