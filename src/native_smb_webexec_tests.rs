// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::auth::AuditConfig;
use std::time::Duration;

fn audit() -> AuditConfig {
    AuditConfig {
        enabled: true,
        factory_defaults: false,
        usernames: vec!["domain\\user".into()],
        passwords: vec!["fixture-only".into()],
        ..Default::default()
    }
}

#[test]
fn start_args_prefix_operator_command() {
    let args = start_args(r"cmd.exe /c whoami");
    assert_eq!(
        args,
        ["install", "software-update", "1", "cmd.exe", "/c", "whoami"]
    );
    let stub = start_service_stub(&[3; 20], &args);
    assert_eq!(&stub[..20], &[3; 20]);
    let wide: Vec<u8> = "software-update"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert!(stub.windows(wide.len()).any(|w| w == wide));
}

#[test]
fn open_service_stub_targets_webexservice() {
    let stub = open_service_stub(&[1; 20], "webexservice", SERVICE_START);
    let wide: Vec<u8> = "webexservice"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert!(stub.windows(wide.len()).any(|w| w == wide));
}

#[test]
fn factory_defaults_block_without_smb() {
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
            tls: false,
        },
        &bad,
        "cmd.exe /c whoami",
        Duration::from_millis(200),
        &mut || true,
    );
    assert_eq!(rows[0].status, "not_assessed");
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
