// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::auth::AuditConfig;
use std::time::Duration;

fn audit() -> AuditConfig {
    AuditConfig {
        enabled: true,
        factory_defaults: false,
        usernames: vec!["svc-admin".into()],
        passwords: vec!["fixture-only".into()],
        ..Default::default()
    }
}

#[test]
fn create_service_stub_embeds_operator_command() {
    let manager = [7u8; 20];
    let stub = create_service_stub(&manager, "CumoTest", "cmd.exe /c whoami");
    assert_eq!(&stub[..20], &manager);
    let text = String::from_utf8_lossy(&stub);
    // UTF-16LE of command appears in stub.
    let wide: Vec<u8> = "cmd.exe /c whoami"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert!(stub.windows(wide.len()).any(|w| w == wide));
    assert!(text.contains('\0') || stub.len() > 40);
    let open = open_manager_stub(Some(r"\\127.0.0.1"), SC_MANAGER_ALL);
    assert!(open.len() > 8);
}

#[test]
fn parse_create_and_status_fixtures() {
    let mut create = words(&[0]); // null TagId
    create.extend([9; 20]);
    create.extend(words(&[0]));
    let (handle, status) = parse_create(&create).unwrap();
    assert_eq!(handle, [9; 20]);
    assert_eq!(status, 0);
    assert_eq!(parse_status(&words(&[5])).unwrap(), 5);
    let mut close = vec![0; 20];
    close.extend(words(&[0]));
    close_ok(&close).unwrap();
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
