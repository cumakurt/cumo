// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::auth::AuditConfig;
use std::time::Duration;

fn audit() -> AuditConfig {
    AuditConfig {
        enabled: true,
        factory_defaults: false,
        usernames: vec!["auditor".into()],
        passwords: vec!["fixture-only".into()],
        ..Default::default()
    }
}

fn string_payload(kind: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut bytes = vec![kind];
    for part in parts {
        native_ssh::encode_string(part, &mut bytes);
    }
    bytes
}

#[test]
fn password_and_exec_request_framing() {
    let auth = password_request("alice", "secret");
    assert_eq!(auth[0], 50);
    assert!(auth.windows(8).any(|w| w == b"password"));
    let exec = channel_exec(7, "whoami");
    assert_eq!(exec[0], 98);
    assert_eq!(&exec[1..5], &7u32.to_be_bytes());
    assert!(exec.windows(4).any(|w| w == b"exec"));
    assert!(exec.windows(6).any(|w| w == b"whoami"));
}

#[test]
fn memory_transport_exec_captures_and_redacts() {
    let mut open = vec![91];
    open.extend(0u32.to_be_bytes()); // recipient (= local)
    open.extend(9u32.to_be_bytes()); // sender (= remote)
    open.extend(4096u32.to_be_bytes());
    open.extend(32768u32.to_be_bytes());
    let mut data = vec![94];
    data.extend(0u32.to_be_bytes());
    native_ssh::encode_string(b"uid=0(root)\npassword=should-hide\n", &mut data);
    let mut transport = MemoryTransport {
        inbound: vec![
            string_payload(6, &[b"ssh-userauth"]),
            vec![52],
            open,
            vec![99, 0, 0, 0, 0],
            data,
            {
                let mut eof = vec![96];
                eof.extend(0u32.to_be_bytes());
                eof
            },
        ],
        outbound: vec![],
    };
    let output = run_exec(&mut transport, "auditor", "fixture-only", "id").unwrap();
    assert!(output.contains("uid=0(root)"));
    let lines = project_output(&output, Some(&audit()));
    assert!(lines.iter().any(|l| l.contains("uid=0")));
    assert!(lines.iter().any(|l| l == "[redacted]"));
    assert!(!lines.iter().any(|l| l.contains("should-hide")));
    assert!(transport.outbound[0][0] == 5);
    assert!(transport.outbound.iter().any(|p| p[0] == 50));
    assert!(transport.outbound.iter().any(|p| p[0] == 98));
}

#[test]
fn factory_defaults_and_bad_pin_stay_not_assessed() {
    let endpoint = Endpoint {
        address: "127.0.0.1:1".parse().unwrap(),
        host: "127.0.0.1",
        interface: "",
        tls: false,
    };
    let mut bad = audit();
    bad.factory_defaults = true;
    let rows = run(
        endpoint,
        &bad,
        "whoami",
        "",
        Duration::from_millis(50),
        &mut || true,
    );
    assert_eq!(rows[0].status, "not_assessed");
    let rows = run(
        endpoint,
        &audit(),
        "whoami",
        "SHA256:not-a-fingerprint",
        Duration::from_millis(50),
        &mut || true,
    );
    assert_eq!(rows[0].status, "not_assessed");
}
