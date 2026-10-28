// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::auth::AuditConfig;
use std::time::Duration;

fn audit() -> AuditConfig {
    AuditConfig {
        enabled: true,
        factory_defaults: false,
        usernames: vec!["console-admin".into()],
        passwords: vec!["console-secret".into()],
        ..Default::default()
    }
}

#[test]
fn selected_matches_domino_console_port() {
    assert!(selected(2050, ""));
    assert!(selected(1, "dominoconsole"));
    assert!(!selected(1352, "nrpc"));
}

#[test]
fn project_redacts_password_shaped_console_lines() {
    let body = "Server name: lab\npassword=console-secret\nAvailability Index: 100\n";
    let lines = project_output(body, Some(&audit()));
    assert!(lines.iter().any(|l| l.contains("Server name")));
    assert!(lines.iter().any(|l| l == "[redacted]"));
    assert!(!lines.iter().any(|l| l.contains("console-secret")));
}

#[test]
fn factory_defaults_and_empty_command_stay_not_assessed() {
    let mut bad = audit();
    bad.factory_defaults = true;
    let endpoint = Endpoint {
        address: "127.0.0.1:1".parse().unwrap(),
        host: "127.0.0.1",
        interface: "",
        tls: false,
    };
    let rows = run(
        endpoint,
        &bad,
        "show server",
        Duration::from_millis(50),
        &mut || true,
    );
    assert_eq!(rows[0].status, "not_assessed");
    let rows = run(
        endpoint,
        &audit(),
        "",
        Duration::from_millis(50),
        &mut || true,
    );
    assert_eq!(rows[0].status, "not_assessed");
}
