// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded Lotus Domino console command under execution_checks.
//!
//! TLS session on selected TCP/2050: `#API`, `#UI user,pass`, one operator
//! command, then drain until EndData. Captured lines are truncated/redacted.
use crate::{
    auth::AuditConfig,
    native_execution_output::{MAX_CAPTURE, project_output, require_audit_account},
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

const ID: &str = "native-domcon-cmd";
const TITLE: &str = "Domino console command advertisement";
const RECOMMENDATION: &str = "Restrict Domino console exposure, rotate console credentials, and avoid retaining console output outside authorized audit channels";
const EVIDENCE: &str = "One bounded Domino console TLS session on a selected TCP/2050 peer under explicit execution_checks. After #API and #UI with the single configured audit pair, one operator execution_command is sent and the response is drained until EndData within a 4 KiB capture budget. Secret-shaped lines and audit secrets are replaced with [redacted]. No multi-command chaining beyond the single atom, password retention or returned-target follow-up.";

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "Domino console command was not assessed: {reason}. No console output was retained beyond the redacted capture policy"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

pub fn selected(port: u16, identified: &str) -> bool {
    port == 2050
        || identified.eq_ignore_ascii_case("dominoconsole")
        || identified.eq_ignore_ascii_case("domcon")
}

/// Read lines until EndData (or capture budget), discarding BeginData/EndData markers.
pub fn read_api_block(session: &mut Session<'_>) -> Result<String, Error> {
    let mut raw = String::new();
    let mut saw_end = false;
    for _ in 0..128 {
        if raw.len() >= MAX_CAPTURE {
            break;
        }
        let line = session.line()?;
        if line.contains("EndData") {
            saw_end = true;
            break;
        }
        if line.contains("BeginData") {
            continue;
        }
        if !raw.is_empty() {
            raw.push('\n');
        }
        let remain = MAX_CAPTURE.saturating_sub(raw.len());
        raw.push_str(&line.chars().take(remain).collect::<String>());
    }
    if !saw_end && raw.is_empty() {
        return Err(Error::InvalidResponse);
    }
    Ok(raw)
}

fn exchange(
    session: &mut Session<'_>,
    username: &str,
    password: &str,
    command: &str,
) -> Result<Vec<String>, Error> {
    session.send(b"#API\n")?;
    session.send(format!("#UI {username},{password}\n").as_bytes())?;
    let _ = session.line();
    session.send(b"#EXIT\n")?;
    session.send(format!("{command}\n").as_bytes())?;
    let body = read_api_block(session)?;
    Ok(project_output(
        &body,
        Some(&AuditConfig {
            enabled: true,
            factory_defaults: false,
            usernames: vec![username.into()],
            passwords: vec![password.into()],
            ..Default::default()
        }),
    ))
}

pub fn run(
    endpoint: Endpoint<'_>,
    audit: &AuditConfig,
    command: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if command.is_empty() {
        return vec![unassessed("execution_command was empty")];
    }
    if let Err(message) = require_audit_account(audit, "Domino console command") {
        return vec![unassessed(&message)];
    }
    if !endpoint.is_unicast() || !active() {
        return vec![unassessed(
            "selected unicast endpoint unavailable or cancelled",
        )];
    }
    let deadline = Instant::now() + timeout.min(Duration::from_secs(5));
    let mut row = unassessed("peer did not complete the bounded Domino console exchange");
    // Domino console accepts clear TCP then upgrades (nmap reconnect_ssl).
    if let Ok(mut session) = Session::connect(
        Endpoint {
            tls: false,
            ..endpoint
        },
        deadline,
        active,
    ) && session.start_tls(endpoint.host).is_ok()
        && let Ok(lines) = exchange(
            &mut session,
            &audit.usernames[0],
            &audit.passwords[0],
            command,
        )
    {
        row.status = "observed".into();
        row.severity = "high".into();
        row.evidence = EVIDENCE.into();
        row.details = BTreeMap::from([
            (
                "Execution command length".into(),
                vec![command.len().to_string()],
            ),
            ("Redacted console lines".into(), lines),
        ]);
    }
    let mut rows = vec![row];
    crate::protocol_checks::bound(&mut rows);
    rows
}

#[cfg(test)]
#[path = "native_domcon_cmd_tests.rs"]
mod tests;
