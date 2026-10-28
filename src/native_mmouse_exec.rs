// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded Mobile Mouse remote application launch under execution_checks.
//!
//! CONNECT → CONNECTED (MAC), SETOPTION, SWITCHMODE/SWITCHED, then one
//! SENDPROGRAMACTION RUN with the operator `execution_command`. No KEYSTRING
//! keystroke flood. Output/status lines are truncated and secret-redacted.
use crate::{
    auth::AuditConfig,
    native_execution_output::{project_output, require_audit_account},
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

const ID: &str = "native-mmouse-exec";
const TITLE: &str = "Mobile Mouse remote execution advertisement";
const RECOMMENDATION: &str = "Disable Mobile Mouse on untrusted networks, require a strong password, and restrict which applications the service may launch";
const EVIDENCE: &str = "One bounded Mobile Mouse CONNECT on a selected TCP/51010 peer under explicit execution_checks, using the single configured audit password (or empty). After CONNECTED/MAC and SWITCHMODE/SWITCHED, one SENDPROGRAMACTION RUN carries the operator execution_command. No KEYSTRING sequence is sent. Status lines are truncated to 4 KiB and secret-shaped values replaced with [redacted]. No mouse/keyboard flood or returned-target follow-up.";
const SEP: u8 = 0x1e;
const END: u8 = 0x04;
const MAX_FRAME: usize = 2048;
const DEVICE_ID: &str = "0123456789abcdef0123456789abcdef0123456";
const DEVICE_NAME: &str = "CumoAudit";

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "Mobile Mouse remote execution was not assessed: {reason}. No keystroke flood was sent"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

pub fn selected(port: u16, identified: &str) -> bool {
    port == 51010
        || identified.eq_ignore_ascii_case("mmouse")
        || identified.eq_ignore_ascii_case("mobilemouse")
}

fn frame(parts: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            out.push(SEP);
        }
        out.extend(part.as_bytes());
    }
    out.push(END);
    out
}

fn receive_frame(session: &mut Session<'_>, expect: Option<&str>) -> Result<String, Error> {
    let mut buf = Vec::new();
    for _ in 0..32 {
        let chunk = session.exact(1)?;
        buf.extend_from_slice(&chunk);
        if buf.len() > MAX_FRAME {
            return Err(Error::ByteLimit);
        }
        if chunk[0] == END {
            let text = String::from_utf8_lossy(&buf[..buf.len() - 1]).into_owned();
            if expect.is_none_or(|prefix| text.starts_with(prefix)) {
                return Ok(text);
            }
            // Keep reading until the expected command prefix appears.
            if expect.is_some() {
                buf.clear();
                continue;
            }
            return Ok(text);
        }
    }
    Err(Error::ByteLimit)
}

fn parse_connected(data: &str) -> Result<&str, Error> {
    let mut parts = data.split(char::from(SEP));
    if parts.next() != Some("CONNECTED") {
        return Err(Error::InvalidResponse);
    }
    let ok = parts.next().ok_or(Error::InvalidResponse)?;
    let os = parts.next().ok_or(Error::InvalidResponse)?;
    if ok != "YES" {
        return Err(Error::InvalidResponse);
    }
    if os != "MAC" {
        return Err(Error::InvalidResponse);
    }
    Ok(os)
}

fn switched_reply(swmode: &str) -> Result<Vec<u8>, Error> {
    let mut parts = swmode.split(char::from(SEP));
    let m = parts.next().ok_or(Error::InvalidResponse)?;
    let o = parts.next().ok_or(Error::InvalidResponse)?;
    let a1 = parts.next().ok_or(Error::InvalidResponse)?;
    let a2 = parts.next().ok_or(Error::InvalidResponse)?;
    if m != "SWITCHMODE" {
        return Err(Error::InvalidResponse);
    }
    Ok(frame(&["SWITCHED", o, a1, a2]))
}

/// Build the CONNECT request used by fixtures and live probes.
pub fn connect_request(password: &str) -> Vec<u8> {
    frame(&["CONNECT", password, DEVICE_ID, DEVICE_NAME, "2", "2"])
}

/// Build the RUN action carrying the operator command.
pub fn run_request(command: &str) -> Vec<u8> {
    frame(&["SENDPROGRAMACTION", "RUN", command])
}

fn exchange(
    session: &mut Session<'_>,
    password: &str,
    command: &str,
) -> Result<(String, Vec<String>), Error> {
    session.send(&connect_request(password))?;
    let connected = receive_frame(session, Some("CONNECTED"))?;
    let os = parse_connected(&connected)?.to_owned();
    session.send(&frame(&["SETOPTION", "PRESENTATION", "1"]))?;
    session.send(&frame(&["SETOPTION", "CLIPBOARDSYNC", "1"]))?;
    let swmode = receive_frame(session, Some("SWITCHMODE"))?;
    session.send(&switched_reply(&swmode)?)?;
    session.send(&run_request(command))?;
    let response = receive_frame(session, None).unwrap_or_default();
    Ok((os, project_output(&response, None)))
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
    if let Err(message) = require_audit_account(audit, "Mobile Mouse execution") {
        return vec![unassessed(&message)];
    }
    if !endpoint.is_unicast() || !active() {
        return vec![unassessed(
            "selected unicast endpoint unavailable or cancelled",
        )];
    }
    let password = audit.passwords[0].as_str();
    let deadline = Instant::now() + timeout.min(Duration::from_secs(5));
    let mut row = unassessed("peer did not complete the bounded Mobile Mouse RUN exchange");
    if let Ok(mut session) = Session::connect(endpoint, deadline, active)
        && let Ok((os, lines)) = exchange(&mut session, password, command)
    {
        row.status = "observed".into();
        row.severity = "high".into();
        row.evidence = EVIDENCE.into();
        row.details = BTreeMap::from([
            ("Advertised platform".into(), vec![os]),
            (
                "Execution command length".into(),
                vec![command.len().to_string()],
            ),
            ("Redacted status lines".into(), lines),
        ]);
    }
    let mut rows = vec![row];
    crate::protocol_checks::bound(&mut rows);
    rows
}

#[cfg(test)]
#[path = "native_mmouse_exec_tests.rs"]
mod tests;
