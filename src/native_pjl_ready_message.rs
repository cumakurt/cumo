// SPDX-License-Identifier: AGPL-3.0-only
//! PJL ready-display observe / bounded set-and-restore on selected JetDirect peers.
//!
//! Sends `@PJL INFO STATUS` to read `DISPLAY="..."`. An empty configured message is
//! read-only. A non-empty operator message triggers RDYMSG, re-read, then best-effort
//! restore of the prior display; restore failure is recorded without claiming permanence.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};

const ID: &str = "native-pjl-ready-message";
const TITLE: &str = "PJL ready display message";
const INFO_STATUS: &[u8] = b"@PJL INFO STATUS\r\n";
const RECOMMENDATION: &str = "Restrict raw JetDirect/PJL access to authorized management networks; treat display text as unverified device output";

pub fn selected(port: u16, identified: &str) -> bool {
    if matches!(port, 9100..=9102) {
        return true;
    }
    let name = identified.to_ascii_uppercase();
    name.contains("JETDIRECT") || name.contains("PJL") || name == "PRINTER"
}

pub fn validate_message(value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Ok(());
    }
    if value.len() > 64
        || value.bytes().any(|byte| {
            !(byte.is_ascii_graphic() || byte == b' ')
                || byte == b'"'
                || byte == b'\\'
                || byte.is_ascii_control()
        })
    {
        return Err(
            "PJL ready message requires 1–64 printable ASCII characters without quotes, backslashes or controls"
                .into(),
        );
    }
    Ok(())
}

pub fn parse_display(response: &str) -> Option<String> {
    for line in response.split('\n') {
        let line = line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix("DISPLAY=\"")
            && let Some(end) = rest.rfind('"')
        {
            return Some(rest[..end].to_owned());
        }
    }
    None
}

fn escape_pjl_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte == b'\\' || byte == b'"' {
            out.push('\\');
        }
        out.push(byte as char);
    }
    out
}

fn rdymsg_command(display: &str) -> Vec<u8> {
    format!(
        "@PJL RDYMSG DISPLAY = \"{}\"\r\n",
        escape_pjl_string(display)
    )
    .into_bytes()
}

fn read_status(session: &mut Session<'_>) -> Result<String, Error> {
    session.send(INFO_STATUS)?;
    let bytes = session.chunk(4096)?;
    let text = String::from_utf8(bytes).map_err(|_| Error::InvalidResponse)?;
    parse_display(&text).ok_or(Error::InvalidResponse)
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "PJL ready display was not assessed: {reason}. No permanent display change was requested or verified"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

fn observed(details: BTreeMap<String, Vec<String>>, evidence: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        details,
        evidence: evidence.into(),
        recommendation: RECOMMENDATION.into(),
    }
}

fn assess(
    endpoint: Endpoint<'_>,
    mutation: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if !active() {
        return Err(Error::Cancelled);
    }
    if endpoint.tls {
        return Ok(unassessed("TLS endpoints are outside raw JetDirect/PJL"));
    }
    if !endpoint.is_unicast() {
        return Ok(unassessed("the selected endpoint is not a unicast address"));
    }
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let prior = read_status(&mut session)?;
    if mutation.is_empty() {
        return Ok(observed(
            BTreeMap::from([("DISPLAY advertisement".into(), vec![prior])]),
            "One @PJL INFO STATUS read on the selected JetDirect/PJL peer; display text is an unverified device advertisement and no RDYMSG mutation was requested",
        ));
    }
    session.send(&rdymsg_command(mutation))?;
    let after_set = match read_status(&mut session) {
        Ok(value) => value,
        Err(_) => prior.clone(),
    };
    session.send(&rdymsg_command(&prior))?;
    let restore_outcome = match read_status(&mut session) {
        Ok(restored) if restored == prior => "prior display read back after restore RDYMSG".into(),
        Ok(restored) => format!(
            "restore RDYMSG completed but DISPLAY read \"{restored}\" differed from the prior \"{prior}\"; prior state may remain changed"
        ),
        Err(error) => format!(
            "restore RDYMSG was sent but re-read failed: {}; prior display may remain changed",
            error.reason()
        ),
    };
    Ok(observed(
        BTreeMap::from([
            ("Prior DISPLAY".into(), vec![prior.clone()]),
            ("After RDYMSG".into(), vec![after_set]),
            ("Restore outcome".into(), vec![restore_outcome]),
        ]),
        "One bounded PJL set-and-restore sequence on the selected peer: INFO STATUS, RDYMSG with the operator message, INFO STATUS, restore RDYMSG, INFO STATUS. Display values are unverified; restore failure does not imply the mutation persisted but the device may still show the probe message until manually cleared",
    ))
}

pub fn run(
    endpoint: Endpoint<'_>,
    mutation: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return Vec::new();
    }
    if !mutation.is_empty()
        && let Err(reason) = validate_message(mutation)
    {
        return vec![unassessed(&reason)];
    }
    match assess(endpoint, mutation, timeout, active) {
        Ok(row) => vec![row],
        Err(Error::Cancelled) => Vec::new(),
        Err(error) => vec![unassessed(error.reason())],
    }
}

#[cfg(test)]
#[path = "native_pjl_ready_message_tests.rs"]
mod tests;
