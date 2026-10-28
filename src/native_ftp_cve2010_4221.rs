// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded ProFTPD TELNET IAC overflow-shaped indicator (CVE-2010-4221).
//!
//! After a ProFTPD 220 greeting, one TELNET IAC overflow-shaped control write
//! is sent. Risk on connection drop/close class; a complete FTP error reply is
//! a non-risk observation. No shellcode, shell, or second crash loop.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};

const ID: &str = "native-ftp-cve2010-4221";
const TITLE: &str = "ProFTPD TELNET IAC overflow-shaped indicator";
const RECOMMENDATION: &str = "Upgrade ProFTPD past the CVE-2010-4221 fixed releases and restrict FTP exposure. A drop after one IAC-shaped probe is a qualified indicator, not confirmed remote code execution.";
const IAC_PAIR: &[u8] = &[0x00, 0xff];
const IAC_COUNT: usize = 4069;
const FILLER: &[u8] = b"cumo";

const RISK_EVIDENCE: &str = "One pinned FTP control session observed a ProFTPD 220 greeting and sent a single TELNET IAC overflow-shaped probe (bounded IAC pairs plus fixed ASCII filler, no shellcode). The peer dropped or closed the control connection without a complete FTP reply. Detection only: one probe, no exploit shell, credential, data connection or crash loop.";

const OBSERVED_EVIDENCE: &str = "One pinned FTP control session observed a ProFTPD 220 greeting and sent a single TELNET IAC overflow-shaped probe. The peer returned a complete FTP reply. The documented crash/close class was not observed. No exploit shell or crash loop was attempted.";

fn reply(session: &mut Session<'_>) -> Result<(u16, Vec<String>), Error> {
    let (code, lines) = crate::native_inventory::codes(session, false)?;
    if !(200..=599).contains(&code) || lines.iter().any(|line| line.len() > 512) {
        return Err(Error::InvalidResponse);
    }
    Ok((code, lines))
}

fn iac_probe() -> Vec<u8> {
    let mut probe = Vec::with_capacity(IAC_COUNT * 2 + 1 + FILLER.len() * 64 + 1);
    for _ in 0..IAC_COUNT {
        probe.extend_from_slice(IAC_PAIR);
    }
    probe.push(0xff);
    for _ in 0..64 {
        probe.extend_from_slice(FILLER);
    }
    probe.push(b'\n');
    probe
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "ProFTPD TELNET IAC indicator was not assessed: {reason}. No shellcode, exploit shell, data connection or crash loop was attempted"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

fn risk() -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "risk_indicator".into(),
        severity: "high".into(),
        evidence: RISK_EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        details: BTreeMap::from([
            (
                "Probe shape".into(),
                vec![format!(
                    "one write: {IAC_COUNT} TELNET IAC pairs, trailing IAC, fixed cumo filler; no shellcode"
                )],
            ),
            (
                "Outcome class".into(),
                vec!["control-channel drop/close without complete FTP reply".into()],
            ),
        ]),
    }
}

fn observed(code: u16) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        evidence: OBSERVED_EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        details: BTreeMap::from([(
            "IAC probe reply".into(),
            vec![format!("complete FTP reply status {code}")],
        )]),
    }
}

fn assess(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if !active() {
        return Err(Error::Cancelled);
    }
    if !endpoint.is_unicast() {
        return Ok(unassessed("the selected endpoint is not a unicast address"));
    }
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let (code, lines) = reply(&mut session)?;
    if code != 220 {
        return Ok(unassessed(
            "the control banner was not a complete 220 greeting",
        ));
    }
    let greeting = lines.join(" ");
    if !greeting.to_ascii_lowercase().contains("proftpd") {
        return Ok(unassessed(
            "the 220 greeting was not attributed to ProFTPD; IAC probe was not sent",
        ));
    }
    let probe = iac_probe();
    match session.send(&probe).and_then(|_| reply(&mut session)) {
        Ok((code, _)) => Ok(observed(code)),
        Err(Error::Cancelled) => Err(Error::Cancelled),
        Err(Error::InvalidResponse) | Err(Error::Connection) | Err(Error::Deadline) => Ok(risk()),
        Err(error) => Ok(unassessed(error.reason())),
    }
}

pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return Vec::new();
    }
    match assess(endpoint, timeout, active) {
        Ok(row) => vec![row],
        Err(Error::Cancelled) => Vec::new(),
        Err(error) => vec![crate::native_wire::failed(ID, TITLE, error)],
    }
}

#[cfg(test)]
#[path = "native_ftp_cve2010_4221_tests.rs"]
mod tests;
