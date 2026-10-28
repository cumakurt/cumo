// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded FTP OPIE/libopie long-USER crash indicator (CVE-2010-1938).
//!
//! After a complete 220 greeting, one short control USER then one malformed
//! long USER (39 ASCII A). Risk on connection drop/close class; normal 5xx/3xx
//! replies are non-risk observations. No exploit shell or second crash loop.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};

const ID: &str = "native-ftp-libopie";
const TITLE: &str = "FTP libopie long-USER crash indicator";
const RECOMMENDATION: &str = "Upgrade OPIE/libopie and the FTP daemon, disable OPIE authentication where unused, and independently verify crash resistance. A drop after one long USER is a qualified CVE-2010-1938-associated indicator, not confirmed code execution.";
const LONG_USER: &[u8] = b"USER AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n"; // 39 A
const CONTROL_USER: &[u8] = b"USER opie\r\n";

const RISK_EVIDENCE: &str = "One pinned FTP control session observed a complete 220 greeting, sent one short control USER, then one malformed long USER (39 ASCII A) associated with CVE-2010-1938. The peer dropped or closed the control connection without a complete FTP reply. Detection only: a single bounded malformed command, no exploit shell, credential, data connection or crash loop.";

const OBSERVED_EVIDENCE: &str = "One pinned FTP control session observed a complete 220 greeting, sent one short control USER, then one malformed long USER (39 ASCII A). The peer returned a complete FTP reply (including 5xx/3xx class). The documented crash/close class was not observed. No exploit shell or crash loop was attempted.";

fn ftp_reply_code(line: &str) -> Option<u16> {
    let bytes = line.as_bytes();
    if bytes.len() < 4
        || !bytes[..3].iter().all(u8::is_ascii_digit)
        || !matches!(bytes[3], b' ' | b'-')
    {
        return None;
    }
    line[..3]
        .parse()
        .ok()
        .filter(|code| (200..=599).contains(code))
}

fn reply(session: &mut Session<'_>) -> Result<(u16, Vec<String>), Error> {
    let (code, lines) = crate::native_inventory::codes(session, false)?;
    if !(200..=599).contains(&code) || lines.iter().any(|line| line.len() > 512) {
        return Err(Error::InvalidResponse);
    }
    Ok((code, lines))
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "FTP libopie long-USER indicator was not assessed: {reason}. No exploit shell, data connection or crash loop was attempted"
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
                "Probe command".into(),
                vec!["One USER with 39 ASCII A after a short control USER".into()],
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
            "Long USER reply".into(),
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
    if reply(&mut session)?.0 != 220 {
        return Ok(unassessed(
            "the control banner was not a complete 220 greeting",
        ));
    }
    let (control_code, _) = match session.send(CONTROL_USER).and_then(|_| reply(&mut session)) {
        Ok(value) => value,
        Err(Error::Cancelled) => return Err(Error::Cancelled),
        Err(_) => {
            return Ok(unassessed(
                "the short control USER did not yield a complete FTP reply; long USER was not sent",
            ));
        }
    };
    if control_code == 421 {
        return Ok(unassessed(
            "the short control USER received 421; long USER was not sent",
        ));
    }
    match session.send(LONG_USER).and_then(|_| session.line()) {
        Ok(line) => match ftp_reply_code(&line) {
            Some(code) => Ok(observed(code)),
            None => Ok(unassessed(
                "the long USER produced a line that is not a complete FTP reply",
            )),
        },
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
#[path = "native_ftp_libopie_tests.rs"]
mod tests;
