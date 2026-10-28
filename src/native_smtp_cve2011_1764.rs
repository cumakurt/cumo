// SPDX-License-Identifier: AGPL-3.0-only
//! Exim DKIM CVE-2011-1764 version/capability indicator.
//!
//! Observes Exim 220 version advertisements in the historical 4.70–4.75 window
//! and records EHLO DKIM-related capability text when present. Never sends
//! MAIL/RCPT/DATA, DKIM-Signature format-string payloads, or mail delivery.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};

const ID: &str = "native-smtp-cve2011-1764";
const TITLE: &str = "Exim DKIM CVE-2011-1764 version advertisement";
const RECOMMENDATION: &str = "Upgrade Exim past 4.75, confirm DKIM configuration independently, and restrict unauthenticated submission. A version window advertisement is not format-string exploit proof";

const RISK_EVIDENCE: &str = "One pinned cancellable SMTP session observed an Exim 220 greeting whose parsed version falls in the historical 4.70–4.75 window associated with CVE-2011-1764 DKIM logging flaws. EHLO may record DKIM-related capability text when present. This is a qualified version/capability advertisement indicator only: format-string exploitability, DKIM-on-disk enablement, crash and RCE were not triggered or confirmed. No MAIL/RCPT/DATA, DKIM-Signature payload or mail delivery was sent.";

fn unassessed(reason: &str, details: BTreeMap<String, Vec<String>>) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        details,
        evidence: format!(
            "CVE-2011-1764 Exim DKIM indicator was not assessed: {reason}. No DKIM format-string payload or mail delivery was attempted"
        ),
        recommendation: RECOMMENDATION.into(),
    }
}

fn risk(version: &str, dkim_ads: Vec<String>) -> ResultRow {
    let mut details = BTreeMap::from([
        (
            "Exim version advertisement".into(),
            vec![format!("{version}; within historical 4.70-4.75 CVE-2011-1764 window")],
        ),
        (
            "Advisory framing".into(),
            vec![
                "Version/capability advertisement indicator for CVE-2011-1764; not format-string exploit proof".into(),
            ],
        ),
    ]);
    if !dkim_ads.is_empty() {
        details.insert("DKIM-related EHLO advertisements".into(), dkim_ads);
    } else {
        details.insert(
            "DKIM-related EHLO advertisements".into(),
            vec![
                "none in EHLO; version window alone is the indicator (DKIM was default in that series)".into(),
            ],
        );
    }
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "risk_indicator".into(),
        severity: "medium".into(),
        details,
        evidence: RISK_EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
    }
}

fn codes(session: &mut Session<'_>) -> Result<(u16, Vec<String>), Error> {
    crate::native_inventory::codes(session, true)
}

/// Parse `Exim X.Y` or `Exim X.Y.Z` from greeting text; return "X.Y" major.minor.
pub fn parse_exim_version(greeting: &str) -> Option<(u16, u16, String)> {
    let lower = greeting.to_ascii_lowercase();
    let idx = lower.find("exim")?;
    let after = greeting[idx + 4..].trim_start();
    let mut parts = after.split(|c: char| !c.is_ascii_digit() && c != '.');
    let token = parts.next().filter(|t| !t.is_empty())?;
    let mut nums = token.split('.');
    let major: u16 = nums.next()?.parse().ok()?;
    let minor: u16 = nums.next()?.parse().ok()?;
    // Optional patch is ignored for the advisory window comparison.
    let _patch = nums.next();
    if nums.next().is_some() {
        return None;
    }
    Some((major, minor, format!("{major}.{minor}")))
}

fn in_window(major: u16, minor: u16) -> bool {
    major == 4 && (70..=75).contains(&minor)
}

fn dkim_lines(capabilities: &[String]) -> Vec<String> {
    capabilities
        .iter()
        .filter(|line| line.to_ascii_lowercase().contains("dkim"))
        .cloned()
        .collect()
}

pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !endpoint.is_unicast() {
        return vec![crate::native_wire::failed(
            ID,
            TITLE,
            Error::InvalidResponse,
        )];
    }
    let mut session =
        match Session::connect(endpoint, crate::native_wire::deadline(timeout), active) {
            Ok(session) => session,
            Err(error) => return vec![crate::native_wire::failed(ID, TITLE, error)],
        };
    let (code, greeting_lines) = match codes(&mut session) {
        Ok(value) => value,
        Err(error) => return vec![crate::native_wire::failed(ID, TITLE, error)],
    };
    if code != 220 {
        return vec![unassessed(
            "SMTP greeting was not 220",
            BTreeMap::from([("Greeting status".into(), vec![code.to_string()])]),
        )];
    }
    let greeting = greeting_lines.join(" ");
    let Some((major, minor, version)) = parse_exim_version(&greeting) else {
        return vec![unassessed(
            "220 greeting did not advertise a parseable Exim version",
            BTreeMap::from([(
                "Greeting product".into(),
                vec!["Exim major.minor token absent or unparseable".into()],
            )]),
        )];
    };
    if let Err(error) = session.send(b"EHLO cumo.invalid\r\n") {
        return vec![crate::native_wire::failed(ID, TITLE, error)];
    }
    let (ehlo_code, capabilities) = match codes(&mut session) {
        Ok(value) => value,
        Err(error) => return vec![crate::native_wire::failed(ID, TITLE, error)],
    };
    let dkim = if ehlo_code == 250 {
        dkim_lines(&capabilities)
    } else {
        Vec::new()
    };
    let _ = session.send(b"QUIT\r\n");
    if !in_window(major, minor) {
        return vec![unassessed(
            &format!("Exim {version} is outside the 4.70-4.75 window"),
            BTreeMap::from([
                ("Exim version advertisement".into(), vec![version]),
                (
                    "DKIM-related EHLO advertisements".into(),
                    if dkim.is_empty() {
                        vec!["none".into()]
                    } else {
                        dkim
                    },
                ),
            ]),
        )];
    }
    vec![risk(&version, dkim)]
}

#[cfg(test)]
#[path = "native_smtp_cve2011_1764_tests.rs"]
mod tests;
