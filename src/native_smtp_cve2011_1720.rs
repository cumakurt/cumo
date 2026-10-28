// SPDX-License-Identifier: AGPL-3.0-only
//! Postfix + Cyrus SASL CVE-2011-1720 advertisement indicator.
//!
//! Correlates a Postfix 220 greeting with Cyrus-associated AUTH mechanisms from
//! EHLO. Optionally starts one AUTH challenge and aborts with `*`. Never sends a
//! second AUTH / kill pair, credentials, MAIL/RCPT/DATA, or crash payload.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};

const ID: &str = "native-smtp-cve2011-1720";
const TITLE: &str = "Postfix Cyrus SASL CVE-2011-1720 AUTH advertisement";
const RECOMMENDATION: &str = "Restrict Cyrus SASL mechanisms for Postfix smtpd to PLAIN/LOGIN where policy allows, apply Postfix CVE-2011-1720 fixes, and independently verify authentication policy. An AUTH advertisement is not crash or RCE proof";

/// Cyrus SASL mechanisms associated with CVE-2011-1720 (excludes PLAIN/LOGIN/ANONYMOUS).
const CYRUS_MECHS: &[&str] = &[
    "CRAM-MD5",
    "DIGEST-MD5",
    "EXTERNAL",
    "GSSAPI",
    "KERBEROS_V4",
    "NTLM",
    "OTP",
    "PASSDSS-3DES-1",
    "SRP",
];

const RISK_EVIDENCE: &str = "One pinned cancellable SMTP session observed a Postfix 220 greeting and EHLO AUTH advertisements that include at least one Cyrus SASL mechanism associated with CVE-2011-1720 (other than PLAIN/LOGIN). A single optional AUTH start may be confirmed then aborted with `*`. This is a qualified precondition/advertisement indicator only: crash, memory corruption, DoS and RCE were not triggered or confirmed. No credentials, MAIL/RCPT/DATA, relay or second AUTH kill probe was sent.";

fn unassessed(reason: &str, details: BTreeMap<String, Vec<String>>) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        details,
        evidence: format!(
            "CVE-2011-1720 Postfix/Cyrus SASL indicator was not assessed: {reason}. No crash payload, second AUTH kill probe, credentials or mail delivery was attempted"
        ),
        recommendation: RECOMMENDATION.into(),
    }
}

fn risk(mechanisms: Vec<String>, cyrus: Vec<String>, auth_confirm: Option<String>) -> ResultRow {
    let mut details = BTreeMap::from([
        ("Advertised AUTH mechanisms".into(), mechanisms),
        ("Cyrus-associated AUTH mechanisms".into(), cyrus),
        (
            "Advisory framing".into(),
            vec![
                "Postfix greeting + Cyrus AUTH advertisement correlation for CVE-2011-1720; not crash/RCE proof".into(),
            ],
        ),
    ]);
    if let Some(confirm) = auth_confirm {
        details.insert("Bounded AUTH abort probe".into(), vec![confirm]);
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

fn parse_auth(lines: &[String]) -> Vec<String> {
    let mut mechanisms = Vec::new();
    for line in lines {
        let normalized = line.replacen('=', " ", 1);
        let mut words = normalized.split_whitespace();
        let Some(head) = words.next() else {
            continue;
        };
        if !head.eq_ignore_ascii_case("AUTH") {
            continue;
        }
        for word in words {
            let upper = word.to_ascii_uppercase();
            if !mechanisms
                .iter()
                .any(|existing: &String| existing == &upper)
            {
                mechanisms.push(upper);
            }
        }
    }
    mechanisms
}

fn is_cyrus(mech: &str) -> bool {
    CYRUS_MECHS
        .iter()
        .any(|known| mech.eq_ignore_ascii_case(known))
}

fn confirm_auth_abort(session: &mut Session<'_>, mech: &str) -> Result<String, Error> {
    session.send(format!("AUTH {mech}\r\n").as_bytes())?;
    let challenge = session.line()?;
    if !(challenge == "334" || challenge.starts_with("334 ")) {
        return Err(Error::InvalidResponse);
    }
    session.send(b"*\r\n")?;
    let abort = session.line()?;
    if abort.len() < 3 || !abort.as_bytes()[..3].iter().all(u8::is_ascii_digit) {
        return Err(Error::InvalidResponse);
    }
    Ok(format!(
        "{mech}: received 334 challenge then aborted with *; reply code {}",
        &abort[..3]
    ))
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
    if !greeting.to_ascii_lowercase().contains("postfix") {
        return vec![unassessed(
            "220 greeting did not advertise Postfix",
            BTreeMap::from([(
                "Greeting product".into(),
                vec!["Postfix token absent from bounded 220 text".into()],
            )]),
        )];
    }
    if let Err(error) = session.send(b"EHLO cumo.invalid\r\n") {
        return vec![crate::native_wire::failed(ID, TITLE, error)];
    }
    let (ehlo_code, capabilities) = match codes(&mut session) {
        Ok(value) => value,
        Err(error) => return vec![crate::native_wire::failed(ID, TITLE, error)],
    };
    if ehlo_code != 250 {
        return vec![unassessed(
            "EHLO did not complete with 250",
            BTreeMap::from([("EHLO status".into(), vec![ehlo_code.to_string()])]),
        )];
    }
    let mechanisms = parse_auth(&capabilities);
    let cyrus: Vec<String> = mechanisms
        .iter()
        .filter(|mech| is_cyrus(mech))
        .cloned()
        .collect();
    if cyrus.is_empty() {
        let _ = session.send(b"QUIT\r\n");
        return vec![unassessed(
            "no Cyrus-associated AUTH mechanisms were advertised",
            BTreeMap::from([(
                "Advertised AUTH mechanisms".into(),
                if mechanisms.is_empty() {
                    vec!["none".into()]
                } else {
                    mechanisms
                },
            )]),
        )];
    }
    let auth_confirm = cyrus
        .first()
        .and_then(|mech| confirm_auth_abort(&mut session, mech).ok());
    let _ = session.send(b"QUIT\r\n");
    vec![risk(mechanisms, cyrus, auth_confirm)]
}

#[cfg(test)]
#[path = "native_smtp_cve2011_1720_tests.rs"]
mod tests;
