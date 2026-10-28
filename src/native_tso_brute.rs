// SPDX-License-Identifier: AGPL-3.0-only
//! Opt-in TSO/E logon comparisons over classic TN3270 (max eight pairs).
//!
//! Requires `brute_force` and a custom audit dictionary. Each attempt uses a
//! fresh TN3270 session, sends `TSO` then at most one username and one password
//! into writable fields, and classifies display markers. Accounts already
//! logged on are skipped (no reconnect kick). Secrets never enter ResultRow.
use crate::{
    auth::AuditConfig,
    native_tn3270::{self, Display},
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

const ID: &str = "native-tso-brute";
const TITLE: &str = "TSO/E logon credential advertisements";
const RECOMMENDATION: &str = "Restrict TN3270/TSO reachability, enforce lockout and MFA where available and rotate any confirmed credentials outside ordinary scan exports";
const EVIDENCE: &str = "Explicit brute_force with a custom audit dictionary (at most eight unique username/password pairs). Each pair opens one fresh classic IBM-3278-2 TN3270 session, sends the fixed TSO routing command, then at most one username and one password into writable fields. Classification uses display markers only (invalid user, bad password, already logged on skip, or accepted logon). already-logged-on accounts are skipped without reconnect kick. Supplied passwords never enter ResultRow evidence or details.";
const MAX_PAIRS: usize = 8;
const REDACTED: &str = "[redacted]";

pub fn validate_audit(audit: &AuditConfig) -> Result<(), String> {
    if !audit.enabled
        || audit.factory_defaults
        || audit.dictionary_source != "custom"
        || audit.usernames.is_empty()
        || audit.passwords.is_empty()
        || audit.usernames.len() > MAX_PAIRS
        || audit.passwords.len() > MAX_PAIRS
    {
        return Err(
            "TSO brute requires brute_force, an enabled custom audit dictionary and at most eight username/password values"
                .into(),
        );
    }
    let mut users = BTreeSet::new();
    for name in &audit.usernames {
        if name.is_empty()
            || name.len() > 7
            || name.as_bytes()[0].is_ascii_digit()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"@#$".contains(&b))
            || !users.insert(name.to_ascii_uppercase())
        {
            return Err(
                "TSO usernames require unique 1–7 character IDs that do not begin with a digit and use only A–Z, 0–9, @, # or $"
                    .into(),
            );
        }
    }
    for password in &audit.passwords {
        if password.len() > 64 || password.chars().any(char::is_control) {
            return Err("TSO passwords require at most 64 bytes without control characters".into());
        }
    }
    Ok(())
}

fn text(screen: &Display) -> String {
    screen.lines.join(" ").to_ascii_uppercase()
}

fn first_writable(screen: &Display, hidden: Option<bool>, min_len: usize) -> Option<usize> {
    screen
        .writable
        .iter()
        .find(|(_, length, is_hidden)| {
            *length >= min_len && hidden.is_none_or(|want| *is_hidden == want)
        })
        .map(|(at, _, _)| *at)
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "TSO/E logon credential advertisements were not assessed: {reason}. No password was retained"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    Accepted,
    BadPassword,
    InvalidUser,
    SkippedLoggedOn,
    Unavailable,
}

fn classify_user_panel(panel: &str) -> Option<Outcome> {
    let panel = panel.to_ascii_uppercase();
    if panel.contains("NOT AUTHORIZED TO USE TSO")
        || panel.contains("IKJ56710I")
        || panel.contains("IKJ56420I")
    {
        return Some(Outcome::InvalidUser);
    }
    None
}

fn classify_pass_panel(panel: &str) -> Outcome {
    let panel = panel.to_ascii_uppercase();
    if panel.contains("ALREADY LOGGED ON") || panel.contains("IKJ56425I") {
        return Outcome::SkippedLoggedOn;
    }
    if panel.contains("IKJ56421I")
        || panel.contains("PASSWORD NOT AUTHORIZED")
        || panel.contains("TSS7101E")
        || panel.contains("TSS7099E")
    {
        return Outcome::BadPassword;
    }
    if panel.contains("IKJ56400I")
        || panel.contains("WELCOME TO TSO")
        || panel.contains("READY")
        || (!panel.contains("PASSWORD") && !panel.contains("LOGON"))
    {
        return Outcome::Accepted;
    }
    Outcome::BadPassword
}

fn attempt(
    endpoint: Endpoint<'_>,
    deadline: Instant,
    user: &str,
    password: &str,
    active: &mut dyn FnMut() -> bool,
) -> Result<Outcome, Error> {
    let mut session = Session::connect(endpoint, deadline, active)?;
    let screen = native_tn3270::initial_display(&mut session)?;
    let body = text(&screen);
    let at = first_writable(&screen, Some(false), 3).unwrap_or(0);
    let after_tso = if body.contains("ENTER USERID")
        || body.contains("TSO/E LOGON")
        || body.contains("ENTER LOGON PARAMETERS")
    {
        screen
    } else {
        native_tn3270::input(&mut session, &[(at, "TSO")])?
    };
    let panel = text(&after_tso);
    if !(panel.contains("ENTER USERID")
        || panel.contains("TSO/E LOGON")
        || panel.contains("ENTER LOGON PARAMETERS")
        || panel.contains("IKJ"))
    {
        return Ok(Outcome::Unavailable);
    }
    let user_at = first_writable(&after_tso, Some(false), user.len()).unwrap_or(0);
    let after_user = native_tn3270::input(&mut session, &[(user_at, &user.to_ascii_uppercase())])?;
    let user_panel = text(&after_user);
    if let Some(outcome) = classify_user_panel(&user_panel) {
        return Ok(outcome);
    }
    if !(user_panel.contains("ENTER LOGON PARAMETERS") || user_panel.contains("PASSWORD")) {
        return Ok(Outcome::Unavailable);
    }
    let pass_at = first_writable(&after_user, Some(true), password.len())
        .or_else(|| first_writable(&after_user, Some(false), password.len()))
        .ok_or(Error::InvalidResponse)?;
    let after_pass = native_tn3270::input(&mut session, &[(pass_at, password)])?;
    Ok(classify_pass_panel(&text(&after_pass)))
}

pub fn run(
    endpoint: Endpoint<'_>,
    audit: &AuditConfig,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return Vec::new();
    }
    if let Err(reason) = validate_audit(audit) {
        return vec![unassessed(&reason)];
    }
    if !endpoint.is_unicast() {
        return vec![unassessed("selected endpoint is not unicast")];
    }
    let deadline = crate::native_wire::deadline(timeout);
    let mut accepted = Vec::new();
    let mut invalid_users = Vec::new();
    let mut bad_passwords = Vec::new();
    let mut skipped = Vec::new();
    let mut pairs = 0usize;
    for user in &audit.usernames {
        for password in &audit.passwords {
            if pairs >= MAX_PAIRS || !active() || Instant::now() >= deadline {
                break;
            }
            pairs += 1;
            match attempt(endpoint, deadline, user, password, active) {
                Ok(Outcome::Accepted) => accepted.push(format!("{user}:{REDACTED}")),
                Ok(Outcome::InvalidUser) => {
                    invalid_users.push(user.clone());
                    break;
                }
                Ok(Outcome::BadPassword) => bad_passwords.push(format!("{user}:{REDACTED}")),
                Ok(Outcome::SkippedLoggedOn) => {
                    skipped.push(user.clone());
                    break;
                }
                Ok(Outcome::Unavailable) | Err(Error::Cancelled) | Err(Error::Deadline) => {
                    return vec![unassessed(
                        "TSO logon panel was unavailable or the session budget ended",
                    )];
                }
                Err(_) => bad_passwords.push(format!("{user}:{REDACTED}")),
            }
        }
    }
    if accepted.is_empty()
        && invalid_users.is_empty()
        && bad_passwords.is_empty()
        && skipped.is_empty()
    {
        return vec![unassessed(
            "no classifiable TSO logon markers were observed for the supplied pairs",
        )];
    }
    let mut details = BTreeMap::new();
    details.insert("Accepted credentials".into(), accepted.clone());
    details.insert("Invalid usernames".into(), invalid_users);
    details.insert("Rejected passwords".into(), bad_passwords);
    details.insert("Skipped already-logged-on".into(), skipped);
    details.insert(
        "Attempt budget".into(),
        vec![format!(
            "{pairs} attempts of at most {MAX_PAIRS}; passwords retained only as {REDACTED}"
        )],
    );
    vec![ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: if accepted.is_empty() {
            "observed".into()
        } else {
            "risk_indicator".into()
        },
        severity: if accepted.is_empty() {
            "info".into()
        } else {
            "high".into()
        },
        details,
        evidence: EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
    }]
}

#[cfg(test)]
#[path = "native_tso_brute_tests.rs"]
mod tests;
