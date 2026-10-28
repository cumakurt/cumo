// SPDX-License-Identifier: AGPL-3.0-only
//! Opt-in MikroTik Winbox username-existence comparisons (max eight).
//!
//! Requires `brute_force` and a custom audit username dictionary. Each candidate
//! uses a fresh plaintext TCP session. Response length 51 advertises a valid
//! username; length 35 advertises invalid. No password, login, configuration or
//! returned-target follow-up.
use crate::{
    auth::AuditConfig,
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

const ID: &str = "native-mikrotik-user-brute";
const TITLE: &str = "MikroTik Winbox username-existence advertisements";
const RECOMMENDATION: &str = "Restrict Winbox reachability, disable unused accounts and independently review RouterOS authentication policy; length-class signals are not proof of password strength or remote login success";
const EVIDENCE: &str = "Explicit brute_force with a custom audit username dictionary (at most eight unique candidates). Each candidate opens one fresh plaintext Winbox TCP session on the selected peer, sends one length-prefixed username probe and classifies the first reply by exact length: 51 bytes advertises a valid username class and 35 bytes advertises invalid. No password, login completion, configuration command, file access or returned-target follow-up occurs. Advertised usernames are not authentication success.";
const MAX_CANDIDATES: usize = 8;
const VALID_LEN: usize = 51;
const INVALID_LEN: usize = 35;
const MAX_REPLY: usize = 128;
const PAD: usize = 32;

pub fn validate_audit(audit: &AuditConfig) -> Result<(), String> {
    if !audit.enabled
        || audit.factory_defaults
        || audit.dictionary_source != "custom"
        || audit.usernames.is_empty()
        || audit.usernames.len() > MAX_CANDIDATES
    {
        return Err(
            "MikroTik username brute requires brute_force, an enabled custom audit dictionary and at most eight usernames"
                .into(),
        );
    }
    let mut unique = BTreeSet::new();
    for name in &audit.usernames {
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-@".contains(&b))
            || !unique.insert(name.clone())
        {
            return Err(
                "MikroTik username candidates require unique 1–64 character ASCII letters, digits, '.', '_', '-' or '@'"
                    .into(),
            );
        }
    }
    Ok(())
}

fn payload(username: &str) -> Result<Vec<u8>, Error> {
    let mut body = username.as_bytes().to_vec();
    body.resize(username.len() + PAD, 0);
    if body.len() > 255 {
        return Err(Error::ByteLimit);
    }
    let mut packet = vec![body.len() as u8, 0x06];
    packet.extend(body);
    Ok(packet)
}

fn classify(reply: &[u8]) -> Option<&'static str> {
    match reply.len() {
        VALID_LEN => Some("valid"),
        INVALID_LEN => Some("invalid"),
        _ => None,
    }
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "MikroTik Winbox username-existence advertisements were not assessed: {reason}. No password was sent"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

fn read_reply(session: &mut Session<'_>) -> Result<Vec<u8>, Error> {
    let mut reply = Vec::new();
    while reply.len() < MAX_REPLY {
        let chunk = session.chunk(MAX_REPLY - reply.len())?;
        reply.extend_from_slice(&chunk);
        if reply.len() == VALID_LEN || reply.len() == INVALID_LEN {
            break;
        }
        if chunk.len() < 8 {
            break;
        }
    }
    if reply.len() > MAX_REPLY {
        return Err(Error::ByteLimit);
    }
    Ok(reply)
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
    if endpoint.tls || !endpoint.is_unicast() {
        return vec![unassessed(
            "probe requires a plaintext unicast Winbox endpoint",
        )];
    }
    let deadline = crate::native_wire::deadline(timeout);
    let mut details = BTreeMap::new();
    let mut valid = Vec::new();
    let mut invalid = Vec::new();
    let mut other = 0usize;
    for username in audit.usernames.iter().take(MAX_CANDIDATES) {
        if !active() || Instant::now() >= deadline {
            break;
        }
        let outcome = (|| -> Result<&'static str, Error> {
            let mut session = Session::connect(endpoint, deadline, &mut *active)?;
            session.send(&payload(username)?)?;
            let reply = read_reply(&mut session)?;
            classify(&reply).ok_or(Error::InvalidResponse)
        })();
        match outcome {
            Ok("valid") => valid.push(username.clone()),
            Ok("invalid") => invalid.push(username.clone()),
            Ok(_) => other += 1,
            Err(Error::Cancelled) | Err(Error::Deadline) => break,
            Err(_) => other += 1,
        }
    }
    if valid.is_empty() && invalid.is_empty() {
        return vec![unassessed(
            "no length-class Winbox replies (35 or 51 bytes) were observed for the supplied candidates",
        )];
    }
    details.insert("Valid username advertisements".into(), valid.clone());
    details.insert("Invalid username advertisements".into(), invalid);
    details.insert("Unclassified replies".into(), vec![other.to_string()]);
    details.insert(
        "Candidate budget".into(),
        vec![format!(
            "At most {MAX_CANDIDATES} usernames; one fresh TCP session each; passwords never sent"
        )],
    );
    vec![ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: if valid.is_empty() {
            "observed".into()
        } else {
            "risk_indicator".into()
        },
        severity: if valid.is_empty() {
            "info".into()
        } else {
            "medium".into()
        },
        details,
        evidence: EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
    }]
}

#[cfg(test)]
#[path = "native_mikrotik_user_brute_tests.rs"]
mod tests;
