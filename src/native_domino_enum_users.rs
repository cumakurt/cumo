// SPDX-License-Identifier: AGPL-3.0-only
//! IBM Domino NRPC user-existence advertisements for explicit candidates only.
//!
//! Sends fixed init and per-candidate username probes on selected TCP NRPC.
//! Response `pkt_type` and `valid_user` bytes classify existence; ID-file
//! follow-up payloads (`pkt_type` 0x7e) are drained from the wire and never
//! stored. No Domino ID download, persistence or password attempts.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};

const ID: &str = "native-domino-enum-users";
const TITLE: &str = "Domino NRPC user-existence advertisements";
const RECOMMENDATION: &str = "Restrict NRPC exposure, disable anonymous user enumeration where supported, and verify account inventory through authenticated administration";
const MAX_CANDIDATES: usize = 8;
const MAX_PACKET: usize = 8192;
const EVIDENCE: &str = "At most eight explicit Domino username candidates on selected-peer TCP NRPC (port 1352 or Lotus/Domino service selection). Fixed init then one username probe per candidate on separate connections. Existence is inferred from response type bytes only; 0x7e ID-file advertisements are classified without reading or retaining ID payload bytes. No password guesses, ID download, persistence or returned-target follow-up.";

const INIT_BODY: [u8; 40] = [
    0x00, 0x00, 0x1e, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x80, 0x00, 0x00, 0x07, 0x32, 0x00, 0x00,
    0x70, 0x01, 0x04, 0x02, 0x00, 0x00, 0xfb, 0x2b, 0x2d, 0x00, 0x28, 0x1f, 0x1e, 0x00, 0x00, 0x00,
    0x12, 0x4c, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Existence classification from the first username-probe response body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserClass {
    ExistingAdvertisement,
    AbsentAdvertisement,
}

pub fn validate_candidates(candidates: &[String]) -> Result<(), String> {
    let mut unique = BTreeSet::new();
    if candidates.len() > MAX_CANDIDATES
        || candidates.iter().any(|name| {
            name.is_empty()
                || name.len() > 64
                || !name.bytes().all(|b| b.is_ascii() && !b.is_ascii_control())
                || !unique.insert(name.clone())
        })
    {
        return Err(
            "Domino user candidates require at most eight unique 1..64 character printable ASCII names"
                .into(),
        );
    }
    Ok(())
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "Domino NRPC user-existence advertisements were not assessed: {reason}. No ID file download or password guess was attempted"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

fn encode_packet(body: &[u8]) -> Result<Vec<u8>, Error> {
    if body.is_empty() || body.len() > MAX_PACKET {
        return Err(Error::ByteLimit);
    }
    let len = u16::try_from(body.len()).map_err(|_| Error::ByteLimit)?;
    let mut out = Vec::with_capacity(2 + body.len());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

fn read_packet(session: &mut Session<'_>) -> Result<Vec<u8>, Error> {
    let header = session.exact(2)?;
    let len = u16::from_le_bytes([header[0], header[1]]) as usize;
    if len == 0 || len > MAX_PACKET {
        return Err(Error::InvalidResponse);
    }
    session.exact(len)
}

fn init_body() -> Vec<u8> {
    INIT_BODY.to_vec()
}

fn user_probe_body(username: &str) -> Result<Vec<u8>, Error> {
    if username.is_empty() || username.len() > 64 {
        return Err(Error::InvalidResponse);
    }
    let mut body = vec![
        0x01, 0x00, 0x32, 0x00, 0x02, 0x00, 0x4f, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x00, 0x09,
    ];
    body.push((username.len() + 1) as u8);
    body.extend_from_slice(&[
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x28, 0x24, 0x55, 0x73, 0x65, 0x72, 0x73, 0x29, 0x00, 0x00,
    ]);
    body.extend_from_slice(username.as_bytes());
    body.push(0);
    if body.len() > 512 {
        return Err(Error::ByteLimit);
    }
    Ok(body)
}

/// Classify the first username-probe response. For 0x7e, returns `total_len` for drain only.
pub fn classify_user_response(body: &[u8]) -> Result<(UserClass, Option<u16>), Error> {
    if body.len() < 15 {
        return Err(Error::InvalidResponse);
    }
    let pkt_type = body[2];
    let valid_user = body[10];
    match pkt_type {
        0x16 => {
            if valid_user == 0x19 {
                Ok((UserClass::ExistingAdvertisement, None))
            } else {
                Ok((UserClass::AbsentAdvertisement, None))
            }
        }
        0x7e => {
            let total_len = u16::from_le_bytes([body[13], body[14]]);
            Ok((UserClass::ExistingAdvertisement, Some(total_len)))
        }
        _ => Err(Error::InvalidResponse),
    }
}

fn discard_id_followup(
    session: &mut Session<'_>,
    _first: &[u8],
    _total_len: u16,
) -> Result<(), Error> {
    let _payload = read_packet(session)?;
    Ok(())
}

fn probe_user(
    endpoint: Endpoint<'_>,
    username: &str,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<UserClass, Error> {
    let mut session = Session::connect(endpoint, deadline, active)?;
    session.send(&encode_packet(&init_body())?)?;
    let _init_reply = read_packet(&mut session)?;
    session.send(&encode_packet(&user_probe_body(username)?)?)?;
    let reply = read_packet(&mut session)?;
    let (class, drain) = classify_user_response(&reply)?;
    if let Some(total_len) = drain {
        discard_id_followup(&mut session, &reply, total_len)?;
    }
    Ok(class)
}

pub fn run(
    endpoint: Endpoint<'_>,
    candidates: &[String],
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return Vec::new();
    }
    if candidates.is_empty() {
        return vec![unassessed(
            "explicit Domino username candidates are required before NRPC probes are sent",
        )];
    }
    if endpoint.tls || !endpoint.is_unicast() {
        return vec![unassessed("endpoint is TLS or not unicast")];
    }
    if validate_candidates(candidates).is_err() {
        return vec![unassessed("Domino user candidate list failed validation")];
    }
    let deadline = Instant::now() + timeout.saturating_mul(2).min(Duration::from_secs(2));
    let mut row = ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    };
    let result = (|| -> Result<(), Error> {
        let count = candidates.len();
        let mut ads = Vec::with_capacity(count);
        let mut existing = 0u32;
        for (index, user) in candidates.iter().enumerate() {
            if !active() {
                return Err(Error::Cancelled);
            }
            let slice = deadline.saturating_duration_since(Instant::now());
            let per = slice / (count - index).max(1) as u32;
            let probe_deadline = (Instant::now() + per).min(deadline);
            let class = probe_user(endpoint, user, probe_deadline, active)?;
            if class == UserClass::ExistingAdvertisement {
                existing += 1;
            }
            ads.push(format!("{user}: {class:?}"));
        }
        row.status = "observed".into();
        row.details
            .insert("Candidate NRPC advertisements".into(), ads);
        if existing > 0 {
            row.status = "risk_indicator".into();
            row.severity = "low".into();
            row.details.insert(
                "Qualified comparison".into(),
                vec![format!(
                    "{existing} of {count} explicit candidates returned existing-user NRPC advertisements; account passwords and ID files were not retrieved"
                )],
            );
        }
        Ok(())
    })();
    if let Err(error) = result {
        if row.status == "not_assessed" && row.details.is_empty() {
            return vec![unassessed(error.reason())];
        }
        row.details
            .insert("Incomplete assessment".into(), vec![error.reason().into()]);
    }
    let mut rows = vec![row];
    crate::protocol_checks::bound(&mut rows);
    rows
}

/// Offline helper for fixture-backed response bodies without live NRPC.
#[cfg_attr(not(test), allow(dead_code))]
pub fn rows_from_classes(candidates: &[(String, UserClass)]) -> Vec<ResultRow> {
    let mut row = ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        evidence: EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    };
    let mut existing = 0u32;
    let ads: Vec<String> = candidates
        .iter()
        .map(|(user, class)| {
            if *class == UserClass::ExistingAdvertisement {
                existing += 1;
            }
            format!("{user}: {class:?}")
        })
        .collect();
    row.details
        .insert("Candidate NRPC advertisements".into(), ads);
    if existing > 0 {
        row.status = "risk_indicator".into();
        row.severity = "low".into();
    }
    vec![row]
}

#[cfg(test)]
#[path = "native_domino_enum_users_tests.rs"]
mod tests;
