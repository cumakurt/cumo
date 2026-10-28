// SPDX-License-Identifier: AGPL-3.0-only
//! CVE-2012-2122 memcmp auth-bypass indicator on selected MySQL/MariaDB.
//!
//! Repeats classic mysql_native_password login with one explicit wrong secret
//! under a hard attempt/byte/deadline budget. Risk only when an accepted OK
//! packet is correlated after a prior denied attempt on the same account.
//! Never runs SQL, never dumps usernames or password hashes, never retains the
//! challenge or secret.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};

const ID: &str = "native-mysql-cve2012-2122";
const TITLE: &str = "MySQL/MariaDB CVE-2012-2122 auth-bypass indicator";
const RECOMMENDATION: &str = "Upgrade MySQL/MariaDB past the CVE-2012-2122 fixes and independently verify authentication policy; a bypass indicator is not a complete patch inventory";
const DEFAULT_USER: &str = "root";
const WRONG_SECRET: &str = "cumo_cve2012_2122_probe";
const MAX_ATTEMPTS: u32 = 256;
const MAX_PACKET: usize = 4096;

const RISK_EVIDENCE: &str = "Selected MySQL/MariaDB accepted a classic mysql_native_password login using an explicitly wrong fixed probe secret after a prior denied attempt on the same account within a bounded attempt budget. This correlates with the CVE-2012-2122 memcmp casting flaw (approx. 1/256 per attempt) and is a qualified risk indicator only. No SQL was sent; no username list or password hash was requested or retained; challenge bytes and the probe secret are discarded.";

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "CVE-2012-2122 auth-bypass was not assessed: {reason}. No SQL, username dump, password-hash dump or secret retention was attempted"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

fn risk(attempts: u32, user: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "risk_indicator".into(),
        severity: "high".into(),
        details: BTreeMap::from([
            (
                "Probe account advertisement".into(),
                vec![format!(
                    "{user}; existence was assumed for the bypass probe and is not directory proof"
                )],
            ),
            (
                "Attempt budget".into(),
                vec![format!(
                    "accepted after {attempts} of at most {MAX_ATTEMPTS} wrong-secret classic logins; no hash dump"
                )],
            ),
        ]),
        evidence: RISK_EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
    }
}

fn native_token(password: &str, scramble: &[u8]) -> Result<[u8; 20], Error> {
    if password.is_empty() || scramble.len() < 20 {
        return Err(Error::InvalidResponse);
    }
    let stage1 = crate::digest::sha1(password.as_bytes());
    let stage2 = crate::digest::sha1(&stage1);
    let mut mixed = scramble[..20].to_vec();
    mixed.extend_from_slice(&stage2);
    let mixed = crate::digest::sha1(&mixed);
    let mut out = [0u8; 20];
    for (i, (mixed_b, first)) in mixed.iter().zip(stage1).enumerate() {
        out[i] = mixed_b ^ first;
    }
    Ok(out)
}

fn take<'a>(bytes: &mut &'a [u8], n: usize) -> Result<&'a [u8], Error> {
    let value = bytes.get(..n).ok_or(Error::InvalidResponse)?;
    *bytes = &bytes[n..];
    Ok(value)
}

/// Parse protocol-10 greeting; discard challenge after copying scramble.
pub fn parse_greeting(payload: &[u8]) -> Result<(Vec<u8>, String, u8), Error> {
    let mut input = payload;
    if take(&mut input, 1)? != [10] {
        return Err(Error::InvalidResponse);
    }
    let end = input
        .iter()
        .position(|b| *b == 0)
        .ok_or(Error::InvalidResponse)?;
    let _version = take(&mut input, end)?;
    take(&mut input, 1)?;
    take(&mut input, 4)?; // connection id discarded
    let mut scramble = take(&mut input, 8)?.to_vec();
    if take(&mut input, 1)? != [0] {
        return Err(Error::InvalidResponse);
    }
    let low = u16::from_le_bytes(take(&mut input, 2)?.try_into().unwrap());
    if input.is_empty() {
        return Err(Error::InvalidResponse);
    }
    let charset = take(&mut input, 1)?[0];
    take(&mut input, 2)?; // status
    let high = u16::from_le_bytes(take(&mut input, 2)?.try_into().unwrap());
    let capabilities = u32::from(low) | (u32::from(high) << 16);
    if capabilities & 0x8200 != 0x8200 {
        return Err(Error::InvalidResponse);
    }
    let auth_len = usize::from(take(&mut input, 1)?[0]);
    take(&mut input, 10)?;
    let second = auth_len.saturating_sub(8).max(13);
    scramble.extend_from_slice(take(&mut input, second)?);
    scramble.truncate(20);
    let plugin = if capabilities & 0x80000 != 0 {
        let end = input
            .iter()
            .position(|b| *b == 0)
            .ok_or(Error::InvalidResponse)?;
        let name = std::str::from_utf8(take(&mut input, end)?)
            .map_err(|_| Error::InvalidResponse)?
            .to_owned();
        take(&mut input, 1)?;
        name
    } else {
        "mysql_native_password".into()
    };
    if plugin != "mysql_native_password" {
        return Err(Error::InvalidResponse);
    }
    if !input.is_empty() {
        return Err(Error::InvalidResponse);
    }
    Ok((scramble, plugin, charset))
}

fn client_packet(username: &str, token: &[u8], charset: u8) -> Vec<u8> {
    let caps: u32 = 0x0000_0200 | 0x0000_8000 | 0x0008_0000 | 0x0020_0000 | 0x0000_0001;
    let mut packet = Vec::new();
    packet.extend_from_slice(&caps.to_le_bytes());
    packet.extend_from_slice(&16_777_216u32.to_le_bytes());
    packet.push(charset);
    packet.extend_from_slice(&[0u8; 23]);
    packet.extend_from_slice(username.as_bytes());
    packet.push(0);
    packet.push(token.len() as u8);
    packet.extend_from_slice(token);
    packet.extend_from_slice(b"mysql_native_password\0");
    packet
}

fn read_packet(session: &mut Session<'_>) -> Result<(u8, Vec<u8>), Error> {
    let header = session.exact(4)?;
    let size =
        usize::from(header[0]) | (usize::from(header[1]) << 8) | (usize::from(header[2]) << 16);
    if size == 0 || size > MAX_PACKET {
        return Err(Error::ByteLimit);
    }
    Ok((header[3], session.exact(size)?))
}

fn write_packet(session: &mut Session<'_>, sequence: u8, payload: &[u8]) -> Result<(), Error> {
    if payload.len() > MAX_PACKET {
        return Err(Error::ByteLimit);
    }
    let mut frame = (payload.len() as u32).to_le_bytes()[..3].to_vec();
    frame.push(sequence);
    frame.extend_from_slice(payload);
    session.send(&frame)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthOutcome {
    Accepted,
    Denied,
    Unsupported,
}

/// Classify a post-login server packet without retaining error text.
pub fn classify_auth_reply(payload: &[u8]) -> AuthOutcome {
    match payload.first() {
        Some(0x00) => AuthOutcome::Accepted,
        Some(0xff) if payload.len() >= 3 => AuthOutcome::Denied,
        Some(0xfe) => AuthOutcome::Unsupported, // auth switch
        _ => AuthOutcome::Unsupported,
    }
}

fn one_attempt(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
    username: &str,
) -> Result<AuthOutcome, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let (_, greeting) = read_packet(&mut session)?;
    let (scramble, _plugin, charset) = parse_greeting(&greeting)?;
    let token = native_token(WRONG_SECRET, &scramble)?;
    // Drop scramble immediately after token derivation.
    drop(scramble);
    write_packet(&mut session, 1, &client_packet(username, &token, charset))?;
    let (_, reply) = read_packet(&mut session)?;
    Ok(classify_auth_reply(&reply))
}

/// Correlate wrong-secret attempts; risk only after a denied then accepted pair.
pub fn correlate_attempts(outcomes: &[AuthOutcome]) -> Option<u32> {
    let mut saw_denied = false;
    for (index, outcome) in outcomes.iter().enumerate() {
        match outcome {
            AuthOutcome::Denied => saw_denied = true,
            AuthOutcome::Accepted if saw_denied => return Some((index + 1) as u32),
            AuthOutcome::Accepted => return None, // accepted without prior deny is not bypass evidence
            AuthOutcome::Unsupported => return None,
        }
    }
    None
}

pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    run_for_user(endpoint, DEFAULT_USER, timeout, active)
}

pub fn run_for_user(
    endpoint: Endpoint<'_>,
    username: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return Vec::new();
    }
    if endpoint.tls {
        return vec![unassessed(
            "TLS endpoints are outside this classic plaintext mysql_native_password bypass probe",
        )];
    }
    if !endpoint.is_unicast() {
        return vec![unassessed("endpoint is not unicast")];
    }
    if username.is_empty()
        || username.len() > 32
        || !username
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return vec![unassessed(
            "probe username must be 1..32 ASCII letters, digits or underscore",
        )];
    }
    let per_try = timeout
        .min(Duration::from_millis(400))
        .max(Duration::from_millis(50));
    let mut outcomes = Vec::new();
    for _ in 0..MAX_ATTEMPTS {
        if !active() {
            return Vec::new();
        }
        match one_attempt(endpoint, per_try, active, username) {
            Ok(outcome) => {
                outcomes.push(outcome);
                if let Some(n) = correlate_attempts(&outcomes) {
                    return vec![risk(n, username)];
                }
                if matches!(outcome, AuthOutcome::Accepted | AuthOutcome::Unsupported) {
                    break;
                }
            }
            Err(Error::Cancelled) => return Vec::new(),
            Err(_) => break,
        }
    }
    if outcomes.is_empty() {
        return vec![unassessed(
            "no complete mysql_native_password greeting/login exchange was obtained",
        )];
    }
    if outcomes.iter().all(|o| *o == AuthOutcome::Denied) {
        return vec![unassessed(&format!(
            "all {} wrong-secret attempts were denied; bypass evidence was not correlated within the attempt budget",
            outcomes.len()
        ))];
    }
    vec![unassessed(
        "login replies were unsupported, incomplete or not a denied-then-accepted bypass correlation",
    )]
}

#[cfg(test)]
#[path = "native_mysql_cve2012_2122_tests.rs"]
mod tests;
