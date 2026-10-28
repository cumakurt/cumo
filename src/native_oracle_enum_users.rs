// SPDX-License-Identifier: AGPL-3.0-only
//! Oracle 11g TNS PreAuth user-existence advertisements; no password guesses.
//!
//! Issues CONNECT for an explicit SID/service then one PreAuth DATA packet per
//! candidate. AUTH_VFR_DATA length 20 is treated as an existing-user
//! advertisement on unpatched 11g; shorter values are absent/unknown. Salt
//! bytes are classified by length only and discarded. Fixed synthetic probes
//! bracket an optional explicit candidate list (at most eight).
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    time::{Duration, Instant},
};

const ID: &str = "native-oracle-enum-users";
const TITLE: &str = "Oracle TNS PreAuth user-existence advertisements";
const RECOMMENDATION: &str = "Restrict TNS PreAuth exposure, apply Oracle CPU patches that remove user-existence differences, and independently verify account inventory";
const MAX_CANDIDATES: usize = 8;
const MAX_PACKET: usize = 8192;
const EXISTING_VFR_LEN: usize = 20;
const EVIDENCE: &str = "At most eight explicit candidates plus fixed synthetic probes on separate selected-peer TNS connections for one explicit SID/service. PreAuth AUTH_VFR_DATA is classified by length only (20-byte existing-user advertisement vs shorter absent/unknown) and discarded. Both synthetic absent controls must stay short before candidate length-20 differences are reported. No credential secrets, SQL, hash dump or returned-target follow-up.";

/// Length-class of AUTH_VFR_DATA after PreAuth (salt bytes never retained).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VfrClass {
    ExistingAdvertisement,
    AbsentOrUnknown,
}

pub fn classify_vfr_length(length: usize) -> VfrClass {
    if length == EXISTING_VFR_LEN {
        VfrClass::ExistingAdvertisement
    } else {
        VfrClass::AbsentOrUnknown
    }
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "Oracle TNS user-existence advertisements were not assessed: {reason}. No password guess, SQL or hash dump was attempted"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

pub fn validate_sid(sid: &str) -> Result<(), String> {
    if sid.is_empty()
        || sid.len() > 64
        || !sid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'#' | b'.' | b'-'))
    {
        return Err(
            "Oracle SID/service requires 1..64 ASCII letters, digits, '_', '$', '#', '.' or '-'"
                .into(),
        );
    }
    Ok(())
}

pub fn validate_candidates(candidates: &[String]) -> Result<(), String> {
    let mut unique = BTreeSet::new();
    if candidates.len() > MAX_CANDIDATES
        || candidates.iter().any(|name| {
            name.is_empty()
                || name.len() > 64
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._#$".contains(&b))
                || !unique.insert(name.clone())
        })
    {
        return Err(
            "Oracle user candidates require at most eight unique 1..64 character ASCII names"
                .into(),
        );
    }
    Ok(())
}

fn tns_frame(kind: u8, body: &[u8]) -> Result<Vec<u8>, Error> {
    let length = 8 + body.len();
    if !(8..=MAX_PACKET).contains(&length) {
        return Err(Error::ByteLimit);
    }
    let mut out = Vec::with_capacity(length);
    out.extend_from_slice(&(length as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, kind, 0, 0, 0]);
    out.extend_from_slice(body);
    Ok(out)
}

fn read_frame(session: &mut Session<'_>) -> Result<(u8, Vec<u8>), Error> {
    let header = session.exact(8)?;
    let length = u16::from_be_bytes([header[0], header[1]]) as usize;
    if !(8..=MAX_PACKET).contains(&length) || header[2..4] != [0, 0] || header[5..8] != [0, 0, 0] {
        return Err(Error::InvalidResponse);
    }
    Ok((header[4], session.exact(length - 8)?))
}

/// CONNECT for an explicit SID using SERVICE_NAME (listener advertisement path).
pub fn connect_packet(host: &str, port: u16, sid: &str) -> Result<Vec<u8>, Error> {
    validate_sid(sid).map_err(|_| Error::InvalidResponse)?;
    if host.is_empty() || host.len() > 253 || host.chars().any(|c| c.is_control()) {
        return Err(Error::InvalidResponse);
    }
    let descriptor = format!(
        "(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST={host})(PORT={port}))(CONNECT_DATA=(SERVER=DEDICATED)(SERVICE_NAME={sid})(CID=(PROGRAM=cumo)(HOST=cumo)(USER=cumo))))"
    );
    if descriptor.len() > 512 {
        return Err(Error::ByteLimit);
    }
    // nmap Connect: conn_data_offset 58 is measured from the start of the TNS packet.
    let offset: u16 = 58;
    let mut body = Vec::new();
    for value in [
        314u16,
        300,
        0x0c41,
        8192,
        32767,
        0x7f08,
        0,
        0x0100,
        descriptor.len() as u16,
        offset,
    ] {
        body.extend(value.to_be_bytes());
    }
    body.extend([0, 0]); // max recv / reserved
    body.extend([0x41, 0x41]);
    while body.len() + 8 < offset as usize {
        body.push(0);
    }
    if body.len() + 8 != offset as usize {
        return Err(Error::InvalidResponse);
    }
    body.extend(descriptor.as_bytes());
    tns_frame(1, &body)
}

fn marshal_component(value: &str) -> Vec<u8> {
    let mut out = (value.len() as u32).to_le_bytes().to_vec();
    if value.is_empty() {
        return out;
    }
    if value.len() <= 64 {
        out.push(value.len() as u8);
        out.extend(value.as_bytes());
        return out;
    }
    out.push(0xfe);
    for chunk in value.as_bytes().chunks(64) {
        out.push(chunk.len() as u8);
        out.extend(chunk);
    }
    out.push(0);
    out
}

fn marshal_kvp(key: &str, value: &str) -> Vec<u8> {
    let mut out = marshal_component(key);
    out.extend(marshal_component(value));
    out.extend(0u32.to_le_bytes());
    out
}

/// Build PreAuth DATA body (flags + type + user + fixed client KVPs). No password.
pub fn preauth_body(user: &str) -> Result<Vec<u8>, Error> {
    if user.is_empty() || user.len() > 64 {
        return Err(Error::InvalidResponse);
    }
    // Shared WIN_NT/Linuxi386 prologue used by nmap PreAuth.
    let mut unknown = hex_literal("0238be0808").to_vec();
    unknown.push(user.len() as u8);
    unknown.extend(hex_literal(
        "00000001000000a851bfbf05000000504ebfbf7853bfbf",
    ));
    let mut body = Vec::new();
    body.extend(0u16.to_be_bytes()); // flags
    body.extend(0x0376u16.to_be_bytes());
    body.extend(unknown);
    body.push(user.len() as u8);
    body.extend(user.as_bytes());
    for (key, value) in [
        ("AUTH_TERMINAL", "pts/1"),
        ("AUTH_PROGRAM_NM", "cumo"),
        ("AUTH_MACHINE", "cumo"),
        ("AUTH_PID", "1"),
        ("AUTH_SID", "cumo"),
    ] {
        body.extend(marshal_kvp(key, value));
    }
    Ok(body)
}

fn hex_literal(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap_or(0))
        .collect()
}

fn unmarshal_component(bytes: &[u8], at: &mut usize) -> Result<String, Error> {
    let len = u32::from_le_bytes(
        bytes
            .get(*at..*at + 4)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .unwrap(),
    ) as usize;
    *at += 4;
    if len == 0 {
        return Ok(String::new());
    }
    if len > 4096 || *at >= bytes.len() {
        return Err(Error::ByteLimit);
    }
    let mut value: Vec<u8> = Vec::new();
    if bytes[*at] == 0xfe {
        *at += 1;
        loop {
            let chunk_len = usize::from(*bytes.get(*at).ok_or(Error::InvalidResponse)?);
            *at += 1;
            if chunk_len == 0 {
                break;
            }
            value.extend(
                bytes
                    .get(*at..*at + chunk_len)
                    .ok_or(Error::InvalidResponse)?,
            );
            *at += chunk_len;
            if value.len() > len {
                return Err(Error::InvalidResponse);
            }
        }
    } else {
        let chunk_len = usize::from(*bytes.get(*at).ok_or(Error::InvalidResponse)?);
        *at += 1;
        if chunk_len != len && chunk_len + 1 != len {
            // Accept either length-prefixed equal to total or total including the length byte variants.
            if chunk_len > len {
                return Err(Error::InvalidResponse);
            }
        }
        value.extend(
            bytes
                .get(*at..*at + chunk_len)
                .ok_or(Error::InvalidResponse)?,
        );
        *at += chunk_len;
    }
    if value.len() > 512 || value.iter().any(|b| b.is_ascii_control() && *b != b'\t') {
        return Err(Error::InvalidResponse);
    }
    String::from_utf8(value).map_err(|_| Error::InvalidResponse)
}

/// Parse PreAuth DATA payload; return AUTH_VFR_DATA length only (value discarded).
pub fn parse_preauth_vfr_length(data: &[u8]) -> Result<usize, Error> {
    if data.len() < 6 || data.len() > MAX_PACKET {
        return Err(Error::InvalidResponse);
    }
    // flags(2) + reserved/count layout from nmap: count at index 3, KVPs from index 5.
    let count = usize::from(data[3]);
    if count == 0 || count > 64 {
        return Err(Error::InvalidResponse);
    }
    let mut at = 5;
    let mut vfr_len = None;
    for _ in 0..count {
        let key = unmarshal_component(data, &mut at)?;
        let value = unmarshal_component(data, &mut at)?;
        let _flags = u32::from_le_bytes(
            data.get(at..at + 4)
                .ok_or(Error::InvalidResponse)?
                .try_into()
                .unwrap(),
        );
        at += 4;
        if key.eq_ignore_ascii_case("AUTH_VFR_DATA") && vfr_len.replace(value.len()).is_some() {
            return Err(Error::InvalidResponse);
        }
        // Discard all values including salts/sesskeys.
        let _ = value;
    }
    vfr_len.ok_or(Error::InvalidResponse)
}

fn synthetic_user(seed: u64) -> String {
    format!("cumo_{seed:08x}")
}

fn nonce_seed() -> Result<u64, Error> {
    let mut random = [0u8; 8];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut random))
        .map_err(|_| Error::Connection)?;
    Ok(u64::from_le_bytes(random))
}

fn exchange_vfr(
    endpoint: Endpoint<'_>,
    sid: &str,
    user: &str,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<usize, Error> {
    let mut session = Session::connect(endpoint, deadline, active)?;
    session.send(&connect_packet(
        &endpoint.address.ip().to_string(),
        endpoint.address.port(),
        sid,
    )?)?;
    let (kind, body) = read_frame(&mut session)?;
    // ACCEPT (2) required before PreAuth; refuse redirects/refuses.
    if kind != 2 || body.len() < 16 {
        return Err(Error::InvalidResponse);
    }
    session.send(&tns_frame(6, &preauth_body(user)?)?)?;
    let (kind, body) = read_frame(&mut session)?;
    if kind != 6 || body.len() < 6 {
        return Err(Error::InvalidResponse);
    }
    parse_preauth_vfr_length(&body)
}

pub fn run(
    endpoint: Endpoint<'_>,
    sid: &str,
    candidates: &[String],
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return Vec::new();
    }
    if endpoint.tls || !endpoint.is_unicast() {
        return vec![unassessed("endpoint is TLS or not unicast")];
    }
    if sid.is_empty() {
        return vec![unassessed(
            "an explicit Oracle SID/service is required before PreAuth probes are sent",
        )];
    }
    if validate_sid(sid).is_err() {
        return vec![unassessed("Oracle SID/service failed validation")];
    }
    if validate_candidates(candidates).is_err() {
        return vec![unassessed("Oracle user candidate list failed validation")];
    }
    let deadline = Instant::now() + timeout.saturating_mul(4).min(Duration::from_secs(2));
    let mut row = ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    };
    row.details
        .insert("Selected SID/service".into(), vec![sid.into()]);
    let result = (|| -> Result<(), Error> {
        let seed = nonce_seed()?;
        let before = synthetic_user(seed);
        let after = synthetic_user(seed ^ 0x9e37_79b9_7f4a_7c15);
        if candidates.iter().any(|c| c == &before || c == &after) {
            return Err(Error::InvalidResponse);
        }
        let before_len = exchange_vfr(endpoint, sid, &before, deadline, active)?;
        row.status = "observed".into();
        row.details.insert(
            "Synthetic absent-user control before candidates".into(),
            vec![format!(
                "AUTH_VFR_DATA length class {:?}",
                classify_vfr_length(before_len)
            )],
        );
        if classify_vfr_length(before_len) != VfrClass::AbsentOrUnknown {
            return Ok(());
        }
        let mut recognized = 0u32;
        let mut ads = Vec::new();
        // Fixed well-known probes used only as additional advertisements when listed or defaulted.
        let probes: Vec<String> = if candidates.is_empty() {
            ["system", "sys", "dbsnmp", "scott"]
                .into_iter()
                .map(str::to_owned)
                .collect()
        } else {
            candidates.to_vec()
        };
        if probes.len() > MAX_CANDIDATES {
            return Err(Error::ByteLimit);
        }
        for user in &probes {
            let length = exchange_vfr(endpoint, sid, user, deadline, active)?;
            let class = classify_vfr_length(length);
            if class == VfrClass::ExistingAdvertisement {
                recognized += 1;
            }
            ads.push(format!("{user}: {:?}", class));
        }
        row.details
            .insert("Candidate PreAuth advertisements".into(), ads);
        let after_len = exchange_vfr(endpoint, sid, &after, deadline, active)?;
        row.details.insert(
            "Synthetic absent-user control after candidates".into(),
            vec![format!(
                "AUTH_VFR_DATA length class {:?}",
                classify_vfr_length(after_len)
            )],
        );
        if classify_vfr_length(after_len) == VfrClass::AbsentOrUnknown && recognized > 0 {
            row.status = "risk_indicator".into();
            row.severity = "low".into();
            row.details.insert(
                "Qualified comparison".into(),
                vec![format!(
                    "{recognized} candidates advertised AUTH_VFR_DATA length {EXISTING_VFR_LEN} while both synthetic controls stayed short; account usability and passwords remain unconfirmed"
                )],
            );
        }
        Ok(())
    })();
    if let Err(error) = result {
        if row.status == "not_assessed" && row.details.len() <= 1 {
            return vec![unassessed(error.reason())];
        }
        row.details
            .insert("Incomplete assessment".into(), vec![error.reason().into()]);
    }
    vec![row]
}

/// Offline classifier helper for fixture-backed PreAuth bodies.
#[cfg_attr(not(test), allow(dead_code))]
pub fn rows_from_vfr_lengths(
    control_before: usize,
    candidates: &[(String, usize)],
    control_after: usize,
) -> Vec<ResultRow> {
    let mut row = ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        evidence: EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        details: BTreeMap::from([(
            "Synthetic absent-user control before candidates".into(),
            vec![format!("{:?}", classify_vfr_length(control_before))],
        )]),
    };
    if classify_vfr_length(control_before) != VfrClass::AbsentOrUnknown {
        row.status = "not_assessed".into();
        return vec![row];
    }
    let mut recognized = 0u32;
    let mut ads = Vec::new();
    for (user, length) in candidates {
        let class = classify_vfr_length(*length);
        if class == VfrClass::ExistingAdvertisement {
            recognized += 1;
        }
        ads.push(format!("{user}: {class:?}"));
    }
    row.details
        .insert("Candidate PreAuth advertisements".into(), ads);
    row.details.insert(
        "Synthetic absent-user control after candidates".into(),
        vec![format!("{:?}", classify_vfr_length(control_after))],
    );
    if classify_vfr_length(control_after) == VfrClass::AbsentOrUnknown && recognized > 0 {
        row.status = "risk_indicator".into();
        row.severity = "low".into();
    }
    vec![row]
}

#[cfg(test)]
#[path = "native_oracle_enum_users_tests.rs"]
mod tests;
