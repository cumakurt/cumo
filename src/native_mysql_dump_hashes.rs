// SPDX-License-Identifier: AGPL-3.0-only
//! Opt-in MySQL password-hash inventory with mandatory secret redaction.
//!
//! Runs only when callers pass `secret_extraction`. One fixed read-only query on a
//! fresh accepted audit session returns at most 32 account advertisements. Hash
//! bytes never enter ResultRow evidence, details or export; only username, host,
//! algorithm label, count and the literal `[redacted]` marker are retained.
use crate::{auth::AuditConfig, native_wire::Endpoint, protocol_checks::ResultRow};
use serde_json::json;
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::TcpStream,
    time::{Duration, Instant},
};

const ID: &str = "native-mysql-dump-hashes";
const TITLE: &str = "MySQL password-hash advertisements (redacted)";
const RECOMMENDATION: &str = "Restrict mysql.user visibility, rotate exposed accounts and store hash material only in authorized secret-handling channels outside ordinary scan exports";
const MAX_USERS: usize = 32;
const QUERY: &str =
    "SELECT User,Host,plugin,authentication_string FROM mysql.user ORDER BY User,Host LIMIT 32";
const COLUMNS: &[&str] = &["User", "Host", "plugin", "authentication_string"];
const EVIDENCE: &str = "One fixed read-only mysql.user hash inventory on a fresh accepted configured audit connection under explicit secret_extraction. Classic text framing, at most 32 rows and a shared byte/deadline budget. Retained fields are username, host, algorithm label, row count and literal [redacted] for secret bytes; authentication_string material is never persisted in evidence, details or export. Empty or denied results describe only this principal's visibility, not global absence, privilege completeness or a vulnerability";

#[derive(Debug, PartialEq, Eq)]
enum Failure {
    Invalid,
    Unavailable,
    Denied(u16),
}

struct Wire<'a, S> {
    io: crate::native_audit_io::Stream<'a, S>,
    budget: usize,
}

impl<S: Read + Write> Wire<'_, S> {
    fn exact(&mut self, bytes: &mut [u8]) -> Result<(), Failure> {
        self.io.exact(bytes).map_err(|_| Failure::Unavailable)
    }
    fn send(&mut self, bytes: &[u8]) -> Result<(), Failure> {
        self.io.send(bytes).map_err(|_| Failure::Unavailable)
    }
    fn packet(&mut self, sequence: &mut u8) -> Result<Vec<u8>, Failure> {
        let mut header = [0; 4];
        self.exact(&mut header)?;
        let size =
            usize::from(header[0]) | (usize::from(header[1]) << 8) | (usize::from(header[2]) << 16);
        if header[3] != *sequence || size == 0 || size > 4096 || size + 4 > self.budget {
            return Err(Failure::Invalid);
        }
        self.budget -= size + 4;
        *sequence = sequence.wrapping_add(1);
        let mut payload = vec![0; size];
        self.exact(&mut payload)?;
        Ok(payload)
    }
    fn query(&mut self, password: &str) -> Result<Vec<Vec<Option<String>>>, Failure> {
        let size = QUERY.len() + 1;
        let mut request = vec![size as u8, (size >> 8) as u8, 0, 0, 3];
        request.extend_from_slice(QUERY.as_bytes());
        self.send(&request)?;
        let mut sequence = 1;
        let header = self.packet(&mut sequence)?;
        if header.first() == Some(&255) {
            if header.len() < 9
                || header[3] != b'#'
                || !header[4..9].iter().all(u8::is_ascii_alphanumeric)
            {
                return Err(Failure::Invalid);
            }
            return Err(Failure::Denied(u16::from_le_bytes([header[1], header[2]])));
        }
        let mut at = 0;
        if length(&header, &mut at)? != Some(COLUMNS.len()) || at != header.len() {
            return Err(Failure::Invalid);
        }
        for expected in COLUMNS {
            column(&self.packet(&mut sequence)?, expected)?;
        }
        eof(&self.packet(&mut sequence)?)?;
        let mut rows = Vec::new();
        loop {
            let packet = self.packet(&mut sequence)?;
            if packet.first() == Some(&254) && packet.len() < 9 {
                eof(&packet)?;
                return Ok(rows);
            }
            if rows.len() >= MAX_USERS {
                return Err(Failure::Invalid);
            }
            rows.push(values(&packet, COLUMNS.len(), password)?);
        }
    }
}

fn length(bytes: &[u8], at: &mut usize) -> Result<Option<usize>, Failure> {
    let first = *bytes.get(*at).ok_or(Failure::Invalid)?;
    *at += 1;
    let (count, minimum) = match first {
        0..=250 => return Ok(Some(usize::from(first))),
        251 => return Ok(None),
        252 => (2, 251),
        253 => (3, 65536),
        254 => (8, 16777216),
        _ => return Err(Failure::Invalid),
    };
    let mut value = 0u64;
    for shift in 0..count {
        value |= u64::from(*bytes.get(*at).ok_or(Failure::Invalid)?) << (shift * 8);
        *at += 1;
    }
    if value < minimum {
        return Err(Failure::Invalid);
    }
    usize::try_from(value)
        .map(Some)
        .map_err(|_| Failure::Invalid)
}

fn field<'a>(bytes: &'a [u8], at: &mut usize) -> Result<Option<&'a [u8]>, Failure> {
    let Some(size) = length(bytes, at)? else {
        return Ok(None);
    };
    let end = at.checked_add(size).ok_or(Failure::Invalid)?;
    let value = bytes.get(*at..end).ok_or(Failure::Invalid)?;
    *at = end;
    Ok(Some(value))
}

fn column(bytes: &[u8], expected: &str) -> Result<(), Failure> {
    let mut at = 0;
    for index in 0..6 {
        let value = field(bytes, &mut at)?.ok_or(Failure::Invalid)?;
        if (index == 0 && value != b"def")
            || (index == 4 && !value.eq_ignore_ascii_case(expected.as_bytes()))
        {
            return Err(Failure::Invalid);
        }
    }
    if length(bytes, &mut at)? != Some(12) || bytes.len() != at + 12 || bytes[at + 10..] != [0, 0] {
        return Err(Failure::Invalid);
    }
    Ok(())
}

fn eof(bytes: &[u8]) -> Result<(), Failure> {
    if bytes.len() != 5 || bytes[0] != 254 || u16::from_le_bytes([bytes[3], bytes[4]]) & 8 != 0 {
        return Err(Failure::Invalid);
    }
    Ok(())
}

fn values(bytes: &[u8], columns: usize, password: &str) -> Result<Vec<Option<String>>, Failure> {
    let mut at = 0;
    let mut result = Vec::new();
    for _ in 0..columns {
        let value = match field(bytes, &mut at)? {
            None => None,
            Some(raw) => {
                let text = std::str::from_utf8(raw).map_err(|_| Failure::Invalid)?;
                if text.len() > 256
                    || text.chars().any(char::is_control)
                    || (!password.is_empty() && text.contains(password))
                {
                    return Err(Failure::Invalid);
                }
                Some(text.to_owned())
            }
        };
        result.push(value);
    }
    if at != bytes.len() {
        return Err(Failure::Invalid);
    }
    Ok(result)
}

fn algorithm_label(plugin: Option<&str>, hash: Option<&str>) -> String {
    let plugin = plugin.unwrap_or("").trim();
    if !plugin.is_empty()
        && plugin.len() <= 64
        && plugin
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return plugin.to_ascii_lowercase();
    }
    match hash {
        Some(value) if value.starts_with('*') => "mysql_native_password".into(),
        Some(value) if !value.is_empty() => "unknown".into(),
        _ => "absent".into(),
    }
}

/// Project wire rows into export-safe JSON. Hash material is replaced by `[redacted]`.
fn project(rows: Vec<Vec<Option<String>>>) -> Result<Vec<String>, Failure> {
    let mut projected = Vec::new();
    for row in rows {
        if row.len() != 4 {
            return Err(Failure::Invalid);
        }
        let user = row[0]
            .clone()
            .filter(|v| !v.is_empty())
            .ok_or(Failure::Invalid)?;
        if user.len() > 64 || user.chars().any(char::is_control) {
            return Err(Failure::Invalid);
        }
        let host = row[1].clone().unwrap_or_default();
        if host.len() > 255 || host.chars().any(char::is_control) {
            return Err(Failure::Invalid);
        }
        let hash = row[3].as_deref();
        let secret = match hash {
            None | Some("") => "absent",
            Some(_) => "[redacted]",
        };
        let encoded = serde_json::to_string(&json!({
            "user": user,
            "host": host,
            "algorithm": algorithm_label(row[2].as_deref(), hash),
            "password_hash": secret,
        }))
        .map_err(|_| Failure::Invalid)?;
        if encoded.len() > 512 {
            return Err(Failure::Invalid);
        }
        projected.push(encoded);
    }
    Ok(projected)
}

fn base_row() -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: "MySQL password-hash inventory was not assessed within the fresh accepted authentication session budget; no completeness, privilege or vulnerability conclusion follows".into(),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

fn observed(projected: Vec<String>) -> ResultRow {
    let count = projected.len();
    let mut row = base_row();
    row.status = "observed".into();
    row.evidence = EVIDENCE.into();
    row.details = BTreeMap::from([
        ("Returned account count".into(), vec![count.to_string()]),
        (
            "Redacted password-hash advertisements (JSON)".into(),
            projected,
        ),
        (
            "Retained fields".into(),
            vec![
                "user".into(),
                "host".into(),
                "algorithm".into(),
                "password_hash=[redacted]|absent".into(),
            ],
        ),
    ]);
    row
}

/// One fixed hash query on an already-accepted classic MySQL session.
pub fn run_on_session<S: Read + Write>(
    stream: &mut S,
    control: &TcpStream,
    password: &str,
    original_deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> (ResultRow, bool) {
    let mut wire = Wire {
        io: crate::native_audit_io::Stream::new(
            stream,
            control,
            original_deadline.min(Instant::now() + Duration::from_secs(2)),
            active,
        ),
        budget: 32768,
    };
    let mut row = base_row();
    match wire.query(password) {
        Ok(values) => match project(values) {
            Ok(projected) => return (observed(projected), true),
            Err(_) => {
                row.evidence =
                    "Hash inventory projection rejected unexpected or oversized values; no secret material retained"
                        .into();
            }
        },
        Err(Failure::Denied(code)) => {
            row.evidence = format!(
                "Selected fixed mysql.user hash query returned server error code {code}; raw error text and any secret bytes discarded. Accepted authentication remains valid"
            );
        }
        Err(_) => {
            return (
                ResultRow {
                    evidence: "Incomplete, uncorrelated, unsupported, cancelled or out-of-budget mysql.user hash response; connection closed without retaining secret bytes".into(),
                    ..row
                },
                false,
            );
        }
    }
    (row, true)
}

fn gate(audit: &AuditConfig) -> bool {
    audit.enabled
        && !audit.factory_defaults
        && audit.usernames.len() == 1
        && audit.passwords.len() == 1
        && !audit.usernames[0].is_empty()
}

/// Inventory entry: one explicit account, secret_extraction already gated by the caller.
pub fn run(
    endpoint: Endpoint<'_>,
    audit: &AuditConfig,
    _timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let mut row = base_row();
    row.evidence = EVIDENCE.into();
    if !endpoint.is_unicast() || !gate(audit) {
        row.details.insert(
            "Assessment".into(),
            vec!["One explicitly configured custom MySQL account on a selected unicast endpoint is required".into()],
        );
        return vec![row];
    }
    if !active() {
        return vec![row];
    }
    let request = json!({
        "protocol": "mysql",
        "host": crate::targets::authority(endpoint.host),
        "port": endpoint.address.port(),
        "username": audit.usernames[0],
        "password": audit.passwords[0],
    });
    match crate::auth_attempt::perform_with_secret_extraction(&request, active) {
        Ok((true, rows)) => {
            if let Some(found) = rows.into_iter().find(|item| item.id == ID) {
                return vec![found];
            }
            row.details.insert(
                "Assessment".into(),
                vec!["Accepted authentication did not yield a hash inventory row".into()],
            );
        }
        Ok((false, _)) => {
            row.details.insert(
                "Assessment".into(),
                vec!["Configured MySQL authentication was denied".into()],
            );
        }
        Err(message) => {
            row.details.insert(
                "Assessment".into(),
                vec![message.chars().take(160).collect()],
            );
        }
    }
    vec![row]
}

#[cfg(test)]
#[path = "native_mysql_dump_hashes_tests.rs"]
mod tests;
