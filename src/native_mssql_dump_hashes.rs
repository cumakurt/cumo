// SPDX-License-Identifier: AGPL-3.0-only
//! Opt-in SQL Server login-hash inventory with mandatory secret redaction.
//!
//! Runs only when callers pass `secret_extraction`. One fixed read-only query on a
//! fresh accepted verified-TLS audit session returns at most 32 login advertisements.
//! Hash bytes never enter ResultRow evidence, details or export; only login name,
//! algorithm label, count and the literal `[redacted]` marker are retained.
use crate::{
    auth::AuditConfig,
    native_audit_io::Stream,
    native_wire::{Endpoint, Error},
    protocol_checks::ResultRow,
};
use serde_json::json;
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::TcpStream,
    time::{Duration, Instant},
};

const ID: &str = "native-mssql-dump-hashes";
const TITLE: &str = "SQL Server password-hash advertisements (redacted)";
const RECOMMENDATION: &str = "Restrict sys.sql_logins visibility, rotate exposed SQL logins and store hash material only in authorized secret-handling channels outside ordinary scan exports";
const MAX_USERS: usize = 32;
const SQL: &str = "SELECT TOP(32) name AS login_name, type_desc AS login_type, CONVERT(varchar(512), password_hash, 1) AS password_hash FROM sys.sql_logins ORDER BY name";
const COLUMNS: &[&str] = &["login_name", "login_type", "password_hash"];
const EVIDENCE: &str = "One fixed read-only sys.sql_logins hash inventory on a freshly authenticated verified TLS connection under explicit secret_extraction. At most 32 rows, a shared byte/deadline budget and one complete TDS result. Retained fields are login name, login type, algorithm label, row count and literal [redacted] for secret bytes; password_hash material is never persisted in evidence, details or export. Empty or denied results describe only this principal's visibility, not global absence, privilege completeness or a vulnerability";

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, size: usize) -> Result<&'a [u8], Error> {
        let end = self.at.checked_add(size).ok_or(Error::InvalidResponse)?;
        let value = self.bytes.get(self.at..end).ok_or(Error::InvalidResponse)?;
        self.at = end;
        Ok(value)
    }
    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn word(&mut self) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(
            self.take(2)?
                .try_into()
                .map_err(|_| Error::InvalidResponse)?,
        ))
    }
    fn wide(&mut self, bytes: usize) -> Result<String, Error> {
        if bytes > 1024 || !bytes.is_multiple_of(2) {
            return Err(Error::InvalidResponse);
        }
        let units: Vec<_> = self
            .take(bytes)?
            .chunks_exact(2)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .collect();
        let value = String::from_utf16(&units).map_err(|_| Error::InvalidResponse)?;
        if value.chars().any(char::is_control) {
            return Err(Error::InvalidResponse);
        }
        Ok(value)
    }
    fn short_wide(&mut self) -> Result<String, Error> {
        let size = self.byte()? as usize * 2;
        self.wide(size)
    }
    fn end(&self) -> bool {
        self.at == self.bytes.len()
    }
}

fn error_code(bytes: &[u8]) -> Result<u32, Error> {
    let mut cursor = Cursor { bytes, at: 0 };
    let number = u32::from_le_bytes(
        cursor
            .take(4)?
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    );
    cursor.take(2)?;
    let size = cursor.word()? as usize * 2;
    cursor.take(size)?;
    let size = cursor.byte()? as usize * 2;
    cursor.take(size)?;
    let size = cursor.byte()? as usize * 2;
    cursor.take(size)?;
    cursor.take(4)?;
    if !cursor.end() {
        return Err(Error::InvalidResponse);
    }
    Ok(number)
}

fn environment(bytes: &[u8]) -> Result<(), Error> {
    let mut cursor = Cursor { bytes, at: 0 };
    let kind = cursor.byte()?;
    if !(1..=4).contains(&kind) && kind != 7 {
        return Err(Error::InvalidResponse);
    }
    for _ in 0..2 {
        let size = cursor.byte()? as usize;
        if kind == 7 {
            if size != 0 && size != 5 {
                return Err(Error::InvalidResponse);
            }
            cursor.take(size)?;
        } else {
            cursor.take(size * 2)?;
        }
    }
    if !cursor.end() {
        return Err(Error::InvalidResponse);
    }
    Ok(())
}

fn batch(sql: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&22u32.to_le_bytes());
    body.extend_from_slice(&18u32.to_le_bytes());
    body.extend_from_slice(&2u16.to_le_bytes());
    body.extend_from_slice(&0u64.to_le_bytes());
    body.extend_from_slice(&1u32.to_le_bytes());
    body.extend(sql.encode_utf16().flat_map(u16::to_le_bytes));
    let size = body.len() + 8;
    let mut packet = vec![1, 1, (size >> 8) as u8, size as u8, 0, 0, 1, 0];
    packet.extend(body);
    packet
}

fn algorithm_label(hash: Option<&str>) -> String {
    match hash {
        None | Some("") | Some("NULL") => "absent".into(),
        Some(value) if value.len() >= 6 && value.as_bytes()[..4].eq_ignore_ascii_case(b"0x01") => {
            "sql_hash_v1".into()
        }
        Some(value) if value.len() >= 6 && value.as_bytes()[..4].eq_ignore_ascii_case(b"0x02") => {
            "sql_hash_v2".into()
        }
        Some(_) => "sql_hash".into(),
    }
}

/// Project wire rows into export-safe JSON. Hash material is replaced by `[redacted]`.
fn project(rows: Vec<BTreeMap<String, Option<String>>>) -> Result<Vec<String>, Error> {
    let mut projected = Vec::new();
    for row in rows {
        let login = row
            .get("login_name")
            .and_then(|v| v.as_ref())
            .filter(|v| !v.is_empty())
            .ok_or(Error::InvalidResponse)?
            .clone();
        if login.len() > 128 || login.chars().any(char::is_control) {
            return Err(Error::InvalidResponse);
        }
        let login_type = row
            .get("login_type")
            .and_then(|v| v.as_ref())
            .cloned()
            .unwrap_or_default();
        if login_type.len() > 64 || login_type.chars().any(char::is_control) {
            return Err(Error::InvalidResponse);
        }
        let hash = row.get("password_hash").and_then(|v| v.as_deref());
        let secret = match hash {
            None | Some("") => "absent",
            Some(_) => "[redacted]",
        };
        let encoded = serde_json::to_string(&json!({
            "login_name": login,
            "login_type": login_type,
            "algorithm": algorithm_label(hash),
            "password_hash": secret,
        }))
        .map_err(|_| Error::InvalidResponse)?;
        if encoded.len() > 512 {
            return Err(Error::InvalidResponse);
        }
        projected.push(encoded);
    }
    Ok(projected)
}

#[derive(Debug, PartialEq)]
struct QueryResult {
    rows: Vec<BTreeMap<String, Option<String>>>,
    error: Option<u32>,
}

fn decode(bytes: &[u8], password: &str) -> Result<QueryResult, Error> {
    let mut cursor = Cursor { bytes, at: 0 };
    let mut maximums = Vec::new();
    let mut rows = Vec::new();
    let mut error = None;
    for _ in 0..128 {
        match cursor.byte()? {
            0x81 if maximums.is_empty() && rows.is_empty() && error.is_none() => {
                if cursor.word()? as usize != COLUMNS.len() {
                    return Err(Error::InvalidResponse);
                }
                for alias in COLUMNS {
                    cursor.take(4)?;
                    let flags = cursor.word()?;
                    if flags & 0x0c00 != 0 || cursor.byte()? != 0xe7 {
                        return Err(Error::InvalidResponse);
                    }
                    let maximum = cursor.word()? as usize;
                    if maximum == 0 || maximum > 8000 || !maximum.is_multiple_of(2) {
                        return Err(Error::InvalidResponse);
                    }
                    cursor.take(5)?;
                    if !cursor.short_wide()?.eq_ignore_ascii_case(alias) {
                        return Err(Error::InvalidResponse);
                    }
                    maximums.push(maximum);
                }
            }
            token @ (0xd1 | 0xd2)
                if !maximums.is_empty() && error.is_none() && rows.len() < MAX_USERS =>
            {
                let nulls = if token == 0xd2 { cursor.byte()? } else { 0 };
                if nulls >> COLUMNS.len() != 0 {
                    return Err(Error::InvalidResponse);
                }
                let mut values = BTreeMap::<String, Option<String>>::new();
                for (index, alias) in COLUMNS.iter().enumerate() {
                    let value = if nulls & (1 << index) != 0 {
                        None
                    } else {
                        let size = cursor.word()?;
                        if size == u16::MAX {
                            None
                        } else {
                            if size as usize > maximums[index] {
                                return Err(Error::InvalidResponse);
                            }
                            let value = cursor.wide(size as usize)?;
                            if !password.is_empty() && value.contains(password) {
                                return Err(Error::InvalidResponse);
                            }
                            Some(value)
                        }
                    };
                    values.insert((*alias).into(), value);
                }
                rows.push(values);
            }
            token @ (0xaa | 0xab | 0xe3) => {
                let size = cursor.word()? as usize;
                let body = cursor.take(size)?;
                if token == 0xe3 {
                    environment(body)?;
                } else {
                    let code = error_code(body)?;
                    if token == 0xaa {
                        if error.replace(code).is_some() {
                            return Err(Error::InvalidResponse);
                        }
                        rows.clear();
                    }
                }
            }
            0xfd => {
                let status = cursor.word()?;
                cursor.take(2)?;
                let count = u64::from_le_bytes(
                    cursor
                        .take(8)?
                        .try_into()
                        .map_err(|_| Error::InvalidResponse)?,
                );
                if !cursor.end()
                    || status & !0x0112 != 0
                    || (status & 0x0102 != 0) != error.is_some()
                    || (error.is_none()
                        && (maximums.is_empty()
                            || (status & 0x10 != 0 && count != rows.len() as u64)))
                {
                    return Err(Error::InvalidResponse);
                }
                return Ok(QueryResult { rows, error });
            }
            _ => return Err(Error::InvalidResponse),
        }
    }
    Err(Error::InvalidResponse)
}

fn base_row() -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: "SQL Server password-hash inventory was not assessed within the fresh accepted audit session or negotiated protocol unsupported; accepted authentication is preserved".into(),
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
        ("Returned login count".into(), vec![count.to_string()]),
        (
            "Redacted password-hash advertisements (JSON)".into(),
            projected,
        ),
        (
            "Retained fields".into(),
            vec![
                "login_name".into(),
                "login_type".into(),
                "algorithm".into(),
                "password_hash=[redacted]|absent".into(),
            ],
        ),
    ]);
    row
}

/// One fixed hash query on an already-accepted TDS 7.4 metadata-capable session.
pub fn run_on_session<S: Read + Write>(
    stream: &mut S,
    control: &TcpStream,
    password: &str,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
    supported: bool,
) -> ResultRow {
    let mut row = base_row();
    if !supported {
        return row;
    }
    let mut io = Stream::new(
        stream,
        control,
        deadline.min(Instant::now() + Duration::from_secs(2)),
        active,
    );
    let mut budget = 32768;
    let response = io
        .send(&batch(SQL))
        .and_then(|()| crate::native_mssql_session::message(&mut io, &mut budget))
        .and_then(|bytes| decode(&bytes, password));
    match response {
        Ok(QueryResult {
            error: Some(code), ..
        }) => {
            row.evidence = format!(
                "Fixed read-only sys.sql_logins hash query returned server error code {code}; raw text and any secret bytes discarded. Accepted authentication is preserved"
            );
        }
        Ok(QueryResult { rows, error: None }) => match project(rows) {
            Ok(projected) => return observed(projected),
            Err(_) => {
                row.evidence =
                    "Hash inventory projection rejected unexpected or oversized values; no secret material retained"
                        .into();
            }
        },
        Err(_) => {
            row.evidence = "Malformed, unsupported, incomplete, cancelled or out-of-budget hash result; session closed without retaining secret bytes. Accepted authentication is preserved".into();
        }
    }
    row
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
            vec!["One explicitly configured custom SQL Server account on a selected unicast endpoint is required".into()],
        );
        return vec![row];
    }
    if !active() {
        return vec![row];
    }
    let request = json!({
        "protocol": "mssql",
        "host": crate::targets::authority(endpoint.host),
        "port": endpoint.address.port(),
        "username": audit.usernames[0],
        "password": audit.passwords[0],
        "mssql_ca_certificates": audit.mssql_ca_certificates,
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
                vec!["Configured SQL Server authentication was denied".into()],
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
#[path = "native_mssql_dump_hashes_tests.rs"]
mod tests;
