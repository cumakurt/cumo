// SPDX-License-Identifier: AGPL-3.0-only
//! Opt-in SQL Server xp_cmdshell enable-check + EXEC under execution_checks.
//!
//! On a freshly authenticated verified-TLS audit session: read xp_cmdshell
//! configuration, optionally enable for the probe, EXEC the operator command,
//! capture ≤4 KiB of output lines with secret redaction. One audit account;
//! factory defaults must be off.
use crate::{
    auth::AuditConfig,
    native_audit_io::Stream,
    native_execution_output::{MAX_CAPTURE, project_output, require_audit_account},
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

const ID: &str = "native-mssql-xp-cmdshell";
const TITLE: &str = "SQL Server xp_cmdshell execution advertisement";
const RECOMMENDATION: &str = "Keep xp_cmdshell disabled, restrict sysadmin membership, and rotate any account used for authorized execution audits";
const EVIDENCE: &str = "One fixed xp_cmdshell enable check then EXEC xp_cmdshell on a freshly authenticated verified TLS connection under explicit execution_checks. The operator execution_command is the sole atom. Output lines are truncated to 4 KiB and secret-shaped values replaced with [redacted]. Denied/incomplete stay not_assessed; no arbitrary SQL batch beyond the fixed enable/exec pair.";
const ENABLE_CHECK: &str = "SELECT CONVERT(nvarchar(32), value_in_use) AS advertised_value FROM sys.configurations WHERE name = 'xp_cmdshell'";
const ENABLE_SQL: &str = "EXEC sp_configure 'show advanced options', 1; RECONFIGURE; EXEC sp_configure 'xp_cmdshell', 1; RECONFIGURE;";

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "SQL Server xp_cmdshell execution was not assessed: {reason}. No command output was retained beyond redaction policy"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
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

/// Escape a single-quoted SQL string literal for the EXEC atom.
pub fn sql_literal(command: &str) -> String {
    format!("'{}'", command.replace('\'', "''"))
}

pub fn exec_sql(command: &str) -> String {
    format!("EXEC xp_cmdshell {}", sql_literal(command))
}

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
        if bytes > 8000 || !bytes.is_multiple_of(2) {
            return Err(Error::InvalidResponse);
        }
        let units: Vec<_> = self
            .take(bytes)?
            .chunks_exact(2)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .collect();
        String::from_utf16(&units).map_err(|_| Error::InvalidResponse)
    }
    fn end(&self) -> bool {
        self.at == self.bytes.len()
    }
}

/// Collect NVARCHAR row text from a TDS result, ignoring errors as optional status.
pub fn collect_output_lines(bytes: &[u8]) -> Result<(Vec<String>, Option<u32>), Error> {
    let mut cursor = Cursor { bytes, at: 0 };
    let mut lines = Vec::new();
    let mut error = None;
    let mut columns = 0usize;
    let mut budget = 0usize;
    for _ in 0..256 {
        match cursor.byte()? {
            0x81 if columns == 0 => {
                columns = cursor.word()? as usize;
                if columns == 0 || columns > 8 {
                    return Err(Error::InvalidResponse);
                }
                for _ in 0..columns {
                    cursor.take(4)?;
                    let flags = cursor.word()?;
                    if flags & 0x0c00 != 0 {
                        return Err(Error::InvalidResponse);
                    }
                    let kind = cursor.byte()?;
                    if kind == 0xe7 {
                        let maximum = cursor.word()? as usize;
                        cursor.take(5)?;
                        let _name = {
                            let size = cursor.byte()? as usize * 2;
                            cursor.wide(size)?
                        };
                        budget = budget.max(maximum);
                    } else {
                        return Err(Error::InvalidResponse);
                    }
                }
            }
            token @ (0xd1 | 0xd2) if columns > 0 && lines.len() < 64 => {
                let nulls = if token == 0xd2 { cursor.byte()? } else { 0 };
                for index in 0..columns {
                    if nulls & (1 << index) != 0 {
                        continue;
                    }
                    let size = cursor.word()?;
                    if size == u16::MAX {
                        continue;
                    }
                    if size as usize > budget.max(8000) {
                        return Err(Error::InvalidResponse);
                    }
                    let value = cursor.wide(size as usize)?;
                    budget = budget.saturating_add(value.len());
                    if budget > MAX_CAPTURE {
                        break;
                    }
                    lines.push(value);
                }
            }
            token @ (0xaa | 0xab | 0xe3) => {
                let size = cursor.word()? as usize;
                let body = cursor.take(size)?;
                if token == 0xaa {
                    let code = u32::from_le_bytes(
                        body.get(..4)
                            .ok_or(Error::InvalidResponse)?
                            .try_into()
                            .unwrap(),
                    );
                    error = Some(code);
                }
            }
            0xfd => {
                cursor.take(12)?;
                if !cursor.end() {
                    return Err(Error::InvalidResponse);
                }
                return Ok((lines, error));
            }
            _ => return Err(Error::InvalidResponse),
        }
    }
    Err(Error::InvalidResponse)
}

fn send_batch<S: Read + Write>(
    io: &mut Stream<'_, S>,
    budget: &mut usize,
    sql: &str,
) -> Result<Vec<u8>, Error> {
    io.send(&batch(sql))?;
    crate::native_mssql_session::message(io, budget)
}

/// Run enable-check + EXEC on an already-accepted TDS session.
pub fn run_on_session<S: Read + Write>(
    stream: &mut S,
    control: &TcpStream,
    password: &str,
    command: &str,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
    supported: bool,
) -> ResultRow {
    if !supported || command.is_empty() {
        return unassessed("session metadata unsupported or execution_command empty");
    }
    let mut io = Stream::new(
        stream,
        control,
        deadline.min(Instant::now() + Duration::from_secs(3)),
        active,
    );
    let mut budget = 32768;
    let check = match send_batch(&mut io, &mut budget, ENABLE_CHECK)
        .and_then(|b| collect_output_lines(&b))
    {
        Ok((values, error)) => (values, error),
        Err(_) => return unassessed("xp_cmdshell configuration probe failed"),
    };
    let enabled = check.0.first().map(|v| v.trim() == "1").unwrap_or(false);
    if !enabled {
        let _ = send_batch(&mut io, &mut budget, ENABLE_SQL);
    }
    match send_batch(&mut io, &mut budget, &exec_sql(command))
        .and_then(|b| collect_output_lines(&b))
    {
        Ok((lines, error)) => {
            let redacted = project_output(
                &lines.join("\n"),
                Some(&AuditConfig {
                    enabled: true,
                    factory_defaults: false,
                    usernames: vec![],
                    passwords: vec![password.into()],
                    ..Default::default()
                }),
            );
            let mut row = ResultRow {
                id: ID.into(),
                title: TITLE.into(),
                status: "observed".into(),
                severity: "high".into(),
                evidence: EVIDENCE.into(),
                recommendation: RECOMMENDATION.into(),
                details: BTreeMap::from([
                    (
                        "xp_cmdshell previously enabled".into(),
                        vec![enabled.to_string()],
                    ),
                    (
                        "Execution command length".into(),
                        vec![command.len().to_string()],
                    ),
                    ("Redacted output lines".into(), redacted),
                ]),
            };
            if let Some(code) = error {
                row.details
                    .insert("Server error code".into(), vec![code.to_string()]);
            }
            row
        }
        Err(_) => unassessed("xp_cmdshell EXEC result malformed, denied or out of budget"),
    }
}

fn gate(audit: &AuditConfig) -> Result<(), String> {
    require_audit_account(audit, "SQL Server xp_cmdshell")
}

/// Inventory entry: execution_checks already gated by the caller.
pub fn run(
    endpoint: Endpoint<'_>,
    audit: &AuditConfig,
    command: &str,
    _timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if command.is_empty() {
        return vec![unassessed("execution_command was empty")];
    }
    if let Err(message) = gate(audit) {
        return vec![unassessed(&message)];
    }
    if !endpoint.is_unicast() || !active() {
        return vec![unassessed(
            "selected unicast endpoint unavailable or cancelled",
        )];
    }
    let request = json!({
        "protocol": "mssql",
        "host": crate::targets::authority(endpoint.host),
        "port": endpoint.address.port(),
        "username": audit.usernames[0],
        "password": audit.passwords[0],
        "mssql_ca_certificates": audit.mssql_ca_certificates,
    });
    match crate::auth_attempt::perform_with_execution(&request, command, active) {
        Ok((true, rows)) => {
            if let Some(found) = rows.into_iter().find(|item| item.id == ID) {
                return vec![found];
            }
            vec![unassessed(
                "Accepted authentication did not yield an xp_cmdshell row",
            )]
        }
        Ok((false, _)) => vec![unassessed(
            "Configured SQL Server authentication was denied",
        )],
        Err(message) => vec![unassessed(&message.chars().take(160).collect::<String>())],
    }
}

#[cfg(test)]
#[path = "native_mssql_xp_cmdshell_tests.rs"]
mod tests;
