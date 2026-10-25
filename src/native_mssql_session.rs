// SPDX-License-Identifier: AGPL-3.0-only
//! Fixed SQL Server metadata on the freshly accepted configured audit session.
use crate::{native_audit_io::Stream, native_wire::Error, protocol_checks::ResultRow};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::TcpStream,
    time::{Duration, Instant},
};

struct Profile {
    id: &'static str,
    title: &'static str,
    sql: &'static str,
    columns: &'static [&'static str],
}
const PROFILES: [Profile; 4] = [
    Profile {
        id: "native-mssql-config",
        title: "SQL Server selected configuration advertisements",
        sql: "SELECT name, CONVERT(nvarchar(32), value_in_use) AS advertised_value FROM sys.configurations WHERE name IN ('remote access','remote admin connections','xp_cmdshell','Ole Automation Procedures','clr enabled','cross db ownership chaining','Ad Hoc Distributed Queries','contained database authentication') ORDER BY name",
        columns: &["name", "advertised_value"],
    },
    Profile {
        id: "native-mssql-database-access",
        title: "SQL Server database access advertisements",
        sql: "SELECT TOP(16) name AS database_name, CONVERT(nvarchar(8), HAS_DBACCESS(name)) AS access_advertisement FROM sys.databases ORDER BY name",
        columns: &["database_name", "access_advertisement"],
    },
    Profile {
        id: "native-mssql-query",
        title: "SQL Server selected session metadata",
        sql: "SELECT CONVERT(nvarchar(128), SERVERPROPERTY('ProductVersion')) AS product_version, CONVERT(nvarchar(128), DB_NAME()) AS current_database, CONVERT(nvarchar(32), @@TRANCOUNT) AS transaction_count",
        columns: &["product_version", "current_database", "transaction_count"],
    },
    Profile {
        id: "native-mssql-tables",
        title: "SQL Server current database table advertisements",
        sql: "SELECT TOP(16) TABLE_SCHEMA AS schema_name, TABLE_NAME AS table_name, TABLE_TYPE AS table_type FROM INFORMATION_SCHEMA.TABLES ORDER BY TABLE_SCHEMA, TABLE_NAME",
        columns: &["schema_name", "table_name", "table_type"],
    },
];

/// A single bounded TDS response message. Packet IDs/windows are not correlation
/// tokens; ordered transport and consistent message SPID provide framing here.
pub fn message<S: Read + Write>(
    io: &mut Stream<'_, S>,
    budget: &mut usize,
) -> Result<Vec<u8>, Error> {
    let mut result = Vec::new();
    let mut spid = None;
    for _ in 0..8 {
        let mut header = [0; 8];
        io.exact(&mut header)?;
        let size = u16::from_be_bytes([header[2], header[3]]) as usize;
        let current = [header[4], header[5]];
        if header[0] != 4
            || header[1] > 1
            || !(9..=8192).contains(&size)
            || spid.is_some_and(|previous| previous != current)
        {
            return Err(Error::InvalidResponse);
        }
        spid = Some(current);
        *budget = budget.checked_sub(size).ok_or(Error::InvalidResponse)?;
        let at = result.len();
        result.resize(at + size - 8, 0);
        io.exact(&mut result[at..])?;
        if header[1] == 1 {
            return Ok(result);
        }
    }
    Err(Error::InvalidResponse)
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
        if bytes > 320 || !bytes.is_multiple_of(2) {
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
    cursor.take(2)?; // State and class; never expose server text.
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
#[derive(Debug, PartialEq)]
struct QueryResult {
    rows: Vec<String>,
    error: Option<u32>,
}
fn decode(bytes: &[u8], profile: &Profile, password: &str) -> Result<QueryResult, Error> {
    let mut cursor = Cursor { bytes, at: 0 };
    let mut maximums = Vec::new();
    let mut rows = Vec::new();
    let mut error = None;
    for _ in 0..128 {
        match cursor.byte()? {
            0x81 if maximums.is_empty() && rows.is_empty() && error.is_none() => {
                if cursor.word()? as usize != profile.columns.len() {
                    return Err(Error::InvalidResponse);
                }
                for alias in profile.columns {
                    cursor.take(4)?; // UserType is not used for attribution.
                    let flags = cursor.word()?;
                    if flags & 0x0c00 != 0 || cursor.byte()? != 0xe7 {
                        return Err(Error::InvalidResponse);
                    }
                    let maximum = cursor.word()? as usize;
                    if maximum == 0 || maximum > 8000 || !maximum.is_multiple_of(2) {
                        return Err(Error::InvalidResponse);
                    }
                    cursor.take(5)?; // Collation; all values are UTF-16.
                    if !cursor.short_wide()?.eq_ignore_ascii_case(alias) {
                        return Err(Error::InvalidResponse);
                    }
                    maximums.push(maximum);
                }
            }
            token @ (0xd1 | 0xd2) if !maximums.is_empty() && error.is_none() && rows.len() < 16 => {
                let nulls = if token == 0xd2 { cursor.byte()? } else { 0 };
                if nulls >> profile.columns.len() != 0 {
                    return Err(Error::InvalidResponse);
                }
                let mut values = BTreeMap::<&str, Option<String>>::new();
                for (index, alias) in profile.columns.iter().enumerate() {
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
                    values.insert(alias, value);
                }
                let encoded = serde_json::to_string(&values).map_err(|_| Error::InvalidResponse)?;
                if encoded.len() > 512 {
                    return Err(Error::InvalidResponse);
                }
                rows.push(encoded);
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
#[derive(Debug, PartialEq, Eq)]
pub enum Login {
    Accepted { metadata: bool },
    Rejected,
    Invalid,
}
/// Require a complete login token stream. The accepted identity is independent
/// of support for the negotiated metadata layout; error tokens override ACK.
pub fn login(bytes: &[u8]) -> Login {
    let parsed = (|| -> Result<Login, Error> {
        let mut cursor = Cursor { bytes, at: 0 };
        let mut version = None;
        let mut rejected = None;
        for _ in 0..64 {
            match cursor.byte()? {
                0xfd => {
                    let status = cursor.word()?;
                    cursor.take(10)?;
                    if !cursor.end()
                        || status & !0x0102 != 0
                        || (status & 0x0102 != 0) != rejected.is_some()
                    {
                        return Err(Error::InvalidResponse);
                    }
                    return Ok(match rejected {
                        Some(18456) => Login::Rejected,
                        Some(_) => Login::Invalid,
                        None => match version {
                            Some(version) => Login::Accepted {
                                metadata: version == [0x74, 0, 0, 4],
                            },
                            None => Login::Invalid,
                        },
                    });
                }
                token @ (0xad | 0xaa | 0xab | 0xe3) => {
                    let size = cursor.word()? as usize;
                    let body = cursor.take(size)?;
                    match token {
                        0xad => {
                            if version.is_some()
                                || body.len() < 10
                                || body[0] != 1
                                || body.len() != 10 + 2 * body[5] as usize
                            {
                                return Err(Error::InvalidResponse);
                            }
                            version = Some(
                                <[u8; 4]>::try_from(&body[1..5])
                                    .map_err(|_| Error::InvalidResponse)?,
                            );
                        }
                        0xaa => {
                            if rejected.replace(error_code(body)?).is_some() {
                                return Err(Error::InvalidResponse);
                            }
                        }
                        0xab => {
                            error_code(body)?;
                        }
                        _ => environment(body)?,
                    }
                }
                _ => return Err(Error::InvalidResponse),
            }
        }
        Err(Error::InvalidResponse)
    })();
    parsed.unwrap_or(Login::Invalid)
}
pub fn login_supports_metadata(bytes: &[u8]) -> bool {
    matches!(login(bytes), Login::Accepted { metadata: true })
}
pub fn run<S: Read + Write>(
    stream: &mut S,
    control: &TcpStream,
    password: &str,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
    supported: bool,
) -> Vec<ResultRow> {
    let mut io = Stream::new(
        stream,
        control,
        deadline.min(Instant::now() + Duration::from_secs(2)),
        active,
    );
    let mut budget = 32768;
    let mut healthy = supported;
    let mut results = Vec::new();
    for profile in &PROFILES {
        let mut row = ResultRow { id: profile.id.into(), title: profile.title.into(), status: "not_assessed".into(), severity: "info".into(), evidence: "Metadata unavailable within the fresh accepted audit session or negotiated protocol unsupported; accepted authentication is preserved".into(), ..Default::default() };
        if healthy {
            let response = io
                .send(&batch(profile.sql))
                .and_then(|()| message(&mut io, &mut budget))
                .and_then(|bytes| decode(&bytes, profile, password));
            match response {
                Ok(QueryResult {
                    error: Some(code), ..
                }) => {
                    row.evidence = format!(
                        "Fixed read-only metadata query returned server error code {code}; raw text discarded. Accepted authentication is preserved"
                    );
                }
                Ok(QueryResult { rows, error: None }) => {
                    row.status = "observed".into();
                    row.evidence = "One fixed read-only query on the freshly authenticated verified TLS connection; at most 16 rows, a shared 32 KiB/two-second budget and one complete TDS 7.4 result. Advertisements describe only this principal's current visibility in the selected master database, not effective permissions, complete inventory or a vulnerability. No arbitrary SQL, writes, password/hash columns, stored credential replay or returned-target follow-up".into();
                    row.details = BTreeMap::from([
                        (
                            "Columns".into(),
                            profile.columns.iter().map(|s| (*s).into()).collect(),
                        ),
                        (
                            "Returned metadata rows (JSON; null means SQL NULL)".into(),
                            rows,
                        ),
                    ]);
                }
                Err(_) => {
                    healthy = false;
                    row.evidence = "Malformed, unsupported, incomplete, cancelled or out-of-budget result; remaining queries suppressed and session closed. Accepted authentication is preserved".into();
                }
            }
        }
        results.push(row);
    }
    results
}
pub fn empty_secret() -> ResultRow {
    ResultRow { id: "native-mssql-empty-password".into(), title: "SQL Server accepted configured empty secret".into(), status: "risk_indicator".into(), severity: "medium".into(), evidence: "The fresh explicitly configured SQL authentication attempt accepted an empty supplied secret over verified TLS. This is not proof of the stored password, privilege level or general access. No extra login attempt, identity or secret value is retained in this finding".into(), recommendation: "Review the accepted account's authentication policy and restrict unnecessary SQL authentication access.".into(), ..Default::default() }
}
#[cfg(test)]
#[path = "native_mssql_session_tests.rs"]
mod tests;
