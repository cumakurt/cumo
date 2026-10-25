// SPDX-License-Identifier: AGPL-3.0-only
//! Fixed read-only metadata on a fresh accepted audit connection.
use crate::protocol_checks::ResultRow;
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::TcpStream,
    time::{Duration, Instant},
};

struct Profile {
    id: &'static str,
    title: &'static str,
    query: &'static str,
    columns: &'static [&'static str],
}
const PROFILES: [Profile; 5] = [
    Profile {
        id: "native-mysql-databases",
        title: "MySQL schema advertisements",
        query: "SELECT SCHEMA_NAME FROM INFORMATION_SCHEMA.SCHEMATA ORDER BY SCHEMA_NAME LIMIT 16",
        columns: &["SCHEMA_NAME"],
    },
    Profile {
        id: "native-mysql-users",
        title: "MySQL account-name advertisements",
        query: "SELECT User,Host FROM mysql.user ORDER BY User,Host LIMIT 16",
        columns: &["User", "Host"],
    },
    Profile {
        id: "native-mysql-variables",
        title: "MySQL selected configuration advertisements",
        query: "SHOW GLOBAL VARIABLES WHERE Variable_name IN ('version','version_comment','have_ssl','require_secure_transport','local_infile','secure_file_priv','skip_name_resolve','general_log','slow_query_log','log_bin')",
        columns: &["Variable_name", "Value"],
    },
    Profile {
        id: "native-mysql-audit",
        title: "MySQL audit-plugin advertisements",
        query: "SELECT PLUGIN_NAME,PLUGIN_STATUS FROM INFORMATION_SCHEMA.PLUGINS WHERE PLUGIN_TYPE='AUDIT' ORDER BY PLUGIN_NAME LIMIT 16",
        columns: &["PLUGIN_NAME", "PLUGIN_STATUS"],
    },
    Profile {
        id: "native-mysql-query",
        title: "MySQL selected session metadata",
        query: "SELECT VERSION() AS server_version, DATABASE() AS current_database, @@session.autocommit AS autocommit",
        columns: &["server_version", "current_database", "autocommit"],
    },
];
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
    fn query(
        &mut self,
        profile: &Profile,
        password: &str,
    ) -> Result<Vec<Vec<Option<String>>>, Failure> {
        let size = profile.query.len() + 1;
        let mut request = vec![size as u8, (size >> 8) as u8, 0, 0, 3];
        request.extend_from_slice(profile.query.as_bytes());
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
        if length(&header, &mut at)? != Some(profile.columns.len()) || at != header.len() {
            return Err(Failure::Invalid);
        }
        for expected in profile.columns {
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
            if rows.len() >= 16 {
                return Err(Failure::Invalid);
            }
            rows.push(values(&packet, profile.columns.len(), password)?);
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
                if text.len() > 160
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
fn project(profile: &Profile, rows: Vec<Vec<Option<String>>>) -> Result<Vec<String>, Failure> {
    let mut projected = Vec::new();
    let mut variables = std::collections::BTreeSet::new();
    for mut row in rows {
        if profile.id == "native-mysql-variables" {
            let key = row[0]
                .as_deref()
                .ok_or(Failure::Invalid)?
                .to_ascii_lowercase();
            if ![
                "version",
                "version_comment",
                "have_ssl",
                "require_secure_transport",
                "local_infile",
                "secure_file_priv",
                "skip_name_resolve",
                "general_log",
                "slow_query_log",
                "log_bin",
            ]
            .contains(&key.as_str())
                || !variables.insert(key.clone())
            {
                return Err(Failure::Invalid);
            }
            if key == "secure_file_priv" {
                row[1] = Some(
                    match row[1].as_deref() {
                        None => "disabled",
                        Some("") => "unrestricted advertisement",
                        Some(_) => "directory restricted; path discarded",
                    }
                    .into(),
                );
            }
        }
        let encoded = serde_json::to_string(&row).map_err(|_| Failure::Invalid)?;
        if encoded.len() > 512 {
            return Err(Failure::Invalid);
        }
        projected.push(encoded);
    }
    Ok(projected)
}
/// Returns whether framing remains synchronized and cleanup is permitted.
pub fn run<S: Read + Write>(
    stream: &mut S,
    control: &TcpStream,
    password: &str,
    original_deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> (Vec<ResultRow>, bool) {
    let mut wire = Wire {
        io: crate::native_audit_io::Stream::new(
            stream,
            control,
            original_deadline.min(Instant::now() + Duration::from_secs(2)),
            active,
        ),
        budget: 32768,
    };
    let mut healthy = true;
    let mut results = Vec::new();
    for profile in &PROFILES {
        let mut row = ResultRow { id: profile.id.into(), title: profile.title.into(), status: "not_assessed".into(), severity: "info".into(), evidence: "Metadata was not assessed within the fresh accepted authentication session budget; no completeness, effective access, compliance, patch or vulnerability conclusion follows".into(), ..Default::default() };
        if healthy {
            match wire.query(profile, password) {
                Ok(values) => match project(profile, values) {
                    Ok(values) => {
                        row.status = "observed".into();
                        row.evidence = "One fixed read-only query on the fresh accepted configured audit connection; correlated classic text result framing, at most 16 returned rows and a shared 32 KiB/two-second metadata budget. Empty results describe only this query's visible rows, not global absence. No password/hash columns, arbitrary SQL, file requests, writes or stored credential replay".into();
                        row.details = BTreeMap::from([
                            (
                                "Columns".into(),
                                profile.columns.iter().map(|s| (*s).into()).collect(),
                            ),
                            (
                                "Returned metadata rows (JSON; null means SQL NULL)".into(),
                                values,
                            ),
                        ]);
                    }
                    Err(_) => {
                        row.evidence = "Metadata projection rejected unexpected or oversized values; no result retained".into();
                    }
                },
                Err(Failure::Denied(code)) => {
                    row.evidence = format!(
                        "Selected fixed metadata query returned server error code {code}; raw error text discarded. Accepted authentication remains valid, but this metadata was not assessed"
                    );
                }
                Err(_) => {
                    healthy = false;
                    row.evidence = "Incomplete, uncorrelated, unsupported, cancelled or out-of-budget metadata response; remaining queries suppressed and connection closed. No LOCAL INFILE request, additional result set or credential material is accepted".into();
                }
            }
        }
        results.push(row);
    }
    (results, healthy)
}
pub fn empty_secret(secure: bool) -> ResultRow {
    ResultRow { id: "native-mysql-empty-password".into(), title: "MySQL accepted configured empty secret".into(), status: "risk_indicator".into(), severity: "medium".into(), evidence: format!("The fresh explicitly configured classic MySQL authentication attempt accepted an empty supplied secret; transport was {}. This does not prove the stored password, privilege level or effective database permissions. No additional login attempt or credential value is retained", if secure { "verified TLS" } else { "TCP without TLS (no transport confidentiality claim)" }), recommendation: "Review the accepted account's authentication policy and restrict unnecessary database access.".into(), ..Default::default() }
}
#[cfg(test)]
#[path = "native_mysql_session_tests.rs"]
mod tests;
