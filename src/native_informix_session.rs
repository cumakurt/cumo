// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded Informix SQLI session: connect, login, open DB, one SELECT.
//!
//! Plain-text username/password authentication only. Row cells are returned as
//! strings for the caller to redact; this module never logs secrets.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

pub const SQ_PREPARE: u16 = 0x02;
pub const SQ_ID: u16 = 0x04;
pub const SQ_DESCRIBE: u16 = 0x08;
pub const SQ_EOT: u16 = 0x0c;
pub const SQ_ERR: u16 = 0x0d;
pub const SQ_TUPLE: u16 = 0x0e;
pub const SQ_DONE: u16 = 0x0f;
pub const SQ_DBOPEN: u16 = 0x24;
pub const SQ_EXIT: u16 = 0x38;
pub const SQ_INFO: u16 = 0x51;
pub const SQ_PROTOCOLS: u16 = 0x7e;
pub const TYPE_CHAR: u8 = 0x00;
pub const TYPE_INT: u8 = 0x02;
pub const TYPE_VARCHAR: u8 = 0x0d;
pub const MAX_ROWS: usize = 32;
pub const MAX_CELL: usize = 128;

const CONNECT_PREFIX: &[u8] = &[
    0x01, 0x3c, 0x00, 0x00, 0x00, 0x64, 0x00, 0x65, 0x00, 0x00, 0x00, 0x3d, 0x00, 0x06, 0x49, 0x45,
    0x45, 0x45, 0x4d, 0x00, 0x00, 0x6c, 0x73, 0x71, 0x6c, 0x65, 0x78, 0x65, 0x63, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x06, 0x39, 0x2e, 0x32, 0x38, 0x30, 0x00, 0x00, 0x0c, 0x52, 0x44, 0x53, 0x23,
    0x52, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x00, 0x00, 0x05, 0x73, 0x71, 0x6c, 0x69, 0x00, 0x00,
    0x00, 0x01, 0x33, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];
const CONNECT_MID: &[u8] = &[
    0x6f, 0x6c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3d, 0x74, 0x6c, 0x69, 0x74,
    0x63, 0x70, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x68, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x03,
];
const CONNECT_TAIL: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x6a,
];
const DEFAULT_PARAMS: &[(&str, &str)] = &[
    ("LOCKDOWN", "no"),
    ("DBDATE", "Y4MD-"),
    ("SINGLELEVEL", "no"),
    ("NODEFDAC", "no"),
    ("CLNT_PAM_CAPABLE", "1"),
    ("SKALL", "0"),
    ("LKNOTIFY", "yes"),
    ("SKSHOW", "0"),
    ("IFX_UPDDESC", "1"),
    ("DBPATH", "."),
    ("CLIENT_LOCALE", "en_US.8859-1"),
    ("SKINHIBIT", "0"),
];

#[derive(Debug, Clone)]
pub struct Column {
    pub name: String,
    pub kind: u8,
    pub length: usize,
}

#[derive(Debug, Clone)]
pub struct QueryResult {
    pub columns: Vec<Column>,
    pub rows: Vec<Vec<String>>,
}

fn s2(value: &str) -> Vec<u8> {
    let mut body = value.as_bytes().to_vec();
    body.push(0);
    let mut out = (body.len() as u16).to_be_bytes().to_vec();
    out.extend(body);
    out
}

fn pad_odd(mut value: Vec<u8>) -> Vec<u8> {
    if value.len().is_multiple_of(2) {
        value.push(0);
    }
    value
}

fn pad_even_str(query: &str) -> Vec<u8> {
    let mut body = query.as_bytes().to_vec();
    if body.len().is_multiple_of(2) {
        body.push(0);
    }
    body
}

pub fn connect_request(username: &str, password: &str, instance: &str) -> Result<Vec<u8>, Error> {
    if username.is_empty()
        || username.len() > 64
        || password.len() > 64
        || instance.is_empty()
        || instance.len() > 64
        || [username, password, instance]
            .iter()
            .any(|v| v.chars().any(char::is_control))
    {
        return Err(Error::InvalidResponse);
    }
    let mut body = CONNECT_PREFIX.to_vec();
    body.extend(s2(username));
    body.extend(s2(password));
    body.extend(CONNECT_MID);
    body.extend(s2(instance));
    body.extend(CONNECT_TAIL);
    body.extend((DEFAULT_PARAMS.len() as u16).to_be_bytes());
    for (key, value) in DEFAULT_PARAMS {
        body.extend(s2(key));
        body.extend(s2(value));
    }
    body.extend([0x00, 0x7f]);
    let mut packet = ((body.len() + 2) as u16).to_be_bytes().to_vec();
    packet.extend(body);
    if packet.len() > 8192 {
        return Err(Error::ByteLimit);
    }
    Ok(packet)
}

pub fn parse_connect_response(bytes: &[u8]) -> Result<(i16, i16, String), Error> {
    if bytes.len() < 4 {
        return Err(Error::InvalidResponse);
    }
    let total = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    if total != bytes.len() || total > 8192 {
        return Err(Error::ByteLimit);
    }
    let data = &bytes[2..];
    if data.len() < 20 {
        return Err(Error::InvalidResponse);
    }
    // nmap uses 1-based pos=13 inside the body after the length field.
    let mut at = 12;
    let skip = u16::from_be_bytes(
        data.get(at..at + 2)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .unwrap(),
    ) as usize;
    at += 2 + skip;
    let marker = u16::from_be_bytes(
        data.get(at..at + 2)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .unwrap(),
    );
    if marker != 108 {
        return Err(Error::InvalidResponse);
    }
    at += 2 + 12;
    let take_s2 = |at: &mut usize| -> Result<String, Error> {
        let len = u16::from_be_bytes(
            data.get(*at..*at + 2)
                .ok_or(Error::InvalidResponse)?
                .try_into()
                .unwrap(),
        ) as usize;
        *at += 2;
        let raw = data.get(*at..*at + len).ok_or(Error::InvalidResponse)?;
        *at += len;
        let text = std::str::from_utf8(raw)
            .map_err(|_| Error::InvalidResponse)?
            .trim_end_matches('\0')
            .to_owned();
        if text.len() > 64 || text.chars().any(char::is_control) {
            return Err(Error::InvalidResponse);
        }
        Ok(text)
    };
    let _version = take_s2(&mut at)?;
    let _serial = take_s2(&mut at)?;
    let applid = take_s2(&mut at)?;
    at += 14;
    for _ in 0..2 {
        let skip = u16::from_be_bytes(
            data.get(at..at + 2)
                .ok_or(Error::InvalidResponse)?
                .try_into()
                .unwrap(),
        ) as usize;
        at += 2 + skip;
    }
    at += 24;
    let marker = u16::from_be_bytes(
        data.get(at..at + 2)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .unwrap(),
    );
    if marker != 102 {
        return Err(Error::InvalidResponse);
    }
    at += 2 + 6;
    let svc = i16::from_be_bytes(
        data.get(at..at + 2)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .unwrap(),
    );
    let os = i16::from_be_bytes(
        data.get(at + 2..at + 4)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .unwrap(),
    );
    Ok((svc, os, applid))
}

fn protocols_request() -> Vec<u8> {
    let mut packet = SQ_PROTOCOLS.to_be_bytes().to_vec();
    packet.extend([
        0x00, 0x07, 0xff, 0xfc, 0x7f, 0xfc, 0x3c, 0x8c, 0x8a, 0x00, 0x00, 0x0c,
    ]);
    packet
}

fn info_request() -> Vec<u8> {
    let mut params = Vec::new();
    for (key, value) in [("DBTEMP", "/tmp"), ("SUBQCACHESZ", "10")] {
        let mut key_b = key.as_bytes().to_vec();
        key_b = pad_odd(key_b);
        let mut val_b = value.as_bytes().to_vec();
        val_b = pad_odd(val_b);
        params.extend((key.len() as u16).to_be_bytes());
        params.extend(key_b);
        params.extend((value.len() as u16).to_be_bytes());
        params.extend(val_b);
    }
    let mut packet = SQ_INFO.to_be_bytes().to_vec();
    packet.extend(0x0006u16.to_be_bytes());
    packet.extend(((params.len() + 6) as u16).to_be_bytes());
    packet.extend(0x000cu16.to_be_bytes());
    packet.extend(0x0004u16.to_be_bytes());
    packet.extend(params);
    packet.extend(0u16.to_be_bytes());
    packet.extend(0u16.to_be_bytes());
    packet.extend(SQ_EOT.to_be_bytes());
    packet
}

fn dbopen_request(database: &str) -> Result<Vec<u8>, Error> {
    if database.is_empty() || database.len() > 64 || database.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    let mut name = pad_odd(database.as_bytes().to_vec());
    let mut packet = SQ_DBOPEN.to_be_bytes().to_vec();
    packet.extend((database.len() as u16).to_be_bytes());
    packet.append(&mut name);
    packet.extend(0u16.to_be_bytes());
    packet.extend(SQ_EOT.to_be_bytes());
    Ok(packet)
}

fn prepare_request(query: &str) -> Result<Vec<u8>, Error> {
    if query.len() > 2048
        || !query
            .to_ascii_uppercase()
            .trim_start()
            .starts_with("SELECT")
    {
        return Err(Error::InvalidResponse);
    }
    let body = pad_even_str(query);
    let mut packet = SQ_PREPARE.to_be_bytes().to_vec();
    packet.extend((body.len() as u32).to_be_bytes());
    packet.extend(body);
    packet.push(0);
    packet.extend(0x0016u16.to_be_bytes());
    packet.extend(0x0031u16.to_be_bytes());
    packet.extend(SQ_EOT.to_be_bytes());
    Ok(packet)
}

fn id_begin(stmt: u16, seq: u16) -> Vec<u8> {
    let id = format!("_ifxc{seq:013}");
    let mut packet = SQ_ID.to_be_bytes().to_vec();
    packet.extend(stmt.to_be_bytes());
    packet.extend(0x0003u16.to_be_bytes());
    packet.extend((id.len() as u16).to_be_bytes());
    packet.extend(id.as_bytes());
    packet.extend(0x0006u16.to_be_bytes());
    packet.extend(0x0004u16.to_be_bytes());
    packet.extend(stmt.to_be_bytes());
    packet.extend(0x0009u16.to_be_bytes());
    packet.extend(0x1000u16.to_be_bytes());
    packet.extend(0x0000u16.to_be_bytes());
    packet.extend(SQ_EOT.to_be_bytes());
    packet
}

fn id_end(stmt: u16) -> Vec<u8> {
    let mut packet = SQ_ID.to_be_bytes().to_vec();
    packet.extend(stmt.to_be_bytes());
    packet.extend(0x000au16.to_be_bytes());
    packet.extend(SQ_EOT.to_be_bytes());
    packet
}

fn read_u16(session: &mut Session<'_>) -> Result<u16, Error> {
    let bytes = session.exact(2)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn drain_type(session: &mut Session<'_>, typ: u16) -> Result<(), Error> {
    match typ {
        SQ_PROTOCOLS => {
            let len = read_u16(session)? as usize;
            let _ = session.exact(len + 2 + len % 2)?;
            Ok(())
        }
        SQ_EOT => Ok(()),
        SQ_INFO | SQ_DBOPEN | SQ_DONE => {
            // Best-effort bounded drain of trailing negotiation/status.
            let _ = session.chunk(256)?;
            Ok(())
        }
        SQ_ERR => {
            let hdr = session.exact(8)?;
            let len = u16::from_be_bytes([hdr[6], hdr[7]]) as usize;
            if len > 0 {
                let _ = session.exact(len)?;
            }
            let _ = session.exact(2)?;
            Err(Error::InvalidResponse)
        }
        _ => Err(Error::InvalidResponse),
    }
}

fn read_describe(session: &mut Session<'_>) -> Result<(u16, Vec<Column>), Error> {
    let header = session.exact(14)?;
    let stmt = u16::from_be_bytes([header[1], header[2]]);
    let cols = u16::from_be_bytes([header[9], header[10]]) as usize;
    let coldesc_len = u16::from_be_bytes([header[11], header[12]]) as usize;
    if cols == 0 || cols > 32 || coldesc_len > 2048 {
        return Err(Error::ByteLimit);
    }
    let _ = session.exact(6)?;
    let mut columns = Vec::with_capacity(cols);
    for index in 0..cols {
        let type_bytes = session.exact(2)?;
        let kind = type_bytes[1];
        let meta = session.exact(20)?;
        let length = u16::from_be_bytes([meta[18], meta[19]]) as usize;
        if length > MAX_CELL {
            return Err(Error::ByteLimit);
        }
        if !matches!(kind, TYPE_CHAR | TYPE_VARCHAR | TYPE_INT) {
            return Err(Error::InvalidResponse);
        }
        columns.push(Column {
            name: String::new(),
            kind,
            length,
        });
        if index + 1 < cols {
            let _ = session.exact(6)?;
        }
    }
    let names = session.exact(coldesc_len + coldesc_len % 2)?;
    let mut at = 0;
    for column in &mut columns {
        let end = names[at..]
            .iter()
            .position(|b| *b == 0)
            .ok_or(Error::InvalidResponse)?;
        let name = std::str::from_utf8(&names[at..at + end]).map_err(|_| Error::InvalidResponse)?;
        if name.is_empty() || name.len() > 64 || name.chars().any(char::is_control) {
            return Err(Error::InvalidResponse);
        }
        column.name = name.to_owned();
        at += end + 1;
    }
    let next = read_u16(session)?;
    if next == SQ_DONE {
        let _ = session.exact(26)?;
    } else {
        let _ = session.exact(10)?;
    }
    Ok((stmt, columns))
}

fn decode_cell(kind: u8, length: usize, data: &[u8], at: &mut usize) -> Result<String, Error> {
    match kind {
        TYPE_INT => {
            let raw = data.get(*at..*at + 4).ok_or(Error::InvalidResponse)?;
            *at += 4;
            Ok(i32::from_be_bytes(raw.try_into().unwrap()).to_string())
        }
        TYPE_CHAR => {
            let raw = data.get(*at..*at + length).ok_or(Error::InvalidResponse)?;
            *at += length;
            let text = std::str::from_utf8(raw)
                .map_err(|_| Error::InvalidResponse)?
                .trim_end_matches('\0')
                .trim()
                .to_owned();
            if text.len() > MAX_CELL || text.chars().any(char::is_control) {
                return Err(Error::InvalidResponse);
            }
            Ok(text)
        }
        TYPE_VARCHAR => {
            let size = *data.get(*at).ok_or(Error::InvalidResponse)? as usize;
            *at += 1;
            let raw = data.get(*at..*at + size).ok_or(Error::InvalidResponse)?;
            *at += size;
            let text = std::str::from_utf8(raw)
                .map_err(|_| Error::InvalidResponse)?
                .trim_end_matches('\0')
                .to_owned();
            if text.len() > MAX_CELL || text.chars().any(char::is_control) {
                return Err(Error::InvalidResponse);
            }
            Ok(text)
        }
        _ => Err(Error::InvalidResponse),
    }
}

fn read_tuples(session: &mut Session<'_>, columns: &[Column]) -> Result<Vec<Vec<String>>, Error> {
    let mut rows = Vec::new();
    loop {
        let hdr = session.exact(6)?;
        let total = u32::from_be_bytes([hdr[2], hdr[3], hdr[4], hdr[5]]) as usize;
        if total == 0 || total > 4096 {
            return Err(Error::ByteLimit);
        }
        let data = session.exact(total + total % 2)?;
        let mut at = 0;
        let mut row = Vec::with_capacity(columns.len());
        for column in columns {
            row.push(decode_cell(column.kind, column.length, &data, &mut at)?);
        }
        rows.push(row);
        if rows.len() > MAX_ROWS {
            return Err(Error::ByteLimit);
        }
        let flags = read_u16(session)?;
        if flags == SQ_DONE {
            let _ = session.exact(26)?;
            break;
        }
        if flags == SQ_EOT {
            return Err(Error::InvalidResponse);
        }
        if flags != SQ_TUPLE {
            return Err(Error::InvalidResponse);
        }
    }
    Ok(rows)
}

pub fn validate_select(query: &str) -> Result<(), String> {
    let trimmed = query.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err("Informix query requires a non-empty SELECT of at most 512 bytes".into());
    }
    let upper = trimmed.to_ascii_uppercase();
    if !upper.starts_with("SELECT")
        || upper.contains(';')
        || upper.contains("--")
        || upper.contains("/*")
        || [
            " INSERT", " UPDATE", " DELETE", " DROP", " ALTER", " CREATE", " GRANT", " EXEC",
        ]
        .iter()
        .any(|forbidden| upper.contains(forbidden))
    {
        return Err(
            "Informix query must be a single SELECT without writers or multi-statements".into(),
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn run_select(
    endpoint: Endpoint<'_>,
    username: &str,
    password: &str,
    instance: &str,
    database: &str,
    query: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<QueryResult, Error> {
    validate_select(query).map_err(|_| Error::InvalidResponse)?;
    let deadline = crate::native_wire::deadline(timeout);
    let mut session = Session::connect(endpoint, deadline, active)?;
    session.send(&connect_request(username, password, instance)?)?;
    let connect_len = read_u16(&mut session)? as usize;
    if !(4..=8192).contains(&connect_len) {
        return Err(Error::ByteLimit);
    }
    let mut connect = (connect_len as u16).to_be_bytes().to_vec();
    connect.extend(session.exact(connect_len - 2)?);
    let (svc, os, _applid) = parse_connect_response(&connect)?;
    if svc != 0 || os != 0 {
        return Err(Error::InvalidResponse);
    }
    session.send(&protocols_request())?;
    let typ = read_u16(&mut session)?;
    drain_type(&mut session, typ)?;
    session.send(&info_request())?;
    let typ = read_u16(&mut session)?;
    drain_type(&mut session, typ)?;
    session.send(&dbopen_request(database)?)?;
    let typ = read_u16(&mut session)?;
    drain_type(&mut session, typ)?;
    session.send(&prepare_request(query)?)?;
    let typ = read_u16(&mut session)?;
    if typ == SQ_ERR {
        drain_type(&mut session, typ)?;
        return Err(Error::InvalidResponse);
    }
    if typ != SQ_DESCRIBE {
        return Err(Error::InvalidResponse);
    }
    let (stmt, columns) = read_describe(&mut session)?;
    session.send(&id_begin(stmt, 1))?;
    let typ = read_u16(&mut session)?;
    let rows = if typ == SQ_TUPLE {
        read_tuples(&mut session, &columns)?
    } else if typ == SQ_DONE {
        let _ = session.exact(26)?;
        Vec::new()
    } else if typ == SQ_ERR {
        drain_type(&mut session, typ)?;
        return Err(Error::InvalidResponse);
    } else {
        return Err(Error::InvalidResponse);
    };
    let _ = session.send(&id_end(stmt));
    let _ = session.send(&SQ_EXIT.to_be_bytes());
    Ok(QueryResult { columns, rows })
}

pub fn unassessed(id: &str, title: &str, reason: &str) -> ResultRow {
    ResultRow {
        id: id.into(),
        title: title.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!("{title} was not assessed: {reason}. Credentials were not retained"),
        recommendation:
            "Restrict Informix SQLI reachability and independently validate account privileges"
                .into(),
        ..Default::default()
    }
}

pub fn observed(
    id: &str,
    title: &str,
    evidence: &str,
    details: BTreeMap<String, Vec<String>>,
) -> ResultRow {
    ResultRow {
        id: id.into(),
        title: title.into(),
        status: "observed".into(),
        severity: "info".into(),
        details,
        evidence: evidence.into(),
        recommendation:
            "Restrict Informix SQLI reachability and independently validate account privileges"
                .into(),
    }
}

#[allow(dead_code)]
pub fn deadline_left(deadline: Instant) -> bool {
    Instant::now() < deadline
}

#[cfg(test)]
#[path = "native_informix_session_tests.rs"]
mod tests;
