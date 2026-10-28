// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit single-account Metasploit RPC version inventory; no console or module execution.
use crate::{
    auth::AuditConfig,
    native_http::HeaderMetadata,
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

const ID: &str = "native-metasploit-info";
const TITLE: &str = "Metasploit RPC version advertisements";
const BODY_LIMIT: usize = 65536;
const MAP_BYTE_LIMIT: usize = 8192;
const FORBIDDEN: [&str; 4] = [
    "console.create",
    "console.write",
    "console.read",
    "console.destroy",
];

pub fn selected(port: u16, service: &str) -> bool {
    port == 55553
        || matches!(
            service.trim().to_ascii_lowercase().as_str(),
            "metasploit" | "metasploit-msgrpc" | "msgrpc"
        )
}

pub fn validate_audit(audit: &AuditConfig) -> Result<(), String> {
    if !audit.enabled
        || audit.factory_defaults
        || audit.dictionary_source != "custom"
        || audit.max_attempts == 0
        || audit.usernames.len() != 1
        || audit.passwords.len() != 1
    {
        return Err(
            "Metasploit RPC inventory requires an enabled custom audit with factory defaults disabled and exactly one explicit username/password pair".into(),
        );
    }
    if audit.usernames[0].is_empty()
        || [&audit.usernames[0], &audit.passwords[0]]
            .iter()
            .any(|value| value.len() > 256 || value.chars().any(char::is_control))
    {
        return Err(
            "Metasploit inventory credentials must have a nonempty username, at most 256 bytes per field and no control characters".into(),
        );
    }
    Ok(())
}

fn credentials(audit: &AuditConfig) -> Option<(&str, &str)> {
    validate_audit(audit).ok()?;
    Some((&audit.usernames[0], &audit.passwords[0]))
}

fn forbid_console(bytes: &[u8]) -> Result<(), Error> {
    for method in FORBIDDEN {
        if bytes
            .windows(method.len())
            .any(|window| window == method.as_bytes())
        {
            return Err(Error::InvalidResponse);
        }
    }
    Ok(())
}

fn str_prefix(value: &str) -> Result<Vec<u8>, Error> {
    if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    let mut out = Vec::new();
    if value.len() <= 31 {
        out.push(0xa0 + value.len() as u8);
    } else if value.len() <= 255 {
        out.push(0xd9);
        out.push(value.len() as u8);
    } else {
        out.push(0xda);
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(value.as_bytes());
    Ok(out)
}

fn bytes_prefix(value: &[u8]) -> Result<Vec<u8>, Error> {
    if value.is_empty() || value.len() > 256 {
        return Err(Error::InvalidResponse);
    }
    let mut out = Vec::new();
    if value.len() <= 31 {
        out.push(0xa0 + value.len() as u8);
    } else if value.len() <= 255 {
        out.push(0xd9);
        out.push(value.len() as u8);
    } else {
        out.push(0xda);
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(value);
    Ok(out)
}

fn encode_auth(username: &str, password: &str) -> Result<Vec<u8>, Error> {
    forbid_console(username.as_bytes())?;
    forbid_console(password.as_bytes())?;
    let mut out = vec![0x93];
    out.extend(str_prefix("auth.login")?);
    out.extend(str_prefix(username)?);
    out.extend(str_prefix(password)?);
    forbid_console(&out)?;
    Ok(out)
}

fn encode_method_call(method: &str, token: &[u8]) -> Result<Vec<u8>, Error> {
    forbid_console(method.as_bytes())?;
    let mut out = vec![0x92];
    out.extend(str_prefix(method)?);
    out.extend(bytes_prefix(token)?);
    forbid_console(&out)?;
    Ok(out)
}

fn read_body(session: &mut Session<'_>, metadata: &HeaderMetadata) -> Result<Vec<u8>, Error> {
    if matches!(metadata.status, 204 | 304) {
        return Ok(Vec::new());
    }
    if metadata.ambiguous.contains("content-length")
        || metadata.ambiguous.contains("transfer-encoding")
    {
        return Err(Error::InvalidResponse);
    }
    if let Some(encoding) = metadata.headers.get("transfer-encoding") {
        if !encoding.eq_ignore_ascii_case("chunked") {
            return Err(Error::InvalidResponse);
        }
        return session.until_eof(BODY_LIMIT);
    }
    if let Some(length) = metadata.headers.get("content-length") {
        if length.is_empty() || !length.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(Error::InvalidResponse);
        }
        let length = length
            .parse::<usize>()
            .map_err(|_| Error::InvalidResponse)?;
        if length > BODY_LIMIT {
            return Err(Error::ByteLimit);
        }
        return if length == 0 {
            Ok(Vec::new())
        } else {
            session.exact(length)
        };
    }
    match session.until_eof(BODY_LIMIT) {
        Ok(body) => Ok(body),
        Err(Error::InvalidResponse) => Ok(Vec::new()),
        Err(error) => Err(error),
    }
}

fn post_api(
    session: &mut Session<'_>,
    host: &str,
    port: u16,
    body: &[u8],
) -> Result<Vec<u8>, Error> {
    if body.len() > 8192 {
        return Err(Error::ByteLimit);
    }
    forbid_console(body)?;
    if host.contains(['\r', '\n', ' ']) {
        return Err(Error::InvalidResponse);
    }
    let wire = format!(
        "POST /api/ HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: Cumo/0.1\r\nContent-Type: binary/message-pack\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    session.send(wire.as_bytes())?;
    session.send(body)?;
    let head = crate::native_http::read_stream_head(session)?;
    let metadata = crate::native_http::response_head(&head).ok_or(Error::InvalidResponse)?;
    if metadata.status != 200 {
        return Err(Error::InvalidResponse);
    }
    let body = read_body(session, &metadata)?;
    if body.len() > MAP_BYTE_LIMIT {
        return Err(Error::ByteLimit);
    }
    Ok(body)
}

fn read_str(data: &[u8], pos: &mut usize) -> Result<String, Error> {
    if *pos >= data.len() {
        return Err(Error::InvalidResponse);
    }
    let tag = data[*pos];
    *pos += 1;
    let length = match tag {
        0xa0..=0xbf => usize::from(tag - 0xa0),
        0xd9 => {
            let len = *data.get(*pos).ok_or(Error::InvalidResponse)?;
            *pos += 1;
            usize::from(len)
        }
        0xda => {
            let slice = data.get(*pos..*pos + 2).ok_or(Error::InvalidResponse)?;
            *pos += 2;
            usize::from(u16::from_be_bytes([slice[0], slice[1]]))
        }
        0xdb => {
            let slice = data.get(*pos..*pos + 4).ok_or(Error::InvalidResponse)?;
            *pos += 4;
            let len = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]);
            if len as usize > MAX_STR {
                return Err(Error::ByteLimit);
            }
            len as usize
        }
        _ => return Err(Error::InvalidResponse),
    };
    if length > MAX_STR {
        return Err(Error::ByteLimit);
    }
    let slice = data
        .get(*pos..*pos + length)
        .ok_or(Error::InvalidResponse)?;
    *pos += length;
    String::from_utf8(slice.to_vec()).map_err(|_| Error::InvalidResponse)
}

const MAX_STR: usize = 512;

fn skip_value(data: &[u8], pos: &mut usize, depth: usize, nodes: &mut usize) -> Result<(), Error> {
    if depth > 8 || *nodes > 256 {
        return Err(Error::ByteLimit);
    }
    *nodes += 1;
    if *pos >= data.len() {
        return Err(Error::InvalidResponse);
    }
    let tag = data[*pos];
    *pos += 1;
    match tag {
        0x00..=0x7f | 0xe0..=0xff | 0xc0 | 0xc2 | 0xc3 => {}
        0xcc | 0xd0 => {
            *pos += 1;
        }
        0xcd => {
            *pos += 2;
        }
        0xce => {
            *pos += 4;
        }
        0xcf | 0xd3 => {
            *pos += 8;
        }
        0xd2 | 0xca => {
            *pos += 4;
        }
        0xcb => {
            *pos += 8;
        }
        0xa0..=0xbf => {
            *pos += usize::from(tag - 0xa0);
        }
        0xd9 => {
            let len = usize::from(*data.get(*pos).ok_or(Error::InvalidResponse)?);
            *pos += 1 + len;
        }
        0xda => {
            let len = usize::from(u16::from_be_bytes(
                data.get(*pos..*pos + 2)
                    .ok_or(Error::InvalidResponse)?
                    .try_into()
                    .unwrap(),
            ));
            *pos += 2 + len;
        }
        0xdb => {
            let slice = data.get(*pos..*pos + 4).ok_or(Error::InvalidResponse)?;
            let len = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]) as usize;
            if len > MAP_BYTE_LIMIT {
                return Err(Error::ByteLimit);
            }
            *pos += 4 + len;
        }
        0x90..=0x9f => {
            for _ in 0..usize::from(tag - 0x90) {
                skip_value(data, pos, depth + 1, nodes)?;
            }
        }
        0xdc => {
            let count = usize::from(u16::from_be_bytes(
                data.get(*pos..*pos + 2)
                    .ok_or(Error::InvalidResponse)?
                    .try_into()
                    .unwrap(),
            ));
            if count > 128 {
                return Err(Error::ByteLimit);
            }
            *pos += 2;
            for _ in 0..count {
                skip_value(data, pos, depth + 1, nodes)?;
            }
        }
        0x80..=0x8f => {
            for _ in 0..usize::from(tag - 0x80) {
                skip_value(data, pos, depth + 1, nodes)?;
                skip_value(data, pos, depth + 1, nodes)?;
            }
        }
        0xde => {
            let count = usize::from(u16::from_be_bytes(
                data.get(*pos..*pos + 2)
                    .ok_or(Error::InvalidResponse)?
                    .try_into()
                    .unwrap(),
            ));
            if count > 64 {
                return Err(Error::ByteLimit);
            }
            *pos += 2;
            for _ in 0..count {
                skip_value(data, pos, depth + 1, nodes)?;
                skip_value(data, pos, depth + 1, nodes)?;
            }
        }
        _ => return Err(Error::InvalidResponse),
    }
    if *pos > data.len() {
        return Err(Error::InvalidResponse);
    }
    Ok(())
}

fn map_strings(data: &[u8]) -> Result<BTreeMap<String, String>, Error> {
    if data.is_empty() || data.len() > MAP_BYTE_LIMIT {
        return Err(Error::InvalidResponse);
    }
    let tag = *data.first().ok_or(Error::InvalidResponse)?;
    let (mut pos, count) = match tag {
        0x80..=0x8f => (1, usize::from(tag - 0x80)),
        0xde => (
            3,
            usize::from(u16::from_be_bytes(
                data.get(1..3)
                    .ok_or(Error::InvalidResponse)?
                    .try_into()
                    .unwrap(),
            )),
        ),
        _ => return Err(Error::InvalidResponse),
    };
    if count > 64 {
        return Err(Error::ByteLimit);
    }
    let mut out = BTreeMap::new();
    let mut nodes = 0usize;
    for _ in 0..count {
        let key = read_str(data, &mut pos)?;
        if key.len() > 64 || key.chars().any(char::is_control) {
            return Err(Error::InvalidResponse);
        }
        let value_tag = *data.get(pos).ok_or(Error::InvalidResponse)?;
        if matches!(value_tag, 0xa0..=0xbf | 0xd9 | 0xda | 0xdb) {
            let value = read_str(data, &mut pos)?;
            if value.len() <= MAX_STR && !value.chars().any(char::is_control) {
                out.insert(key, value);
            }
        } else {
            skip_value(data, &mut pos, 1, &mut nodes)?;
        }
    }
    if pos != data.len() {
        return Err(Error::InvalidResponse);
    }
    Ok(out)
}

fn sanitize(value: &str, secrets: (&str, &str)) -> Result<String, Error> {
    if value.is_empty() || value.len() > MAX_STR {
        return Err(Error::InvalidResponse);
    }
    let mut cleaned = value.to_owned();
    for secret in [secrets.0, secrets.1] {
        if !secret.is_empty() {
            cleaned = cleaned.replace(secret, "[redacted]");
        }
    }
    if cleaned.len() > MAX_STR {
        return Err(Error::ByteLimit);
    }
    Ok(cleaned)
}

fn inventory(
    endpoint: Endpoint<'_>,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
    host: &str,
    port: u16,
    secrets: (&str, &str),
    row: &mut ResultRow,
) -> Result<(), Error> {
    let login_body = {
        let mut session = Session::connect(endpoint, deadline, active)?;
        let body = post_api(
            &mut session,
            host,
            port,
            &encode_auth(secrets.0, secrets.1)?,
        )?;
        let _ = session.expect_quiet(Duration::from_millis(10));
        body
    };
    let login = map_strings(&login_body)?;
    if login.get("result").map(String::as_str) != Some("success") {
        row.details.insert(
            "Authentication outcome".into(),
            vec!["RPC login did not return success".into()],
        );
        return Ok(());
    }
    let token = login
        .get("token")
        .filter(|token| !token.is_empty() && token.len() <= 64)
        .ok_or(Error::InvalidResponse)?;
    let version_body = {
        let mut session = Session::connect(endpoint, deadline, active)?;
        let body = post_api(
            &mut session,
            host,
            port,
            &encode_method_call("core.version", token.as_bytes())?,
        )?;
        let _ = session.expect_quiet(Duration::from_millis(10));
        body
    };
    let version = map_strings(&version_body)?;
    let mut observed = false;
    for (field, label) in [
        ("version", "Metasploit framework version advertisement"),
        ("ruby", "Ruby interpreter version advertisement"),
        ("api", "RPC API version advertisement"),
    ] {
        if let Some(value) = version.get(field) {
            row.details
                .insert(label.into(), vec![sanitize(value, secrets)?]);
            observed = true;
        }
    }
    if observed {
        row.status = "observed".into();
    }
    if let Ok(logout) = encode_method_call("auth.logout", token.as_bytes())
        && let Ok(mut session) = Session::connect(endpoint, deadline, active)
    {
        let _ = post_api(&mut session, host, port, &logout);
    }
    Ok(())
}

pub fn run(
    endpoint: Endpoint<'_>,
    audit: &AuditConfig,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let mut row = crate::native_wire::failed(ID, TITLE, Error::InvalidResponse);
    row.evidence = "One explicit account performs bounded MessagePack auth.login and core.version POSTs to /api/ on the selected pinned TCP endpoint with binary/message-pack framing. No console.create/write/read/destroy, custom command, module execution or credential persistence occurs; authentication tokens and passwords are held only in memory for the same session. Version, Ruby and API strings are unverified advertisements with display bounds and secret redaction. RPC reachability, account scope, patch level and vulnerability are not established".into();
    row.recommendation = "Restrict Metasploit RPC exposure and verify framework maintenance through authorized administration channels".into();
    row.details.insert(
        "Coverage".into(),
        vec!["One auth.login and one core.version request; optional auth.logout".into()],
    );
    if !endpoint.is_unicast() {
        row.details.insert(
            "Assessment".into(),
            vec!["A selected unicast TCP endpoint is required".into()],
        );
        return vec![row];
    }
    let Some(secrets) = credentials(audit) else {
        row.details.insert(
            "Assessment".into(),
            vec!["One explicitly configured custom Metasploit RPC account is required".into()],
        );
        return vec![row];
    };
    let host = crate::targets::authority(endpoint.host);
    let deadline = Instant::now() + timeout.min(Duration::from_secs(15));
    let result = inventory(
        endpoint,
        deadline,
        active,
        &host,
        endpoint.address.port(),
        secrets,
        &mut row,
    );
    if let Err(error) = result {
        row.status = "not_assessed".into();
        row.details
            .insert("Assessment".into(), vec![error.reason().into()]);
    }
    vec![row]
}

#[cfg(test)]
#[path = "native_metasploit_info_tests.rs"]
mod tests;
