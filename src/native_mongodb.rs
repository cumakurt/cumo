// SPDX-License-Identifier: AGPL-3.0-only
//! Native MongoDB metadata commands; no authentication, documents, writes or code execution.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    time::Duration,
};
#[cfg(test)]
#[path = "native_mongodb_tests.rs"]
mod tests;
fn crc32c(parts: &[&[u8]]) -> u32 {
    let mut crc = !0_u32;
    for byte in parts.iter().flat_map(|part| part.iter()) {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82f63b78 & (0_u32.wrapping_sub(crc & 1)));
        }
    }
    !crc
}
fn reply(header: &[u8], bytes: &[u8], transaction: u32) -> Result<Value, Error> {
    if header.len() != 16
        || bytes.len() < 10
        || header[8..12] != transaction.to_le_bytes()
        || header[12..16] != 2013_i32.to_le_bytes()
        || i32::from_le_bytes(header[..4].try_into().map_err(|_| Error::InvalidResponse)?)
            != (16 + bytes.len()) as i32
    {
        return Err(Error::InvalidResponse);
    }
    let flags = u32::from_le_bytes(bytes[..4].try_into().map_err(|_| Error::InvalidResponse)?);
    if flags & !1 != 0 || bytes[4] != 0 {
        return Err(Error::InvalidResponse);
    }
    let end = if flags & 1 != 0 {
        let end = bytes.len().checked_sub(4).ok_or(Error::InvalidResponse)?;
        let actual = u32::from_le_bytes(
            bytes[end..]
                .try_into()
                .map_err(|_| Error::InvalidResponse)?,
        );
        if actual != crc32c(&[header, &bytes[..end]]) {
            return Err(Error::InvalidResponse);
        }
        end
    } else {
        bytes.len()
    };
    crate::native_bson::decode(bytes.get(5..end).ok_or(Error::InvalidResponse)?)
}
fn command(session: &mut Session<'_>, name: &str, catalog: bool) -> Result<Value, Error> {
    let mut id = [0; 4];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut id))
        .map_err(|_| Error::Connection)?;
    let document = crate::native_bson::command(name, catalog);
    let size = 21 + document.len();
    let mut request = (size as i32).to_le_bytes().to_vec();
    request.extend(id);
    request.extend([0; 4]);
    request.extend(2013_i32.to_le_bytes());
    request.extend([0; 5]);
    request.extend(document);
    session.send(&request)?;
    let header = session.exact(16)?;
    let size = i32::from_le_bytes(header[..4].try_into().map_err(|_| Error::InvalidResponse)?);
    if !(26..=32768).contains(&size) {
        return Err(Error::ByteLimit);
    }
    let bytes = session.exact(size as usize - 16)?;
    reply(&header, &bytes, u32::from_le_bytes(id))
}
fn outcome(value: &Value) -> Result<(bool, String), Error> {
    match value.get("ok").and_then(Value::as_f64) {
        Some(1.0) => Ok((
            true,
            "Command completed; no credentials were supplied".into(),
        )),
        Some(0.0) => {
            let code = value.get("code").and_then(Value::as_i64);
            Ok((
                false,
                match code {
                    Some(13 | 18) => format!(
                        "Authentication or authorization denied (code {})",
                        code.unwrap()
                    ),
                    Some(code) => format!(
                        "Server rejected the command (code {code}); effective security is not established"
                    ),
                    None => {
                        "Server rejected the command; effective security is not established".into()
                    }
                },
            ))
        }
        _ => Err(Error::InvalidResponse),
    }
}
fn bounded(value: &str) -> Result<String, Error> {
    if value.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    if value.len() <= 380 {
        return Ok(value.into());
    }
    let mut end = 380;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    Ok(format!("{} [truncated]", &value[..end]))
}
fn selected(value: &Value, fields: &[&str]) -> Result<Vec<String>, Error> {
    let mut values = Vec::new();
    for path in fields {
        let mut field = Some(value);
        for key in path.split('.') {
            field = field.and_then(|value| value.get(key));
        }
        let Some(field) = field else {
            continue;
        };
        let scalar = |value: &Value| -> Result<Option<String>, Error> {
            match value {
                Value::String(text) => Ok(Some(bounded(text)?)),
                Value::Number(number) => Ok(Some(number.to_string())),
                Value::Bool(boolean) => Ok(Some(boolean.to_string())),
                _ => Ok(None),
            }
        };
        if let Some(text) = scalar(field)? {
            values.push(format!("{path} = {text}"));
        } else if let Some(array) = field.as_array() {
            for (index, value) in array.iter().enumerate() {
                if let Some(text) = scalar(value)? {
                    values.push(format!("{path}[{index}] = {text}"));
                }
            }
        }
        if values.len() > 128 {
            return Err(Error::ByteLimit);
        }
    }
    Ok(values)
}
fn inventory_row(id: &str, title: &str) -> ResultRow {
    ResultRow {id:id.into(),title:title.into(),status:"observed".into(),severity:"info".into(),
        evidence:"Correlated bounded MongoDB OP_MSG metadata replies; only selected metadata was retained. No credentials, document/collection reads, writes, JavaScript or administrative changes were sent. Observations and access denials do not establish a CVE or secure configuration".into(),
        recommendation:"Review metadata exposure, require intended authorization and validate software applicability independently".into(),details:Default::default()}
}
fn catalog(value: &Value) -> Result<BTreeMap<String, Vec<String>>, Error> {
    let (ok, status) = outcome(value)?;
    let mut details = BTreeMap::from([("Catalog outcome".into(), vec![status])]);
    if !ok {
        return Ok(details);
    }
    let databases = value
        .get("databases")
        .and_then(Value::as_array)
        .ok_or(Error::InvalidResponse)?;
    if databases.len() > 128 {
        return Err(Error::ByteLimit);
    }
    let mut names = Vec::new();
    let mut metadata = Vec::new();
    let mut seen = BTreeSet::new();
    for database in databases {
        let name = database
            .get("name")
            .and_then(Value::as_str)
            .ok_or(Error::InvalidResponse)?;
        if name.is_empty()
            || name.len() > 128
            || name.chars().any(char::is_control)
            || !seen.insert(name)
        {
            return Err(Error::InvalidResponse);
        }
        names.push(name.into());
        let mut fields = Vec::new();
        if let Some(size) = database.get("sizeOnDisk") {
            fields.push(format!(
                "sizeOnDisk={}",
                size.as_u64().ok_or(Error::InvalidResponse)?
            ));
        }
        if let Some(empty) = database.get("empty") {
            fields.push(format!(
                "empty={}",
                empty.as_bool().ok_or(Error::InvalidResponse)?
            ));
        }
        if !fields.is_empty() {
            metadata.push(format!("{name}: {}", fields.join(", ")));
        }
    }
    details.insert("Database names".into(), names);
    details.insert("Database metadata".into(), metadata);
    if let Some(total) = value.get("totalSize") {
        details.insert(
            "Total size advertisement".into(),
            vec![total.as_u64().ok_or(Error::InvalidResponse)?.to_string()],
        );
    }
    Ok(details)
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    mut active: impl FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return vec![];
    }
    let mut session =
        match Session::connect(endpoint, crate::native_wire::deadline(timeout), &mut active) {
            Ok(session) => session,
            Err(error) => {
                return [
                    ("native-mongodb-info", "MongoDB build and server metadata"),
                    (
                        "native-mongodb-databases",
                        "MongoDB database catalog metadata",
                    ),
                ]
                .into_iter()
                .map(|(id, title)| crate::native_wire::failed(id, title, error))
                .collect();
            }
        };
    let mut info = inventory_row("native-mongodb-info", "MongoDB build and server metadata");
    let mut observed = false;
    for (name, label, fields) in [
        (
            "buildInfo",
            "Build metadata",
            &[
                "version",
                "gitVersion",
                "bits",
                "debug",
                "modules",
                "allocator",
                "javascriptEngine",
                "buildEnvironment.target_arch",
                "buildEnvironment.target_os",
            ][..],
        ),
        (
            "serverStatus",
            "Server metadata",
            &[
                "host",
                "version",
                "process",
                "uptime",
                "uptimeMillis",
                "storageEngine.name",
                "connections.current",
                "connections.available",
                "connections.totalCreated",
                "mem.resident",
                "mem.virtual",
                "mem.supported",
                "opcounters.insert",
                "opcounters.query",
                "opcounters.update",
                "opcounters.delete",
                "opcounters.getmore",
                "opcounters.command",
            ][..],
        ),
    ] {
        let result = command(&mut session, name, false).and_then(|value| {
            let (ok, status) = outcome(&value)?;
            let values = if ok {
                selected(&value, fields)?
            } else {
                vec![]
            };
            Ok((status, values))
        });
        match result {
            Ok((status, values)) => {
                observed = true;
                info.details.insert(format!("{name} outcome"), vec![status]);
                info.details.insert(label.into(), values);
            }
            Err(error) => {
                info.details
                    .insert(format!("{name} outcome"), vec![error.reason().into()]);
            }
        }
    }
    if !observed {
        info.status = "not_assessed".into();
    }
    let databases =
        match command(&mut session, "listDatabases", true).and_then(|value| catalog(&value)) {
            Ok(details) => {
                let mut row = inventory_row(
                    "native-mongodb-databases",
                    "MongoDB database catalog metadata",
                );
                row.details = details;
                row
            }
            Err(error) => crate::native_wire::failed(
                "native-mongodb-databases",
                "MongoDB database catalog metadata",
                error,
            ),
        };
    vec![info, databases]
}
