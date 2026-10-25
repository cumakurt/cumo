// SPDX-License-Identifier: AGPL-3.0-only
//! Passive bounded OpenLookup NSON hello metadata; never keys, values or peer requests.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};
const LIMIT: usize = 16384;
#[derive(Debug)]
enum Value<'a> {
    String(&'a str),
    Bytes(&'a [u8]),
    Other,
    Integer(i64),
    Float(&'a str),
    Array,
    Dictionary(BTreeMap<&'a str, Value<'a>>),
}
impl<'a> Value<'a> {
    fn text(&self) -> Option<&'a str> {
        match self {
            Self::String(text) => Some(text),
            Self::Bytes(bytes) => std::str::from_utf8(bytes).ok(),
            _ => None,
        }
    }
}
fn selected_text<'a>(entry: &Value<'a>, limit: usize) -> Result<&'a str, Error> {
    let text = entry.text().ok_or(Error::InvalidResponse)?;
    if text.len() > limit || text.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    Ok(text)
}
fn netstring<'a>(bytes: &mut &'a [u8]) -> Result<&'a [u8], Error> {
    let end = bytes
        .iter()
        .position(|byte| *byte == b':')
        .filter(|end| *end > 0 && *end <= 5)
        .ok_or(Error::InvalidResponse)?;
    let digits = &bytes[..end];
    if !digits.iter().all(u8::is_ascii_digit) || (digits.len() > 1 && digits[0] == b'0') {
        return Err(Error::InvalidResponse);
    }
    let length = std::str::from_utf8(digits)
        .unwrap()
        .parse::<usize>()
        .map_err(|_| Error::InvalidResponse)?;
    if length > LIMIT {
        return Err(Error::ByteLimit);
    }
    let body = bytes
        .get(end + 1..end + 1 + length)
        .ok_or(Error::InvalidResponse)?;
    if bytes.get(end + 1 + length) != Some(&b',') {
        return Err(Error::InvalidResponse);
    }
    *bytes = &bytes[end + 2 + length..];
    Ok(body)
}
fn value<'a>(bytes: &'a [u8], depth: usize, budget: &mut usize) -> Result<Value<'a>, Error> {
    if depth > 4 || *budget == 0 {
        return Err(Error::ByteLimit);
    }
    *budget -= 1;
    let (&kind, mut tail) = bytes.split_first().ok_or(Error::InvalidResponse)?;
    match kind {
        b's' => Ok(Value::Bytes(tail)),
        b't' => Ok(Value::String(
            std::str::from_utf8(tail).map_err(|_| Error::InvalidResponse)?,
        )),
        b'b' if matches!(tail, b"0" | b"1") => Ok(Value::Other),
        b'z' if tail.is_empty() => Ok(Value::Other),
        b'i' => {
            let text = std::str::from_utf8(tail).map_err(|_| Error::InvalidResponse)?;
            let digits = text.strip_prefix('-').unwrap_or(text);
            if digits.is_empty()
                || !digits.bytes().all(|byte| byte.is_ascii_digit())
                || (digits.len() > 1 && digits.starts_with('0'))
            {
                return Err(Error::InvalidResponse);
            }
            Ok(Value::Integer(
                text.parse().map_err(|_| Error::InvalidResponse)?,
            ))
        }
        b'f' => {
            let text = std::str::from_utf8(tail).map_err(|_| Error::InvalidResponse)?;
            if text.is_empty()
                || text.len() > 32
                || !text.bytes().all(|byte| {
                    byte.is_ascii_digit() || matches!(byte, b'-' | b'+' | b'.' | b'e' | b'E')
                })
                || !text.parse::<f64>().is_ok_and(f64::is_finite)
            {
                return Err(Error::InvalidResponse);
            }
            Ok(Value::Float(text))
        }
        b'a' => {
            let mut count = 0;
            while !tail.is_empty() {
                count += 1;
                if count > 64 {
                    return Err(Error::ByteLimit);
                }
                value(netstring(&mut tail)?, depth + 1, budget)?;
            }
            Ok(Value::Array)
        }
        b'd' => {
            let mut pairs = BTreeMap::new();
            while !tail.is_empty() {
                if pairs.len() >= 64 {
                    return Err(Error::ByteLimit);
                }
                let key_value = value(netstring(&mut tail)?, depth + 1, budget)?;
                let key = key_value.text().ok_or(Error::InvalidResponse)?;
                if key.is_empty()
                    || key.len() > 64
                    || !key
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
                {
                    return Err(Error::InvalidResponse);
                }
                let entry = value(netstring(&mut tail)?, depth + 1, budget)?;
                if pairs.insert(key, entry).is_some() {
                    return Err(Error::InvalidResponse);
                }
            }
            Ok(Value::Dictionary(pairs))
        }
        _ => Err(Error::InvalidResponse),
    }
}
fn decode(body: &[u8]) -> Result<BTreeMap<String, Vec<String>>, Error> {
    if body.len() > LIMIT {
        return Err(Error::ByteLimit);
    }
    let Value::Dictionary(root) = value(body, 0, &mut 256)? else {
        return Err(Error::InvalidResponse);
    };
    if root.get("method").and_then(Value::text) != Some("hello") {
        return Err(Error::InvalidResponse);
    }
    let Some(Value::Dictionary(options)) = root.get("options") else {
        return Err(Error::InvalidResponse);
    };
    let mut details = BTreeMap::new();
    let version = selected_text(options.get("version").ok_or(Error::InvalidResponse)?, 64)?;
    if version.is_empty() {
        return Err(Error::InvalidResponse);
    }
    details.insert("Advertised version".into(), vec![version.into()]);
    for (key, label) in [
        ("sync_port", "Advertised synchronization port"),
        ("http_port", "Advertised HTTP port"),
    ] {
        let Some(Value::Integer(port)) = options.get(key) else {
            return Err(Error::InvalidResponse);
        };
        if !(1..=65535).contains(port) {
            return Err(Error::InvalidResponse);
        }
        details.insert(label.into(), vec![port.to_string()]);
    }
    if let Some(entry) = options.get("name") {
        let name = selected_text(entry, 256)?;
        details.insert("Advertised name".into(), vec![name.into()]);
    }
    if let Some(entry) = options.get("timestamp") {
        let Value::Float(timestamp) = entry else {
            return Err(Error::InvalidResponse);
        };
        details.insert(
            "Advertised timestamp (Unix seconds)".into(),
            vec![(*timestamp).into()],
        );
    }
    let unknown = options
        .keys()
        .filter(|key| {
            !matches!(
                **key,
                "version" | "sync_port" | "http_port" | "name" | "timestamp" | "your_address"
            )
        })
        .count();
    details.insert("Unknown option count".into(), vec![unknown.to_string()]);
    Ok(details)
}
pub(crate) fn recognizes(bytes: &[u8]) -> bool {
    let mut tail = bytes;
    netstring(&mut tail).is_ok_and(|body| tail.is_empty() && decode(body).is_ok())
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let mut prefix = Vec::new();
    loop {
        let byte = session.exact(1)?[0];
        if byte == b':' {
            break;
        }
        if !byte.is_ascii_digit() || prefix.len() >= 5 {
            return Err(Error::InvalidResponse);
        }
        prefix.push(byte);
    }
    if prefix.is_empty() || (prefix.len() > 1 && prefix[0] == b'0') {
        return Err(Error::InvalidResponse);
    }
    let length = std::str::from_utf8(&prefix)
        .unwrap()
        .parse::<usize>()
        .map_err(|_| Error::InvalidResponse)?;
    if length > LIMIT {
        return Err(Error::ByteLimit);
    }
    let body = session.exact(length)?;
    if session.exact(1)? != [b','] {
        return Err(Error::InvalidResponse);
    }
    let details = decode(&body)?;
    Ok(ResultRow{id:"native-openlookup-info".into(),title:"OpenLookup passive hello advertisements".into(),status:"observed".into(),severity:"info".into(),details,evidence:"A passive hello on one pinned cancellable connection; no application bytes are sent. Complete canonical decimal netstring length, body and comma terminator, bounded NSON type/depth/item framing, unique dictionary keys and hello method are required. Selected version and two typed port advertisements confirm supported greeting shape; returned ports are never contacted. Name, timestamp and version remain unverified advertisements, not host/OS/software identity, clock accuracy or vulnerability proof. Returned client address and unknown option contents are discarded. No key/value query, synchronization, lookup, HTTP, peer connection, credential or write operation is performed. Unsupported NSON types and incomplete/oversized frames remain unassessed".into(),recommendation:"Review intended service metadata disclosure and independently verify advertised inventory and reachability policy".into()})
}
#[cfg(test)]
#[path = "native_openlookup_tests.rs"]
mod tests;
