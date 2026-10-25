// SPDX-License-Identifier: AGPL-3.0-only
//! Fox hello metadata only; no authentication or automation control commands.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
const REQUEST: &[u8] = b"fox a 1 -1 fox hello\n{\nfox.version=s:1.0\nid=i:1\n};;\n";
fn inventory(session: &mut Session<'_>) -> Result<BTreeMap<String, Vec<String>>, Error> {
    session.send(REQUEST)?;
    if session.line()? != "fox a 0 -1 fox hello" || session.line()?.trim() != "{" {
        return Err(Error::InvalidResponse);
    }
    let allowed = [
        "fox.version",
        "hostname",
        "hostaddress",
        "app.name",
        "app.version",
        "vm.name",
        "vm.version",
        "os.name",
        "timezone",
        "brandid",
    ];
    let mut details = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut bytes = 0;
    for _ in 0..129 {
        let line = session.line()?;
        bytes += line.len() + 1;
        if bytes > 16384 {
            return Err(Error::ByteLimit);
        }
        if line.trim() == "};;" {
            if !details.contains_key("fox.version") {
                return Err(Error::InvalidResponse);
            }
            return Ok(details);
        }
        if line.is_empty() {
            continue;
        }
        let (key, typed) = line.split_once('=').ok_or(Error::InvalidResponse)?;
        let key = key.to_ascii_lowercase();
        if key.is_empty()
            || key.len() > 64
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_'))
            || seen.len() >= 128
            || !seen.insert(key.clone())
        {
            return Err(Error::InvalidResponse);
        }
        let (kind, value) = typed.split_once(':').ok_or(Error::InvalidResponse)?;
        if kind.len() != 1
            || !kind.as_bytes()[0].is_ascii_alphabetic()
            || value.chars().any(char::is_control)
        {
            return Err(Error::InvalidResponse);
        }
        if key == "fatal" {
            return Err(Error::InvalidResponse);
        }
        if allowed.contains(&key.as_str()) {
            if kind != "s" || value.is_empty() || value.len() > 380 {
                return Err(Error::InvalidResponse);
            }
            let value = if key == "timezone" {
                value.split(';').next().ok_or(Error::InvalidResponse)?
            } else {
                value
            };
            details.insert(key, vec![value.into()]);
        }
    }
    Err(Error::ByteLimit)
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let details = inventory(&mut session)?;
    Ok(ResultRow{id:"native-fox-info".into(),title:"Fox hello metadata".into(),status:"observed".into(),severity:"info".into(),details,evidence:"One pinned Fox hello exchange requiring the complete bounded response header, typed unique fields, a version advertisement and closing delimiter. Selected host/application/VM/OS/timezone strings are unverified advertisements; host identifiers, VM UUIDs and unknown fields were discarded. Previously identified TLS is preserved without retrying a failed TLS exchange in plaintext. No authentication, component enumeration, automation control, writes or returned-address connection was attempted".into(),recommendation:"Review intentional management metadata exposure and independently verify software identity, transport and authorization".into()})
}
#[cfg(test)]
#[path = "native_fox_tests.rs"]
mod tests;
