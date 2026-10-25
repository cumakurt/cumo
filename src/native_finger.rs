// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded Finger null-query user-list advertisements; never named/forwarded queries or user files.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
fn row(details: BTreeMap<String, Vec<String>>, observed: bool) -> ResultRow {
    ResultRow {id:"native-finger-users".into(),title:"Finger visible login-name advertisements".into(),status:if observed {"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,
        evidence:"One pinned cancellable CRLF-only Finger null query with complete EOF-framed reply up to 16 KiB. Supported English Login/Name/TTY/Idle/When or Login-Time table headers and bounded rows are required; at most 128 rows and 16 distinct safe ASCII login-name advertisements are displayed. Full names, terminal/idle/login times, office/phone/mail/address contents and other columns are discarded. An empty/denied textual response stays separate from a validated table and cannot establish account absence or secure policy. No username guess, named-user query, /W verbosity, @host forwarding, credential, .plan/.project/file lookup, command, second connection or returned target is sent. Advertised rows/names do not verify actual sessions, registered accounts, effective access, product/OS identity or vulnerability".into(),
        recommendation:"Review intended Finger user-list exposure and verify account/session visibility and access policy from trusted inventory".into() }
}
fn expanded(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let mut output = Vec::new();
    for byte in bytes {
        if *byte == b'\t' {
            output.resize((output.len() / 8 + 1) * 8, b' ');
        } else {
            output.push(*byte);
        }
        if output.len() > 1024 {
            return Err(Error::ByteLimit);
        }
    }
    Ok(output)
}
fn trimmed(bytes: &[u8]) -> &[u8] {
    bytes.trim_ascii()
}
fn terminal(bytes: &[u8]) -> bool {
    let value = trimmed(bytes);
    let value = value.strip_prefix(b"*").unwrap_or(value);
    !value.is_empty()
        && value.len() <= 16
        && value
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"/_.:-".contains(b))
        && (value == b"console"
            || value.starts_with(b"tty")
            || value
                .strip_prefix(b"pts/")
                .is_some_and(|suffix| !suffix.is_empty() && suffix.iter().all(u8::is_ascii_digit))
            || value.strip_prefix(b":").is_some_and(|suffix| {
                !suffix.is_empty() && suffix.iter().all(|b| b.is_ascii_digit() || *b == b'.')
            })
            || (value.len() == 2 && value[0].is_ascii_alphabetic() && value[1].is_ascii_hexdigit()))
}
fn decode(bytes: &[u8]) -> Result<ResultRow, Error> {
    if bytes.is_empty()
        || bytes.len() > 16384
        || bytes
            .iter()
            .any(|b| b.is_ascii_control() && !b"\r\n\t".contains(b))
    {
        return Err(Error::InvalidResponse);
    }
    let mut lines = bytes
        .split(|b| *b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .filter(|line| !line.is_empty());
    let header = lines.next().ok_or(Error::InvalidResponse)?;
    if header.len() > 512 {
        return Err(Error::ByteLimit);
    }
    let normalized = std::str::from_utf8(header)
        .map_err(|_| Error::InvalidResponse)?
        .split_ascii_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    if matches!(
        normalized.trim_end_matches('.'),
        "no one logged on" | "no users logged in" | "finger online user list denied"
    ) {
        return Ok(row(BTreeMap::from([("List assessment".into(),vec!["Not assessed: peer returned an empty-list/denial advertisement without a supported table; accounts, sessions and policy remain unverified".into()])]),false));
    }
    let tokens = normalized.split(' ').collect::<Vec<_>>();
    if tokens.get(..2) != Some(&["login", "name"])
        || !tokens.contains(&"tty")
        || !tokens.contains(&"idle")
        || !(tokens.contains(&"when") || normalized.contains("login time"))
    {
        return Err(Error::InvalidResponse);
    }
    let header = expanded(header)?;
    let header = std::str::from_utf8(&header)
        .map_err(|_| Error::InvalidResponse)?
        .to_ascii_lowercase();
    let name_at = header.find("name").ok_or(Error::InvalidResponse)?;
    let tty_at = header.find("tty").ok_or(Error::InvalidResponse)?;
    let idle_at = header.find("idle").ok_or(Error::InvalidResponse)?;
    let time_at = header
        .find("when")
        .or_else(|| header.find("login time"))
        .ok_or(Error::InvalidResponse)?;
    if !(5 <= name_at && name_at < tty_at && tty_at < idle_at && idle_at < time_at) {
        return Err(Error::InvalidResponse);
    }
    let mut names = BTreeSet::new();
    let mut count = 0;
    for line in lines {
        count += 1;
        if count > 128 || line.len() > 1024 {
            return Err(Error::ByteLimit);
        }
        let line = expanded(line)?;
        if line.len() <= time_at
            || !terminal(line.get(tty_at..idle_at).ok_or(Error::InvalidResponse)?)
            || line[idle_at..time_at]
                .iter()
                .any(|b| !b.is_ascii_digit() && !b" .:dhms-?".contains(b))
            || trimmed(&line[time_at..]).is_empty()
        {
            return Err(Error::InvalidResponse);
        }
        let token = trimmed(line.get(..name_at).ok_or(Error::InvalidResponse)?);
        let token = token.strip_suffix(b"*").unwrap_or(token);
        if token.is_empty()
            || token.len() > 64
            || !token
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(b))
        {
            return Err(Error::InvalidResponse);
        }
        names.insert(std::str::from_utf8(token).unwrap().to_owned());
    }
    let unique = names.len();
    let omitted = unique.saturating_sub(16);
    Ok(row(
        BTreeMap::from([
            (
                "Validated user-list row count".into(),
                vec![count.to_string()],
            ),
            (
                "Distinct advertised login-name count".into(),
                vec![unique.to_string()],
            ),
            (
                "Advertised login names".into(),
                names.into_iter().take(16).collect(),
            ),
            (
                "Coverage".into(),
                vec![format!(
                    "One returned visible table only; {omitted} login names omitted from display. Rows are not unique sessions or a complete registered-account inventory; no authentication or authorization proof"
                )],
            ),
        ]),
        true,
    ))
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if !endpoint.is_unicast() {
        return Err(Error::InvalidResponse);
    }
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(b"\r\n")?;
    decode(&session.until_eof(16384)?)
}
#[cfg(test)]
#[path = "native_finger_tests.rs"]
mod tests;
