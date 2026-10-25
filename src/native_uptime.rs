// SPDX-License-Identifier: AGPL-3.0-only
//! Fixed read-only monitoring-agent commands; never a generic command transport.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};
fn request(
    endpoint: Endpoint<'_>,
    command: &[u8],
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<Vec<u8>, Error> {
    let mut session = Session::connect(endpoint, deadline, active)?;
    session.send(command)?;
    session.until_eof(16384)
}
fn text(bytes: &[u8]) -> Result<&str, Error> {
    let text = std::str::from_utf8(bytes).map_err(|_| Error::InvalidResponse)?;
    if text
        .bytes()
        .any(|byte| byte.is_ascii_control() && !matches!(byte, b'\r' | b'\n' | b'\t'))
    {
        return Err(Error::InvalidResponse);
    }
    Ok(text)
}
fn banner(bytes: &[u8]) -> Result<String, Error> {
    let text = text(bytes)?.trim();
    if text.len() > 256 || text.contains(['\r', '\n']) {
        return Err(Error::InvalidResponse);
    }
    let suffix = text
        .strip_prefix("up.time agent ")
        .ok_or(Error::InvalidResponse)?;
    let version = suffix
        .split_ascii_whitespace()
        .next()
        .ok_or(Error::InvalidResponse)?;
    let parts: Vec<_> = version.split('.').collect();
    if !(2..=5).contains(&parts.len())
        || parts.iter().any(|part| {
            part.is_empty() || part.len() > 8 || !part.bytes().all(|byte| byte.is_ascii_digit())
        })
    {
        return Err(Error::InvalidResponse);
    }
    Ok(version.into())
}
pub(crate) fn recognizes(bytes: &[u8]) -> bool {
    banner(bytes).is_ok()
}
fn system(bytes: &[u8]) -> Result<BTreeMap<String, Vec<String>>, Error> {
    let mut details = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut count = 0;
    for line in text(bytes)?.lines() {
        count += 1;
        if count > 128 || line.is_empty() || line.len() > 1024 {
            return Err(Error::InvalidResponse);
        }
        let (key, value) = line.split_once('=').ok_or(Error::InvalidResponse)?;
        if key.is_empty()
            || key.len() > 32
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
            || !seen.insert(key)
        {
            return Err(Error::InvalidResponse);
        }
        let value = if value.starts_with('"') {
            value
                .strip_prefix('"')
                .and_then(|value| value.strip_suffix('"'))
                .ok_or(Error::InvalidResponse)?
        } else {
            value
        };
        if value.len() > 512 {
            return Err(Error::ByteLimit);
        }
        if matches!(key, "SYSNAME" | "DOMAIN" | "ARCH" | "OSVER") {
            if value.is_empty() {
                return Err(Error::InvalidResponse);
            }
            details.insert(format!("Advertised {key}"), vec![value.into()]);
        } else if matches!(key, "NUMCPUS" | "MEMSIZE" | "PAGESIZE" | "SWAPSIZE") {
            if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(Error::InvalidResponse);
            }
            let number = value.parse::<u64>().map_err(|_| Error::InvalidResponse)?;
            details.insert(format!("Advertised {key}"), vec![number.to_string()]);
        } else if key.strip_prefix("CPU").is_some_and(index)
            || key.strip_prefix("NET").is_some_and(index)
        {
            let group = if key.starts_with("CPU") {
                "Advertised CPU descriptions"
            } else {
                "Advertised network descriptions"
            };
            let values = details.entry(group.into()).or_insert_with(Vec::new);
            if values.len() < 16 {
                let description = format!("{key}={value}");
                if description.len() > 512 {
                    return Err(Error::ByteLimit);
                }
                values.push(description);
            } else {
                details.insert(
                    "Display limit".into(),
                    vec![
                        "Only the first 16 CPU/network descriptions per group are retained".into(),
                    ],
                );
            }
        }
    }
    if !details.contains_key("Advertised SYSNAME") || !details.contains_key("Advertised OSVER") {
        return Err(Error::InvalidResponse);
    }
    Ok(details)
}
fn index(value: &str) -> bool {
    !value.is_empty() && value.len() <= 3 && value.bytes().all(|byte| byte.is_ascii_digit())
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let deadline = crate::native_wire::deadline(timeout);
    let version = banner(&request(endpoint, b"ver\n", deadline, active)?)?;
    let mut details = BTreeMap::from([("Agent version advertisement".into(), vec![version])]);
    match request(endpoint, b"sysinfo\n", deadline, active).and_then(|bytes| system(&bytes)) {
        Ok(system) => details.extend(system),
        Err(error) => {
            details.insert(
                "System metadata assessment".into(),
                vec![format!("Not assessed: {}", error.reason())],
            );
        }
    }
    Ok(ResultRow{id:"native-uptime-agent-info".into(),title:"Monitoring agent system advertisements".into(),status:"observed".into(),severity:"info".into(),details,evidence:"Two fixed read-only commands, ver then sysinfo, on independent pinned connections sharing one bounded cancellable deadline. Complete EOF-framed version identity is required; system key/value fields are bounded and unique, with explicit partial failure. The plaintext Unix/OpenVMS command profile is supported; quoted Windows dialects remain unassessed. Selected host/OS/hardware/interface strings are unverified advertisements, not OS fingerprint, reachability or CVE proof. Host IDs, VM UUIDs and unknown fields are discarded. No generic command, rexec, process/user listing, credential, configuration write or returned-address request is sent".into(),recommendation:"Restrict monitoring-agent reachability and independently verify advertised inventory and access policy".into()})
}
#[cfg(test)]
#[path = "native_uptime_tests.rs"]
mod tests;
