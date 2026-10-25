// SPDX-License-Identifier: AGPL-3.0-only
//! A single complete monitoring snapshot, ending at the protocol's initial-update marker.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
type Sections = BTreeMap<String, Vec<String>>;
fn sections(session: &mut Session<'_>, begin: &str, end: &str) -> Result<Sections, Error> {
    if session.line()? != begin {
        return Err(Error::InvalidResponse);
    }
    let mut sections = Sections::new();
    let mut current = None;
    let mut count = 0;
    for _ in 0..512 {
        let line = session.line()?;
        if line == end {
            return Ok(sections);
        }
        if line.starts_with('<') {
            let key = line
                .strip_prefix('<')
                .and_then(|value| value.strip_suffix('>'))
                .ok_or(Error::InvalidResponse)?;
            if key.is_empty()
                || key.len() > 64
                || !key
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                || sections.contains_key(key)
                || sections.len() >= 64
                || key == "error"
            {
                return Err(Error::InvalidResponse);
            }
            sections.insert(key.into(), Vec::new());
            current = Some(key.to_owned());
            count = 0;
        } else {
            let key = current.as_ref().ok_or(Error::InvalidResponse)?;
            count += 1;
            if count > 128 || line.len() > 512 {
                return Err(Error::ByteLimit);
            }
            // Unknown plugin records are validated for framing but never retained.
            if matches!(
                key.as_str(),
                "version"
                    | "hostname"
                    | "sysname"
                    | "decimal_point"
                    | "uptime"
                    | "mem"
                    | "proc"
                    | "net"
                    | "fs_mounts"
            ) {
                sections
                    .get_mut(key)
                    .ok_or(Error::InvalidResponse)?
                    .push(line);
            }
        }
    }
    Err(Error::ByteLimit)
}
fn scalar<'a>(sections: &'a Sections, key: &str) -> Result<Option<&'a str>, Error> {
    let Some(values) = sections.get(key) else {
        return Ok(None);
    };
    if values.len() != 1 || values[0].is_empty() {
        return Err(Error::InvalidResponse);
    }
    Ok(Some(&values[0]))
}
fn number(value: &str) -> Result<u64, Error> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Error::InvalidResponse);
    }
    value.parse().map_err(|_| Error::InvalidResponse)
}
fn project(setup: &Sections, snapshot: &Sections) -> Result<Sections, Error> {
    let version = scalar(setup, "version")?.ok_or(Error::InvalidResponse)?;
    let release = version
        .strip_prefix("gkrellmd ")
        .ok_or(Error::InvalidResponse)?;
    let components: Vec<_> = release.splitn(3, '.').collect();
    if release.len() > 64 || components.len() != 3 {
        return Err(Error::InvalidResponse);
    }
    number(components[0])?;
    number(components[1])?;
    let revision_end = components[2]
        .find(|ch: char| !ch.is_ascii_digit())
        .unwrap_or(components[2].len());
    number(&components[2][..revision_end])?;
    if !components[2][revision_end..]
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidResponse);
    }
    let decimal = scalar(setup, "decimal_point")?.unwrap_or(".");
    if !matches!(decimal, "." | ",") {
        return Err(Error::InvalidResponse);
    }
    let mut details =
        BTreeMap::from([("Daemon version advertisement".into(), vec![version.into()])]);
    for key in ["hostname", "sysname"] {
        if let Some(value) = scalar(setup, key)? {
            details.insert(format!("Advertised {key}"), vec![value.into()]);
        }
    }
    if let Some(value) = scalar(snapshot, "uptime")? {
        let seconds = number(value)?
            .checked_mul(60)
            .ok_or(Error::InvalidResponse)?;
        details.insert(
            "Advertised uptime seconds".into(),
            vec![seconds.to_string()],
        );
    }
    if let Some(value) = scalar(snapshot, "mem")? {
        let values = value
            .split_ascii_whitespace()
            .map(number)
            .collect::<Result<Vec<_>, _>>()?;
        if values.len() != 6 || values[1] > values[0] || values[2] > values[0] {
            return Err(Error::InvalidResponse);
        }
        details.insert(
            "Advertised memory bytes".into(),
            vec![format!(
                "total={}; used={}; free={}; shared={}; buffers={}; cached={}",
                values[0], values[1], values[2], values[3], values[4], values[5]
            )],
        );
    }
    if let Some(value) = scalar(snapshot, "proc")? {
        let values: Vec<_> = value.split_ascii_whitespace().collect();
        if values.len() != 5 {
            return Err(Error::InvalidResponse);
        }
        let load_text = if decimal == "," {
            values[3].replace(',', ".")
        } else {
            values[3].into()
        };
        let load = load_text
            .parse::<f64>()
            .map_err(|_| Error::InvalidResponse)?;
        if !load.is_finite() || load < 0.0 || number(values[1])? > number(values[0])? {
            return Err(Error::InvalidResponse);
        }
        details.insert(
            "Advertised process summary".into(),
            vec![format!(
                "processes={}; running={}; forks={}; load={load}; users={}",
                number(values[0])?,
                number(values[1])?,
                number(values[2])?,
                number(values[4])?
            )],
        );
    }
    let mut omitted = 0;
    if let Some(lines) = snapshot.get("net") {
        let mut values = Vec::new();
        let mut seen = BTreeSet::new();
        for line in lines {
            let fields: Vec<_> = line.split_ascii_whitespace().collect();
            if fields.len() != 3 || fields[0].len() > 64 || !seen.insert(fields[0]) {
                return Err(Error::InvalidResponse);
            }
            let rx = number(fields[1])?;
            let tx = number(fields[2])?;
            if values.len() < 16 {
                values.push(format!(
                    "{}: received={rx} bytes; transmitted={tx} bytes",
                    fields[0]
                ));
            } else {
                omitted += 1;
            }
        }
        details.insert("Advertised network counters".into(), values);
    }
    if let Some(lines) = snapshot.get("fs_mounts") {
        if lines.first().map(String::as_str) != Some(".clear") {
            return Err(Error::InvalidResponse);
        }
        let mut values = Vec::new();
        let mut seen = BTreeSet::new();
        for line in &lines[1..] {
            let fields: Vec<_> = line.split_ascii_whitespace().collect();
            if fields.len() != 7 || !seen.insert((fields[0], fields[1])) {
                return Err(Error::InvalidResponse);
            }
            let blocks = number(fields[3])?;
            let available = number(fields[4])?;
            let free = number(fields[5])?;
            let size = number(fields[6])?;
            if size == 0 || available > free || free > blocks {
                return Err(Error::InvalidResponse);
            }
            let total = blocks.checked_mul(size).ok_or(Error::InvalidResponse)?;
            let available = available.checked_mul(size).ok_or(Error::InvalidResponse)?;
            if values.len() < 16 {
                let label = format!("{} ({})", fields[0], fields[2]);
                if label.len() > 256 {
                    return Err(Error::ByteLimit);
                }
                values.push(format!(
                    "{label}: total={total} bytes; available={available} bytes"
                ));
            } else {
                omitted += 1;
            }
        }
        details.insert("Advertised mount capacity".into(), values);
    }
    if omitted > 0 {
        details.insert(
            "Display limit".into(),
            vec![format!(
                "{omitted} network/mount records omitted beyond the first 16 per group"
            )],
        );
    }
    Ok(details)
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(b"gkrellm 2.3.4\n")?;
    let setup = sections(&mut session, "<gkrellmd_setup>", "</gkrellmd_setup>")?;
    let snapshot = sections(&mut session, "<initial_update>", "</initial_update>")?;
    let details = project(&setup, &snapshot)?;
    Ok(ResultRow{id:"native-gkrellm-info".into(),title:"Monitoring daemon initial snapshot".into(),status:"observed".into(),severity:"info".into(),details,evidence:"One pinned client greeting and complete bounded daemon setup plus initial update, ending at explicit protocol markers without waiting for periodic updates. Duplicate sections, malformed selected typed counters, nonfinite load and arithmetic overflows are rejected. At most 16 network/mount records per group are displayed, with explicit omissions. Unknown plugin records and device paths are discarded. Host/OS/version/counter strings remain unverified advertisements, not verified OS, availability, permissions or CVE proof. No plugin invocation, process contents, user identities, authentication, command execution, configuration write or returned-target request was sent".into(),recommendation:"Restrict monitoring-daemon reachability and independently verify exposed inventory and access policy".into()})
}
#[cfg(test)]
#[path = "native_gkrellm_tests.rs"]
mod tests;
