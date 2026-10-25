// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded root menu advertisements; selectors and returned hosts are never followed.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};

struct Item<'a> {
    kind: u8,
    label: &'a str,
    selector: &'a str,
    host: &'a str,
    port: u16,
}
fn item(line: &str) -> Result<Item<'_>, Error> {
    let fields: Vec<_> = line.split('\t').collect();
    if !(4..=16).contains(&fields.len())
        || line.chars().any(|c| c.is_control() && c != '\t')
        || !line.as_bytes().first().is_some_and(u8::is_ascii_graphic)
        || fields[0].len() > 129
        || fields[1].len() > 192
        || fields[2].len() > 128
        || fields[3].is_empty()
        || fields[3].len() > 5
        || !fields[3].bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Error::InvalidResponse);
    }
    let kind = line.as_bytes()[0];
    let port = fields[3].parse().map_err(|_| Error::InvalidResponse)?;
    // Informational/error pseudo-items commonly carry empty or dummy endpoints.
    if !matches!(kind, b'i' | b'3')
        && (port == 0 || fields[2].is_empty() || !fields[2].bytes().all(|b| b.is_ascii_graphic()))
    {
        return Err(Error::InvalidResponse);
    }
    Ok(Item {
        kind,
        label: &fields[0][1..],
        selector: fields[1],
        host: fields[2],
        port,
    })
}
fn line(session: &mut Session<'_>) -> Result<String, Error> {
    let mut bytes = Vec::new();
    while bytes.len() < 1024 {
        let next = session.exact(1)?[0];
        bytes.push(next);
        if next == b'\n' {
            if !bytes.ends_with(b"\r\n") {
                return Err(Error::InvalidResponse);
            }
            bytes.truncate(bytes.len() - 2);
            return String::from_utf8(bytes).map_err(|_| Error::InvalidResponse);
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
    session.send(b"\r\n")?;
    let mut entries = Vec::new();
    let mut errors = Vec::new();
    let (mut records, mut resources, mut info, mut error_count, mut bytes) = (0, 0, 0, 0, 0);
    loop {
        let line = line(&mut session)?;
        bytes += line.len() + 2;
        if bytes > 16384 {
            return Err(Error::ByteLimit);
        }
        if line == "." {
            break;
        }
        if records == 128 {
            return Err(Error::ByteLimit);
        }
        let item = item(&line)?;
        records += 1;
        match item.kind {
            b'i' => info += 1,
            b'3' => {
                error_count += 1;
                if errors.len() < 16 {
                    errors.push(item.label.into());
                }
            }
            _ => {
                resources += 1;
                if entries.len() < 32 {
                    entries.push(format!(
                        "type={}; label={}; selector={}; host={}; port={}",
                        char::from(item.kind),
                        item.label,
                        item.selector,
                        item.host,
                        item.port
                    ));
                }
            }
        }
    }
    let mut details = BTreeMap::from([
        ("Validated menu records".into(), vec![records.to_string()]),
        (
            "Resource advertisements".into(),
            vec![resources.to_string()],
        ),
        ("Informational records".into(), vec![info.to_string()]),
        ("Error records".into(), vec![error_count.to_string()]),
        ("Menu entries".into(), entries),
        ("Server error advertisements".into(), errors),
    ]);
    if resources > 32 || error_count > 16 {
        details.insert("Display limit".into(), vec!["First 32 resource and 16 error advertisements retained; counts cover the complete bounded menu".into()]);
    }
    Ok(ResultRow {
        id: "native-gopher-menu".into(),
        title: "Gopher root menu advertisements".into(),
        status: "observed".into(),
        severity: "info".into(),
        details,
        evidence: "One empty-selector request on the pinned endpoint. Required CRLF framing, typed menu fields and the final period; at most 128 records and 16 KiB. Informational and error records are counted separately. Selectors and host/port fields are advertisements, not verified paths, accessible content or reachable targets. No returned endpoint, selector, URL, file, search, Telnet session or authentication was followed".into(),
        recommendation: "Review intended public menu disclosure and validate advertised resources independently".into(),
    })
}

#[cfg(test)]
#[path = "native_gopher_tests.rs"]
mod tests;
