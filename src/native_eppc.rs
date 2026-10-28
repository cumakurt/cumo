// SPDX-License-Identifier: AGPL-3.0-only
//! Apple Remote Event / EPPC process identity advertisements on TCP/3031.
//!
//! One pinned connection per allowlisted application name sends a PPCT hello and a
//! length-prefixed application inquiry. Only uid/pid advertisements from a typed
//! `uid=&pid=` reply are retained. No authentication completion, AppleEvents,
//! remote execution or credential guessing.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};

const ID: &str = "native-eppc-enum-processes";
const TITLE: &str = "EPPC process enumeration";
const MAX_APPS: usize = 8;
const MAX_REPLY: usize = 256;
const RECOMMENDATION: &str = "Restrict unintended Apple Remote Event exposure and independently verify process inventory and access policy";

/// Fixed allowlist of common application names; never attacker-controlled.
const APPS: &[&str] = &[
    "Finder",
    "Safari",
    "Terminal",
    "Address Book",
    "iTunes",
    "Facetime",
    "Photo booth",
    "VLC media player",
];

fn hello() -> &'static [u8] {
    b"PPCT\0\0\0\x01\0\0\0\x01"
}

fn application_inquiry(name: &str) -> Result<Vec<u8>, Error> {
    if name.is_empty() || name.len() > 64 || !name.is_ascii() {
        return Err(Error::InvalidResponse);
    }
    // Documented EPPC application-open prefix used by public discovery tooling,
    // followed by a length-prefixed application name and a fixed trailer.
    let mut packet = Vec::with_capacity(32 + name.len());
    packet.extend_from_slice(&[0xe4, 0x4c, 0x50, 0x52, 0x54, 0x01, 0xe1, 0x01]);
    let marker = 225usize
        .checked_add(name.len())
        .ok_or(Error::InvalidResponse)?;
    if marker > 255 {
        return Err(Error::InvalidResponse);
    }
    packet.push(marker as u8);
    packet.push(name.len() as u8);
    packet.extend_from_slice(name.as_bytes());
    packet.extend_from_slice(&[
        0xdf, 0xdb, 0xe3, 0x02, 0x01, 0x3d, 0xdf, 0xdf, 0xdf, 0xdf, 0xd5, 0x00,
    ]);
    Ok(packet)
}

/// Parse a single `uid=<digits>&pid=<digits>` advertisement from an EPPC reply.
pub fn parse_process_advertisement(bytes: &[u8]) -> Result<(u32, u32), Error> {
    if bytes.is_empty() || bytes.len() > MAX_REPLY {
        return Err(Error::InvalidResponse);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Error::InvalidResponse)?;
    if text
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\r')
    {
        return Err(Error::InvalidResponse);
    }
    let uid = text
        .split("uid=")
        .nth(1)
        .map(|rest| {
            rest.bytes()
                .take_while(u8::is_ascii_digit)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let pid = text
        .split("pid=")
        .nth(1)
        .map(|rest| {
            rest.bytes()
                .take_while(u8::is_ascii_digit)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if uid.is_empty() || pid.is_empty() || uid.len() > 10 || pid.len() > 10 {
        return Err(Error::InvalidResponse);
    }
    let uid = std::str::from_utf8(&uid)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or(Error::InvalidResponse)?;
    let pid = std::str::from_utf8(&pid)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or(Error::InvalidResponse)?;
    Ok((uid, pid))
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "EPPC process enumeration was not assessed: {reason}. No authentication completion, AppleEvent execution, credential or write was attempted"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

fn observed(entries: Vec<String>) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        details: BTreeMap::from([("Process advertisements".into(), entries)]),
        evidence: "At most eight pinned cancellable TCP connections to the selected EPPC peer each send one PPCT hello and one length-prefixed allowlisted application inquiry. Only complete `uid=`/`pid=` advertisements are retained. Application names come from a fixed local allowlist. No authentication, AppleEvents, remote execution, credentials or returned-address follow-up.".into(),
        recommendation: RECOMMENDATION.into(),
    }
}

fn query_one(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
    app: &str,
) -> Result<Option<(u32, u32)>, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(hello())?;
    let _ = session.chunk(MAX_REPLY)?;
    session.send(&application_inquiry(app)?)?;
    let reply = session.chunk(MAX_REPLY)?;
    match parse_process_advertisement(&reply) {
        Ok(pair) => Ok(Some(pair)),
        Err(Error::InvalidResponse) => Ok(None),
        Err(error) => Err(error),
    }
}

pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return Vec::new();
    }
    if endpoint.tls {
        return vec![unassessed(
            "the selected endpoint requires TLS and no EPPC probe was sent",
        )];
    }
    if !endpoint.is_unicast() {
        return vec![unassessed("the selected endpoint is not a unicast address")];
    }
    let port = endpoint.address.port();
    if port == 0 {
        return vec![unassessed(
            "host-scoped endpoint has port 0; EPPC requires a selected TCP peer (typically 3031)",
        )];
    }
    if port != 3031 {
        return vec![unassessed(
            "this probe is limited to the canonical EPPC TCP port 3031 and sent no packet",
        )];
    }
    let mut entries = Vec::new();
    for app in APPS.iter().take(MAX_APPS) {
        if !active() {
            return if entries.is_empty() {
                Vec::new()
            } else {
                vec![observed(entries)]
            };
        }
        match query_one(endpoint, timeout, active, app) {
            Ok(Some((uid, pid))) => {
                entries.push(format!("application={app}; uid={uid}; pid={pid}"));
            }
            Ok(None) => {}
            Err(Error::Cancelled) => {
                return if entries.is_empty() {
                    Vec::new()
                } else {
                    vec![observed(entries)]
                };
            }
            Err(_) => {}
        }
    }
    if entries.is_empty() {
        vec![unassessed(
            "no allowlisted application returned a complete uid/pid advertisement",
        )]
    } else {
        vec![observed(entries)]
    }
}

#[cfg(test)]
#[path = "native_eppc_tests.rs"]
mod tests;
