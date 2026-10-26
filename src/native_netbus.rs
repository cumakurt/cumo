// SPDX-License-Identifier: AGPL-3.0-only
//! Public NetBus banner and version advertisements; no authentication or host inventory.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};

const BANNER_LIMIT: usize = 128;
const INFO_ID: &str = "native-netbus-info";
const INFO_TITLE: &str = "NetBus public service banner";
const VERSION_ID: &str = "native-netbus-version";
const VERSION_TITLE: &str = "NetBus protocol version advertisement";
const SCOPE: &str = "One TCP connection to the pinned selected unicast endpoint only; no retry, broadcast, authentication, credential, password probe, command or returned-target request is sent. Only one CR-terminated printable-ASCII banner of at most 128 bytes is accepted, and raw banner text is not retained: just the NetBus prefix and a strict dotted-numeric version token are projected; trailing text, identifiers, serials, paths and secrets are discarded. Advertisements are unverified and can be spoofed, and do not prove NetBus installation, a version, honeypot status, authorization policy or a vulnerability";
const INFO_TAIL: &str = "No authenticated inventory was requested, so GetInfo, GetSetup, GetACL, GetApps and GetVolume content and any host inventory remain unknown";
const VERSION_TAIL: &str = "Version scope is the NetBus banner prefix and an optional strict dotted-numeric token only; the reference NetBuster discrimination requires an authentication probe and is not attempted, so honeypot status remains unknown";
const INFO_RECOMMENDATION: &str = "Review whether the NetBus service is intended to be reachable and restrict or remove it where it is not";
const VERSION_RECOMMENDATION: &str = "Validate service identity and version through an authorized inventory rather than the banner alone";

/// Reads the greeting the reference implementation expects before any command.
/// The server terminates it with CR, so LF, embedded controls and unterminated
/// data are rejected instead of being treated as a banner.
fn banner(session: &mut Session<'_>) -> Result<String, Error> {
    let mut line = Vec::new();
    loop {
        let byte = session.exact(1)?[0];
        if byte == b'\r' {
            break;
        }
        if line.len() == BANNER_LIMIT || !(0x20..=0x7e).contains(&byte) {
            return Err(if line.len() == BANNER_LIMIT {
                Error::ByteLimit
            } else {
                Error::InvalidResponse
            });
        }
        line.push(byte);
    }
    let line = String::from_utf8(line).map_err(|_| Error::InvalidResponse)?;
    if !line.starts_with("NetBus") {
        return Err(Error::InvalidResponse);
    }
    Ok(line)
}

fn is_version(token: &str) -> bool {
    let components: Vec<_> = token.split('.').collect();
    components.len() <= 4
        && components.iter().all(|component| {
            !component.is_empty()
                && component.len() <= 6
                && component.bytes().all(|byte| byte.is_ascii_digit())
        })
}

/// Only a leading dotted-numeric token is projected; the rest of the banner can
/// carry an installation identifier or serial and is never persisted.
fn version_token(line: &str) -> Option<&str> {
    let token = line
        .strip_prefix("NetBus")?
        .split_ascii_whitespace()
        .next()?;
    is_version(token).then_some(token)
}

fn advertisement(token: Option<&str>) -> String {
    token.map_or_else(
        || "No strict dotted-numeric version token advertised".into(),
        |token| format!("{token} (unverified banner advertisement)"),
    )
}

fn evidence(tail: &str) -> String {
    format!("{SCOPE} {tail}")
}

fn observed_row(
    id: &str,
    title: &str,
    tail: &str,
    recommendation: &str,
    details: BTreeMap<String, Vec<String>>,
) -> ResultRow {
    ResultRow {
        id: id.into(),
        title: title.into(),
        status: "observed".into(),
        severity: "info".into(),
        details,
        evidence: evidence(tail),
        recommendation: recommendation.into(),
    }
}

fn unassessed(reason: &str) -> Vec<ResultRow> {
    [
        (INFO_ID, INFO_TITLE, INFO_TAIL, INFO_RECOMMENDATION),
        (
            VERSION_ID,
            VERSION_TITLE,
            VERSION_TAIL,
            VERSION_RECOMMENDATION,
        ),
    ]
    .into_iter()
    .map(|(id, title, tail, recommendation)| ResultRow {
        id: id.into(),
        title: title.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        details: BTreeMap::from([("Assessment".into(), vec![reason.into()])]),
        evidence: format!("{} {tail} Assessment: {reason}", SCOPE),
        recommendation: recommendation.into(),
    })
    .collect()
}

fn info_row(token: Option<&str>) -> ResultRow {
    observed_row(
        INFO_ID,
        INFO_TITLE,
        INFO_TAIL,
        INFO_RECOMMENDATION,
        BTreeMap::from([
            (
                "Banner framing".into(),
                vec![format!(
                    "Complete NetBus CR-terminated ASCII banner observed within {BANNER_LIMIT} bytes; raw text not retained"
                )],
            ),
            (
                "Advertised version token".into(),
                vec![advertisement(token)],
            ),
            (
                "Authenticated inventory".into(),
                vec![
                    "Not requested: GetInfo, GetSetup, GetACL, GetApps and GetVolume require authentication; no credential, password, command or host inventory was sent or retained"
                        .into(),
                ],
            ),
        ]),
    )
}

fn version_row(token: Option<&str>) -> ResultRow {
    observed_row(
        VERSION_ID,
        VERSION_TITLE,
        VERSION_TAIL,
        VERSION_RECOMMENDATION,
        BTreeMap::from([
            (
                "Banner framing".into(),
                vec![format!(
                    "Complete NetBus CR-terminated ASCII banner observed within {BANNER_LIMIT} bytes; raw text not retained"
                )],
            ),
            (
                "Advertised version token".into(),
                vec![advertisement(token)],
            ),
            (
                "Honeypot discrimination".into(),
                vec![
                    "Not attempted: the reference NetBuster distinction depends on an authentication probe that this check does not send; an answered or missing banner neither proves nor excludes a honeypot"
                        .into(),
                ],
            ),
        ]),
    )
}

pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return Vec::new();
    }
    if endpoint.tls || !endpoint.is_unicast() {
        return unassessed(
            "Non-unicast or TLS endpoint rejected before transport; no connection was attempted",
        );
    }
    let banner = match Session::connect(endpoint, crate::native_wire::deadline(timeout), active)
        .and_then(|mut session| banner(&mut session))
    {
        Ok(banner) => banner,
        Err(Error::Cancelled) => return Vec::new(),
        Err(error) => return unassessed(error.reason()),
    };
    let token = version_token(&banner);
    vec![info_row(token), version_row(token)]
}

#[cfg(test)]
#[path = "native_netbus_tests.rs"]
mod tests;
