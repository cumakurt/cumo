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

fn inventory_line(session: &mut Session<'_>) -> Result<String, Error> {
    let mut bytes = Vec::new();
    loop {
        let byte = session.exact(1)?[0];
        if byte == b'\r' {
            break;
        }
        if bytes.len() >= 8192 {
            return Err(Error::ByteLimit);
        }
        if !(0x20..=0x7e).contains(&byte) {
            return Err(Error::InvalidResponse);
        }
        bytes.push(byte);
    }
    String::from_utf8(bytes).map_err(|_| Error::InvalidResponse)
}
/// Single explicit supplied credential; no empty/default password fallback.
pub fn configured(
    endpoint: Endpoint<'_>,
    password: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if !endpoint.is_unicast()
        || password.is_empty()
        || password.len() > 128
        || !password
            .bytes()
            .all(|b| (0x20..=0x7e).contains(&b) && b != b';')
    {
        return Err(Error::InvalidResponse);
    }
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    banner(&mut session)?;
    session.send(format!("Password;1;{password}\r").as_bytes())?;
    let acceptance = inventory_line(&mut session)?;
    let mut details = BTreeMap::new();
    let mut observed = false;
    if acceptance == "Access;0" {
        details.insert(
            "Authentication".into(),
            vec!["Single supplied password rejected; no inventory requested".into()],
        );
    } else if acceptance == "Access;1" {
        observed = true;
        details.insert(
            "Authentication".into(),
            vec!["Single supplied password accepted".into()],
        );
        for (command, prefix, label) in [
            ("GetInfo", "Info;", "Server information"),
            ("GetSetup", "Setup;", "Server configuration"),
            ("GetACL", "ACLList;", "Access control list"),
            ("GetApps", "AppNames;", "Running applications"),
            ("GetVolume", "Volume;", "Sound volume"),
        ] {
            let exchange = (|| {
                session.send(format!("{command}\r").as_bytes())?;
                let line = inventory_line(&mut session)?;
                let payload = line.strip_prefix(prefix).ok_or(Error::InvalidResponse)?;
                let mut fields = Vec::new();
                if command == "GetSetup" {
                    let values = payload.split(';').collect::<Vec<_>>();
                    if values.len() < 6
                        || values[0]
                            .parse::<u16>()
                            .ok()
                            .filter(|port| *port != 0)
                            .is_none()
                        || !matches!(values[1], "0" | "1")
                    {
                        return Err(Error::InvalidResponse);
                    }
                    // The third setup field is the configured password. Never
                    // project it or notification addresses, even on success.
                    fields.push(format!("TCP port: {}; traffic logging: {}; password/notification settings redacted", values[0], values[1]));
                } else {
                    for value in payload
                        .split(if command == "GetVolume" { ';' } else { '|' })
                        .filter(|v| !v.is_empty())
                        .take(64)
                    {
                        let mut value = value.replace(password, "[redacted]");
                        while value.len() > 500 {
                            value.pop();
                        }
                        fields.push(value);
                    }
                }
                Ok(fields)
            })();
            match exchange {
                Ok(values) => {
                    details.insert(label.into(), values);
                }
                Err(error) => {
                    details.insert(
                        "Remaining inventory".into(),
                        vec![format!(
                            "Not assessed: {}; connection closes",
                            error.reason()
                        )],
                    );
                    break;
                }
            }
        }
    } else {
        return Err(Error::InvalidResponse);
    }
    Ok(ResultRow { id: "native-netbus-authenticated-inventory".into(),
        title: "NetBus configured read-only host inventory".into(),
        status: if observed { "observed" } else { "not_assessed" }.into(), severity: "info".into(), details,
        evidence: "One selected endpoint session and one explicitly supplied password. Only fixed GetInfo/GetSetup/GetACL/GetApps/GetVolume requests follow an exact Access;1 acceptance. Complete bounded CR-delimited replies required. Returned passwords/notification settings and supplied credential echoes are redacted. No application start/stop, command execution, file transfer, configuration change or returned peer; inventory is an unverified server report".into(),
        recommendation: "Review intended remote management exposure and independently validate supplied inventory".into() })
}

/// Independent sessions prevent an existing login from authorizing the second probe.
pub fn anonymous_access(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if !endpoint.is_unicast() || endpoint.tls {
        return Err(Error::InvalidResponse);
    }
    let deadline = crate::native_wire::deadline(timeout);
    let mut accepted = Vec::new();
    let mut incomplete = None;
    for credential in ["", " "] {
        let result = (|| {
            let mut session = Session::connect(endpoint, deadline, &mut *active)?;
            banner(&mut session)?;
            session.send(format!("Password;1;{credential}\r").as_bytes())?;
            match inventory_line(&mut session)?.as_str() {
                "Access;1" => Ok(true),
                "Access;0" => Ok(false),
                _ => Err(Error::InvalidResponse),
            }
        })();
        match result {
            Ok(value) => accepted.push(value),
            Err(error) if accepted.first() == Some(&true) => {
                incomplete = Some(error.reason());
                break;
            }
            Err(error) => return Err(error),
        }
    }
    let risk = accepted.iter().any(|value| *value);
    let outcome = match accepted.as_slice() {
        [true, true] => {
            "Two distinct fixed credentials accepted on independent sessions; super-login bypass indicator"
        }
        [true, false] => "Empty credential accepted; second fixed credential rejected",
        [false, true] => "Single-space credential accepted; empty credential rejected",
        [true] => "Empty credential accepted; second probe incomplete, bypass not established",
        _ => "Both fixed credentials rejected; no access demonstrated by these probes",
    };
    let mut details = BTreeMap::from([("Authentication outcomes".into(), vec![outcome.into()])]);
    if let Some(reason) = incomplete {
        details.insert(
            "Second probe".into(),
            vec![format!("Not assessed: {reason}")],
        );
    }
    Ok(ResultRow {
        id: "native-netbus-anonymous-access".into(), title: "NetBus unauthenticated super-login assessment".into(),
        status: if risk { "risk_indicator" } else { "observed" }.into(),
        severity: if risk { "high" } else { "info" }.into(),
        details,
        evidence: "Explicit opt-in, pinned endpoint, two independent CR-framed sessions and exact Access responses. Only empty and single-space super-login credentials attempted. No inventory, configuration, file or command operation. Spoofable server reports indicate weak access control, not verified full privileges or an installed vulnerability. Rejection does not establish secure authentication".into(),
        recommendation: "Restrict the management service and independently review its authentication policy".into(),
    })
}

#[cfg(test)]
#[path = "native_netbus_tests.rs"]
mod tests;
