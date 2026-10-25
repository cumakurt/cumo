// SPDX-License-Identifier: AGPL-3.0-only
//! T3 text handshake advertisements only; no Java object/RMI/authentication payloads.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};
struct Greeting {
    status: String,
    version: Option<String>,
    headers: Vec<String>,
}
fn version(value: &str) -> Option<String> {
    let mut fields = Vec::new();
    for part in value.split('.') {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            break;
        }
        if fields.len() >= 5 || part.len() > 8 || part.parse::<u32>().is_err() {
            return None;
        }
        fields.push(part);
    }
    (fields.len() >= 3).then(|| fields.join("."))
}
fn reflected(value: &str, offer: &str) -> bool {
    let normalize = |value: &str| {
        let mut fields: Vec<_> = value.split('.').collect();
        while fields.len() > 3 && fields.last() == Some(&"0") {
            fields.pop();
        }
        fields.join(".")
    };
    normalize(value) == normalize(offer)
}
fn exchange(
    endpoint: Endpoint<'_>,
    offer: &str,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<Greeting, Error> {
    let mut session = Session::connect(endpoint, deadline, active)?;
    session.send(format!("t3 {offer}\nAS:2048\nHL:19\n\n").as_bytes())?;
    let line = session.line()?;
    let (status, text) = line.split_once(':').ok_or(Error::InvalidResponse)?;
    if ![
        "HELO", "LGIN", "SERV", "UNAV", "LICN", "RESC", "VERS", "CATA", "CMND",
    ]
    .contains(&status)
    {
        return Err(Error::InvalidResponse);
    }
    let mut greeting = Greeting {
        status: status.into(),
        version: None,
        headers: Vec::new(),
    };
    if status != "HELO" {
        if status == "VERS" {
            greeting.version = text
                .strip_prefix("Incompatible versions - this server:")
                .and_then(version);
        }
        return Ok(greeting);
    }
    greeting.version = version(text);
    if greeting.version.is_none() {
        return Err(Error::InvalidResponse);
    }
    let mut seen = BTreeSet::new();
    let mut complete = false;
    for _ in 0..17 {
        let line = session.line()?;
        if line.is_empty() {
            complete = true;
            break;
        }
        let (key, value) = line.split_once(':').ok_or(Error::InvalidResponse)?;
        if key.is_empty()
            || key.len() > 16
            || !key.bytes().all(|b| b.is_ascii_uppercase())
            || !seen.insert(key.to_owned())
        {
            return Err(Error::InvalidResponse);
        }
        if matches!(key, "AS" | "HL" | "MS") {
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::InvalidResponse);
            }
            let number = value.parse::<u32>().map_err(|_| Error::InvalidResponse)?;
            if number == 0 || (key == "HL" && number > 65536) || (key == "AS" && number > 65536) {
                return Err(Error::InvalidResponse);
            }
            greeting.headers.push(format!("{key}: {number}"));
        }
    }
    if !complete || !seen.contains("AS") || !seen.contains("HL") {
        return Err(Error::InvalidResponse);
    }
    Ok(greeting)
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let deadline = crate::native_wire::deadline(timeout);
    let first = exchange(endpoint, "12.2.1", deadline, active)?;
    let mut details = BTreeMap::from([
        ("Handshake status".into(), vec![first.status]),
        ("Selected header advertisements".into(), first.headers),
    ]);
    if let Some(first_version) = first.version {
        if reflected(&first_version, "12.2.1") {
            match exchange(endpoint, "10.3.6", deadline, active) {
                Ok(second) => {
                    if second
                        .version
                        .as_deref()
                        .is_some_and(|value| reflected(value, "10.3.6"))
                    {
                        details.insert("Version assessment".into(),vec!["Both distinct client offers were reflected; installed server version remains unknown".into()]);
                    } else if let Some(value) = second.version {
                        details.insert("Server version advertisement".into(), vec![value]);
                    } else {
                        details.insert(
                            "Version assessment".into(),
                            vec![format!(
                                "Alternate offer returned {}; no server version established",
                                second.status
                            )],
                        );
                    }
                }
                Err(error) => {
                    details.insert(
                        "Version assessment".into(),
                        vec![format!(
                            "Possible offer reflection; alternate handshake not assessed: {}",
                            error.reason()
                        )],
                    );
                }
            }
        } else {
            details.insert("Server version advertisement".into(), vec![first_version]);
        }
    }
    Ok(ResultRow{id:"native-weblogic-t3-info".into(),title:"T3 handshake advertisements".into(),status:"observed".into(),severity:"info".into(),details,evidence:"At most two independent pinned text-only T3 handshakes sharing one bounded cancellable deadline, with exact supported status/header framing. A second distinct offer checks simple version reflection; echoed versions never become installed-version claims. Other server strings are discarded. Version/status/header values remain advertisements, not verified WebLogic product, OS, deserialization exposure or CVE proof. Previously identified TLS is preserved. No Java serialized object, RMI invocation, authentication, credentials, payload execution, configuration write or returned-target request was sent".into(),recommendation:"Review intentional T3 access and independently validate product/version, transport and authorization".into()})
}
#[cfg(test)]
#[path = "native_t3_tests.rs"]
mod tests;
