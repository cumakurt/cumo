// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded Skype v2 heuristic discrimination; no version, identity or data channel.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};

const ID: &str = "native-skypev2-version";
const TITLE: &str = "Skype v2 heuristic service discrimination";

/// Reference probes from skypev2-version.nse. The first must produce an exact
/// 26-byte sentinel; the second is capped at 15 bytes and only its counts are
/// retained.
const HTTP_PROBE: &[u8] = b"GET / HTTP/1.0\r\n\r\n";
const HTTP_SENTINEL: &[u8] = b"HTTP/1.0 404 Not Found\r\n\r\n";
const RANDOM_PROBE: &[u8] = b"random data\r\n\r\n";
const RANDOM_LIMIT: usize = 15;
const MIN_NON_TEXT_BYTES: usize = 3;

const SCOPE: &str = "Two fixed reference probes on separate pinned unicast connections under one original deadline. The first connection must return exactly the 26-byte 'HTTP/1.0 404 Not Found' sentinel; a dedicated second connection receives at most 15 bytes for the 'random data' probe and must contain at least three non-text bytes, matching the reference Lua class [^%s!-~]. Only response lengths and the non-text byte count are retained; raw bytes are discarded. This is a heuristic, not proof of Skype installation, product version, account identity, availability, authorization or a vulnerability, and other services or echo behaviour may mimic parts of the pattern. No login, credential, call, contact list, data-channel payload, returned peer, extra request or state change occurs";

/// Text is spaces, tabs, line controls and printable ASCII 0x21..=0x7e; every
/// other byte is the reference detector's non-text marker class.
fn is_text(byte: u8) -> bool {
    matches!(
        byte,
        b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r' | 0x21..=0x7e
    )
}

fn non_text_count(bytes: &[u8]) -> usize {
    bytes.iter().filter(|byte| !is_text(**byte)).count()
}

fn observed(length: usize, markers: usize) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        details: BTreeMap::from([
            (
                "HTTP sentinel".into(),
                vec!["Exact 26-byte HTTP/1.0 404 Not Found sentinel observed".into()],
            ),
            (
                "Random-data response".into(),
                vec![format!(
                    "Bounded response of {length} bytes contained {markers} non-text bytes; raw bytes discarded"
                )],
            ),
            (
                "Detected signature".into(),
                vec!["Matched the reference Skype v2 heuristic (unverified discrimination)".into()],
            ),
            (
                "Identity scope".into(),
                vec![
                    "No product, version, account, contact list, call metadata or data-channel content was requested or retained"
                        .into(),
                ],
            ),
        ]),
        evidence: SCOPE.into(),
        recommendation: "Treat this as a low-confidence service signal, confirm the service through an authorized inventory and restrict exposure where Skype v2 is not intended".into(),
    }
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        details: BTreeMap::from([("Assessment".into(), vec![reason.into()])]),
        evidence: format!("{SCOPE} Assessment: {reason}"),
        recommendation: "Confirm the service through an authorized inventory before attributing identity, version or risk".into(),
    }
}

/// Returns Ok(None) when both exchanges complete but the heuristic signature is
/// absent, so a non-match is not reported as a transport failure.
fn inspect(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<Option<ResultRow>, Error> {
    if endpoint.tls || !endpoint.is_unicast() {
        return Err(Error::InvalidResponse);
    }
    let deadline = crate::native_wire::deadline(timeout);
    {
        let mut session = Session::connect(endpoint, deadline, active)?;
        session.send(HTTP_PROBE)?;
        if session.exact(HTTP_SENTINEL.len())?.as_slice() != HTTP_SENTINEL {
            return Ok(None);
        }
    }
    let mut session = Session::connect(endpoint, deadline, active)?;
    session.send(RANDOM_PROBE)?;
    let reply = session.chunk(RANDOM_LIMIT)?;
    let markers = non_text_count(&reply);
    if markers < MIN_NON_TEXT_BYTES {
        return Ok(None);
    }
    Ok(Some(observed(reply.len(), markers)))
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
        return vec![unassessed(
            "Non-unicast or TLS endpoint rejected before transport; no connection was attempted",
        )];
    }
    match inspect(endpoint, timeout, active) {
        Ok(Some(row)) => vec![row],
        Ok(None) => vec![unassessed(
            "Both bounded probes completed without the exact HTTP sentinel and at least three non-text random-data bytes required by the reference heuristic; service identity remains unknown",
        )],
        Err(Error::Cancelled) => Vec::new(),
        Err(error) => vec![unassessed(error.reason())],
    }
}

#[cfg(test)]
#[path = "native_skype_tests.rs"]
mod tests;
