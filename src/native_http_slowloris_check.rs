// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded Slowloris-class incomplete HTTP hold check; no sustained DoS.
//!
//! Opens at most four incomplete HTTP/1.1 connections (headers without the
//! final blank line), holds them under a hard 2s wall deadline, closes all,
//! then observes whether a control GET is still accepted. Detection only.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeMap,
    io::Write,
    net::TcpStream,
    time::{Duration, Instant},
};

const ID: &str = "native-http-slowloris-check";
const TITLE: &str = "Bounded Slowloris incomplete-connection check";
const RECOMMENDATION: &str = "Limit concurrent incomplete HTTP connections, enforce request header timeouts, and place the service behind a reverse proxy with Slowloris protections. A bounded hold observation is a qualified CVE-2007-6750-associated indicator, not confirmed sustained DoS.";
const MAX_INCOMPLETE: usize = 4;
const HARD_HOLD: Duration = Duration::from_secs(2);
const BODY_LIMIT: usize = 65536;

const RISK_EVIDENCE: &str = "At most four incomplete HTTP/1.1 connections were opened on the selected endpoint (request headers without the terminating blank line), held under a hard two-second wall deadline, then closed. A subsequent control GET failed to complete with an HTTP response status. This is a qualified CVE-2007-6750-associated disruption indicator after a bounded incomplete hold only; no sustained Slowloris DoS, flood, or multi-minute hold was attempted.";

const OBSERVED_EVIDENCE: &str = "At most four incomplete HTTP/1.1 connections were opened on the selected endpoint, held under a hard two-second wall deadline, then closed. A subsequent control GET still completed with an HTTP response status. The server remained responsive after this bounded incomplete hold; this does not prove immunity to a larger Slowloris attack. No sustained DoS was attempted.";

fn incomplete_request(host: &str, port: u16, index: usize) -> Vec<u8> {
    format!(
        "POST /cumo-slowloris-{index} HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: Cumo/0.1\r\nAccept: */*\r\nContent-Length: 42\r\n"
    )
    .into_bytes()
}

fn control_response_head(bytes: &[u8]) -> Option<crate::native_http::HeaderMetadata> {
    // strict_stream_head accepts only HTTP/1.1. A complete HTTP/1.0 status is
    // still a usable control response and must not become a disruption signal.
    if bytes.starts_with(b"HTTP/1.0 ") {
        let mut normalized = Vec::with_capacity(bytes.len());
        normalized.extend_from_slice(b"HTTP/1.1 ");
        normalized.extend_from_slice(&bytes[b"HTTP/1.0 ".len()..]);
        return crate::native_http::strict_stream_head(&normalized);
    }
    crate::native_http::strict_stream_head(bytes)
}

fn control_get(
    endpoint: Endpoint<'_>,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<u16, Error> {
    let host = crate::targets::authority(endpoint.host);
    if host.contains(['\r', '\n', ' ']) {
        return Err(Error::InvalidResponse);
    }
    let mut session = Session::connect(endpoint, deadline, active)?;
    let wire = format!(
        "GET / HTTP/1.1\r\nHost: {host}:{}\r\nUser-Agent: Cumo/0.1\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        endpoint.address.port()
    );
    session.send(wire.as_bytes())?;
    let head = crate::native_http::read_stream_head(&mut session)?;
    let Some(metadata) = control_response_head(&head) else {
        return Err(Error::InvalidResponse);
    };
    discard_body(&mut session, &metadata)?;
    Ok(metadata.status)
}

fn discard_body(
    session: &mut Session<'_>,
    metadata: &crate::native_http::HeaderMetadata,
) -> Result<(), Error> {
    if matches!(metadata.status, 204 | 304) {
        return Ok(());
    }
    if metadata.ambiguous.contains("content-length")
        || metadata.ambiguous.contains("transfer-encoding")
    {
        return Err(Error::InvalidResponse);
    }
    if let Some(encoding) = metadata.headers.get("transfer-encoding") {
        if !encoding.eq_ignore_ascii_case("chunked") {
            return Err(Error::InvalidResponse);
        }
        let _ = session.until_eof(BODY_LIMIT);
        return Ok(());
    }
    if let Some(length) = metadata.headers.get("content-length") {
        if length.is_empty() || !length.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(Error::InvalidResponse);
        }
        let length = length
            .parse::<usize>()
            .map_err(|_| Error::InvalidResponse)?;
        if length > BODY_LIMIT {
            return Err(Error::ByteLimit);
        }
        if length > 0 {
            session.exact(length)?;
        }
        return Ok(());
    }
    let _ = session.until_eof(BODY_LIMIT);
    Ok(())
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "Bounded Slowloris incomplete-connection check was not assessed: {reason}. No sustained DoS, multi-minute hold or flood was attempted"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

fn risk(held: usize, control: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "risk_indicator".into(),
        severity: "medium".into(),
        evidence: RISK_EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        details: BTreeMap::from([
            (
                "Incomplete connections held".into(),
                vec![format!("{held} of at most {MAX_INCOMPLETE}; hard {HARD_HOLD:?} deadline then close")],
            ),
            ("Control GET after close".into(), vec![control.into()]),
            (
                "Advisory framing".into(),
                vec![
                    "CVE-2007-6750-associated bounded incomplete-hold indicator; not sustained DoS proof"
                        .into(),
                ],
            ),
        ]),
    }
}

fn observed(held: usize, status: u16) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        evidence: OBSERVED_EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        details: BTreeMap::from([
            (
                "Incomplete connections held".into(),
                vec![format!(
                    "{held} of at most {MAX_INCOMPLETE}; hard {HARD_HOLD:?} deadline then close"
                )],
            ),
            (
                "Control GET after close".into(),
                vec![format!("HTTP {status}")],
            ),
        ]),
    }
}

fn assess(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if !active() {
        return Err(Error::Cancelled);
    }
    if !endpoint.is_unicast() {
        return Ok(unassessed("the selected endpoint is not a unicast address"));
    }
    let host = crate::targets::authority(endpoint.host);
    if host.contains(['\r', '\n', ' ']) {
        return Ok(unassessed(
            "the selected host authority is unsafe for HTTP framing",
        ));
    }
    let start = Instant::now();
    let hold_deadline = start + HARD_HOLD.min(timeout);
    // Own the sockets without Session so `&mut dyn FnMut` is free during the hold.
    let mut held_plain: Vec<TcpStream> = Vec::new();
    let mut held_tls: Vec<crate::tls::TlsStream> = Vec::new();
    for index in 0..MAX_INCOMPLETE {
        if !active() {
            return Err(Error::Cancelled);
        }
        if Instant::now() >= hold_deadline {
            break;
        }
        let budget = hold_deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(500))
            .max(Duration::from_millis(1));
        let Ok(mut stream) =
            crate::net_policy::tcp_connect(endpoint.address, budget, endpoint.interface)
        else {
            break;
        };
        let request = incomplete_request(&host, endpoint.address.port(), index);
        if endpoint.tls {
            let mut tls = match crate::tls::TlsStream::wrap_socket_cancellable(
                stream,
                endpoint.host,
                hold_deadline,
                &mut *active,
            ) {
                Ok(tls) => tls,
                Err(_) => break,
            };
            if tls.write_all(&request).is_ok() {
                held_tls.push(tls);
            }
        } else if stream.write_all(&request).is_ok() {
            held_plain.push(stream);
        }
    }
    let held_count = held_plain.len() + held_tls.len();
    while Instant::now() < hold_deadline {
        if !active() {
            drop(held_plain);
            drop(held_tls);
            return Err(Error::Cancelled);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(held_plain);
    drop(held_tls);

    let control_deadline = Instant::now() + timeout.min(Duration::from_secs(2));
    match control_get(endpoint, control_deadline, active) {
        Ok(status) if held_count > 0 => Ok(observed(held_count, status)),
        Ok(_) => Ok(unassessed(
            "no incomplete connection could be established before the hard deadline",
        )),
        Err(Error::Cancelled) => Err(Error::Cancelled),
        Err(error) if held_count > 0 => Ok(risk(held_count, error.reason())),
        Err(error) => Ok(unassessed(error.reason())),
    }
}

pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return Vec::new();
    }
    match assess(endpoint, timeout, active) {
        Ok(row) => vec![row],
        Err(Error::Cancelled) => Vec::new(),
        Err(error) => vec![crate::native_wire::failed(ID, TITLE, error)],
    }
}

#[cfg(test)]
#[path = "native_http_slowloris_check_tests.rs"]
mod tests;
