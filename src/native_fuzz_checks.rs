// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded fuzz-class probes (single exchange each; hard byte caps).
use crate::{
    native_http_exploit_wire::{exchange_get, exchange_post},
    native_wire::{Datagram, Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::time::{Duration, Instant};

const MAX_DNS_BYTES: usize = 512;
const MAX_FORM_BYTES: usize = 4096;
const PHPSELF_MARKER: &str = "cumo_phpself_xss";

pub fn form_fuzz_error(status: u16, body: &[u8]) -> bool {
    status == 500
        || body.is_empty()
        || std::str::from_utf8(body).ok().is_some_and(|text| {
            let lower = text.to_ascii_lowercase();
            lower.contains("server error") || lower.contains("sql error")
        })
}

pub fn phpself_xss_reflected(body: &[u8], marker: &str) -> bool {
    std::str::from_utf8(body)
        .ok()
        .is_some_and(|text| text.contains(marker))
}

pub fn dns_fuzz_reply_accepted(reply: &[u8]) -> bool {
    reply.len() >= 4 && reply[2] & 0x80 != 0
}

fn row(id: &str, title: &str, evidence: &str) -> ResultRow {
    ResultRow {
        id: id.into(),
        title: title.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: evidence.into(),
        recommendation: "Treat fuzz outcomes as stability signals; confirm on a lab instance"
            .into(),
        ..Default::default()
    }
}

pub fn run_http(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() || !endpoint.is_unicast() {
        return Vec::new();
    }
    let deadline =
        (Instant::now() + Duration::from_secs(5)).min(crate::native_wire::deadline(timeout));
    vec![
        run_http_form_fuzzer(endpoint, deadline, active),
        run_http_phpself_xss(endpoint, deadline, active),
    ]
}

fn run_http_form_fuzzer(
    endpoint: Endpoint<'_>,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let mut result = row(
        "native-http-form-fuzzer",
        "HTTP form length fuzz indicator",
        "Control GET on / then one POST with 4096-byte application/x-www-form-urlencoded field; error-class status/body only",
    );
    let control = match exchange_get(endpoint, "/", deadline, active) {
        Ok((status, _)) => {
            result
                .details
                .entry("Control".into())
                .or_default()
                .push(format!("HTTP {status}"));
            status
        }
        Err(error) => {
            result
                .details
                .entry("Control".into())
                .or_default()
                .push(error.reason().into());
            return result;
        }
    };
    if !(200..500).contains(&control) || control == 404 {
        result.status = "observed".into();
        return result;
    }
    let payload = format!("field={}", "A".repeat(MAX_FORM_BYTES.saturating_sub(6)));
    let probe = exchange_post(
        endpoint,
        "/",
        "application/x-www-form-urlencoded",
        payload.as_bytes(),
        deadline,
        active,
    );
    result.status = "observed".into();
    match probe {
        Ok((status, body)) => {
            result
                .details
                .entry("POST".into())
                .or_default()
                .push(format!("HTTP {status}"));
            // Risk only when control stayed non-error and the long POST diverges into error-class.
            if (200..400).contains(&control) && form_fuzz_error(status, &body) {
                result.status = "risk_indicator".into();
                result.severity = "medium".into();
            }
        }
        Err(error) => {
            result
                .details
                .entry("POST".into())
                .or_default()
                .push(error.reason().into());
        }
    }
    result
}

fn run_http_phpself_xss(
    endpoint: Endpoint<'_>,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let mut result = row(
        "native-http-phpself-xss",
        "PHP_SELF reflection fuzz indicator",
        "Control GET / then one GET with fixed PHP_SELF marker path; reflection only after a clean control",
    );
    let control_ok = match exchange_get(endpoint, "/", deadline, active) {
        Ok((status, body)) => {
            result
                .details
                .entry("Control".into())
                .or_default()
                .push(format!("HTTP {status}"));
            (200..400).contains(&status) && !phpself_xss_reflected(&body, PHPSELF_MARKER)
        }
        Err(error) => {
            result
                .details
                .entry("Control".into())
                .or_default()
                .push(error.reason().into());
            return result;
        }
    };
    let path = format!("/index.php/{PHPSELF_MARKER}");
    match exchange_get(endpoint, &path, deadline, active) {
        Ok((status, body)) => {
            result.status = "observed".into();
            result
                .details
                .entry("Probe".into())
                .or_default()
                .push(format!("HTTP {status}"));
            if control_ok && phpself_xss_reflected(&body, PHPSELF_MARKER) {
                result.status = "risk_indicator".into();
                result.severity = "medium".into();
            }
        }
        Err(Error::Cancelled) => result.status = "not_assessed".into(),
        Err(error) => {
            result
                .details
                .entry("Probe".into())
                .or_default()
                .push(error.reason().into());
        }
    }
    result
}

pub fn run_dns_fuzz(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() || !endpoint.is_unicast() || endpoint.address.port() != 53 {
        return Vec::new();
    }
    let mut result = row(
        "native-dns-fuzz",
        "DNS malformed query fuzz indicator",
        "One fixed malformed DNS query (512-byte cap); QR-bit response or silence",
    );
    let deadline =
        (Instant::now() + Duration::from_secs(3)).min(crate::native_wire::deadline(timeout));
    // Valid header + inconsistent label length (single packet, no loop).
    let mut packet = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    packet.push(255);
    packet.extend(b"cumo.invalid");
    packet.push(0);
    packet.extend([0, 1, 0, 1]);
    if packet.len() > MAX_DNS_BYTES {
        return vec![result];
    }
    match Datagram::connect(endpoint, deadline, active) {
        Ok(mut datagram) => {
            if datagram.send(&packet).is_ok() {
                match datagram.receive() {
                    Ok(reply) if dns_fuzz_reply_accepted(&reply) => {
                        result.status = "observed".into();
                        result
                            .details
                            .entry("Reply".into())
                            .or_default()
                            .push("DNS response with QR set".into());
                    }
                    Ok(_) => {
                        result.status = "observed".into();
                    }
                    Err(Error::Connection) => {
                        result.status = "observed".into();
                        result
                            .details
                            .entry("Reply".into())
                            .or_default()
                            .push("No response within budget".into());
                    }
                    Err(Error::Cancelled) => result.status = "not_assessed".into(),
                    Err(error) => {
                        result
                            .details
                            .entry("Reply".into())
                            .or_default()
                            .push(error.reason().into());
                    }
                }
            }
        }
        Err(error) => {
            result
                .details
                .entry("Connect".into())
                .or_default()
                .push(error.reason().into());
        }
    }
    vec![result]
}

pub fn run_dicom_store_fuzzer(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() || !endpoint.is_unicast() {
        return Vec::new();
    }
    let mut result = row(
        "native-dicom-store-fuzzer",
        "DICOM store fuzz indicator",
        "One malformed A-ASSOCIATE-RQ with inconsistent PDU length; association status only",
    );
    let deadline =
        (Instant::now() + Duration::from_secs(5)).min(crate::native_wire::deadline(timeout));
    // Type 1 (A-ASSOCIATE-RQ), declared length larger than payload.
    let pdu = vec![0x01, 0, 0, 0, 0x20, 0, 0x01, 0x00, 0x00, 0x01, 0x00];
    match Session::connect(endpoint, deadline, active) {
        Ok(mut session) => {
            if session.send(&pdu).is_ok() {
                result.status = "observed".into();
                match session.exact(6) {
                    Ok(header) if header.len() >= 2 => {
                        result
                            .details
                            .entry("Reply".into())
                            .or_default()
                            .push(format!("PDU type {}", header[0]));
                    }
                    Ok(_) => {}
                    Err(Error::Deadline) => {
                        result
                            .details
                            .entry("Reply".into())
                            .or_default()
                            .push("Silence within budget".into());
                    }
                    Err(error) => {
                        result
                            .details
                            .entry("Reply".into())
                            .or_default()
                            .push(error.reason().into());
                    }
                }
            }
        }
        Err(error) => {
            result
                .details
                .entry("Connect".into())
                .or_default()
                .push(error.reason().into());
        }
    }
    vec![result]
}

#[cfg(test)]
#[path = "native_fuzz_checks_tests.rs"]
mod tests;
