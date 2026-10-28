// SPDX-License-Identifier: AGPL-3.0-only
use crate::{
    native_http_exploit_wire::exchange_get,
    native_wire::{Endpoint, Session},
    protocol_checks::ResultRow,
};
use std::time::{Duration, Instant};

pub fn form_fuzz_error(status: u16, body: &[u8]) -> bool {
    status == 500
        || body.is_empty()
        || std::str::from_utf8(body).ok().is_some_and(|t| {
            let l = t.to_ascii_lowercase();
            l.contains("server error") || l.contains("sql error")
        })
}

pub fn phpself_xss_reflected(body: &[u8], marker: &str) -> bool {
    std::str::from_utf8(body).ok().is_some_and(|t| t.contains(marker))
}

pub fn dns_fuzz_reply_accepted(reply: &[u8]) -> bool {
    reply.len() >= 12 && reply.get(2..4) == Some(&[0x81, 0x80])
}

pub fn run_http(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let mut rows = Vec::new();
    rows.extend(run_http_form_fuzzer(endpoint, timeout, active));
    rows.extend(run_http_phpself_xss(endpoint, timeout, active));
    rows
}

pub fn run_http_form_fuzzer(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let mut row = ResultRow {
        id: "native-http-form-fuzzer".into(),
        title: "HTTP form fuzz".into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: "One 4096-byte POST after control".into(),
        recommendation: "Validate limits".into(),
        ..Default::default()
    };
    if !active() || !endpoint.is_unicast() {
        return vec![];
    }
    let deadline =
        (Instant::now() + Duration::from_secs(2)).min(crate::native_wire::deadline(timeout));
    let Ok((cs, _, cb)) = exchange_get(endpoint, "/", None, None, deadline, active) else {
        return vec![row];
    };
    if form_fuzz_error(cs, cb.as_slice()) {
        return vec![row];
    }
    let body = format!("cumo_field={}", "A".repeat(4096));
    let host = crate::targets::authority(endpoint.host);
    let Ok(mut session) = Session::connect(endpoint, deadline, active) else {
        return vec![row];
    };
    let wire = format!(
        "POST / HTTP/1.1\r\nHost: {host}:{}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        endpoint.address.port(),
        body.len()
    );
    if session.send(wire.as_bytes()).is_ok() {
        if let Ok(head) = crate::native_http::read_stream_head(&mut session) {
            if let Some(meta) = crate::native_http::response_head(&head) {
                row.status = "observed".into();
                if meta.status == 500 {
                    row.status = "risk_indicator".into();
                    row.severity = "low".into();
                }
            }
        }
    }
    vec![row]
}

pub fn run_http_phpself_xss(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let marker = "cumo_phpself_xss";
    let path = format!("/index.php/{marker}");
    let mut row = ResultRow {
        id: "native-http-phpself-xss".into(),
        title: "PHP_SELF XSS".into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: "One marker GET".into(),
        recommendation: "Encode output".into(),
        ..Default::default()
    };
    if !active() || !endpoint.is_unicast() {
        return vec![];
    }
    let deadline =
        (Instant::now() + Duration::from_secs(2)).min(crate::native_wire::deadline(timeout));
    let Ok((status, _, body)) = exchange_get(endpoint, &path, None, None, deadline, active) else {
        return vec![row];
    };
    row.status = "observed".into();
    if status == 200 && phpself_xss_reflected(body.as_slice(), marker) {
        row.status = "risk_indicator".into();
        row.severity = "medium".into();
    }
    vec![row]
}

pub fn run_dns_fuzz(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let mut row = ResultRow {
        id: "native-dns-fuzz".into(),
        title: "DNS fuzz".into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: "One malformed query".into(),
        recommendation: "Harden DNS".into(),
        ..Default::default()
    };
    if !active() || !endpoint.is_unicast() {
        return vec![];
    }
    let packet: [u8; 22] = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, b'w',
        b'w', b'w', 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01,
    ];
    let Ok(mut session) = Session::connect(endpoint, crate::native_wire::deadline(timeout), active) else {
        return vec![row];
    };
    if session.send(&packet).is_ok() {
        row.status = "observed".into();
        if dns_fuzz_reply_accepted(&session.chunk(512).unwrap_or_default()) {
            row.details.insert("Reply".into(), vec!["Header".into()]);
        }
    }
    vec![row]
}

pub fn run_dicom_store_fuzzer(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let mut row = ResultRow {
        id: "native-dicom-store-fuzzer".into(),
        title: "DICOM store fuzz".into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: "One store transport".into(),
        recommendation: "Restrict C-STORE".into(),
        ..Default::default()
    };
    if !active() || !endpoint.is_unicast() {
        return vec![];
    }
    if let Some(base) = crate::native_dicom_store_inject::run(endpoint, timeout, active).first() {
        row.status = base.status.clone();
    }
    vec![row]
}
