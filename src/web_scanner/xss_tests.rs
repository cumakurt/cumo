// SPDX-License-Identifier: AGPL-3.0-only
//! Deterministic and loopback/Chromium gates for execution-backed XSS confirmation.
#![allow(clippy::type_complexity)]

use super::xss::{CandidateObservation, Confidence, Observation, Outcome, Row, Xss};
use super::*;
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    ExecuteData,
    ScriptString,
    AttributeOnly,
    Escaped,
    Csp,
    Dom,
    OneMarker,
    Stable,
    Encoded,
    ReflectAll,
}

struct Server {
    address: std::net::SocketAddr,
    done: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<Vec<String>>>,
}

impl Server {
    fn new(mode: Mode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let stop = done.clone();
        let worker = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(20);
            let mut paths = Vec::new();
            while !stop.load(Ordering::Acquire) && Instant::now() < deadline {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                let mut bytes = Vec::new();
                while bytes.len() < 4096 && !bytes.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    if stream.read(&mut byte).unwrap_or(0) == 0 {
                        break;
                    }
                    bytes.extend(byte);
                }
                let request = String::from_utf8_lossy(&bytes).into_owned();
                let path = request
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/")
                    .to_owned();
                paths.push(path.clone());
                let value = path
                    .split_once('?')
                    .and_then(|(_, query)| query.split('&').next())
                    .and_then(|part| part.split_once('='))
                    .map(|(_, value)| decode(value))
                    .unwrap_or_default();
                let payload = value.contains("cumoXss(");
                let (body, csp) = match mode {
                    Mode::ExecuteData => (
                        if payload {
                            format!("<html><body><div>{value}</div></body></html>")
                        } else {
                            stable()
                        },
                        false,
                    ),
                    Mode::ScriptString => (
                        if payload {
                            format!("<html><body><script>var v=\"{value}\";</script></body></html>")
                        } else {
                            stable()
                        },
                        false,
                    ),
                    Mode::AttributeOnly => (
                        if payload {
                            format!("<html><body><input value=\"{value}\"></body></html>")
                        } else {
                            stable()
                        },
                        false,
                    ),
                    Mode::Escaped => (
                        if payload {
                            format!("<html><body><div>{}</div></body></html>", escape(&value))
                        } else {
                            stable()
                        },
                        false,
                    ),
                    Mode::Csp => (
                        if payload {
                            format!("<html><body><div>{value}</div></body></html>")
                        } else {
                            stable()
                        },
                        true,
                    ),
                    Mode::Dom => (dom_body(), false),
                    Mode::OneMarker => (
                        if value.starts_with("\"><") {
                            format!("<html><body><div>{value}</div></body></html>")
                        } else {
                            stable()
                        },
                        false,
                    ),
                    Mode::Stable => (stable(), false),
                    Mode::ReflectAll => (
                        format!("<html><body><div>{value}</div></body></html>"),
                        false,
                    ),
                    Mode::Encoded => (
                        if payload {
                            format!("<html><body><div>{value}</div></body></html>")
                        } else {
                            stable()
                        },
                        false,
                    ),
                };
                let encoding = if mode == Mode::Encoded {
                    "Content-Encoding: gzip\r\n"
                } else {
                    ""
                };
                let security = if csp {
                    "Content-Security-Policy: script-src 'none'\r\n"
                } else {
                    ""
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n{security}{encoding}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
            }
            paths
        });
        Self {
            address,
            done,
            worker: Some(worker),
        }
    }

    fn endpoint(&self) -> Endpoint<'static> {
        Endpoint {
            address: self.address,
            host: "localhost",
            interface: "",
            tls: false,
        }
    }

    fn finish(mut self) -> Vec<String> {
        self.done.store(true, Ordering::Release);
        self.worker.take().unwrap().join().unwrap()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            self.done.store(true, Ordering::Release);
            let _ = worker.join();
        }
    }
}

fn stable() -> String {
    "<html>stable page</html>".into()
}

fn dom_body() -> String {
    "<html><body><div id=\"out\"></div><script>const v=new URLSearchParams(location.search).get(\"q\")||\"\";document.getElementById(\"out\").innerHTML=v;</script></body></html>".into()
}

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or("");
            if let Ok(byte) = u8::from_str_radix(hex, 16) {
                out.push(byte);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn config(checks: usize, requests: usize) -> Config {
    Config {
        enabled: true,
        max_pages: 1,
        max_requests: requests,
        max_seconds: 30,
        max_bytes: 262144,
        xss_execution_checks: true,
        max_xss_execution_checks: checks,
        ..Default::default()
    }
}

fn run_fixture_with_paths(mode: Mode, config: &Config) -> (Report, Vec<String>) {
    let server = Server::new(mode);
    let report = super::run(
        server.endpoint(),
        "/search?q=seed",
        true,
        "",
        config,
        &mut || true,
    );
    (report, server.finish())
}

fn run_fixture(mode: Mode, config: &Config) -> Report {
    run_fixture_with_paths(mode, config).0
}

#[test]
fn config_requires_anonymous_fresh_discovery_and_a_bounded_limit() {
    let _serial = crate::chromium::serial_test_guard();
    let valid = config(1, 12);
    valid.validate().unwrap();
    let mut disabled = valid.clone();
    disabled.enabled = false;
    assert!(disabled.validate().is_err());
    let mut lower = valid.clone();
    lower.max_requests = 4;
    assert!(lower.validate().is_err());
    let mut unlimited = valid;
    unlimited.max_xss_execution_checks = 5;
    assert!(unlimited.validate().is_err());
}

#[test]
fn disabled_family_adds_no_wire_report_state() {
    let _serial = crate::chromium::serial_test_guard();
    let report = run_fixture(
        Mode::Stable,
        &Config {
            enabled: true,
            max_pages: 1,
            max_requests: 4,
            ..Default::default()
        },
    );
    report.validate().unwrap();
    assert!(report.xss.is_none());
    assert!(!serde_json::to_string(&report).unwrap().contains("\"xss\""));
    assert_eq!(report.coverage.maintenance_requests, 0);
}

#[test]
fn budget_and_cancellation_omissions_are_representable_and_recomputed() {
    let _serial = crate::chromium::serial_test_guard();
    let omitted = Xss {
        candidates: 2,
        evaluated: 0,
        omitted: 2,
        confirmed: 0,
        rows: vec![],
    };
    omitted.validate(|_| true).unwrap();
    let mut mismatch = omitted.clone();
    mismatch.candidates = 3;
    assert!(mismatch.validate(|_| true).is_err());
    let mut confirmed = omitted;
    confirmed.confirmed = 1;
    assert!(confirmed.validate(|_| true).is_err());
}

fn confirmed_row(path: &str, name: &str) -> Row {
    let plain = Observation {
        status: 200,
        body_hash: Some(crate::operations::hash(b"stable")),
        length: 6,
        complete: true,
        payload_present: false,
        context: None,
        oracle_fired: false,
        csp_violation: false,
    };
    Row::assess(
        path,
        name,
        &CandidateObservation {
            baseline: Some(plain.clone()),
            control: Some(plain),
            tests: vec![
                Observation {
                    status: 200,
                    body_hash: Some(crate::operations::hash(b"attribute")),
                    length: 9,
                    complete: true,
                    payload_present: true,
                    context: Some(super::markup::Context::Attribute),
                    oracle_fired: true,
                    csp_violation: false,
                },
                Observation {
                    status: 200,
                    body_hash: Some(crate::operations::hash(b"tag")),
                    length: 3,
                    complete: true,
                    payload_present: true,
                    context: Some(super::markup::Context::ElementMarkup),
                    oracle_fired: true,
                    csp_violation: false,
                },
            ],
        },
    )
}

/// The publication stage only releases an actionable finding that retains its
/// own bounded exchange, so the fixture row carries one exactly as the scanner
/// would attach it after observing the execution round.
fn exchange_for(path: &str) -> crate::model::HttpExchange {
    crate::model::HttpExchange {
        method: "GET".into(),
        path: path.into(),
        request_headers: vec![("user-agent".into(), "Cumo/0.1".into())],
        status: 200,
        response_headers: vec![("content-type".into(), "text/html".into())],
        response_sha256: crate::operations::hash(b"search page"),
        response_length: 11,
        truncated: false,
        ..Default::default()
    }
}

fn report_with(mut row: Row) -> Report {
    row.http_exchange = Some(exchange_for("/search?q=<redacted>"));
    let mut report: Report = serde_json::from_value(serde_json::json!({
        "version": 3,
        "assessed_at": 1,
        "origin": "http://localhost:8080",
        "root": "",
        "status": "complete",
        "requests": 4,
        "bytes": 100,
        "blocked": 0,
        "pages": [],
        "surfaces": [],
        "limitations": [],
        "coverage": {"maintenance_requests": 4, "maintenance_bytes": 100}
    }))
    .unwrap();
    report.xss = Some(Xss {
        candidates: 1,
        evaluated: 1,
        omitted: 0,
        confirmed: 1,
        rows: vec![row],
    });
    report
}

#[test]
fn forged_confirmed_rows_are_rejected_by_report_validation() {
    let _serial = crate::chromium::serial_test_guard();
    let report = report_with(confirmed_row("/search", "q"));
    report.validate().unwrap();
    let mut forged = report.clone();
    forged.xss.as_mut().unwrap().rows[0].tests[1].oracle_fired = false;
    assert!(forged.validate().is_err());
    let mut hash = report.clone();
    hash.xss.as_mut().unwrap().rows[0].evidence_hash = "short".into();
    assert!(hash.validate().is_err());
    let mut out_of_scope = report;
    out_of_scope.root = "/app".into();
    assert!(out_of_scope.validate().is_err());
}

#[test]
fn confirmed_row_becomes_a_finding_with_stable_identity_and_no_payload_leak() {
    let _serial = crate::chromium::serial_test_guard();
    let report = report_with(confirmed_row("/search", "q"));
    report.validate().unwrap();
    let mut service: crate::model::Service = serde_json::from_value(serde_json::json!({
        "port": 8080, "protocol":"TCP", "name":"HTTP", "basis":"observed", "evidence":"fixture"
    }))
    .unwrap();
    service.fingerprint.web_scans.push(report);
    let first = findings("localhost", &service);
    assert_eq!(first.len(), 1);
    let finding = &first[0];
    assert_eq!(finding.finding_type, "web_xss_execution");
    assert_eq!(finding.confidence, "verified_xss_execution");
    assert_eq!(finding.severity, "medium");
    assert_eq!(
        finding.references,
        ["https://cwe.mitre.org/data/definitions/79.html"]
    );
    assert!(finding.title.contains("Script execution observed"));
    assert!(finding.evidence.contains("isolated browser"));
    assert!(finding.evidence.contains("no data extraction"));
    assert!(!finding.evidence.contains("cumoXss"));
    assert!(!finding.evidence.contains("<img"));
    let repeated = findings("localhost", &service);
    assert_eq!(
        (first[0].id.clone(), first[0].rule_id.clone()),
        (repeated[0].id.clone(), repeated[0].rule_id.clone())
    );
    assert!(finding.id.contains(":web-xss-execution-"));
    let mut task: crate::model::Task = serde_json::from_value(serde_json::json!({
        "id":"fixture","name":"Fixture","targets":"localhost","exclusions":"","ports":"80","status":"completed",
        "created_at":1,"scheduled_at":0,"finished_at":null,"checked":0,"total":0,"assets":[],"findings":[],"error":null
    }))
    .unwrap();
    task.assets.push(crate::model::Asset {
        host: "localhost".into(),
        services: vec![service],
        notes: String::new(),
        tags: String::new(),
        discovery: Default::default(),
    });
    task.findings = first;
    let contexts = crate::web_findings::contexts(&task);
    assert_eq!(contexts.len(), 1);
    let encoded = serde_json::to_value(&contexts).unwrap();
    assert_eq!(encoded[0]["source"], "cumo");
    assert_eq!(encoded[0]["category"], "web_check");
}

#[test]
fn policy_fingerprint_tracks_xss_execution_independently() {
    let _serial = crate::chromium::serial_test_guard();
    let base = config(1, 12);
    let other = Config {
        xss_execution_checks: false,
        ..base.clone()
    };
    assert_ne!(policy::fingerprint(&base), policy::fingerprint(&other));
    let limit = Config {
        max_xss_execution_checks: 2,
        ..base.clone()
    };
    assert_ne!(policy::fingerprint(&base), policy::fingerprint(&limit));
}

#[test]
fn reflected_payload_execution_confirms_in_the_isolated_browser() {
    let _serial = crate::chromium::serial_test_guard();
    let report = run_fixture(Mode::ExecuteData, &config(1, 12));
    report.validate().unwrap();
    let xss = report.xss.as_ref().unwrap();
    assert_eq!(xss.candidates, 1);
    assert_eq!(xss.evaluated, 1);
    assert_eq!(xss.omitted, 0);
    assert_eq!(xss.confirmed, 1);
    let row = &xss.rows[0];
    assert_eq!(row.outcome, Outcome::Executed);
    assert_eq!(row.confidence, Confidence::Confirmed);
    assert_eq!(row.tests.len(), 2);
    assert!(row.tests.iter().all(|test| test.oracle_fired));
    assert!(row.tests.iter().all(|test| test.payload_present));
    assert_eq!(row.oracle_observations, 2);
    let exchange = row
        .http_exchange
        .as_ref()
        .expect("bounded execution exchange");
    assert_eq!(exchange.method, "GET");
    assert_eq!(exchange.path, "/search?q=<redacted>");
    assert!((100..=599).contains(&exchange.status));
    assert_eq!(exchange.response_sha256.len(), 64);
    assert!(
        exchange
            .response_sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    );
    let encoded_exchange = serde_json::to_string(exchange).unwrap();
    assert!(!encoded_exchange.contains("cumoXss"));
    assert!(!encoded_exchange.contains("<img"));
    let encoded = serde_json::to_string(&report).unwrap();
    assert!(!encoded.contains("cumoXss"));
    assert!(!encoded.contains("<img"));
}

#[test]
fn element_context_targeted_round_confirms_only_through_the_oracle() {
    let _serial = crate::chromium::serial_test_guard();
    let (report, paths) = run_fixture_with_paths(Mode::ExecuteData, &config(2, 12));
    report.validate().unwrap();
    let values = paths
        .iter()
        .filter_map(|path| path.split_once('?'))
        .filter_map(|(_, query)| query.split('&').next())
        .filter_map(|part| part.split_once('='))
        .map(|(_, value)| decode(value))
        .collect::<Vec<_>>();
    // An executable element position selects the alternative-tag family.
    assert!(
        values
            .iter()
            .any(|value| value.starts_with("<svg") || value.starts_with("<details")),
        "expected alternative element payloads, recorded values: {values:?}"
    );
    let row = &report.xss.as_ref().unwrap().rows[0];
    assert_eq!(row.context, Some(super::markup::Context::ElementMarkup));
    assert_eq!(row.tests.len(), 2);
    // Both alternative elements are reflected as markup and fire in the renderer, so the
    // row is confirmed only because the oracle recorded both exact markers.
    assert_eq!(row.oracle_observations, 2);
    assert_eq!(row.confidence, Confidence::Confirmed);
}

#[test]
fn script_string_reflection_selects_the_targeted_payload_shape() {
    let _serial = crate::chromium::serial_test_guard();
    // The targeted round needs the two-payload budget, so ask for two checks.
    let (report, paths) = run_fixture_with_paths(Mode::ScriptString, &config(2, 12));
    report.validate().unwrap();
    let values = paths
        .iter()
        .filter_map(|path| path.split_once('?'))
        .filter_map(|(_, query)| query.split('&').next())
        .filter_map(|part| part.split_once('='))
        .map(|(_, value)| decode(value))
        .collect::<Vec<_>>();
    let targeted = values.iter().filter(|value| {
        (value.starts_with("\";") || value.starts_with("';"))
            && value.contains("cumoXss(")
            && value.ends_with(";//")
    });
    // The first round only sees the legacy element/attribute shapes, which cannot execute
    // inside a JavaScript string literal. The classified script-string context must trigger
    // the targeted quote-breakout pair.
    assert!(
        targeted.count() == 2,
        "expected both script-string payloads, recorded values: {values:?}"
    );
    let row = &report.xss.as_ref().unwrap().rows[0];
    assert_eq!(row.context, Some(super::markup::Context::ScriptString));
    assert_eq!(row.tests.len(), 2);
    // The fixture quotes the literal with double quotes, so only the double-quote breakout
    // fires. Confirmation needs BOTH independent oracle markers; reflection and a single
    // marker always stay unconfirmed.
    assert!(row.oracle_observations <= 1);
    assert_ne!(row.confidence, Confidence::Confirmed);
}

#[test]
fn dom_execution_without_server_reflection_confirms() {
    let _serial = crate::chromium::serial_test_guard();
    let report = run_fixture(Mode::Dom, &config(1, 12));
    report.validate().unwrap();
    let row = &report.xss.as_ref().unwrap().rows[0];
    assert_eq!(row.outcome, Outcome::DomExecuted);
    assert_eq!(row.confidence, Confidence::Confirmed);
    assert!(row.tests.iter().all(|test| !test.payload_present));
    assert_eq!(row.oracle_observations, 2);
}

#[test]
fn csp_blocked_execution_is_unconfirmed() {
    let _serial = crate::chromium::serial_test_guard();
    let report = run_fixture(Mode::Csp, &config(1, 12));
    report.validate().unwrap();
    let xss = report.xss.as_ref().unwrap();
    assert_eq!(xss.confirmed, 0);
    let row = &xss.rows[0];
    assert_eq!(row.outcome, Outcome::BlockedCsp);
    assert_eq!(row.confidence, Confidence::Unconfirmed);
    assert!(row.csp_observations >= 1);
    assert_eq!(row.oracle_observations, 0);
}

#[test]
fn attribute_only_reflection_is_unconfirmed() {
    let _serial = crate::chromium::serial_test_guard();
    let report = run_fixture(Mode::AttributeOnly, &config(1, 12));
    report.validate().unwrap();
    let xss = report.xss.as_ref().unwrap();
    assert_eq!(xss.confirmed, 0);
    let row = &xss.rows[0];
    // The added quote/attribute context detail makes both reflected payload positions
    // classify as executable attribute values; with only the breakout marker firing this is
    // now the one-of-two `partial_execution` near-miss rather than the generic `reflected`.
    assert_eq!(row.outcome, Outcome::PartialExecution);
    assert_eq!(row.confidence, Confidence::Unconfirmed);
    assert_eq!(row.oracle_observations, 1);
}

#[test]
fn escaped_reflection_is_unconfirmed() {
    let _serial = crate::chromium::serial_test_guard();
    let report = run_fixture(Mode::Escaped, &config(1, 12));
    report.validate().unwrap();
    let xss = report.xss.as_ref().unwrap();
    assert_eq!(xss.confirmed, 0);
    let row = &xss.rows[0];
    assert_eq!(row.outcome, Outcome::NotReflected);
    assert!(row.tests.iter().all(|test| !test.payload_present));
}

#[test]
fn one_of_two_markers_never_confirms() {
    let _serial = crate::chromium::serial_test_guard();
    let report = run_fixture(Mode::OneMarker, &config(1, 12));
    report.validate().unwrap();
    let xss = report.xss.as_ref().unwrap();
    assert_eq!(xss.confirmed, 0);
    let row = &xss.rows[0];
    assert_eq!(row.oracle_observations, 1);
    assert_ne!(row.confidence, Confidence::Confirmed);
}

#[test]
fn unstable_controls_never_confirm() {
    let _serial = crate::chromium::serial_test_guard();
    let report = run_fixture(Mode::ReflectAll, &config(1, 12));
    report.validate().unwrap();
    let xss = report.xss.as_ref().unwrap();
    assert_eq!(xss.confirmed, 0);
    let row = &xss.rows[0];
    assert_eq!(row.outcome, Outcome::Unstable);
    assert_eq!(row.confidence, Confidence::Inconclusive);
}

#[test]
fn encoded_body_never_confirms() {
    let _serial = crate::chromium::serial_test_guard();
    let report = run_fixture(Mode::Encoded, &config(1, 12));
    report.validate().unwrap();
    let xss = report.xss.as_ref().unwrap();
    assert_eq!(xss.confirmed, 0);
    assert_ne!(xss.rows[0].confidence, Confidence::Confirmed);
}
