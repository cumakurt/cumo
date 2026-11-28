// SPDX-License-Identifier: AGPL-3.0-only
//! Fixtures for stored-XSS confirmation. Pure ledger tests run everywhere; the end-to-end
//! gates require an installed Chromium because confirmation uses the isolated execution oracle.
use super::stored_xss::{
    CandidateObservation, Confidence, Observation, Outcome, Restoration, Row, StoredXss,
    TestObservation, WriteObservation,
};
use super::*;
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Stored,
    NotStored,
    RestorationFail,
    OneMarker,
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
        let stored = Arc::new(Mutex::new(String::new()));
        let slot = stored.clone();
        let worker = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(30);
            let mut paths = Vec::new();
            let mut payload_seen = 0usize;
            while !stop.load(Ordering::Acquire) && Instant::now() < deadline {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut bytes = Vec::new();
                while bytes.len() < 65536 && !bytes.windows(4).any(|w| w == b"\r\n\r\n") {
                    let mut block = [0u8; 1024];
                    let read = stream.read(&mut block).unwrap_or(0);
                    if read == 0 {
                        break;
                    }
                    bytes.extend_from_slice(&block[..read]);
                }
                let head_end = bytes
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .map(|index| index + 4)
                    .unwrap_or(bytes.len());
                let head = String::from_utf8_lossy(&bytes[..head_end]).into_owned();
                let request_line = head.lines().next().unwrap_or("").to_owned();
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_owned();
                let path = parts.next().unwrap_or("/").to_owned();
                paths.push(format!("{method} {path}"));
                let length = head
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .and_then(|value| value.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                while bytes.len() < head_end + length {
                    let mut block = [0u8; 1024];
                    let read = stream.read(&mut block).unwrap_or(0);
                    if read == 0 {
                        break;
                    }
                    bytes.extend_from_slice(&block[..read]);
                }
                let body = String::from_utf8_lossy(&bytes[head_end..]).into_owned();
                let mut status = "200 Fixture".to_owned();
                if method == "POST" && path == "/comments" {
                    let value = body
                        .split_once("body=")
                        .map(|(_, rest)| decode(rest.split('&').next().unwrap_or("")))
                        .unwrap_or_default();
                    let is_payload = value.contains("cumoXss");
                    if is_payload {
                        payload_seen += 1;
                        let write = match mode {
                            Mode::Stored | Mode::RestorationFail => true,
                            Mode::OneMarker => payload_seen == 1,
                            Mode::NotStored => false,
                        };
                        if write {
                            *slot.lock().unwrap() = value;
                        }
                    } else if mode == Mode::RestorationFail {
                        status = "500 Fixture Error".to_owned();
                    } else {
                        *slot.lock().unwrap() = value;
                    }
                }
                let response_body = if path == "/comments" {
                    let value = slot.lock().unwrap().clone();
                    if value.is_empty() {
                        "<html><body><div>stable page</div></body></html>".into()
                    } else {
                        format!("<html><body><div>{value}</div></body></html>")
                    }
                } else {
                    "<html><body><a href='/comments'>comments</a></body></html>".into()
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                    response_body.len()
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
            host: "127.0.0.1",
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
        self.done.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(byte) => {
                        out.push(byte);
                        index += 3;
                    }
                    Err(_) => {
                        out.push(bytes[index]);
                        index += 1;
                    }
                }
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn fixture(disposable: bool, restore: bool) -> super::stored_xss::Fixture {
    let mut value = serde_json::json!({
        "read_path": "/comments",
        "permit": {
            "path": "/comments",
            "encoding": "form",
            "fields": {"body": null, "csrf": "fixed-token"}
        },
        "payload_field": "body",
        "disposable": disposable,
    });
    if restore {
        value["restoration"] = serde_json::json!([{
            "method": "post",
            "path": "/comments",
            "body": {"encoding": "form", "fields": {"body": "restored"}}
        }]);
    }
    serde_json::from_value(value).unwrap()
}

fn config(fixture: super::stored_xss::Fixture) -> Config {
    Config {
        enabled: true,
        max_pages: 1,
        max_requests: 14,
        max_seconds: 30,
        stored_xss_checks: true,
        max_stored_xss_checks: 1,
        stored_xss_fixtures: vec![fixture],
        ..Default::default()
    }
}

fn run_fixture(mode: Mode, config: &Config) -> Report {
    let server = Server::new(mode);
    let report = run(server.endpoint(), "/", true, "", config, &mut || true);
    let paths = server.finish();
    assert_eq!(
        paths.len(),
        report.requests,
        "every counted request reached the fixture"
    );
    report
}

#[test]
fn config_requires_anonymous_fresh_fixtures_and_sufficient_budgets() {
    let _serial = crate::chromium::serial_test_guard();
    let valid = config(fixture(false, true));
    valid.validate().unwrap();
    let mut disabled = valid.clone();
    disabled.enabled = false;
    assert!(disabled.validate().is_err());
    let mut missing = valid.clone();
    missing.stored_xss_fixtures.clear();
    assert!(missing.validate().is_err());
    let mut fixtures_without_flag = valid.clone();
    fixtures_without_flag.stored_xss_checks = false;
    assert!(fixtures_without_flag.validate().is_err());
    let mut short = valid.clone();
    short.max_requests = 9;
    assert!(short.validate().is_err());
    let mut excessive = valid.clone();
    excessive.max_stored_xss_checks = 5;
    assert!(excessive.validate().is_err());
    let mut invalid = valid;
    invalid.stored_xss_fixtures = vec![fixture(false, false)];
    assert!(invalid.validate().is_err());
}

#[test]
fn duplicate_fixture_identity_is_rejected() {
    let _serial = crate::chromium::serial_test_guard();
    let first = fixture(false, true);
    let second = first.clone();
    let mut config = config(first.clone());
    config.max_stored_xss_checks = 2;
    config.stored_xss_fixtures = vec![first, second];
    config.max_requests = 1 + 8 * config.stored_xss_fixtures.len() + 2;
    config.max_bytes = 32768 * (config.stored_xss_fixtures.len() + 3);
    assert!(config.validate().is_err());
    // A different write path gives the row a distinct finding identity.
    if let Some(fixture) = config.stored_xss_fixtures.get_mut(1) {
        fixture.permit.path = "/comments/other".into();
    }
    config.validate().unwrap();
}

#[test]
fn declared_fixture_outside_the_selected_subtree_is_not_probed() {
    let _serial = crate::chromium::serial_test_guard();
    let server = Server::new(Mode::Stored);
    let report = run(
        server.endpoint(),
        "/app",
        true,
        "",
        &config(fixture(false, true)),
        &mut || true,
    );
    let paths = server.finish();
    assert!(!paths.iter().any(|path| path.starts_with("POST")));
    report.validate().unwrap();
    let section = report.stored_xss.as_ref().unwrap();
    assert_eq!(section.candidates, 1);
    assert_eq!(section.omitted, 1);
    assert!(section.rows.is_empty());
    assert_eq!(report.coverage.maintenance_requests, 0);
}

#[test]
fn disabled_family_adds_no_wire_report_state() {
    let _serial = crate::chromium::serial_test_guard();
    let report = run_fixture(
        Mode::NotStored,
        &Config {
            enabled: true,
            ..Default::default()
        },
    );
    report.validate().unwrap();
    assert!(report.stored_xss.is_none());
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("\"stored_xss\":")
    );
    assert_eq!(report.coverage.maintenance_requests, 0);
    let encoded = serde_json::to_value(Config {
        enabled: true,
        ..Default::default()
    })
    .unwrap();
    assert!(encoded.get("stored_xss_checks").is_none());
    assert!(encoded.get("stored_xss_fixtures").is_none());
}

fn plain() -> Observation {
    Observation {
        status: 200,
        body_hash: Some(crate::operations::hash(b"stable")),
        length: 6,
        complete: true,
        marker_present: false,
        oracle_fired: false,
    }
}

fn executed() -> TestObservation {
    TestObservation {
        write: WriteObservation {
            status: 200,
            length: 5,
            complete: true,
            attempts: 1,
        },
        read: Observation {
            status: 200,
            body_hash: Some(crate::operations::hash(b"read-back")),
            length: 9,
            complete: true,
            marker_present: true,
            oracle_fired: true,
        },
    }
}

#[test]
fn forged_confirmed_section_is_rejected_without_a_browser() {
    let _serial = crate::chromium::serial_test_guard();
    let row = Row::assess(
        "/comments",
        "/comments",
        "body",
        &CandidateObservation {
            baseline: Some(plain()),
            control: Some(plain()),
            tests: vec![executed(), executed()],
            restoration: Some(Restoration::Succeeded),
        },
    );
    let ledger = StoredXss {
        candidates: 1,
        evaluated: 1,
        omitted: 0,
        confirmed: 1,
        rows: vec![row],
    };
    ledger.validate(|_| true).unwrap();
    let mut forged = ledger.clone();
    forged.rows[0].tests[1].read.oracle_fired = false;
    assert!(forged.validate(|_| true).is_err());
    let mut forged = ledger.clone();
    forged.rows[0].restoration = Restoration::Failed;
    assert!(forged.validate(|_| true).is_err());
    let mut forged = ledger;
    forged.confirmed = 0;
    assert!(forged.validate(|_| true).is_err());
}

#[test]
fn stored_marker_execution_confirms_with_succeeded_restoration() {
    let _serial = crate::chromium::serial_test_guard();
    let report = run_fixture(Mode::Stored, &config(fixture(false, true)));
    report.validate().unwrap();
    let section = report.stored_xss.as_ref().unwrap();
    assert_eq!(section.candidates, 1);
    assert_eq!(section.evaluated, 1);
    assert_eq!(section.confirmed, 1);
    let row = &section.rows[0];
    assert_eq!(row.outcome, Outcome::StoredExecuted);
    assert_eq!(row.confidence, Confidence::Confirmed);
    assert_eq!(row.restoration, Restoration::Succeeded);
    assert_eq!(row.placement, Placement::Form);
    assert_eq!(row.tests.len(), 2);
    assert!(row.tests.iter().all(|test| test.write.attempts == 1
        && test.read.marker_present
        && test.read.oracle_fired));
    let exchange = row.http_exchange.as_ref().expect("bounded write exchange");
    assert_eq!(exchange.method, "POST");
    assert_eq!(exchange.path, "/comments");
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
    assert!(encoded.contains("succeeded"));
}

#[test]
fn disposable_fixture_confirms_without_restoration() {
    let _serial = crate::chromium::serial_test_guard();
    let report = run_fixture(Mode::Stored, &config(fixture(true, false)));
    report.validate().unwrap();
    let row = &report.stored_xss.as_ref().unwrap().rows[0];
    assert_eq!(row.outcome, Outcome::StoredExecuted);
    assert_eq!(row.restoration, Restoration::Disposable);
}

#[test]
fn failed_restoration_is_never_confirmed() {
    let _serial = crate::chromium::serial_test_guard();
    let report = run_fixture(Mode::RestorationFail, &config(fixture(false, true)));
    report.validate().unwrap();
    let section = report.stored_xss.as_ref().unwrap();
    assert_eq!(section.confirmed, 0);
    let row = &section.rows[0];
    assert_eq!(row.outcome, Outcome::RestorationRequired);
    assert_eq!(row.confidence, Confidence::Unconfirmed);
    assert_eq!(row.restoration, Restoration::Failed);
}

#[test]
fn unstored_payload_is_not_confirmed() {
    let _serial = crate::chromium::serial_test_guard();
    let report = run_fixture(Mode::NotStored, &config(fixture(false, true)));
    report.validate().unwrap();
    let section = report.stored_xss.as_ref().unwrap();
    assert_eq!(section.confirmed, 0);
    assert_eq!(section.rows[0].outcome, Outcome::NotStored);
}

#[test]
fn one_stored_marker_is_partial_only() {
    let _serial = crate::chromium::serial_test_guard();
    let report = run_fixture(Mode::OneMarker, &config(fixture(false, true)));
    report.validate().unwrap();
    let section = report.stored_xss.as_ref().unwrap();
    assert_eq!(section.confirmed, 0);
    assert_eq!(section.rows[0].outcome, Outcome::PartialExecution);
    assert_eq!(section.rows[0].confidence, Confidence::Unconfirmed);
}

#[test]
fn confirmed_row_becomes_a_high_severity_cwe79_web_finding() {
    let _serial = crate::chromium::serial_test_guard();
    let server = Server::new(Mode::Stored);
    let port = server.address.port();
    let report = run(
        server.endpoint(),
        "/",
        true,
        "",
        &config(fixture(true, false)),
        &mut || true,
    );
    server.finish();
    report.validate().unwrap();
    let mut service: crate::model::Service = serde_json::from_value(serde_json::json!({
        "port": port, "protocol":"TCP", "name":"HTTP", "basis":"observed", "evidence":"fixture"
    }))
    .unwrap();
    service.fingerprint.web_scans.push(report);
    let first = findings("127.0.0.1", &service);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].finding_type, "web_stored_xss");
    assert_eq!(first[0].severity, "high");
    assert_eq!(
        first[0].references,
        ["https://cwe.mitre.org/data/definitions/79.html"]
    );
    assert!(first[0].evidence.contains("not proof of data access"));
    assert!(!first[0].evidence.contains("cumoXss"));
}
