// SPDX-License-Identifier: AGPL-3.0-only
//! Deterministic loopback fixtures for CRLF/header-injection verification.
use super::crlf::{Confidence, Outcome};
use super::*;
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Stable,
    InjectedHeader,
    OneInjected,
    EchoOnly,
    Unstable,
    Encoded,
    HeaderInBaseline,
    BudgetLinks,
}

struct Server {
    address: std::net::SocketAddr,
    requests: Arc<AtomicUsize>,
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
        let requests = Arc::new(AtomicUsize::new(0));
        let count = requests.clone();
        let worker = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut paths = Vec::new();
            let mut payload_seen = 0usize;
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
                count.fetch_add(1, Ordering::SeqCst);
                let value = path
                    .split_once('?')
                    .and_then(|(_, query)| query.split('&').next())
                    .and_then(|part| part.split_once('='))
                    .map(|(_, value)| decode(value))
                    .unwrap_or_default();
                let payload = value.starts_with("cumo-crlf-");
                if payload {
                    payload_seen += 1;
                }
                let marker = value
                    .strip_prefix("cumo-crlf-")
                    .and_then(|rest| rest.split("\r\n").next())
                    .unwrap_or("0123456789abcdef")
                    .to_owned();
                let inject = match mode {
                    Mode::InjectedHeader => payload,
                    Mode::OneInjected => payload && payload_seen == 1,
                    Mode::HeaderInBaseline => true,
                    Mode::Encoded => payload,
                    _ => false,
                };
                let body = match mode {
                    Mode::EchoOnly if payload => format!("<html>seen:{value}</html>"),
                    Mode::Unstable => format!(
                        "<html>seen:{value} serial:{}</html>",
                        count.load(Ordering::SeqCst)
                    ),
                    Mode::BudgetLinks => {
                        if path.starts_with("/redirect/c") {
                            "<html>leaf</html>".into()
                        } else if path.starts_with("/redirect") {
                            "<html>stable<a href='/redirect/c1'>1</a></html>".into()
                        } else {
                            stable()
                        }
                    }
                    _ => stable(),
                };
                let injected = if inject {
                    format!("Cumo-Injected: cumo-crlf-{marker}\r\n")
                } else {
                    String::new()
                };
                let encoding = if mode == Mode::Encoded {
                    "Content-Encoding: gzip\r\n"
                } else {
                    ""
                };
                let response = format!(
                    "HTTP/1.1 200 Fixture\r\nContent-Type: text/html\r\n{injected}{encoding}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
            }
            paths
        });
        Self {
            address,
            requests,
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
        self.done.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn stable() -> String {
    "<html>stable page</html>".into()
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
        crlf_checks: true,
        max_crlf_checks: checks,
        max_requests: requests,
        ..Default::default()
    }
}

fn run_fixture(mode: Mode, seed: &str, config: &Config) -> Report {
    let server = Server::new(mode);
    let report = run(server.endpoint(), seed, true, "", config, &mut || true);
    let paths = server.finish();
    assert_eq!(
        paths.len(),
        report.requests,
        "every counted request reached the fixture"
    );
    report
}

#[test]
fn injected_header_on_both_probes_is_confirmed() {
    let report = run_fixture(Mode::InjectedHeader, "/redirect?next=seed", &config(1, 12));
    report.validate().unwrap();
    let crlf = report.crlf.as_ref().unwrap();
    assert_eq!(crlf.candidates, 1);
    assert_eq!(crlf.evaluated, 1);
    assert_eq!(crlf.confirmed, 1);
    let row = &crlf.rows[0];
    assert_eq!(row.outcome, Outcome::InjectedHeader);
    assert_eq!(row.confidence, Confidence::Confirmed);
    assert!(row.tests.iter().all(|test| test.signature.is_some()));
    let encoded = serde_json::to_string(&report).unwrap();
    assert!(!encoded.contains("cumo-crlf"));
    assert!(!encoded.contains("Cumo-Injected"));
    assert!(encoded.contains("injected_header"));
}

#[test]
fn one_of_two_or_control_header_stays_unconfirmed() {
    let report = run_fixture(Mode::OneInjected, "/redirect?next=seed", &config(1, 12));
    report.validate().unwrap();
    let crlf = report.crlf.as_ref().unwrap();
    assert_eq!(crlf.confirmed, 0);
    assert_eq!(crlf.rows[0].outcome, Outcome::HeaderObserved);
    assert_eq!(crlf.rows[0].confidence, Confidence::Unconfirmed);

    let report = run_fixture(
        Mode::HeaderInBaseline,
        "/redirect?next=seed",
        &config(1, 12),
    );
    report.validate().unwrap();
    let crlf = report.crlf.as_ref().unwrap();
    assert_eq!(crlf.confirmed, 0);
    assert!(crlf.rows[0].baseline.as_ref().unwrap().signature.is_some());
}

#[test]
fn body_echo_without_a_header_is_not_evidence() {
    let report = run_fixture(Mode::EchoOnly, "/redirect?next=seed", &config(1, 12));
    report.validate().unwrap();
    let crlf = report.crlf.as_ref().unwrap();
    assert_eq!(crlf.confirmed, 0);
    assert_eq!(crlf.rows[0].outcome, Outcome::Inconclusive);
    assert!(
        crlf.rows[0]
            .tests
            .iter()
            .all(|test| test.payload_present && test.signature.is_none())
    );
}

#[test]
fn unstable_or_encoded_observations_never_confirm() {
    let report = run_fixture(Mode::Unstable, "/redirect?next=seed", &config(1, 12));
    report.validate().unwrap();
    assert_eq!(
        report.crlf.as_ref().unwrap().rows[0].outcome,
        Outcome::Unstable
    );
    let report = run_fixture(Mode::Encoded, "/redirect?next=seed", &config(1, 12));
    report.validate().unwrap();
    assert_eq!(
        report.crlf.as_ref().unwrap().rows[0].outcome,
        Outcome::Unassessed
    );
}

#[test]
fn stable_origin_without_a_header_has_no_signature() {
    let report = run_fixture(Mode::Stable, "/redirect?next=seed", &config(1, 12));
    report.validate().unwrap();
    let crlf = report.crlf.as_ref().unwrap();
    assert_eq!(crlf.rows[0].outcome, Outcome::NoInjectedHeader);
    assert_eq!(crlf.rows[0].confidence, Confidence::Unconfirmed);
}

#[test]
fn request_budget_stops_with_an_unassessed_row() {
    let server = Server::new(Mode::BudgetLinks);
    let report = run(
        server.endpoint(),
        "/redirect?next=seed",
        true,
        "",
        &Config {
            enabled: true,
            max_pages: 2,
            max_requests: 5,
            crlf_checks: true,
            max_crlf_checks: 1,
            ..Default::default()
        },
        &mut || true,
    );
    server.finish();
    report.validate().unwrap();
    let crlf = report.crlf.as_ref().unwrap();
    assert_eq!(crlf.evaluated, 0);
    assert_eq!(crlf.rows[0].outcome, Outcome::Unassessed);
    assert_eq!(report.requests, 5);
    assert_eq!(report.status, "limited");
}

#[test]
fn cancellation_stops_with_an_omitted_candidate() {
    let server = Server::new(Mode::Stable);
    let count = server.requests.clone();
    let report = run(
        server.endpoint(),
        "/redirect?a=1&b=2",
        true,
        "",
        &config(2, 12),
        &mut move || count.load(Ordering::SeqCst) < 3,
    );
    server.finish();
    report.validate().unwrap();
    let crlf = report.crlf.as_ref().unwrap();
    assert_eq!(report.status, "cancelled");
    assert_eq!(crlf.candidates, 2);
    assert_eq!(crlf.omitted, 1);
    assert!(
        crlf.rows
            .iter()
            .all(|row| row.confidence != Confidence::Confirmed)
    );
}

#[test]
fn crlf_verification_requires_anonymous_fresh_scope_and_sufficient_budgets() {
    for config in [
        Config {
            crlf_checks: true,
            enabled: false,
            ..Default::default()
        },
        Config {
            crlf_checks: true,
            enabled: true,
            max_requests: 4,
            max_crlf_checks: 1,
            ..Default::default()
        },
        Config {
            crlf_checks: true,
            enabled: true,
            max_bytes: 32768,
            max_crlf_checks: 1,
            ..Default::default()
        },
        Config {
            crlf_checks: true,
            enabled: true,
            max_crlf_checks: 5,
            ..Default::default()
        },
    ] {
        assert!(config.validate().is_err());
    }
}

#[test]
fn disabled_crlf_keeps_report_and_wire_config_unchanged() {
    let report = run_fixture(
        Mode::InjectedHeader,
        "/redirect?next=seed",
        &Config {
            enabled: true,
            ..Default::default()
        },
    );
    report.validate().unwrap();
    assert!(report.crlf.is_none());
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("\"crlf\":")
    );
    assert_eq!(report.coverage.maintenance_requests, 0);
    let encoded = serde_json::to_value(Config {
        enabled: true,
        ..Default::default()
    })
    .unwrap();
    assert!(encoded.get("crlf_checks").is_none());
    assert!(encoded.get("max_crlf_checks").is_none());
}

#[test]
fn forged_confirmed_rows_and_tampered_evidence_are_rejected_on_import() {
    let report = run_fixture(Mode::InjectedHeader, "/redirect?next=seed", &config(1, 12));
    report.validate().unwrap();
    let mut forged = report.clone();
    forged.crlf.as_mut().unwrap().rows[0].tests[1].signature = None;
    assert!(forged.validate().is_err());
    let mut forged = report.clone();
    forged.crlf.as_mut().unwrap().rows[0].evidence_hash = "0".repeat(64);
    assert!(forged.validate().is_err());
    let mut unconfirmed = run_fixture(Mode::OneInjected, "/redirect?next=seed", &config(1, 12));
    let row = &mut unconfirmed.crlf.as_mut().unwrap().rows[0];
    row.outcome = Outcome::InjectedHeader;
    row.confidence = Confidence::Confirmed;
    assert!(unconfirmed.validate().is_err());
}

#[test]
fn confirmed_row_becomes_a_low_severity_cwe113_web_finding() {
    let server = Server::new(Mode::InjectedHeader);
    let port = server.address.port();
    let report = run(
        server.endpoint(),
        "/redirect?next=seed",
        true,
        "",
        &config(1, 12),
        &mut || true,
    );
    server.finish();
    report.validate().unwrap();
    let mut service: crate::model::Service = serde_json::from_value(serde_json::json!({
        "port": port, "protocol":"TCP", "name":"HTTP", "basis":"observed", "evidence":"fixture"
    }))
    .unwrap();
    service.fingerprint.web_scans.push(report);
    let first = findings("localhost", &service);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].finding_type, "web_crlf_injection");
    assert_eq!(first[0].severity, "low");
    assert_eq!(
        first[0].references,
        ["https://cwe.mitre.org/data/definitions/113.html"]
    );
    assert!(first[0].title.contains("exploitation not verified"));
    assert!(!first[0].evidence.contains("cumo-crlf"));
    let exchange = first[0]
        .http_exchange
        .as_ref()
        .expect("CRLF finding carries a bounded exchange");
    assert_eq!(exchange.method, "GET");
    assert!(exchange.path.starts_with("/redirect"));
    assert!(exchange.path.contains("<redacted>"));
    assert!(!exchange.path.contains("seed"));
    assert_eq!(exchange.status, 200);
    assert_eq!(exchange.response_sha256.len(), 64);
    assert!(
        exchange
            .response_sha256
            .bytes()
            .all(|b| b.is_ascii_hexdigit()),
        "exchange digest must be hex"
    );
    assert!(
        exchange
            .response_body_prefix
            .as_deref()
            .is_none_or(|body| !body.contains("cumo-crlf")),
        "raw CRLF payload marker leaked into the exchange body prefix"
    );
}
