// SPDX-License-Identifier: AGPL-3.0-only
//! Deterministic loopback fixtures for XPath signature verification.
use super::xpath::{Confidence, Outcome, Signature, XPathError};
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
    XPathError,
    ResultDifferential,
    OneSignature,
    EchoOnly,
    Unstable,
    Encoded,
    SignatureInBaseline,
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
                let payload = value.starts_with("cumo-xpath-");
                let second_variant = value.contains(") or (");
                let body = match mode {
                    Mode::Stable => stable(),
                    Mode::XPathError => {
                        if payload {
                            xpath_error()
                        } else {
                            stable()
                        }
                    }
                    Mode::ResultDifferential => {
                        if payload {
                            "<html>xpath result page</html>".into()
                        } else {
                            stable()
                        }
                    }
                    Mode::OneSignature => {
                        if payload && !second_variant {
                            xpath_error()
                        } else {
                            stable()
                        }
                    }
                    Mode::EchoOnly => {
                        if payload {
                            format!("<html>seen:{value}</html>")
                        } else {
                            stable()
                        }
                    }
                    Mode::Unstable => format!(
                        "<html>seen:{value} serial:{}</html>",
                        count.load(Ordering::SeqCst)
                    ),
                    Mode::Encoded => {
                        if payload {
                            xpath_error()
                        } else {
                            stable()
                        }
                    }
                    Mode::SignatureInBaseline => xpath_error(),
                    Mode::BudgetLinks => {
                        if path.starts_with("/catalog/c") {
                            "<html>leaf</html>".into()
                        } else if path.starts_with("/catalog") {
                            "<html>stable<a href='/catalog/c1'>1</a></html>".into()
                        } else {
                            stable()
                        }
                    }
                };
                let encoding = if mode == Mode::Encoded {
                    "Content-Encoding: gzip\r\n"
                } else {
                    ""
                };
                let response = format!(
                    "HTTP/1.1 200 Fixture\r\nContent-Type: text/html\r\n{encoding}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

fn xpath_error() -> String {
    "<html>javax.xml.xpath.XPathExpressionException: invalid expression</html>".into()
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
        xpath_checks: true,
        max_xpath_checks: checks,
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
fn stable_xpath_error_on_two_rounds_is_confirmed() {
    let report = run_fixture(Mode::XPathError, "/catalog?uid=seed", &config(1, 12));
    report.validate().unwrap();
    let xpath = report.xpath.as_ref().unwrap();
    assert_eq!(xpath.candidates, 1);
    assert_eq!(xpath.evaluated, 1);
    assert_eq!(xpath.confirmed, 1);
    let row = &xpath.rows[0];
    assert_eq!(row.outcome, Outcome::XPathSignature);
    assert_eq!(row.confidence, Confidence::Confirmed);
    assert_eq!(
        row.signature,
        Some(Signature::XPathError(XPathError::JavaXPath))
    );
    let encoded = serde_json::to_string(&report).unwrap();
    assert!(!encoded.contains("cumo-xpath"));
    assert!(!encoded.contains("XPathExpressionException"));
    assert!(encoded.contains("java_xpath"));
    assert!(row.http_exchange.is_some());
}

#[test]
fn stable_result_differential_alone_never_confirms() {
    // A generic input-validation or WAF rejection page returns one identical body for
    // both predicate-shaped probes. That is a differential but no XPath evidence.
    let report = run_fixture(
        Mode::ResultDifferential,
        "/catalog?uid=seed",
        &config(1, 12),
    );
    report.validate().unwrap();
    let xpath = report.xpath.as_ref().unwrap();
    assert_eq!(xpath.confirmed, 0);
    assert_eq!(xpath.rows[0].signature, Some(Signature::ResultDifferential));
    assert_eq!(xpath.rows[0].confidence, Confidence::Unconfirmed);
}

#[test]
fn one_probe_or_an_echo_stays_unconfirmed() {
    let report = run_fixture(Mode::OneSignature, "/catalog?uid=seed", &config(1, 12));
    report.validate().unwrap();
    let xpath = report.xpath.as_ref().unwrap();
    assert_eq!(xpath.confirmed, 0);
    assert_eq!(xpath.rows[0].outcome, Outcome::PartialSignature);
    assert_eq!(xpath.rows[0].confidence, Confidence::Unconfirmed);

    let report = run_fixture(Mode::EchoOnly, "/catalog?uid=seed", &config(1, 12));
    report.validate().unwrap();
    let xpath = report.xpath.as_ref().unwrap();
    assert_eq!(xpath.confirmed, 0);
    assert_eq!(xpath.rows[0].outcome, Outcome::Inconclusive);
}

#[test]
fn unstable_or_encoded_observations_never_confirm() {
    let report = run_fixture(Mode::Unstable, "/catalog?uid=seed", &config(1, 12));
    report.validate().unwrap();
    let xpath = report.xpath.as_ref().unwrap();
    assert_eq!(xpath.rows[0].outcome, Outcome::Unstable);
    let report = run_fixture(Mode::Encoded, "/catalog?uid=seed", &config(1, 12));
    report.validate().unwrap();
    let xpath = report.xpath.as_ref().unwrap();
    assert_eq!(xpath.rows[0].outcome, Outcome::Unassessed);
}

#[test]
fn signature_already_in_controls_is_not_a_differential() {
    let report = run_fixture(
        Mode::SignatureInBaseline,
        "/catalog?uid=seed",
        &config(1, 12),
    );
    report.validate().unwrap();
    let xpath = report.xpath.as_ref().unwrap();
    assert_eq!(xpath.confirmed, 0);
    assert!(
        xpath.rows[0].rounds[0]
            .baseline
            .as_ref()
            .unwrap()
            .error_class
            .is_some()
    );
}

#[test]
fn stable_origin_without_payload_has_no_signature() {
    let report = run_fixture(Mode::Stable, "/catalog?uid=seed", &config(1, 12));
    report.validate().unwrap();
    let xpath = report.xpath.as_ref().unwrap();
    assert_eq!(xpath.rows[0].outcome, Outcome::NoSignature);
}

#[test]
fn request_budget_stops_with_an_unassessed_row() {
    let server = Server::new(Mode::BudgetLinks);
    let report = run(
        server.endpoint(),
        "/catalog?uid=seed",
        true,
        "",
        &Config {
            enabled: true,
            max_pages: 2,
            max_requests: 9,
            xpath_checks: true,
            max_xpath_checks: 1,
            ..Default::default()
        },
        &mut || true,
    );
    server.finish();
    report.validate().unwrap();
    let xpath = report.xpath.as_ref().unwrap();
    assert_eq!(xpath.evaluated, 0);
    assert_eq!(xpath.rows[0].outcome, Outcome::Unassessed);
    assert_eq!(report.requests, 9);
    assert_eq!(report.status, "limited");
}

#[test]
fn cancellation_stops_with_an_omitted_candidate() {
    let server = Server::new(Mode::Stable);
    let count = server.requests.clone();
    let report = run(
        server.endpoint(),
        "/catalog?a=1&b=2",
        true,
        "",
        &config(2, 20),
        &mut move || count.load(Ordering::SeqCst) < 4,
    );
    server.finish();
    report.validate().unwrap();
    let xpath = report.xpath.as_ref().unwrap();
    assert_eq!(report.status, "cancelled");
    assert_eq!(xpath.candidates, 2);
    assert_eq!(xpath.omitted, 1);
    assert!(
        xpath
            .rows
            .iter()
            .all(|row| row.confidence != Confidence::Confirmed)
    );
}

#[test]
fn xpath_verification_requires_anonymous_fresh_scope_and_sufficient_budgets() {
    for config in [
        Config {
            xpath_checks: true,
            enabled: false,
            ..Default::default()
        },
        Config {
            xpath_checks: true,
            enabled: true,
            max_requests: 8,
            max_xpath_checks: 1,
            ..Default::default()
        },
        Config {
            xpath_checks: true,
            enabled: true,
            max_bytes: 32768,
            max_xpath_checks: 1,
            ..Default::default()
        },
        Config {
            xpath_checks: true,
            enabled: true,
            max_xpath_checks: 5,
            ..Default::default()
        },
    ] {
        assert!(config.validate().is_err());
    }
}

#[test]
fn disabled_xpath_keeps_report_and_wire_config_unchanged() {
    let report = run_fixture(
        Mode::XPathError,
        "/catalog?uid=seed",
        &Config {
            enabled: true,
            ..Default::default()
        },
    );
    report.validate().unwrap();
    assert!(report.xpath.is_none());
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("\"xpath\":")
    );
    assert_eq!(report.coverage.maintenance_requests, 0);
    let encoded = serde_json::to_value(Config {
        enabled: true,
        ..Default::default()
    })
    .unwrap();
    assert!(encoded.get("xpath_checks").is_none());
    assert!(encoded.get("max_xpath_checks").is_none());
}

#[test]
fn forged_confirmed_rows_and_tampered_evidence_are_rejected_on_import() {
    let report = run_fixture(Mode::XPathError, "/catalog?uid=seed", &config(1, 12));
    report.validate().unwrap();
    let mut forged = report.clone();
    forged.xpath.as_mut().unwrap().rows[0].rounds[1]
        .probe_b
        .as_mut()
        .unwrap()
        .error_class = None;
    assert!(forged.validate().is_err());
    let mut forged = report.clone();
    forged.xpath.as_mut().unwrap().rows[0].evidence_hash = "0".repeat(64);
    assert!(forged.validate().is_err());
    let mut unconfirmed = run_fixture(Mode::OneSignature, "/catalog?uid=seed", &config(1, 12));
    let row = &mut unconfirmed.xpath.as_mut().unwrap().rows[0];
    row.outcome = Outcome::XPathSignature;
    row.confidence = Confidence::Confirmed;
    assert!(unconfirmed.validate().is_err());
}

#[test]
fn confirmed_row_becomes_a_low_severity_cwe90_web_finding() {
    let server = Server::new(Mode::XPathError);
    let port = server.address.port();
    let report = run(
        server.endpoint(),
        "/catalog?uid=seed",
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
    assert_eq!(first[0].finding_type, "web_xpath_signature");
    assert_eq!(first[0].severity, "low");
    assert_eq!(
        first[0].references,
        ["https://cwe.mitre.org/data/definitions/643.html"]
    );
    assert!(first[0].title.contains("injection not verified"));
    assert!(!first[0].evidence.contains("cumo-xpath"));
    let exchange = first[0]
        .http_exchange
        .as_ref()
        .expect("XPath finding carries a bounded exchange");
    assert_eq!(exchange.method, "GET");
    assert!(exchange.path.starts_with("/catalog"));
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
            .is_none_or(|body| !body.contains("cumo-")),
        "raw XPath payload marker leaked into the exchange body prefix"
    );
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
    assert_eq!(encoded[0]["category"], "web_check");
}
