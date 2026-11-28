// SPDX-License-Identifier: AGPL-3.0-only
//! Deterministic loopback fixtures for differential template evaluation verification.
use super::template::{Confidence, Outcome};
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
    Evaluated,
    OneEvaluation,
    RawOnly,
    RawWithEvaluated,
    Unstable,
    Encoded,
    EvaluatedInBaseline,
    StatusChange,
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
                let request = String::from_utf8(bytes).unwrap();
                let path = request
                    .lines()
                    .next()
                    .unwrap()
                    .split_whitespace()
                    .nth(1)
                    .unwrap()
                    .to_owned();
                paths.push(path.clone());
                count.fetch_add(1, Ordering::SeqCst);
                let value = path
                    .split_once('?')
                    .and_then(|(_, query)| query.split('&').next())
                    .and_then(|part| part.split_once('='))
                    .map(|(_, value)| decode(value))
                    .unwrap_or_default();
                let payload = value.contains("{{1235") || value.contains("${1235");
                let body = match mode {
                    Mode::Stable => stable(),
                    Mode::Evaluated => {
                        if payload {
                            "<html>result=9779965</html>".into()
                        } else {
                            stable()
                        }
                    }
                    Mode::OneEvaluation => {
                        if payload {
                            payload_seen += 1;
                            if payload_seen == 1 {
                                "<html>result=9779965</html>".into()
                            } else {
                                stable()
                            }
                        } else {
                            stable()
                        }
                    }
                    Mode::RawOnly => {
                        if payload {
                            format!("<html>{value}</html>")
                        } else {
                            stable()
                        }
                    }
                    Mode::RawWithEvaluated => {
                        if payload {
                            format!("<html>{value} => 9779965</html>")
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
                            "<html>result=9779965</html>".into()
                        } else {
                            stable()
                        }
                    }
                    Mode::EvaluatedInBaseline => "<html>result=9779965</html>".into(),
                    Mode::StatusChange => {
                        if payload {
                            "<html>result=9779965</html>".into()
                        } else {
                            stable()
                        }
                    }
                    Mode::BudgetLinks => {
                        if path.starts_with("/view/c") {
                            "<html>leaf</html>".into()
                        } else if path.starts_with("/view") {
                            "<html>stable<a href='/view/c1'>1</a></html>".into()
                        } else {
                            stable()
                        }
                    }
                };
                let status = if mode == Mode::StatusChange && payload {
                    "500 Fixture Error"
                } else {
                    "200 Fixture"
                };
                let encoding = if mode == Mode::Encoded {
                    "Content-Encoding: gzip\r\n"
                } else {
                    ""
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/html\r\n{encoding}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

fn config(max_template_checks: usize, max_requests: usize) -> Config {
    Config {
        enabled: true,
        max_pages: 1,
        template_checks: true,
        max_template_checks,
        max_requests,
        ..Default::default()
    }
}

fn run_fixture(mode: Mode, seed: &str, config: &Config) -> Report {
    let server = Server::new(mode);
    let report = run(server.endpoint(), seed, true, "", config, &mut || true);
    let paths = server.finish();
    assert_eq!(paths.len(), report.requests);
    report
}

#[test]
fn two_evaluated_probes_confirm() {
    let report = run_fixture(Mode::Evaluated, "/view?name=seed", &config(1, 12));
    report.validate().unwrap();
    let template = report.template.as_ref().unwrap();
    assert_eq!(template.candidates, 1);
    assert_eq!(template.evaluated, 1);
    assert_eq!(template.confirmed, 1);
    let row = &template.rows[0];
    assert_eq!(row.outcome, Outcome::EvaluatedExpression);
    assert_eq!(row.confidence, Confidence::Confirmed);
    assert!(row.tests.iter().all(|test| test.evaluated_present));
    assert!(row.tests.iter().all(|test| !test.payload_present));
    assert!(!row.baseline.as_ref().unwrap().evaluated_present);
    assert_eq!(
        row.tests[0].body_hash.as_ref().unwrap(),
        row.tests[1].body_hash.as_ref().unwrap()
    );
    let encoded = serde_json::to_string(&report).unwrap();
    assert!(!encoded.contains("1235"));
    assert!(!encoded.contains("9779965"));
}

#[test]
fn raw_probe_reflection_stays_unconfirmed() {
    let report = run_fixture(Mode::RawOnly, "/view?name=seed", &config(1, 12));
    report.validate().unwrap();
    let template = report.template.as_ref().unwrap();
    assert_eq!(template.confirmed, 0);
    assert_eq!(template.rows[0].outcome, Outcome::ExpressionObserved);
    assert!(
        template.rows[0]
            .tests
            .iter()
            .all(|test| test.payload_present)
    );
}

#[test]
fn raw_probe_with_evaluated_token_stays_unconfirmed() {
    let report = run_fixture(Mode::RawWithEvaluated, "/view?name=seed", &config(1, 12));
    report.validate().unwrap();
    let template = report.template.as_ref().unwrap();
    assert_eq!(template.confirmed, 0);
    assert_eq!(template.rows[0].confidence, Confidence::Unconfirmed);
    assert!(
        template.rows[0]
            .tests
            .iter()
            .all(|test| test.payload_present)
    );
    assert!(
        template.rows[0]
            .tests
            .iter()
            .all(|test| test.evaluated_present)
    );
}

#[test]
fn one_of_two_evaluations_stays_unconfirmed() {
    let report = run_fixture(Mode::OneEvaluation, "/view?name=seed", &config(1, 12));
    report.validate().unwrap();
    let template = report.template.as_ref().unwrap();
    assert_eq!(template.confirmed, 0);
    assert_eq!(template.rows[0].outcome, Outcome::ExpressionObserved);
}

#[test]
fn evaluated_token_in_controls_is_not_a_differential() {
    let report = run_fixture(Mode::EvaluatedInBaseline, "/view?name=seed", &config(1, 12));
    report.validate().unwrap();
    let template = report.template.as_ref().unwrap();
    assert_eq!(template.confirmed, 0);
    assert_eq!(template.rows[0].outcome, Outcome::Inconclusive);
}

#[test]
fn unstable_baseline_and_control_never_confirm() {
    let report = run_fixture(Mode::Unstable, "/view?name=seed", &config(1, 12));
    report.validate().unwrap();
    assert_eq!(
        report.template.as_ref().unwrap().rows[0].outcome,
        Outcome::Unstable
    );
}

#[test]
fn encoded_responses_are_unassessed() {
    let report = run_fixture(Mode::Encoded, "/view?name=seed", &config(1, 12));
    report.validate().unwrap();
    let row = &report.template.as_ref().unwrap().rows[0];
    assert_eq!(row.outcome, Outcome::Unassessed);
    assert!(
        row.baseline
            .iter()
            .chain(&row.control)
            .chain(&row.tests)
            .all(|observation| !observation.complete && !observation.evaluated_present)
    );
}

#[test]
fn status_change_on_tests_blocks_confirmation() {
    let report = run_fixture(Mode::StatusChange, "/view?name=seed", &config(1, 12));
    report.validate().unwrap();
    assert_eq!(report.template.as_ref().unwrap().confirmed, 0);
    assert_eq!(
        report.template.as_ref().unwrap().rows[0].tests[0].status,
        500
    );
}

#[test]
fn request_budget_stops_with_an_unassessed_row() {
    let server = Server::new(Mode::BudgetLinks);
    let report = run(
        server.endpoint(),
        "/view?name=seed",
        true,
        "",
        &Config {
            enabled: true,
            max_pages: 2,
            max_requests: 5,
            template_checks: true,
            max_template_checks: 1,
            ..Default::default()
        },
        &mut || true,
    );
    server.finish();
    report.validate().unwrap();
    assert_eq!(report.template.as_ref().unwrap().evaluated, 0);
    assert_eq!(report.status, "limited");
}

#[test]
fn cancellation_stops_with_an_unassessed_row_and_explicit_omission() {
    let server = Server::new(Mode::Stable);
    let count = server.requests.clone();
    let report = run(
        server.endpoint(),
        "/view?a=1&b=2",
        true,
        "",
        &config(2, 12),
        &mut move || count.load(Ordering::SeqCst) < 4,
    );
    server.finish();
    report.validate().unwrap();
    let template = report.template.as_ref().unwrap();
    assert_eq!(report.status, "cancelled");
    assert_eq!(template.omitted, 1);
    assert_eq!(template.rows[0].outcome, Outcome::Unassessed);
}

#[test]
fn template_verification_requires_anonymous_fresh_scope_and_sufficient_budgets() {
    for config in [
        Config {
            template_checks: true,
            enabled: false,
            ..Default::default()
        },
        Config {
            template_checks: true,
            enabled: true,
            max_template_checks: 5,
            ..Default::default()
        },
    ] {
        assert!(config.validate().is_err());
    }
}

#[test]
fn disabled_template_keeps_report_and_wire_config_unchanged() {
    let server = Server::new(Mode::Evaluated);
    let report = run(
        server.endpoint(),
        "/view?name=seed",
        true,
        "",
        &Config {
            enabled: true,
            ..Default::default()
        },
        &mut || true,
    );
    server.finish();
    report.validate().unwrap();
    assert!(report.template.is_none());
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("\"template\":{\"candidates\"")
    );
    let encoded = serde_json::to_value(Config::default()).unwrap();
    assert!(encoded.get("template_checks").is_none());
}

#[test]
fn forged_confirmed_rows_are_rejected_on_import() {
    let report = run_fixture(Mode::Evaluated, "/view?name=seed", &config(1, 12));
    report.validate().unwrap();
    let mut forged = report.clone();
    forged.template.as_mut().unwrap().rows[0].tests[1].evaluated_present = false;
    assert!(forged.validate().is_err());
    let mut unconfirmed = run_fixture(Mode::OneEvaluation, "/view?name=seed", &config(1, 12));
    unconfirmed.validate().unwrap();
    let row = &mut unconfirmed.template.as_mut().unwrap().rows[0];
    row.outcome = Outcome::EvaluatedExpression;
    row.confidence = Confidence::Confirmed;
    assert!(unconfirmed.validate().is_err());
}

#[test]
fn confirmed_row_becomes_a_web_finding_with_stable_identity_and_no_payload() {
    let server = Server::new(Mode::Evaluated);
    let port = server.address.port();
    let report = run(
        server.endpoint(),
        "/view?name=seed",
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
    service.fingerprint.web_scans.push(report.clone());
    let first = findings("localhost", &service);
    assert_eq!(first.len(), 1);
    let finding = &first[0];
    assert_eq!(finding.finding_type, "web_template_evaluated");
    assert_eq!(finding.confidence, "verified_template_evaluation");
    assert_eq!(finding.severity, "high");
    assert_eq!(
        finding.references,
        ["https://cwe.mitre.org/data/definitions/1336.html"]
    );
    assert!(finding.title.contains("injection not verified"));
    assert!(!finding.evidence.contains("{{7"));
    let exchange = finding
        .http_exchange
        .as_ref()
        .expect("template finding carries a bounded exchange");
    assert_eq!(exchange.method, "GET");
    assert!(exchange.path.starts_with("/view"));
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
            .is_none_or(|body| !body.contains("{{1235") && !body.contains("${1235")),
        "raw expression payload leaked into the exchange body prefix"
    );
    let repeated = findings("localhost", &service);
    assert_eq!(first[0].id, repeated[0].id);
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
    assert_eq!(
        serde_json::to_value(&contexts).unwrap()[0]["category"],
        "web_check"
    );
}

#[test]
fn policy_fingerprint_tracks_template_independently() {
    let base = Config {
        enabled: true,
        max_pages: 1,
        max_requests: 12,
        ..Default::default()
    };
    let mut on = base.clone();
    on.template_checks = true;
    on.max_template_checks = 1;
    on.validate().unwrap();
    assert_ne!(
        super::policy::fingerprint(&base),
        super::policy::fingerprint(&on)
    );
}
