// SPDX-License-Identifier: AGPL-3.0-only
//! Deterministic loopback fixtures for reflected HTML markup verification.
use super::markup::{Confidence, Outcome};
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

#[derive(Clone, Copy)]
enum Mode {
    Stable,
    Markup,
    Escaped,
    Attribute,
    ReflectAll,
    OneMarkup,
    BudgetLinks,
    /// Echoes the probe value and adds a per-request counter so the matched
    /// baseline/control pair is genuinely unstable.
    Unstable,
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
                let payload = value.starts_with("<cumo-probe-");
                let body = match mode {
                    Mode::Stable => stable(),
                    Mode::Markup => {
                        if payload {
                            format!("<html><div>{value}</div></html>")
                        } else {
                            stable()
                        }
                    }
                    Mode::Escaped => {
                        if payload {
                            format!("<html><div>{}</div></html>", escape(&value))
                        } else {
                            stable()
                        }
                    }
                    Mode::Attribute => {
                        if payload {
                            format!("<html><div class=\"{value}\"></div></html>")
                        } else {
                            stable()
                        }
                    }
                    Mode::ReflectAll => format!("<html>seen:{value}</html>"),
                    Mode::Unstable => format!(
                        "<html>seen:{value} serial:{}</html>",
                        count.load(Ordering::SeqCst)
                    ),
                    Mode::OneMarkup => {
                        if payload {
                            payload_seen += 1;
                            if payload_seen == 1 {
                                format!("<html><div>{value}</div></html>")
                            } else {
                                stable()
                            }
                        } else {
                            stable()
                        }
                    }
                    Mode::BudgetLinks => {
                        if path.starts_with("/search/c") {
                            "<html>leaf</html>".into()
                        } else if path.starts_with("/search") {
                            "<html>stable<a href='/search/c1'>1</a></html>".into()
                        } else {
                            stable()
                        }
                    }
                };
                let response = format!(
                    "HTTP/1.1 200 Fixture\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn config(max_markup_checks: usize, max_requests: usize) -> Config {
    Config {
        enabled: true,
        max_pages: 1,
        markup_checks: true,
        max_markup_checks,
        max_requests,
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
fn raw_markup_reflection_of_two_independent_markers_is_confirmed() {
    let report = run_fixture(Mode::Markup, "/search?q=seed", &config(1, 12));
    report.validate().unwrap();
    let markup = report.markup.as_ref().unwrap();
    assert_eq!(markup.candidates, 1);
    assert_eq!(markup.evaluated, 1);
    assert_eq!(markup.omitted, 0);
    assert_eq!(markup.confirmed, 1);
    assert_eq!(markup.rows.len(), 1);
    let row = &markup.rows[0];
    assert_eq!(row.outcome, Outcome::ReflectedMarkup);
    assert_eq!(row.confidence, Confidence::Confirmed);
    assert_eq!(row.tests.len(), 2);
    assert!(
        row.tests.iter().all(|test| test.payload_present
            && test.context == Some(super::markup::Context::ElementMarkup))
    );
    assert!(!row.baseline.as_ref().unwrap().payload_present);
    assert!(!row.control.as_ref().unwrap().payload_present);
    let exchange = row
        .http_exchange
        .as_ref()
        .expect("confirmed markup row carries the reflection exchange");
    exchange.validate().unwrap();
    assert_eq!(exchange.method, "GET");
    assert!(
        exchange
            .response_body_prefix
            .as_deref()
            .is_none_or(|prefix| !prefix.contains("cumo-probe"))
    );
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("cumo-probe")
    );
}

#[test]
fn html_escaped_reflection_is_a_near_miss() {
    let report = run_fixture(Mode::Escaped, "/search?q=seed", &config(1, 12));
    report.validate().unwrap();
    let markup = report.markup.as_ref().unwrap();
    assert_eq!(markup.confirmed, 0);
    let row = &markup.rows[0];
    assert_eq!(row.outcome, Outcome::NotReflected);
    assert_eq!(row.confidence, Confidence::Unconfirmed);
    assert!(
        row.tests
            .iter()
            .all(|test| !test.payload_present && test.context.is_none())
    );
}

#[test]
fn quote_context_reflection_is_not_element_markup() {
    let report = run_fixture(Mode::Attribute, "/search?q=seed", &config(1, 12));
    report.validate().unwrap();
    let markup = report.markup.as_ref().unwrap();
    assert_eq!(markup.confirmed, 0);
    let row = &markup.rows[0];
    assert_eq!(row.outcome, Outcome::Reflected);
    assert_eq!(row.confidence, Confidence::Unconfirmed);
    assert!(row.tests.iter().all(
        // The added quote detail now labels the enclosing double-quoted attribute; the
        // previous generic label was `attribute`.
        |test| test.payload_present
            && test.context == Some(super::markup::Context::AttributeDoubleQuoted)
    ));
}

#[test]
fn stable_responses_without_the_marker_are_not_reflected() {
    let report = run_fixture(Mode::Stable, "/search?q=seed", &config(1, 12));
    report.validate().unwrap();
    let row = &report.markup.as_ref().unwrap().rows[0];
    assert_eq!(row.outcome, Outcome::NotReflected);
    assert_eq!(row.confidence, Confidence::Unconfirmed);
    assert_eq!(
        row.baseline.as_ref().unwrap().body_hash,
        row.control.as_ref().unwrap().body_hash
    );
}

#[test]
fn unstable_baseline_and_control_never_confirm() {
    let report = run_fixture(Mode::Unstable, "/search?q=seed", &config(1, 12));
    report.validate().unwrap();
    let markup = report.markup.as_ref().unwrap();
    assert_eq!(markup.confirmed, 0);
    let row = &markup.rows[0];
    assert_eq!(row.outcome, Outcome::Unstable);
    assert_eq!(row.confidence, Confidence::Inconclusive);
    assert_ne!(
        row.baseline.as_ref().unwrap().body_hash,
        row.control.as_ref().unwrap().body_hash
    );
}

#[test]
fn an_echoed_marker_keeps_the_control_pair_comparable() {
    // A page that prints back whatever value it received must not be treated as
    // an unstable baseline: the pair has to stay comparable so the reflection
    // itself is assessed.
    let report = run_fixture(Mode::ReflectAll, "/search?q=seed", &config(1, 12));
    report.validate().unwrap();
    let row = &report.markup.as_ref().unwrap().rows[0];
    assert_eq!(
        row.baseline.as_ref().unwrap().body_hash,
        row.control.as_ref().unwrap().body_hash
    );
    // The echoed value is reflected in element text, so the matched pair now
    // reaches the same confirmation the engine gives a stable reflecting page.
    assert_eq!(row.outcome, Outcome::ReflectedMarkup);
    assert_eq!(row.confidence, Confidence::Confirmed);
    assert_eq!(report.markup.as_ref().unwrap().confirmed, 1);
}

#[test]
fn only_one_of_two_markers_reflecting_stays_unconfirmed() {
    let report = run_fixture(Mode::OneMarkup, "/search?q=seed", &config(1, 12));
    report.validate().unwrap();
    let markup = report.markup.as_ref().unwrap();
    assert_eq!(markup.confirmed, 0);
    let row = &markup.rows[0];
    assert_eq!(row.outcome, Outcome::Reflected);
    assert_eq!(row.confidence, Confidence::Unconfirmed);
    assert_eq!(
        row.tests.iter().filter(|test| test.payload_present).count(),
        1
    );
}

#[test]
fn request_budget_stops_with_an_unassessed_row() {
    let server = Server::new(Mode::BudgetLinks);
    let report = run(
        server.endpoint(),
        "/search?q=seed",
        true,
        "",
        &Config {
            enabled: true,
            max_pages: 2,
            max_requests: 5,
            markup_checks: true,
            max_markup_checks: 1,
            ..Default::default()
        },
        &mut || true,
    );
    server.finish();
    report.validate().unwrap();
    let markup = report.markup.as_ref().unwrap();
    assert_eq!(markup.candidates, 1);
    assert_eq!(markup.rows.len(), 1);
    assert_eq!(markup.evaluated, 0);
    assert_eq!(markup.omitted, 0);
    assert_eq!(markup.rows[0].outcome, Outcome::Unassessed);
    assert_eq!(markup.rows[0].confidence, Confidence::Unassessed);
    assert_eq!(report.requests, 5);
    assert_eq!(report.status, "limited");
    assert!(
        report
            .limitations
            .iter()
            .any(|text| text.contains("limit reached"))
    );
}

#[test]
fn cancellation_stops_with_an_unassessed_row_and_explicit_omission() {
    let server = Server::new(Mode::Stable);
    let count = server.requests.clone();
    let report = run(
        server.endpoint(),
        "/search?a=1&b=2",
        true,
        "",
        &config(2, 12),
        &mut move || count.load(Ordering::SeqCst) < 4,
    );
    server.finish();
    report.validate().unwrap();
    let markup = report.markup.as_ref().unwrap();
    assert_eq!(report.status, "cancelled");
    assert_eq!(markup.candidates, 2);
    assert_eq!(markup.rows.len(), 1);
    assert_eq!(markup.omitted, 1);
    assert_eq!(markup.rows[0].outcome, Outcome::Unassessed);
    assert_eq!(markup.rows[0].confidence, Confidence::Unassessed);
    assert!(
        markup
            .rows
            .iter()
            .all(|row| row.confidence != Confidence::Confirmed)
    );
}

#[test]
fn markup_verification_requires_anonymous_fresh_scope_and_sufficient_budgets() {
    for config in [
        Config {
            markup_checks: true,
            enabled: false,
            ..Default::default()
        },
        Config {
            markup_checks: true,
            enabled: true,
            max_requests: 4,
            max_markup_checks: 1,
            ..Default::default()
        },
        Config {
            markup_checks: true,
            enabled: true,
            max_bytes: 32768,
            max_markup_checks: 1,
            ..Default::default()
        },
        Config {
            markup_checks: true,
            enabled: true,
            max_markup_checks: 5,
            ..Default::default()
        },
    ] {
        assert!(config.validate().is_err());
    }
    let checkpoint: Checkpoint = serde_json::from_value(serde_json::json!({
        "version":1,"origin":"http://localhost:80","root":"/search","policy_hash":"0".repeat(64),
        "omitted":0,"seen":[super::frontier::hash("/search")],"pending":[{"path":"/search","depth":0,"source":"seed"}],
        "templates":{"/search":1},"queries":{}
    }))
    .unwrap();
    assert!(
        Config {
            markup_checks: true,
            enabled: true,
            resume: Some(checkpoint),
            ..Default::default()
        }
        .validate()
        .is_err()
    );
}

#[test]
fn disabled_markup_keeps_report_and_wire_config_unchanged() {
    let server = Server::new(Mode::Markup);
    let report = run(
        server.endpoint(),
        "/search?q=seed",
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
    assert!(report.markup.is_none());
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("\"markup\":")
    );
    let encoded = serde_json::to_value(Config {
        enabled: true,
        ..Default::default()
    })
    .unwrap();
    assert!(encoded.get("markup_checks").is_none());
    assert!(encoded.get("max_markup_checks").is_none());
}

#[test]
fn forged_confirmed_rows_and_tampered_evidence_are_rejected_on_import() {
    let report = run_fixture(Mode::Markup, "/search?q=seed", &config(1, 12));
    report.validate().unwrap();
    let mut forged = report.clone();
    let row = &mut forged.markup.as_mut().unwrap().rows[0];
    row.tests[1].payload_present = false;
    row.tests[1].context = None;
    assert!(forged.validate().is_err());

    let mut forged = report.clone();
    forged.markup.as_mut().unwrap().confirmed = 0;
    assert!(forged.validate().is_err());

    let mut forged = report.clone();
    forged.markup.as_mut().unwrap().rows[0].evidence_hash = "0".repeat(64);
    assert!(forged.validate().is_err());

    let mut unconfirmed = run_fixture(Mode::Attribute, "/search?q=seed", &config(1, 12));
    unconfirmed.validate().unwrap();
    let row = &mut unconfirmed.markup.as_mut().unwrap().rows[0];
    row.outcome = Outcome::ReflectedMarkup;
    row.confidence = Confidence::Confirmed;
    assert!(unconfirmed.validate().is_err());

    let encoded = serde_json::to_vec(&report).unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    value["markup"]["rows"][0]["tests"][0]["payload_present"] = serde_json::json!(false);
    value["markup"]["rows"][0]["tests"][0]
        .as_object_mut()
        .unwrap()
        .remove("context");
    assert!(
        serde_json::from_value::<Report>(value)
            .unwrap()
            .validate()
            .is_err()
    );
}

#[test]
fn confirmed_row_becomes_a_web_finding_with_stable_identity_and_no_payload() {
    let server = Server::new(Mode::Markup);
    let port = server.address.port();
    let report = run(
        server.endpoint(),
        "/search?q=seed",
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
    assert_eq!(finding.finding_type, "web_reflected_markup");
    assert_eq!(finding.confidence, "verified_markup_reflection");
    assert_eq!(finding.severity, "low");
    assert_eq!(
        finding.references,
        ["https://cwe.mitre.org/data/definitions/79.html"]
    );
    assert!(finding.title.contains("Reflected HTML markup"));
    assert!(
        finding
            .evidence
            .contains("script execution was not verified")
    );
    assert!(!finding.evidence.contains("cumo-probe"));
    let finding_exchange = finding
        .http_exchange
        .as_ref()
        .expect("web finding copies the reflection exchange");
    finding_exchange.validate().unwrap();
    assert_eq!(finding_exchange.method, "GET");
    let repeated = findings("localhost", &service);
    assert_eq!(
        (first[0].id.clone(), first[0].rule_id.clone()),
        (repeated[0].id.clone(), repeated[0].rule_id.clone())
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
    assert_eq!(encoded[0]["source"], "cumo");
    assert_eq!(encoded[0]["category"], "web_check");
}
