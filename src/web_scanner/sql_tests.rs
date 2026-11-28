// SPDX-License-Identifier: AGPL-3.0-only
//! Deterministic loopback fixtures for differential SQL error-signature verification.
use super::sql::{Confidence, ErrorClass, Outcome};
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
    SqlError,
    OneSignature,
    EchoOnly,
    IdenticalEcho,
    Unstable,
    Encoded,
    SignatureInBaseline,
    StatusChange,
    MismatchedClasses,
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
                let payload = value.starts_with("cumo-sql-");
                let body = match mode {
                    Mode::Stable => stable(),
                    Mode::SqlError => {
                        if payload {
                            sql_error("mysql")
                        } else {
                            stable()
                        }
                    }
                    Mode::OneSignature => {
                        if payload {
                            payload_seen += 1;
                            if payload_seen == 1 {
                                sql_error("mysql")
                            } else {
                                stable()
                            }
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
                    Mode::IdenticalEcho => {
                        if payload {
                            "<html>seen:probe</html>".into()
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
                            sql_error("mysql")
                        } else {
                            stable()
                        }
                    }
                    Mode::SignatureInBaseline => sql_error("mysql"),
                    Mode::StatusChange => {
                        if payload {
                            sql_error("mysql")
                        } else {
                            stable()
                        }
                    }
                    Mode::MismatchedClasses => {
                        if payload {
                            payload_seen += 1;
                            if payload_seen == 1 {
                                sql_error("mysql")
                            } else {
                                sql_error("oracle")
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

fn sql_error(family: &str) -> String {
    match family {
        "oracle" => "<html>ORA-01756: quoted string not properly terminated</html>".into(),
        _ => "<html>You have an error in your SQL syntax near '''</html>".into(),
    }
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

fn config(max_sql_checks: usize, max_requests: usize) -> Config {
    Config {
        enabled: true,
        max_pages: 1,
        sql_checks: true,
        max_sql_checks,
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
fn stable_sql_error_signature_on_both_probes_is_confirmed() {
    let report = run_fixture(Mode::SqlError, "/search?q=seed", &config(1, 12));
    report.validate().unwrap();
    let sql = report.sql.as_ref().unwrap();
    assert_eq!(sql.candidates, 1);
    assert_eq!(sql.evaluated, 1);
    assert_eq!(sql.omitted, 0);
    assert_eq!(sql.confirmed, 1);
    assert_eq!(sql.rows.len(), 1);
    let row = &sql.rows[0];
    assert_eq!(row.outcome, Outcome::SqlErrorSignature);
    assert_eq!(row.confidence, Confidence::Confirmed);
    assert_eq!(row.tests.len(), 2);
    assert!(
        row.tests
            .iter()
            .all(|test| test.error_class == Some(ErrorClass::Mysql))
    );
    assert!(!row.baseline.as_ref().unwrap().payload_present);
    assert!(!row.control.as_ref().unwrap().payload_present);
    assert!(row.baseline.as_ref().unwrap().error_class.is_none());
    assert!(row.control.as_ref().unwrap().error_class.is_none());
    assert_eq!(
        row.tests[0].body_hash.as_ref().unwrap(),
        row.tests[1].body_hash.as_ref().unwrap()
    );
    let encoded = serde_json::to_string(&report).unwrap();
    assert!(!encoded.contains("cumo-sql"));
    // The confirming probe exchange is attached, bounded and validated. Only a short,
    // redacted text prefix may remain; the probe payload itself is never retained.
    let exchange = row
        .http_exchange
        .as_ref()
        .expect("confirmed row carries the probe exchange");
    exchange.validate().unwrap();
    assert_eq!(exchange.method, "GET");
    assert_eq!(exchange.status, 200);
    assert_eq!(exchange.response_sha256.len(), 64);
    assert!(
        exchange
            .response_body_prefix
            .as_deref()
            .is_none_or(|prefix| prefix.len() <= 256 && !prefix.chars().any(char::is_control))
    );
    assert!(encoded.contains("mysql"));
}

#[test]
fn one_of_two_signatures_stays_unconfirmed() {
    let report = run_fixture(Mode::OneSignature, "/search?q=seed", &config(1, 12));
    report.validate().unwrap();
    let sql = report.sql.as_ref().unwrap();
    assert_eq!(sql.confirmed, 0);
    let row = &sql.rows[0];
    assert_eq!(row.outcome, Outcome::ErrorSignature);
    assert_eq!(row.confidence, Confidence::Unconfirmed);
    assert_eq!(
        row.tests
            .iter()
            .filter(|test| test.error_class.is_some())
            .count(),
        1
    );
}

#[test]
fn mismatched_error_classes_stay_unconfirmed() {
    let report = run_fixture(Mode::MismatchedClasses, "/search?q=seed", &config(1, 12));
    report.validate().unwrap();
    let sql = report.sql.as_ref().unwrap();
    assert_eq!(sql.confirmed, 0);
    let row = &sql.rows[0];
    assert_eq!(row.outcome, Outcome::ErrorSignature);
    assert_eq!(row.confidence, Confidence::Unconfirmed);
    assert_ne!(row.tests[0].error_class, row.tests[1].error_class);
}

#[test]
fn echoed_input_without_signature_is_not_evidence() {
    let report = run_fixture(Mode::EchoOnly, "/search?q=seed", &config(1, 12));
    report.validate().unwrap();
    let sql = report.sql.as_ref().unwrap();
    assert_eq!(sql.confirmed, 0);
    let row = &sql.rows[0];
    assert_eq!(row.outcome, Outcome::Inconclusive);
    assert_eq!(row.confidence, Confidence::Inconclusive);
    assert!(row.tests.iter().all(|test| test.error_class.is_none()));
    assert!(row.tests.iter().all(|test| test.payload_present));
}

#[test]
fn identical_echo_without_signature_stays_unconfirmed() {
    let report = run_fixture(Mode::IdenticalEcho, "/search?q=seed", &config(1, 12));
    report.validate().unwrap();
    let sql = report.sql.as_ref().unwrap();
    assert_eq!(sql.confirmed, 0);
    let row = &sql.rows[0];
    assert_eq!(row.outcome, Outcome::Inconclusive);
    assert_ne!(row.confidence, Confidence::Confirmed);
    assert_eq!(
        row.tests[0].body_hash.as_ref().unwrap(),
        row.tests[1].body_hash.as_ref().unwrap()
    );
}

#[test]
fn unstable_baseline_and_control_never_confirm() {
    let report = run_fixture(Mode::Unstable, "/search?q=seed", &config(1, 12));
    report.validate().unwrap();
    let sql = report.sql.as_ref().unwrap();
    assert_eq!(sql.confirmed, 0);
    let row = &sql.rows[0];
    assert_eq!(row.outcome, Outcome::Unstable);
    assert_eq!(row.confidence, Confidence::Inconclusive);
    assert_ne!(
        row.baseline.as_ref().unwrap().body_hash,
        row.control.as_ref().unwrap().body_hash
    );
}

#[test]
fn encoded_responses_are_unassessed() {
    let report = run_fixture(Mode::Encoded, "/search?q=seed", &config(1, 12));
    report.validate().unwrap();
    let sql = report.sql.as_ref().unwrap();
    assert_eq!(sql.confirmed, 0);
    let row = &sql.rows[0];
    assert_eq!(row.outcome, Outcome::Unassessed);
    assert_eq!(row.confidence, Confidence::Unassessed);
    assert!(
        row.baseline
            .iter()
            .chain(&row.control)
            .chain(&row.tests)
            .all(|observation| !observation.complete && observation.error_class.is_none())
    );
}

#[test]
fn signature_already_in_controls_is_not_a_differential() {
    let report = run_fixture(Mode::SignatureInBaseline, "/search?q=seed", &config(1, 12));
    report.validate().unwrap();
    let sql = report.sql.as_ref().unwrap();
    assert_eq!(sql.confirmed, 0);
    let row = &sql.rows[0];
    assert_ne!(row.confidence, Confidence::Confirmed);
    assert!(row.baseline.as_ref().unwrap().error_class.is_some());
}

#[test]
fn a_consistent_error_status_on_both_tests_confirms_the_signature() {
    // Frameworks commonly answer a syntax-error disclosure with HTTP 500 while
    // the benign control returns 200. Both probes must agree with each other;
    // their status does not have to equal the control status.
    let report = run_fixture(Mode::StatusChange, "/search?q=seed", &config(1, 12));
    report.validate().unwrap();
    let sql = report.sql.as_ref().unwrap();
    assert_eq!(sql.confirmed, 1);
    let row = &sql.rows[0];
    assert_eq!(row.outcome, Outcome::SqlErrorSignature);
    assert_eq!(row.confidence, Confidence::Confirmed);
    assert_eq!(row.baseline.as_ref().unwrap().status, 200);
    assert_eq!(row.tests[0].status, 500);
    assert_eq!(row.tests[1].status, 500);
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
            sql_checks: true,
            max_sql_checks: 1,
            ..Default::default()
        },
        &mut || true,
    );
    server.finish();
    report.validate().unwrap();
    let sql = report.sql.as_ref().unwrap();
    assert_eq!(sql.candidates, 1);
    assert_eq!(sql.rows.len(), 1);
    assert_eq!(sql.evaluated, 0);
    assert_eq!(sql.omitted, 0);
    assert_eq!(sql.rows[0].outcome, Outcome::Unassessed);
    assert_eq!(sql.rows[0].confidence, Confidence::Unassessed);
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
    let sql = report.sql.as_ref().unwrap();
    assert_eq!(report.status, "cancelled");
    assert_eq!(sql.candidates, 2);
    assert_eq!(sql.rows.len(), 1);
    assert_eq!(sql.omitted, 1);
    assert_eq!(sql.rows[0].outcome, Outcome::Unassessed);
    assert_eq!(sql.rows[0].confidence, Confidence::Unassessed);
    assert!(
        sql.rows
            .iter()
            .all(|row| row.confidence != Confidence::Confirmed)
    );
}

#[test]
fn sql_verification_requires_anonymous_fresh_scope_and_sufficient_budgets() {
    for config in [
        Config {
            sql_checks: true,
            enabled: false,
            ..Default::default()
        },
        Config {
            sql_checks: true,
            enabled: true,
            max_requests: 4,
            max_sql_checks: 1,
            ..Default::default()
        },
        Config {
            sql_checks: true,
            enabled: true,
            max_bytes: 32768,
            max_sql_checks: 1,
            ..Default::default()
        },
        Config {
            sql_checks: true,
            enabled: true,
            max_sql_checks: 5,
            ..Default::default()
        },
        Config {
            sql_checks: true,
            enabled: true,
            max_sql_checks: 0,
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
            sql_checks: true,
            enabled: true,
            resume: Some(checkpoint),
            ..Default::default()
        }
        .validate()
        .is_err()
    );
}

#[test]
fn disabled_sql_keeps_report_and_wire_config_unchanged() {
    let server = Server::new(Mode::SqlError);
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
    assert!(report.sql.is_none());
    assert!(!serde_json::to_string(&report).unwrap().contains("\"sql\":"));
    let encoded = serde_json::to_value(Config {
        enabled: true,
        ..Default::default()
    })
    .unwrap();
    assert!(encoded.get("sql_checks").is_none());
    assert!(encoded.get("max_sql_checks").is_none());
}

#[test]
fn forged_confirmed_rows_and_tampered_evidence_are_rejected_on_import() {
    let report = run_fixture(Mode::SqlError, "/search?q=seed", &config(1, 12));
    report.validate().unwrap();
    let mut forged = report.clone();
    forged.sql.as_mut().unwrap().rows[0].tests[1].error_class = None;
    assert!(forged.validate().is_err());

    let mut forged = report.clone();
    forged.sql.as_mut().unwrap().confirmed = 0;
    assert!(forged.validate().is_err());

    let mut forged = report.clone();
    forged.sql.as_mut().unwrap().rows[0].evidence_hash = "0".repeat(64);
    assert!(forged.validate().is_err());

    let mut unconfirmed = run_fixture(Mode::OneSignature, "/search?q=seed", &config(1, 12));
    unconfirmed.validate().unwrap();
    let row = &mut unconfirmed.sql.as_mut().unwrap().rows[0];
    row.outcome = Outcome::SqlErrorSignature;
    row.confidence = Confidence::Confirmed;
    assert!(unconfirmed.validate().is_err());

    let encoded = serde_json::to_vec(&report).unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    value["sql"]["rows"][0]["tests"][0]["error_class"] = serde_json::json!(null);
    assert!(
        serde_json::from_value::<Report>(value)
            .unwrap()
            .validate()
            .is_err()
    );
}

#[test]
fn confirmed_row_becomes_a_web_finding_with_stable_identity_and_no_payload() {
    let server = Server::new(Mode::SqlError);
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
    assert_eq!(finding.finding_type, "web_sql_error_signature");
    assert_eq!(finding.confidence, "verified_sql_error_signature");
    assert_eq!(finding.severity, "high");
    assert_eq!(
        finding.references,
        ["https://cwe.mitre.org/data/definitions/89.html"]
    );
    assert!(finding.title.contains("SQL error-signature"));
    assert!(finding.title.contains("injection not verified"));
    assert!(
        finding
            .evidence
            .contains("injection, exploitation and data access are not established")
    );
    assert!(finding.evidence.contains("mysql"));
    assert!(!finding.evidence.contains("cumo-sql"));
    assert!(!finding.evidence.contains("SQL syntax"));
    let repeated = findings("localhost", &service);
    assert_eq!(
        (first[0].id.clone(), first[0].rule_id.clone()),
        (repeated[0].id.clone(), repeated[0].rule_id.clone())
    );
    assert!(finding.id.contains(":web-sql-error-"));
    assert!(finding.rule_id.starts_with("web-sql-error-signature-"));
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
fn policy_fingerprint_tracks_sql_independently() {
    let base = Config {
        enabled: true,
        max_pages: 1,
        max_requests: 12,
        ..Default::default()
    };
    let mut sql_on = base.clone();
    sql_on.sql_checks = true;
    sql_on.max_sql_checks = 1;
    sql_on.validate().unwrap();
    assert_ne!(
        super::policy::fingerprint(&base),
        super::policy::fingerprint(&sql_on)
    );
    let mut markup_on = base.clone();
    markup_on.markup_checks = true;
    markup_on.max_markup_checks = 1;
    markup_on.validate().unwrap();
    assert_ne!(
        super::policy::fingerprint(&sql_on),
        super::policy::fingerprint(&markup_on)
    );
}
