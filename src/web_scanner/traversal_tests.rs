// SPDX-License-Identifier: AGPL-3.0-only
//! Deterministic loopback fixtures for differential traversal sensitive-file-signature verification.
use super::traversal::{Confidence, FileSignature, Outcome};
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
    SensitiveFile,
    OneSignature,
    EchoOnly,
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
                let payload = value.starts_with("cumo-trav-");
                let body = match mode {
                    Mode::Stable => stable(),
                    Mode::SensitiveFile => {
                        if payload {
                            passwd()
                        } else {
                            stable()
                        }
                    }
                    Mode::OneSignature => {
                        if payload {
                            payload_seen += 1;
                            if payload_seen == 1 {
                                passwd()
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
                    Mode::Unstable => format!(
                        "<html>seen:{value} serial:{}</html>",
                        count.load(Ordering::SeqCst)
                    ),
                    Mode::Encoded => {
                        if payload {
                            passwd()
                        } else {
                            stable()
                        }
                    }
                    Mode::SignatureInBaseline => passwd(),
                    Mode::StatusChange => {
                        if payload {
                            passwd()
                        } else {
                            stable()
                        }
                    }
                    Mode::MismatchedClasses => {
                        if payload {
                            payload_seen += 1;
                            if payload_seen == 1 {
                                passwd()
                            } else {
                                win_ini()
                            }
                        } else {
                            stable()
                        }
                    }
                    Mode::BudgetLinks => {
                        if path.starts_with("/download/c") {
                            "<html>leaf</html>".into()
                        } else if path.starts_with("/download") {
                            "<html>stable<a href='/download/c1'>1</a></html>".into()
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

fn passwd() -> String {
    "<html>root:x:0:0:root:/root:/bin/bash</html>".into()
}

fn win_ini() -> String {
    "<html>[fonts]\n[extensions]</html>".into()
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

fn config(max_traversal_checks: usize, max_requests: usize) -> Config {
    Config {
        enabled: true,
        max_pages: 1,
        traversal_checks: true,
        max_traversal_checks,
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
fn stable_sensitive_file_signature_on_both_probes_is_confirmed() {
    let report = run_fixture(Mode::SensitiveFile, "/download?file=seed", &config(1, 12));
    report.validate().unwrap();
    let traversal = report.traversal.as_ref().unwrap();
    assert_eq!(traversal.candidates, 1);
    assert_eq!(traversal.evaluated, 1);
    assert_eq!(traversal.omitted, 0);
    assert_eq!(traversal.confirmed, 1);
    assert_eq!(traversal.rows.len(), 1);
    let row = &traversal.rows[0];
    assert_eq!(row.outcome, Outcome::SensitiveFileSignature);
    assert_eq!(row.confidence, Confidence::Confirmed);
    assert_eq!(row.tests.len(), 2);
    assert!(
        row.tests
            .iter()
            .all(|test| test.signature == Some(FileSignature::Passwd))
    );
    assert!(!row.baseline.as_ref().unwrap().payload_present);
    assert!(row.baseline.as_ref().unwrap().signature.is_none());
    assert_eq!(
        row.tests[0].body_hash.as_ref().unwrap(),
        row.tests[1].body_hash.as_ref().unwrap()
    );
    let encoded = serde_json::to_string(&report).unwrap();
    assert!(!encoded.contains("cumo-trav"));
    assert!(!encoded.contains("root:x:0:0"));
    assert!(encoded.contains("passwd"));
}

#[test]
fn one_of_two_signatures_stays_unconfirmed() {
    let report = run_fixture(Mode::OneSignature, "/download?file=seed", &config(1, 12));
    report.validate().unwrap();
    let traversal = report.traversal.as_ref().unwrap();
    assert_eq!(traversal.confirmed, 0);
    let row = &traversal.rows[0];
    assert_eq!(row.outcome, Outcome::FileSignature);
    assert_eq!(row.confidence, Confidence::Unconfirmed);
}

#[test]
fn mismatched_signature_classes_stay_unconfirmed() {
    let report = run_fixture(
        Mode::MismatchedClasses,
        "/download?file=seed",
        &config(1, 12),
    );
    report.validate().unwrap();
    let traversal = report.traversal.as_ref().unwrap();
    assert_eq!(traversal.confirmed, 0);
    let row = &traversal.rows[0];
    assert_eq!(row.outcome, Outcome::FileSignature);
    assert_ne!(row.tests[0].signature, row.tests[1].signature);
}

#[test]
fn path_echo_without_signature_is_not_evidence() {
    let report = run_fixture(Mode::EchoOnly, "/download?file=seed", &config(1, 12));
    report.validate().unwrap();
    let traversal = report.traversal.as_ref().unwrap();
    assert_eq!(traversal.confirmed, 0);
    let row = &traversal.rows[0];
    assert_eq!(row.confidence, Confidence::Inconclusive);
    assert!(row.tests.iter().all(|test| test.signature.is_none()));
    assert!(row.tests.iter().all(|test| test.payload_present));
}

#[test]
fn unstable_baseline_and_control_never_confirm() {
    let report = run_fixture(Mode::Unstable, "/download?file=seed", &config(1, 12));
    report.validate().unwrap();
    let traversal = report.traversal.as_ref().unwrap();
    assert_eq!(traversal.confirmed, 0);
    assert_eq!(traversal.rows[0].outcome, Outcome::Unstable);
}

#[test]
fn encoded_responses_are_unassessed() {
    let report = run_fixture(Mode::Encoded, "/download?file=seed", &config(1, 12));
    report.validate().unwrap();
    let traversal = report.traversal.as_ref().unwrap();
    assert_eq!(traversal.confirmed, 0);
    let row = &traversal.rows[0];
    assert_eq!(row.outcome, Outcome::Unassessed);
    assert!(
        row.baseline
            .iter()
            .chain(&row.control)
            .chain(&row.tests)
            .all(|observation| !observation.complete && observation.signature.is_none())
    );
}

#[test]
fn signature_already_in_controls_is_not_a_differential() {
    let report = run_fixture(
        Mode::SignatureInBaseline,
        "/download?file=seed",
        &config(1, 12),
    );
    report.validate().unwrap();
    let traversal = report.traversal.as_ref().unwrap();
    assert_eq!(traversal.confirmed, 0);
    assert!(
        traversal.rows[0]
            .baseline
            .as_ref()
            .unwrap()
            .signature
            .is_some()
    );
}

#[test]
fn status_change_on_tests_blocks_confirmation() {
    let report = run_fixture(Mode::StatusChange, "/download?file=seed", &config(1, 12));
    report.validate().unwrap();
    let traversal = report.traversal.as_ref().unwrap();
    assert_eq!(traversal.confirmed, 0);
    assert_eq!(traversal.rows[0].tests[0].status, 500);
}

#[test]
fn request_budget_stops_with_an_unassessed_row() {
    let server = Server::new(Mode::BudgetLinks);
    let report = run(
        server.endpoint(),
        "/download?file=seed",
        true,
        "",
        &Config {
            enabled: true,
            max_pages: 2,
            max_requests: 5,
            traversal_checks: true,
            max_traversal_checks: 1,
            ..Default::default()
        },
        &mut || true,
    );
    server.finish();
    report.validate().unwrap();
    let traversal = report.traversal.as_ref().unwrap();
    assert_eq!(traversal.evaluated, 0);
    assert_eq!(traversal.rows[0].outcome, Outcome::Unassessed);
    assert_eq!(report.status, "limited");
}

#[test]
fn cancellation_stops_with_an_unassessed_row_and_explicit_omission() {
    let server = Server::new(Mode::Stable);
    let count = server.requests.clone();
    let report = run(
        server.endpoint(),
        "/download?a=1&b=2",
        true,
        "",
        &config(2, 12),
        &mut move || count.load(Ordering::SeqCst) < 4,
    );
    server.finish();
    report.validate().unwrap();
    let traversal = report.traversal.as_ref().unwrap();
    assert_eq!(report.status, "cancelled");
    assert_eq!(traversal.candidates, 2);
    assert_eq!(traversal.rows.len(), 1);
    assert_eq!(traversal.omitted, 1);
    assert_eq!(traversal.rows[0].outcome, Outcome::Unassessed);
}

#[test]
fn traversal_verification_requires_anonymous_fresh_scope_and_sufficient_budgets() {
    for config in [
        Config {
            traversal_checks: true,
            enabled: false,
            ..Default::default()
        },
        Config {
            traversal_checks: true,
            enabled: true,
            max_requests: 4,
            max_traversal_checks: 1,
            ..Default::default()
        },
        Config {
            traversal_checks: true,
            enabled: true,
            max_traversal_checks: 5,
            ..Default::default()
        },
    ] {
        assert!(config.validate().is_err());
    }
}

#[test]
fn disabled_traversal_keeps_report_and_wire_config_unchanged() {
    let server = Server::new(Mode::SensitiveFile);
    let report = run(
        server.endpoint(),
        "/download?file=seed",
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
    assert!(report.traversal.is_none());
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("\"traversal\":")
    );
    let encoded = serde_json::to_value(Config {
        enabled: true,
        ..Default::default()
    })
    .unwrap();
    assert!(encoded.get("traversal_checks").is_none());
    assert!(encoded.get("max_traversal_checks").is_none());
}

#[test]
fn forged_confirmed_rows_and_tampered_evidence_are_rejected_on_import() {
    let report = run_fixture(Mode::SensitiveFile, "/download?file=seed", &config(1, 12));
    report.validate().unwrap();
    let mut forged = report.clone();
    forged.traversal.as_mut().unwrap().rows[0].tests[1].signature = None;
    assert!(forged.validate().is_err());
    let mut forged = report.clone();
    forged.traversal.as_mut().unwrap().confirmed = 0;
    assert!(forged.validate().is_err());
    let mut unconfirmed = run_fixture(Mode::OneSignature, "/download?file=seed", &config(1, 12));
    unconfirmed.validate().unwrap();
    let row = &mut unconfirmed.traversal.as_mut().unwrap().rows[0];
    row.outcome = Outcome::SensitiveFileSignature;
    row.confidence = Confidence::Confirmed;
    assert!(unconfirmed.validate().is_err());
}

#[test]
fn confirmed_row_becomes_a_web_finding_with_stable_identity_and_no_payload() {
    let server = Server::new(Mode::SensitiveFile);
    let port = server.address.port();
    let report = run(
        server.endpoint(),
        "/download?file=seed",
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
    assert_eq!(finding.finding_type, "web_traversal_signature");
    assert_eq!(finding.confidence, "verified_traversal_signature");
    assert_eq!(finding.severity, "low");
    assert_eq!(
        finding.references,
        ["https://cwe.mitre.org/data/definitions/22.html"]
    );
    assert!(finding.title.contains("file access not verified"));
    assert!(
        finding
            .evidence
            .contains("path traversal, exploitation and file access are not established")
    );
    assert!(!finding.evidence.contains("cumo-trav"));
    assert!(!finding.evidence.contains("root:x:0:0"));
    let exchange = finding
        .http_exchange
        .as_ref()
        .expect("traversal finding carries a bounded exchange");
    assert_eq!(exchange.method, "GET");
    assert!(exchange.path.starts_with("/download"));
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
        "raw payload marker leaked into the exchange body prefix"
    );
    let repeated = findings("localhost", &service);
    assert_eq!(
        (first[0].id.clone(), first[0].rule_id.clone()),
        (repeated[0].id.clone(), repeated[0].rule_id.clone())
    );
    assert!(finding.id.contains(":web-traversal-"));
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
fn policy_fingerprint_tracks_traversal_independently() {
    let base = Config {
        enabled: true,
        max_pages: 1,
        max_requests: 12,
        ..Default::default()
    };
    let mut on = base.clone();
    on.traversal_checks = true;
    on.max_traversal_checks = 1;
    on.validate().unwrap();
    assert_ne!(
        super::policy::fingerprint(&base),
        super::policy::fingerprint(&on)
    );
}
