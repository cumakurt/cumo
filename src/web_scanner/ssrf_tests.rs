// SPDX-License-Identifier: AGPL-3.0-only
//! Deterministic loopback fixtures for differential SSRF metadata-fingerprint verification.
use super::ssrf::{Confidence, Fingerprint, Outcome};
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
    Metadata,
    OneFingerprint,
    EchoOnly,
    Unstable,
    Encoded,
    FingerprintInBaseline,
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
                let payload = value.starts_with("cumo-ssrf-") || value == "127.0.0.1";
                let body = match mode {
                    Mode::Stable => stable(),
                    Mode::Metadata => {
                        if payload {
                            metadata()
                        } else {
                            stable()
                        }
                    }
                    Mode::OneFingerprint => {
                        if payload {
                            payload_seen += 1;
                            if payload_seen == 1 {
                                metadata()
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
                            metadata()
                        } else {
                            stable()
                        }
                    }
                    Mode::FingerprintInBaseline => metadata(),
                    Mode::StatusChange => {
                        if payload {
                            metadata()
                        } else {
                            stable()
                        }
                    }
                    Mode::MismatchedClasses => {
                        if payload {
                            payload_seen += 1;
                            if payload_seen == 1 {
                                metadata()
                            } else {
                                iam_credentials()
                            }
                        } else {
                            stable()
                        }
                    }
                    Mode::BudgetLinks => {
                        if path.starts_with("/fetch/c") {
                            "<html>leaf</html>".into()
                        } else if path.starts_with("/fetch") {
                            "<html>stable<a href='/fetch/c1'>1</a></html>".into()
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

fn metadata() -> String {
    "<html>ami-id\ni-0abc\nlatest/meta-data/</html>".into()
}

fn iam_credentials() -> String {
    "<html>iam/security-credentials/role-name</html>".into()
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

fn config(max_ssrf_checks: usize, max_requests: usize) -> Config {
    Config {
        enabled: true,
        max_pages: 1,
        ssrf_checks: true,
        max_ssrf_checks,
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
fn stable_metadata_fingerprint_on_both_probes_is_confirmed() {
    let report = run_fixture(Mode::Metadata, "/fetch?host=seed", &config(1, 12));
    report.validate().unwrap();
    let ssrf = report.ssrf.as_ref().unwrap();
    assert_eq!(ssrf.candidates, 1);
    assert_eq!(ssrf.evaluated, 1);
    assert_eq!(ssrf.confirmed, 1);
    let row = &ssrf.rows[0];
    assert_eq!(row.outcome, Outcome::MetadataFingerprint);
    assert_eq!(row.confidence, Confidence::Confirmed);
    assert!(
        row.tests
            .iter()
            .all(|test| test.fingerprint == Some(Fingerprint::AwsMetadata))
    );
    assert!(row.baseline.as_ref().unwrap().fingerprint.is_none());
    assert_eq!(
        row.tests[0].body_hash.as_ref().unwrap(),
        row.tests[1].body_hash.as_ref().unwrap()
    );
    let encoded = serde_json::to_string(&report).unwrap();
    assert!(!encoded.contains("cumo-ssrf"));
    assert!(!encoded.contains("127.0.0.1"));
    assert!(!encoded.contains("ami-id"));
    assert!(encoded.contains("aws_metadata"));
}

#[test]
fn internal_ip_echo_without_fingerprint_is_not_evidence() {
    let report = run_fixture(Mode::EchoOnly, "/fetch?host=seed", &config(1, 12));
    report.validate().unwrap();
    let row = &report.ssrf.as_ref().unwrap().rows[0];
    assert_eq!(row.confidence, Confidence::Inconclusive);
    assert!(row.tests.iter().all(|test| test.fingerprint.is_none()));
    assert!(row.tests.iter().all(|test| test.payload_present));
}

#[test]
fn one_of_two_fingerprints_stays_unconfirmed() {
    let report = run_fixture(Mode::OneFingerprint, "/fetch?host=seed", &config(1, 12));
    report.validate().unwrap();
    assert_eq!(report.ssrf.as_ref().unwrap().confirmed, 0);
    assert_eq!(
        report.ssrf.as_ref().unwrap().rows[0].outcome,
        Outcome::FingerprintObserved
    );
}

#[test]
fn mismatched_fingerprint_classes_stay_unconfirmed() {
    let report = run_fixture(Mode::MismatchedClasses, "/fetch?host=seed", &config(1, 12));
    report.validate().unwrap();
    let row = &report.ssrf.as_ref().unwrap().rows[0];
    assert_eq!(row.confidence, Confidence::Unconfirmed);
    assert_ne!(row.tests[0].fingerprint, row.tests[1].fingerprint);
}

#[test]
fn unstable_baseline_and_control_never_confirm() {
    let report = run_fixture(Mode::Unstable, "/fetch?host=seed", &config(1, 12));
    report.validate().unwrap();
    assert_eq!(
        report.ssrf.as_ref().unwrap().rows[0].outcome,
        Outcome::Unstable
    );
}

#[test]
fn encoded_responses_are_unassessed() {
    let report = run_fixture(Mode::Encoded, "/fetch?host=seed", &config(1, 12));
    report.validate().unwrap();
    let row = &report.ssrf.as_ref().unwrap().rows[0];
    assert_eq!(row.outcome, Outcome::Unassessed);
    assert!(
        row.baseline
            .iter()
            .chain(&row.control)
            .chain(&row.tests)
            .all(|observation| !observation.complete && observation.fingerprint.is_none())
    );
}

#[test]
fn fingerprint_already_in_controls_is_not_a_differential() {
    let report = run_fixture(
        Mode::FingerprintInBaseline,
        "/fetch?host=seed",
        &config(1, 12),
    );
    report.validate().unwrap();
    assert_eq!(report.ssrf.as_ref().unwrap().confirmed, 0);
    assert!(
        report.ssrf.as_ref().unwrap().rows[0]
            .baseline
            .as_ref()
            .unwrap()
            .fingerprint
            .is_some()
    );
}

#[test]
fn status_change_on_tests_blocks_confirmation() {
    let report = run_fixture(Mode::StatusChange, "/fetch?host=seed", &config(1, 12));
    report.validate().unwrap();
    assert_eq!(report.ssrf.as_ref().unwrap().confirmed, 0);
    assert_eq!(report.ssrf.as_ref().unwrap().rows[0].tests[0].status, 500);
}

#[test]
fn request_budget_stops_with_an_unassessed_row() {
    let server = Server::new(Mode::BudgetLinks);
    let report = run(
        server.endpoint(),
        "/fetch?host=seed",
        true,
        "",
        &Config {
            enabled: true,
            max_pages: 2,
            max_requests: 5,
            ssrf_checks: true,
            max_ssrf_checks: 1,
            ..Default::default()
        },
        &mut || true,
    );
    server.finish();
    report.validate().unwrap();
    assert_eq!(report.ssrf.as_ref().unwrap().evaluated, 0);
    assert_eq!(report.status, "limited");
}

#[test]
fn cancellation_stops_with_an_unassessed_row_and_explicit_omission() {
    let server = Server::new(Mode::Stable);
    let count = server.requests.clone();
    let report = run(
        server.endpoint(),
        "/fetch?a=1&b=2",
        true,
        "",
        &config(2, 12),
        &mut move || count.load(Ordering::SeqCst) < 4,
    );
    server.finish();
    report.validate().unwrap();
    let ssrf = report.ssrf.as_ref().unwrap();
    assert_eq!(report.status, "cancelled");
    assert_eq!(ssrf.omitted, 1);
    assert_eq!(ssrf.rows[0].outcome, Outcome::Unassessed);
}

#[test]
fn ssrf_verification_requires_anonymous_fresh_scope_and_sufficient_budgets() {
    for config in [
        Config {
            ssrf_checks: true,
            enabled: false,
            ..Default::default()
        },
        Config {
            ssrf_checks: true,
            enabled: true,
            max_ssrf_checks: 5,
            ..Default::default()
        },
    ] {
        assert!(config.validate().is_err());
    }
}

#[test]
fn disabled_ssrf_keeps_report_and_wire_config_unchanged() {
    let server = Server::new(Mode::Metadata);
    let report = run(
        server.endpoint(),
        "/fetch?host=seed",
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
    assert!(report.ssrf.is_none());
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("\"ssrf\":")
    );
    let encoded = serde_json::to_value(Config::default()).unwrap();
    assert!(encoded.get("ssrf_checks").is_none());
}

#[test]
fn forged_confirmed_rows_are_rejected_on_import() {
    let report = run_fixture(Mode::Metadata, "/fetch?host=seed", &config(1, 12));
    report.validate().unwrap();
    let mut forged = report.clone();
    forged.ssrf.as_mut().unwrap().rows[0].tests[1].fingerprint = None;
    assert!(forged.validate().is_err());
    let mut unconfirmed = run_fixture(Mode::OneFingerprint, "/fetch?host=seed", &config(1, 12));
    unconfirmed.validate().unwrap();
    let row = &mut unconfirmed.ssrf.as_mut().unwrap().rows[0];
    row.outcome = Outcome::MetadataFingerprint;
    row.confidence = Confidence::Confirmed;
    assert!(unconfirmed.validate().is_err());
}

#[test]
fn confirmed_row_becomes_a_web_finding_with_stable_identity_and_no_payload() {
    let server = Server::new(Mode::Metadata);
    let port = server.address.port();
    let report = run(
        server.endpoint(),
        "/fetch?host=seed",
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
    assert_eq!(finding.finding_type, "web_ssrf_fingerprint");
    assert_eq!(finding.severity, "high");
    assert_eq!(finding.confidence, "verified_ssrf_fingerprint");
    assert_eq!(
        finding.references,
        ["https://cwe.mitre.org/data/definitions/918.html"]
    );
    assert!(finding.title.contains("SSRF not verified"));
    assert!(
        finding
            .evidence
            .contains("No request to any external host was sent")
    );
    assert!(!finding.evidence.contains("cumo-ssrf"));
    assert!(!finding.evidence.contains("127.0.0.1"));
    let exchange = finding
        .http_exchange
        .as_ref()
        .expect("SSRF finding carries a bounded exchange");
    assert_eq!(exchange.method, "GET");
    assert!(exchange.path.starts_with("/fetch"));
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
        "raw SSRF payload marker leaked into the exchange body prefix"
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
fn policy_fingerprint_tracks_ssrf_independently() {
    let base = Config {
        enabled: true,
        max_pages: 1,
        max_requests: 12,
        ..Default::default()
    };
    let mut on = base.clone();
    on.ssrf_checks = true;
    on.max_ssrf_checks = 1;
    on.validate().unwrap();
    assert_ne!(
        super::policy::fingerprint(&base),
        super::policy::fingerprint(&on)
    );
}
