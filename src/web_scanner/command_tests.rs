// SPDX-License-Identifier: AGPL-3.0-only
//! Deterministic loopback fixtures for command-engine signature verification.
use super::command::{Confidence, Outcome, ShellClass};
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
    ShellError,
    OneSignature,
    EchoOnly,
    Unstable,
    Encoded,
    SignatureInBaseline,
    BudgetLinks,
    /// Echoes whichever value it received and adds a command-engine error for
    /// payloads, which is how a page that prints the submitted host behaves.
    EchoWithShellError,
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
                let payload = value.starts_with("cumo-cmd-");
                let body = match mode {
                    Mode::Stable => stable(),
                    Mode::ShellError => {
                        if payload {
                            shell_error()
                        } else {
                            stable()
                        }
                    }
                    Mode::OneSignature => {
                        if payload {
                            payload_seen += 1;
                            if payload_seen == 1 {
                                shell_error()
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
                            shell_error()
                        } else {
                            stable()
                        }
                    }
                    Mode::EchoWithShellError => {
                        if payload {
                            format!("<html>seen:{value}</html>{}", shell_error())
                        } else {
                            format!("<html>seen:{value}</html>")
                        }
                    }
                    Mode::SignatureInBaseline => shell_error(),
                    Mode::BudgetLinks => {
                        if path.starts_with("/ping/c") {
                            "<html>leaf</html>".into()
                        } else if path.starts_with("/ping") {
                            "<html>stable<a href='/ping/c1'>1</a></html>".into()
                        } else {
                            stable()
                        }
                    }
                };
                let status = "200 Fixture";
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

fn shell_error() -> String {
    "<html>sh: 1: Syntax error: \"(\" unexpected</html>".into()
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
        command_checks: true,
        max_command_checks: checks,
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
fn stable_command_engine_signature_on_both_probes_is_confirmed() {
    let report = run_fixture(Mode::ShellError, "/ping?host=seed", &config(1, 12));
    report.validate().unwrap();
    let command = report.command.as_ref().unwrap();
    assert_eq!(command.candidates, 1);
    assert_eq!(command.evaluated, 1);
    assert_eq!(command.omitted, 0);
    assert_eq!(command.confirmed, 1);
    let row = &command.rows[0];
    assert_eq!(row.outcome, Outcome::CommandSignature);
    assert_eq!(row.confidence, Confidence::Confirmed);
    assert!(
        row.tests
            .iter()
            .all(|test| test.signature == Some(ShellClass::ShellSyntax))
    );
    assert_eq!(
        row.tests[0].body_hash.as_ref().unwrap(),
        row.tests[1].body_hash.as_ref().unwrap()
    );
    let encoded = serde_json::to_string(&report).unwrap();
    assert!(!encoded.contains("cumo-cmd"));
    assert!(!encoded.contains("Syntax error"));
    assert!(encoded.contains("shell_syntax"));
    assert!(row.http_exchange.is_some());
}

#[test]
fn an_echoed_host_still_confirms_a_command_signature() {
    // The page prints the submitted host, so the matched control pair differs by
    // the marker alone. The pair must stay comparable or the signature on both
    // probes is lost to an "unstable baseline".
    let report = run_fixture(Mode::EchoWithShellError, "/ping?host=seed", &config(1, 12));
    report.validate().unwrap();
    let command = report.command.as_ref().unwrap();
    let row = &command.rows[0];
    assert_eq!(
        row.baseline.as_ref().unwrap().body_hash,
        row.control.as_ref().unwrap().body_hash
    );
    assert_eq!(row.outcome, Outcome::CommandSignature);
    assert_eq!(row.confidence, Confidence::Confirmed);
    assert_eq!(command.confirmed, 1);
}

#[test]
fn one_of_two_signatures_or_an_echo_stays_unconfirmed() {
    let report = run_fixture(Mode::OneSignature, "/ping?host=seed", &config(1, 12));
    report.validate().unwrap();
    let command = report.command.as_ref().unwrap();
    assert_eq!(command.confirmed, 0);
    assert_eq!(command.rows[0].outcome, Outcome::Signature);
    assert_eq!(command.rows[0].confidence, Confidence::Unconfirmed);

    let report = run_fixture(Mode::EchoOnly, "/ping?host=seed", &config(1, 12));
    report.validate().unwrap();
    let command = report.command.as_ref().unwrap();
    assert_eq!(command.confirmed, 0);
    assert_eq!(command.rows[0].outcome, Outcome::Inconclusive);
    assert!(
        command.rows[0]
            .tests
            .iter()
            .all(|test| test.payload_present && test.signature.is_none())
    );
}

#[test]
fn unstable_or_encoded_observations_never_confirm() {
    let report = run_fixture(Mode::Unstable, "/ping?host=seed", &config(1, 12));
    report.validate().unwrap();
    let command = report.command.as_ref().unwrap();
    assert_eq!(command.confirmed, 0);
    assert_eq!(command.rows[0].outcome, Outcome::Unstable);
    assert_eq!(command.rows[0].confidence, Confidence::Inconclusive);

    let report = run_fixture(Mode::Encoded, "/ping?host=seed", &config(1, 12));
    report.validate().unwrap();
    let command = report.command.as_ref().unwrap();
    assert_eq!(command.confirmed, 0);
    assert_eq!(command.rows[0].outcome, Outcome::Unassessed);
}

#[test]
fn signature_already_in_controls_is_not_a_differential() {
    let report = run_fixture(Mode::SignatureInBaseline, "/ping?host=seed", &config(1, 12));
    report.validate().unwrap();
    let command = report.command.as_ref().unwrap();
    assert_eq!(command.confirmed, 0);
    assert_ne!(command.rows[0].confidence, Confidence::Confirmed);
    assert!(
        command.rows[0]
            .baseline
            .as_ref()
            .unwrap()
            .signature
            .is_some()
    );
}

#[test]
fn stable_origin_without_payload_has_no_signature() {
    let report = run_fixture(Mode::Stable, "/ping?host=seed", &config(1, 12));
    report.validate().unwrap();
    let command = report.command.as_ref().unwrap();
    assert_eq!(command.confirmed, 0);
    assert_eq!(command.rows[0].outcome, Outcome::NoSignature);
    assert_eq!(command.rows[0].confidence, Confidence::Unconfirmed);
}

#[test]
fn request_budget_stops_with_an_unassessed_row() {
    let server = Server::new(Mode::BudgetLinks);
    let report = run(
        server.endpoint(),
        "/ping?host=seed",
        true,
        "",
        &Config {
            enabled: true,
            max_pages: 2,
            max_requests: 5,
            command_checks: true,
            max_command_checks: 1,
            ..Default::default()
        },
        &mut || true,
    );
    server.finish();
    report.validate().unwrap();
    let command = report.command.as_ref().unwrap();
    assert_eq!(command.candidates, 1);
    assert_eq!(command.evaluated, 0);
    assert_eq!(command.rows[0].outcome, Outcome::Unassessed);
    assert_eq!(report.requests, 5);
    assert_eq!(report.status, "limited");
}

#[test]
fn cancellation_stops_with_an_omitted_candidate() {
    let server = Server::new(Mode::Stable);
    let count = server.requests.clone();
    let report = run(
        server.endpoint(),
        "/ping?a=1&b=2",
        true,
        "",
        &config(2, 12),
        &mut move || count.load(Ordering::SeqCst) < 3,
    );
    server.finish();
    report.validate().unwrap();
    let command = report.command.as_ref().unwrap();
    assert_eq!(report.status, "cancelled");
    assert_eq!(command.candidates, 2);
    assert_eq!(command.rows.len(), 1);
    assert_eq!(command.omitted, 1);
    assert_eq!(command.rows[0].outcome, Outcome::Unassessed);
    assert!(
        command
            .rows
            .iter()
            .all(|row| row.confidence != Confidence::Confirmed)
    );
}

#[test]
fn command_verification_requires_anonymous_fresh_scope_and_sufficient_budgets() {
    for config in [
        Config {
            command_checks: true,
            enabled: false,
            ..Default::default()
        },
        Config {
            command_checks: true,
            enabled: true,
            max_requests: 4,
            max_command_checks: 1,
            ..Default::default()
        },
        Config {
            command_checks: true,
            enabled: true,
            max_bytes: 32768,
            max_command_checks: 1,
            ..Default::default()
        },
        Config {
            command_checks: true,
            enabled: true,
            max_command_checks: 5,
            ..Default::default()
        },
    ] {
        assert!(config.validate().is_err());
    }
}

#[test]
fn disabled_command_keeps_report_and_wire_config_unchanged() {
    let report = run_fixture(
        Mode::ShellError,
        "/ping?host=seed",
        &Config {
            enabled: true,
            ..Default::default()
        },
    );
    report.validate().unwrap();
    assert!(report.command.is_none());
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("\"command\":")
    );
    assert_eq!(report.coverage.maintenance_requests, 0);
    let encoded = serde_json::to_value(Config {
        enabled: true,
        ..Default::default()
    })
    .unwrap();
    assert!(encoded.get("command_checks").is_none());
    assert!(encoded.get("max_command_checks").is_none());
}

#[test]
fn forged_confirmed_rows_and_tampered_evidence_are_rejected_on_import() {
    let report = run_fixture(Mode::ShellError, "/ping?host=seed", &config(1, 12));
    report.validate().unwrap();
    let mut forged = report.clone();
    forged.command.as_mut().unwrap().rows[0].tests[1].signature = None;
    assert!(forged.validate().is_err());
    let mut forged = report.clone();
    forged.command.as_mut().unwrap().rows[0].evidence_hash = "0".repeat(64);
    assert!(forged.validate().is_err());
    let mut unconfirmed = run_fixture(Mode::OneSignature, "/ping?host=seed", &config(1, 12));
    let row = &mut unconfirmed.command.as_mut().unwrap().rows[0];
    row.outcome = Outcome::CommandSignature;
    row.confidence = Confidence::Confirmed;
    assert!(unconfirmed.validate().is_err());
}

#[test]
fn confirmed_row_becomes_a_critical_severity_cwe78_web_finding() {
    let server = Server::new(Mode::ShellError);
    let port = server.address.port();
    let report = run(
        server.endpoint(),
        "/ping?host=seed",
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
    assert_eq!(finding.finding_type, "web_command_signature");
    assert_eq!(finding.severity, "critical");
    assert_eq!(
        finding.references,
        ["https://cwe.mitre.org/data/definitions/78.html"]
    );
    assert!(finding.title.contains("injection not verified"));
    assert!(finding.evidence.contains("shell_syntax"));
    assert!(finding.evidence.contains("are not established"));
    assert!(!finding.evidence.contains("cumo-cmd"));
    let exchange = finding
        .http_exchange
        .as_ref()
        .expect("command finding carries a bounded exchange");
    assert_eq!(exchange.method, "GET");
    assert!(exchange.path.starts_with("/ping"));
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
        "raw command payload marker leaked into the exchange body prefix"
    );
    let repeated = findings("localhost", &service);
    assert_eq!(first[0].id, repeated[0].id);
    assert_eq!(first[0].rule_id, repeated[0].rule_id);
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
fn policy_fingerprint_tracks_command_independently() {
    let base = Config {
        enabled: true,
        max_pages: 1,
        max_requests: 12,
        ..Default::default()
    };
    let mut command_on = base.clone();
    command_on.command_checks = true;
    command_on.max_command_checks = 1;
    command_on.validate().unwrap();
    assert_ne!(
        super::policy::fingerprint(&base),
        super::policy::fingerprint(&command_on)
    );
    let mut crlf_on = base;
    crlf_on.crlf_checks = true;
    crlf_on.max_crlf_checks = 1;
    crlf_on.validate().unwrap();
    assert_ne!(
        super::policy::fingerprint(&command_on),
        super::policy::fingerprint(&crlf_on)
    );
}
