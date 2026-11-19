// SPDX-License-Identifier: AGPL-3.0-only
//! Deterministic loopback fixtures for the non-mutating query verification ledger.
use super::verification::{Confidence, Outcome};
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
    Ignore,
    IgnoreLinked,
    ReflectAll,
    ReflectTestOnly,
    Encoded,
    /// Echoes the probe value and adds a per-request counter, so nothing about
    /// the response is stable between the matched control requests.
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
                    .map(|(_, value)| value.to_owned())
                    .unwrap_or_default();
                let (headers, body) = match mode {
                    Mode::Ignore => ("Content-Type: text/html\r\n", stable()),
                    Mode::IgnoreLinked => (
                        "Content-Type: text/html\r\n",
                        if path.starts_with("/search") {
                            "<html>stable page<a href='/search/c1'>1</a><a href='/search/c2'>2</a><a href='/search/c3'>3</a></html>".into()
                        } else {
                            "<html>leaf</html>".into()
                        },
                    ),
                    Mode::ReflectAll => (
                        "Content-Type: text/html\r\n",
                        format!("<html>seen:{value}</html>"),
                    ),
                    Mode::ReflectTestOnly => (
                        "Content-Type: text/html\r\n",
                        if value.starts_with("cumo-t-") {
                            format!("<html>seen:{value}</html>")
                        } else {
                            stable()
                        },
                    ),
                    Mode::Encoded => (
                        "Content-Type: text/html\r\nContent-Encoding: gzip\r\n",
                        "encoded-body".into(),
                    ),
                    Mode::Unstable => (
                        "Content-Type: text/html\r\n",
                        format!(
                            "<html>seen:{value} serial:{}</html>",
                            count.load(Ordering::SeqCst)
                        ),
                    ),
                };
                let response = format!(
                    "HTTP/1.1 200 Fixture\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

fn config(max_reflection_checks: usize, max_requests: usize) -> Config {
    Config {
        enabled: true,
        max_pages: 1,
        reflection_checks: true,
        max_reflection_checks,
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
fn benign_reflection_of_the_test_marker_stays_unconfirmed() {
    let report = run_fixture(Mode::ReflectTestOnly, "/search?q=seed", &config(1, 12));
    report.validate().unwrap();
    let verification = report.verification.as_ref().unwrap();
    assert_eq!(verification.candidates, 1);
    assert_eq!(verification.evaluated, 1);
    assert_eq!(verification.omitted, 0);
    assert_eq!(verification.rows.len(), 1);
    assert_eq!(verification.rows[0].outcome, Outcome::Reflected);
    assert_eq!(verification.rows[0].confidence, Confidence::Unconfirmed);
    assert_ne!(verification.rows[0].confidence, Confidence::Confirmed);
    let encoded = serde_json::to_string(&report).unwrap();
    assert!(!encoded.contains("cumo-b-"));
    assert!(!encoded.contains("cumo-c-"));
    assert!(!encoded.contains("cumo-t-"));
}

#[test]
fn stable_identical_responses_have_no_reflection_outcome() {
    let report = run_fixture(Mode::Ignore, "/search?q=seed", &config(1, 12));
    report.validate().unwrap();
    let row = &report.verification.as_ref().unwrap().rows[0];
    assert_eq!(row.outcome, Outcome::NotReflected);
    assert_eq!(row.confidence, Confidence::Unconfirmed);
    assert_eq!(
        row.baseline.as_ref().unwrap().body_hash,
        row.control.as_ref().unwrap().body_hash
    );
    assert_eq!(
        row.control.as_ref().unwrap().body_hash,
        row.test.as_ref().unwrap().body_hash
    );
}

#[test]
fn unstable_baseline_and_control_are_inconclusive() {
    let report = run_fixture(Mode::Unstable, "/search?q=seed", &config(1, 12));
    report.validate().unwrap();
    let row = &report.verification.as_ref().unwrap().rows[0];
    assert_eq!(row.outcome, Outcome::Unstable);
    assert_eq!(row.confidence, Confidence::Inconclusive);
    assert_ne!(
        row.baseline.as_ref().unwrap().body_hash,
        row.control.as_ref().unwrap().body_hash
    );
}

#[test]
fn an_echoed_probe_value_keeps_the_control_pair_comparable() {
    // The server repeats whichever value it received. The pair must still be
    // comparable, otherwise a real reflection or differential on an echoing
    // endpoint is silently reported as an unstable baseline.
    let report = run_fixture(Mode::ReflectAll, "/search?q=seed", &config(1, 12));
    report.validate().unwrap();
    let row = &report.verification.as_ref().unwrap().rows[0];
    assert_eq!(
        row.baseline.as_ref().unwrap().body_hash,
        row.control.as_ref().unwrap().body_hash
    );
    assert_eq!(row.outcome, Outcome::Reflected);
    assert_eq!(row.confidence, Confidence::Unconfirmed);
}

#[test]
fn encoded_bodies_are_unassessed_not_reflected() {
    let report = run_fixture(Mode::Encoded, "/search?q=seed", &config(1, 12));
    report.validate().unwrap();
    let row = &report.verification.as_ref().unwrap().rows[0];
    assert_eq!(row.outcome, Outcome::Unassessed);
    assert_eq!(row.confidence, Confidence::Unassessed);
    assert!(row.test.as_ref().unwrap().body_hash.is_none());
    assert!(!row.test.as_ref().unwrap().complete);
}

#[test]
fn request_budget_stops_with_explicit_omission() {
    let server = Server::new(Mode::IgnoreLinked);
    let report = run(
        server.endpoint(),
        "/search?a=1&b=2",
        true,
        "",
        &Config {
            enabled: true,
            max_pages: 4,
            max_requests: 7,
            reflection_checks: true,
            max_reflection_checks: 2,
            ..Default::default()
        },
        &mut || true,
    );
    server.finish();
    report.validate().unwrap();
    let verification = report.verification.as_ref().unwrap();
    assert_eq!(verification.candidates, 2);
    assert_eq!(
        (verification.rows.len(), verification.omitted),
        (1, 1),
        "budget stop must leave one assessed row and one explicit omission"
    );
    assert_eq!(report.requests, 7);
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
    let server = Server::new(Mode::Ignore);
    let count = server.requests.clone();
    let report = run(
        server.endpoint(),
        "/search?a=1&b=2",
        true,
        "",
        &config(2, 7),
        &mut move || count.load(Ordering::SeqCst) < 4,
    );
    server.finish();
    report.validate().unwrap();
    let verification = report.verification.as_ref().unwrap();
    assert_eq!(
        report.status,
        "cancelled",
        "candidates={} rows={} omitted={}",
        verification.candidates,
        verification.rows.len(),
        verification.omitted
    );
    assert_eq!(verification.candidates, 2);
    assert_eq!(verification.rows.len(), 1);
    assert_eq!(verification.omitted, 1);
    assert_eq!(verification.rows[0].outcome, Outcome::Unassessed);
    assert_eq!(verification.rows[0].confidence, Confidence::Unassessed);
    assert!(
        report
            .verification
            .as_ref()
            .unwrap()
            .rows
            .iter()
            .all(|row| row.confidence != Confidence::Confirmed)
    );
}

#[test]
fn verification_requires_anonymous_fresh_scope_and_sufficient_budgets() {
    for config in [
        Config {
            reflection_checks: true,
            enabled: false,
            ..Default::default()
        },
        Config {
            reflection_checks: true,
            enabled: true,
            max_requests: 3,
            max_reflection_checks: 1,
            ..Default::default()
        },
        Config {
            reflection_checks: true,
            enabled: true,
            max_bytes: 32768,
            max_reflection_checks: 1,
            ..Default::default()
        },
        Config {
            reflection_checks: true,
            enabled: true,
            max_reflection_checks: 9,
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
            reflection_checks: true,
            enabled: true,
            resume: Some(checkpoint),
            ..Default::default()
        }
        .validate()
        .is_err()
    );
}

#[test]
fn disabled_verification_keeps_report_shape_and_wire_config_unchanged() {
    let server = Server::new(Mode::Ignore);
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
    assert!(report.verification.is_none());
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("\"verification\":")
    );
    let encoded = serde_json::to_value(Config {
        enabled: true,
        ..Default::default()
    })
    .unwrap();
    assert!(encoded.get("reflection_checks").is_none());
    assert!(encoded.get("max_reflection_checks").is_none());
}
