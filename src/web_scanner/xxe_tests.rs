// SPDX-License-Identifier: AGPL-3.0-only
//! Deterministic loopback fixtures for XML entity-expansion verification.
use super::xxe::{Confidence, Fixture, Outcome};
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
    Expanded,
    OneExpanded,
    RawEcho,
    Unstable,
    Encoded,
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
            let mut entity_seen = 0usize;
            let mut counter = 0usize;
            while !stop.load(Ordering::Acquire) && Instant::now() < deadline {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(1)))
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
                let path = head
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/")
                    .to_owned();
                paths.push(path.clone());
                count.fetch_add(1, Ordering::SeqCst);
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
                let entity = body.contains("<!ENTITY");
                if entity {
                    entity_seen += 1;
                }
                counter += 1;
                let marker = body
                    .split("cumo-xxe-")
                    .nth(1)
                    .and_then(|rest| rest.get(..16))
                    .unwrap_or("0000000000000000")
                    .to_owned();
                let expand = match mode {
                    Mode::Expanded => entity,
                    Mode::OneExpanded => entity && entity_seen == 1,
                    Mode::Encoded => entity,
                    _ => false,
                };
                let response_body = match mode {
                    Mode::RawEcho => format!("<echo>{body}</echo>"),
                    Mode::Unstable => format!("<html>counter {counter}</html>"),
                    Mode::BudgetLinks if path == "/" => "<html><a href='/leaf'>1</a></html>".into(),
                    _ if expand => format!("<cumo>cumo-xxe-{marker}</cumo>"),
                    _ => "<cumo>stable page</cumo>".into(),
                };
                let encoding = if mode == Mode::Encoded {
                    "Content-Encoding: gzip\r\n"
                } else {
                    ""
                };
                let media = if mode == Mode::BudgetLinks && path == "/" {
                    "text/html"
                } else {
                    "application/xml"
                };
                let response = format!(
                    "HTTP/1.1 200 Fixture\r\nContent-Type: {media}\r\n{encoding}Content-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                    response_body.len()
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

fn fixture() -> Fixture {
    Fixture {
        path: "/import".into(),
        part: "xml".into(),
        filename: "cumo.xml".into(),
    }
}

fn config(requests: usize) -> Config {
    Config {
        enabled: true,
        max_pages: 1,
        max_requests: requests,
        xxe_checks: true,
        max_xxe_checks: 1,
        xxe_fixtures: vec![fixture()],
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
fn expansion_in_both_documents_is_confirmed() {
    let report = run_fixture(Mode::Expanded, &config(8));
    report.validate().unwrap();
    let xxe = report.xxe.as_ref().unwrap();
    assert_eq!(xxe.candidates, 1);
    assert_eq!(xxe.evaluated, 1);
    assert_eq!(xxe.confirmed, 1);
    let row = &xxe.rows[0];
    assert_eq!(row.outcome, Outcome::EntityExpansion);
    assert_eq!(row.confidence, Confidence::Confirmed);
    assert_eq!(row.placement, Placement::Form);
    assert!(
        row.tests
            .iter()
            .all(|test| test.signature.is_some() && !test.payload_present)
    );
    let encoded = serde_json::to_string(&report).unwrap();
    assert!(!encoded.contains("cumo-xxe"));
    assert!(!encoded.contains("<!ENTITY"));
    assert!(encoded.contains("entity_expansion"));
}

#[test]
fn one_document_or_a_raw_echo_stays_unconfirmed() {
    let report = run_fixture(Mode::OneExpanded, &config(8));
    report.validate().unwrap();
    let xxe = report.xxe.as_ref().unwrap();
    assert_eq!(xxe.confirmed, 0);
    assert_eq!(xxe.rows[0].outcome, Outcome::ExpansionObserved);
    assert_eq!(xxe.rows[0].confidence, Confidence::Unconfirmed);

    let report = run_fixture(Mode::RawEcho, &config(8));
    report.validate().unwrap();
    let xxe = report.xxe.as_ref().unwrap();
    assert_eq!(xxe.confirmed, 0);
    assert!(
        xxe.rows[0]
            .tests
            .iter()
            .all(|test| test.payload_present && test.signature.is_none())
    );
}

#[test]
fn duplicate_fixture_identity_is_rejected() {
    let mut first = fixture();
    let mut second = fixture();
    second.part = "payload".into();
    let mut config = Config {
        enabled: true,
        max_pages: 1,
        max_requests: 16,
        xxe_checks: true,
        max_xxe_checks: 2,
        xxe_fixtures: vec![first.clone(), second],
        ..Default::default()
    };
    config.validate().unwrap();
    // Same path and part would collapse two rows into one finding identity.
    let mut duplicate = fixture();
    duplicate.filename = "other.xml".into();
    config.xxe_fixtures = vec![first.clone(), duplicate];
    assert!(config.validate().is_err());
    first.path = "/import/other".into();
    config.xxe_fixtures = vec![first, fixture()];
    config.validate().unwrap();
}

#[test]
fn stable_origin_without_expansion_has_no_signature() {
    let report = run_fixture(Mode::Stable, &config(8));
    report.validate().unwrap();
    let xxe = report.xxe.as_ref().unwrap();
    assert_eq!(xxe.rows[0].outcome, Outcome::NoExpansion);
    assert_eq!(xxe.rows[0].confidence, Confidence::Unconfirmed);
}

#[test]
fn unstable_or_encoded_observations_never_confirm() {
    let report = run_fixture(Mode::Unstable, &config(8));
    report.validate().unwrap();
    assert_eq!(
        report.xxe.as_ref().unwrap().rows[0].outcome,
        Outcome::Unstable
    );
    let report = run_fixture(Mode::Encoded, &config(8));
    report.validate().unwrap();
    let xxe = report.xxe.as_ref().unwrap();
    assert_eq!(xxe.confirmed, 0);
    assert_eq!(xxe.evaluated, 0);
    assert!(
        xxe.rows
            .iter()
            .all(|row| row.outcome == Outcome::Unassessed)
    );
}

#[test]
fn request_budget_stops_with_an_unassessed_row() {
    let server = Server::new(Mode::BudgetLinks);
    let report = run(
        server.endpoint(),
        "/",
        true,
        "",
        &Config {
            max_pages: 2,
            max_requests: 5,
            ..config(5)
        },
        &mut || true,
    );
    server.finish();
    report.validate().unwrap();
    let xxe = report.xxe.as_ref().unwrap();
    assert_eq!(xxe.evaluated, 0);
    assert_eq!(xxe.rows[0].outcome, Outcome::Unassessed);
    assert_eq!(report.requests, 5);
    assert_eq!(report.status, "limited");
}

#[test]
fn cancellation_stops_without_confirmation() {
    let server = Server::new(Mode::Expanded);
    let count = server.requests.clone();
    let report = run(
        server.endpoint(),
        "/",
        true,
        "",
        &config(8),
        &mut move || count.load(Ordering::SeqCst) < 3,
    );
    server.finish();
    report.validate().unwrap();
    assert_eq!(report.status, "cancelled");
    assert!(
        report
            .xxe
            .as_ref()
            .unwrap()
            .rows
            .iter()
            .all(|row| row.confidence != Confidence::Confirmed)
    );
}

#[test]
fn xxe_verification_requires_declared_fixtures_and_sufficient_budgets() {
    for config in [
        Config {
            xxe_checks: true,
            enabled: false,
            xxe_fixtures: vec![fixture()],
            ..Default::default()
        },
        Config {
            xxe_checks: true,
            enabled: true,
            max_requests: 4,
            xxe_fixtures: vec![fixture()],
            ..Default::default()
        },
        Config {
            xxe_checks: true,
            enabled: true,
            ..Default::default()
        },
        Config {
            xxe_checks: false,
            enabled: true,
            xxe_fixtures: vec![fixture()],
            max_requests: 8,
            ..Default::default()
        },
    ] {
        assert!(config.validate().is_err());
    }
    let mut invalid = fixture();
    invalid.filename = "cumo.txt".into();
    assert!(
        Config {
            xxe_checks: true,
            enabled: true,
            max_requests: 8,
            xxe_fixtures: vec![invalid],
            ..Default::default()
        }
        .validate()
        .is_err()
    );
    Config {
        enabled: true,
        max_requests: 8,
        xxe_checks: true,
        xxe_fixtures: vec![fixture()],
        ..Default::default()
    }
    .validate()
    .unwrap();
}

#[test]
fn declared_fixture_outside_the_selected_subtree_is_not_probed() {
    let server = Server::new(Mode::Expanded);
    let report = run(server.endpoint(), "/app", true, "", &config(8), &mut || {
        true
    });
    let paths = server.finish();
    assert_eq!(paths, vec!["/app".to_string()]);
    report.validate().unwrap();
    let xxe = report.xxe.as_ref().unwrap();
    assert_eq!(xxe.candidates, 1);
    assert_eq!(xxe.omitted, 1);
    assert!(xxe.rows.is_empty());
    assert_eq!(report.coverage.maintenance_requests, 0);
}

#[test]
fn disabled_xxe_keeps_report_and_wire_config_unchanged() {
    let report = run_fixture(
        Mode::Expanded,
        &Config {
            enabled: true,
            ..Default::default()
        },
    );
    report.validate().unwrap();
    assert!(report.xxe.is_none());
    assert!(!serde_json::to_string(&report).unwrap().contains("\"xxe\":"));
    assert_eq!(report.coverage.maintenance_requests, 0);
    let encoded = serde_json::to_value(Config {
        enabled: true,
        ..Default::default()
    })
    .unwrap();
    assert!(encoded.get("xxe_checks").is_none());
    assert!(encoded.get("xxe_fixtures").is_none());
}

#[test]
fn forged_confirmed_rows_and_tampered_evidence_are_rejected_on_import() {
    let report = run_fixture(Mode::Expanded, &config(8));
    report.validate().unwrap();
    let mut forged = report.clone();
    forged.xxe.as_mut().unwrap().rows[0].tests[1].signature = None;
    assert!(forged.validate().is_err());
    let mut forged = report.clone();
    forged.xxe.as_mut().unwrap().rows[0].evidence_hash = "0".repeat(64);
    assert!(forged.validate().is_err());
    let mut unconfirmed = run_fixture(Mode::OneExpanded, &config(8));
    let row = &mut unconfirmed.xxe.as_mut().unwrap().rows[0];
    row.outcome = Outcome::EntityExpansion;
    row.confidence = Confidence::Confirmed;
    assert!(unconfirmed.validate().is_err());
}

#[test]
fn confirmed_row_becomes_a_high_severity_cwe611_web_finding() {
    let server = Server::new(Mode::Expanded);
    let port = server.address.port();
    let report = run(server.endpoint(), "/", true, "", &config(8), &mut || true);
    server.finish();
    report.validate().unwrap();
    let mut service: crate::model::Service = serde_json::from_value(serde_json::json!({
        "port": port, "protocol":"TCP", "name":"HTTP", "basis":"observed", "evidence":"fixture"
    }))
    .unwrap();
    service.fingerprint.web_scans.push(report);
    let first = findings("127.0.0.1", &service);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].finding_type, "web_xxe_expansion");
    assert_eq!(first[0].severity, "high");
    assert_eq!(
        first[0].references,
        ["https://cwe.mitre.org/data/definitions/611.html"]
    );
    assert!(first[0].evidence.contains("not established"));
    assert!(!first[0].evidence.contains("cumo-xxe"));
    let exchange = first[0]
        .http_exchange
        .as_ref()
        .expect("XXE finding carries a bounded exchange");
    assert_eq!(exchange.method, "POST");
    assert_eq!(exchange.path, "/import");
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
        exchange.response_body_prefix.as_deref().is_none_or(|body| {
            !body.contains("cumo-xxe-") && !body.contains("&innera;") && !body.contains("innerb")
        }),
        "raw XML entity payload leaked into the exchange body prefix"
    );
}
