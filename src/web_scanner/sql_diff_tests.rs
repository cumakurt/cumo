// SPDX-License-Identifier: AGPL-3.0-only
//! Deterministic loopback fixtures for differential SQL detection.
use super::sql_diff::{Confidence, Family, Outcome};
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

/// Simulated backend delay for timing fixtures. The real probe requests a multi-second delay,
/// but the fixture only needs to clear the detection floor (baseline median plus
/// `TIMING_THRESHOLD_MS`), so it stays small to keep the tests fast.
const FIXTURE_DELAY_MS: u64 = 260;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// True-class tautologies separate from false-class/baseline on both rounds.
    BooleanPositive,
    /// Body classes separate but positives switch media type (e.g. an error renderer).
    BooleanMediaSwitch,
    /// Positive-class requests are redirected to a login page.
    BooleanRedirectSwitch,
    /// Only the first round separates the classes.
    OneRoundOnly,
    /// Every probe returns a unique body (randomized/static variation).
    UniqueBodies,
    /// Every probe returns the same body (class-separation failure).
    IdenticalBodies,
    /// Delay probes sleep; no-delay probes and controls stay fast on both rounds.
    TimingPositive,
    /// Delay probes sleep on the first round only.
    TimingOneRound,
    /// No-delay probes also sleep well past the jitter band.
    TimingJitter,
    /// Only one of the two delay probes sleeps.
    TimingOneSlow,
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
            let deadline = Instant::now()
                + Duration::from_secs(
                    if mode == Mode::TimingPositive
                        || mode == Mode::TimingOneRound
                        || mode == Mode::TimingJitter
                        || mode == Mode::TimingOneSlow
                    {
                        30
                    } else {
                        10
                    },
                );
            let mut paths = Vec::new();
            let mut search_hits = 0usize;
            while !stop.load(Ordering::Acquire) && Instant::now() < deadline {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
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
                if path.starts_with("/search?") {
                    search_hits += 1;
                }
                let value = path
                    .split_once('?')
                    .and_then(|(_, query)| query.split('&').next())
                    .and_then(|part| part.split_once('='))
                    .map(|(_, value)| decode(value))
                    .unwrap_or_default();
                let is_tautology = value.contains(" and 1=1") || value.contains(" and 2=2");
                let is_contradiction = value.contains(" and 1=2") || value.contains(" and 2=3");
                let is_delay = value.contains("pg_sleep(");
                // Seed plus the first six interleaved probes (T, F, B, C, T', F') form round 0.
                let first_round = search_hits <= 7;
                let mut body = match mode {
                    Mode::BooleanPositive
                    | Mode::BooleanMediaSwitch
                    | Mode::BooleanRedirectSwitch => {
                        if is_tautology {
                            "<html>true-class</html>".into()
                        } else {
                            "<html>false-class</html>".into()
                        }
                    }
                    Mode::OneRoundOnly => {
                        if first_round && is_tautology {
                            "<html>true-class</html>".into()
                        } else {
                            "<html>false-class</html>".into()
                        }
                    }
                    Mode::UniqueBodies => format!("<html>unique:{value}</html>"),
                    Mode::IdenticalBodies => "<html>identical</html>".into(),
                    Mode::TimingPositive | Mode::TimingOneRound => {
                        if is_delay && (mode == Mode::TimingPositive || first_round) {
                            thread::sleep(Duration::from_millis(FIXTURE_DELAY_MS));
                        }
                        "<html>stable timing</html>".into()
                    }
                    Mode::TimingJitter => {
                        let extra = if is_delay {
                            FIXTURE_DELAY_MS
                        } else if is_tautology {
                            // No-delay probes sit far outside the jitter band while matched
                            // controls stay fast, so the median cannot absorb the gap.
                            FIXTURE_DELAY_MS
                        } else {
                            0
                        };
                        if extra > 0 {
                            thread::sleep(Duration::from_millis(extra));
                        }
                        "<html>stable timing</html>".into()
                    }
                    Mode::TimingOneSlow => {
                        // Only the first delay shape sleeps; the second (the `limit 1` subquery
                        // form) stays fast, so the round can never clear both delay gates.
                        if is_delay && !value.contains("limit") {
                            thread::sleep(Duration::from_millis(FIXTURE_DELAY_MS));
                        }
                        "<html>stable timing</html>".into()
                    }
                    Mode::BudgetLinks => {
                        if path.starts_with("/search/c") {
                            "<html>leaf</html>".into()
                        } else if path.starts_with("/search") {
                            "<html>stable<a href='/search/c1'>1</a></html>".into()
                        } else {
                            "<html>stable page</html>".into()
                        }
                    }
                };
                if mode == Mode::UniqueBodies && is_contradiction {
                    body = format!("<html>false-unique:{value}</html>");
                }
                let status = if mode == Mode::BooleanRedirectSwitch && is_tautology {
                    302
                } else {
                    200
                };
                let media = if mode == Mode::BooleanMediaSwitch && is_tautology {
                    "application/json"
                } else {
                    "text/html"
                };
                let redirect = if status == 302 {
                    "Location: /login?ticket=private-fixture-value\r\n"
                } else {
                    ""
                };
                let response = format!(
                    "HTTP/1.1 {status} Fixture\r\nContent-Type: {media}\r\n{redirect}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

fn boolean_config(max_sql_diff_checks: usize, max_requests: usize) -> Config {
    Config {
        enabled: true,
        max_pages: 1,
        sql_diff_checks: true,
        max_sql_diff_checks,
        max_requests,
        max_seconds: 30,
        ..Default::default()
    }
}

fn timing_config(max_sql_timing_checks: usize, max_requests: usize) -> Config {
    Config {
        enabled: true,
        max_pages: 1,
        sql_timing_checks: true,
        max_sql_timing_checks,
        max_requests,
        max_seconds: 30,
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

fn only_row(report: &Report) -> &sql_diff::Row {
    let sql_diff = report.sql_diff.as_ref().unwrap();
    assert_eq!(sql_diff.rows.len(), 1);
    &sql_diff.rows[0]
}

#[test]
fn positive_boolean_differential_is_confirmed_across_two_rounds() {
    let report = run_fixture(
        Mode::BooleanPositive,
        "/search?q=seed",
        &boolean_config(1, 20),
    );
    report.validate().unwrap();
    let section = report.sql_diff.as_ref().unwrap();
    assert_eq!(section.candidates, 1);
    assert_eq!(section.evaluated, 1);
    assert_eq!(section.omitted, 0);
    assert_eq!(section.confirmed, 1);
    let row = only_row(&report);
    assert_eq!(row.family, Family::Boolean);
    assert_eq!(row.outcome, Outcome::BooleanDifferential);
    assert_eq!(row.confidence, Confidence::Confirmed);
    let exchange = row.http_exchange.as_ref().expect("bounded test exchange");
    assert_eq!(exchange.method, "GET");
    assert_eq!(exchange.path, "/search?q=<redacted>");
    assert!((100..=599).contains(&exchange.status));
    assert_eq!(exchange.response_sha256.len(), 64);
    assert!(
        exchange
            .response_sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    );
    let encoded_exchange = serde_json::to_string(exchange).unwrap();
    assert!(!encoded_exchange.contains("cumo-"));
    assert_eq!(row.rounds.len(), 2);
    for round in &row.rounds {
        let true_hash = round
            .positive_a
            .as_ref()
            .unwrap()
            .body_hash
            .as_ref()
            .unwrap();
        let true_hash_b = round
            .positive_b
            .as_ref()
            .unwrap()
            .body_hash
            .as_ref()
            .unwrap();
        let false_hash = round
            .negative_a
            .as_ref()
            .unwrap()
            .body_hash
            .as_ref()
            .unwrap();
        let false_hash_b = round
            .negative_b
            .as_ref()
            .unwrap()
            .body_hash
            .as_ref()
            .unwrap();
        let baseline_hash = round.baseline.as_ref().unwrap().body_hash.as_ref().unwrap();
        assert_eq!(true_hash, true_hash_b);
        assert_eq!(false_hash, false_hash_b);
        assert_ne!(true_hash, false_hash);
        assert_ne!(true_hash, baseline_hash);
        assert_eq!(false_hash, baseline_hash);
        assert!(round.positive_a.as_ref().unwrap().elapsed_ms.is_none());
    }
    let encoded = serde_json::to_string(&report).unwrap();
    assert!(!encoded.contains("cumo-sqld"));
    assert!(!encoded.contains("cumo-sqlt"));
    assert!(encoded.contains("\"sql_diff\""));
}

#[test]
fn media_or_login_redirect_switches_do_not_confirm_sql_differentials() {
    for mode in [Mode::BooleanMediaSwitch, Mode::BooleanRedirectSwitch] {
        let report = run_fixture(mode, "/search?q=seed", &boolean_config(1, 20));
        report.validate().unwrap();
        assert_eq!(report.sql_diff.as_ref().unwrap().confirmed, 0, "{mode:?}");
        let row = only_row(&report);
        assert_ne!(row.confidence, Confidence::Confirmed, "{mode:?}");
        assert!(
            row.rounds
                .iter()
                .flat_map(|round| [round.positive_a.as_ref(), round.baseline.as_ref()])
                .flatten()
                .all(|observation| observation.response_context.is_some())
        );
        assert!(
            !serde_json::to_string(&report)
                .unwrap()
                .contains("private-fixture-value")
        );
    }
}

#[test]
fn randomized_or_static_variation_never_confirms() {
    for mode in [Mode::UniqueBodies, Mode::IdenticalBodies] {
        let report = run_fixture(mode, "/search?q=seed", &boolean_config(1, 20));
        report.validate().unwrap();
        let section = report.sql_diff.as_ref().unwrap();
        assert_eq!(section.confirmed, 0);
        let row = only_row(&report);
        assert_ne!(row.confidence, Confidence::Confirmed);
    }
}

#[test]
fn one_round_only_stays_unconfirmed() {
    let report = run_fixture(Mode::OneRoundOnly, "/search?q=seed", &boolean_config(1, 20));
    report.validate().unwrap();
    let section = report.sql_diff.as_ref().unwrap();
    assert_eq!(section.confirmed, 0);
    let row = only_row(&report);
    assert_eq!(row.outcome, Outcome::PartialDifferential);
    assert_eq!(row.confidence, Confidence::Unconfirmed);
}

#[test]
fn class_separation_failure_is_inconclusive() {
    let report = run_fixture(
        Mode::IdenticalBodies,
        "/search?q=seed",
        &boolean_config(1, 20),
    );
    report.validate().unwrap();
    let row = only_row(&report);
    assert_eq!(row.outcome, Outcome::Inconclusive);
    assert_eq!(row.confidence, Confidence::Inconclusive);
}

#[test]
fn timing_differential_confirms_only_with_two_rounds() {
    let report = run_fixture(
        Mode::TimingPositive,
        "/search?q=seed",
        &timing_config(1, 20),
    );
    report.validate().unwrap();
    let section = report.sql_diff.as_ref().unwrap();
    assert_eq!(section.confirmed, 1);
    let row = only_row(&report);
    assert_eq!(row.family, Family::Timing);
    assert_eq!(row.outcome, Outcome::TimingDifferential);
    assert_eq!(row.confidence, Confidence::Confirmed);
    for round in &row.rounds {
        let delay_a = round.positive_a.as_ref().unwrap().elapsed_ms.unwrap();
        let delay_b = round.positive_b.as_ref().unwrap().elapsed_ms.unwrap();
        let nodelay_a = round.negative_a.as_ref().unwrap().elapsed_ms.unwrap();
        let baseline = round.baseline.as_ref().unwrap().elapsed_ms.unwrap();
        let control = round.control.as_ref().unwrap().elapsed_ms.unwrap();
        let median = (baseline + control) / 2;
        assert!(
            delay_a > median + sql_diff::TIMING_THRESHOLD_MS,
            "{delay_a} vs {median}"
        );
        assert!(
            delay_b > median + sql_diff::TIMING_THRESHOLD_MS,
            "{delay_b} vs {median}"
        );
        assert!(nodelay_a <= median + sql_diff::TIMING_JITTER_MS);
    }
    let encoded = serde_json::to_string(&report).unwrap();
    assert!(!encoded.contains("sleep"));
    assert!(encoded.contains("elapsed_ms"));
}

#[test]
fn timing_one_round_or_jitter_or_one_slow_never_confirms() {
    for mode in [
        Mode::TimingOneRound,
        Mode::TimingJitter,
        Mode::TimingOneSlow,
    ] {
        let report = run_fixture(mode, "/search?q=seed", &timing_config(1, 20));
        report.validate().unwrap();
        let section = report.sql_diff.as_ref().unwrap();
        assert_eq!(section.confirmed, 0, "{mode:?}");
        let row = only_row(&report);
        assert_ne!(row.confidence, Confidence::Confirmed, "{mode:?}");
    }
}

#[test]
fn request_budget_stops_with_an_unassessed_row() {
    let server = Server::new(Mode::BudgetLinks);
    // Minimum validated budget for one candidate is 1 + 12 requests. Discovery of the
    // seed and one linked leaf consumes two of those, so the second round cannot finish.
    let report = run(
        server.endpoint(),
        "/search?q=seed",
        true,
        "",
        &Config {
            enabled: true,
            max_pages: 2,
            max_requests: 13,
            sql_diff_checks: true,
            max_sql_diff_checks: 1,
            ..Default::default()
        },
        &mut || true,
    );
    server.finish();
    report.validate().unwrap();
    let section = report.sql_diff.as_ref().unwrap();
    assert_eq!(section.candidates, 1);
    assert_eq!(section.rows.len(), 1);
    assert_eq!(section.evaluated, 0);
    assert_eq!(section.rows[0].outcome, Outcome::Unassessed);
    assert_eq!(section.rows[0].confidence, Confidence::Unassessed);
    assert_eq!(report.requests, 13);
    assert_eq!(report.status, "limited");
}

#[test]
fn cancellation_stops_with_an_unassessed_row_and_explicit_omission() {
    let server = Server::new(Mode::BooleanPositive);
    let count = server.requests.clone();
    let report = run(
        server.endpoint(),
        "/search?a=1&b=2",
        true,
        "",
        &boolean_config(2, 25),
        &mut move || count.load(Ordering::SeqCst) < 5,
    );
    server.finish();
    report.validate().unwrap();
    assert_eq!(report.status, "cancelled");
    let section = report.sql_diff.as_ref().unwrap();
    assert_eq!(section.candidates, 2);
    assert_eq!(section.rows.len(), 1);
    assert_eq!(section.omitted, 1);
    assert_eq!(section.rows[0].confidence, Confidence::Unassessed);
}

#[test]
fn sql_diff_verification_requires_anonymous_fresh_scope_and_sufficient_budgets() {
    for config in [
        Config {
            sql_diff_checks: true,
            enabled: false,
            ..Default::default()
        },
        Config {
            sql_diff_checks: true,
            enabled: true,
            max_requests: 4,
            max_sql_diff_checks: 1,
            ..Default::default()
        },
        Config {
            sql_timing_checks: true,
            enabled: true,
            max_requests: 4,
            max_sql_timing_checks: 1,
            ..Default::default()
        },
        Config {
            sql_diff_checks: true,
            enabled: true,
            max_sql_diff_checks: 5,
            ..Default::default()
        },
        Config {
            sql_timing_checks: true,
            enabled: true,
            max_sql_timing_checks: 0,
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
            sql_diff_checks: true,
            enabled: true,
            resume: Some(checkpoint),
            ..Default::default()
        }
        .validate()
        .is_err()
    );
}

#[test]
fn disabled_run_keeps_report_and_wire_config_unchanged() {
    let server = Server::new(Mode::BooleanPositive);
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
    assert!(report.sql_diff.is_none());
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("\"sql_diff\"")
    );
    let encoded = serde_json::to_value(Config {
        enabled: true,
        ..Default::default()
    })
    .unwrap();
    assert!(encoded.get("sql_diff_checks").is_none());
    assert!(encoded.get("max_sql_diff_checks").is_none());
    assert!(encoded.get("sql_timing_checks").is_none());
    assert!(encoded.get("max_sql_timing_checks").is_none());
}

#[test]
fn forged_confirmed_rows_and_tampered_evidence_are_rejected_on_import() {
    let report = run_fixture(
        Mode::BooleanPositive,
        "/search?q=seed",
        &boolean_config(1, 20),
    );
    report.validate().unwrap();
    let mut forged = report.clone();
    forged.sql_diff.as_mut().unwrap().rows[0].rounds[0].positive_a = None;
    assert!(forged.validate().is_err());

    let mut forged = report.clone();
    forged.sql_diff.as_mut().unwrap().confirmed = 0;
    assert!(forged.validate().is_err());

    let mut forged = report.clone();
    forged.sql_diff.as_mut().unwrap().rows[0].evidence_hash = "0".repeat(64);
    assert!(forged.validate().is_err());

    let mut unconfirmed = run_fixture(Mode::OneRoundOnly, "/search?q=seed", &boolean_config(1, 20));
    unconfirmed.validate().unwrap();
    let row = &mut unconfirmed.sql_diff.as_mut().unwrap().rows[0];
    row.outcome = Outcome::BooleanDifferential;
    row.confidence = Confidence::Confirmed;
    unconfirmed.sql_diff.as_mut().unwrap().confirmed = 1;
    assert!(unconfirmed.validate().is_err());

    let encoded = serde_json::to_vec(&report).unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    value["sql_diff"]["rows"][0]["rounds"][0]["positive_a"]["body_hash"] = serde_json::json!(null);
    assert!(
        serde_json::from_value::<Report>(value)
            .unwrap()
            .validate()
            .is_err()
    );
}

#[test]
fn confirmed_row_becomes_a_web_finding_with_stable_identity_and_no_payload() {
    let server = Server::new(Mode::BooleanPositive);
    let port = server.address.port();
    let report = run(
        server.endpoint(),
        "/search?q=seed",
        true,
        "",
        &boolean_config(1, 20),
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
    assert_eq!(finding.finding_type, "web_sql_differential");
    assert_eq!(finding.confidence, "verified_sql_boolean_differential");
    assert_eq!(finding.severity, "high");
    assert_eq!(
        finding.references,
        ["https://cwe.mitre.org/data/definitions/89.html"]
    );
    assert!(finding.title.contains("SQL differential"));
    assert!(finding.title.contains("injection behavior observed"));
    assert!(finding.title.contains("data extraction not attempted"));
    assert!(
        finding
            .evidence
            .contains("injection behavior observed, data extraction not attempted")
    );
    assert!(!finding.evidence.contains("cumo-sqld"));
    assert!(!finding.evidence.contains("cumo-sqlt"));
    assert!(!finding.evidence.contains(" and 1=1"));
    let repeated = findings("localhost", &service);
    assert_eq!(
        (first[0].id.clone(), first[0].rule_id.clone()),
        (repeated[0].id.clone(), repeated[0].rule_id.clone())
    );
    assert!(finding.id.contains(":web-sql-diff-"));
    assert!(finding.rule_id.starts_with("web-sql-differential-"));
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
fn policy_fingerprint_tracks_sql_diff_and_timing_independently() {
    let base = Config {
        enabled: true,
        max_pages: 1,
        max_requests: 20,
        max_seconds: 30,
        ..Default::default()
    };
    let mut diff_on = base.clone();
    diff_on.sql_diff_checks = true;
    diff_on.max_sql_diff_checks = 1;
    diff_on.validate().unwrap();
    assert_ne!(
        super::policy::fingerprint(&base),
        super::policy::fingerprint(&diff_on)
    );
    let mut timing_on = base.clone();
    timing_on.sql_timing_checks = true;
    timing_on.max_sql_timing_checks = 1;
    timing_on.validate().unwrap();
    assert_ne!(
        super::policy::fingerprint(&diff_on),
        super::policy::fingerprint(&timing_on)
    );
}
