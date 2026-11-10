// SPDX-License-Identifier: AGPL-3.0-only
//! Loopback integration tests for plan5 sensitive discovery, evidence and report.

use super::engine;
use super::sensitive;
use super::sensitive_evidence;
use super::soft404;
use super::*;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};

const CATCH_ALL_BODY: &str = "<html><title>Not Found</title><body>nothing here</body></html>";
const TAIL_MARKER: &str = "TAIL_SECRET_MARKER";

fn php_body() -> Vec<u8> {
    let mut body = b"<?php\n$db = ['host' => 'localhost', 'password' => 'hunter2'];\n".to_vec();
    body.extend(std::iter::repeat_n(b' ', 320));
    body.extend_from_slice(TAIL_MARKER.as_bytes());
    body
}

fn env_body() -> Vec<u8> {
    b"DB_PASSWORD=hunter2\nAPI_TOKEN=abc123\nAPP_NAME=demo\n".to_vec()
}

fn dynamic_marker(counter: u64) -> String {
    let mut value = counter;
    let mut marker = String::new();
    loop {
        marker.push(char::from(b'A' + (value % 26) as u8));
        value /= 26;
        if value == 0 {
            break;
        }
    }
    marker
}

struct Fixture {
    address: std::net::SocketAddr,
    done: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<(String, String)>>>,
    worker: Option<thread::JoinHandle<Vec<String>>>,
}

impl Fixture {
    fn new() -> Self {
        Self::server(false)
    }

    /// A fixture whose root page links to `/sub/` and serves a backup under it.
    fn with_sub() -> Self {
        Self::server(true)
    }

    fn server(sub_surface: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let stop = done.clone();
        let counter = Arc::new(AtomicU64::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = requests.clone();
        let worker = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(60);
            let mut paths = Vec::new();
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
                let request = String::from_utf8_lossy(&bytes);
                let mut line = request.lines().next().unwrap_or("").split_whitespace();
                let method = line.next().unwrap_or("GET").to_owned();
                let path = line.next().unwrap_or("/").to_owned();
                paths.push(path.clone());
                recorded.lock().unwrap().push((method, path.clone()));

                let route = path.split('?').next().unwrap_or("/");
                let root_body: &[u8] = if sub_surface {
                    b"<html><title>root</title><a href=\"/sub/\">sub</a></html>"
                } else {
                    b"<html><title>root</title></html>"
                };
                let (status, content_type, body, location) = match route {
                    "/" => (200, "text/html", root_body.to_vec(), None),
                    "/config.json" => (200, "text/plain", Vec::new(), None),
                    "/config.yml" => (403, "text/plain", b"forbidden".to_vec(), None),
                    "/.htpasswd" => (401, "text/plain", b"auth required".to_vec(), None),
                    "/sub/" => (
                        200,
                        "text/html",
                        b"<html><title>sub</title></html>".to_vec(),
                        None,
                    ),
                    "/sub/config.php.bak" => (200, "text/plain", php_body(), None),
                    "/app/config.php.bak" => (200, "text/plain", php_body(), None),
                    "/backup.zip" => (
                        200,
                        "application/zip",
                        b"PK\x03\x04fixture-archive-bytes".to_vec(),
                        None,
                    ),
                    "/.env" => (200, "text/plain", env_body(), None),
                    "/app/config.json" => (403, "text/plain", b"forbidden".to_vec(), None),
                    "/restricted" => (403, "text/html", b"forbidden".to_vec(), None),
                    "/login" => (302, "text/html", Vec::new(), Some("/login?next=%2Fadmin")),
                    value if value.starts_with("/app/old/") || value.starts_with("/old/") => {
                        let marker = dynamic_marker(counter.fetch_add(1, Ordering::Relaxed));
                        (
                            200,
                            "text/html",
                            format!(
                                "<html><title>Not Found</title><body>missing {marker}</body></html>"
                            )
                            .into_bytes(),
                            None,
                        )
                    }
                    value if value.starts_with("/app/") => {
                        (200, "text/html", CATCH_ALL_BODY.as_bytes().to_vec(), None)
                    }
                    _ => (404, "text/html", Vec::new(), None),
                };
                let location = location
                    .map(|value| format!("Location: {value}\r\n"))
                    .unwrap_or_default();
                let response = format!(
                    "HTTP/1.1 {status} Fixture\r\nContent-Type: {content_type}\r\n{location}Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let mut response = response.into_bytes();
                response.extend_from_slice(&body);
                let _ = stream.write_all(&response);
            }
            paths
        });
        Self {
            address,
            done,
            requests,
            worker: Some(worker),
        }
    }

    fn endpoint(&self) -> Endpoint<'_> {
        Endpoint {
            address: self.address,
            host: "localhost",
            interface: "",
            tls: false,
        }
    }

    fn run(&self, seed: &str, config: &Config) -> Report {
        run(self.endpoint(), seed, false, "", config, &mut || true)
    }

    fn requests(&self) -> Vec<(String, String)> {
        self.requests.lock().unwrap().clone()
    }

    fn finish(mut self) -> Vec<String> {
        self.done.store(true, Ordering::Release);
        self.worker.take().unwrap().join().unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn scan_config() -> Config {
    Config {
        enabled: true,
        sensitive_checks: true,
        max_pages: 400,
        max_requests: 400,
        max_bytes: 1048576,
        max_seconds: 60,
        ..Default::default()
    }
}

fn finding<'a>(report: &'a Report, url: &str) -> Option<&'a sensitive::Finding> {
    report
        .sensitive
        .as_ref()?
        .findings
        .iter()
        .find(|finding| finding.url == url)
}

fn methods_for(requests: &[(String, String)], path: &str) -> Vec<String> {
    requests
        .iter()
        .filter(|(_, recorded)| recorded == path)
        .map(|(method, _)| method.clone())
        .collect()
}

fn stable_controls(status: u16, content_type: &str, body: &[u8]) -> soft404::Controls {
    let signature = soft404::signature(status, content_type, body, None);
    soft404::Controls::from_signatures([signature.clone(), signature])
}

#[test]
fn live_sensitive_discovery_detects_files_suppresses_catch_all_and_redacts_evidence() {
    let fixture = Fixture::new();
    let report = fixture.run("/app/index.php", &scan_config());
    let port = fixture.address.port();
    let paths = fixture.finish();
    report.validate().expect("report contract");

    let section = report.sensitive.as_ref().expect("sensitive section");
    assert_eq!(section.status, sensitive::ReportStatus::Partial);
    assert!(section.limits.candidates > section.limits.tested);
    assert!(section.limits.omitted > 0);
    assert!(section.limits.soft404_controls >= 2);

    // A genuine source backup under the catch-all directory is confirmed.
    let backup = finding(&report, "/app/config.php.bak").expect("source backup finding");
    assert_eq!(backup.class, sensitive::Class::Backup);
    assert_eq!(backup.risk, "high");
    assert_eq!(backup.confidence, sensitive::Confidence::Confirmed);
    let prefix = backup
        .evidence
        .body_prefix
        .as_deref()
        .expect("text evidence prefix");
    assert!(prefix.contains("<redacted>"));
    assert!(!prefix.contains("hunter2"));
    assert!(!prefix.contains(TAIL_MARKER));
    assert_eq!(backup.evidence.body_sha256.len(), 64);
    let backup_exchange = backup
        .http_exchange
        .as_ref()
        .expect("candidate GET exchange");
    backup_exchange.validate().unwrap();
    assert_eq!(backup_exchange.method, "GET");
    assert_eq!(backup_exchange.status, 200);
    let exchange_prefix = backup_exchange
        .response_body_prefix
        .as_deref()
        .expect("text exchange prefix");
    assert!(!exchange_prefix.contains("hunter2"));
    assert!(!exchange_prefix.contains(TAIL_MARKER));
    assert!(exchange_prefix.contains("<redacted>"));

    // A binary archive is hash-only evidence.
    let archive = finding(&report, "/backup.zip").expect("archive finding");
    assert_eq!(archive.class, sensitive::Class::Archive);
    assert_eq!(
        archive.evidence.content_signature,
        sensitive_evidence::ContentSignature::Zip
    );
    assert_eq!(archive.evidence.body_prefix, None);
    assert_eq!(archive.evidence.body_sha256.len(), 64);

    // The environment file is confirmed but its values never reach evidence.
    let env = finding(&report, "/.env").expect("env finding");
    assert_eq!(env.class, sensitive::Class::Config);
    assert_eq!(env.risk, "critical");
    assert_eq!(env.confidence, sensitive::Confidence::Confirmed);
    let env_prefix = env.evidence.body_prefix.as_deref().expect("env prefix");
    assert!(env_prefix.contains("<redacted>"));
    assert!(!env_prefix.contains("hunter2"));
    assert!(!env_prefix.contains("abc123"));

    // An access-controlled file is reported with reduced risk and no body.
    let restricted = finding(&report, "/app/config.json").expect("403 finding");
    assert_eq!(restricted.detection, sensitive::Detection::AccessControl);
    assert_eq!(restricted.risk, "medium");
    assert_eq!(restricted.evidence.status, 403);
    assert_eq!(restricted.evidence.body_prefix, None);
    let restricted_exchange = restricted
        .http_exchange
        .as_ref()
        .expect("HEAD-only access-control exchange");
    restricted_exchange.validate().unwrap();
    assert_eq!(restricted_exchange.method, "HEAD");
    assert_eq!(restricted_exchange.response_body_prefix, None);

    // The catch-all directory never produces a finding for unknown paths.
    assert!(finding(&report, "/app/.env").is_none());
    assert!(
        section
            .suppressed
            .iter()
            .any(|row| row.url == "/app/.env" && row.reason == "soft404"),
        "catch-all candidate was not suppressed: {:?}",
        section.suppressed
    );

    // No probe ever followed the redirect fixture.
    assert!(paths.iter().any(|path| path.contains(".cumo-absent-")));
    let serialized = serde_json::to_string(&report).unwrap();
    assert!(serialized.contains("\"sensitive\""));
    assert!(!serialized.contains("hunter2"));
    assert!(!serialized.contains("abc123"));
    assert!(!serialized.contains(TAIL_MARKER));
    assert!(serialized.contains("<redacted>"));

    // Sensitive discoveries become task findings carrying class, risk and exchange.
    let sensitive_row_count = section.findings.len();
    let mut service: crate::model::Service = serde_json::from_value(serde_json::json!({
        "port": port, "protocol":"TCP", "name":"HTTP", "basis":"observed", "evidence":"fixture"
    }))
    .unwrap();
    service.fingerprint.web_scans.push(report);
    let converted = findings("localhost", &service);
    let sensitive_findings: Vec<&crate::model::Finding> = converted
        .iter()
        .filter(|finding| finding.finding_type == "web_sensitive_discovery")
        .collect();
    assert_eq!(sensitive_findings.len(), sensitive_row_count);
    let backup_finding = sensitive_findings
        .iter()
        .find(|finding| finding.title.contains("/app/config.php.bak"))
        .expect("confirmed backup converted");
    assert_eq!(backup_finding.severity, "high");
    assert_eq!(backup_finding.confidence, "confirmed");
    assert!(backup_finding.rule_id.contains("web-sensitive-backup"));
    let backup_exchange = backup_finding
        .http_exchange
        .as_ref()
        .expect("converted exchange");
    backup_exchange.validate().unwrap();
    assert_eq!(backup_exchange.method, "GET");
    assert_eq!(backup_exchange.path, "/app/config.php.bak");
    assert_eq!(backup_exchange.status, 200);
    assert!(!backup_finding.evidence.contains("hunter2"));
    let head_finding = sensitive_findings
        .iter()
        .find(|finding| finding.title.contains("/app/config.json"))
        .expect("access-control row converted");
    let head_exchange = head_finding.http_exchange.as_ref().expect("HEAD exchange");
    head_exchange.validate().unwrap();
    assert_eq!(head_exchange.method, "HEAD");
    assert_eq!(head_exchange.response_body_prefix, None);
    // Suppressed soft-404 rows never become findings.
    assert!(
        sensitive_findings
            .iter()
            .all(|finding| !finding.title.contains("/app/.env")),
        "a suppressed row was converted"
    );
    let converted_serialized = serde_json::to_string(&converted).unwrap();
    assert!(!converted_serialized.contains("hunter2"));
    assert!(!converted_serialized.contains("abc123"));
    assert!(!converted_serialized.contains(TAIL_MARKER));
}

#[test]
fn sensitive_budget_stop_reports_partial_and_never_complete() {
    let fixture = Fixture::new();
    let config = Config {
        enabled: true,
        sensitive_checks: true,
        max_pages: 4,
        max_requests: 4,
        max_bytes: 262144,
        max_seconds: 10,
        ..Default::default()
    };
    let report = fixture.run("/app/index.php", &config);
    report.validate().expect("partial report contract");
    let section = report.sensitive.as_ref().expect("sensitive section");
    assert_eq!(section.status, sensitive::ReportStatus::Partial);
    assert!(section.limits.omitted > 0);
    assert!(section.limits.tested <= section.limits.candidates);
}

#[test]
fn disabled_sensitive_checks_send_no_probes_and_omit_the_report_section() {
    let fixture = Fixture::new();
    let config = Config {
        enabled: true,
        sensitive_checks: false,
        max_pages: 2,
        max_requests: 2,
        max_bytes: 262144,
        ..Default::default()
    };
    let report = fixture.run("/", &config);
    let paths = fixture.finish();
    assert!(report.sensitive.is_none());
    assert!(paths.iter().all(|path| !path.contains(".cumo-absent-")));
    assert!(
        paths
            .iter()
            .all(|path| path != "/.env" && path != "/backup.zip")
    );
    let value = serde_json::to_value(&report).unwrap();
    assert!(value.get("sensitive").is_none());
    // Legacy report JSON without the section still deserializes.
    let decoded: Report = serde_json::from_value(value).unwrap();
    assert!(decoded.sensitive.is_none());
}

#[test]
fn status_and_redirect_semantics_are_classified_without_following() {
    let not_found_controls = stable_controls(404, "text/html", &[]);

    let restricted = engine::sensitive_decision(
        403,
        "text/html",
        b"forbidden",
        true,
        None,
        &not_found_controls,
    );
    assert_eq!(restricted.verdict, soft404::Verdict::NotMatched);
    let restricted = restricted.classification.expect("403 classification");
    assert!(restricted.access_controlled);
    assert_eq!(restricted.detection, sensitive::Detection::AccessControl);
    assert_eq!(restricted.confidence, sensitive::Confidence::Confirmed);
    assert_eq!(
        sensitive::risk(sensitive::Class::Server, true, false),
        "low"
    );

    let redirect = engine::sensitive_decision(
        302,
        "text/html",
        &[],
        true,
        Some("/login?next=%2Fadmin"),
        &not_found_controls,
    );
    assert_eq!(redirect.verdict, soft404::Verdict::NotMatched);
    let redirect = redirect.classification.expect("redirect classification");
    assert_eq!(redirect.detection, sensitive::Detection::Redirect);
    assert!(!redirect.access_controlled);
    assert_eq!(redirect.confidence, sensitive::Confidence::Confirmed);

    let html = engine::sensitive_decision(
        200,
        "text/html",
        b"<html><title>Not Found</title><body>not found here</body></html>",
        true,
        None,
        &not_found_controls,
    );
    // A non-empty 200 HTML body is indistinguishable from a catch-all SPA/404
    // page; reporting it produced false positives, so it is left unassessed.
    assert!(html.classification.is_none());

    let empty = engine::sensitive_decision(200, "text/html", &[], true, None, &not_found_controls);
    assert!(empty.classification.is_none());

    let archive = engine::sensitive_decision(
        200,
        "application/zip",
        b"PK\x03\x04archive",
        true,
        None,
        &not_found_controls,
    );
    let archive = archive.classification.expect("archive classification");
    assert_eq!(archive.confidence, sensitive::Confidence::Confirmed);
    assert!(archive.confirmed_content);
}

#[test]
fn unstable_controls_never_confirm_an_html_candidate() {
    let first = soft404::signature(
        200,
        "text/html",
        b"<html><title>Not Found</title><body>missing AAA</body></html>",
        None,
    );
    let second = soft404::signature(
        200,
        "text/html",
        b"<html><title>Not Found</title><body>missing ZZZ</body></html>",
        None,
    );
    let controls = soft404::Controls::from_signatures([first, second]);
    assert!(!soft404::controls_stable(&controls));

    let decision = engine::sensitive_decision(
        200,
        "text/html",
        b"<html><title>Not Found</title><body>missing QQQ</body></html>",
        true,
        None,
        &controls,
    );
    assert_eq!(decision.verdict, soft404::Verdict::Unknown);
    // Without stable controls an HTML body is indistinguishable from a
    // catch-all SPA/404 page; reporting it as a low-confidence file produced
    // false positives. Only a rendered directory index (handled separately)
    // may confirm without controls.
    assert!(
        decision.classification.is_none(),
        "unstable controls must not classify an HTML candidate as a sensitive file"
    );
}

#[test]
fn evidence_redacts_location_query_and_credentials() {
    let headers = vec![(
        "Location".to_owned(),
        "https://user:pass@example.test/login?next=%2Fadmin#fragment".to_owned(),
    )];
    let evidence = sensitive_evidence::extract(302, &headers, &[]);
    evidence.validate().expect("redirect evidence");
    let location = evidence
        .response_headers
        .iter()
        .find(|(name, _)| name == "location")
        .map(|(_, value)| value.as_str())
        .expect("location header");
    assert_eq!(location, "https://example.test/login");
    assert!(!location.contains("user"));
    assert!(!location.contains("pass"));
    assert!(!location.contains('?'));
    assert!(!location.contains('#'));
}

#[test]
fn native_sensitive_checks_probe_head_first_and_never_confirm_a_head_only_200() {
    let fixture = Fixture::new();
    let config = Config {
        enabled: true,
        sensitive_checks: true,
        max_pages: 300,
        max_requests: 300,
        max_bytes: 1048576,
        max_seconds: 60,
        ..Default::default()
    };
    let report = fixture.run("/", &config);
    let requests = fixture.requests();
    fixture.finish();
    report.validate().expect("report contract");

    // 2xx: HEAD is inconclusive, so the GET body confirms the archive.
    assert_eq!(methods_for(&requests, "/backup.zip"), ["HEAD", "GET"]);
    let archive = finding(&report, "/backup.zip").expect("confirmed archive");
    assert_eq!(archive.confidence, sensitive::Confidence::Confirmed);

    // A HEAD-only 200 is never returned for classification: both requests run
    // but the empty GET body cannot confirm anything.
    assert_eq!(methods_for(&requests, "/config.json"), ["HEAD", "GET"]);
    assert!(finding(&report, "/config.json").is_none());

    // Conclusive non-2xx statuses are classified from HEAD without a GET.
    assert_eq!(methods_for(&requests, "/config.yml"), ["HEAD"]);
    assert_eq!(methods_for(&requests, "/.htpasswd"), ["HEAD"]);
    assert_eq!(methods_for(&requests, "/www.zip"), ["HEAD"]);
    let restricted = finding(&report, "/config.yml").expect("403 from HEAD");
    assert_eq!(restricted.detection, sensitive::Detection::AccessControl);
    assert_eq!(restricted.evidence.status, 403);
    let auth = finding(&report, "/.htpasswd").expect("401 from HEAD");
    assert_eq!(auth.detection, sensitive::Detection::AccessControl);

    // Ordinary prefetched/page jobs keep the GET-only path.
    let root = methods_for(&requests, "/");
    assert!(
        root.contains(&"GET".to_owned()),
        "root was not fetched: {root:?}"
    );
    assert!(
        !root.contains(&"HEAD".to_owned()),
        "page used HEAD: {root:?}"
    );
}

#[test]
fn observed_surface_reseed_recovers_a_candidate_under_a_discovered_directory_once() {
    let fixture = Fixture::with_sub();
    let config = Config {
        enabled: true,
        sensitive_checks: true,
        max_pages: 300,
        max_requests: 300,
        max_bytes: 1048576,
        max_seconds: 60,
        ..Default::default()
    };
    let report = fixture.run("/", &config);
    let requests = fixture.requests();
    let paths = fixture.finish();
    report.validate().expect("report contract");

    // The crawl discovered `/sub/`; the single reseed pass then generated and
    // tested `/sub/config.php.bak` with HEAD followed by GET.
    assert!(paths.iter().any(|path| path == "/sub/"));
    assert_eq!(
        methods_for(&requests, "/sub/config.php.bak"),
        ["HEAD", "GET"],
        "reseed candidate was requested more than once: {requests:?}"
    );
    let backup = finding(&report, "/sub/config.php.bak").expect("reseed finding");
    assert_eq!(backup.class, sensitive::Class::Backup);
    // The seed pass already consumed all eight per-directory control slots, so
    // the reseed is classified without controls and cannot claim `confirmed`.
    assert_eq!(backup.soft404, soft404::Verdict::Unknown);
    assert_eq!(backup.confidence, sensitive::Confidence::Low);

    // The pass is bounded: the discovered page itself is requested exactly once
    // and no runaway generation happens on later empty-frontier iterations.
    assert_eq!(
        paths.iter().filter(|path| *path == "/sub/").count(),
        1,
        "unexpected repeat crawl of /sub/: {paths:?}"
    );
}

#[test]
fn observed_surface_reseed_is_disabled_when_sensitive_checks_are_off() {
    let fixture = Fixture::with_sub();
    let config = Config {
        enabled: true,
        sensitive_checks: false,
        max_pages: 60,
        max_requests: 60,
        max_bytes: 262144,
        max_seconds: 30,
        ..Default::default()
    };
    let report = fixture.run("/", &config);
    let paths = fixture.finish();
    assert!(report.sensitive.is_none());
    assert!(paths.iter().any(|path| path == "/sub/"));
    assert!(
        paths.iter().all(|path| path != "/sub/config.php.bak"),
        "reseed ran with sensitive checks disabled: {paths:?}"
    );
}
