// SPDX-License-Identifier: AGPL-3.0-only
//! Deterministic loopback fixtures for open-redirect verification.
use super::redirect::{Confidence, Outcome};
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
    BothVariants,
    AbsoluteOnly,
    NoRedirect,
}

struct Server {
    address: std::net::SocketAddr,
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
        let count = Arc::new(AtomicUsize::new(0));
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
                let absolute = value.starts_with("https://cumo-");
                let relative = value.starts_with("//cumo-");
                let redirect = match mode {
                    Mode::BothVariants => absolute || relative,
                    Mode::AbsoluteOnly => absolute,
                    Mode::NoRedirect => false,
                };
                let (status, headers, body) = if redirect {
                    (
                        302,
                        format!("Location: {value}\r\n"),
                        "redirecting".to_string(),
                    )
                } else {
                    (200, String::new(), "<html>stable page</html>".to_string())
                };
                let response = format!(
                    "HTTP/1.1 {status} Fixture\r\nContent-Type: text/html\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
            }
            paths
        });
        Self {
            address,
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

fn config(checks: usize, requests: usize) -> Config {
    Config {
        enabled: true,
        max_pages: 1,
        redirect_checks: true,
        max_redirect_checks: checks,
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
fn both_redirect_variants_are_confirmed() {
    let report = run_fixture(Mode::BothVariants, "/login?next=seed", &config(1, 12));
    report.validate().unwrap();
    let redirect = report.redirect.as_ref().unwrap();
    assert_eq!(redirect.candidates, 1);
    assert_eq!(redirect.evaluated, 1);
    assert_eq!(redirect.confirmed, 1);
    let row = &redirect.rows[0];
    assert_eq!(row.outcome, Outcome::RedirectedToProbe);
    assert_eq!(row.confidence, Confidence::Confirmed);
    assert!(row.tests.iter().all(|test| test.redirect_token.is_some()));
    let encoded = serde_json::to_string(&report).unwrap();
    assert!(!encoded.contains("https://cumo-"));
    assert!(!encoded.contains("//cumo-"));
    assert!(encoded.contains("redirected_to_probe"));
}

#[test]
fn one_variant_or_no_redirect_stays_unconfirmed() {
    let report = run_fixture(Mode::AbsoluteOnly, "/login?next=seed", &config(1, 12));
    report.validate().unwrap();
    let redirect = report.redirect.as_ref().unwrap();
    assert_eq!(redirect.confirmed, 0);
    assert_eq!(redirect.rows[0].outcome, Outcome::RedirectObserved);
    assert_eq!(redirect.rows[0].confidence, Confidence::Unconfirmed);

    let report = run_fixture(Mode::NoRedirect, "/login?next=seed", &config(1, 12));
    report.validate().unwrap();
    let redirect = report.redirect.as_ref().unwrap();
    assert_eq!(redirect.confirmed, 0);
    assert_eq!(redirect.rows[0].outcome, Outcome::NoRedirect);
}

#[test]
fn non_redirect_parameter_names_are_not_probed() {
    let report = run_fixture(Mode::BothVariants, "/search?q=seed", &config(1, 12));
    report.validate().unwrap();
    let redirect = report.redirect.as_ref().unwrap();
    assert_eq!(redirect.candidates, 0);
    assert_eq!(redirect.confirmed, 0);
    assert!(redirect.rows.is_empty());
    assert_eq!(report.requests, 1);
}

#[test]
fn confirmed_row_becomes_a_low_severity_cwe601_web_finding() {
    let server = Server::new(Mode::BothVariants);
    let port = server.address.port();
    let report = run(
        server.endpoint(),
        "/login?next=seed",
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
    service.fingerprint.web_scans.push(report);
    let rows = findings("localhost", &service);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].finding_type, "web_open_redirect");
    assert_eq!(rows[0].severity, "low");
    assert_eq!(
        rows[0].references,
        ["https://cwe.mitre.org/data/definitions/601.html"]
    );
    assert!(rows[0].title.contains("open redirect indicator"));
    assert!(!rows[0].evidence.contains("https://cumo-"));
    assert!(!rows[0].evidence.contains(".invalid"));
    let exchange = rows[0]
        .http_exchange
        .as_ref()
        .expect("open-redirect finding carries a bounded exchange");
    assert_eq!(exchange.method, "GET");
    assert!(exchange.path.starts_with("/login"));
    assert!(exchange.path.contains("<redacted>"));
    assert!(!exchange.path.contains("seed"));
    assert_eq!(exchange.status, 302);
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
            .response_headers
            .iter()
            .all(|(_, value)| !value.contains("cumo-")),
        "redirect target leaked into the exchange headers"
    );
    assert!(
        exchange.request_headers.iter().all(|(name, _)| {
            !name.eq_ignore_ascii_case("authorization") && !name.eq_ignore_ascii_case("cookie")
        }),
        "credential header leaked into the exchange"
    );
    assert!(
        exchange
            .response_body_prefix
            .as_deref()
            .is_none_or(|body| !body.contains("cumo-")),
        "raw redirect payload marker leaked into the exchange body prefix"
    );
}
