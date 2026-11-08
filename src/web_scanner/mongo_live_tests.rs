// SPDX-License-Identifier: AGPL-3.0-only
//! Loopback-only integration coverage for the live MongoDB operator differential.
//!
//! The fixture speaks real HTTP/1.1 over `127.0.0.1:<ephemeral>` and records every
//! request. It never contacts an external host, performs a DNS lookup or talks to a
//! real database.

use serde_json::json;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use super::input::{self, InputProbeConfidence, InputProbeFamily, InputProbeLocation};
use super::*;

const PLAIN_PAGE: &str = "<html><body>stable page</body></html>";
const MAX_REQUEST_BYTES: usize = 16 * 1024;
const FIXTURE_DEADLINE: Duration = Duration::from_secs(30);
const OPERATOR_KEYS: [&str; 3] = ["$ne", "$gt", "$regex"];
const FORBIDDEN_TOKENS: [&str; 6] = [
    "$where",
    "$function",
    "$eval",
    "$accumulator",
    "$expr",
    "$jsonSchema",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// A document-store-like endpoint: operator objects select a different stable body.
    Mongo,
    /// A plain JSON endpoint that returns the same body for every request.
    PlainJson,
    /// A JSON endpoint whose body reflects the submitted value, making controls unstable.
    UnstableJson,
    /// A non-JSON endpoint: the differential does not apply.
    NonJson,
}

#[derive(Clone, Debug)]
struct RecordedRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl RecordedRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    fn value(&self) -> Option<serde_json::Value> {
        let document: serde_json::Value = serde_json::from_slice(&self.body).ok()?;
        document.get("value").cloned()
    }
}

struct Fixture {
    address: SocketAddr,
    done: Arc<AtomicBool>,
    log: Arc<Mutex<Vec<RecordedRequest>>>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Fixture {
    fn new(mode: Mode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback fixture bind");
        listener
            .set_nonblocking(true)
            .expect("nonblocking fixture listener");
        let address = listener.local_addr().expect("fixture address");
        let done = Arc::new(AtomicBool::new(false));
        let stop = done.clone();
        let log = Arc::new(Mutex::new(Vec::new()));
        let recorded = log.clone();
        let worker = thread::spawn(move || {
            let deadline = Instant::now() + FIXTURE_DEADLINE;
            while !stop.load(Ordering::Acquire) && Instant::now() < deadline {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                };
                let Some(request) = read_request(&mut stream) else {
                    continue;
                };
                let (content_type, body) = respond(mode, &request);
                recorded
                    .lock()
                    .expect("fixture log lock")
                    .push(request.clone());
                write_response(&mut stream, content_type, &body);
            }
        });
        Self {
            address,
            done,
            log,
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

    fn requests(&self) -> Vec<RecordedRequest> {
        self.log.lock().expect("fixture log lock").clone()
    }

    fn finish(mut self) -> Vec<RecordedRequest> {
        self.done.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        self.requests()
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

fn read_request(stream: &mut TcpStream) -> Option<RecordedRequest> {
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    while buffer.len() < MAX_REQUEST_BYTES {
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
        let Some(header_end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
        let mut lines = head.lines();
        let mut request_line = lines.next()?.split_whitespace();
        let method = request_line.next()?.to_owned();
        let target = request_line.next()?.to_owned();
        let headers = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
            .collect::<Vec<_>>();
        let content_length = headers
            .iter()
            .find(|(name, _)| name == "content-length")
            .and_then(|(_, value)| value.parse::<usize>().ok())
            .unwrap_or(0)
            .min(MAX_REQUEST_BYTES);
        let body_start = header_end + 4;
        while buffer.len() < body_start.saturating_add(content_length)
            && buffer.len() < MAX_REQUEST_BYTES
        {
            let read = stream.read(&mut chunk).ok()?;
            if read == 0 {
                break;
            }
            buffer.extend_from_slice(&chunk[..read]);
        }
        let body_end = body_start.saturating_add(content_length).min(buffer.len());
        return Some(RecordedRequest {
            method,
            target,
            headers,
            body: buffer[body_start..body_end].to_vec(),
        });
    }
    None
}

fn write_response(stream: &mut TcpStream, content_type: &str, body: &str) {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
}

fn respond(mode: Mode, request: &RecordedRequest) -> (&'static str, String) {
    if request.method != "POST" || request.target != "/api/items" {
        return ("text/html", PLAIN_PAGE.into());
    }
    match mode {
        Mode::NonJson => ("text/html", PLAIN_PAGE.into()),
        Mode::PlainJson => ("application/json", r#"{"ok":true,"result":"none"}"#.into()),
        Mode::UnstableJson => {
            let value = request.value().unwrap_or(serde_json::Value::Null);
            let echoed = serde_json::to_string(&value).unwrap_or_else(|_| "null".into());
            ("application/json", format!("{{\"echo\":{echoed}}}"))
        }
        Mode::Mongo => {
            let matched = request.value().is_some_and(|value| value.is_object());
            if matched {
                (
                    "application/json",
                    r#"{"ok":true,"result":"matched"}"#.into(),
                )
            } else {
                ("application/json", r#"{"ok":true,"result":"none"}"#.into())
            }
        }
    }
}

fn catalog(body_properties: &[&str]) -> contracts::Catalog {
    let properties = body_properties
        .iter()
        .map(|name| (name.to_string(), json!({"type": "string"})))
        .collect::<serde_json::Map<_, _>>();
    preview(json!({
        "openapi": "3.1.0",
        "paths": {
            "/api/items": {
                "post": {
                    "requestBody": {
                        "required": true,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": properties
                                }
                            }
                        }
                    }
                }
            }
        }
    }))
}

fn preview(document: serde_json::Value) -> contracts::Catalog {
    contracts::preview(contracts::Preview {
        format: "openapi".into(),
        path: "/openapi.json".into(),
        document: document.to_string(),
    })
    .expect("valid OpenAPI fixture catalog")
}

fn config(catalog: contracts::Catalog) -> Config {
    Config {
        enabled: true,
        max_pages: 1,
        max_requests: 128,
        max_bytes: 1 << 20,
        json_body_checks: true,
        nosql_mongo_checks: true,
        max_sql_checks: 1,
        api_catalogs: vec![catalog],
        ..Default::default()
    }
}

fn scan(fixture: &Fixture, config: &Config) -> Report {
    config.validate().expect("MongoDB live test configuration");
    let report = run(fixture.endpoint(), "/", true, "", config, &mut || true);
    report.validate().expect("report contract");
    report
}

fn mongo_rows(report: &Report) -> &[input::InputProbeRow] {
    &report.nosql_mongo
}

#[test]
fn mongo_live_confirms_stable_operator_differential_without_leakage() {
    let fixture = Fixture::new(Mode::Mongo);
    let report = scan(&fixture, &config(catalog(&["value"])));

    let rows = mongo_rows(&report);
    assert_eq!(rows.len(), 1, "one confirmed differential row");
    let row = &rows[0];
    assert_eq!(row.family, InputProbeFamily::NoSqlMongo);
    assert_eq!(row.location, InputProbeLocation::Body);
    assert_eq!(row.method, "POST");
    assert_eq!(row.path, "/api/items");
    assert_eq!(row.name, "value");
    assert_eq!(row.outcome, input::InputProbeOutcome::NoSqlDifferential);
    assert_eq!(row.confidence, InputProbeConfidence::Confirmed);

    let encoded = serde_json::to_string(&report).unwrap();
    for secret in [
        "cumo-mongo",
        "$ne",
        "$gt",
        "$regex",
        "matched",
        "cumo-b-",
        "cumo-c-",
    ] {
        assert!(!encoded.contains(secret), "{secret} leaked into the report");
    }

    let requests = fixture.finish();
    let posts = requests
        .iter()
        .filter(|request| request.method == "POST" && request.target == "/api/items")
        .collect::<Vec<_>>();
    // Four SQL probes, four markup probes and two Mongo rounds of five requests.
    assert_eq!(posts.len(), 18);

    let mut operator_requests = 0usize;
    for request in &posts {
        assert_eq!(request.header("content-type"), Some("application/json"));
        let document: serde_json::Value =
            serde_json::from_slice(&request.body).expect("JSON body remains valid");
        assert!(
            document.get("value").is_some(),
            "declared document structure is preserved"
        );
        let text = String::from_utf8_lossy(&request.body);
        for forbidden in FORBIDDEN_TOKENS {
            assert!(
                !text.contains(forbidden),
                "forbidden operator {forbidden} must never be sent"
            );
        }
        if let Some(value) = document.get("value")
            && value.is_object()
        {
            operator_requests += 1;
            let object = value.as_object().expect("operator value is an object");
            assert_eq!(object.len(), 1);
            let key = object.keys().next().expect("operator key");
            assert!(OPERATOR_KEYS.contains(&key.as_str()), "unexpected {key}");
        }
    }
    assert_eq!(operator_requests, 6, "three operators over two rounds");
    for key in OPERATOR_KEYS {
        assert_eq!(
            posts
                .iter()
                .filter(|request| {
                    request
                        .value()
                        .and_then(|value| value.as_object().cloned())
                        .is_some_and(|object| object.contains_key(key))
                })
                .count(),
            2,
            "{key} must be probed once per round"
        );
    }
}

#[test]
fn mongo_live_plain_json_endpoint_stays_unconfirmed() {
    let fixture = Fixture::new(Mode::PlainJson);
    let report = scan(&fixture, &config(catalog(&["value"])));

    let rows = mongo_rows(&report);
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].outcome,
        input::InputProbeOutcome::NoSqlNoDifferential
    );
    assert_eq!(rows[0].confidence, InputProbeConfidence::Unconfirmed);
    let _ = fixture.finish();
}

#[test]
fn mongo_live_non_json_and_unstable_contexts_are_inconclusive() {
    let fixture = Fixture::new(Mode::NonJson);
    let report = scan(&fixture, &config(catalog(&["value"])));
    let rows = mongo_rows(&report);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].outcome, input::InputProbeOutcome::Inconclusive);
    assert_eq!(rows[0].confidence, InputProbeConfidence::Unassessed);
    let _ = fixture.finish();

    let fixture = Fixture::new(Mode::UnstableJson);
    let report = scan(&fixture, &config(catalog(&["value"])));
    let rows = mongo_rows(&report);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].outcome, input::InputProbeOutcome::Inconclusive);
    assert_ne!(rows[0].confidence, InputProbeConfidence::Confirmed);
    let _ = fixture.finish();
}

#[test]
fn mongo_live_disabled_flag_sends_no_operator_probes() {
    let fixture = Fixture::new(Mode::Mongo);
    let mut config = config(catalog(&["value"]));
    config.nosql_mongo_checks = false;
    let report = scan(&fixture, &config);

    assert!(report.nosql_mongo.is_empty());
    assert!(
        serde_json::to_string(&report)
            .unwrap()
            .find("\"nosql_mongo\"")
            .is_none(),
        "empty section must be omitted"
    );

    let requests = fixture.finish();
    let posts = requests
        .iter()
        .filter(|request| request.method == "POST" && request.target == "/api/items")
        .collect::<Vec<_>>();
    assert_eq!(posts.len(), 8, "only SQL and markup probes run");
    for request in &posts {
        assert!(
            request.value().is_some_and(|value| value.is_string()),
            "the differential must not mutate the body when disabled"
        );
    }
}

#[test]
fn mongo_live_budget_truncation_is_recorded() {
    let fixture = Fixture::new(Mode::Mongo);
    let report = scan(&fixture, &config(catalog(&["value", "other"])));

    // `max_sql_checks = 1` bounds the differential to one JSON-body input.
    assert_eq!(report.nosql_mongo.len(), 1);
    assert!(
        report
            .limitations
            .iter()
            .any(|text| text.contains("MongoDB differential probing omitted 1")),
        "budget truncation must be recorded: {:?}",
        report.limitations
    );
    let _ = fixture.finish();
}
