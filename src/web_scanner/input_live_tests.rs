// SPDX-License-Identifier: AGPL-3.0-only
//! Loopback-only integration coverage for typed API-catalog input probing.
//!
//! The fixture speaks real HTTP/1.1 over `127.0.0.1:<ephemeral>` and records the
//! method, target, headers and body of every request so the assertions measure
//! what the engine actually sent. No external host, DNS lookup or port 80 is
//! touched.

use super::input::{self, InputPoint, Location as InputLocation, Mutation, ValueType};
use super::*;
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

const PLAIN_BODY: &str = "<html><body>stable page</body></html>";
const MAX_REQUEST_BYTES: usize = 16 * 1024;
const FIXTURE_DEADLINE: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// Reflect payloads as element markup and emit an SQL error signature.
    Active,
    /// Return the same stable body for every request.
    Plain,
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
                let (status, content_type, body) = respond(mode, &request);
                recorded
                    .lock()
                    .expect("fixture log lock")
                    .push(request.clone());
                write_response(&mut stream, status, content_type, &body);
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

fn write_response(stream: &mut TcpStream, status: u16, content_type: &str, body: &str) {
    let reason = if status == 200 {
        "OK"
    } else {
        "Internal Server Error"
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
}

fn respond(mode: Mode, request: &RecordedRequest) -> (u16, &'static str, String) {
    if mode == Mode::Plain {
        return (200, "text/html", PLAIN_BODY.into());
    }
    let route = request.target.split('?').next().unwrap_or("");
    let value = if route == "/api/items" && request.method == "POST" {
        let parsed: serde_json::Value =
            serde_json::from_slice(&request.body).unwrap_or(serde_json::Value::Null);
        parsed
            .get("value")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned()
    } else if route == "/api/header" {
        request.header("x-test").unwrap_or_default().to_owned()
    } else if let Some(segment) = route.strip_prefix("/api/path/") {
        decode_component(segment)
    } else {
        return (200, "text/html", PLAIN_BODY.into());
    };
    if value.starts_with("cumo-b-") || value.starts_with("cumo-c-") {
        (200, "text/html", PLAIN_BODY.into())
    } else if value.contains('\'') {
        (
            500,
            "text/html",
            "<html>You have an error in your SQL syntax; mariadb fixture</html>".into(),
        )
    } else if value.contains("<cumo-probe-") {
        (200, "text/html", format!("<html><div>{value}</div></html>"))
    } else {
        (200, "text/html", PLAIN_BODY.into())
    }
}

fn decode_component(value: &str) -> String {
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

fn catalog() -> contracts::Catalog {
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
                                    "properties": {"value": {"type": "string"}}
                                }
                            }
                        }
                    }
                }
            },
            "/api/header": {
                "get": {
                    "parameters": [{
                        "name": "X-Test",
                        "in": "header",
                        "required": false,
                        "schema": {"type": "string"}
                    }]
                }
            },
            "/api/path/{id}": {
                "get": {
                    "parameters": [{
                        "name": "id",
                        "in": "path",
                        "required": true,
                        "schema": {"type": "string"}
                    }]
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
        max_requests: 64,
        max_bytes: 1 << 20,
        json_body_checks: true,
        header_checks: true,
        path_checks: true,
        api_catalogs: vec![catalog],
        ..Default::default()
    }
}

fn scan(fixture: &Fixture, config: &Config) -> Report {
    config.validate().expect("typed input test configuration");
    let report = run(fixture.endpoint(), "/", true, "", config, &mut || true);
    report.validate().expect("report contract");
    report
}

fn rows(report: &Report, location: input::InputProbeLocation) -> Vec<&input::InputProbeRow> {
    report
        .input_probes
        .iter()
        .filter(|row| row.location == location)
        .collect()
}

#[test]
fn input_live_engine_probes_body_header_and_path_points() {
    let fixture = Fixture::new(Mode::Active);
    let report = scan(&fixture, &config(catalog()));

    assert_eq!(report.input_probes.len(), 6);
    for location in [
        input::InputProbeLocation::Body,
        input::InputProbeLocation::Header,
        input::InputProbeLocation::Path,
    ] {
        let location_rows = rows(&report, location);
        assert_eq!(location_rows.len(), 2, "{location:?}");
        for row in location_rows {
            assert_eq!(row.confidence, input::InputProbeConfidence::Confirmed);
            match row.family {
                input::InputProbeFamily::SqlError => {
                    assert_eq!(row.outcome, input::InputProbeOutcome::SqlErrorSignature)
                }
                input::InputProbeFamily::Markup => {
                    assert_eq!(row.outcome, input::InputProbeOutcome::ReflectedMarkup)
                }
                input::InputProbeFamily::SqlUnion | input::InputProbeFamily::NoSqlMongo => {}
            }
        }
    }
    let body = rows(&report, input::InputProbeLocation::Body);
    assert!(
        body.iter()
            .all(|row| row.name == "value" && row.method == "POST" && row.path == "/api/items")
    );
    let header = rows(&report, input::InputProbeLocation::Header);
    assert!(
        header
            .iter()
            .all(|row| row.name == "X-Test" && row.method == "GET" && row.path == "/api/header")
    );
    let path = rows(&report, input::InputProbeLocation::Path);
    assert!(
        path.iter()
            .all(|row| row.name == "id" && row.method == "GET" && row.path == "/api/path/1")
    );

    let encoded = serde_json::to_string(&report).unwrap();
    for secret in ["cumo-sql", "cumo-probe", "mariadb", "stable page"] {
        assert!(!encoded.contains(secret), "{secret} leaked into the report");
    }

    let requests = fixture.finish();
    let body_requests = requests
        .iter()
        .filter(|request| request.method == "POST" && request.target == "/api/items")
        .collect::<Vec<_>>();
    assert_eq!(body_requests.len(), 8);
    for request in &body_requests {
        assert_eq!(request.header("content-type"), Some("application/json"));
        let document: serde_json::Value =
            serde_json::from_slice(&request.body).expect("JSON body remains valid");
        assert!(document["value"].is_string());
    }
    assert!(
        body_requests
            .iter()
            .any(|request| { String::from_utf8_lossy(&request.body).contains("cumo-sql-") })
    );
    assert!(
        body_requests
            .iter()
            .any(|request| { String::from_utf8_lossy(&request.body).contains("<cumo-probe-") })
    );
    assert!(body_requests.iter().any(|request| {
        let body = String::from_utf8_lossy(&request.body);
        body.contains("cumo-b-") || body.contains("cumo-c-")
    }));

    let header_requests = requests
        .iter()
        .filter(|request| request.method == "GET" && request.target == "/api/header")
        .collect::<Vec<_>>();
    assert_eq!(header_requests.len(), 8);
    assert!(header_requests.iter().all(|request| {
        request
            .header("x-test")
            .is_some_and(|value| !value.is_empty())
    }));
    assert!(header_requests.iter().any(|request| {
        request
            .header("x-test")
            .is_some_and(|value| value.contains("<cumo-probe-"))
    }));

    let path_requests = requests
        .iter()
        .filter(|request| request.method == "GET" && request.target.starts_with("/api/path/"))
        .collect::<Vec<_>>();
    assert_eq!(path_requests.len(), 8);
    assert!(
        path_requests
            .iter()
            .any(|request| request.target.contains("%27"))
    );
    assert!(
        path_requests
            .iter()
            .any(|request| request.target.contains("%3C"))
    );
}

#[test]
fn input_live_plain_fixture_never_confirms() {
    let fixture = Fixture::new(Mode::Plain);
    let report = scan(&fixture, &config(catalog()));

    assert_eq!(report.input_probes.len(), 6);
    assert!(report.input_probes.iter().all(|row| {
        row.confidence == input::InputProbeConfidence::Unconfirmed
            && !matches!(
                row.outcome,
                input::InputProbeOutcome::SqlErrorSignature
                    | input::InputProbeOutcome::ReflectedMarkup
            )
    }));
    let _ = fixture.finish();
}

#[test]
fn input_live_header_allow_list_and_path_route_guard() {
    let fixture = Fixture::new(Mode::Active);
    let catalog = preview(json!({
        "openapi": "3.1.0",
        "paths": {
            "/api/header": {
                "get": {
                    "parameters": [
                        {"name": "Host", "in": "header", "schema": {"type": "string"}},
                        {"name": "Authorization", "in": "header", "schema": {"type": "string"}},
                        {"name": "X-Test", "in": "header", "schema": {"type": "string"}}
                    ]
                }
            },
            "/api/path/{id}": {
                "get": {
                    "parameters": [{
                        "name": "id",
                        "in": "path",
                        "required": true,
                        "schema": {"type": "string"}
                    }]
                }
            }
        }
    }));
    let mut config = config(catalog);
    config.json_body_checks = false;
    let report = scan(&fixture, &config);

    assert_eq!(report.input_probes.len(), 4);
    assert!(
        report
            .input_probes
            .iter()
            .all(|row| row.name == "X-Test" || row.name == "id")
    );
    assert!(
        report
            .input_probes
            .iter()
            .all(|row| row.name != "Host" && row.name != "Authorization")
    );

    let requests = fixture.finish();
    assert!(
        requests
            .iter()
            .all(|request| request.header("authorization").is_none())
    );
    for request in requests
        .iter()
        .filter(|request| request.target == "/api/header")
    {
        let host = request.header("host").expect("transport writes Host");
        assert!(host.starts_with("127.0.0.1:"), "unexpected Host {host}");
        assert!(!host.contains("cumo"), "Host must never carry a payload");
    }

    // Path mutation only replaces the declared segment and refuses route-breaking values.
    let path_point = InputPoint {
        id: "path-id".into(),
        location: InputLocation::Path,
        name: "id".into(),
        json_pointer: None,
        value_type: ValueType::String,
        writable: true,
        method: "GET".into(),
    };
    let mutation = Mutation::for_point(&path_point, Some(2)).unwrap();
    assert_eq!(
        mutation.apply("/api/path/1", "a b").unwrap(),
        "/api/path/a%20b"
    );
    for payload in ["../", "a/b", "a?b", "a#b", "bad\u{1}"] {
        assert!(
            mutation.apply("/api/path/1", payload).is_err(),
            "{payload:?} must not change the route shape"
        );
    }
    // Payloads that legitimately contain a delimiter are encoded into one segment,
    // so the declared route still has exactly three segments.
    assert_eq!(
        mutation.apply_path_encoded("/api/path/1", "a/b").unwrap(),
        "/api/path/a%2Fb"
    );
    assert_eq!(
        mutation
            .apply_path_encoded("/api/path/1", "<p></p>")
            .unwrap(),
        "/api/path/%3Cp%3E%3C%2Fp%3E"
    );
    assert!(mutation.apply_path_encoded("/api/path/1", "..").is_err());

    // A declared number keeps its JSON type when a numeric value is applied.
    let number_point = InputPoint {
        id: "json-number".into(),
        location: InputLocation::Json,
        name: "n".into(),
        json_pointer: Some("/n".into()),
        value_type: ValueType::Number,
        writable: true,
        method: "POST".into(),
    };
    let number = Mutation::for_point(&number_point, None).unwrap();
    let mutated: serde_json::Value =
        serde_json::from_str(&number.apply(r#"{"n":1}"#, "7").unwrap()).unwrap();
    assert!(mutated["n"].is_number());
    assert_eq!(mutated["n"].as_i64(), Some(7));
    assert!(number.apply(r#"{"n":1}"#, "not-a-number").is_err());
}

#[test]
fn input_live_disabled_flags_send_no_probes() {
    let fixture = Fixture::new(Mode::Active);
    let mut config = config(catalog());
    config.json_body_checks = false;
    config.header_checks = false;
    config.path_checks = false;
    let report = scan(&fixture, &config);

    assert!(report.input_probes.is_empty());
    assert_eq!(report.requests, 1);
    let requests = fixture.finish();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].method, "GET");
    assert_eq!(requests[0].target, "/");
    assert!(
        serde_json::to_string(&report)
            .unwrap()
            .find("\"input_probes\"")
            .is_none(),
        "empty section must be omitted"
    );
}
