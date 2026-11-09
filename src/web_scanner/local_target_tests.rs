// SPDX-License-Identifier: AGPL-3.0-only
//! Loopback-only integration coverage for the Plan 4 web-scan features.
//!
//! Everything here talks to a controlled `127.0.0.1:<ephemeral>` fixture. The
//! fixture mimics the Plan 4 "Required test fixtures" table: per-context
//! reflected XSS, a SQL error signature, a union marker server, stored/JSON
//! echo endpoints and a DOM sink page. No external host, DNS lookup, port 80
//! or machine-global service is touched.
//!
//! Two layers are exercised:
//! 1. The real scanner engine (`super::run`) so the wiring that exists today is
//!    measured, not assumed.
//! 2. The Phase 1/3/5/6 foundation modules (`input`, `encoding`, `sql_union`,
//!    `dom_analysis`, `sql_oob`) directly against the same fixture bytes. Those
//!    modules are not consumed by the engine yet, so a direct test is the only
//!    way to exercise them.

use super::dom_analysis;
use super::encoding::{self, Encoding};
use super::input::{self, InputPoint, Location as InputLocation, Mutation, ValueType};
use super::markup::{Confidence as MarkupConfidence, Context, Outcome as MarkupOutcome};
use super::sql::{Confidence as SqlConfidence, Outcome as SqlOutcome};
use super::sql_diff::Dialect;
use super::sql_oob::{self, CallbackRecord, OobConfig, OobOutcome};
use super::sql_union::{
    self, CandidateObservation, Confidence as UnionConfidence, Observation, Outcome as UnionOutcome,
};
use super::*;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

/// Upper bound for one fixture request (headers and body). Keeps a hostile or
/// buggy client from growing the worker's buffer without limit.
const MAX_REQUEST_BYTES: usize = 16 * 1024;
/// The fixture worker stops after this long even if a test leaks it.
const FIXTURE_DEADLINE: Duration = Duration::from_secs(30);
/// Client-side read timeout for the direct fixture requests.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);

/// Body returned for the baseline/control markers so the scanner's
/// baseline-vs-control comparison stays stable. Real values (including the
/// `<cumo-probe-...>` payloads) are reflected verbatim.
const STABLE_BODY: &str = "<html><body>stable page</body></html>";

struct Fixture {
    address: SocketAddr,
    requests: Arc<AtomicUsize>,
    done: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Fixture {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback fixture bind");
        listener
            .set_nonblocking(true)
            .expect("nonblocking fixture listener");
        let address = listener.local_addr().expect("fixture address");
        let done = Arc::new(AtomicBool::new(false));
        let stop = done.clone();
        let requests = Arc::new(AtomicUsize::new(0));
        let count = requests.clone();
        let stored = Arc::new(Mutex::new(String::new()));
        let store = stored.clone();
        let worker = thread::spawn(move || {
            let deadline = Instant::now() + FIXTURE_DEADLINE;
            while !stop.load(Ordering::Acquire) && Instant::now() < deadline {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                };
                let Some((method, target, body)) = read_request(&mut stream) else {
                    continue;
                };
                count.fetch_add(1, Ordering::SeqCst);
                let (status, content_type, response_body) =
                    fixture_response(&method, &target, &body, &store);
                write_response(&mut stream, status, content_type, &response_body);
            }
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

    fn get(&self, target: &str) -> (u16, String) {
        self.request("GET", target, "")
    }

    fn post(&self, target: &str, body: &str) -> (u16, String) {
        self.request("POST", target, body)
    }

    fn request(&self, method: &str, target: &str, body: &str) -> (u16, String) {
        let mut stream = TcpStream::connect(self.address).expect("connect loopback fixture");
        stream
            .set_read_timeout(Some(CLIENT_TIMEOUT))
            .expect("client read timeout");
        let request = format!(
            "{method} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream
            .write_all(request.as_bytes())
            .expect("write fixture request");
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .expect("read fixture response");
        let split = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("fixture response header terminator");
        let head = String::from_utf8_lossy(&response[..split]);
        let status = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse().ok())
            .expect("fixture response status");
        let body = String::from_utf8_lossy(&response[split + 4..]).into_owned();
        (status, body)
    }

    fn finish(mut self) -> usize {
        self.done.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        self.requests.load(Ordering::SeqCst)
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

fn read_request(stream: &mut TcpStream) -> Option<(String, String, Vec<u8>)> {
    stream.set_read_timeout(Some(CLIENT_TIMEOUT)).ok()?;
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
        let content_length = lines
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
            .and_then(|(_, value)| value.trim().parse::<usize>().ok())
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
        return Some((method, target, buffer[body_start..body_end].to_vec()));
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

fn fixture_response(
    method: &str,
    target: &str,
    body: &[u8],
    stored: &Mutex<String>,
) -> (u16, &'static str, String) {
    let (route, query) = target.split_once('?').unwrap_or((target, ""));
    let value = query_value(query, "q").unwrap_or_default();
    match route {
        "/reflect" => (
            200,
            "text/html",
            reflected(&value, |value| format!("<html><div>{value}</div></html>")),
        ),
        "/attr" => (
            200,
            "text/html",
            reflected(&value, |value| {
                format!("<html><div title=\"{value}\">attribute</div></html>")
            }),
        ),
        "/script" => (
            200,
            "text/html",
            reflected(&value, |value| {
                format!("<html><script>var x = \"{value}\";</script></html>")
            }),
        ),
        "/event" => (
            200,
            "text/html",
            reflected(&value, |value| {
                format!("<html><button onclick=\"{value}\">click</button></html>")
            }),
        ),
        "/url" => (
            200,
            "text/html",
            reflected(&value, |value| {
                format!("<html><a href=\"{value}\">link</a></html>")
            }),
        ),
        "/comment" => (
            200,
            "text/html",
            reflected(&value, |value| format!("<html><!-- {value} --></html>")),
        ),
        "/sql" => {
            if value.contains('\'') {
                (
                    500,
                    "text/html",
                    "<html>You have an error in your SQL syntax; mariadb fixture</html>".into(),
                )
            } else {
                (200, "text/html", "ok".into())
            }
        }
        "/union" => {
            let upper = value.to_ascii_uppercase();
            if value.contains("cumo-union-") && upper.contains("UNION") {
                (200, "text/html", format!("<html><div>{value}</div></html>"))
            } else {
                (200, "text/html", "baseline".into())
            }
        }
        "/stored" => {
            if method == "POST" {
                let form = String::from_utf8_lossy(body);
                let stored_value = query_value(&form, "value").unwrap_or_default();
                *stored.lock().expect("stored fixture lock") = stored_value;
                (200, "text/html", "stored".into())
            } else {
                let stored_value = stored.lock().expect("stored fixture lock").clone();
                (
                    200,
                    "text/html",
                    format!("<html><div>{stored_value}</div></html>"),
                )
            }
        }
        "/json" => {
            let submitted: serde_json::Value =
                serde_json::from_slice(body).unwrap_or(serde_json::Value::Null);
            let echoed = submitted
                .get("value")
                .cloned()
                .unwrap_or_else(|| submitted.clone());
            (
                200,
                "application/json",
                serde_json::json!({ "value": echoed }).to_string(),
            )
        }
        _ => (404, "text/plain", "not found".into()),
    }
}

/// Reflect real values verbatim while keeping the scanner's baseline and
/// control markers stable, so the response pair is comparable.
fn reflected(value: &str, render: impl Fn(&str) -> String) -> String {
    if value.starts_with("cumo-b-") || value.starts_with("cumo-c-") {
        STABLE_BODY.into()
    } else {
        render(value)
    }
}

fn query_value(query: &str, name: &str) -> Option<String> {
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| decode_component(value))
}

/// Decode `%XX` and `+` in a query/form component.
fn decode_component(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(byte) => {
                        out.push(byte);
                        index += 3;
                    }
                    Err(_) => {
                        out.push(bytes[index]);
                        index += 1;
                    }
                }
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Conservative live scan configuration: only the already-wired diagnostic
/// checks, with one candidate and small request/byte limits.
fn scan_config() -> Config {
    Config {
        enabled: true,
        full_site: false,
        max_pages: 1,
        max_requests: 40,
        max_bytes: 262144,
        reflection_checks: true,
        max_reflection_checks: 1,
        markup_checks: true,
        max_markup_checks: 1,
        sql_checks: true,
        max_sql_checks: 1,
        ..Default::default()
    }
}

fn scan(fixture: &Fixture, seed: &str) -> Report {
    let config = scan_config();
    config.validate().expect("conservative test configuration");
    let report = run(fixture.endpoint(), seed, true, "", &config, &mut || true);
    report.validate().expect("report contract");
    report
}

fn markup_row(report: &Report) -> &markup::Row {
    report
        .markup
        .as_ref()
        .expect("markup ledger")
        .rows
        .first()
        .expect("one markup row")
}

fn sql_row(report: &Report) -> &sql::Row {
    report
        .sql
        .as_ref()
        .expect("sql ledger")
        .rows
        .first()
        .expect("one sql row")
}

#[test]
fn live_engine_confirms_sql_error_signature_on_loopback_target() {
    let fixture = Fixture::new();
    let report = scan(&fixture, "/sql?q=seed");

    let sql = report.sql.as_ref().expect("sql ledger");
    assert_eq!(sql.candidates, 1);
    assert_eq!(sql.evaluated, 1);
    assert_eq!(sql.confirmed, 1);
    let row = sql_row(&report);
    assert_eq!(row.path, "/sql");
    assert_eq!(row.name, "q");
    assert_eq!(row.outcome, SqlOutcome::SqlErrorSignature);
    assert_eq!(row.confidence, SqlConfidence::Confirmed);
    assert_eq!(row.tests.len(), 2);
    assert!(
        row.tests
            .iter()
            .all(|test| test.error_class == Some(sql::ErrorClass::Mysql))
    );
    assert!(!row.baseline.as_ref().unwrap().payload_present);
    assert!(!row.control.as_ref().unwrap().payload_present);
    assert!(row.baseline.as_ref().unwrap().error_class.is_none());
    assert!(row.control.as_ref().unwrap().error_class.is_none());
    let encoded = serde_json::to_string(&report).unwrap();
    assert!(!encoded.contains("cumo-sql"));
    let exchange = row
        .http_exchange
        .as_ref()
        .expect("confirmed loopback row carries the probe exchange");
    exchange.validate().unwrap();
    assert_eq!(exchange.method, "GET");
    assert!(!exchange.path.contains("cumo-sql"));

    let requests = fixture.finish();
    assert_eq!(
        requests, report.requests,
        "every request reached the fixture"
    );
}

#[test]
fn live_engine_classifies_each_markup_context_on_loopback_target() {
    let fixture = Fixture::new();
    let cases = [
        ("/reflect?q=seed", Context::ElementMarkup, true),
        ("/attr?q=seed", Context::AttributeDoubleQuoted, false),
        ("/script?q=seed", Context::ScriptString, false),
        ("/event?q=seed", Context::EventHandler, false),
        ("/url?q=seed", Context::Url, false),
        ("/comment?q=seed", Context::Comment, false),
    ];
    for (seed, expected, confirmed) in cases {
        let report = scan(&fixture, seed);
        let markup = report.markup.as_ref().expect("markup ledger");
        assert_eq!(markup.candidates, 1, "{seed}");
        assert_eq!(markup.evaluated, 1, "{seed}");
        assert_eq!(markup.rows.len(), 1, "{seed}");
        let row = markup_row(&report);
        assert_eq!(row.path, seed.split('?').next().unwrap(), "{seed}");
        assert_eq!(row.name, "q", "{seed}");
        assert!(
            row.tests
                .iter()
                .all(|test| test.payload_present && test.context == Some(expected)),
            "{seed}: expected {expected:?}, got {:?}",
            row.tests
                .iter()
                .map(|test| test.context)
                .collect::<Vec<_>>()
        );
        assert!(!row.baseline.as_ref().unwrap().payload_present, "{seed}");
        assert!(!row.control.as_ref().unwrap().payload_present, "{seed}");
        if confirmed {
            assert_eq!(row.outcome, MarkupOutcome::ReflectedMarkup, "{seed}");
            assert_eq!(row.confidence, MarkupConfidence::Confirmed, "{seed}");
        } else {
            assert_eq!(row.outcome, MarkupOutcome::Reflected, "{seed}");
            assert_eq!(row.confidence, MarkupConfidence::Unconfirmed, "{seed}");
        }
        // Every context except a comment is a candidate execution position; only
        // element markup currently reaches `confirmed` without the browser oracle.
        assert_eq!(
            expected.is_executable(),
            expected != Context::Comment,
            "{seed}"
        );
        assert!(
            !serde_json::to_string(&report)
                .unwrap()
                .contains("cumo-probe")
        );
    }
    let _ = fixture.finish();
}

#[test]
fn comment_context_is_non_executable_and_never_confirms() {
    let fixture = Fixture::new();
    let report = scan(&fixture, "/comment?q=seed");
    let row = markup_row(&report);
    assert_eq!(row.tests[0].context, Some(Context::Comment));
    assert_eq!(row.tests[1].context, Some(Context::Comment));
    assert!(!Context::Comment.is_executable());
    assert_eq!(row.confidence, MarkupConfidence::Unconfirmed);
    assert_ne!(row.outcome, MarkupOutcome::ReflectedMarkup);
    let _ = fixture.finish();
}

#[test]
fn input_points_preserve_json_types_and_reject_unsafe_vectors() {
    let fixture = Fixture::new();
    let document = r#"{"s":"x","n":1,"b":true,"o":{"k":1}}"#;
    let (status, echoed) = fixture.post("/json", &format!("{{\"value\":{document}}}"));
    assert_eq!(status, 200);
    let echoed: serde_json::Value = serde_json::from_str(&echoed).expect("json fixture body");
    assert_eq!(
        echoed["value"],
        serde_json::from_str::<serde_json::Value>(document).unwrap()
    );

    let point = |pointer: &str, value_type: ValueType| InputPoint {
        id: "json-body".into(),
        location: InputLocation::Json,
        name: "body".into(),
        json_pointer: Some(pointer.into()),
        value_type,
        writable: true,
        method: "POST".into(),
    };

    let string_mutation = Mutation::for_point(&point("/s", ValueType::String), None).unwrap();
    let mutated: serde_json::Value =
        serde_json::from_str(&string_mutation.apply(document, "42").unwrap()).unwrap();
    assert_eq!(mutated["s"], serde_json::Value::String("42".into()));

    let number_mutation = Mutation::for_point(&point("/n", ValueType::Number), None).unwrap();
    let mutated: serde_json::Value =
        serde_json::from_str(&number_mutation.apply(document, "7").unwrap()).unwrap();
    assert!(mutated["n"].is_number());
    assert_eq!(mutated["n"].as_i64(), Some(7));
    assert!(number_mutation.apply(document, "not-a-number").is_err());

    let header = InputPoint {
        id: "header".into(),
        location: InputLocation::Header,
        name: "User-Agent".into(),
        json_pointer: None,
        value_type: ValueType::String,
        writable: true,
        method: "GET".into(),
    };
    let header_mutation = Mutation::for_point(&header, None).unwrap();
    assert!(header_mutation.apply("", "value\r\nX-Injected: 1").is_err());
    assert!(header_mutation.apply("", "value\nmore").is_err());
    assert!(header_mutation.apply("", "value\0nul").is_err());
    assert_eq!(
        header_mutation.apply("", "cumo-local-agent").unwrap(),
        "cumo-local-agent"
    );

    let session_cookie = InputPoint {
        id: "cookie".into(),
        location: InputLocation::Cookie,
        name: "JSESSIONID".into(),
        json_pointer: None,
        value_type: ValueType::String,
        writable: true,
        method: "GET".into(),
    };
    assert!(
        session_cookie.validate().is_err(),
        "a session cookie must never be writable"
    );
    let readonly = InputPoint {
        writable: false,
        ..session_cookie
    };
    assert!(readonly.validate().is_ok());
    assert!(Mutation::for_point(&readonly, None).is_err());

    let _ = fixture.finish();
}

#[test]
fn encoding_chains_are_deterministic_bounded_and_header_safe() {
    let fixture = Fixture::new();
    // A representative reflected-XSS query payload, drawn from the same shape
    // the markup verifier sends to `/reflect`.
    let payload = "<cumo-probe-0123456789abcdef></cumo-probe-0123456789abcdef>";

    let url_once = encoding::apply_chain(&[Encoding::Url], payload, InputLocation::Query, None)
        .expect("url encoding");
    let url_again = encoding::apply_chain(&[Encoding::Url], payload, InputLocation::Query, None)
        .expect("repeat url encoding");
    assert_eq!(url_once, url_again, "URL encoding must be deterministic");
    assert!(!url_once.contains('"'));

    let url_double =
        encoding::apply_chain(&[Encoding::UrlDouble], payload, InputLocation::Query, None)
            .expect("double url encoding");
    let url_double_again =
        encoding::apply_chain(&[Encoding::UrlDouble], payload, InputLocation::Query, None)
            .expect("repeat double url encoding");
    assert_eq!(
        url_double, url_double_again,
        "double URL encoding must be deterministic"
    );
    assert!(url_double.len() > url_once.len());
    assert!(url_double.len() <= encoding::MAX_OUTPUT);

    let oversized = "<".repeat(encoding::MAX_OUTPUT);
    assert!(
        encoding::apply_chain(&[Encoding::Url], &oversized, InputLocation::Query, None).is_err(),
        "encoded output must stay bounded"
    );

    assert!(
        encoding::apply_chain(
            &[Encoding::Plain],
            "value\r\nX-Injected: 1",
            InputLocation::Header,
            None
        )
        .is_err(),
        "header chains must reject control bytes"
    );
    assert!(
        encoding::apply_chain(
            &[Encoding::Plain],
            "value\0nul",
            InputLocation::Cookie,
            None
        )
        .is_err()
    );
    assert!(
        encoding::apply_chain(&[Encoding::OverlongUtf8], "'", InputLocation::Header, None).is_err(),
        "body-only transforms must not reach headers"
    );

    let _ = fixture.finish();
}

fn observation(status: u16, body: &str, marker_present: bool) -> Observation {
    Observation {
        status,
        body_hash: Some(crate::operations::hash(body.as_bytes())),
        length: body.len(),
        complete: true,
        marker_present,
    }
}

#[test]
fn union_marker_confirms_only_on_two_present_markers() {
    let fixture = Fixture::new();
    let (baseline_status, baseline_body) = fixture.get("/union?q=seed");
    let (control_status, control_body) = fixture.get("/union?q=cumo-control-0000");
    assert_eq!(baseline_status, 200);
    assert_eq!(control_status, 200);
    assert!(!baseline_body.contains("cumo-union-"));
    assert!(!control_body.contains("cumo-union-"));

    let (first, second) = sql_union::payloads(Dialect::Mysql, "local-target", 0, 2);
    let path = |payload: &str| format!("/union?q={}", input::percent_encode_segment(payload));
    let (first_status, first_body) = fixture.get(&path(&first.payload));
    let (second_status, second_body) = fixture.get(&path(&second.payload));
    assert_eq!(first_status, 200);
    assert_eq!(second_status, 200);
    assert!(first_body.contains(&first.marker));
    assert!(second_body.contains(&second.marker));
    assert!(!first_body.contains(&second.marker));

    let mut candidate = CandidateObservation {
        baseline: Some(observation(baseline_status, &baseline_body, false)),
        control: Some(observation(control_status, &control_body, false)),
        tests: vec![
            observation(first_status, &first_body, true),
            observation(second_status, &second_body, true),
        ],
    };
    assert_eq!(
        sql_union::evaluate(&candidate),
        sql_union::Assessment {
            outcome: UnionOutcome::UnionMarker,
            confidence: UnionConfidence::Confirmed,
        }
    );

    // Only one marker in the response: partial, never confirmed.
    candidate.tests[1] = observation(second_status, &second_body, false);
    let partial = sql_union::evaluate(&candidate);
    assert_eq!(partial.outcome, UnionOutcome::PartialMarker);
    assert_eq!(partial.confidence, UnionConfidence::Unconfirmed);

    // A marker already present in a control invalidates the comparison.
    candidate.tests[1] = observation(second_status, &second_body, true);
    candidate.control = Some(observation(control_status, &control_body, true));
    let tainted = sql_union::evaluate(&candidate);
    assert_eq!(tainted.outcome, UnionOutcome::Inconclusive);
    assert_ne!(tainted.confidence, UnionConfidence::Confirmed);

    let _ = fixture.finish();
}

#[test]
fn dom_analysis_hints_at_the_live_script_sink_and_not_at_constants() {
    let fixture = Fixture::new();
    let sink_payload = "x\";document.body.innerHTML=location.hash;//";
    let (status, sink_body) = fixture.get(&format!(
        "/script?q={}",
        input::percent_encode_segment(sink_payload)
    ));
    assert_eq!(status, 200);
    let analysis = dom_analysis::analyze(&sink_body).expect("deterministic DOM analysis");
    assert!(analysis.scripts >= 1);
    assert!(!analysis.truncated);
    assert!(!analysis.hints.is_empty());
    assert!(analysis.hints.len() <= dom_analysis::MAX_HINTS);
    assert!(analysis.hints.iter().all(|hint| {
        hint.source == "location.hash"
            && hint.sink == "innerHTML"
            && hint.confidence == dom_analysis::HINT_CONFIDENCE
    }));

    let (status, constant_body) = fixture.get(&format!(
        "/script?q={}",
        input::percent_encode_segment("constant-value")
    ));
    assert_eq!(status, 200);
    let constant = dom_analysis::analyze(&constant_body).expect("constant DOM analysis");
    assert!(
        constant.hints.is_empty(),
        "a constant string must not produce a source-to-sink hint: {:?}",
        constant.hints
    );

    let _ = fixture.finish();
}

#[test]
fn oob_is_disabled_by_default_and_loopback_correlation_is_bounded() {
    let disabled = OobConfig::default();
    assert!(!disabled.enabled);
    assert!(disabled.validate().is_ok());
    for dialect in [Dialect::Mysql, Dialect::Postgresql, Dialect::Generic] {
        assert!(
            sql_oob::probes(&disabled, dialect, "local", 0)
                .expect("disabled config")
                .is_empty(),
            "a disabled OOB config must emit no probe"
        );
    }

    let fixture = Fixture::new();
    let config = OobConfig {
        enabled: true,
        callback_origin: format!("127.0.0.1:{}", fixture.address.port()),
        loopback_only: true,
    };
    config.validate().expect("loopback callback origin");
    let probes = sql_oob::probes(&config, Dialect::Mysql, "local-target", 0)
        .expect("enabled loopback config");
    assert_eq!(probes.len(), 1);
    let probe = &probes[0];
    assert!(probe.supported);
    assert!(sql_oob::payload_is_inert(&probe.payload));

    let record = |marker: &str, received_ms: u64| CallbackRecord {
        received_at: Duration::from_millis(received_ms),
        origin: format!("127.0.0.1:{}", fixture.address.port()),
        path_or_host: format!("{marker}.127.0.0.1"),
        marker: marker.into(),
    };
    let deadline = Duration::from_secs(2);
    assert_eq!(
        sql_oob::correlate(probe, &[record(&probe.marker, 250)], deadline),
        OobOutcome::Confirmed
    );
    assert_eq!(
        sql_oob::correlate(probe, &[], deadline),
        OobOutcome::Inconclusive,
        "a missing callback is inconclusive, never negative"
    );
    assert_eq!(
        sql_oob::correlate(
            probe,
            &[record("cumo-sqlo-ffffffffffffffff", 250)],
            deadline
        ),
        OobOutcome::Inconclusive
    );
    assert_eq!(
        sql_oob::correlate(probe, &[record(&probe.marker, 2_001)], deadline),
        OobOutcome::Inconclusive,
        "an expired marker is inconclusive"
    );

    let _ = fixture.finish();
}
