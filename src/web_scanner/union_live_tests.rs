// SPDX-License-Identifier: AGPL-3.0-only
//! Loopback-only integration coverage for the live nonce-only UNION marker phase.
//!
//! The fixture implements bounded `ORDER BY` semantics (three columns) and echoes a union
//! marker only when the probe selects exactly three columns. No payload, body or marker is
//! ever retained in the report; only the bounded evidence hash and outcome labels are.

use super::input::{InputProbeConfidence, InputProbeFamily, InputProbeLocation, InputProbeOutcome};
use super::*;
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

const MAX_REQUEST_BYTES: usize = 16 * 1024;
const FIXTURE_DEADLINE: Duration = Duration::from_secs(30);
const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);
const STABLE_BODY: &str = "baseline";
const FIXTURE_COLUMNS: usize = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Echo {
    /// Echo the probe value, marker included, for a correctly shaped union query.
    Marker,
    /// Always return the stable baseline; a union-shaped query is not echoed.
    None,
    /// Include a `cumo-union-` literal in every non-union response so controls are tainted.
    ControlMarker,
}

struct Fixture {
    address: SocketAddr,
    requests: Arc<Mutex<Vec<String>>>,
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
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = requests.clone();
        let worker = thread::spawn(move || {
            let deadline = Instant::now() + FIXTURE_DEADLINE;
            while !stop.load(Ordering::Acquire) && Instant::now() < deadline {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                };
                let Some((_method, target, _body)) = read_request(&mut stream) else {
                    continue;
                };
                log.lock().expect("request log").push(target.clone());
                let (route, query) = target.split_once('?').unwrap_or((target.as_str(), ""));
                let value = query_value(query, "q").unwrap_or_default();
                let (status, content_type, body) = fixture_response(route, &value);
                write_response(&mut stream, status, content_type, &body);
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

    fn finish(mut self) -> Vec<String> {
        self.done.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        self.requests.lock().expect("request log").clone()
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

fn fixture_response(route: &str, value: &str) -> (u16, &'static str, String) {
    match route {
        "/union" => union_route(value, Echo::Marker),
        "/union-none" => union_route(value, Echo::None),
        "/union-control-marker" => union_route(value, Echo::ControlMarker),
        "/union-no-discovery" => {
            if order_by_columns(value).is_some() {
                (500, "text/plain", "SQL syntax error".into())
            } else if union_columns(value).is_some() {
                (200, "text/plain", value.to_owned())
            } else {
                (200, "text/plain", STABLE_BODY.into())
            }
        }
        _ => (404, "text/plain", "not found".into()),
    }
}

fn union_route(value: &str, echo: Echo) -> (u16, &'static str, String) {
    if let Some(columns) = order_by_columns(value) {
        if columns <= FIXTURE_COLUMNS {
            let body = match echo {
                Echo::ControlMarker => "cumo-union-ffffffffffffffff baseline",
                Echo::Marker | Echo::None => STABLE_BODY,
            };
            (200, "text/plain", body.into())
        } else {
            (500, "text/plain", "SQL syntax error".into())
        }
    } else if let Some(columns) = union_columns(value) {
        if columns == FIXTURE_COLUMNS {
            match echo {
                Echo::Marker | Echo::ControlMarker => (200, "text/plain", value.to_owned()),
                Echo::None => (200, "text/plain", STABLE_BODY.into()),
            }
        } else {
            (500, "text/plain", "SQL syntax error".into())
        }
    } else {
        let body = match echo {
            Echo::ControlMarker => "cumo-union-ffffffffffffffff baseline",
            Echo::Marker | Echo::None => STABLE_BODY,
        };
        (200, "text/plain", body.into())
    }
}

/// Positional count of an inert `ORDER BY <n>` discovery shape.
fn order_by_columns(value: &str) -> Option<usize> {
    let upper = value.to_ascii_uppercase();
    let start = upper.find("ORDER BY ")? + "ORDER BY ".len();
    let digits = value[start..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>();
    digits.parse().ok()
}

/// Column count of a `UNION SELECT` select list, or `None` when the value is not a union.
fn union_columns(value: &str) -> Option<usize> {
    let upper = value.to_ascii_uppercase();
    let start = upper.find("UNION")?;
    let select = upper[start..].find("SELECT")? + start + "SELECT".len();
    let rest = &value[select..];
    let end = rest.find("--").unwrap_or(rest.len());
    let columns = rest[..end]
        .split(',')
        .filter(|column| !column.trim().is_empty())
        .count();
    (columns > 0).then_some(columns)
}

fn query_value(query: &str, name: &str) -> Option<String> {
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| decode_component(value))
}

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

fn union_config() -> Config {
    Config {
        enabled: true,
        full_site: false,
        max_pages: 1,
        max_requests: 64,
        max_bytes: 524288,
        sql_union_checks: true,
        max_sql_checks: 1,
        ..Default::default()
    }
}

fn scan(fixture: &Fixture, seed: &str) -> Report {
    let config = union_config();
    config.validate().expect("union test configuration");
    let report = run(fixture.endpoint(), seed, true, "", &config, &mut || true);
    report.validate().expect("report contract");
    report
}

fn union_row(report: &Report) -> &input::InputProbeRow {
    report.sql_union.first().expect("one union marker row")
}

#[test]
fn union_live_confirms_nonce_marker_with_discovered_columns() {
    let fixture = Fixture::new();
    let report = scan(&fixture, "/union?q=seed");
    let row = union_row(&report);
    assert_eq!(row.location, InputProbeLocation::Query);
    assert_eq!(row.family, InputProbeFamily::SqlUnion);
    assert_eq!(row.method, "GET");
    assert_eq!(row.path, "/union");
    assert_eq!(row.name, "q");
    assert_eq!(row.outcome, InputProbeOutcome::UnionMarker);
    assert_eq!(row.confidence, InputProbeConfidence::Confirmed);
    assert_eq!(row.evidence.len(), 64);
    assert!(row.evidence.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let exchange = row.http_exchange.as_ref().expect("bounded union exchange");
    assert_eq!(exchange.method, "GET");
    assert_eq!(exchange.path, "/union?q=<redacted>");
    assert!((100..=599).contains(&exchange.status));
    assert_eq!(exchange.response_sha256.len(), 64);
    assert!(
        exchange
            .response_sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    );

    let encoded = serde_json::to_string(&report).unwrap();
    assert!(!encoded.contains("cumo-union"));
    assert!(!encoded.contains("UNION SELECT"));
    assert!(!encoded.contains("ORDER BY"));
    assert!(!encoded.contains(STABLE_BODY));

    let log = fixture.finish();
    let discovery = log.iter().filter(|target| target.contains("ORDER")).count();
    assert!(
        (1..=sql_union::MAX_UNION_COLUMNS).contains(&discovery),
        "discovery must be bounded, got {discovery} requests"
    );
    let union = log
        .iter()
        .filter(|target| target.contains("UNION"))
        .collect::<Vec<_>>();
    assert_eq!(union.len(), 2, "two independent union probes");
    for target in union {
        assert_eq!(
            target.matches("NULL").count(),
            FIXTURE_COLUMNS - 1,
            "each probe must use the discovered column count: {target}"
        );
        assert!(target.contains("cumo-union-"));
    }
}

#[test]
fn union_live_without_echo_is_unconfirmed() {
    let fixture = Fixture::new();
    let report = scan(&fixture, "/union-none?q=seed");
    let row = union_row(&report);
    assert_eq!(row.outcome, InputProbeOutcome::UnionNoMarker);
    assert_eq!(row.confidence, InputProbeConfidence::Unconfirmed);
    let encoded = serde_json::to_string(&report).unwrap();
    assert!(!encoded.contains("cumo-union"));
    let _ = fixture.finish();
}

#[test]
fn union_live_marker_in_controls_is_inconclusive() {
    let fixture = Fixture::new();
    let report = scan(&fixture, "/union-control-marker?q=seed");
    let row = union_row(&report);
    assert_eq!(row.outcome, InputProbeOutcome::Inconclusive);
    assert_eq!(row.confidence, InputProbeConfidence::Inconclusive);
    let _ = fixture.finish();
}

#[test]
fn union_live_inconclusive_discovery_sends_no_union_tests() {
    let fixture = Fixture::new();
    let report = scan(&fixture, "/union-no-discovery?q=seed");
    let row = union_row(&report);
    assert_eq!(row.outcome, InputProbeOutcome::Inconclusive);
    assert_eq!(row.confidence, InputProbeConfidence::Inconclusive);
    let log = fixture.finish();
    assert!(
        log.iter().all(|target| !target.contains("UNION")),
        "no union test may be sent when discovery is inconclusive"
    );
    assert!(
        report
            .limitations
            .iter()
            .any(|text| text.contains("Union column discovery was inconclusive")),
        "discovery limitation must be recorded"
    );
}
