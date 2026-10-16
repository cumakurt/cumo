// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded native HTTP transport for explicitly selected local rule fixtures.
use crate::poc::{self, HttpRequest, Logic, Phase, Response};
use serde::Serialize;
use std::{
    io::{Read, Write},
    net::{IpAddr, SocketAddr, TcpStream},
    sync::Mutex,
    time::{Duration, Instant},
};

const MAX_RESPONSE: usize = 1024 * 1024;
const MAX_HEADERS: usize = 65536;
const MAX_REQUEST: usize = 128 * 1024;
static RUN_GATE: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug)]
pub struct Target {
    scheme: String,
    authority: String,
    address: SocketAddr,
    host: String,
}
impl Target {
    pub fn parse(value: &str) -> Result<Self, String> {
        let (scheme, rest) = value
            .split_once("://")
            .ok_or("Use an explicit HTTP(S) loopback URL")?;
        if !matches!(scheme, "http" | "https") {
            return Err("Only HTTP(S) fixture targets are supported".into());
        }
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        if authority.contains(['/', '?', '#', '@', '\\']) || authority.chars().any(char::is_control)
        {
            return Err(
                "Fixture target must be an origin without credentials, path, query or fragment"
                    .into(),
            );
        }
        let (host, port) = if let Some(tail) = authority.strip_prefix("[::1]") {
            ("::1", parse_port(tail, scheme)?)
        } else if let Some(tail) = authority.strip_prefix("127.0.0.1") {
            ("127.0.0.1", parse_port(tail, scheme)?)
        } else {
            return Err("Fixture execution requires literal 127.0.0.1 or [::1]".into());
        };
        let ip: IpAddr = host.parse().map_err(|_| "Invalid loopback address")?;
        Ok(Self {
            scheme: scheme.into(),
            authority: authority.into(),
            address: SocketAddr::new(ip, port),
            host: host.into(),
        })
    }
    fn origin(&self) -> String {
        format!("{}://{}", self.scheme, self.authority)
    }
}
fn parse_port(tail: &str, scheme: &str) -> Result<u16, String> {
    if tail.is_empty() {
        return Ok(if scheme == "https" { 443 } else { 80 });
    }
    let port: u16 = tail
        .strip_prefix(':')
        .ok_or("Invalid fixture authority")?
        .parse()
        .map_err(|_| "Invalid fixture port")?;
    if port == 0 {
        return Err("Fixture port must be nonzero".into());
    }
    Ok(port)
}

#[derive(Debug, Serialize)]
pub struct RunResult {
    pub rule_id: String,
    pub index: usize,
    pub phase: Phase,
    pub target: String,
    pub mode: &'static str,
    pub status: &'static str,
    pub matched: bool,
    pub issues: Vec<String>,
    pub steps: Vec<Trace>,
    pub error: Option<String>,
}
#[derive(Debug, Serialize)]
pub struct Trace {
    pub index: usize,
    pub method: String,
    pub path: String,
    pub status_code: u16,
    pub matched: bool,
    pub duration_ms: u128,
}

pub fn run(index: usize, phase: Phase, target: &str) -> Result<RunResult, String> {
    let target = Target::parse(target)?;
    let rule = poc::rule(index).ok_or("Rust rule index not found")?;
    let _guard = RUN_GATE
        .try_lock()
        .map_err(|_| "A local rule fixture is already running")?;
    let mut result = RunResult {
        rule_id: rule.id.clone(),
        index,
        phase,
        target: target.origin(),
        mode: "loopback-fixture",
        status: "unsupported",
        matched: false,
        issues: poc::preflight(rule, phase),
        steps: Vec::new(),
        error: None,
    };
    let program = poc::program(rule, phase);
    if rule.disabled {
        result.issues.push("This source rule is disabled".into());
    }
    if program.steps.len() > 32 {
        result
            .issues
            .push("A local fixture run supports at most 32 steps".into());
    }
    // Validate every fixed request before issuing the first one.
    for (index, step) in program.steps.iter().enumerate() {
        if let Some(request) = &step.request
            && let Err(error) = encode_request(&target, request)
        {
            result.issues.push(format!("Step {index}: {error}"));
        }
    }
    if !result.issues.is_empty() {
        return Ok(result);
    }
    let deadline = Instant::now() + Duration::from_secs(15);
    for (step_index, step) in program.steps.iter().enumerate() {
        let request = step
            .request
            .as_ref()
            .ok_or("Portable step has no request")?;
        let started = Instant::now();
        let response = match exchange(&target, request, deadline) {
            Ok(response) => response,
            Err(error) => {
                result.status = "error";
                result.error = Some(error);
                return Ok(result);
            }
        };
        let matched = poc::evaluate_step(step, &response).map_err(|issues| issues.join("; "))?;
        result.steps.push(Trace {
            index: step_index,
            method: request.method.clone(),
            path: request.uri.split('?').next().unwrap_or("/").into(),
            status_code: response.code,
            matched,
            duration_ms: started.elapsed().as_millis(),
        });
        match program.operator {
            Logic::And if !matched => {
                result.status = "not_matched";
                return Ok(result);
            }
            Logic::Or if matched => {
                result.status = "matched";
                result.matched = true;
                return Ok(result);
            }
            _ => {}
        }
    }
    result.matched = program.operator == Logic::And;
    result.status = if result.matched {
        "matched"
    } else {
        "not_matched"
    };
    Ok(result)
}

trait Connection: Read + Write {}
impl<T: Read + Write> Connection for T {}

fn body_bytes(request: &HttpRequest) -> Result<Vec<u8>, String> {
    match request.data_type.as_str() {
        "" | "text" => Ok(request.data.as_bytes().to_vec()),
        "base64" => {
            crate::digest::base64_decode(&request.data).ok_or("Invalid base64 request data".into())
        }
        "hexstring" => {
            if !request.data.len().is_multiple_of(2) || !request.data.is_ascii() {
                return Err("Invalid hex request data".into());
            }
            request
                .data
                .as_bytes()
                .chunks(2)
                .map(|pair| {
                    let value =
                        std::str::from_utf8(pair).map_err(|_| "Invalid hex request data")?;
                    u8::from_str_radix(value, 16).map_err(|_| "Invalid hex request data".into())
                })
                .collect()
        }
        _ => Err("Unsupported request encoding".into()),
    }
}
fn encode_request(target: &Target, request: &HttpRequest) -> Result<Vec<u8>, String> {
    if !matches!(
        request.method.as_str(),
        "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "OPTIONS" | "TRACE"
    ) {
        return Err("Unsupported fixture HTTP method".into());
    }
    if !request.uri.starts_with('/')
        || request.uri.starts_with("//")
        || request.uri.contains(['\r', '\n', '\0', ' ', '#'])
    {
        return Err("Fixture request requires an origin-relative URI".into());
    }
    let body = body_bytes(request)?;
    let mut head = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept-Encoding: identity\r\n",
        request.method, request.uri, target.authority
    );
    for (name, value) in &request.headers {
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            || value.contains(['\r', '\n', '\0'])
        {
            return Err("Invalid fixture request header".into());
        }
        if name.eq_ignore_ascii_case("host") {
            if value != &target.authority {
                return Err("Explicit Host header differs from authorized fixture target".into());
            }
            continue;
        }
        if name.eq_ignore_ascii_case("content-length") {
            if value.parse::<usize>().ok() != Some(body.len()) {
                return Err("Explicit Content-Length differs from request body".into());
            }
            continue;
        }
        if [
            "transfer-encoding",
            "upgrade",
            "expect",
            "proxy-authorization",
            "proxy-connection",
        ]
        .iter()
        .any(|v| name.eq_ignore_ascii_case(v))
        {
            return Err("Unsupported fixture request framing/proxy header".into());
        }
        if name.eq_ignore_ascii_case("connection") || name.eq_ignore_ascii_case("accept-encoding") {
            continue;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    if head.len() + body.len() > MAX_REQUEST {
        return Err("Fixture request exceeds 128 KiB".into());
    }
    let mut bytes = head.into_bytes();
    bytes.extend(body);
    Ok(bytes)
}
fn exchange(target: &Target, initial: &HttpRequest, deadline: Instant) -> Result<Response, String> {
    let mut request = initial.clone();
    for redirects in 0..=3 {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or("Rule fixture deadline exceeded")?
            .min(Duration::from_secs(2));
        let encoded = encode_request(target, &request)?;
        let stream = TcpStream::connect_timeout(&target.address, remaining)
            .map_err(|e| format!("Connect local fixture: {e}"))?;
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|e| e.to_string())?;
        stream
            .set_write_timeout(Some(remaining))
            .map_err(|e| e.to_string())?;
        let mut connection: Box<dyn Connection> = if target.scheme == "https" {
            Box::new(
                crate::tls::TlsStream::wrap_socket(stream, &target.host, true, &[])
                    .map_err(|e| format!("Fixture TLS handshake: {e:?}"))?,
            )
        } else {
            Box::new(stream)
        };
        connection
            .write_all(&encoded)
            .map_err(|e| format!("Write local fixture request: {e}"))?;
        let response = read_response(&mut connection, request.method == "HEAD", deadline)?;
        if !request.follow_redirect || ![301, 302, 303, 307, 308].contains(&response.code) {
            return Ok(response);
        }
        if redirects == 3 {
            return Err("Fixture redirect limit exceeded".into());
        }
        let location = response
            .head
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("location"))
            .map(|(_, value)| value.trim())
            .ok_or("Redirect response has no Location")?;
        request.uri = redirect_path(target, location)?;
        if response.code == 303 || ([301, 302].contains(&response.code) && request.method == "POST")
        {
            request.method = "GET".into();
            request.data.clear();
            request.data_type = "text".into();
            request
                .headers
                .retain(|(name, _)| !name.eq_ignore_ascii_case("content-length"));
        }
    }
    Err("Fixture redirect limit exceeded".into())
}
fn redirect_path(target: &Target, location: &str) -> Result<String, String> {
    if location.starts_with('/')
        && !location.starts_with("//")
        && !location.contains(['\r', '\n', '\0', '#'])
    {
        return Ok(location.into());
    }
    let origin = target.origin();
    if let Some(path) = location.strip_prefix(&origin)
        && path.starts_with('/')
        && !path.contains(['\r', '\n', '\0', '#'])
    {
        return Ok(path.into());
    }
    Err("Redirect leaves the authorized fixture origin or uses an unsupported relative URL".into())
}

fn read_response(
    reader: &mut dyn Read,
    head_only: bool,
    deadline: Instant,
) -> Result<Response, String> {
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 8192];
    let (header_end, code, head) = loop {
        if Instant::now() >= deadline {
            return Err("Rule fixture deadline exceeded".into());
        }
        if let Some(at) = bytes.windows(4).position(|v| v == b"\r\n\r\n") {
            if at > MAX_HEADERS {
                return Err("Fixture headers exceed 64 KiB".into());
            }
            let head = String::from_utf8(bytes[..at].to_vec())
                .map_err(|_| "Non-UTF8 fixture response headers")?;
            let mut status = head
                .lines()
                .next()
                .ok_or("Missing response status")?
                .split_whitespace();
            let protocol = status.next().ok_or("Missing HTTP version")?;
            if !matches!(protocol, "HTTP/1.0" | "HTTP/1.1") {
                return Err("Unsupported response protocol".into());
            }
            let code: u16 = status
                .next()
                .ok_or("Missing status code")?
                .parse()
                .map_err(|_| "Invalid status code")?;
            if !(100..=599).contains(&code) {
                return Err("Invalid status code".into());
            }
            if (100..200).contains(&code) {
                if code == 101 {
                    return Err("Fixture protocol upgrades are unsupported".into());
                }
                bytes.drain(..at + 4);
                continue;
            }
            break (at + 4, code, head);
        }
        if bytes.len() > MAX_HEADERS {
            return Err("Fixture headers exceed 64 KiB".into());
        }
        let n = reader
            .read(&mut buffer)
            .map_err(|e| format!("Read fixture headers: {e}"))?;
        if n == 0 {
            return Err("Incomplete fixture response headers".into());
        }
        bytes.extend_from_slice(&buffer[..n]);
    };
    let fields: Vec<_> = head
        .lines()
        .skip(1)
        .map(|line| line.split_once(':').ok_or("Malformed response header"))
        .collect::<Result<_, _>>()?;
    let lengths: Vec<usize> = fields
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map(|(_, value)| {
            value
                .trim()
                .parse()
                .map_err(|_| "Invalid response Content-Length")
        })
        .collect::<Result<_, _>>()?;
    if lengths.len() > 1 {
        return Err("Ambiguous response Content-Length".into());
    }
    let transfer = fields
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding"))
        .map(|(_, value)| value.trim());
    if transfer.is_some_and(|v| !v.eq_ignore_ascii_case("chunked"))
        || (transfer.is_some() && !lengths.is_empty())
    {
        return Err("Unsupported or ambiguous response framing".into());
    }
    if fields.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("content-encoding")
            && !value.trim().eq_ignore_ascii_case("identity")
    }) {
        return Err("Compressed fixture response is unsupported".into());
    }
    if lengths.first().is_some_and(|len| *len > MAX_RESPONSE) {
        return Err("Fixture body exceeds 1 MiB".into());
    }
    if head_only || code == 204 || code == 304 {
        return Ok(Response {
            code,
            body: String::new(),
            head,
        });
    }
    let mut body = bytes[header_end..].to_vec();
    loop {
        if body.len() > MAX_RESPONSE {
            return Err("Fixture body exceeds 1 MiB".into());
        }
        if let Some(len) = lengths.first()
            && body.len() >= *len
        {
            body.truncate(*len);
            break;
        }
        if transfer.is_some()
            && let Some(decoded) = decode_chunks(&body)?
        {
            body = decoded;
            break;
        }
        if Instant::now() >= deadline {
            return Err("Rule fixture deadline exceeded".into());
        }
        let n = reader
            .read(&mut buffer)
            .map_err(|e| format!("Read fixture body: {e}"))?;
        if n == 0 {
            if transfer.is_some() || lengths.first().is_some_and(|len| body.len() < *len) {
                return Err("Incomplete fixture response body".into());
            }
            break;
        }
        body.extend_from_slice(&buffer[..n]);
    }
    Ok(Response {
        code,
        head,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}
fn decode_chunks(bytes: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let mut offset = 0;
    let mut decoded = Vec::new();
    loop {
        let Some(at) = bytes[offset..].windows(2).position(|v| v == b"\r\n") else {
            return Ok(None);
        };
        let size = std::str::from_utf8(&bytes[offset..offset + at])
            .map_err(|_| "Invalid chunk size")?
            .split(';')
            .next()
            .unwrap_or("");
        let size = usize::from_str_radix(size, 16).map_err(|_| "Invalid chunk size")?;
        offset += at + 2;
        if size == 0 {
            if bytes.get(offset..offset + 2) == Some(b"\r\n") {
                return Ok(Some(decoded));
            }
            if bytes[offset..].windows(4).any(|v| v == b"\r\n\r\n") {
                return Ok(Some(decoded));
            }
            return Ok(None);
        }
        if size > MAX_RESPONSE || decoded.len() + size > MAX_RESPONSE {
            return Err("Fixture chunks exceed 1 MiB".into());
        }
        if size > bytes.len().saturating_sub(offset + 2) {
            return Ok(None);
        }
        decoded.extend_from_slice(&bytes[offset..offset + size]);
        offset += size;
        if bytes.get(offset..offset + 2) != Some(b"\r\n") {
            return Err("Malformed chunk terminator".into());
        }
        offset += 2;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixture_target_and_redirects_cannot_leave_literal_loopback_origin() {
        for url in [
            "http://example.com:80",
            "http://127.0.0.1.evil:80",
            "http://127.0.0.1@evil",
            "http://127.0.0.2",
            "http://127.0.0.1:0",
            "file:///tmp/a",
            "http://127.0.0.1/a",
            "http://[::1]evil",
        ] {
            assert!(Target::parse(url).is_err(), "{url}");
        }
        let target = Target::parse("http://127.0.0.1:8080").unwrap();
        assert_eq!(redirect_path(&target, "/next").unwrap(), "/next");
        assert!(redirect_path(&target, "http://127.0.0.1:8081/next").is_err());
        assert!(redirect_path(&target, "http://127.0.0.1:8080.evil/next").is_err());
        assert!(redirect_path(&target, "//evil/next").is_err());
        assert!(Target::parse("https://[::1]:8443/").is_ok());
    }
    #[test]
    fn native_http_parser_decodes_content_length_chunking_and_interim_status() {
        for (raw,body) in [(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntestextra".as_slice(),"test"),(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntest\r\n0\r\n\r\n".as_slice(),"test")] {
            let mut input = raw;
            let response = read_response(&mut input, false, Instant::now() + Duration::from_secs(1)).unwrap();
            assert_eq!(response.code, 200);
            assert_eq!(response.body, body);
        }
        for raw in [
            "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nshort",
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\ndata",
        ] {
            assert!(
                read_response(
                    &mut raw.as_bytes(),
                    false,
                    Instant::now() + Duration::from_secs(1)
                )
                .is_err()
            );
        }
    }
    #[test]
    fn request_bytes_preserve_payload_and_reject_framing_injection() {
        let target = Target::parse("http://127.0.0.1:8080").unwrap();
        let mut request = HttpRequest {
            method: "POST".into(),
            uri: "/fixture?q=1".into(),
            headers: vec![],
            data: "74657374".into(),
            data_type: "hexstring".into(),
            follow_redirect: false,
        };
        let encoded = encode_request(&target, &request).unwrap();
        assert!(encoded.ends_with(b"\r\n\r\ntest"));
        request
            .headers
            .push(("Host".into(), "external.example".into()));
        assert!(encode_request(&target, &request).is_err());
        request.headers = vec![("X-Test".into(), "x\r\nInjected: yes".into())];
        assert!(encode_request(&target, &request).is_err());
    }
}
