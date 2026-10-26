// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded TRACE Max-Forwards hop advertisement; no proxy enumeration or mutation.
use crate::{native_wire::Endpoint, protocol_checks::ResultRow};
use std::{
    collections::BTreeMap,
    io::Read,
    time::{Duration, Instant},
};

const BODY_LIMIT: usize = 65536;
const HEAD_LIMIT: usize = 16384;
const MARKER_HEADER: &str = "X-Cumo-Trace-Probe";
const MARKER_PREFIX: &str = "cumo-trace-";
const REQUEST_LINE: &[u8] = b"TRACE / HTTP/1.1";
const FIRST_BUDGET: u8 = 0;
const LAST_BUDGET: u8 = 4;
const EVIDENCE: &str = "At most five bounded TRACE requests to the fixed root path on the selected pinned web endpoint, one per Max-Forwards budget from 0 through 4, each with its own fresh inert marker header and a closed connection afterwards. An echoed request line plus the exact matching marker counts as a TRACE-answering entity at that budget; the smallest echoing budget is the advertised forwarding distance. Response content, headers, cookies and authorization data are discarded. Hop budgets above four, proxy enumeration, path or header mutation, request bodies, credentials, redirects and repeat requests per budget are not used. Intermediaries may answer, rewrite, cache or block TRACE inconsistently; these are response-policy advertisements only, not proof of proxy presence, product identity, topology, trust boundary or a vulnerability";
const POLICY_EVIDENCE: &str = "At most five bounded TRACE requests to the fixed root path on the selected pinned web endpoint, one per Max-Forwards budget from 0 through 4. Every complete response explicitly rejected TRACE (HTTP 405 or 501), which is a method-policy advertisement for this endpoint only; other paths, intermediaries, edge servers and TLS terminators remain unassessed. No hop budget above four, proxy enumeration, path or header mutation, request body, credential or redirect follow-up was used, and response content, headers, cookies and authorization data were discarded";
const RECOMMENDATION: &str =
    "Disable TRACE at the intended edge and origin policy boundaries, then verify both";

/// One TRACE exchange classified without retaining any response content.
struct Probe {
    budget: u8,
    status: u16,
    echo: bool,
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn marker() -> Option<String> {
    let mut nonce = [0; 8];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut nonce))
        .ok()?;
    let hex: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
    Some(format!("{MARKER_PREFIX}{hex}"))
}

fn chunked_body(mut input: &[u8]) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line = input.windows(2).position(|window| window == b"\r\n")?;
        if line > 1024 {
            return None;
        }
        let size = std::str::from_utf8(&input[..line])
            .ok()?
            .split(';')
            .next()?;
        if size.is_empty() || size.len() > 16 || !size.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return None;
        }
        let size = usize::from_str_radix(size, 16).ok()?;
        input = input.get(line + 2..)?;
        if size == 0 {
            loop {
                let end = input.windows(2).position(|window| window == b"\r\n")?;
                if end == 0 {
                    return Some(body);
                }
                if end > 8192 {
                    return None;
                }
                input = &input[end + 2..];
            }
        }
        if size > BODY_LIMIT.saturating_sub(body.len())
            || input.len() < size + 2
            || &input[size..size + 2] != b"\r\n"
        {
            return None;
        }
        body.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
}

/// Parse a bounded HTTP/1.x response. `eof` marks that the peer closed without
/// an explicit framing declaration, which is the only safe moment to accept the
/// remaining bytes as a complete body.
fn response_body(bytes: &[u8], eof: bool) -> Option<(u16, Vec<u8>)> {
    let end = bytes.windows(4).position(|window| window == b"\r\n\r\n")?;
    if end > HEAD_LIMIT {
        return None;
    }
    let head = std::str::from_utf8(&bytes[..end]).ok()?;
    let mut lines = head.split("\r\n");
    let mut status = lines.next()?.split_whitespace();
    if !matches!(status.next()?, "HTTP/1.1" | "HTTP/1.0") {
        return None;
    }
    let code = status.next()?.parse::<u16>().ok()?;
    if !(200..=599).contains(&code) {
        return None;
    }
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for (index, line) in lines.enumerate() {
        if index >= 128 {
            return None;
        }
        let (name, value) = line.split_once(':')?;
        if name.is_empty()
            || name.len() > 100
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return None;
        }
        let value = value.trim();
        if value.len() > 8192 {
            return None;
        }
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some()
                || value.is_empty()
                || !value.bytes().all(|byte| byte.is_ascii_digit())
            {
                return None;
            }
            content_length = Some(value.parse().ok()?);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !value.eq_ignore_ascii_case("chunked") {
                return None;
            }
            chunked = true;
        }
    }
    let body = &bytes[end + 4..];
    if chunked {
        if content_length.is_some() {
            return None;
        }
        return chunked_body(body).map(|body| (code, body));
    }
    if let Some(length) = content_length {
        if length > BODY_LIMIT || body.len() < length {
            return None;
        }
        return Some((code, body[..length].to_vec()));
    }
    if !eof || body.len() > BODY_LIMIT {
        return None;
    }
    Some((code, body.to_vec()))
}

/// Send one TRACE with the given Max-Forwards budget. A fresh connection is used
/// per budget because the request asks the peer to close it.
fn probe(
    endpoint: Endpoint<'_>,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
    budget: u8,
) -> Option<Probe> {
    if !active() {
        return None;
    }
    let marker = marker()?;
    let mut session = crate::native_wire::Session::connect(endpoint, deadline, active).ok()?;
    let host = crate::targets::authority(endpoint.host);
    let wire = format!(
        "TRACE / HTTP/1.1\r\nHost: {host}:{}\r\nConnection: close\r\nMax-Forwards: {budget}\r\n{MARKER_HEADER}: {marker}\r\n\r\n",
        endpoint.address.port()
    );
    session.send(wire.as_bytes()).ok()?;
    let mut bytes = Vec::new();
    let mut eof = false;
    while bytes.len() < BODY_LIMIT {
        if response_body(&bytes, false).is_some() {
            break;
        }
        let limit = (BODY_LIMIT - bytes.len()).min(8192);
        match session.chunk(limit) {
            Ok(block) => bytes.extend_from_slice(&block),
            Err(crate::native_wire::Error::InvalidResponse) => {
                eof = true;
                break;
            }
            Err(_) => break,
        }
    }
    let (status, body) = response_body(&bytes, eof)?;
    let echo = status == 200 && contains(&body, marker.as_bytes()) && contains(&body, REQUEST_LINE);
    Some(Probe {
        budget,
        status,
        echo,
    })
}

fn outcome(probe: &Probe) -> String {
    format!(
        "Max-Forwards {}: HTTP {}; {}",
        probe.budget,
        probe.status,
        if probe.echo {
            "exact request-line and marker echo"
        } else if matches!(probe.status, 405 | 501) {
            "TRACE explicitly not allowed"
        } else {
            "no exact reflection observed"
        }
    )
}

fn row(
    status: &str,
    title: &str,
    evidence: &str,
    details: BTreeMap<String, Vec<String>>,
) -> ResultRow {
    ResultRow {
        id: "native-http-trace-hop".into(),
        title: title.into(),
        status: status.into(),
        severity: if status == "observed" {
            "low".into()
        } else {
            "info".into()
        },
        details,
        evidence: evidence.into(),
        recommendation: RECOMMENDATION.into(),
    }
}

pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return vec![];
    }
    if !endpoint.is_unicast()
        || endpoint.host.is_empty()
        || endpoint
            .host
            .contains(['\0', '\r', '\n', ' ', '\t', '/', '?', '#'])
    {
        return vec![];
    }
    let deadline =
        (Instant::now() + Duration::from_secs(4)).min(crate::native_wire::deadline(timeout));
    let mut probes = Vec::new();
    for budget in FIRST_BUDGET..=LAST_BUDGET {
        // A budget that cannot complete ends the walk: later budgets would only
        // repeat the same failure and add requests without new evidence.
        match probe(endpoint, deadline, active, budget) {
            Some(probe) => probes.push(probe),
            None => break,
        }
        if !active() {
            break;
        }
    }
    if probes.is_empty() {
        return vec![];
    }
    let mut details = BTreeMap::new();
    details.insert(
        "Response by Max-Forwards budget".into(),
        probes.iter().map(outcome).collect(),
    );
    if let Some(distance) = probes.iter().find(|probe| probe.echo) {
        details.insert(
            "TRACE-answering hop distance".into(),
            vec![format!(
                "Smallest echoing Max-Forwards budget: {} (0 means the immediate receiving entity answered; higher values only bound the forwarding distance)",
                distance.budget
            )],
        );
        return vec![row(
            "observed",
            "TRACE Max-Forwards hop advertisement",
            EVIDENCE,
            details,
        )];
    }
    if probes.iter().all(|probe| matches!(probe.status, 405 | 501)) {
        details.insert(
            "Method policy".into(),
            vec!["Every assessed budget explicitly rejected TRACE".into()],
        );
        return vec![row(
            "not_assessed",
            "TRACE Max-Forwards hop advertisement",
            POLICY_EVIDENCE,
            details,
        )];
    }
    vec![]
}

#[cfg(test)]
#[path = "native_http_trace_tests.rs"]
mod tests;
