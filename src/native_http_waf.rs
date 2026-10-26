// SPDX-License-Identifier: AGPL-3.0-only
//! Inert marker comparison for a response-filtering intermediary; no attack payload.
use crate::{
    native_http::HeaderMetadata,
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::time::{Duration, Instant};

const BASELINE_PATH: &str = "/?cumo_probe=baseline";
// The value decodes to the literal text `<cumo-inert-marker>` but carries no
// script, event handler, SQL, shell, traversal or protocol-breaking character.
const MARKER_PATH: &str = "/?cumo_probe=%3Ccumo-inert-marker%3E";
const BODY_LIMIT: usize = 65536;
const VENDOR_MARKERS: [&[u8]; 11] = [
    b"request rejected",
    b"access denied",
    b"web application firewall",
    b"not acceptable",
    b"security policy",
    b"incapsula",
    b"cloudflare",
    b"akamai",
    b"sucuri",
    b"mod_security",
    b"barracuda",
];
const EVIDENCE: &str = "Two bounded GETs on the same selected pinned web endpoint within one shared deadline: an inert baseline query and an inert angle-bracket marker query. Only ?cumo_probe values are used; there is no script, SQL, shell, traversal, encoding trick, header injection, POST, credential or redirect follow-up, and no third request or retry. Complete bounded responses are compared by status, media type, Location value difference and body length; a case-insensitive vendor/interstitial phrase may be noted, while bodies, headers and cookies are discarded. A differing response is an intermediary/response-filtering observation only; application logic, caching, CDNs, localization, intended routing and rate limiting can behave identically, so it does not prove a WAF product, its version, rule coverage, bypassability or a vulnerability";
const RECOMMENDATION: &str = "Confirm whether the observed filtering is intended, and validate rule coverage with an authorized test rather than this inert probe";

struct ObservedResponse {
    status: u16,
    media: String,
    location: Option<String>,
    body: Vec<u8>,
}

fn media_type(metadata: &HeaderMetadata) -> String {
    if metadata.ambiguous.contains("content-type") {
        return "absent".into();
    }
    let Some(value) = metadata.headers.get("content-type") else {
        return "absent".into();
    };
    let bounded: String = value
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .chars()
        .filter(|character| character.is_ascii_graphic() || *character == ' ')
        .take(80)
        .collect();
    if bounded.is_empty() {
        "absent".into()
    } else {
        bounded.to_ascii_lowercase()
    }
}

fn read_body(session: &mut Session<'_>, metadata: &HeaderMetadata) -> Result<Vec<u8>, Error> {
    if matches!(metadata.status, 204 | 304) {
        return Ok(Vec::new());
    }
    if metadata.ambiguous.contains("content-length")
        || metadata.ambiguous.contains("transfer-encoding")
    {
        return Err(Error::InvalidResponse);
    }
    if let Some(encoding) = metadata.headers.get("transfer-encoding") {
        if !encoding.eq_ignore_ascii_case("chunked") {
            return Err(Error::InvalidResponse);
        }
        return session.until_eof(BODY_LIMIT);
    }
    if let Some(length) = metadata.headers.get("content-length") {
        if length.is_empty() || !length.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(Error::InvalidResponse);
        }
        let length = length
            .parse::<usize>()
            .map_err(|_| Error::InvalidResponse)?;
        if length > BODY_LIMIT {
            return Err(Error::ByteLimit);
        }
        return if length == 0 {
            Ok(Vec::new())
        } else {
            session.exact(length)
        };
    }
    match session.until_eof(BODY_LIMIT) {
        Ok(body) => Ok(body),
        // An unframed empty body is still a complete response observation.
        Err(Error::InvalidResponse) => Ok(Vec::new()),
        Err(error) => Err(error),
    }
}

fn probe(
    endpoint: Endpoint<'_>,
    path: &str,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<ObservedResponse, Error> {
    if !path.starts_with('/') || path.contains(['\r', '\n', ' ']) {
        return Err(Error::InvalidResponse);
    }
    let host = crate::targets::authority(endpoint.host);
    if host.contains(['\r', '\n', ' ']) {
        return Err(Error::InvalidResponse);
    }
    let mut session = Session::connect(endpoint, deadline, active)?;
    let wire = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}:{}\r\nUser-Agent: Cumo/0.1\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        endpoint.address.port()
    );
    session.send(wire.as_bytes())?;
    let head = crate::native_http::read_stream_head(&mut session)?;
    let metadata = crate::native_http::response_head(&head).ok_or(Error::InvalidResponse)?;
    let body = read_body(&mut session, &metadata)?;
    Ok(ObservedResponse {
        status: metadata.status,
        media: media_type(&metadata),
        location: (!metadata.ambiguous.contains("location"))
            .then(|| metadata.headers.get("location").cloned())
            .flatten(),
        body,
    })
}

fn contains_marker(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
}

fn contains_vendor_marker(body: &[u8]) -> bool {
    VENDOR_MARKERS
        .iter()
        .any(|marker| contains_marker(body, marker))
}

fn comparison(baseline: &ObservedResponse, marker: &ObservedResponse) -> Option<&'static str> {
    let baseline_success = baseline.status == 200 || (300..=399).contains(&baseline.status);
    if matches!(marker.status, 403 | 406 | 501) && baseline_success {
        return Some(
            "marker returned a filtering or interstitial status while the baseline was successful",
        );
    }
    if (300..=399).contains(&marker.status)
        && marker.location.is_some()
        && marker.location != baseline.location
    {
        return Some("marker redirect Location differs from the baseline redirect target");
    }
    if (200..=299).contains(&baseline.status)
        && (200..=299).contains(&marker.status)
        && baseline.body.len() != marker.body.len()
        && contains_vendor_marker(&marker.body)
    {
        return Some(
            "successful responses differ in body length and the marker body contains a vendor/interstitial phrase",
        );
    }
    None
}

fn outcome(response: &ObservedResponse) -> String {
    format!("HTTP {}; media type {}", response.status, response.media)
}

pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() || !endpoint.is_unicast() {
        return vec![];
    }
    let deadline =
        (Instant::now() + Duration::from_secs(3)).min(crate::native_wire::deadline(timeout));
    let Ok(baseline) = probe(endpoint, BASELINE_PATH, deadline, active) else {
        return vec![];
    };
    let Ok(marker) = probe(endpoint, MARKER_PATH, deadline, active) else {
        return vec![];
    };
    let Some(observed) = comparison(&baseline, &marker) else {
        return vec![];
    };
    let details = std::collections::BTreeMap::from([
        ("Baseline outcome".into(), vec![outcome(&baseline)]),
        ("Marker outcome".into(), vec![outcome(&marker)]),
        (
            "Comparison".into(),
            vec![format!("{observed}; bodies/headers/cookies discarded")],
        ),
        (
            "Probe handling".into(),
            vec!["2 requests; no payload beyond the inert marker".into()],
        ),
    ]);
    vec![ResultRow {
        id: "native-http-waf-response-filter".into(),
        title: "Intermediary response-filtering observation".into(),
        status: "observed".into(),
        severity: "info".into(),
        evidence: EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        details,
    }]
}

#[cfg(test)]
#[path = "native_http_waf_tests.rs"]
mod tests;
