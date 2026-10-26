// SPDX-License-Identifier: AGPL-3.0-only
//! Fixed ASP.NET trace-endpoint metadata; no page traversal or authenticated content.
use crate::{native_wire::Endpoint, protocol_checks::ResultRow};
use std::time::{Duration, Instant};

const PATH: &str = "/trace.axd";
const BODY_LIMIT: usize = 65536;
const MARKERS: [&str; 2] = ["application trace", "request details"];
const EVIDENCE: &str = "One bounded GET to /trace.axd on the selected pinned web endpoint only: fixed path, with no case variant, traversal, query, POST, authentication, credentials, redirect follow-up, crawler or returned-target request. A complete HTTP 200 text/html response containing both case-insensitive markers is required; body, headers, cookies and session values are discarded. This is a configuration-exposure observation only: intended public documentation, custom error pages or an unrelated page can coincidentally contain the strings, so it does not prove enabled ASP.NET tracing, an installed framework version, sensitive content, authorization bypass or a CVE";
const RECOMMENDATION: &str = "Review whether the ASP.NET trace endpoint is intended to be public and restrict it where it is not";

fn media_type(mime: Option<&str>) -> Option<&str> {
    Some(mime?.split(';').next()?.trim())
}

fn contains_marker(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
}

pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return vec![];
    }
    let deadline =
        (Instant::now() + Duration::from_secs(2)).min(crate::native_wire::deadline(timeout));
    let Ok(response) =
        crate::native_http::selected_resource(endpoint, PATH, true, deadline, active)
    else {
        return vec![];
    };
    if response.status != 200 || response.body.len() > BODY_LIMIT {
        return vec![];
    }
    if !media_type(response.mime.as_deref())
        .is_some_and(|value| value.eq_ignore_ascii_case("text/html"))
    {
        return vec![];
    }
    if !MARKERS
        .iter()
        .all(|marker| contains_marker(&response.body, marker.as_bytes()))
    {
        return vec![];
    }
    let mut details = std::collections::BTreeMap::new();
    details.insert(
        "Endpoint response".into(),
        vec!["GET /trace.axd returned HTTP 200 text/html with trace page markers".into()],
    );
    details.insert(
        "Observed markers".into(),
        vec!["application trace; request details".into()],
    );
    details.insert(
        "Body handling".into(),
        vec![format!(
            "{} bytes inspected, content discarded",
            response.body.len()
        )],
    );
    vec![ResultRow {
        id: "native-http-aspnet-trace".into(),
        title: "ASP.NET trace page exposure".into(),
        status: "observed".into(),
        severity: "low".into(),
        evidence: EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        details,
    }]
}

#[cfg(test)]
#[path = "native_aspnet_trace_tests.rs"]
mod tests;
