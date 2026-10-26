// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit selected HTTP GET response metadata only; no body retention or writes.
use crate::{
    native_wire::{Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::time::{Duration, Instant};

const BUDGET: Duration = Duration::from_secs(4);

fn media_type(value: Option<&str>) -> String {
    value
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        .filter(|value| {
            value.len() <= 128
                && value.split_once('/').is_some_and(|(kind, subtype)| {
                    [kind, subtype].iter().all(|part| {
                        !part.is_empty()
                            && part.bytes().all(|byte| {
                                byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
                            })
                    })
                })
        })
        .map(|value| value.to_ascii_lowercase())
        .unwrap_or_else(|| "unreported".into())
}

pub fn run(
    endpoint: Endpoint<'_>,
    paths: &[String],
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if paths.is_empty() {
        return vec![];
    }
    let mut row = ResultRow {
        id: "native-http-fetch".into(),
        title: "Explicit selected HTTP GET response metadata".into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: "No complete supported response metadata was received for the explicitly selected HTTP paths. A response status alone does not prove file presence, intended access or a vulnerability".into(),
        recommendation: "Review whether the selected resource retrieval and its response metadata match the intended access policy".into(),
        ..Default::default()
    };
    if !endpoint.is_unicast() {
        return vec![crate::native_wire::failed(
            &row.id,
            &row.title,
            Error::InvalidResponse,
        )];
    }
    if crate::native_http_resources::validate_paths(paths).is_err() {
        return vec![crate::native_wire::failed(
            &row.id,
            &row.title,
            Error::InvalidResponse,
        )];
    }
    if !active() {
        return vec![crate::native_wire::failed(
            &row.id,
            &row.title,
            Error::Cancelled,
        )];
    }
    let deadline = crate::native_wire::deadline(timeout).min(Instant::now() + BUDGET);
    for path in paths {
        let outcome = match crate::native_http::selected_resource(
            endpoint,
            path,
            true,
            deadline,
            &mut *active,
        ) {
            Ok(response) => {
                row.status = "observed".into();
                format!(
                    "{path}: GET HTTP {}; content-type {}; {} response bytes discarded",
                    response.status,
                    media_type(response.mime.as_deref()),
                    response.body.len()
                )
            }
            Err(error) => format!(
                "{path}: not assessed: {}; no response metadata retained",
                error.reason()
            ),
        };
        row.details
            .entry("Selected GET outcomes".into())
            .or_default()
            .push(outcome);
    }
    row.evidence="At most eight explicitly supplied relative HTTP paths receive one bounded GET on the pinned endpoint over the existing transport profile. Only response status, normalized content type and complete body byte count are retained; response bodies, headers, cookies, credentials and returned locations are discarded. A status or content type is an advertisement only: caching, gateways, intended downloads, custom error pages and authorization policy can behave identically. The reference spidering, pattern-matching, redirect and local destination-write modes are not performed".into();
    vec![row]
}
#[cfg(test)]
#[path = "native_http_fetch_tests.rs"]
mod tests;
