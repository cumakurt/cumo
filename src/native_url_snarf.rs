// SPDX-License-Identifier: AGPL-3.0-only
//! Sniffer-capture HTTP request-line URL classification from fixture byte dumps.
//!
//! Live passive capture requires raw L2 privileges. Without that path discovery
//! stays honestly `not_assessed`. Fixtures classify HTTP request-line targets
//! (absolute URI, path, or CONNECT authority forms). Returned URLs/addresses are
//! NEVER enqueued as scan targets.
#![allow(dead_code)] // Fixture-backed offline parsers; live capture path pending.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};

const ID: &str = "native-url-snarf";
const TITLE: &str = "Sniffer HTTP request-line URLs";
const PENDING_REASON: &str = "Passive sniffer capture requires raw L2 receive privileges that are not available on the UDP collect_ipv4 path; returned URLs/addresses are NEVER enqueued as scan targets / no task enqueue";
const MAX_DUMP: usize = 8192;
const MAX_URLS: usize = 64;

const METHODS: &[&str] = &[
    "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UrlSnarfCapture {
    pub urls: Vec<String>,
}

fn push_unique(urls: &mut Vec<String>, url: String) {
    if urls.len() >= MAX_URLS {
        return;
    }
    if !urls.contains(&url) {
        urls.push(url);
    }
}

fn classify_request_line(line: &str) -> Option<String> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    let mut parts = line.split_whitespace();
    let method = parts.next()?;
    if !METHODS.contains(&method) {
        return None;
    }
    let target = parts.next()?;
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    if target.is_empty() || target.len() > 2048 {
        return None;
    }
    Some(target.to_string())
}

/// Classify HTTP request-line URL targets from a fixture capture byte dump.
pub(crate) fn parse_capture_dump(dump: &[u8]) -> Result<UrlSnarfCapture, &'static str> {
    if dump.is_empty() || dump.len() > MAX_DUMP {
        return Err("url-snarf capture dump length is outside the supported bound");
    }
    let text =
        std::str::from_utf8(dump).map_err(|_| "url-snarf capture dump must be valid UTF-8")?;
    let mut urls = Vec::new();
    for line in text.lines() {
        if let Some(url) = classify_request_line(line) {
            push_unique(&mut urls, url);
        }
    }
    if urls.is_empty() {
        for token in text.split(['\0', '\r']) {
            if let Some(url) = classify_request_line(token) {
                push_unique(&mut urls, url);
            }
        }
    }
    if urls.is_empty() {
        return Err("no HTTP request-line URL targets were found in the capture dump");
    }
    Ok(UrlSnarfCapture { urls })
}

pub(crate) fn rows_from_capture(capture: &UrlSnarfCapture) -> Vec<ResultRow> {
    if capture.urls.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No sniffer HTTP URL targets were supplied; returned URLs/addresses are never enqueued as scan targets and no task enqueue was attempted",
        )];
    }
    let summaries: Vec<String> = capture.urls.iter().take(MAX_REPLIES).cloned().collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} HTTP request-line URL target(s) from fixture dump; returned URLs/addresses are NEVER enqueued as scan targets and no task enqueue was attempted; no live capture or third-party query was attempted",
            summaries.len()
        ),
        vec![("sniffer_http_request_urls".into(), summaries)],
    )]
}

pub fn discover(_scope: &mut Scope<'_>) -> Vec<ResultRow> {
    vec![native_broadcast_scope::unassessed(
        ID,
        TITLE,
        PENDING_REASON,
    )]
}

#[cfg(test)]
#[path = "native_url_snarf_tests.rs"]
mod tests;
