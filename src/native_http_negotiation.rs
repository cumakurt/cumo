// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded extensionless-resource negotiation advertisements; never fetch returned variants.
use crate::{protocol_checks::ResultRow, targets::Target};
use std::collections::{BTreeMap, BTreeSet};
pub fn selected(path: &str) -> bool {
    matches!(path, "/index" | "/home" | "/robots" | "/blog")
}
pub fn fallback(path: &str, status: u16) -> Option<&'static str> {
    if status != 404 {
        return None;
    }
    match path {
        "/index" => Some("/home"),
        "/home" => Some("/robots"),
        "/robots" => Some("/blog"),
        _ => None,
    }
}
fn tokens(value: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for token in value.split(',').map(str::trim) {
        if token.is_empty()
            || token.len() > 80
            || !token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
        {
            return None;
        }
        let token = token.to_ascii_lowercase();
        if seen.insert(token.clone()) {
            out.push(token);
        }
        if out.len() > 32 {
            return None;
        }
    }
    Some(out)
}
fn variant(value: &str, path: &str, host: &str, port: u16, scheme: &str) -> Option<String> {
    if value.len() > 2048
        || value.bytes().any(|byte| !byte.is_ascii_graphic())
        || value.contains(['\\', '#', '%'])
    {
        return None;
    }
    let normalized = if value.contains("://") {
        let target = Target::parse(value).ok()?;
        let default = if scheme == "https" { 443 } else { 80 };
        if !target.host.eq_ignore_ascii_case(host)
            || target.port.unwrap_or(default) != port
            || target.scheme.as_deref() != Some(scheme)
        {
            return None;
        }
        target.path
    } else if value.starts_with('/') {
        value.into()
    } else {
        format!("/{value}")
    };
    let pathname = normalized.split('?').next()?;
    let extension = pathname.strip_prefix(path)?.strip_prefix('.')?;
    if extension.is_empty()
        || extension.len() > 100
        || extension.contains("..")
        || !extension
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return None;
    }
    Some(extension.into())
}
pub fn unavailable(path: &str) -> Option<ResultRow> {
    selected(path).then(||ResultRow{id:"native-http-content-negotiation".into(),title:"HTTP resource negotiation advertisements".into(),status:"not_assessed".into(),severity:"info".into(),details:BTreeMap::from([("Selected extensionless resource".into(),vec![path.into()])]),evidence:"No complete supported negotiation signal was obtained on the selected extensionless resource. Missing/denied resources, ambiguous headers, generic responses and exhausted budgets do not prove negotiation is disabled".into(),recommendation:"Review intended content negotiation and independently verify exposed variants and resource policy".into()})
}
pub fn assess(
    path: &str,
    status: u16,
    headers: &BTreeMap<String, String>,
    ambiguous: &BTreeSet<String>,
    host: &str,
    port: u16,
    scheme: &str,
) -> Option<ResultRow> {
    let mut row = unavailable(path)?;
    if !matches!(status, 200 | 300) {
        return Some(row);
    }
    let mut signals = Vec::new();
    if !ambiguous.contains("vary")
        && let Some(value) = headers.get("vary").and_then(|value| tokens(value))
        && value.iter().any(|token| token == "negotiate")
    {
        signals.push("Vary includes the negotiate field-name".into());
    }
    if !ambiguous.contains("tcn")
        && let Some(value) = headers.get("tcn")
    {
        let value = value.trim().to_ascii_lowercase();
        if matches!(value.as_str(), "choice" | "list" | "adhoc") {
            signals.push(format!("TCN advertisement: {value}"));
        }
    }
    if !ambiguous.contains("content-location")
        && let Some(extension) = headers
            .get("content-location")
            .and_then(|value| variant(value, path, host, port, scheme))
    {
        signals.push(format!(
            "Content-Location advertises a same-origin variant extension: {extension}"
        ));
    }
    if !signals.is_empty() {
        row.status = "observed".into();
        row.details.insert("Negotiation signals".into(), signals);
        row.evidence="Bounded GET of a selected extensionless resource with a complete 200/300 HTTP response and at least one supported unambiguous Vary/TCN/Content-Location negotiation signal. Only validated field-name tokens, selected TCN labels and a same-origin variant extension are retained; returned URLs, paths, queries and Alternates content are discarded. Signals remain advertisements, not proof of a specific server/module, accessible variants, effective authorization or CVE exposure. No returned variant, link, redirect, resource-name brute force, credential or configuration operation was requested".into();
    }
    Some(row)
}
#[cfg(test)]
#[path = "native_http_negotiation_tests.rs"]
mod tests;
