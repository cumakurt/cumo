// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit virtual-host comparisons on one pinned peer; no DNS or guess list.
use crate::{
    native_http::{self, SelectedResource},
    native_wire::{Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};
pub fn validate(hosts: &[String]) -> Result<(), String> {
    if hosts.len() > 8 {
        return Err("Select at most eight explicit HTTP virtual hostnames".into());
    }
    let mut seen = BTreeSet::new();
    for host in hosts {
        let normalized = crate::targets::valid_host(host)?;
        if normalized.parse::<std::net::IpAddr>().is_ok() || !seen.insert(normalized) {
            return Err(
                "HTTP virtual hostnames must be unique DNS names without ports, schemes or paths"
                    .into(),
            );
        }
    }
    Ok(())
}
fn mime(response: &SelectedResource) -> String {
    response
        .mime
        .as_deref()
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}
fn summary(response: &SelectedResource) -> String {
    let class = match mime(response).as_str() {
        "text/html" => "HTML",
        "text/plain" => "plain text",
        "application/json" => "JSON",
        _ => "other/absent",
    };
    format!(
        "HTTP {}; {} complete bytes; media class {class}",
        response.status,
        response.body.len()
    )
}
fn comparison(base: &SelectedResource, other: &SelectedResource) -> &'static str {
    if base.status != other.status {
        "different status advertisement"
    } else if mime(base) != mime(other) {
        "different media-type advertisement"
    } else if crate::digest::sha256(&base.body) != crate::digest::sha256(&other.body) {
        "different complete body bytes; content discarded"
    } else {
        "same selected status, media type and body bytes; wildcard/shared routing remains possible"
    }
}
pub fn run(
    endpoint: Endpoint<'_>,
    hosts: &[String],
    exclusions: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if hosts.is_empty() {
        return vec![];
    }
    let mut row=ResultRow{id:"native-http-explicit-vhosts".into(),title:"Explicit HTTP virtual-host response comparisons".into(),status:"not_assessed".into(),severity:"info".into(),details:BTreeMap::new(),evidence:"One baseline root GET and at most eight operator-supplied virtual-host root GETs on the same pinned IP, port and interface within one shared deadline. Each hostname is used as HTTP Host and, for existing HTTPS, TLS SNI; the scheme is preserved. Only complete bounded responses are compared by status, media type and ephemeral SHA-256 body equality. Body bytes, hashes, response hostnames/links, headers and cookies are discarded. Different responses can reflect dynamic pages, intended routing, gateways or errors; equal responses can reflect wildcard/shared hosting. Neither outcome proves hostname existence, ownership, separate applications, trusted TLS identity or a vulnerability. No DNS, hostname guess list, random control domain, redirect follow-up, cookie, credential, crawl, write or returned-target connection is used".into(),recommendation:"Compare selected names with authorized virtual-host configuration and independently verify response differences before attributing them to distinct applications".into()};
    if validate(hosts).is_err() {
        return vec![crate::native_wire::failed(
            &row.id,
            &row.title,
            Error::InvalidResponse,
        )];
    }
    let scope = match crate::targets::NetworkScope::from_exclusions(exclusions) {
        Ok(scope) => scope,
        Err(_) => {
            return vec![crate::native_wire::failed(
                &row.id,
                &row.title,
                Error::InvalidResponse,
            )];
        }
    };
    let selected: Vec<_> = hosts.iter().filter(|name| !scope.contains(name)).collect();
    if scope.contains(&endpoint.address.ip().to_string())
        || scope.contains(endpoint.host)
        || selected.is_empty()
    {
        row.details.insert(
            "Scope assessment".into(),
            vec![
                "Selected endpoint or all explicit virtual names excluded; no HTTP request sent"
                    .into(),
            ],
        );
        return vec![row];
    }
    row.details.insert(
        "Excluded virtual names".into(),
        vec![(hosts.len() - selected.len()).to_string()],
    );
    let deadline =
        crate::native_wire::deadline(timeout).min(Instant::now() + Duration::from_secs(3));
    let baseline = match native_http::selected_resource(endpoint, "/", true, deadline, active) {
        Ok(response) => response,
        Err(error) => {
            row.details.insert(
                "Baseline assessment".into(),
                vec![format!("{}; hostname requests suppressed", error.reason())],
            );
            return vec![row];
        }
    };
    row.details
        .insert("Selected-host baseline".into(), vec![summary(&baseline)]);
    for host in selected {
        let name = host.to_ascii_lowercase();
        let result = native_http::selected_resource(
            Endpoint {
                host: &name,
                ..endpoint
            },
            "/",
            true,
            deadline,
            active,
        );
        let value = match result {
            Ok(response) => {
                row.status = "observed".into();
                format!(
                    "{name}: {}; {}",
                    summary(&response),
                    comparison(&baseline, &response)
                )
            }
            Err(error) => format!("{name}: not assessed: {}", error.reason()),
        };
        row.details
            .entry("Explicit hostname comparisons".into())
            .or_default()
            .push(value);
    }
    vec![row]
}
#[cfg(test)]
#[path = "native_http_vhosts_tests.rs"]
mod tests;
