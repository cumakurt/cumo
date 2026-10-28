// SPDX-License-Identifier: AGPL-3.0-only
//! Host-scoped path filter observation via kernel error-queue TTL probes.
//!
//! Uses the existing Linux UDP error-queue path facility. Distinguishes silence,
//! ICMP filtering codes and destination reachability. No raw sockets beyond the
//! kernel error queue, no third-party bounce targets and no exploit payloads.
use crate::{native_wire::Endpoint, protocol_checks::ResultRow};
use std::{collections::BTreeMap, time::Duration};

const ID: &str = "native-firewalk";
const TITLE: &str = "Firewalk path probe";
const RECOMMENDATION: &str = "Review path filtering independently; hop advertisements are not proof of a complete ACL inventory";

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "Firewalk-style path observation was not assessed: {reason}. No raw exploit payload, third-party bounce or lasting state change was attempted"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

/// Classify a path report into observed hop filter advertisements.
pub fn classify_path(report: &crate::network_path::Report) -> ResultRow {
    if !crate::network_path::valid(report) {
        return unassessed("the path report failed structural validation");
    }
    if report.status == "unavailable" {
        return unassessed(&format!(
            "path probing unavailable ({})",
            report.reason.chars().take(120).collect::<String>()
        ));
    }
    if report.status == "cancelled" {
        return unassessed("path probing was cancelled before a correlated hop sample");
    }
    let mut hops = Vec::new();
    for hop in report.hops.iter().take(32) {
        let address = hop.address.as_deref().unwrap_or("unresponsive");
        hops.push(format!(
            "ttl={}; peer={}; reason={}",
            hop.ttl, address, hop.reason
        ));
    }
    if hops.is_empty() {
        return unassessed("no correlated hop samples were collected");
    }
    let filtered = report
        .hops
        .iter()
        .filter(|h| {
            h.reason.contains("icmp_type_") && !h.reason.contains("destination_port_unreachable")
        })
        .count();
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        details: BTreeMap::from([
            ("Path status".into(), vec![report.status.clone()]),
            ("Correlated hops".into(), hops),
            (
                "Non-terminal ICMP samples".into(),
                vec![filtered.to_string()],
            ),
        ]),
        evidence: "Host-scoped UDP TTL probes through the Linux kernel error queue on the selected unicast peer. Only correlated nonce-bearing hop samples are retained. Silence, filtering ICMP codes and destination port-unreachable are distinguished. Hop addresses are unverified path advertisements, not ACL completeness, IP-forwarding or firewall-bypass proof. No third-party target, raw exploit or lasting mapping.".into(),
        recommendation: RECOMMENDATION.into(),
    }
}

pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return Vec::new();
    }
    if endpoint.tls {
        return vec![unassessed("TLS endpoints are outside this path probe")];
    }
    if !endpoint.is_unicast() {
        return vec![unassessed("the selected endpoint is not a unicast address")];
    }
    // Host-scoped (port 0) uses a fixed diagnostic UDP port for path samples.
    let port = match endpoint.address.port() {
        0 => 33434,
        port => port,
    };
    let report = crate::network_path::trace(
        endpoint.address.ip(),
        port,
        8,
        timeout.min(Duration::from_millis(400)),
        endpoint.interface,
        &mut *active,
    );
    vec![classify_path(&report)]
}

#[cfg(test)]
#[path = "native_firewalk_tests.rs"]
mod tests;
