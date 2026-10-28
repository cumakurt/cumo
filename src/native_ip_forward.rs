// SPDX-License-Identifier: AGPL-3.0-only
//! IP forwarding assessment from correlated path samples only.
//!
//! A positive forwarding observation requires at least two distinct correlated
//! hop addresses toward the selected peer. Without raw/error-queue samples the
//! check stays honestly unassessed. No packet forgery beyond the shared path
//! probe and no third-party bounce targets.
use crate::{native_wire::Endpoint, protocol_checks::ResultRow};
use std::{collections::BTreeMap, time::Duration};

const ID: &str = "native-ip-forwarding";
const TITLE: &str = "IP forwarding check";
const RECOMMENDATION: &str =
    "Confirm intentional IP forwarding and independently validate routing policy";

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "IP forwarding was not assessed: {reason}. No third-party bounce, spoofed source or lasting route change was attempted"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

/// Classify whether a path report shows intermediate forwarding advertisements.
pub fn classify_forwarding(report: &crate::network_path::Report) -> ResultRow {
    if !crate::network_path::valid(report) {
        return unassessed("the path report failed structural validation");
    }
    if report.status == "unavailable" {
        return unassessed(&format!(
            "path samples unavailable ({})",
            report.reason.chars().take(120).collect::<String>()
        ));
    }
    let mut peers = Vec::new();
    for hop in &report.hops {
        if let Some(address) = &hop.address
            && !peers.contains(address)
        {
            peers.push(address.clone());
        }
    }
    if peers.len() < 2 {
        return unassessed(
            "fewer than two distinct correlated hop addresses were observed; forwarding is unproven",
        );
    }
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        details: BTreeMap::from([(
            "Distinct correlated hop advertisements".into(),
            peers.into_iter().take(16).collect(),
        )]),
        evidence: "Host-scoped UDP TTL path samples through the Linux kernel error queue. Intermediate forwarding is indicated only when at least two distinct correlated hop addresses appear before or at the selected peer. Hop addresses remain unverified advertisements and do not prove router role, policy or a vulnerability. No third-party bounce or spoofed source.".into(),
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
    if endpoint.tls || !endpoint.is_unicast() {
        return vec![unassessed("endpoint is TLS or not unicast")];
    }
    let port = match endpoint.address.port() {
        0 => 33435,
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
    vec![classify_forwarding(&report)]
}

#[cfg(test)]
#[path = "native_ip_forward_tests.rs"]
mod tests;
