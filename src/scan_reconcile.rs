// SPDX-License-Identifier: AGPL-3.0-only
//! Append/rerun evidence reconciliation kept separate from scan orchestration.
use crate::{model::*, store::now};

pub(crate) fn push_finding_history(
    finding: &mut Finding,
    stamp: u64,
    status: &str,
    evidence: impl Into<String>,
) {
    finding.history.push(FindingEvent {
        timestamp: stamp,
        action: "status_changed".into(),
        status: status.into(),
        evidence: evidence.into(),
    });
    if finding.history.len() > 64 {
        finding.history.drain(..finding.history.len() - 64);
    }
}

/// After append rediscovery, drop services the peer conclusively refused and
/// resolve stale open findings for those endpoints. Silence, timeouts and
/// transport errors are not proof of closure, so they retain their evidence.
pub(crate) fn retire_closed_append_endpoints(
    task: &mut Task,
    refused: &std::collections::HashSet<(String, u16)>,
    scanned_hosts: &[String],
) {
    use std::collections::HashSet;
    let scanned: HashSet<&str> = scanned_hosts.iter().map(String::as_str).collect();
    for asset in &mut task.assets {
        if !scanned.contains(asset.host.as_str()) {
            continue;
        }
        asset
            .services
            .retain(|service| !refused.contains(&(asset.host.clone(), service.port)));
    }
    let stamp = now();
    for finding in &mut task.findings {
        if finding.finding_type == "web_policy_indicator" {
            continue;
        }
        if !scanned.contains(finding.host.as_str()) {
            continue;
        }
        if !refused.contains(&(finding.host.clone(), finding.port)) {
            continue;
        }
        if !matches!(finding.status.as_str(), "open" | "reviewed") {
            continue;
        }
        finding.status = "resolved".into();
        push_finding_history(
            finding,
            stamp,
            "resolved",
            "Endpoint refused connections during append rediscovery",
        );
    }
}

/// Endpoints this append probe conclusively refused. A truncated coverage run
/// cannot distinguish "not recorded" from "not observed", so it is not usable.
pub(crate) fn append_refused_endpoints(
    run: Option<&crate::coverage::Run>,
) -> std::collections::HashSet<(String, u16)> {
    let mut refused = std::collections::HashSet::new();
    let Some(run) = run else {
        return refused;
    };
    if run.truncated {
        return refused;
    }
    for (host, entry) in &run.hosts {
        for port in &entry.refused {
            refused.insert((host.clone(), *port));
        }
    }
    refused
}

/// Replace regenerable findings for an endpoint while preserving triage and Nuclei hits.
pub(crate) fn merge_append_findings(
    findings: &mut Vec<Finding>,
    host: &str,
    port: u16,
    regenerated: Vec<Finding>,
    detectors_complete: bool,
) {
    let mut prior = std::collections::HashMap::new();
    findings.retain(|finding| {
        if finding.host == host
            && finding.port == port
            && finding.finding_type != "nuclei_template_match"
        {
            prior.insert(finding.rule_id.clone(), finding.clone());
            false
        } else {
            true
        }
    });
    for mut finding in regenerated {
        if let Some(old) = prior.remove(&finding.rule_id) {
            finding.id = old.id;
            finding.status = old.status;
            finding.history = old.history;
        }
        findings.push(finding);
    }
    // Rules that no longer match must not erase operator triage. When a detector
    // failed, absence from `regenerated` is not evidence of remediation.
    let stamp = now();
    for mut leftover in prior.into_values() {
        if leftover.finding_type == "web_policy_indicator" || !detectors_complete {
            findings.push(leftover);
            continue;
        }
        match leftover.status.as_str() {
            "accepted" | "not_applicable" => findings.push(leftover),
            "open" | "reviewed" => {
                leftover.status = "resolved".into();
                push_finding_history(
                    &mut leftover,
                    stamp,
                    "resolved",
                    "Observation no longer matched during append rediscovery",
                );
                findings.push(leftover);
            }
            _ => {
                // Already resolved/closed decisions stay visible for audit.
                findings.push(leftover);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding() -> Finding {
        Finding {
            id: "f-test".into(),
            host: "192.0.2.1".into(),
            port: 80,
            title: "Test finding".into(),
            severity: "info".into(),
            evidence: "observed".into(),
            recommendation: "review".into(),
            rule_id: "exposure-http".into(),
            status: "open".into(),
            history: Vec::new(),
            finding_type: "exposure_observation".into(),
            confidence: "observed".into(),
            vulnerability_id: None,
            cvss_score: None,
            known_exploited: false,
            epss_score: None,
            epss_percentile: None,
            description: None,
            http_exchange: None,
            references: Vec::new(),
        }
    }

    #[test]
    fn history_bound_keeps_the_latest_events() {
        let mut finding = finding();
        for index in 0..70 {
            push_finding_history(&mut finding, index, "open", format!("event {index}"));
        }
        assert_eq!(finding.history.len(), 64);
        assert_eq!(finding.history.first().unwrap().timestamp, 6);
        assert_eq!(finding.history.last().unwrap().timestamp, 69);
        assert_eq!(finding.history.last().unwrap().evidence, "event 69");
        assert_eq!(finding.history.last().unwrap().action, "status_changed");
    }
}
