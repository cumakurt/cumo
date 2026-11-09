// SPDX-License-Identifier: AGPL-3.0-only
//! Offline scan-to-scan comparison. A missing observation is only a removal when
//! both tasks have the same declared scope.
use crate::model::{Finding, Task};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Serialize)]
pub struct ScanComparison {
    pub baseline_id: String,
    pub baseline_name: String,
    pub current_id: String,
    pub current_name: String,
    pub same_scope: bool,
    pub added_hosts: Vec<String>,
    pub missing_hosts: Vec<String>,
    pub added_services: Vec<ServiceObservation>,
    pub missing_services: Vec<ServiceObservation>,
    pub changed_services: Vec<ChangedService>,
    pub finding_changes: Vec<FindingChange>,
    /// Operator-facing categorized deltas (TLS, findings, hosts/services).
    #[serde(default)]
    pub meaningful_changes: Vec<MeaningfulChange>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MeaningfulChange {
    pub kind: String,
    pub host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ServiceObservation {
    pub protocol: String,
    pub host: String,
    pub port: u16,
    pub name: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ChangedService {
    pub protocol: String,
    pub host: String,
    pub port: u16,
    pub before: String,
    pub after: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct FindingChange {
    pub change: String,
    pub host: String,
    pub port: u16,
    pub rule_id: String,
    pub title: String,
    pub before_status: Option<String>,
    pub after_status: Option<String>,
    pub evidence_changed: bool,
}

fn tls_token(service: &crate::model::Service) -> String {
    service
        .fingerprint
        .certificate
        .as_ref()
        .map(|cert| {
            format!(
                "tls:{}:{}",
                cert.sha256,
                cert.not_after.map(|n| n.to_string()).unwrap_or_default()
            )
        })
        .unwrap_or_default()
}

fn service_summary(service: &crate::model::Service) -> String {
    let fingerprint = &service.fingerprint;
    let vendor = fingerprint.vendor.as_deref().unwrap_or("");
    let product = fingerprint.product.as_deref().unwrap_or("");
    let version = fingerprint.version.as_deref().unwrap_or("");
    let operating_system = fingerprint.operating_system.as_deref().unwrap_or("");
    let mut technologies = fingerprint
        .technologies
        .iter()
        .map(|technology| {
            technology.version.as_ref().map_or_else(
                || technology.name.clone(),
                |version| format!("{} {version}", technology.name),
            )
        })
        .collect::<Vec<_>>();
    let mut edge_services = fingerprint
        .edge_services
        .iter()
        .map(|edge| format!("{} {}", edge.kind, edge.name))
        .collect::<Vec<_>>();
    technologies.sort_unstable();
    technologies.dedup();
    let technologies = technologies.join(", ");
    edge_services.sort_unstable();
    edge_services.dedup();
    let edge_services = edge_services.join(", ");
    let feature_id = fingerprint.fid.as_deref().unwrap_or("");
    let tls = tls_token(service);
    [
        service.name.as_str(),
        vendor,
        product,
        version,
        operating_system,
        technologies.as_str(),
        feature_id,
        edge_services.as_str(),
        tls.as_str(),
    ]
    .into_iter()
    .filter(|value| !value.is_empty())
    .collect::<Vec<_>>()
    .join(" · ")
}

fn cert_map(task: &Task) -> BTreeMap<(String, u16, String), String> {
    let mut map = BTreeMap::new();
    for asset in &task.assets {
        for service in asset.services.iter().filter(|s| s.is_endpoint()) {
            let token = tls_token(service);
            // Keep empty tokens so first/absent certificate evidence on a retained
            // service is visible, and distinguish transports sharing a port.
            map.insert(
                (
                    asset.host.clone(),
                    service.port,
                    service.protocol.to_ascii_uppercase(),
                ),
                token,
            );
        }
    }
    map
}

fn service_map(task: &Task) -> BTreeMap<(String, u16, String), String> {
    let mut services = BTreeMap::new();
    for asset in &task.assets {
        for service in asset.services.iter().filter(|s| s.is_endpoint()) {
            services.insert(
                (
                    asset.host.clone(),
                    service.port,
                    service.protocol.to_ascii_uppercase(),
                ),
                service_summary(service),
            );
        }
        // UDP observations live in the discovery report, separately from TCP services.
        // Silence and probe errors are not observations of an available service.
        for probe in asset
            .discovery
            .udp
            .iter()
            .filter(|probe| probe.status == "responded")
        {
            services.insert(
                (asset.host.clone(), probe.port, "UDP".into()),
                probe.protocol.clone(),
            );
        }
    }
    services
}

fn observation(host: &str, port: u16, protocol: &str, name: &str) -> ServiceObservation {
    ServiceObservation {
        host: host.to_owned(),
        port,
        protocol: protocol.to_owned(),
        name: name.to_owned(),
    }
}

fn finding_key(finding: &Finding) -> (String, u16, String) {
    (finding.host.clone(), finding.port, finding.rule_id.clone())
}

fn same_configuration<T: Serialize>(before: &T, after: &T) -> bool {
    matches!(
        (serde_json::to_value(before), serde_json::to_value(after)),
        (Ok(before), Ok(after)) if before == after
    )
}

fn same_scope(baseline: &Task, current: &Task) -> bool {
    baseline.targets.trim() == current.targets.trim()
        && baseline.exclusions.trim() == current.exclusions.trim()
        && baseline.ports.trim() == current.ports.trim()
        && baseline.nuclei == current.nuclei
        && baseline.nuclei_report.catalog_updated_at == current.nuclei_report.catalog_updated_at
        && [baseline, current].iter().all(|task| {
            task.nuclei.is_none()
                || matches!(
                    task.nuclei_report.status.as_str(),
                    "completed" | "no_web_targets"
                )
        })
        && baseline.assessments == current.assessments
        && baseline.deep_analysis == current.deep_analysis
        && baseline.error.is_none()
        && current.error.is_none()
        && baseline.discovery_mode == current.discovery_mode
        && baseline.checked >= baseline.total
        && current.checked >= current.total
        // Every opt-in can change the evidence collected. Comparing a hand-picked
        // subset silently treated newly added checks as equivalent coverage.
        && same_configuration(&baseline.advanced, &current.advanced)
        && baseline.safe_discovery == current.safe_discovery
        && baseline.rule_ids == current.rule_ids
        && same_configuration(&baseline.custom_rule_snapshot, &current.custom_rule_snapshot)
        && same_configuration(&baseline.audit, &current.audit)
        // Passwords deliberately do not serialize; compare locally without exposing them.
        && baseline.audit.passwords == current.audit.passwords
        && baseline.network_interface == current.network_interface
        && baseline.http_proxy == current.http_proxy
}

pub fn compare(baseline: &Task, current: &Task) -> Result<ScanComparison, String> {
    if baseline.id == current.id {
        return Err("Choose two different scan tasks".into());
    }
    if !["completed", "imported"].contains(&baseline.status.as_str())
        || !["completed", "imported"].contains(&current.status.as_str())
    {
        return Err("Scan comparison requires two completed or imported tasks".into());
    }

    let same_scope = same_scope(baseline, current);
    let baseline_hosts: BTreeSet<String> = baseline
        .assets
        .iter()
        .filter(|a| !a.host.starts_with("local-link:"))
        .map(|a| a.host.clone())
        .collect();
    let current_hosts: BTreeSet<String> = current
        .assets
        .iter()
        .filter(|a| !a.host.starts_with("local-link:"))
        .map(|a| a.host.clone())
        .collect();
    let added_hosts: Vec<String> = current_hosts.difference(&baseline_hosts).cloned().collect();
    let missing_hosts: Vec<String> = if same_scope {
        baseline_hosts.difference(&current_hosts).cloned().collect()
    } else {
        Vec::new()
    };

    let before = service_map(baseline);
    let after = service_map(current);
    let mut added_services = Vec::new();
    let mut missing_services = Vec::new();
    let mut changed_services = Vec::new();
    for ((host, port, protocol), name) in &after {
        match before.get(&(host.clone(), *port, protocol.clone())) {
            None => added_services.push(observation(host, *port, protocol, name)),
            Some(old_summary) if old_summary != name => {
                changed_services.push(ChangedService {
                    protocol: protocol.clone(),
                    host: host.clone(),
                    port: *port,
                    before: old_summary.clone(),
                    after: name.clone(),
                });
            }
            _ => {}
        }
    }
    if same_scope {
        for ((host, port, protocol), name) in &before {
            if !after.contains_key(&(host.clone(), *port, protocol.clone())) {
                missing_services.push(observation(host, *port, protocol, name));
            }
        }
    }

    let before_findings: BTreeMap<_, _> = baseline
        .findings
        .iter()
        .map(|finding| (finding_key(finding), finding))
        .collect();
    let after_findings: BTreeMap<_, _> = current
        .findings
        .iter()
        .map(|finding| (finding_key(finding), finding))
        .collect();
    let mut finding_changes = Vec::new();
    for (key, finding) in &after_findings {
        match before_findings.get(key) {
            None => finding_changes.push(FindingChange {
                change: "added".into(),
                host: finding.host.clone(),
                port: finding.port,
                rule_id: finding.rule_id.clone(),
                title: finding.title.clone(),
                before_status: None,
                after_status: Some(finding.status.clone()),
                evidence_changed: false,
            }),
            Some(previous)
                if previous.status != finding.status || previous.evidence != finding.evidence =>
            {
                finding_changes.push(FindingChange {
                    change: if previous.status != finding.status {
                        "status_changed"
                    } else {
                        "evidence_changed"
                    }
                    .into(),
                    host: finding.host.clone(),
                    port: finding.port,
                    rule_id: finding.rule_id.clone(),
                    title: finding.title.clone(),
                    before_status: Some(previous.status.clone()),
                    after_status: Some(finding.status.clone()),
                    evidence_changed: previous.evidence != finding.evidence,
                });
            }
            _ => {}
        }
    }
    if same_scope {
        for (key, finding) in &before_findings {
            if !after_findings.contains_key(key) {
                finding_changes.push(FindingChange {
                    change: "no_longer_observed".into(),
                    host: finding.host.clone(),
                    port: finding.port,
                    rule_id: finding.rule_id.clone(),
                    title: finding.title.clone(),
                    before_status: Some(finding.status.clone()),
                    after_status: None,
                    evidence_changed: false,
                });
            }
        }
    }
    finding_changes.sort_by(|a, b| {
        a.host
            .cmp(&b.host)
            .then(a.port.cmp(&b.port))
            .then(a.rule_id.cmp(&b.rule_id))
    });

    let mut meaningful_changes: Vec<MeaningfulChange> = Vec::new();
    for host in &added_hosts {
        meaningful_changes.push(MeaningfulChange {
            kind: "host_added".into(),
            host: host.clone(),
            port: None,
            detail: "Host present only in the current scan".into(),
        });
    }
    for host in &missing_hosts {
        meaningful_changes.push(MeaningfulChange {
            kind: "host_removed".into(),
            host: host.clone(),
            port: None,
            detail: "Host absent in the current scan under matching scope".into(),
        });
    }
    for service in &added_services {
        meaningful_changes.push(MeaningfulChange {
            kind: "service_added".into(),
            host: service.host.clone(),
            port: Some(service.port),
            detail: format!("{} {}", service.protocol, service.name),
        });
    }
    for service in &missing_services {
        meaningful_changes.push(MeaningfulChange {
            kind: "service_removed".into(),
            host: service.host.clone(),
            port: Some(service.port),
            detail: format!("{} {}", service.protocol, service.name),
        });
    }
    let before_certs = cert_map(baseline);
    let after_certs = cert_map(current);
    for ((host, port, protocol), after_token) in &after_certs {
        match before_certs.get(&(host.clone(), *port, protocol.clone())) {
            Some(before_token) if before_token != after_token => {
                meaningful_changes.push(MeaningfulChange {
                    kind: "tls_changed".into(),
                    host: host.clone(),
                    port: Some(*port),
                    detail: format!("{protocol} TLS certificate evidence changed (presence, fingerprint or expiry); missing evidence does not establish certificate removal"),
                });
            }
            None => {}
            _ => {}
        }
    }
    for change in &changed_services {
        let before_non_tls = non_tls_portion(&change.before);
        let after_non_tls = non_tls_portion(&change.after);
        if before_non_tls == after_non_tls {
            // TLS-only churn is already recorded via cert_map as tls_changed.
            continue;
        }
        meaningful_changes.push(MeaningfulChange {
            kind: "fingerprint_changed".into(),
            host: change.host.clone(),
            port: Some(change.port),
            detail: format!("{} → {}", change.before, change.after),
        });
    }
    for finding in &finding_changes {
        let kind = match finding.change.as_str() {
            "added" => "finding_opened",
            "no_longer_observed" => "finding_no_longer_observed",
            "status_changed" => "finding_status_changed",
            _ => continue,
        };
        meaningful_changes.push(MeaningfulChange {
            kind: kind.into(),
            host: finding.host.clone(),
            port: Some(finding.port),
            detail: finding.title.clone(),
        });
    }

    Ok(ScanComparison {
        baseline_id: baseline.id.clone(),
        baseline_name: baseline.name.clone(),
        current_id: current.id.clone(),
        current_name: current.name.clone(),
        same_scope,
        added_hosts,
        missing_hosts,
        added_services,
        missing_services,
        changed_services,
        finding_changes,
        meaningful_changes,
    })
}

fn non_tls_portion(summary: &str) -> String {
    summary
        .split(" · ")
        .filter(|part| !part.starts_with("tls:"))
        .collect::<Vec<_>>()
        .join(" · ")
}

/// Remediation classification for one finding across two observations.
///
/// `FindingChange::change` uses the remediation vocabulary:
/// `new`, `persistent`, `changed`, `remediated`. Pure and deterministic;
/// no clock is read. Returns `None` when a baseline absence cannot be claimed
/// (different scan scope).
pub fn classify_remediation(
    baseline: Option<&Finding>,
    current: Option<&Finding>,
    same_scope: bool,
) -> Option<FindingChange> {
    match (baseline, current) {
        (None, Some(after)) => Some(FindingChange {
            change: "new".into(),
            host: after.host.clone(),
            port: after.port,
            rule_id: after.rule_id.clone(),
            title: after.title.clone(),
            before_status: None,
            after_status: Some(after.status.clone()),
            evidence_changed: false,
        }),
        (Some(before), None) if same_scope => Some(FindingChange {
            change: "remediated".into(),
            host: before.host.clone(),
            port: before.port,
            rule_id: before.rule_id.clone(),
            title: before.title.clone(),
            before_status: Some(before.status.clone()),
            after_status: None,
            evidence_changed: false,
        }),
        (Some(before), Some(after)) => {
            let evidence_changed = before.evidence != after.evidence;
            let was_active = matches!(before.status.as_str(), "open" | "reviewed");
            let closed = matches!(after.status.as_str(), "resolved" | "not_applicable");
            let change = if was_active && closed {
                "remediated"
            } else if evidence_changed || before.status != after.status {
                "changed"
            } else {
                "persistent"
            };
            Some(FindingChange {
                change: change.into(),
                host: after.host.clone(),
                port: after.port,
                rule_id: after.rule_id.clone(),
                title: after.title.clone(),
                before_status: Some(before.status.clone()),
                after_status: Some(after.status.clone()),
                evidence_changed,
            })
        }
        _ => None,
    }
}

/// Classify a finding's trajectory from its recorded history alone.
///
/// The earliest event is the baseline and the finding's current fields are the
/// present state. Pure and deterministic; no clock is read.
pub fn classify_finding_history(finding: &Finding) -> FindingChange {
    let Some(first) = finding.history.first() else {
        return FindingChange {
            change: "new".into(),
            host: finding.host.clone(),
            port: finding.port,
            rule_id: finding.rule_id.clone(),
            title: finding.title.clone(),
            before_status: None,
            after_status: Some(finding.status.clone()),
            evidence_changed: false,
        };
    };
    let evidence_changed = first.evidence != finding.evidence;
    let was_active = matches!(first.status.as_str(), "open" | "reviewed");
    let closed = matches!(finding.status.as_str(), "resolved" | "not_applicable");
    let only_initial = finding.history.len() == 1
        && matches!(
            first.action.as_str(),
            "observed" | "intelligence_reassessment"
        )
        && !closed;
    let change = if only_initial {
        "new"
    } else if was_active && closed {
        "remediated"
    } else if evidence_changed || first.status != finding.status {
        "changed"
    } else {
        "persistent"
    };
    FindingChange {
        change: change.into(),
        host: finding.host.clone(),
        port: finding.port,
        rule_id: finding.rule_id.clone(),
        title: finding.title.clone(),
        before_status: Some(first.status.clone()),
        after_status: Some(finding.status.clone()),
        evidence_changed,
    }
}

/// Remediation-oriented classification of every finding in two scan tasks.
///
/// Requires two distinct completed or imported tasks, matching `compare`.
/// Absences are only claimed under matching scope.
pub fn remediation_changes(baseline: &Task, current: &Task) -> Result<Vec<FindingChange>, String> {
    if baseline.id == current.id {
        return Err("Choose two different scan tasks".into());
    }
    if !["completed", "imported"].contains(&baseline.status.as_str())
        || !["completed", "imported"].contains(&current.status.as_str())
    {
        return Err("Remediation comparison requires two completed or imported tasks".into());
    }
    let same_scope = same_scope(baseline, current);
    let before_findings: BTreeMap<_, _> = baseline
        .findings
        .iter()
        .map(|finding| (finding_key(finding), finding))
        .collect();
    let after_findings: BTreeMap<_, _> = current
        .findings
        .iter()
        .map(|finding| (finding_key(finding), finding))
        .collect();
    let mut keys: BTreeSet<(String, u16, String)> = before_findings.keys().cloned().collect();
    keys.extend(after_findings.keys().cloned());
    let mut changes = Vec::new();
    for key in keys {
        if let Some(change) = classify_remediation(
            before_findings.get(&key).copied(),
            after_findings.get(&key).copied(),
            same_scope,
        ) {
            changes.push(change);
        }
    }
    changes.sort_by(|a, b| {
        a.host
            .cmp(&b.host)
            .then(a.port.cmp(&b.port))
            .then(a.rule_id.cmp(&b.rule_id))
    });
    Ok(changes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Asset, Finding, Service, Task};

    fn task(id: &str) -> Task {
        serde_json::from_value(serde_json::json!({
            "id": id, "name": id, "targets": "192.0.2.0/30", "exclusions": "",
            "ports": "22,80", "status": "completed", "created_at": 1,
            "scheduled_at": 0, "finished_at": 2, "checked": 8, "total": 8,
            "assets": [], "findings": [], "error": null
        }))
        .unwrap()
    }

    fn service(port: u16, name: &str, version: Option<&str>) -> Service {
        let mut service: Service = serde_json::from_value(serde_json::json!({
            "port": port, "protocol": "TCP", "name": name,
            "evidence": "observed", "basis": "fixture"
        }))
        .unwrap();
        service.fingerprint.version = version.map(str::to_owned);
        service
    }

    fn finding(rule_id: &str, status: &str, evidence: &str) -> Finding {
        Finding {
            id: format!("host:80:{rule_id}"),
            host: "host".into(),
            port: 80,
            title: "Fixture finding".into(),
            severity: "low".into(),
            evidence: evidence.into(),
            recommendation: "Review".into(),
            rule_id: rule_id.into(),
            status: status.into(),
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
    fn same_scope_reports_added_removed_changed_services_and_findings() {
        let mut old = task("old");
        old.assets = vec![Asset {
            host: "host".into(),
            services: vec![service(80, "HTTP", Some("1.0")), service(22, "SSH", None)],
            notes: String::new(),
            tags: String::new(),
            discovery: Default::default(),
        }];
        old.findings = vec![
            finding("rule-kept", "open", "old evidence"),
            finding("rule-gone", "open", "gone"),
        ];

        let mut current = task("new");
        current.assets = vec![
            Asset {
                host: "host".into(),
                services: vec![
                    service(80, "HTTP", Some("2.0")),
                    service(443, "HTTPS", None),
                ],
                notes: String::new(),
                tags: String::new(),
                discovery: Default::default(),
            },
            Asset {
                host: "new-host".into(),
                services: vec![],
                notes: String::new(),
                tags: String::new(),
                discovery: Default::default(),
            },
        ];
        current.findings = vec![
            finding("rule-kept", "resolved", "new evidence"),
            finding("rule-new", "open", "new"),
        ];

        let result = compare(&old, &current).unwrap();
        assert!(result.same_scope);
        assert_eq!(result.added_hosts, ["new-host"]);
        assert_eq!(result.missing_services.len(), 1);
        assert_eq!(result.missing_services[0].port, 22);
        assert_eq!(result.added_services.len(), 1);
        assert_eq!(result.added_services[0].port, 443);
        assert_eq!(result.changed_services.len(), 1);
        assert_eq!(result.changed_services[0].before, "HTTP · 1.0");
        assert_eq!(result.changed_services[0].after, "HTTP · 2.0");
        assert!(
            result
                .finding_changes
                .iter()
                .any(|change| change.change == "added")
        );
        assert!(
            result
                .finding_changes
                .iter()
                .any(|change| change.change == "no_longer_observed")
        );
        let changed = result
            .finding_changes
            .iter()
            .find(|change| change.rule_id == "rule-kept")
            .unwrap();
        assert_eq!(changed.change, "status_changed");
        assert!(changed.evidence_changed);
        assert!(
            result
                .meaningful_changes
                .iter()
                .any(|row| row.kind == "host_added" && row.host == "new-host")
        );
        assert!(
            result
                .meaningful_changes
                .iter()
                .any(|row| row.kind == "service_removed" && row.port == Some(22))
        );
        assert!(
            result
                .meaningful_changes
                .iter()
                .any(|row| row.kind == "fingerprint_changed")
        );
        assert!(
            result
                .meaningful_changes
                .iter()
                .any(|row| row.kind == "finding_opened")
        );
    }

    #[test]
    fn tls_certificate_change_is_a_meaningful_tls_kind() {
        let mut old = task("old");
        let mut before = service(443, "HTTPS", None);
        before.fingerprint.certificate = Some(crate::tls::CertificateInfo {
            sha256: "aaa".into(),
            not_after: Some(1_700_000_000),
            ..Default::default()
        });
        old.assets = vec![Asset {
            host: "host".into(),
            services: vec![before],
            notes: String::new(),
            tags: String::new(),
            discovery: Default::default(),
        }];
        let mut current = task("new");
        let mut after = service(443, "HTTPS", None);
        after.fingerprint.certificate = Some(crate::tls::CertificateInfo {
            sha256: "bbb".into(),
            not_after: Some(1_800_000_000),
            ..Default::default()
        });
        current.assets = vec![Asset {
            host: "host".into(),
            services: vec![after],
            notes: String::new(),
            tags: String::new(),
            discovery: Default::default(),
        }];
        let result = compare(&old, &current).unwrap();
        assert!(
            result
                .meaningful_changes
                .iter()
                .any(|row| row.kind == "tls_changed" && row.port == Some(443))
        );
    }

    #[test]
    fn different_scopes_never_claim_host_service_or_finding_removals() {
        let mut old = task("old");
        old.assets = vec![Asset {
            host: "host".into(),
            services: vec![service(80, "HTTP", None)],
            notes: String::new(),
            tags: String::new(),
            discovery: Default::default(),
        }];
        old.findings = vec![finding("rule", "open", "evidence")];
        let mut current = task("new");
        current.ports = "443".into();
        let result = compare(&old, &current).unwrap();
        assert!(!result.same_scope);
        assert!(result.missing_hosts.is_empty());
        assert!(result.missing_services.is_empty());
        assert!(result.finding_changes.is_empty());
    }

    #[test]
    fn datagram_observations_are_compared_without_overwriting_tcp() {
        let mut old = task("old");
        old.assets.push(Asset {
            host: "host".into(),
            services: vec![service(53, "DNS over TCP", None)],
            notes: String::new(),
            tags: String::new(),
            discovery: Default::default(),
        });
        let mut current = old.clone();
        current.id = "new".into();
        current.assets[0].discovery.udp = vec![
            crate::advanced::UdpObservation {
                port: 53,
                status: "responded".into(),
                protocol: "DNS".into(),
                ..Default::default()
            },
            crate::advanced::UdpObservation {
                port: 161,
                status: "unknown".into(),
                protocol: "SNMP".into(),
                ..Default::default()
            },
        ];
        let added = compare(&old, &current).unwrap();
        assert_eq!(added.added_services.len(), 1);
        assert_eq!(added.added_services[0].protocol, "UDP");
        assert_eq!(added.added_services[0].port, 53);
        assert!(added.changed_services.is_empty());
        let removed = compare(&current, &old).unwrap();
        assert_eq!(removed.missing_services.len(), 1);
        assert_eq!(removed.missing_services[0].protocol, "UDP");
    }

    #[test]
    fn different_analysis_depth_or_task_errors_prevent_absence_claims() {
        let old = task("old");
        let mut current = task("new");
        current.deep_analysis = !old.deep_analysis;
        assert!(!compare(&old, &current).unwrap().same_scope);
        current.deep_analysis = old.deep_analysis;
        current.error = Some("Incomplete observations".into());
        assert!(!compare(&old, &current).unwrap().same_scope);
    }

    #[test]
    fn technology_order_does_not_change_service_identity() {
        let mut first = service(80, "HTTP", None);
        first.fingerprint.technologies = serde_json::from_value(serde_json::json!([
            {"name":"PHP","version":"8.2","evidence":"header"},
            {"name":"WordPress","version":"6.0","evidence":"html"}
        ]))
        .unwrap();
        let mut second = first.clone();
        second.fingerprint.technologies.reverse();
        assert_eq!(service_summary(&first), service_summary(&second));
    }

    #[test]
    fn nuclei_options_partial_results_and_catalog_updates_change_comparison_scope() {
        let mut before = task("old");
        let mut after = task("new");
        before.nuclei = Some(Default::default());
        before.nuclei_report.status = "completed".into();
        assert!(!compare(&before, &after).unwrap().same_scope);
        after.nuclei = before.nuclei.clone();
        after.nuclei_report = before.nuclei_report.clone();
        assert!(compare(&before, &after).unwrap().same_scope);
        after.nuclei_report.status = "partial".into();
        assert!(!compare(&before, &after).unwrap().same_scope);
        after.nuclei_report.status = "completed".into();
        after.nuclei_report.catalog_updated_at = Some(123);
        assert!(!compare(&before, &after).unwrap().same_scope);
    }

    #[test]
    fn only_distinct_completed_or_imported_tasks_can_be_compared() {
        let old = task("same");
        assert!(compare(&old, &old).is_err());
        let mut running = task("running");
        running.status = "running".into();
        assert!(compare(&old, &running).is_err());
    }

    #[test]
    fn changed_check_configuration_never_claims_missing_findings() {
        let mut old = task("old");
        old.findings.push(finding("rule", "open", "observed"));
        let mutations: Vec<fn(&mut Task)> = vec![
            |t| t.advanced.extended_checks = !t.advanced.extended_checks,
            |t| t.advanced.http_readonly_vulnerability_checks = true,
            |t| t.advanced.exclude_printers = true,
            |t| t.advanced.dns_zone = "example.test".into(),
            |t| t.safe_discovery = Some(Default::default()),
            |t| t.audit.enabled = true,
            |t| t.rule_ids = Some(vec!["other-rule".into()]),
            |t| t.custom_rule_snapshot = vec![crate::vulnerability::catalog()[0].clone()],
            |t| t.network_interface = "fixture0".into(),
            |t| t.http_proxy = "http://127.0.0.1:3128".into(),
        ];
        for (index, mutate) in mutations.into_iter().enumerate() {
            let mut current = task("new");
            mutate(&mut current);
            let result = compare(&old, &current).unwrap();
            assert!(!result.same_scope, "configuration mutation {index}");
            assert!(result.finding_changes.is_empty(), "mutation {index}");
        }
    }

    #[test]
    fn absent_finding_is_not_presented_as_closed() {
        let mut old = task("old");
        old.findings.push(finding("rule", "open", "observed"));
        let result = compare(&old, &task("new")).unwrap();
        assert_eq!(result.finding_changes[0].change, "no_longer_observed");
        assert_eq!(
            result.meaningful_changes[0].kind,
            "finding_no_longer_observed"
        );
    }

    #[test]
    fn newly_observed_certificate_is_not_lost_as_tls_only_churn() {
        let mut old = task("old");
        old.assets.push(Asset {
            host: "host".into(),
            services: vec![service(443, "HTTPS", None)],
            notes: String::new(),
            tags: String::new(),
            discovery: Default::default(),
        });
        let mut current = old.clone();
        current.id = "new".into();
        current.assets[0].services[0].fingerprint.certificate = Some(crate::tls::CertificateInfo {
            sha256: "fixture-digest".into(),
            ..Default::default()
        });
        let result = compare(&old, &current).unwrap();
        assert_eq!(result.changed_services.len(), 1);
        assert!(
            result
                .meaningful_changes
                .iter()
                .any(|row| row.kind == "tls_changed")
        );
        let reverse = compare(&current, &old).unwrap();
        assert!(
            reverse
                .meaningful_changes
                .iter()
                .any(|row| row.kind == "tls_changed")
        );
    }

    fn history_finding(status: &str, history: Vec<crate::model::FindingEvent>) -> Finding {
        let mut fixture = finding("rule", status, "current evidence");
        fixture.history = history;
        fixture
    }

    fn event(action: &str, status: &str, evidence: &str) -> crate::model::FindingEvent {
        crate::model::FindingEvent {
            timestamp: 1,
            action: action.into(),
            status: status.into(),
            evidence: evidence.into(),
        }
    }

    #[test]
    fn remediation_classifies_persistent_new_remediated_and_changed() {
        let persistent = finding("rule-keep", "open", "same");
        let mut closed = finding("rule-fix", "open", "old");
        closed.status = "resolved".into();
        let changed = finding("rule-drift", "open", "drifted");
        let baseline = finding("rule-keep", "open", "same");
        let baseline_fix = finding("rule-fix", "open", "old");
        let baseline_drift = finding("rule-drift", "open", "original");

        assert_eq!(
            classify_remediation(Some(&baseline), Some(&persistent), true)
                .unwrap()
                .change,
            "persistent"
        );
        assert_eq!(
            classify_remediation(None, Some(&finding("rule-n", "open", "n")), true)
                .unwrap()
                .change,
            "new"
        );
        let remediated = classify_remediation(Some(&baseline_fix), Some(&closed), true).unwrap();
        assert_eq!(remediated.change, "remediated");
        assert_eq!(remediated.before_status.as_deref(), Some("open"));
        assert_eq!(remediated.after_status.as_deref(), Some("resolved"));
        let drifted = classify_remediation(Some(&baseline_drift), Some(&changed), true).unwrap();
        assert_eq!(drifted.change, "changed");
        assert!(drifted.evidence_changed);
        // Baseline-only absences are claims, so they require matching scope.
        assert!(classify_remediation(Some(&baseline), None, false).is_none());
        let removed = classify_remediation(Some(&baseline), None, true).unwrap();
        assert_eq!(removed.change, "remediated");
    }

    #[test]
    fn remediation_classifies_synthetic_histories() {
        let new = history_finding("open", vec![]);
        assert_eq!(classify_finding_history(&new).change, "new");
        let observed = history_finding("open", vec![event("observed", "open", "current evidence")]);
        assert_eq!(classify_finding_history(&observed).change, "new");
        let persistent = history_finding(
            "open",
            vec![
                event("observed", "open", "current evidence"),
                event("recheck", "open", "recheck=confirmed"),
            ],
        );
        assert_eq!(classify_finding_history(&persistent).change, "persistent");
        let mut remediated = history_finding(
            "resolved",
            vec![
                event("observed", "open", "current evidence"),
                event("status_changed", "resolved", "current evidence"),
            ],
        );
        remediated.evidence = "current evidence".into();
        assert_eq!(classify_finding_history(&remediated).change, "remediated");
        let changed = history_finding(
            "open",
            vec![
                event("observed", "open", "earlier evidence"),
                event("recheck", "open", "recheck=not_reproduced"),
            ],
        );
        let classified = classify_finding_history(&changed);
        assert_eq!(classified.change, "changed");
        assert!(classified.evidence_changed);
    }

    #[test]
    fn remediation_changes_walk_two_tasks_deterministically() {
        let mut baseline = task("old");
        baseline.findings = vec![
            finding("rule-keep", "open", "same"),
            finding("rule-fix", "open", "old"),
            finding("rule-gone", "open", "gone"),
        ];
        let mut current = task("new");
        current.findings = vec![
            finding("rule-keep", "open", "same"),
            finding("rule-fix", "resolved", "old"),
            finding("rule-fresh", "open", "fresh"),
        ];
        let changes = remediation_changes(&baseline, &current).unwrap();
        let by_rule = |id: &str| {
            changes
                .iter()
                .find(|change| change.rule_id == id)
                .unwrap()
                .change
                .clone()
        };
        assert_eq!(by_rule("rule-keep"), "persistent");
        assert_eq!(by_rule("rule-fix"), "remediated");
        assert_eq!(by_rule("rule-gone"), "remediated");
        assert_eq!(by_rule("rule-fresh"), "new");
        assert_eq!(changes.len(), 4);
        assert!(remediation_changes(&baseline, &baseline).is_err());
        let mut running = task("running");
        running.status = "running".into();
        assert!(remediation_changes(&baseline, &running).is_err());
    }

    #[test]
    fn remediation_never_claims_absence_under_different_scope() {
        let mut baseline = task("old");
        baseline.findings = vec![finding("rule", "open", "observed")];
        let mut current = task("new");
        current.ports = "443".into();
        let changes = remediation_changes(&baseline, &current).unwrap();
        assert!(changes.is_empty());
    }
}
