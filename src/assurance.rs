// SPDX-License-Identifier: AGPL-3.0-only
//! Recorded evidence, explicit expectations and operational accountability.
use crate::{
    model::*,
    operations::{self, CaseEvent},
    store::{Store, now},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Assurance {
    pub policy: crate::scan_policy::Policy,
    pub coverage: BTreeMap<String, crate::coverage::Run>,
    pub investigations: Vec<Investigation>,
    pub sla: Sla,
    pub escalations: BTreeMap<String, Escalation>,
    pub baselines: Vec<Baseline>,
    pub drift_notified: BTreeSet<String>,
    pub inventory: Vec<ExpectedAsset>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Investigation {
    pub id: String,
    pub title: String,
    pub hosts: Vec<String>,
    pub assignee: String,
    pub status: String,
    pub notes: String,
    pub created_at: u64,
    pub updated_at: u64,
    pub evidence: Vec<Evidence>,
    pub history: Vec<CaseEvent>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Evidence {
    pub kind: String,
    pub id: String,
    pub task_id: String,
    pub host: String,
    pub timestamp: u64,
    pub summary: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Sla {
    pub enabled: bool,
    pub critical_hours: u64,
    pub high_hours: u64,
    pub medium_hours: u64,
    pub low_hours: u64,
    pub info_hours: u64,
    pub repeat_hours: u64,
}
impl Default for Sla {
    fn default() -> Self {
        Self {
            enabled: false,
            critical_hours: 4,
            high_hours: 24,
            medium_hours: 72,
            low_hours: 168,
            info_hours: 336,
            repeat_hours: 24,
        }
    }
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Escalation {
    pub deadline: u64,
    pub level: u64,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Baseline {
    pub id: String,
    pub name: String,
    pub target: String,
    pub profile_id: String,
    pub enabled: bool,
    pub allowed_tcp_ports: String,
    pub require_tls: bool,
    pub forbid_internet_management: bool,
    pub management_ports: String,
    pub revision: u64,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ExpectedAsset {
    pub external_id: String,
    pub name: String,
    pub addresses: Vec<String>,
    pub owner: String,
    pub environment: String,
    pub criticality: String,
    pub exposure: String,
    pub profile_id: String,
}

const INVENTORY_FRESHNESS_SECONDS: u64 = 30 * 86400;

#[derive(Clone, Copy)]
struct InventoryEvidence<'a> {
    task_id: &'a str,
    timestamp: u64,
    reason: &'static str,
}

fn inventory_evidence<'a>(
    w: &'a Workspace,
) -> (
    BTreeMap<String, InventoryEvidence<'a>>,
    Vec<InventoryScanScope<'a>>,
) {
    let mut evidence = BTreeMap::new();
    let mut scopes = Vec::new();
    let mut insert = |host: &str, row: InventoryEvidence<'a>| {
        if let Ok(target) = crate::targets::Target::parse(host)
            && evidence
                .get(&target.host)
                .is_none_or(|old: &InventoryEvidence<'_>| {
                    (
                        row.timestamp,
                        row.task_id,
                        row.reason == "authentication_failed",
                    ) > (
                        old.timestamp,
                        old.task_id,
                        old.reason == "authentication_failed",
                    )
                })
        {
            evidence.insert(target.host, row);
        }
    };
    for task in &w.tasks {
        let Some(finished_at) = task.finished_at else {
            continue;
        };
        if let Some(run) = w.assurance.coverage.get(&task.id) {
            let timestamp = if run.finished_at > 0 {
                run.finished_at
            } else {
                finished_at
            };
            let mut record = |host: &str, reason| {
                insert(
                    host,
                    InventoryEvidence {
                        task_id: &task.id,
                        timestamp,
                        reason,
                    },
                );
            };
            for (host, outcome) in &run.hosts {
                // A refusal and silence are different observations. A positive
                // response wins over negative probes to other ports in this run.
                let reason = if !outcome.responded.is_empty()
                    || outcome.udp.iter().any(|row| row.status == "responded")
                {
                    "observed"
                } else if !outcome.refused.is_empty() {
                    "connection_refused"
                } else if outcome
                    .reasons
                    .values()
                    .any(|probe| probe.state == "unreachable")
                {
                    "unreachable"
                } else if !outcome.silent.is_empty()
                    || outcome.udp.iter().any(|row| row.status == "unknown")
                {
                    "no_response"
                } else {
                    "unknown"
                };
                record(host, reason);
            }
            for host in run.resolution_errors.keys() {
                record(host, "resolution_error");
            }
        }
        if task.status == "completed"
            && let (Ok(targets), Ok(exclusions)) = (
                crate::targets::NetworkScope::from_exclusions(&task.targets),
                crate::targets::NetworkScope::from_exclusions(&task.exclusions),
            )
        {
            scopes.push(InventoryScanScope {
                task_id: &task.id,
                timestamp: finished_at,
                targets,
                exclusions,
            });
        }
        for asset in &task.assets {
            for report in asset
                .services
                .iter()
                .flat_map(|service| &service.fingerprint.web_scans)
            {
                let Some(session) = report.session.as_ref() else {
                    continue;
                };
                let reason = match (session.state.as_str(), session.reason.as_str()) {
                    ("observed", _) => "observed",
                    (
                        "unavailable" | "unassessed",
                        "Explicit session success assertion failed; HTTP 200 alone is not login proof",
                    ) => "authentication_failed",
                    _ => continue,
                };
                insert(
                    &asset.host,
                    InventoryEvidence {
                        task_id: &task.id,
                        timestamp: finished_at.max(report.assessed_at),
                        reason,
                    },
                );
            }
        }
    }
    scopes.sort_unstable_by(|a, b| (b.timestamp, b.task_id).cmp(&(a.timestamp, a.task_id)));
    (evidence, scopes)
}

struct InventoryScanScope<'a> {
    task_id: &'a str,
    timestamp: u64,
    targets: crate::targets::NetworkScope,
    exclusions: crate::targets::NetworkScope,
}

fn inventory_coverage(
    names: &[String],
    ambiguous: bool,
    observation: Option<&(String, u64, usize)>,
    evidence: &BTreeMap<String, InventoryEvidence<'_>>,
    scopes: &[InventoryScanScope<'_>],
    time: u64,
) -> Value {
    let last_seen = observation.map(|(_, timestamp, _)| *timestamp);
    let last_seen_task = observation.map(|(task_id, _, _)| task_id);
    let stale = last_seen
        .is_some_and(|timestamp| time.saturating_sub(timestamp) >= INVENTORY_FRESHNESS_SECONDS);
    let attempt = names
        .iter()
        .filter_map(|name| evidence.get(name).copied())
        .max_by_key(|row| {
            (
                row.timestamp,
                row.task_id,
                row.reason == "authentication_failed",
                row.reason == "observed",
            )
        });
    let declaration = scopes.iter().find_map(|scope| {
        let mut targeted = names
            .iter()
            .filter(|name| scope.targets.contains(name))
            .peekable();
        targeted.peek()?;
        let excluded = targeted.all(|name| scope.exclusions.contains(name));
        Some(InventoryEvidence {
            task_id: scope.task_id,
            timestamp: scope.timestamp,
            reason: if excluded { "out_of_scope" } else { "unknown" },
        })
    });
    let diagnostic = match (attempt, declaration) {
        (Some(attempt), Some(declaration)) if declaration.timestamp > attempt.timestamp => {
            Some(declaration)
        }
        (Some(attempt), _) => Some(attempt),
        (None, declaration) => declaration,
    };
    let active_gap = diagnostic.filter(|row| {
        row.reason != "observed"
            && match observation {
                Some((task_id, _, _)) if task_id == row.task_id => {
                    row.reason == "authentication_failed"
                }
                Some((_, timestamp, _)) => row.timestamp > *timestamp,
                None => true,
            }
    });
    let reason = if ambiguous {
        "identity_conflict"
    } else if let Some(gap) = active_gap {
        gap.reason
    } else if stale {
        "stale"
    } else if last_seen.is_some() {
        "current"
    } else {
        "never_seen"
    };
    json!({
        "reason":reason,
        "last_seen_at":last_seen,
        "source_task_id":active_gap.map(|row| row.task_id).or(last_seen_task.map(String::as_str)),
        "evidence_at":active_gap.map(|row| row.timestamp).or(last_seen)
    })
}
fn text(value: &str, max: usize) -> bool {
    value.len() <= max && !value.chars().any(|c| c == '\0')
}
fn active(c: &operations::Case) -> bool {
    !["accepted", "false_positive", "not_applicable", "resolved"].contains(&c.state.as_str())
}
fn validate_sla(s: &Sla) -> Result<(), String> {
    if [
        s.critical_hours,
        s.high_hours,
        s.medium_hours,
        s.low_hours,
        s.info_hours,
        s.repeat_hours,
    ]
    .iter()
    .any(|v| !(1..=87600).contains(v))
    {
        return Err("SLA durations must be 1–87600 hours".into());
    }
    Ok(())
}
fn validate_inventory(rows: &[ExpectedAsset]) -> Result<(), String> {
    if rows.len() > 10000 {
        return Err("Expected inventory exceeds 10000 entries".into());
    }
    let (mut ids, mut aliases) = (BTreeSet::new(), BTreeSet::new());
    for row in rows {
        if row.external_id.trim().is_empty()
            || !text(&row.external_id, 200)
            || !ids.insert(&row.external_id)
            || !text(&row.name, 200)
            || !text(&row.owner, 200)
            || row.addresses.is_empty()
            || row.addresses.len() > 512
            || !["unknown", "development", "test", "production"].contains(&row.environment.as_str())
            || !["normal", "important", "critical"].contains(&row.criticality.as_str())
            || !["unknown", "internal", "internet"].contains(&row.exposure.as_str())
        {
            return Err("Invalid or duplicate expected asset identity/context".into());
        }
        for a in &row.addresses {
            if crate::targets::valid_host(a)? != *a || !aliases.insert(a) {
                return Err("Expected addresses must be normalized and uniquely assigned".into());
            }
        }
    }
    Ok(())
}
pub fn validate(a: &Assurance) -> Result<(), String> {
    crate::scan_policy::validate(&a.policy)?;
    crate::coverage::validate(&a.coverage)?;
    validate_sla(&a.sla)?;
    validate_inventory(&a.inventory)?;
    if a.investigations.len() > 500
        || a.baselines.len() > 500
        || a.escalations.len() > 30000
        || a.drift_notified.len() > 50000
    {
        return Err("Assurance storage limit exceeded".into());
    }
    let mut ids = BTreeSet::new();
    for i in &a.investigations {
        if i.id.is_empty()
            || !ids.insert(&i.id)
            || i.title.trim().is_empty()
            || !text(&i.title, 200)
            || !text(&i.assignee, 200)
            || !text(&i.notes, 8000)
            || i.hosts.is_empty()
            || i.hosts.len() > 512
            || i.evidence.len() > 200
            || i.history.len() > 128
            || !["open", "investigating", "closed"].contains(&i.status.as_str())
        {
            return Err("Invalid investigation".into());
        }
        for h in &i.hosts {
            crate::targets::valid_host(h)?;
        }
    }
    ids.clear();
    for b in &a.baselines {
        if b.id.is_empty()
            || !ids.insert(&b.id)
            || b.name.trim().is_empty()
            || !text(&b.name, 200)
            || (b.target.is_empty() == b.profile_id.is_empty())
            || (!b.require_tls && !b.forbid_internet_management && b.allowed_tcp_ports.is_empty())
        {
            return Err(
                "A baseline needs a name, one host/profile selector and at least one expectation"
                    .into(),
            );
        }
        if !b.target.is_empty() {
            crate::targets::valid_host(&b.target)?;
        }
        if !b.allowed_tcp_ports.is_empty() {
            parse_ports(&b.allowed_tcp_ports)?;
        }
        if b.forbid_internet_management {
            parse_ports(&b.management_ports)?;
        }
    }
    Ok(())
}
pub fn deadline(s: &Sla, c: &operations::Case) -> u64 {
    if !s.enabled || !active(c) {
        return 0;
    }
    if c.due_at > 0 {
        return c.due_at;
    }
    let hours = match c.severity.as_str() {
        "critical" => s.critical_hours,
        "high" => s.high_hours,
        "medium" => s.medium_hours,
        "low" => s.low_hours,
        _ => s.info_hours,
    };
    let anchor = c
        .history
        .iter()
        .filter(|e| e.action == "reopened" || e.action == "decision_expired")
        .map(|e| e.timestamp)
        .max()
        .unwrap_or(c.first_seen);
    anchor.saturating_add(hours * 3600)
}
pub fn sla_case(w: &Workspace, c: &operations::Case, time: u64) -> Value {
    let due = deadline(&w.assurance.sla, c);
    json!({"deadline":due,"source":if c.due_at>0{"manual"}else{"severity_policy"},"overdue":due>0&&due<=time,"level":w.assurance.escalations.get(&c.key).filter(|v|due>0&&v.deadline==due).map_or(0,|v|v.level)})
}
fn sla_summary(w: &Workspace, s: &Sla, time: u64) -> Value {
    let deadlines = w
        .operations
        .cases
        .values()
        .map(|c| deadline(s, c))
        .filter(|d| *d > 0)
        .collect::<Vec<_>>();
    json!({"active":deadlines.len(),"overdue":deadlines.iter().filter(|d|**d<=time).count(),"due_next_day":deadlines.iter().filter(|d|**d>time&&**d<=time.saturating_add(86400)).count()})
}
fn collect(w: &Workspace, hosts: &[String]) -> Vec<Evidence> {
    let host_matches = |host: &str| {
        crate::targets::Target::parse(host)
            .ok()
            .is_some_and(|t| hosts.contains(&t.host))
    };
    let mut records = w
        .operations
        .alerts
        .iter()
        .filter(|a| host_matches(&a.host))
        .map(|a| Evidence {
            kind: "alert".into(),
            id: a.id.clone(),
            task_id: a.task_id.clone(),
            host: a.host.clone(),
            timestamp: a.timestamp,
            summary: a.summary.clone(),
        })
        .chain(
            w.operations
                .cases
                .values()
                .filter(|c| host_matches(&c.host))
                .map(|c| Evidence {
                    kind: "case".into(),
                    id: c.key.clone(),
                    task_id: c.task_id.clone(),
                    host: c.host.clone(),
                    timestamp: c.last_seen,
                    summary: c.title.clone(),
                }),
        )
        .collect::<Vec<_>>();
    records.sort_by_key(|r| std::cmp::Reverse(r.timestamp));
    records.truncate(200);
    records
}
pub fn drift(w: &Workspace) -> Vec<Value> {
    if !w.assurance.baselines.iter().any(|b| b.enabled) {
        return vec![];
    }
    let mut latest: BTreeMap<String, (&Task, &Asset)> = BTreeMap::new();
    for task in &w.tasks {
        for asset in &task.assets {
            if let Ok(target) = crate::targets::Target::parse(&asset.host)
                && latest.get(&target.host).is_none_or(|(old, _)| {
                    task.finished_at.unwrap_or(task.created_at)
                        > old.finished_at.unwrap_or(old.created_at)
                })
            {
                latest.insert(target.host, (task, asset));
            }
        }
    }
    let mut rows = vec![];
    for b in w.assurance.baselines.iter().filter(|b| b.enabled) {
        let hosts = if !b.profile_id.is_empty() {
            w.operations
                .assets
                .iter()
                .find(|p| p.id == b.profile_id)
                .map(|p| p.aliases.clone())
                .unwrap_or_default()
        } else {
            vec![b.target.clone()]
        };
        if hosts.is_empty() {
            rows.push(json!({"rule_id":b.id,"rule":b.name,"host":"","state":"unknown","reason":"Selected profile no longer exists"}));
        }
        let allowed = if b.allowed_tcp_ports.is_empty() {
            None
        } else {
            parse_ports(&b.allowed_tcp_ports).ok()
        };
        let management = parse_ports(&b.management_ports).unwrap_or_default();
        for host in hosts {
            let observed = latest.get(&host).copied();
            let Some((t, a)) = observed else {
                rows.push(json!({"rule_id":b.id,"rule":b.name,"host":host,"state":"unknown","reason":"No recorded asset observation"}));
                continue;
            };
            let stamp = t.finished_at.unwrap_or(t.created_at);
            let mut count = 0;
            for service in a
                .services
                .iter()
                .filter(|s| s.protocol.eq_ignore_ascii_case("tcp"))
            {
                if rows.len() >= 5000 {
                    rows.truncate(5000);
                    return rows;
                }
                let mut reasons = vec![];
                if allowed.as_ref().is_some_and(|v| !v.contains(&service.port)) {
                    reasons.push("Observed TCP port is outside the declared allowed set");
                }
                if b.forbid_internet_management && management.contains(&service.port) {
                    match operations::profile_for(&w.operations, &host).map(|p| p.exposure.as_str())
                    {
                        Some("internet") => {
                            reasons.push("Management port on an asset declared internet-facing")
                        }
                        Some("internal") => {}
                        _ => {
                            rows.push(json!({"rule_id":b.id,"rule":b.name,"host":host,"port":service.port,"state":"unknown","reason":"Management exposure has not been declared","task_id":t.id,"observed_at":stamp}));
                            count += 1;
                        }
                    }
                }
                if b.require_tls && service.web_pages.iter().any(|p| p.scheme == "http") {
                    reasons.push("Cleartext HTTP observed while TLS is required");
                }
                for reason in reasons {
                    if rows.len() >= 5000 {
                        return rows;
                    }
                    let key = operations::hash(
                        format!("{}:{}:{}:{reason}", b.id, host, service.port).as_bytes(),
                    );
                    rows.push(json!({"key":key,"rule_id":b.id,"rule":b.name,"revision":b.revision,"host":host,"port":service.port,"state":"drift","reason":reason,"task_id":t.id,"observed_at":stamp,"stale":now().saturating_sub(stamp)>86400}));
                    count += 1;
                }
                if b.require_tls
                    && service.web_pages.is_empty()
                    && service.fingerprint.certificate.is_none()
                {
                    rows.push(json!({"rule_id":b.id,"rule":b.name,"host":host,"port":service.port,"state":"unknown","reason":"No positive TLS or cleartext web evidence","task_id":t.id,"observed_at":stamp}));
                    count += 1;
                }
            }
            if count == 0 {
                rows.push(json!({"rule_id":b.id,"rule":b.name,"host":host,"state":if !a.services.iter().any(|s|s.protocol.eq_ignore_ascii_case("tcp")){"unknown"}else{"no_observed_drift"},"reason":"Evaluated recorded positive services only; unobserved ports and stale data do not establish compliance","task_id":t.id,"observed_at":stamp,"stale":now().saturating_sub(stamp)>86400}));
            }
            if rows.len() >= 5000 {
                return rows;
            }
        }
    }
    rows
}
fn drift_key(row: &Value) -> String {
    operations::hash(format!("{}:{}:{}", row["key"], row["revision"], row["task_id"]).as_bytes())
}
pub fn needs_maintenance(w: &Workspace, time: u64) -> bool {
    if w.assurance
        .coverage
        .keys()
        .any(|key| !w.tasks.iter().any(|t| &t.id == key))
    {
        return true;
    }
    for (key, previous) in &w.assurance.escalations {
        if w.operations
            .cases
            .get(key)
            .is_none_or(|c| deadline(&w.assurance.sla, c) != previous.deadline)
        {
            return true;
        }
    }
    if w.assurance.sla.enabled
        && w.operations.cases.values().any(|c| {
            let due = deadline(&w.assurance.sla, c);
            if due == 0 || time < due {
                return false;
            }
            let level =
                (1 + time.saturating_sub(due) / (w.assurance.sla.repeat_hours * 3600)).min(3);
            w.assurance
                .escalations
                .get(&c.key)
                .is_none_or(|v| v.deadline != due || v.level < level)
        })
    {
        return true;
    }
    drift(w)
        .iter()
        .filter(|r| r["state"] == "drift")
        .map(drift_key)
        .collect::<BTreeSet<_>>()
        != w.assurance.drift_notified
}
pub fn maintenance(w: &mut Workspace, time: u64) {
    let progress = w
        .operations
        .cases
        .values()
        .filter_map(|c| {
            let due = deadline(&w.assurance.sla, c);
            (due > 0).then(|| {
                (
                    c.key.clone(),
                    due,
                    c.host.clone(),
                    c.task_id.clone(),
                    c.severity.clone(),
                )
            })
        })
        .collect::<Vec<_>>();
    let active = progress
        .iter()
        .map(|(key, due, _, _, _)| (key.clone(), *due))
        .collect::<BTreeMap<_, _>>();
    w.assurance
        .escalations
        .retain(|key, progress| active.get(key) == Some(&progress.deadline));
    for (key, due, host, task, severity) in progress {
        if time < due {
            continue;
        }
        let level = (1 + time.saturating_sub(due) / (w.assurance.sla.repeat_hours * 3600)).min(3);
        let previous = w.assurance.escalations.get(&key);
        if previous.is_some_and(|v| v.deadline == due && v.level >= level) {
            continue;
        }
        let title = w
            .operations
            .cases
            .get(&key)
            .map(|c| c.title.chars().take(240).collect::<String>())
            .unwrap_or_default();
        operations::emit(
            w,
            if level == 1 {
                "sla_breached"
            } else {
                "sla_escalated"
            },
            &severity,
            format!("Finding {key} · {title}: overdue since {due}; escalation level {level}"),
            &task,
            &host,
            format!("{key}:{due}:{level}"),
        );
        w.assurance.escalations.insert(
            key,
            Escalation {
                deadline: due,
                level,
            },
        );
    }
    let rows = drift(w);
    let live = rows
        .iter()
        .filter(|r| r["state"] == "drift")
        .map(drift_key)
        .collect::<BTreeSet<_>>();
    // Retain deduplication for active recorded evidence, independently of alert eviction.
    w.assurance.drift_notified.retain(|key| live.contains(key));
    for row in rows.into_iter().filter(|r| r["state"] == "drift") {
        let key = drift_key(&row);
        if w.assurance.drift_notified.contains(&key) {
            continue;
        }
        operations::emit(
            w,
            "baseline_drift",
            "medium",
            row["reason"]
                .as_str()
                .unwrap_or("Recorded policy drift")
                .into(),
            row["task_id"].as_str().unwrap_or(""),
            row["host"].as_str().unwrap_or(""),
            key.clone(),
        );
        w.assurance.drift_notified.insert(key);
    }
    let ids = w
        .tasks
        .iter()
        .map(|t| t.id.as_str())
        .collect::<BTreeSet<_>>();
    w.assurance
        .coverage
        .retain(|key, _| ids.contains(key.as_str()));
}
fn observed(w: &Workspace) -> BTreeMap<String, (String, u64, usize)> {
    let mut out = BTreeMap::new();
    let mut insert = |host: &str, task: &Task, stamp: u64, count: usize| {
        if let Ok(target) = crate::targets::Target::parse(host)
            && out
                .get(&target.host)
                .is_none_or(|(_, time, _)| stamp > *time)
        {
            out.insert(target.host, (task.id.clone(), stamp, count));
        }
    };
    for task in &w.tasks {
        let stamp = task.finished_at.unwrap_or(task.created_at);
        for a in &task.assets {
            if a.services.iter().any(|s| s.is_endpoint())
                || a.discovery
                    .host_checks
                    .iter()
                    .any(|c| c.status == "observed")
                || a.discovery.udp.iter().any(|p| p.status == "responded")
                || a.discovery
                    .ping
                    .as_ref()
                    .is_some_and(|p| p.status == "responded")
            {
                insert(
                    &a.host,
                    task,
                    stamp,
                    a.services.iter().filter(|s| s.is_endpoint()).count(),
                );
            }
        }
        if let Some(run) = w.assurance.coverage.get(&task.id) {
            for (host, result) in &run.hosts {
                let responded = result.responded.len()
                    + result
                        .udp
                        .iter()
                        .filter(|row| row.status == "responded")
                        .count();
                if responded > 0 {
                    let timestamp = if run.finished_at > 0 {
                        run.finished_at
                    } else {
                        run.started_at
                    };
                    insert(host, task, timestamp, responded);
                }
            }
        }
    }
    out
}
pub fn reconcile(w: &Workspace, inventory: &[ExpectedAsset]) -> Value {
    let time = now();
    let observed = observed(w);
    let (evidence, scopes) = if inventory.is_empty() {
        Default::default()
    } else {
        inventory_evidence(w)
    };
    let profiles = w
        .operations
        .assets
        .iter()
        .map(|p| (p.id.as_str(), p))
        .collect::<BTreeMap<_, _>>();
    let mut alias_profiles: BTreeMap<&str, Vec<&operations::AssetProfile>> = BTreeMap::new();
    for p in &w.operations.assets {
        for a in &p.aliases {
            alias_profiles.entry(a).or_default().push(p);
        }
    }
    let mut expected = BTreeSet::new();
    let rows=inventory.iter().map(|entry|{
        let mut names=entry.addresses.clone();let linked=profiles.get(entry.profile_id.as_str());
        if let Some(p)=linked{names.extend(p.aliases.clone());}names.sort();names.dedup();expected.extend(names.clone());
        let found=names.iter().filter_map(|host|observed.get(host).map(|v|json!({"host":host,"task_id":v.0,"observed_at":v.1,"services":v.2,"stale":now().saturating_sub(v.1)>86400}))).collect::<Vec<_>>();
        let matched=names.iter().flat_map(|host|alias_profiles.get(host.as_str()).into_iter().flatten().map(|p|(p.id.as_str(),*p))).collect::<BTreeMap<_,_>>();
        let suggestions=matched.values().map(|p|json!({"id":p.id,"name":p.name})).collect::<Vec<_>>();
        let latest = names.iter().filter_map(|host|observed.get(host)).max_by_key(|(id, stamp, _)|(*stamp,id));
        let coverage = inventory_coverage(&names, matched.len()>1, latest, &evidence, &scopes, time);
        json!({"entry":entry,"observations":found,"profiles":suggestions,"state":if matched.len()>1{"ambiguous"}else if found.is_empty(){"not_observed"}else if linked.is_none(){"unmapped"}else{"observed"},"coverage":coverage})
    }).collect::<Vec<_>>();
    let extras=observed.into_iter().filter(|(host,_)|!expected.contains(host)).map(|(host,(task,time,count))|json!({"host":host,"task_id":task,"observed_at":time,"services":count,"owner":alias_profiles.get(host.as_str()).and_then(|v|v.first()).map(|p|p.owner.as_str()).unwrap_or(""),"stale":now().saturating_sub(time)>86400})).collect::<Vec<_>>();
    json!({"rows":rows,"unexpected":extras,"freshness_days":INVENTORY_FRESHNESS_SECONDS / 86400})
}
pub fn snapshot(w: &Workspace) -> Value {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for host in w
        .operations
        .alerts
        .iter()
        .map(|a| a.host.as_str())
        .chain(w.operations.cases.values().map(|c| c.host.as_str()))
    {
        if let Ok(target) = crate::targets::Target::parse(host) {
            *counts.entry(target.host).or_default() += 1;
        }
    }
    let suggestions=w.operations.assets.iter().map(|p|json!({"profile_id":p.id,"name":p.name,"hosts":p.aliases,"evidence_count":p.aliases.iter().map(|a|counts.get(a).copied().unwrap_or(0)).sum::<usize>(),"basis":"Explicit profile aliases; no inferred causality"})).collect::<Vec<_>>();
    let drift = drift(w);
    json!({"profiles":w.operations.assets,"policy":w.assurance.policy,"sla":w.assurance.sla,"sla_summary":sla_summary(w,&w.assurance.sla,now()),"investigations":w.assurance.investigations,"suggestions":suggestions,"baselines":w.assurance.baselines,"drift_truncated":drift.len()>=5000,"drift":drift,"inventory":reconcile(w,&w.assurance.inventory),"coverage_runs":w.assurance.coverage.iter().map(|(id,r)|json!({"task_id":id,"started_at":r.started_at,"recorded":r.recorded,"truncated":r.truncated})).collect::<Vec<_>>(),"now":now()})
}
// RFC 4180 comma CSV: quoted commas/newlines and escaped double quotes are supported.
fn csv(text: &str) -> Result<Vec<Vec<String>>, String> {
    if text.len() > 1048576 {
        return Err("CSV exceeds 1 MiB".into());
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut rows = vec![];
    let (mut row, mut field) = (vec![], String::new());
    let (mut quoted, mut closed) = (false, false);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    quoted = false;
                    closed = true;
                }
            } else {
                field.push(c);
            }
            continue;
        }
        match c {
            '"' if field.is_empty() && !closed => quoted = true,
            ',' => {
                row.push(std::mem::take(&mut field));
                closed = false;
            }
            '\n' | '\r' => {
                if c == '\r' && chars.peek() == Some(&'\n') {
                    chars.next();
                }
                row.push(std::mem::take(&mut field));
                if row.iter().any(|v| !v.trim().is_empty()) {
                    rows.push(std::mem::take(&mut row));
                } else {
                    row.clear();
                }
                closed = false;
                if rows.len() > 10001 {
                    return Err("CSV exceeds 10000 data rows".into());
                }
            }
            _ if closed || c == '"' => return Err("Invalid CSV quoting".into()),
            _ => field.push(c),
        }
    }
    if quoted {
        return Err("Unclosed CSV quoted field".into());
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    Ok(rows)
}
fn inventory_csv(text: &str) -> Result<Vec<ExpectedAsset>, String> {
    let mut rows = csv(text)?.into_iter();
    let header = rows
        .next()
        .ok_or("CSV is empty")?
        .into_iter()
        .map(|v| v.trim().to_lowercase())
        .collect::<Vec<_>>();
    let allowed = [
        "external_id",
        "name",
        "address",
        "owner",
        "environment",
        "criticality",
        "exposure",
    ];
    if !["external_id", "name", "address"]
        .iter()
        .all(|h| header.iter().any(|v| v == h))
        || header.iter().any(|h| !allowed.contains(&h.as_str()))
        || header.iter().collect::<BTreeSet<_>>().len() != header.len()
    {
        return Err("CSV requires unique external_id,name,address headers; optional: owner,environment,criticality,exposure".into());
    }
    let mut out: BTreeMap<String, ExpectedAsset> = BTreeMap::new();
    for (index, row) in rows.enumerate() {
        if row.len() != header.len() {
            return Err(format!(
                "CSV row {} has an incorrect column count",
                index + 2
            ));
        }
        let get = |key: &str, default: &str| {
            header
                .iter()
                .position(|h| h == key)
                .map(|i| row[i].trim())
                .filter(|v| !v.is_empty())
                .unwrap_or(default)
                .to_owned()
        };
        let value = ExpectedAsset {
            external_id: get("external_id", ""),
            name: get("name", ""),
            addresses: vec![crate::targets::valid_host(&get("address", ""))?],
            owner: get("owner", ""),
            environment: get("environment", "unknown"),
            criticality: get("criticality", "normal"),
            exposure: get("exposure", "unknown"),
            profile_id: String::new(),
        };
        if let Some(old) = out.get_mut(&value.external_id) {
            if old.name != value.name
                || old.owner != value.owner
                || old.environment != value.environment
                || old.criticality != value.criticality
                || old.exposure != value.exposure
            {
                return Err("Rows sharing an external_id must have identical context".into());
            }
            old.addresses.extend(value.addresses);
        } else {
            out.insert(value.external_id.clone(), value);
        }
    }
    let rows = out.into_values().collect::<Vec<_>>();
    if rows.is_empty() {
        return Err("CSV has no data rows".into());
    }
    validate_inventory(&rows)?;
    Ok(rows)
}
fn inventory_preview(w: &Workspace, text: &str, mode: &str) -> Result<Value, String> {
    if !["upsert", "replace"].contains(&mode) {
        return Err("Invalid inventory import mode".into());
    }
    let mut imported = inventory_csv(text)?;
    for entry in &mut imported {
        if let Some(old) = w
            .assurance
            .inventory
            .iter()
            .find(|e| e.external_id == entry.external_id)
        {
            entry.profile_id = old.profile_id.clone();
        }
    }
    let imported_count = imported.len();
    if mode == "upsert" {
        for old in &w.assurance.inventory {
            if !imported.iter().any(|r| r.external_id == old.external_id) {
                imported.push(old.clone());
            }
        }
    }
    validate_inventory(&imported)?;
    let digest = operations::hash(
        serde_json::to_string(&json!([
            text,
            mode,
            w.assurance.inventory,
            w.operations.assets,
            observed(w)
        ]))
        .unwrap()
        .as_bytes(),
    );
    Ok(
        json!({"sha256":digest,"imported":imported_count,"total_after":imported.len(),"entries":imported,"reconciliation":reconcile(w,&imported)}),
    )
}
fn history(items: &mut Vec<CaseEvent>, action: &str, note: &str) {
    items.push(CaseEvent {
        timestamp: now(),
        action: action.into(),
        note: note.into(),
    });
    if items.len() > 128 {
        items.remove(0);
    }
}
pub fn mutate(db: &mut Store, action: &str, value: Value) -> Result<Value, String> {
    match action {
        "policy" => {
            if !db.active_tasks.is_empty()
                || db
                    .workspace
                    .tasks
                    .iter()
                    .any(|t| ["running", "paused"].contains(&t.status.as_str()))
                || db
                    .workspace
                    .operations
                    .verifications
                    .iter()
                    .any(|v| v.status == "running")
            {
                return Err(
                    "Stop active scans/verifications before changing the central policy".into(),
                );
            }
            let mut p: crate::scan_policy::Policy =
                serde_json::from_value(value).map_err(|e| e.to_string())?;
            p.revision = db.workspace.assurance.policy.revision.saturating_add(1);
            crate::scan_policy::validate(&p)?;
            db.workspace.assurance.policy = p;
            db.event("Central scan policy updated".into());
        }
        "policy-preview" => {
            let p: crate::scan_policy::Policy =
                serde_json::from_value(value["policy"].clone()).map_err(|e| e.to_string())?;
            crate::scan_policy::validate(&p)?;
            let hosts =
                crate::targets::expand(value["targets"].as_str().ok_or("Enter preview targets")?)?;
            let ports = parse_ports(value["ports"].as_str().unwrap_or("443"))?;
            let result = crate::scan_policy::check(
                &p,
                &hosts,
                &ports,
                &Default::default(),
                false,
                false,
                Some(now()),
            );
            return Ok(
                json!({"allowed":result.is_ok(),"targets":hosts.len(),"reason":result.err().unwrap_or_else(||"Native scan is allowed by the draft policy".into())}),
            );
        }
        "sla-preview" => {
            let sla: Sla = serde_json::from_value(value).map_err(|e| e.to_string())?;
            validate_sla(&sla)?;
            return Ok(sla_summary(&db.workspace, &sla, now()));
        }
        "sla" => {
            let sla: Sla = serde_json::from_value(value).map_err(|e| e.to_string())?;
            validate_sla(&sla)?;
            db.workspace.assurance.sla = sla;
            db.event("Finding SLA policy updated".into());
        }
        "investigation" => {
            let mut i: Investigation =
                serde_json::from_value(value.clone()).map_err(|e| e.to_string())?;
            i.hosts = i
                .hosts
                .into_iter()
                .map(|h| crate::targets::valid_host(h.trim()))
                .collect::<Result<Vec<_>, _>>()?;
            i.hosts.sort();
            i.hosts.dedup();
            let previous = db
                .workspace
                .assurance
                .investigations
                .iter()
                .find(|p| p.id == i.id)
                .cloned();
            if i.id.is_empty() {
                i.id = operations::id("investigation");
            }
            i.created_at = previous.as_ref().map_or(now(), |p| p.created_at);
            i.updated_at = now();
            i.history = previous
                .as_ref()
                .map(|p| p.history.clone())
                .unwrap_or_default();
            i.evidence = previous.map(|p| p.evidence).unwrap_or_default();
            if value["collect"].as_bool().unwrap_or(false) {
                for e in collect(&db.workspace, &i.hosts) {
                    if i.evidence.len() < 200
                        && !i.evidence.iter().any(|old| {
                            old.kind == e.kind
                                && old.id == e.id
                                && old.task_id == e.task_id
                                && old.timestamp == e.timestamp
                        })
                    {
                        i.evidence.push(e);
                    }
                }
            }
            history(
                &mut i.history,
                "updated",
                "Operator reviewed investigation context and evidence references",
            );
            db.workspace
                .assurance
                .investigations
                .retain(|p| p.id != i.id);
            let id = i.id.clone();
            db.workspace.assurance.investigations.push(i);
            validate(&db.workspace.assurance)?;
            return Ok(json!({"id":id}));
        }
        "baseline" => {
            let mut b: Baseline = serde_json::from_value(value).map_err(|e| e.to_string())?;
            if b.id.is_empty() {
                b.id = operations::id("baseline");
            }
            if !b.profile_id.is_empty()
                && !db
                    .workspace
                    .operations
                    .assets
                    .iter()
                    .any(|p| p.id == b.profile_id)
            {
                return Err("Selected profile does not exist".into());
            }
            if !b.target.is_empty() {
                b.target = crate::targets::valid_host(&b.target)?;
            }
            b.revision = db
                .workspace
                .assurance
                .baselines
                .iter()
                .find(|p| p.id == b.id)
                .map_or(1, |p| p.revision.saturating_add(1));
            db.workspace.assurance.baselines.retain(|p| p.id != b.id);
            let id = b.id.clone();
            db.workspace.assurance.baselines.push(b);
            validate(&db.workspace.assurance)?;
            return Ok(json!({"id":id}));
        }
        "baseline-delete" => {
            let id = value["id"].as_str().ok_or("Missing baseline")?;
            db.workspace.assurance.baselines.retain(|b| b.id != id);
        }
        "inventory-preview" => {
            return inventory_preview(
                &db.workspace,
                value["csv"].as_str().ok_or("Missing CSV")?,
                value["mode"].as_str().unwrap_or("upsert"),
            );
        }
        "inventory-import" => {
            let preview = inventory_preview(
                &db.workspace,
                value["csv"].as_str().ok_or("Missing CSV")?,
                value["mode"].as_str().unwrap_or("upsert"),
            )?;
            if preview["sha256"] != value["sha256"] {
                return Err("Inventory/profile state changed; review a fresh CSV preview".into());
            }
            db.workspace.assurance.inventory =
                serde_json::from_value(preview["entries"].clone()).map_err(|e| e.to_string())?;
            db.event("Expected inventory imported after reviewed preview".into());
        }
        "inventory-link" => {
            let id = value["external_id"]
                .as_str()
                .ok_or("Missing expected asset")?;
            let entry = db
                .workspace
                .assurance
                .inventory
                .iter()
                .find(|e| e.external_id == id)
                .cloned()
                .ok_or("Expected asset not found")?;
            let profile = if value["create"].as_bool().unwrap_or(false) {
                if entry
                    .addresses
                    .iter()
                    .any(|h| operations::profile_for(&db.workspace.operations, h).is_some())
                {
                    return Err("An expected address already belongs to a profile; select or review that identity first".into());
                }
                let profile = operations::AssetProfile {
                    id: operations::id("asset"),
                    name: entry.name.clone(),
                    aliases: entry.addresses.clone(),
                    owner: entry.owner.clone(),
                    environment: entry.environment.clone(),
                    criticality: entry.criticality.clone(),
                    exposure: entry.exposure.clone(),
                    ..Default::default()
                };
                let id = profile.id.clone();
                db.workspace.operations.assets.push(profile);
                id
            } else {
                let id = value["profile_id"].as_str().ok_or("Select a profile")?;
                if !db.workspace.operations.assets.iter().any(|p| p.id == id) {
                    return Err("Profile not found".into());
                }
                if entry.addresses.iter().any(|h| {
                    operations::profile_for(&db.workspace.operations, h).is_some_and(|p| p.id != id)
                }) {
                    return Err(
                        "Alias ownership conflicts; merge/split profiles explicitly first".into(),
                    );
                }
                let p = db
                    .workspace
                    .operations
                    .assets
                    .iter_mut()
                    .find(|p| p.id == id)
                    .unwrap();
                p.aliases.extend(entry.addresses.clone());
                p.aliases.sort();
                p.aliases.dedup();
                history(
                    &mut p.history,
                    "inventory_link",
                    "Operator linked expected inventory aliases",
                );
                id.into()
            };
            db.workspace
                .assurance
                .inventory
                .iter_mut()
                .find(|e| e.external_id == id)
                .unwrap()
                .profile_id = profile;
            operations::validate(&db.workspace.operations)?;
        }
        _ => return Err("Unknown assurance action".into()),
    }
    Ok(json!({"ok":true}))
}
