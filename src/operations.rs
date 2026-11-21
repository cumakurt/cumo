// SPDX-License-Identifier: AGPL-3.0-only
//! Persistent local operations. Network delivery and verification are separate workers.
mod closure;
use crate::{
    model::*,
    store::{Store, now},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

mod identity;

mod remediation;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Operations {
    pub monitors: Vec<Monitor>,
    pub cases: BTreeMap<String, Case>,
    pub assets: Vec<AssetProfile>,
    pub alerts: Vec<Alert>,
    pub webhooks: Vec<Webhook>,
    pub deliveries: Vec<Delivery>,
    pub verifications: Vec<Verification>,
    pub backup: BackupPolicy,
    pub processed: BTreeMap<String, String>,
    pub task_monitors: BTreeMap<String, String>,
    pub error: Option<String>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Monitor {
    pub id: String,
    pub name: String,
    /// What a run starts: `task` for a workspace scan, `smb` for a standalone
    /// SMB scan. Older records without this field are task monitors.
    #[serde(default = "default_monitor_source")]
    pub source: String,
    pub source_task: String,
    pub enabled: bool,
    pub interval_seconds: u64,
    pub next_run: u64,
    pub window_start: u8,
    pub window_end: u8,
    pub last_task: Option<String>,
    pub last_run: u64,
    pub error: Option<String>,
    /// SMB scan used as the template for each recurring run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smb_scan_id: Option<String>,
    /// Comparison strategy. Currently only `previous`, which compares against
    /// the last successfully completed run (or the template on first run).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smb_compare_to: Option<String>,
    /// Scan id used as the baseline for the next comparison.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smb_baseline_id: Option<String>,
    /// Scan started by this monitor that has not been compared yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smb_last_scan: Option<String>,
    /// Human-readable result of the last comparison.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smb_last_summary: Option<String>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Case {
    pub key: String,
    pub task_id: String,
    pub finding_id: String,
    /// Where the case came from: `task` for a workspace scan finding, `smb`
    /// for a finding bridged from the standalone SMB scanner.
    #[serde(default = "default_case_source")]
    pub source: String,
    /// SMB scan record that produced the finding. Retained after a scan is
    /// deleted so the reference can be shown as removed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub smb_scan_id: Option<String>,
    /// Stable SMB finding identity (`smb-file` or `smb-access` plus host,
    /// share and path or rule). Survives scan deletion and new scan ids.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub smb_finding_key: Option<String>,
    /// True once the referenced SMB scan record no longer exists.
    #[serde(skip_serializing_if = "is_false")]
    pub smb_source_removed: bool,
    pub host: String,
    pub port: u16,
    pub title: String,
    pub severity: String,
    pub evidence_class: String,
    pub confidence: String,
    pub known_exploited: bool,
    #[serde(default)]
    pub epss_score: Option<f32>,
    #[serde(default)]
    pub epss_percentile: Option<f32>,
    pub first_seen: u64,
    pub last_seen: u64,
    /// Timestamp of the observed evidence used to resolve this case.
    #[serde(skip_serializing_if = "is_zero")]
    pub verified_through: u64,
    pub state: String,
    pub assignee: String,
    pub due_at: u64,
    pub rationale: String,
    pub expires_at: u64,
    pub history: Vec<CaseEvent>,
    pub ticket: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub remediation_change: String,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CaseEvent {
    pub timestamp: u64,
    pub action: String,
    pub note: String,
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn default_case_source() -> String {
    "task".into()
}

fn default_monitor_source() -> String {
    "task".into()
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AssetProfile {
    pub id: String,
    pub name: String,
    pub aliases: Vec<String>,
    pub owner: String,
    pub environment: String,
    pub criticality: String,
    pub exposure: String,
    pub notes: String,
    pub history: Vec<CaseEvent>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Alert {
    pub id: String,
    pub timestamp: u64,
    pub kind: String,
    pub severity: String,
    pub summary: String,
    pub task_id: String,
    pub host: String,
    pub acknowledged: bool,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Webhook {
    pub id: String,
    pub name: String,
    pub url: String,
    pub enabled: bool,
    pub kinds: Vec<String>,
    pub minimum_severity: String,
    pub signing_key_file: String,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Delivery {
    pub event: Option<Alert>,
    pub id: String,
    pub event_id: String,
    pub hook_id: String,
    pub status: String,
    pub attempts: u8,
    pub next_attempt: u64,
    pub last_error: Option<String>,
    pub http_status: Option<u16>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Verification {
    pub id: String,
    pub case_key: String,
    pub task_id: String,
    pub finding_id: String,
    pub host: String,
    pub port: u16,
    pub rule_id: String,
    pub status: String,
    pub requested_at: u64,
    pub finished_at: u64,
    pub previous_evidence: String,
    pub current_evidence: String,
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_task_id: Option<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub change_note: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct BackupPolicy {
    pub enabled: bool,
    pub interval_seconds: u64,
    pub keep: usize,
    pub key_file: String,
    pub last_attempt: u64,
    pub last_success: u64,
    pub error: Option<String>,
}
impl Default for BackupPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_seconds: 86400,
            keep: 7,
            key_file: String::new(),
            last_attempt: 0,
            last_success: 0,
            error: None,
        }
    }
}

pub fn id(prefix: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(1);
    format!(
        "{prefix}-{}-{}-{}",
        now(),
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    )
}
pub fn hash(bytes: &[u8]) -> String {
    crate::digest::sha256(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
pub fn finding_key(f: &Finding) -> String {
    hash(
        format!(
            "{}\0{}\0{}\0{}\0{}",
            f.host, f.port, f.rule_id, f.id, f.finding_type
        )
        .as_bytes(),
    )
}
pub fn severity_rank(s: &str) -> u8 {
    match s {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}
fn bounded(text: &str, max: usize) -> bool {
    text.len() <= max && !text.contains('\0')
}
pub(crate) fn event(history: &mut Vec<CaseEvent>, action: &str, note: &str, time: u64) {
    history.push(CaseEvent {
        timestamp: time,
        action: action.into(),
        note: note.chars().take(4000).collect(),
    });
    if history.len() > 128 {
        history.drain(..history.len() - 128);
    }
}
pub fn validate(o: &Operations) -> Result<(), String> {
    if o.monitors.len() > 100
        || o.cases.len() > 30000
        || o.assets.len() > 10000
        || o.alerts.len() > 1000
        || o.webhooks.len() > 20
        || o.deliveries.len() > 2000
        || o.verifications.len() > 500
    {
        return Err("Operations storage limit exceeded".into());
    }
    let mut aliases = BTreeSet::new();
    for a in &o.assets {
        if a.id.is_empty()
            || a.aliases.is_empty()
            || a.aliases.len() > 512
            || !bounded(&a.name, 200)
            || !bounded(&a.owner, 200)
            || !bounded(&a.notes, 8000)
            || !["unknown", "development", "test", "production"].contains(&a.environment.as_str())
            || !["normal", "important", "critical"].contains(&a.criticality.as_str())
            || !["unknown", "internal", "internet"].contains(&a.exposure.as_str())
        {
            return Err("Invalid asset profile".into());
        }
        for alias in &a.aliases {
            crate::targets::Target::parse(alias)?;
            if !aliases.insert(alias) {
                return Err("An alias may belong to only one asset profile".into());
            }
        }
    }
    for m in &o.monitors {
        let source_valid = match m.source.as_str() {
            "task" => !m.source_task.is_empty(),
            "smb" => {
                m.smb_scan_id
                    .as_deref()
                    .is_some_and(|id| !id.is_empty() && id.len() <= 64)
                    && m.smb_compare_to
                        .as_deref()
                        .is_none_or(|value| value == "previous")
                    && m.smb_baseline_id
                        .as_deref()
                        .is_none_or(|id| !id.is_empty() && id.len() <= 64)
                    && m.smb_last_scan
                        .as_deref()
                        .is_none_or(|id| !id.is_empty() && id.len() <= 64)
                    && m.smb_last_summary
                        .as_deref()
                        .is_none_or(|text| bounded(text, 8000))
            }
            _ => false,
        };
        if m.id.is_empty()
            || !source_valid
            || m.name.trim().is_empty()
            || m.name.len() > 120
            || !(900..=31_536_000).contains(&m.interval_seconds)
            || m.window_start > 23
            || m.window_end > 23
        {
            return Err(
                "Monitor needs a name, a source, a 15 minute–365 day interval and UTC hours 0–23"
                    .into(),
            );
        }
    }
    for (key, c) in &o.cases {
        if key != &c.key
            || key.len() != 64
            || !["task", "smb"].contains(&c.source.as_str())
            || !bounded(&c.assignee, 200)
            || !bounded(&c.rationale, 4000)
            || !bounded(&c.ticket, 1000)
            || c.smb_scan_id.as_deref().is_some_and(|id| !bounded(id, 128))
            || c.smb_finding_key
                .as_deref()
                .is_some_and(|identity| !bounded(identity, 4096))
            || (c.source == "smb" && c.smb_finding_key.is_none())
            || !remediation::valid_change(&c.remediation_change)
            || c.history.len() > 128
            || ![
                "open",
                "reviewed",
                "accepted",
                "resolved",
                "false_positive",
                "not_applicable",
            ]
            .contains(&c.state.as_str())
        {
            return Err("Invalid finding case".into());
        }
    }
    for h in &o.webhooks {
        validate_hook(h)?;
    }
    let b = &o.backup;
    if !(900..=31_536_000).contains(&b.interval_seconds)
        || !(1..=90).contains(&b.keep)
        || !bounded(&b.key_file, 4096)
    {
        return Err("Invalid backup policy".into());
    }
    Ok(())
}
pub fn validate_hook(h: &Webhook) -> Result<(), String> {
    if h.name.trim().is_empty()
        || h.name.len() > 120
        || h.url.len() > 2048
        || !h.url.starts_with("https://")
        || h.url.bytes().any(|c| c.is_ascii_control())
        || h.url.contains(['@', '#', '\\', '"'])
        || h.kinds.iter().any(|s| !event_kinds().contains(&s.as_str()))
        || !["info", "low", "medium", "high", "critical"].contains(&h.minimum_severity.as_str())
        || !bounded(&h.signing_key_file, 4096)
    {
        return Err("Webhook requires a printable HTTPS URL without credentials/fragment and valid event filters".into());
    }
    let authority = h.url[8..].split(['/', '?']).next().unwrap_or("");
    if authority.is_empty() || authority.starts_with('-') {
        return Err("Invalid webhook host".into());
    }
    Ok(())
}
pub fn event_kinds() -> &'static [&'static str] {
    &[
        "service_added",
        "service_changed",
        "service_missing",
        "finding_added",
        "certificate_changed",
        "certificate_expiring",
        "scan_failed",
        "decision_expired",
        "case_updated",
        "verification_finished",
        "sla_breached",
        "sla_escalated",
        "baseline_drift",
    ]
}
pub fn public(o: &Operations) -> Value {
    let mut v = json!(o);
    if let Some(hooks) = v["webhooks"].as_array_mut() {
        for hook in hooks {
            let configured = hook["url"].as_str().is_some_and(|s| !s.is_empty());
            hook["url"] = json!("");
            hook["configured"] = json!(configured);
        }
    }
    v
}
pub fn profile_for<'a>(o: &'a Operations, host: &str) -> Option<&'a AssetProfile> {
    o.assets
        .iter()
        .find(|a| a.aliases.iter().any(|v| v == host))
}

/// Shared case projection for the operations snapshot and the SMB scan view.
pub(crate) fn case_view(w: &Workspace, c: &Case, time: u64) -> Value {
    let mut v = json!(c);
    v["priority"] = priority(&w.operations, c);
    v["sla"] = crate::assurance::sla_case(w, c, time);
    v
}

/// Mark the cases opened from a deleted SMB scan. The case, its decision and
/// its stable finding identity are preserved; only the source reference is
/// flagged as removed.
pub(crate) fn smb_source_removed(o: &mut Operations, scan_id: &str, time: u64) {
    for c in o.cases.values_mut().filter(|c| {
        c.source == "smb" && c.smb_scan_id.as_deref() == Some(scan_id) && !c.smb_source_removed
    }) {
        c.smb_source_removed = true;
        event(
            &mut c.history,
            "source_removed",
            "SMB scan record was deleted; the case and its finding identity are retained",
            time,
        );
    }
}
pub fn priority(o: &Operations, c: &Case) -> Value {
    let p = profile_for(o, &c.host);
    let mut reasons = vec![];
    let severity = severity_rank(&c.severity) as u32 * 10;
    reasons.push(format!("Recorded severity {}: +{severity}", c.severity));
    let mut score = severity;
    if c.known_exploited {
        score += 20;
        reasons.push("CISA KEV reference: +20 (not proof of exploitation)".into());
    }
    if let Some(percentile) = c.epss_percentile {
        let boost = if percentile >= 0.95 {
            15
        } else if percentile >= 0.90 {
            10
        } else if percentile >= 0.75 {
            5
        } else {
            0
        };
        if boost > 0 {
            score += boost;
            reasons.push(format!(
                "FIRST EPSS percentile {percentile:.3}: +{boost} (triage signal, not exploit proof)"
            ));
        }
    }
    if let Some(p) = p {
        if p.criticality == "critical" {
            score += 20;
            reasons.push("Operator-declared critical asset: +20".into());
        } else if p.criticality == "important" {
            score += 10;
            reasons.push("Operator-declared important asset: +10".into());
        }
        if p.environment == "production" {
            score += 10;
            reasons.push("Operator-declared production: +10".into());
        }
        if p.exposure == "internet" {
            score += 10;
            reasons.push("Operator-declared internet exposure: +10".into());
        }
    }
    if c.evidence_class == "version_match_candidate" {
        reasons
            .push("Version-only candidate; installed build/backports require verification".into());
    } else {
        reasons.push(format!(
            "Evidence class: {}; confidence: {}",
            c.evidence_class, c.confidence
        ));
    }
    json!({"score":score,"factors":reasons,"operator_context":p,"meaning":"Transparent work ordering, not exploit probability","active":!["resolved","accepted","false_positive","not_applicable"].contains(&c.state.as_str())})
}
pub(crate) fn emit(
    w: &mut Workspace,
    kind: &str,
    severity: &str,
    summary: String,
    task: &str,
    host: &str,
    key: String,
) {
    let event_id = hash(format!("{kind}\0{key}").as_bytes());
    if w.operations.alerts.iter().any(|a| a.id == event_id) {
        return;
    }
    let alert = Alert {
        id: event_id.clone(),
        timestamp: now(),
        kind: kind.into(),
        severity: severity.into(),
        summary,
        task_id: task.into(),
        host: host.into(),
        acknowledged: false,
    };
    enqueue(&mut w.operations, &alert);
    w.operations.alerts.insert(0, alert);
    w.operations.alerts.truncate(1000);
}
pub(crate) fn enqueue(o: &mut Operations, alert: &Alert) {
    let hooks = o
        .webhooks
        .iter()
        .filter(|h| {
            h.enabled
                && (h.kinds.is_empty() || h.kinds.iter().any(|k| k == &alert.kind))
                && severity_rank(&alert.severity) >= severity_rank(&h.minimum_severity)
        })
        .map(|h| h.id.clone())
        .collect::<Vec<_>>();
    for hook_id in hooks {
        if o.deliveries.len() >= 2000 {
            if let Some(index) = o
                .deliveries
                .iter()
                .position(|d| ["delivered", "failed", "cancelled"].contains(&d.status.as_str()))
            {
                o.deliveries.remove(index);
            } else {
                o.error=Some("Webhook outbox is full; a new event could not be queued. Resolve pending deliveries before adding subscriptions.".into());
                continue;
            }
        }
        o.deliveries.push(Delivery {
            event: Some(alert.clone()),
            id: id("delivery"),
            event_id: alert.id.clone(),
            hook_id,
            status: "pending".into(),
            next_attempt: alert.timestamp,
            ..Default::default()
        });
    }
}
pub fn ingest(w: &mut Workspace, task: &Task, notify: bool) {
    let timestamp = task.finished_at.unwrap_or(task.created_at);
    for f in &task.findings {
        let key = finding_key(f);
        let fresh = !w.operations.cases.contains_key(&key);
        if fresh && w.operations.cases.len() >= 30000 {
            w.operations.error = Some("Work queue limit (30000) reached; additional findings remain available in scan evidence".into());
            continue;
        }
        let c = w
            .operations
            .cases
            .entry(key.clone())
            .or_insert_with(|| Case {
                key: key.clone(),
                source: "task".into(),
                state: f.status.clone(),
                first_seen: timestamp,
                ..Default::default()
            });
        if timestamp < c.last_seen || (c.verified_through > 0 && timestamp <= c.verified_through) {
            continue;
        }
        let reopened =
            !fresh && timestamp > c.last_seen && c.state == "resolved" && f.status == "open";
        if reopened {
            c.state = "open".into();
            c.verified_through = 0;
            event(
                &mut c.history,
                "reopened",
                "Finding observed again after a resolved decision",
                timestamp,
            );
        }
        c.task_id = task.id.clone();
        c.finding_id = f.id.clone();
        c.host = f.host.clone();
        c.port = f.port;
        c.title = f.title.clone();
        c.severity = f.severity.clone();
        c.evidence_class = f.finding_type.clone();
        c.confidence = f.confidence.clone();
        c.known_exploited = f.known_exploited;
        c.epss_score = f.epss_score;
        c.epss_percentile = f.epss_percentile;
        c.last_seen = timestamp;
        if fresh {
            event(
                &mut c.history,
                "observed",
                &format!("Observed in {}", task.name),
                timestamp,
            );
        }
        if notify && (fresh || reopened) && severity_rank(&f.severity) >= 3 {
            emit(
                w,
                "finding_added",
                &f.severity,
                format!("{}:{} · {}", f.host, f.port, f.title),
                &task.id,
                &f.host,
                format!("{}:{key}", task.id),
            );
        }
    }
}
pub fn register_imports(w: &mut Workspace, tasks: &[Task]) {
    for task in tasks {
        ingest(w, task, false);
        w.operations
            .processed
            .insert(task.id.clone(), task_signature(task));
    }
}
/// Reset in-flight verification/delivery rows that never received a durable terminal status.
pub fn reclaim_interrupted_ops(w: &mut Workspace, reason: &str) {
    let time = now();
    for v in &mut w.operations.verifications {
        if v.status == "running" {
            v.status = "inconclusive".into();
            v.error = Some(reason.into());
            if v.finished_at == 0 {
                v.finished_at = time;
            }
        }
    }
    for d in &mut w.operations.deliveries {
        if d.status == "sending" {
            d.status = if d.attempts >= 5 { "failed" } else { "pending" }.into();
            d.last_error = Some(reason.into());
            d.next_attempt = time;
        }
    }
}

pub fn bootstrap(w: &mut Workspace) {
    let mut tasks = w.tasks.clone();
    tasks.sort_by_key(|t| t.finished_at.unwrap_or(t.created_at));
    for task in tasks {
        ingest(w, &task, false);
        w.operations
            .processed
            .insert(task.id.clone(), task_signature(&task));
    }
    reclaim_interrupted_ops(
        w,
        "Interrupted by restart; receiver may already have processed this event ID",
    );
}
fn task_signature(t: &Task) -> String {
    format!(
        "{}:{}:{}:{}",
        t.status,
        t.finished_at.unwrap_or(0),
        t.findings.len(),
        t.assets.len()
    )
}
pub fn completed(w: &mut Workspace, task_id: &str) {
    let Some(task) = w.tasks.iter().find(|t| t.id == task_id).cloned() else {
        return;
    };
    let signature = task_signature(&task);
    if w.operations.processed.get(task_id) == Some(&signature) {
        return;
    }
    w.operations
        .processed
        .insert(task_id.into(), signature.clone());
    ingest(w, &task, true);
    if task.status == "failed" {
        emit(
            w,
            "scan_failed",
            "medium",
            format!("Scan failed: {}", task.name),
            task_id,
            "",
            format!("{task_id}:{signature}"),
        );
        return;
    }
    if !["completed", "imported"].contains(&task.status.as_str()) {
        return;
    }
    let baseline = w
        .tasks
        .iter()
        .filter(|t| {
            t.id != task.id
                && ["completed", "imported"].contains(&t.status.as_str())
                && t.targets == task.targets
                && t.ports == task.ports
                && t.exclusions == task.exclusions
                && t.created_at <= task.created_at
        })
        .max_by_key(|t| t.finished_at.unwrap_or(t.created_at))
        .cloned();
    if let Some(old) = baseline
        && let Ok(diff) = crate::comparison::compare(&old, &task)
    {
        for s in diff.added_services {
            emit(
                w,
                "service_added",
                "medium",
                format!(
                    "New observed service: {}:{}/{} {}",
                    s.host, s.port, s.protocol, s.name
                ),
                task_id,
                &s.host,
                format!("{task_id}:{}:{}:{}", s.host, s.port, s.protocol),
            );
        }
        for s in diff.changed_services {
            emit(
                w,
                "service_changed",
                "low",
                format!(
                    "Service identity changed: {}:{}/{}",
                    s.host, s.port, s.protocol
                ),
                task_id,
                &s.host,
                format!("{task_id}:{}:{}:{}", s.host, s.port, s.protocol),
            );
        }
        for s in diff.missing_services {
            emit(
                w,
                "service_missing",
                "info",
                format!(
                    "No longer observed with matching coverage: {}:{}/{}",
                    s.host, s.port, s.protocol
                ),
                task_id,
                &s.host,
                format!("{task_id}:{}:{}:{}", s.host, s.port, s.protocol),
            );
        }
        for a in &task.assets {
            for s in &a.services {
                if let Some(cert) = &s.fingerprint.certificate {
                    let prior = old
                        .assets
                        .iter()
                        .find(|x| x.host == a.host)
                        .and_then(|x| x.services.iter().find(|x| x.port == s.port))
                        .and_then(|x| x.fingerprint.certificate.as_ref());
                    if prior.is_some_and(|p| p.sha256 != cert.sha256) {
                        emit(
                            w,
                            "certificate_changed",
                            "medium",
                            format!("Certificate changed: {}:{}", a.host, s.port),
                            task_id,
                            &a.host,
                            format!("{}:{}:{}", task_id, a.host, cert.sha256),
                        );
                    }
                }
            }
        }
    }
    // Persist operational decisions across new observations without overwriting their evidence.
    for t in &mut w.tasks {
        if t.id != task_id {
            continue;
        }
        for f in &mut t.findings {
            if let Some(c) = w.operations.cases.get(&finding_key(f))
                && ["accepted", "false_positive", "not_applicable"].contains(&c.state.as_str())
                && c.expires_at > now()
            {
                f.status = if c.state == "not_applicable" {
                    "not_applicable".into()
                } else {
                    "accepted".into()
                };
            }
        }
    }
}
pub fn needs_maintenance(w: &Workspace, time: u64) -> bool {
    w.operations.cases.values().any(|c| {
        ["accepted", "false_positive", "not_applicable"].contains(&c.state.as_str())
            && c.expires_at > 0
            && c.expires_at <= time
    }) || w.operations.monitors.iter().any(|m| {
        m.enabled
            && m.next_run <= time
            && in_window(time, m.window_start, m.window_end)
            && (w.tasks.len() < 200 || m.error.is_none())
            && !w.operations.task_monitors.iter().any(|(id, monitor)| {
                monitor == &m.id
                    && w.tasks.iter().any(|t| {
                        &t.id == id && ["queued", "running", "paused"].contains(&t.status.as_str())
                    })
            })
    }) || w.tasks.iter().any(|t| {
        ["completed", "failed", "imported"].contains(&t.status.as_str())
            && w.operations.processed.get(&t.id) != Some(&task_signature(t))
    }) || w
        .operations
        .processed
        .keys()
        .any(|id| !w.tasks.iter().any(|t| &t.id == id))
}
pub fn maintenance(w: &mut Workspace, time: u64) -> bool {
    let ids = w
        .tasks
        .iter()
        .map(|t| t.id.clone())
        .collect::<BTreeSet<_>>();
    w.operations.processed.retain(|id, _| ids.contains(id));
    w.operations.task_monitors.retain(|id, _| ids.contains(id));
    let expired = w
        .operations
        .cases
        .iter()
        .filter(|(_, c)| {
            ["accepted", "false_positive", "not_applicable"].contains(&c.state.as_str())
                && c.expires_at > 0
                && c.expires_at <= time
        })
        .map(|(key, _)| key.clone())
        .collect::<Vec<_>>();
    let mut changed = false;
    for key in expired {
        let c = w.operations.cases.get_mut(&key).unwrap();
        c.state = "open".into();
        c.expires_at = 0;
        event(
            &mut c.history,
            "decision_expired",
            "Decision expired; review reopened",
            time,
        );
        let host = c.host.clone();
        let task = c.task_id.clone();
        for t in &mut w.tasks {
            for f in &mut t.findings {
                if finding_key(f) == key {
                    f.status = "open".into();
                }
            }
        }
        emit(
            w,
            "decision_expired",
            "medium",
            "A time-limited finding decision expired".into(),
            &task,
            &host,
            format!("{key}:{time}"),
        );
        changed = true;
    }
    for index in 0..w.operations.monitors.len() {
        let m = w.operations.monitors[index].clone();
        // SMB monitors are started by the operations worker because launching a
        // scan needs the store and must never run while this lock is held.
        if m.source != "task" {
            continue;
        }
        if !m.enabled || m.next_run > time || !in_window(time, m.window_start, m.window_end) {
            continue;
        }
        let busy = w.operations.task_monitors.iter().any(|(task, monitor)| {
            monitor == &m.id
                && w.tasks.iter().any(|t| {
                    &t.id == task && ["queued", "running", "paused"].contains(&t.status.as_str())
                })
        });
        if busy {
            continue;
        }
        if w.tasks.len() >= 200 {
            w.operations.monitors[index].error =
                Some("Task retention limit reached; export/remove old scans".into());
            continue;
        }
        let Some(mut source) = w.tasks.iter().find(|t| t.id == m.source_task).cloned() else {
            w.operations.monitors[index].enabled = false;
            w.operations.monitors[index].error =
                Some("Source scan was removed; recreate the monitor".into());
            changed = true;
            continue;
        };
        if crate::desktop_import::is_imported_evidence(&source) {
            w.operations.monitors[index].enabled = false;
            w.operations.monitors[index].error =
                Some("Imported remote desktop evidence cannot be scheduled".into());
            changed = true;
            continue;
        }
        source.audit = Default::default();
        if let Err(error) = crate::scan_policy::task(&w.assurance.policy, &source, None) {
            w.operations.monitors[index].error = Some(error);
            w.operations.monitors[index].next_run = time.saturating_add(m.interval_seconds);
            changed = true;
            continue;
        }
        source.id = id("monitor-run");
        source.name = format!("{} · recurring", m.name);
        while source.name.len() > 120 {
            source.name.pop();
        }
        source.created_at = time;
        source.finished_at = None;
        source.status = "queued".into();
        source.scheduled_at = 0;
        source.phase = "discovery".into();
        source.checked = 0;
        source.assets.clear();
        source.findings.clear();
        source.error = None;
        source.nuclei_report = Default::default();
        source.audit = Default::default();
        let run = source.id.clone();
        w.tasks.insert(0, source);
        w.operations.task_monitors.insert(run.clone(), m.id.clone());
        let target = &mut w.operations.monitors[index];
        target.last_task = Some(run);
        target.last_run = time;
        target.next_run = time.saturating_add(m.interval_seconds);
        target.error = None;
        changed = true;
    }
    changed
}
pub fn in_window(time: u64, start: u8, end: u8) -> bool {
    let hour = (time / 3600 % 24) as u8;
    start == end
        || if start < end {
            hour >= start && hour < end
        } else {
            hour >= start || hour < end
        }
}

pub fn snapshot(db: &Store) -> Value {
    let time = now();
    let mut cases = db
        .workspace
        .operations
        .cases
        .values()
        .map(|c| case_view(&db.workspace, c, time))
        .collect::<Vec<_>>();
    cases.sort_by(|a, b| {
        b["priority"]["active"]
            .as_bool()
            .cmp(&a["priority"]["active"].as_bool())
            .then_with(|| {
                b["priority"]["score"]
                    .as_u64()
                    .cmp(&a["priority"]["score"].as_u64())
            })
    });
    let remediation_groups = remediation::groups(&cases, time);
    let certificates = certificates(&db.workspace);
    let suggestions = identity::suggestions(&db.workspace);
    let (backups, backup_error) = match crate::backup::list(db) {
        Ok(v) => (v, None),
        Err(e) => (vec![], Some(e)),
    };
    json!({"operations":public(&db.workspace.operations),"cases":cases,"remediation_groups":remediation_groups,"certificates":certificates,"identity_suggestions":suggestions,"backups":backups,"backup_list_error":backup_error,"now":time})
}
pub fn certificates(w: &Workspace) -> Vec<Value> {
    certificates_at(w, now())
}
pub fn certificates_at(w: &Workspace, time: u64) -> Vec<Value> {
    let mut rows = BTreeMap::new();
    let mut tasks = w
        .tasks
        .iter()
        // This inventory also feeds expiry notifications. Imported report
        // certificates belong to their historical endpoint evidence.
        .filter(|task| !crate::desktop_import::is_imported_evidence(task))
        .collect::<Vec<_>>();
    tasks.sort_by_key(|t| t.finished_at.unwrap_or(t.created_at));
    for t in tasks {
        for a in &t.assets {
            for s in &a.services {
                if let Some(c) = &s.fingerprint.certificate {
                    rows.insert((a.host.clone(),s.port),json!({"host":a.host,"port":s.port,"task_id":t.id,"observed_at":t.finished_at.unwrap_or(t.created_at),"certificate":c,"days_remaining":c.not_after.map(|v|v.saturating_sub(time as i64).div_euclid(86400)),"trust":"Inventory handshake; CA trust not verified"}));
                }
            }
        }
    }
    rows.into_values().collect()
}
pub fn mutate(db: &mut Store, action: &str, value: Value) -> Result<Value, String> {
    match action {
        "monitor" => {
            let mut m: Monitor = serde_json::from_value(value).map_err(|e| e.to_string())?;
            if m.id.is_empty() {
                m.id = id("monitor");
            }
            if m.source.is_empty() {
                m.source = if m.smb_scan_id.is_some() {
                    "smb".into()
                } else {
                    "task".into()
                };
            }
            let previous = db
                .workspace
                .operations
                .monitors
                .iter()
                .find(|p| p.id == m.id)
                .cloned();
            match m.source.as_str() {
                "smb" => {
                    let template = m
                        .smb_scan_id
                        .clone()
                        .ok_or("SMB monitor needs a source SMB scan")?;
                    let root = db.data_directory().join("smb-scans");
                    let info = crate::smb_scan::monitor_template(&root, &template)?;
                    if !crate::smb_scan::is_schedulable_auth(&info.auth) {
                        return Err(format!(
                            "SMB scans using {} authentication cannot be scheduled because their secret is never stored; use guest or Kerberos",
                            info.auth
                        ));
                    }
                    if ["queued", "running", "cancelling"].contains(&info.status.as_str()) {
                        return Err(
                            "Wait for the source SMB scan to finish before scheduling it".into(),
                        );
                    }
                    m.smb_compare_to = Some("previous".into());
                    m.source_task.clear();
                    if let Some(previous) = previous.as_ref().filter(|previous| {
                        previous.source == "smb"
                            && previous.smb_scan_id.as_deref() == Some(template.as_str())
                    }) {
                        m.smb_baseline_id = previous
                            .smb_baseline_id
                            .clone()
                            .or_else(|| Some(template.clone()));
                        m.smb_last_scan = previous.smb_last_scan.clone();
                        m.smb_last_summary = previous.smb_last_summary.clone();
                    } else {
                        // The template is the first baseline so the first
                        // recurring run reports drift since monitor creation.
                        m.smb_baseline_id = Some(template);
                        m.smb_last_scan = None;
                        m.smb_last_summary = None;
                    }
                }
                "task" => {
                    m.smb_scan_id = None;
                    m.smb_compare_to = None;
                    m.smb_baseline_id = None;
                    m.smb_last_scan = None;
                    m.smb_last_summary = None;
                    let source = db
                        .workspace
                        .tasks
                        .iter()
                        .find(|task| task.id == m.source_task)
                        .ok_or("Source scan not found")?;
                    if crate::desktop_import::is_imported_evidence(source) {
                        return Err("Imported remote desktop evidence cannot be scheduled".into());
                    }
                }
                _ => return Err("Monitor source must be task or smb".into()),
            }
            if let Some(previous) = previous.as_ref() {
                m.last_run = previous.last_run;
                m.last_task = previous.last_task.clone();
                // The schedule belongs to the server. Re-saving a monitor to rename,
                // disable or re-enable it must not push the next run out by a whole
                // interval, so keep the existing slot unless the cadence changed.
                if m.next_run == 0 {
                    m.next_run = if previous.interval_seconds == m.interval_seconds
                        && previous.window_start == m.window_start
                        && previous.window_end == m.window_end
                    {
                        previous.next_run
                    } else {
                        now().saturating_add(m.interval_seconds)
                    };
                }
            } else {
                m.last_run = 0;
                m.last_task = None;
                if m.next_run == 0 {
                    m.next_run = now().saturating_add(m.interval_seconds);
                }
            }
            m.error = None;
            let id = m.id.clone();
            db.workspace.operations.monitors.retain(|x| x.id != id);
            db.workspace.operations.monitors.push(m);
            validate(&db.workspace.operations)?;
            Ok(json!({"id":id}))
        }
        "monitor-delete" => {
            let id = value["id"].as_str().ok_or("Missing monitor id")?;
            db.workspace.operations.monitors.retain(|m| m.id != id);
            Ok(json!({"ok":true}))
        }
        "case" => {
            let key = value["key"].as_str().ok_or("Missing case key")?.to_owned();
            let remediation_change = remediation::parse_change(value.get("remediation_change"))?;
            let c = db
                .workspace
                .operations
                .cases
                .get_mut(&key)
                .ok_or("Case not found")?;
            let state = value["state"].as_str().unwrap_or(&c.state).to_owned();
            let rationale = value["rationale"].as_str().unwrap_or("");
            let expires = value["expires_at"].as_u64().unwrap_or(0);
            if ["accepted", "false_positive", "not_applicable"].contains(&state.as_str())
                && (rationale.trim().is_empty() || expires <= now())
            {
                return Err("Risk acceptance, false-positive, and not-applicable decisions need a rationale and future expiry".into());
            }
            c.state = state;
            c.rationale = rationale.into();
            c.expires_at = expires;
            c.assignee = value["assignee"].as_str().unwrap_or("").into();
            c.due_at = value["due_at"].as_u64().unwrap_or(0);
            c.ticket = value["ticket"].as_str().unwrap_or("").into();
            if let Some(change) =
                remediation_change.filter(|change| *change != c.remediation_change)
            {
                let (action, note) = if change.is_empty() {
                    ("remediation_change_removed", c.remediation_change.as_str())
                } else {
                    ("remediation_change_assigned", change)
                };
                event(&mut c.history, action, note, now());
                c.remediation_change = change.into();
            }
            event(
                &mut c.history,
                "case_updated",
                &format!("{} · {} · {}", c.state, c.assignee, c.rationale),
                now(),
            );
            if let Some(note) = value["note"].as_str().filter(|s| !s.trim().is_empty()) {
                if note.len() > 4000 {
                    return Err("Case note exceeds 4,000 bytes".into());
                }
                event(&mut c.history, "note", note, now());
            }
            let state = match c.state.as_str() {
                "false_positive" => "accepted".to_owned(),
                other => other.to_owned(),
            };
            let host = c.host.clone();
            let task = c.task_id.clone();
            validate(&db.workspace.operations)?;
            for t in &mut db.workspace.tasks {
                for f in &mut t.findings {
                    if finding_key(f) == key {
                        f.status = state.clone();
                    }
                }
            }
            emit(
                &mut db.workspace,
                "case_updated",
                "info",
                "Finding work item updated".into(),
                &task,
                &host,
                format!("{key}:{}", id("change")),
            );
            Ok(json!({"ok":true}))
        }
        "asset" => {
            let mut a: AssetProfile = serde_json::from_value(value).map_err(|e| e.to_string())?;
            if a.id.is_empty() {
                a.id = id("asset");
            }
            let previous = db
                .workspace
                .operations
                .assets
                .iter()
                .find(|p| p.id == a.id)
                .cloned();
            a.history = previous.map(|p| p.history).unwrap_or_default();
            a.aliases.sort();
            a.aliases.dedup();
            event(
                &mut a.history,
                "profile_updated",
                "Operator reviewed aliases and business context",
                now(),
            );
            db.workspace.operations.assets.retain(|p| p.id != a.id);
            let id = a.id.clone();
            db.workspace.operations.assets.push(a);
            validate(&db.workspace.operations)?;
            Ok(json!({"id":id}))
        }
        "asset-link" => {
            let review = value["review_id"]
                .as_str()
                .ok_or("Missing identity review")?;
            identity::link(&mut db.workspace, review)?;
            Ok(json!({"ok":true}))
        }
        "asset-unlink" => {
            let id = value["id"].as_str().ok_or("Missing profile")?;
            let alias = value["alias"].as_str().ok_or("Missing alias")?;
            identity::unlink(&mut db.workspace.operations, id, alias)?;
            Ok(json!({"ok":true}))
        }
        "asset-merge" => {
            let target = value["target"].as_str().ok_or("Missing target profile")?;
            let source = value["source"].as_str().ok_or("Missing source profile")?;
            if target == source {
                return Err("Choose two different profiles".into());
            }
            let from = db
                .workspace
                .operations
                .assets
                .iter()
                .find(|p| p.id == source)
                .cloned()
                .ok_or("Source profile not found")?;
            let to = db
                .workspace
                .operations
                .assets
                .iter_mut()
                .find(|p| p.id == target)
                .ok_or("Target profile not found")?;
            to.history.extend(from.history);
            to.aliases.extend(from.aliases);
            to.aliases.sort();
            to.aliases.dedup();
            event(
                &mut to.history,
                "merged",
                &format!("Merged profile {source}; observations remain unchanged"),
                now(),
            );
            db.workspace.operations.assets.retain(|p| p.id != source);
            validate(&db.workspace.operations)?;
            Ok(json!({"ok":true}))
        }
        "asset-split" => {
            let source = value["id"].as_str().ok_or("Missing profile")?;
            let alias = value["alias"].as_str().ok_or("Missing alias")?;
            let profile = db
                .workspace
                .operations
                .assets
                .iter_mut()
                .find(|p| p.id == source)
                .ok_or("Profile not found")?;
            if profile.aliases.len() < 2 || !profile.aliases.iter().any(|s| s == alias) {
                return Err("Choose an alias from a profile with multiple aliases".into());
            }
            profile.aliases.retain(|s| s != alias);
            event(&mut profile.history, "split", alias, now());
            let new = AssetProfile {
                id: id("asset"),
                name: alias.into(),
                aliases: vec![alias.into()],
                environment: "unknown".into(),
                criticality: "normal".into(),
                exposure: "unknown".into(),
                ..Default::default()
            };
            db.workspace.operations.assets.push(new);
            Ok(json!({"ok":true}))
        }
        "acknowledge" => {
            let id = value["id"].as_str().ok_or("Missing alert")?;
            db.workspace
                .operations
                .alerts
                .iter_mut()
                .find(|a| a.id == id)
                .ok_or("Alert not found")?
                .acknowledged = true;
            Ok(json!({"ok":true}))
        }
        "webhook" => {
            let mut h: Webhook = serde_json::from_value(value).map_err(|e| e.to_string())?;
            if h.id.is_empty() {
                h.id = id("hook");
            }
            if h.url.is_empty() {
                h.url = db
                    .workspace
                    .operations
                    .webhooks
                    .iter()
                    .find(|p| p.id == h.id)
                    .map(|p| p.url.clone())
                    .ok_or("Enter a webhook URL")?;
            }
            validate_hook(&h)?;
            if !h.signing_key_file.is_empty() {
                crate::backup::read_secret(&h.signing_key_file)?;
            }
            let id = h.id.clone();
            db.workspace.operations.webhooks.retain(|p| p.id != id);
            db.workspace.operations.webhooks.push(h);
            validate(&db.workspace.operations)?;
            Ok(json!({"id":id}))
        }
        "webhook-delete" => {
            let id = value["id"].as_str().ok_or("Missing webhook")?;
            db.workspace.operations.webhooks.retain(|p| p.id != id);
            Ok(json!({"ok":true}))
        }
        "delivery-retry" => {
            let id = value["id"].as_str().ok_or("Missing delivery")?;
            let d = db
                .workspace
                .operations
                .deliveries
                .iter_mut()
                .find(|d| d.id == id)
                .ok_or("Delivery not found")?;
            if d.status == "sending" {
                return Err("Delivery is in progress".into());
            }
            d.status = "pending".into();
            d.attempts = 0;
            d.next_attempt = now();
            Ok(json!({"ok":true}))
        }
        "verify-recorded" => closure::verify(&mut db.workspace, &value),
        "verify" => {
            if db
                .workspace
                .operations
                .verifications
                .iter()
                .any(|v| ["queued", "running"].contains(&v.status.as_str()))
            {
                return Err("Wait for the current verification".into());
            }
            let key = value["key"].as_str().ok_or("Missing case key")?;
            let c = db
                .workspace
                .operations
                .cases
                .get(key)
                .ok_or("Case not found")?;
            let finding = db
                .workspace
                .tasks
                .iter()
                .find(|t| t.id == c.task_id)
                .and_then(|t| t.findings.iter().find(|f| f.id == c.finding_id))
                .ok_or("Source finding is no longer available")?;
            crate::scan_policy::check(
                &db.workspace.assurance.policy,
                std::slice::from_ref(&c.host),
                &[c.port],
                &Default::default(),
                false,
                finding.finding_type == "nuclei_template_match",
                None,
            )?;
            let v = Verification {
                id: id("verification"),
                case_key: key.into(),
                task_id: c.task_id.clone(),
                finding_id: c.finding_id.clone(),
                host: c.host.clone(),
                port: c.port,
                rule_id: finding.rule_id.clone(),
                status: "queued".into(),
                requested_at: now(),
                previous_evidence: finding.evidence.clone(),
                ..Default::default()
            };
            let id = v.id.clone();
            db.workspace.operations.verifications.insert(0, v);
            db.workspace.operations.verifications.truncate(500);
            Ok(json!({"id":id}))
        }
        "backup-policy" => {
            let mut b: BackupPolicy = serde_json::from_value(value).map_err(|e| e.to_string())?;
            if b.enabled {
                crate::backup::read_secret(&b.key_file)?;
            }
            b.last_success = db.workspace.operations.backup.last_success;
            b.last_attempt = db.workspace.operations.backup.last_attempt;
            db.workspace.operations.backup = b;
            validate(&db.workspace.operations)?;
            Ok(json!({"ok":true}))
        }
        _ => Err("Unknown operations action".into()),
    }
}
