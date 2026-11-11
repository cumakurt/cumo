// SPDX-License-Identifier: AGPL-3.0-only
//! Intelligence maintenance and retrospective assessment. No network probing during replay.
use crate::{model::*, scanner::SharedStore, store::now};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, thread, time::Duration};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Schedule {
    pub interval_hours: u64,
    pub last_attempt: u64,
    pub last_success: u64,
    pub error: Option<String>,
}
impl Default for Schedule {
    fn default() -> Self {
        Self {
            interval_hours: 24,
            last_attempt: 0,
            last_success: 0,
            error: None,
        }
    }
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Detection {
    pub schedules: BTreeMap<String, Schedule>,
    pub evaluated_revision: String,
    pub evaluated_at: u64,
    pub reports: Vec<Report>,
    pub inventory: Vec<crate::inventory::Inventory>,
    pub web_reports: Vec<crate::web_assessment::Report>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    pub task_id: String,
    pub host: String,
    pub port: u16,
    pub engine: String,
    pub outcome: String,
    pub reason: String,
    pub observed_at: u64,
    pub evaluated_at: u64,
    pub revision: String,
    pub new_findings: usize,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProbeOutcome {
    pub detector: String,
    pub outcome: String,
    pub observed_at: u64,
}
pub const FEEDS: [&str; 4] = ["nvd", "kev", "epss", "nuclei"];
pub const MAX_REPORTS: usize = 2000;
pub fn validate(d: &Detection) -> Result<(), String> {
    if d.schedules
        .iter()
        .any(|(name, s)| !FEEDS.contains(&name.as_str()) || s.interval_hours > 720)
        || d.reports.len() > MAX_REPORTS
        || d.inventory.len() > 100
        || d.web_reports.len() > 100
    {
        return Err("Invalid detection maintenance bounds".into());
    }
    for report in &d.web_reports {
        crate::web_assessment::validate_report(report)?;
    }
    for i in &d.inventory {
        crate::inventory::validate(i)?;
    }
    Ok(())
}
pub fn revision(db: &crate::store::Store) -> Result<String, String> {
    let s = db.nvd_mirror.status()?;
    Ok(format!(
        "{}:{}:{}:{}:{}:{}:{}",
        s.last_success.unwrap_or(0),
        s.ranges,
        s.source_cves,
        db.workspace.nvd_imported_at.unwrap_or(0),
        db.workspace.kev_imported_at.unwrap_or(0),
        db.workspace.epss_imported_at.unwrap_or(0),
        crate::operations::hash(
            &serde_json::to_vec(
                &db.workspace
                    .tasks
                    .iter()
                    .map(|t| (
                        &t.id,
                        &t.status,
                        t.finished_at,
                        t.assets.len(),
                        t.findings.len()
                    ))
                    .collect::<Vec<_>>()
            )
            .map_err(|e| e.to_string())?
        )
    ))
}
pub fn snapshot(db: &crate::store::Store) -> Result<Value, String> {
    let mut schedules = db.workspace.detection.schedules.clone();
    for name in FEEDS {
        schedules.entry(name.into()).or_default();
    }
    Ok(
        json!({"schedules":schedules,"evaluated_at":db.workspace.detection.evaluated_at,
        "revision":revision(db)?,"reports":db.workspace.detection.reports,
        "inventory":db.workspace.detection.inventory,"web_reports":db.workspace.detection.web_reports,
        "web_sessions":db.web_sessions.list()?,
        "nvd":db.nvd_mirror.status()?,"nuclei":db.nuclei.status()?}),
    )
}
/// Replay retains review state and historical observations. It does not resolve missing matches.
pub fn reassess(db: &mut crate::store::Store) -> Result<Value, String> {
    if db.has_active_scan() {
        return Err("Wait for queued and active scans before retrospective evaluation".into());
    }
    let catalog = db.nvd_mirror.snapshot(
        db.workspace.vulnerability_intel.clone(),
        db.workspace.kev_ids.clone(),
        db.workspace.epss_scores.clone(),
    )?;
    let revision = revision(db)?;
    let time = now();
    let mut reports = db
        .workspace
        .detection
        .reports
        .iter()
        .filter(|r| r.engine != "nvd_replay" && r.engine != "probe_coverage")
        .cloned()
        .collect::<Vec<_>>();
    let mut added = 0;
    for task in &mut db.workspace.tasks {
        if !task.assessments {
            continue;
        }
        for asset in &task.assets {
            for service in &asset.services {
                let mut report = Report {
                    task_id: task.id.clone(),
                    host: asset.host.clone(),
                    port: service.port,
                    engine: "nvd_replay".into(),
                    observed_at: task.finished_at.unwrap_or(task.created_at),
                    evaluated_at: time,
                    revision: revision.clone(),
                    ..Default::default()
                };
                if (service.fingerprint.product.is_none()
                    || service
                        .fingerprint
                        .version
                        .as_deref()
                        .is_none_or(str::is_empty))
                    && !service
                        .fingerprint
                        .technologies
                        .iter()
                        .any(|t| !t.version.as_deref().unwrap_or("").is_empty())
                    && service.fingerprint.inventory_cpes.is_empty()
                {
                    report.outcome = "insufficient_evidence".into();
                    report.reason =
                        "No product/version observation; no safety conclusion is available".into();
                } else {
                    let mut found = catalog.analyze(&asset.host, service);
                    found.extend(crate::vendor_catalog::analyze(&asset.host, service));
                    report.outcome = if found.is_empty() {
                        "no_match"
                    } else {
                        "candidate"
                    }
                    .into();
                    report.reason = if catalog.catalog_complete {
                        "Current supported catalog evaluated against historical observations"
                    } else {
                        "Partial catalog evaluated; missing coverage remains unknown"
                    }
                    .into();
                    for mut finding in found {
                        if let Some(existing) =
                            task.findings.iter_mut().find(|f| f.id == finding.id)
                        {
                            existing.known_exploited = finding.known_exploited;
                            existing.epss_score = finding.epss_score;
                            existing.epss_percentile = finding.epss_percentile;
                        } else {
                            finding.evidence.push_str(&format!(" Retrospective evaluation at {time}; source observation at {}. Catalog revision {revision}.",report.observed_at));
                            finding.history = vec![FindingEvent {
                                timestamp: time,
                                action: "intelligence_reassessment".into(),
                                status: "open".into(),
                                evidence: finding.evidence.clone(),
                            }];
                            task.findings.push(finding);
                            report.new_findings += 1;
                            added += 1;
                        }
                    }
                }
                let gaps = catalog.applicability_gaps(service);
                if gaps > 0 {
                    report.reason.push_str(&format!(" {gaps} relevant conditions could not be evaluated with available inventory."));
                    if report.outcome == "no_match" {
                        report.outcome = "insufficient_evidence".into();
                    }
                }
                reports.push(report);
                for check in &service.fingerprint.detection_checks {
                    reports.push(Report {
                        task_id: task.id.clone(),
                        host: asset.host.clone(),
                        port: service.port,
                        engine: "probe_coverage".into(),
                        outcome: check.outcome.clone(),
                        reason: check.detector.clone(),
                        observed_at: check.observed_at,
                        evaluated_at: time,
                        revision: "builtin-probe-v1".into(),
                        new_findings: 0,
                    });
                }
            }
        }
        // KEV retractions and EPSS changes apply even when the original detector was removed.
        for finding in &mut task.findings {
            if let Some(cve) = &finding.vulnerability_id {
                finding.known_exploited = db.workspace.kev_ids.contains(cve);
                finding.epss_score = None;
                finding.epss_percentile = None;
                crate::epss::apply_epss(finding, &db.workspace.epss_scores);
            }
        }
    }
    // Reassessment can add a CVE candidate under another engine identity after
    // the scan finalized; collapse duplicates again before persisting.
    for task in &mut db.workspace.tasks {
        task.findings = crate::scanner::merge_cve_findings(std::mem::take(&mut task.findings));
    }
    for task in db.workspace.tasks.clone() {
        crate::operations::ingest(&mut db.workspace, &task, true);
    }
    reports.truncate(MAX_REPORTS);
    db.workspace.detection.reports = reports;
    db.workspace.detection.evaluated_at = time;
    db.workspace.detection.evaluated_revision = self::revision(db)?;
    db.event(format!(
        "Intelligence reassessment: {added} new candidates from historical observations"
    ));
    Ok(json!({"ok":true,"new_findings":added,"evaluated_at":time}))
}
fn due(s: &Schedule, time: u64) -> bool {
    s.interval_hours > 0
        && time.saturating_sub(s.last_success) >= s.interval_hours * 3600
        && time.saturating_sub(s.last_attempt) >= 3600
}
pub fn start(store: SharedStore) {
    thread::spawn(move || {
        loop {
            if let Err(e) = tick(&store) {
                eprintln!("Detection maintenance: {e}");
            }
            for _ in 0..30 {
                thread::sleep(Duration::from_secs(1));
                if store.lock().map_or(true, |db| db.is_shutting_down()) {
                    return;
                }
            }
        }
    });
}
fn tick(store: &SharedStore) -> Result<(), String> {
    crate::ad_discovery::pending(store)?;
    for feed in FEEDS {
        let should_run = {
            let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
            if db.is_shutting_down() {
                return Ok(());
            }
            if db.has_active_scan()
                || db
                    .workspace
                    .operations
                    .verifications
                    .iter()
                    .any(|v| ["running", "queued"].contains(&v.status.as_str()))
            {
                return Ok(());
            }
            let mirror = db.nvd_mirror.status()?;
            let nuclei = db.nuclei.status()?;
            // Observe asynchronous update completion without claiming a successful start is success.
            let mut changed = false;
            for (name, success, error) in [
                ("nvd", mirror.last_success, mirror.errors.first().cloned()),
                ("nuclei", nuclei.last_success, nuclei.error.clone()),
            ] {
                let entry = db
                    .workspace
                    .detection
                    .schedules
                    .entry(name.into())
                    .or_default();
                if success.is_some_and(|s| s > entry.last_success) {
                    entry.last_success = success.unwrap();
                    entry.error = None;
                    changed = true;
                }
                if error.is_some() && error != entry.error {
                    entry.error = error;
                    changed = true;
                }
            }
            if changed {
                db.save()?;
            }
            let entry = db
                .workspace
                .detection
                .schedules
                .get(feed)
                .cloned()
                .unwrap_or_default();
            if (feed == "nvd" && mirror.running)
                || (feed == "nuclei" && (nuclei.running || !db.workspace.settings.nuclei.enabled))
                || !due(&entry, now())
            {
                false
            } else {
                db.change(|db| {
                    db.workspace
                        .detection
                        .schedules
                        .entry(feed.into())
                        .or_default()
                        .last_attempt = now();
                    Ok(())
                })?;
                true
            }
        };
        if should_run {
            let path = if feed == "nuclei" {
                "/api/nuclei/templates/update".to_string()
            } else {
                format!("/api/vulnerability-intel/{feed}/update")
            };
            let result = crate::api::dispatch(store, "POST", &path, b"{}");
            let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
            db.change(|db| {
                let entry = db
                    .workspace
                    .detection
                    .schedules
                    .entry(feed.into())
                    .or_default();
                match result {
                    Ok(_) => {
                        entry.error = None;
                        if feed == "kev" || feed == "epss" {
                            entry.last_success = now();
                        }
                    }
                    Err(e) => {
                        entry.error = Some(e);
                    }
                }
                Ok(())
            })?;
        }
    }
    let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
    if !db.has_active_scan()
        && !db.nvd_mirror.status()?.running
        && revision(&db)? != db.workspace.detection.evaluated_revision
    {
        db.change(reassess)?;
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retries_are_bounded_and_disable_is_supported() {
        let s = Schedule {
            interval_hours: 1,
            last_attempt: 100,
            last_success: 0,
            error: None,
        };
        assert!(!due(&s, 3599));
        assert!(due(&s, 3700));
        assert!(!due(
            &Schedule {
                interval_hours: 0,
                ..s
            },
            100000
        ));
    }
}
