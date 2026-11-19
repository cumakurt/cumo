// SPDX-License-Identifier: AGPL-3.0-only
//! Intelligence maintenance and retrospective assessment. No network probing during replay.
use crate::{model::*, scanner::SharedStore, store::now};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, thread, time::Duration};

pub mod vex;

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
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub vex_documents: Vec<vex::Document>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inventory_observed_at: Option<u64>,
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
const EVIDENCE_FRESHNESS_SECONDS: u64 = 30 * 86400;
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
    vex::validate(&d.vex_documents)?;
    Ok(())
}
fn revision_for_catalog(
    db: &crate::store::Store,
    catalog_revision: &str,
) -> Result<String, String> {
    Ok(format!(
        "replay-v2:{catalog_revision}:{}:{}:{}:{}",
        db.workspace.nvd_imported_at.unwrap_or(0),
        db.workspace.kev_imported_at.unwrap_or(0),
        db.workspace.epss_imported_at.unwrap_or(0),
        crate::operations::hash(
            &serde_json::to_vec(
                &db.workspace
                    .tasks
                    .iter()
                    .map(|t| (&t.id, &t.status, t.finished_at, t.assets.len()))
                    .collect::<Vec<_>>()
            )
            .map_err(|e| e.to_string())?
        )
    ))
}

fn replay_wait_reason(db: &crate::store::Store, mirror_running: bool) -> Option<&'static str> {
    if db.has_active_scan()
        || db
            .workspace
            .operations
            .verifications
            .iter()
            .any(|v| ["queued", "running"].contains(&v.status.as_str()))
    {
        Some("workspace_busy")
    } else if mirror_running {
        Some("catalog_updating")
    } else {
        None
    }
}

pub fn reassessment_status(db: &crate::store::Store) -> Result<Value, String> {
    let (catalog_revision, mirror_running) = db.nvd_mirror.catalog_state()?;
    let revision = revision_for_catalog(db, &catalog_revision)?;
    let detection = &db.workspace.detection;
    let pending = revision != detection.evaluated_revision || mirror_running;
    Ok(json!({
        "revision": revision,
        "evaluated_revision": detection.evaluated_revision,
        "evaluated_at": detection.evaluated_at,
        "pending": pending,
        "waiting_for": pending.then(|| replay_wait_reason(db, mirror_running)).flatten(),
    }))
}

fn evidence_freshness(observed_at: u64, time: u64) -> &'static str {
    match time.checked_sub(observed_at).filter(|_| observed_at != 0) {
        Some(age) if age >= EVIDENCE_FRESHNESS_SECONDS => "stale",
        Some(_) => "recent",
        None => "unknown",
    }
}

fn public_report(report: &Report, time: u64) -> Value {
    let mut value = json!(report);
    value["evidence_freshness"] = json!(evidence_freshness(report.observed_at, time));
    if let Some(observed_at) = report.inventory_observed_at {
        value["inventory_freshness"] = json!(evidence_freshness(observed_at, time));
    }
    value
}

pub fn snapshot(db: &crate::store::Store) -> Result<Value, String> {
    let mut schedules = db.workspace.detection.schedules.clone();
    for name in FEEDS {
        schedules.entry(name.into()).or_default();
    }
    let status = reassessment_status(db)?;
    let time = now();
    let reports: Vec<_> = db
        .workspace
        .detection
        .reports
        .iter()
        .map(|report| public_report(report, time))
        .collect();
    Ok(
        json!({"schedules":schedules,"evaluated_at":db.workspace.detection.evaluated_at,
        "revision":status["revision"],"reassessment":status,"reports":reports,
        "evidence_freshness_seconds":EVIDENCE_FRESHNESS_SECONDS,
        "inventory":db.workspace.detection.inventory,"web_reports":db.workspace.detection.web_reports,
        "web_sessions":db.web_sessions.list()?,
        "vex_documents":db.workspace.detection.vex_documents.iter().map(vex::Document::summary).collect::<Vec<_>>(),
        "nvd":db.nvd_mirror.status()?,"nuclei":db.nuclei.status()?}),
    )
}
/// Replay retains review state and historical observations. It does not resolve missing matches.
pub fn reassess(db: &mut crate::store::Store) -> Result<Value, String> {
    let (_, mirror_running) = db.nvd_mirror.catalog_state()?;
    match replay_wait_reason(db, mirror_running) {
        Some("workspace_busy") => {
            return Err("Wait for scans and verification before retrospective evaluation".into());
        }
        Some(_) => {
            return Err("Wait for the NVD catalog update before retrospective evaluation".into());
        }
        None => {}
    }
    let catalog = db.nvd_mirror.snapshot(
        db.workspace.vulnerability_intel.clone(),
        db.workspace.kev_ids.clone(),
        db.workspace.epss_scores.clone(),
    )?;
    let revision = revision_for_catalog(db, &catalog.catalog_revision)?;
    let time = now();
    let inventory_dates: BTreeMap<_, _> = db
        .workspace
        .detection
        .inventory
        .iter()
        .map(|inventory| {
            (
                (
                    inventory.task_id.as_str(),
                    inventory.host.as_str(),
                    inventory.port,
                ),
                inventory.observed_at,
            )
        })
        .collect();
    let mut reports = db
        .workspace
        .detection
        .reports
        .iter()
        .filter(|r| {
            !matches!(
                r.engine.as_str(),
                "nvd_replay" | "probe_coverage" | "vex_replay"
            )
        })
        .cloned()
        .collect::<Vec<_>>();
    let mut added = 0;
    for inventory in &db.workspace.detection.inventory {
        let Some(task) = db
            .workspace
            .tasks
            .iter()
            .find(|task| task.id == inventory.task_id && task.assessments)
        else {
            continue;
        };
        let review = vex::assess(
            &db.workspace.detection.vex_documents,
            &inventory.packages,
            None,
        );
        if review.total == 0 {
            continue;
        }
        reports.push(Report {
            engine: "vex_replay".into(),
            task_id: task.id.clone(),
            host: inventory.host.clone(),
            port: inventory.port,
            outcome: if review.conflicts > 0 {
                "conflicting_advisories"
            } else {
                "advisory_assertions"
            }
            .into(),
            reason: format!(
                "{} exact package/CVE advisory matches; {} conflicts",
                review.total, review.conflicts
            ),
            observed_at: task.finished_at.unwrap_or(task.created_at),
            inventory_observed_at: Some(inventory.observed_at),
            evaluated_at: time,
            revision: revision.clone(),
            new_findings: 0,
        });
    }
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
                    inventory_observed_at: inventory_dates
                        .get(&(task.id.as_str(), asset.host.as_str(), service.port))
                        .copied(),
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
                if !service.fingerprint.inventory_cpes.is_empty() {
                    let mut counts = [0; 3];
                    for row in catalog.applicability_review(service) {
                        counts[usize::from(row.rank())] += 1;
                    }
                    let [outside, unknown, applicable] = counts;
                    if counts.iter().sum::<usize>() > 0 {
                        report.reason.push_str(&format!(
                            " Structured inventory: {applicable} applicable, {outside} excluded, {unknown} unverified CVEs."
                        ));
                    }
                    if unknown > 0 && report.outcome == "no_match" {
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
                        inventory_observed_at: None,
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
    // The mirror publishes on a different lock. Mark only the captured generation
    // as evaluated so a publication between replay and commit still queues another pass.
    db.workspace.detection.evaluated_revision = revision;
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
fn reassess_if_pending(db: &mut crate::store::Store) -> Result<(), String> {
    let (catalog_revision, mirror_running) = db.nvd_mirror.catalog_state()?;
    if replay_wait_reason(db, mirror_running).is_none()
        && revision_for_catalog(db, &catalog_revision)? != db.workspace.detection.evaluated_revision
    {
        db.change(reassess)?;
    }
    Ok(())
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
    reassess_if_pending(&mut db)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_freshness_distinguishes_scan_age_from_attached_inventory_age() {
        let time = 100 * 86400;
        let report = Report {
            outcome: "no_match".into(),
            observed_at: time - EVIDENCE_FRESHNESS_SECONDS,
            evaluated_at: time,
            inventory_observed_at: Some(time - 3600),
            ..Default::default()
        };
        let published = public_report(&report, time);
        assert_eq!(published["outcome"], "no_match");
        assert_eq!(published["evidence_freshness"], "stale");
        assert_eq!(published["inventory_freshness"], "recent");
        assert_eq!(
            public_report(&Report::default(), time)["evidence_freshness"],
            "unknown"
        );
        assert_eq!(evidence_freshness(time + 1, time), "unknown");
    }

    #[test]
    fn pending_catalog_change_replays_historical_inventory_once_without_scan_workers() {
        let directory = std::env::temp_dir().join(crate::operations::id("cumo-detection-replay"));
        let mut db = crate::store::Store::open(&directory).unwrap();
        let sample: Value =
            serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
        db.workspace.tasks = serde_json::from_value(sample["tasks"].clone()).unwrap();
        let task = &mut db.workspace.tasks[0];
        task.assessments = true;
        let service = &mut task.assets[0].services[0];
        service.fingerprint.product = Some("Replay Fixture".into());
        service.fingerprint.vendor = Some("Example".into());
        service.fingerprint.version = Some("1.2.3".into());

        reassess_if_pending(&mut db).unwrap();
        assert_eq!(reassessment_status(&db).unwrap()["pending"], false);
        db.workspace
            .vulnerability_intel
            .push(crate::vuln_intel::VulnerabilityRecord {
                cve_id: "CVE-2099-12345".into(),
                vendor: "example".into(),
                product: "replay_fixture".into(),
                exact_version: Some("1.2.3".into()),
                severity: "medium".into(),
                ..Default::default()
            });
        db.workspace.nvd_imported_at = Some(now());
        assert_eq!(reassessment_status(&db).unwrap()["pending"], true);
        reassess_if_pending(&mut db).unwrap();
        assert_eq!(reassessment_status(&db).unwrap()["pending"], false);
        let findings = &db.workspace.tasks[0].findings;
        let added = findings
            .iter()
            .find(|f| f.vulnerability_id.as_deref() == Some("CVE-2099-12345"))
            .unwrap();
        assert_eq!(added.history[0].action, "intelligence_reassessment");
        assert_eq!(added.history[0].status, "open");

        let recorded = db.revision();
        reassess_if_pending(&mut db).unwrap();
        assert_eq!(db.revision(), recorded);
        drop(db);
        std::fs::remove_dir_all(directory).unwrap();
    }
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
