// SPDX-License-Identifier: AGPL-3.0-only
//! One bounded operations worker; network calls never hold the workspace mutex.
use crate::{operations::*, scanner::SharedStore, store::now};
use serde_json::json;
use std::{
    io::Write,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
fn quote(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}
fn delivery_config(hook: &Webhook, event: &Alert) -> Result<String, String> {
    validate_hook(hook)?;
    if event.id.len() != 64 || !event.id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Invalid event identifier".into());
    }
    let payload=serde_json::to_string(&json!({"version":1,"event_id":event.id,"kind":event.kind,"severity":event.severity,"timestamp":event.timestamp,"summary":event.summary,"task_id":event.task_id,"host":event.host})).map_err(|e|e.to_string())?;
    let mut config = format!(
        "url = \"{}\"\nrequest = \"POST\"\nheader = \"Content-Type: application/json\"\nheader = \"X-Cumo-Event-Id: {}\"\ndata = \"{}\"\n",
        quote(&hook.url),
        quote(&event.id),
        quote(&payload)
    );
    if !hook.signing_key_file.is_empty() {
        let secret = crate::backup::read_secret(&hook.signing_key_file)?;
        let signature = crate::digest::hmac_sha256(secret.as_bytes(), payload.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        config.push_str(&format!(
            "header = \"X-Cumo-Signature: sha256={signature}\"\n"
        ));
    }
    Ok(config)
}
fn deliver(hook: &Webhook, event: &Alert) -> Result<u16, String> {
    let config = delivery_config(hook, event)?;
    let mut child = Command::new("curl")
        .args([
            "--disable",
            "--config",
            "-",
            "--silent",
            "--show-error",
            "--connect-timeout",
            "5",
            "--max-time",
            "20",
            "--max-redirs",
            "0",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code}",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "curl is unavailable")?;
    child
        .stdin
        .take()
        .ok_or("Webhook input unavailable")?
        .write_all(config.as_bytes())
        .map_err(|_| "Webhook input failed")?;
    let output = child
        .wait_with_output()
        .map_err(|_| "Webhook process failed")?;
    if !output.status.success() {
        return Err("HTTPS delivery failed (connection, certificate or timeout); destination details are redacted".into());
    }
    let status = String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse::<u16>()
        .map_err(|_| "Invalid webhook response")?;
    Ok(status)
}
fn verification(store: &SharedStore, v: &Verification) -> Result<(bool, String), String> {
    let (task, finding, rule) = {
        let db = store.lock().map_err(|_| "Workspace lock failed")?;
        let task = db
            .workspace
            .tasks
            .iter()
            .find(|t| t.id == v.task_id)
            .cloned()
            .ok_or("Source task was removed")?;
        let finding = task
            .findings
            .iter()
            .find(|f| f.id == v.finding_id)
            .cloned()
            .ok_or("Source finding was removed")?;
        let rule = crate::vulnerability::catalog()
            .iter()
            .chain(task.custom_rule_snapshot.iter())
            .find(|r| r.id == v.rule_id)
            .cloned();
        (task, finding, rule)
    };
    crate::scan_policy::check(
        &{
            store
                .lock()
                .map_err(|_| "Workspace lock failed")?
                .workspace
                .assurance
                .policy
                .clone()
        },
        std::slice::from_ref(&v.host),
        &[v.port],
        &Default::default(),
        false,
        finding.finding_type == "nuclei_template_match",
        Some(now()),
    )?;
    if finding.finding_type == "nuclei_template_match" {
        return crate::nuclei::verify_finding(&task, &finding);
    }
    if finding.finding_type == "version_match_candidate" {
        return crate::scanner::verify_version_candidate(store, &finding);
    }
    let rule=rule.ok_or("This evidence class has no independently executable single-rule check; inspect the recorded evidence or run an authorized assessment")?;
    let binding = crate::scanner::VerificationBinding::from_task(&task, &v.host, v.port);
    crate::scanner::verify_endpoint(&binding, &rule)
}
fn persist(
    db: &mut crate::store::Store,
    operation: impl FnOnce(&mut crate::store::Store) -> Result<(), String>,
) {
    if let Err(error) = db.change(operation) {
        eprintln!("Operations state could not be saved: {error}");
        db.workspace.operations.error = Some(error);
    }
}

fn persist_with_retry(
    store: &SharedStore,
    mut operation: impl FnMut(&mut crate::store::Store) -> Result<(), String>,
) {
    for attempt in 0..5 {
        match store.lock() {
            Ok(mut db) => {
                persist(&mut db, |db| operation(db));
                return;
            }
            Err(_) if attempt + 1 < 5 => {
                thread::sleep(Duration::from_millis(50));
            }
            Err(_) => {
                eprintln!("Operations state could not be saved: workspace lock failed");
                return;
            }
        }
    }
}
pub fn start(store: SharedStore) {
    thread::spawn(move || {
        let mut last_maintenance = 0;
        let mut last_certificate_hour = None;
        // This monotonic retry gate survives workspace transaction rollback.
        let mut next_backup_attempt = None;
        loop {
            if let Ok(db) = store.lock() {
                if db.is_shutting_down() {
                    return;
                }
            } else {
                eprintln!("Operations worker stopped: workspace lock failed");
                return;
            }
            // Single-threaded worker: any sending/running row still present at loop entry
            // means a prior attempt failed to persist a terminal status.
            if let Ok(mut db) = store.lock() {
                let stuck = db
                    .workspace
                    .operations
                    .deliveries
                    .iter()
                    .any(|d| d.status == "sending")
                    || db
                        .workspace
                        .operations
                        .verifications
                        .iter()
                        .any(|v| v.status == "running");
                if stuck
                    && let Err(error) = db.change(|db| {
                        reclaim_interrupted_ops(
                            &mut db.workspace,
                            "Interrupted before a durable result was saved; retrying if attempts remain",
                        );
                        Ok(())
                    })
                {
                    eprintln!("Operations recovery could not be saved: {error}");
                }
            }
            let time = now();
            if time.saturating_sub(last_maintenance) >= 15 {
                last_maintenance = time;
                if let Ok(mut db) = store.lock() {
                    if db.is_shutting_down() {
                        return;
                    }
                    let check_certificates = last_certificate_hour != Some(time / 3600);
                    if needs_maintenance(&db.workspace, time)
                        || crate::assurance::needs_maintenance(&db.workspace, time)
                        || check_certificates
                    {
                        let outcome = db.change(|db| {
                            maintenance(&mut db.workspace, time);
                            crate::assurance::maintenance(&mut db.workspace, time);
                            let ids = db
                                .workspace
                                .tasks
                                .iter()
                                .filter(|t| {
                                    ["completed", "failed", "imported"].contains(&t.status.as_str())
                                })
                                .map(|t| t.id.clone())
                                .collect::<Vec<_>>();
                            for id in ids {
                                completed(&mut db.workspace, &id);
                            }
                            if check_certificates {
                                certificate_alerts(&mut db.workspace, time);
                            }
                            Ok(())
                        });
                        if let Err(e) = outcome {
                            db.workspace.operations.error = Some(e);
                        } else if check_certificates {
                            last_certificate_hour = Some(time / 3600);
                        }
                    }
                } else {
                    eprintln!("Operations worker stopped: workspace lock failed");
                    return;
                }
            }
            if let Err(error) = smb_monitors_tick(&store, time) {
                eprintln!("SMB monitor scheduling stopped this tick: {error}");
            }
            let verify = if let Ok(mut db) = store.lock() {
                if !db.has_active_scan() && !db.nuclei.running() {
                    let job = db
                        .workspace
                        .operations
                        .verifications
                        .iter()
                        .find(|v| v.status == "queued")
                        .cloned();
                    if let Some(v) = &job {
                        if db
                            .change(|db| {
                                db.workspace
                                    .operations
                                    .verifications
                                    .iter_mut()
                                    .find(|x| x.id == v.id)
                                    .ok_or("Verification removed")?
                                    .status = "running".into();
                                Ok(())
                            })
                            .inspect_err(|error| {
                                eprintln!("Operations job could not be saved: {error}");
                                db.workspace.operations.error = Some(error.clone());
                            })
                            .is_err()
                        {
                            None
                        } else {
                            job
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(v) = verify {
                let result = verification(&store, &v);
                persist_with_retry(&store, |db| {
                    if let Some(job) = db
                        .workspace
                        .operations
                        .verifications
                        .iter_mut()
                        .find(|j| j.id == v.id)
                    {
                        job.finished_at = now();
                        match &result {
                            Ok((matched, evidence)) => {
                                job.status =
                                    if *matched { "matched" } else { "not_matched" }.into();
                                job.current_evidence = evidence.clone();
                                job.error = None;
                            }
                            Err(error) => {
                                job.status = "inconclusive".into();
                                job.error = Some(error.clone());
                            }
                        }
                        let status = job.status.clone();
                        if let Some(case) = db.workspace.operations.cases.get_mut(&v.case_key) {
                            case.history.push(CaseEvent{timestamp:now(),action:"verification".into(),note:format!("Verification {status}; review state was not automatically changed")});
                            if case.history.len() > 128 {
                                case.history.remove(0);
                            }
                        }
                    }
                    if let Some(job) = db
                        .workspace
                        .operations
                        .verifications
                        .iter()
                        .find(|j| j.id == v.id)
                    {
                        let status = job.status.clone();
                        emit(
                            &mut db.workspace,
                            "verification_finished",
                            if status == "inconclusive" {
                                "medium"
                            } else {
                                "info"
                            },
                            format!(
                                "Targeted verification {status}; review state requires an explicit decision"
                            ),
                            &v.task_id,
                            &v.host,
                            v.id.clone(),
                        );
                    }
                    Ok(())
                });
            }
            let delivery = if let Ok(mut db) = store.lock() {
                let pair = db
                    .workspace
                    .operations
                    .deliveries
                    .iter()
                    .filter(|d| d.status == "pending" && d.next_attempt <= time && d.attempts < 5)
                    .find_map(|d| {
                        let h = db
                            .workspace
                            .operations
                            .webhooks
                            .iter()
                            .find(|h| h.id == d.hook_id && h.enabled)?;
                        let e = d.event.as_ref().or_else(|| {
                            db.workspace
                                .operations
                                .alerts
                                .iter()
                                .find(|e| e.id == d.event_id)
                        })?;
                        Some((d.clone(), h.clone(), e.clone()))
                    });
                if let Some((d, _, _)) = &pair {
                    if db
                        .change(|db| {
                            let d = db
                                .workspace
                                .operations
                                .deliveries
                                .iter_mut()
                                .find(|x| x.id == d.id)
                                .ok_or("Delivery removed")?;
                            d.status = "sending".into();
                            d.attempts += 1;
                            Ok(())
                        })
                        .is_err()
                    {
                        None
                    } else {
                        pair
                    }
                } else {
                    None
                }
            } else {
                None
            };
            if let Some((job, hook, event)) = delivery {
                let result = deliver(&hook, &event);
                persist_with_retry(&store, |db| {
                    if let Some(d) = db
                        .workspace
                        .operations
                        .deliveries
                        .iter_mut()
                        .find(|d| d.id == job.id)
                    {
                        finish_delivery(d, result.clone(), now());
                    }
                    Ok(())
                });
            }
            if let Ok(mut db) = store.lock()
                && let Err(error) = scheduled_backup_attempt(
                    &mut db,
                    now(),
                    Instant::now(),
                    &mut next_backup_attempt,
                )
            {
                eprintln!("Backup attempt state could not be saved: {error}");
            }
            thread::sleep(Duration::from_secs(1));
        }
    });
}
/// Apply one change to a monitor through a durable transaction.
fn update_monitor(
    store: &SharedStore,
    monitor_id: &str,
    update: impl FnOnce(&mut Monitor),
) -> Result<(), String> {
    let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
    db.change(|db| {
        if let Some(monitor) = db
            .workspace
            .operations
            .monitors
            .iter_mut()
            .find(|monitor| monitor.id == monitor_id)
        {
            update(monitor);
        }
        Ok(())
    })
}

/// SMB monitors start a standalone scan and compare it with their baseline.
/// Scan data never enters the task, asset or finding model: the monitor only
/// starts the scan and opens cases for findings that are new.
fn smb_monitors_tick(store: &SharedStore, time: u64) -> Result<(), String> {
    process_finished_smb_monitors(store)?;
    start_due_smb_monitors(store, time)
}

fn process_finished_smb_monitors(store: &SharedStore) -> Result<(), String> {
    let pending = {
        let db = store.lock().map_err(|_| "Workspace lock failed")?;
        db.workspace
            .operations
            .monitors
            .iter()
            .filter(|monitor| monitor.source == "smb")
            .filter_map(|monitor| {
                monitor.smb_last_scan.as_ref().map(|scan| {
                    (
                        monitor.id.clone(),
                        scan.clone(),
                        monitor.smb_baseline_id.clone(),
                    )
                })
            })
            .collect::<Vec<_>>()
    };
    for (monitor_id, scan_id, baseline_id) in pending {
        let status = match crate::smb_scan::monitor_scan_status(store, &scan_id) {
            Ok(status) => status,
            Err(error) => {
                update_monitor(store, &monitor_id, |monitor| {
                    monitor.smb_last_scan = None;
                    monitor.error = Some(format!("Scheduled SMB scan {scan_id}: {error}"));
                })?;
                continue;
            }
        };
        if ["queued", "running", "cancelling"].contains(&status.as_str()) {
            continue;
        }
        if status != "completed" {
            update_monitor(store, &monitor_id, |monitor| {
                monitor.smb_last_scan = None;
                monitor.error = Some(format!(
                    "Scheduled SMB scan {scan_id} ended as {status}; no comparison was made"
                ));
            })?;
            continue;
        }
        let Some(baseline_id) = baseline_id else {
            update_monitor(store, &monitor_id, |monitor| {
                monitor.smb_baseline_id = Some(scan_id.clone());
                monitor.smb_last_scan = None;
                monitor.smb_last_summary =
                    Some(format!("Baseline established from SMB scan {scan_id}"));
                monitor.error = None;
            })?;
            continue;
        };
        let comparison = match crate::smb_scan::monitor_comparison(store, &baseline_id, &scan_id) {
            Ok(comparison) => comparison,
            Err(error) => {
                let note = format!(
                    "Baseline {baseline_id} could not be compared ({error}); SMB scan {scan_id} is now the baseline"
                );
                update_monitor(store, &monitor_id, |monitor| {
                    monitor.smb_baseline_id = Some(scan_id.clone());
                    monitor.smb_last_scan = None;
                    monitor.smb_last_summary = Some(note.clone());
                    monitor.error = Some(note);
                })?;
                continue;
            }
        };
        let cases = match crate::smb_scan::open_comparison_cases(store, &scan_id, &comparison) {
            Ok(cases) => cases,
            Err(error) => {
                update_monitor(store, &monitor_id, |monitor| {
                    monitor.smb_last_scan = None;
                    monitor.error =
                        Some(format!("SMB comparison cases could not be opened: {error}"));
                })?;
                continue;
            }
        };
        let summary = format!(
            "Compared {baseline_id} → {scan_id}: {} new finding(s), {} new access finding(s), {} removed, {} resolved access, {} changed; {} case(s) opened, {} refreshed. Removed and resolved items are informational and do not close cases.",
            comparison.added.len(),
            comparison.added_access.len(),
            comparison.removed.len(),
            comparison.removed_access.len(),
            comparison.changed.len(),
            cases.0,
            cases.1
        );
        let incomplete = comparison.incomplete.then(|| {
            "Comparison was incomplete because a scan reached a collection limit; removed and resolved findings were not used and no case was closed automatically".to_string()
        });
        update_monitor(store, &monitor_id, |monitor| {
            monitor.smb_baseline_id = Some(scan_id.clone());
            monitor.smb_last_scan = None;
            monitor.smb_last_summary = Some(summary.clone());
            monitor.error = incomplete;
        })?;
    }
    Ok(())
}

fn start_due_smb_monitors(store: &SharedStore, time: u64) -> Result<(), String> {
    let due = {
        let db = store.lock().map_err(|_| "Workspace lock failed")?;
        db.workspace
            .operations
            .monitors
            .iter()
            .filter(|monitor| {
                monitor.source == "smb"
                    && monitor.enabled
                    && monitor.next_run <= time
                    && in_window(time, monitor.window_start, monitor.window_end)
                    && monitor.smb_last_scan.is_none()
            })
            .filter_map(|monitor| {
                monitor
                    .smb_scan_id
                    .clone()
                    .map(|template| (monitor.id.clone(), template))
            })
            .collect::<Vec<_>>()
    };
    for (monitor_id, template_id) in due {
        match crate::smb_scan::start_from_template(store, &template_id) {
            Ok(scan_id) => {
                update_monitor(store, &monitor_id, |monitor| {
                    monitor.smb_last_scan = Some(scan_id);
                    monitor.last_run = time;
                    monitor.next_run = time.saturating_add(monitor.interval_seconds);
                    monitor.error = None;
                })?;
            }
            Err(error) => {
                update_monitor(store, &monitor_id, |monitor| {
                    monitor.error = Some(error);
                    monitor.last_run = time;
                    // Retry in 15 minutes so a conflict with a manual scan does
                    // not postpone the run by a whole interval.
                    monitor.next_run = time.saturating_add(900);
                })?;
            }
        }
    }
    Ok(())
}

/// Scheduled backups share a bounded in-memory retry delay with the durable
/// policy. Save failure rolls back policy timestamps but must not trigger a new
/// encrypted snapshot on each one-second worker tick.
fn scheduled_backup_attempt(
    db: &mut crate::store::Store,
    time: u64,
    tick: Instant,
    next_attempt: &mut Option<Instant>,
) -> Result<bool, String> {
    let policy = db.workspace.operations.backup.clone();
    if !policy.enabled
        || time.saturating_sub(policy.last_success) < policy.interval_seconds
        || time.saturating_sub(policy.last_attempt) < 300
        || next_attempt.is_some_and(|next| tick < next)
    {
        return Ok(false);
    }
    // Reserve the delay before any filesystem effect, even if persisting the
    // result later fails. Monotonic time also handles a wall-clock adjustment.
    *next_attempt = Some(tick + Duration::from_secs(300));
    db.change(|db| {
        db.workspace.operations.backup.last_attempt = time;
        let result = crate::backup::read_secret(&policy.key_file)
            .and_then(|pass| crate::backup::create(db, &pass))
            .and_then(|_| crate::backup::retain(db, policy.keep));
        match result {
            Ok(()) => {
                db.workspace.operations.backup.last_success = time;
                db.workspace.operations.backup.error = None;
            }
            Err(error) => db.workspace.operations.backup.error = Some(error),
        }
        Ok(())
    })?;
    Ok(true)
}

fn finish_delivery(d: &mut Delivery, result: Result<u16, String>, time: u64) {
    match result {
        Ok(status) if (200..300).contains(&status) => {
            d.status = "delivered".into();
            d.http_status = Some(status);
            d.last_error = None;
        }
        Ok(status) => {
            d.http_status = Some(status);
            d.last_error = Some(format!("Destination returned HTTP {status}"));
            d.status = if d.attempts >= 5 { "failed" } else { "pending" }.into();
        }
        Err(error) => {
            d.http_status = None;
            d.last_error = Some(error);
            d.status = if d.attempts >= 5 { "failed" } else { "pending" }.into();
        }
    }
    d.next_attempt = time + 60 * (1u64 << d.attempts.min(5));
}
fn certificate_alerts(w: &mut crate::model::Workspace, time: u64) {
    let rows = certificates_at(w, time);
    for row in rows {
        let Some(days) = row["days_remaining"].as_i64() else {
            continue;
        };
        if days > 30 {
            continue;
        }
        let host = row["host"].as_str().unwrap_or("");
        let port = row["port"].as_u64().unwrap_or(0);
        let cert = row["certificate"]["sha256"].as_str().unwrap_or("");
        let expired = row["certificate"]["not_after"]
            .as_i64()
            .is_some_and(|expiry| expiry <= time as i64);
        let threshold = if expired {
            0
        } else if days <= 7 {
            7
        } else {
            30
        };
        let id = hash(format!("certificate-expiry:{host}:{port}:{cert}:{threshold}").as_bytes());
        if w.operations.alerts.iter().any(|a| a.id == id) {
            continue;
        }
        let summary = if expired {
            format!(
                "Recorded certificate for {host}:{port} is past its notAfter date; verify current endpoint state"
            )
        } else {
            format!(
                "Recorded certificate for {host}:{port}: {days} days remaining; verify current endpoint state"
            )
        };
        let event = Alert {
            id: id.clone(),
            timestamp: time,
            kind: "certificate_expiring".into(),
            severity: if expired { "high" } else { "medium" }.into(),
            summary,
            task_id: row["task_id"].as_str().unwrap_or("").into(),
            host: host.into(),
            acknowledged: false,
        };
        enqueue(&mut w.operations, &event);
        w.operations.alerts.insert(0, event);
        w.operations.alerts.truncate(1000);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn certificate_thresholds_are_deduplicated_and_partial_days_are_not_expired() {
        let mut w = crate::model::Workspace::default();
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
        w.tasks = serde_json::from_value(fixture["tasks"].clone()).unwrap();
        let time = 1_800_000_000;
        w.tasks[0].assets[0].services[0].fingerprint.certificate =
            Some(crate::tls::CertificateInfo {
                sha256: "a".repeat(64),
                not_after: Some((time + 3600) as i64),
                ..Default::default()
            });
        certificate_alerts(&mut w, time);
        certificate_alerts(&mut w, time);
        assert_eq!(w.operations.alerts.len(), 1);
        assert_eq!(w.operations.alerts[0].severity, "medium");
        certificate_alerts(&mut w, time + 3601);
        assert_eq!(w.operations.alerts.len(), 2);
        assert_eq!(w.operations.alerts[0].severity, "high");
    }
    #[test]
    fn expired_certificate_reports_a_negative_remaining_day_count() {
        let mut w = crate::model::Workspace::default();
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
        w.tasks = serde_json::from_value(fixture["tasks"].clone()).unwrap();
        let time = 1_800_000_000u64;
        let sha = "b".repeat(64);
        w.tasks[0].assets[0].services[0].fingerprint.certificate =
            Some(crate::tls::CertificateInfo {
                sha256: sha.clone(),
                not_after: Some((time - 3600) as i64),
                ..Default::default()
            });
        let rows = crate::operations::certificates_at(&w, time);
        let row = rows
            .iter()
            .find(|row| row["certificate"]["sha256"].as_str() == Some(sha.as_str()))
            .expect("fixture certificate row");
        assert_eq!(row["days_remaining"].as_i64(), Some(-1));
    }
    #[test]
    fn reclaim_interrupted_ops_clears_sending_and_running() {
        let mut w = crate::model::Workspace::default();
        w.operations.deliveries.push(Delivery {
            id: "d1".into(),
            status: "sending".into(),
            attempts: 2,
            ..Default::default()
        });
        w.operations.verifications.push(Verification {
            id: "v1".into(),
            status: "running".into(),
            ..Default::default()
        });
        reclaim_interrupted_ops(&mut w, "test reclaim");
        assert_eq!(w.operations.deliveries[0].status, "pending");
        assert_eq!(
            w.operations.deliveries[0].last_error.as_deref(),
            Some("test reclaim")
        );
        assert_eq!(w.operations.verifications[0].status, "inconclusive");
        assert!(w.operations.verifications[0].finished_at > 0);
    }

    #[test]
    fn delivery_retries_are_bounded_and_success_is_explicit() {
        let mut d = Delivery {
            attempts: 1,
            ..Default::default()
        };
        finish_delivery(&mut d, Ok(503), 100);
        assert_eq!(d.status, "pending");
        assert_eq!(d.next_attempt, 220);
        assert_eq!(d.http_status, Some(503));
        d.attempts = 5;
        finish_delivery(&mut d, Err("Fixture timeout".into()), 200);
        assert_eq!(d.status, "failed");
        assert_eq!(d.last_error.as_deref(), Some("Fixture timeout"));
        finish_delivery(&mut d, Ok(204), 300);
        assert_eq!(d.status, "delivered");
        assert!(d.last_error.is_none());
    }
    #[test]
    fn webhook_config_is_signed_and_rejects_unsafe_destinations() {
        let directory = std::env::temp_dir().join(id("cumo-hook-test"));
        std::fs::create_dir(&directory).unwrap();
        let key = directory.join("signing.key");
        std::fs::write(&key, b"fixture-signing-passphrase").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut hook = Webhook {
            name: "Fixture".into(),
            url: "https://example.invalid/events".into(),
            minimum_severity: "high".into(),
            signing_key_file: key.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let event = Alert {
            id: "a".repeat(64),
            kind: "finding_added".into(),
            summary: "Fixture \"quoted\" change".into(),
            ..Default::default()
        };
        let config = delivery_config(&hook, &event).unwrap();
        assert!(config.contains("X-Cumo-Signature: sha256="));
        assert!(config.contains("X-Cumo-Event-Id:"));
        assert!(!config.contains("fixture-signing-passphrase"));
        assert!(!config.contains("previous_evidence"));
        for url in [
            "http://example.invalid/",
            "https://user:pass@example.invalid/",
            "https://example.invalid/\nheader=Injected",
            "https://example.invalid/#fragment",
        ] {
            hook.url = url.into();
            assert!(delivery_config(&hook, &event).is_err());
        }
        std::fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn scheduled_backup_save_failure_is_throttled_after_transaction_rollback() {
        let directory = std::env::temp_dir().join(id("cumo-backup-throttle"));
        let mut db = crate::store::Store::open(&directory).unwrap();
        let key = directory.join("test-backup.key");
        std::fs::write(&key, "fixture-scheduled-backup-passphrase").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        db.workspace.operations.backup.enabled = true;
        db.workspace.operations.backup.key_file = key.to_string_lossy().into_owned();
        db.workspace.operations.backup.interval_seconds = 900;
        db.save().unwrap();
        // A directory in the temporary snapshot path makes Store::save fail
        // deterministically while the separate backup directory stays writable.
        let blocked = directory.join("workspace.json.tmp");
        std::fs::create_dir(&blocked).unwrap();
        let tick = Instant::now();
        let time = 1_800_000_000;
        let mut retry = None;
        assert!(scheduled_backup_attempt(&mut db, time, tick, &mut retry).is_err());
        assert_eq!(db.workspace.operations.backup.last_attempt, 0);
        assert_eq!(crate::backup::list(&db).unwrap().len(), 1);
        for seconds in [1, 100, 299] {
            assert!(
                !scheduled_backup_attempt(
                    &mut db,
                    time + seconds,
                    tick + Duration::from_secs(seconds),
                    &mut retry
                )
                .unwrap()
            );
            assert_eq!(crate::backup::list(&db).unwrap().len(), 1);
        }
        std::fs::remove_dir(&blocked).unwrap();
        assert!(
            scheduled_backup_attempt(
                &mut db,
                time + 300,
                tick + Duration::from_secs(300),
                &mut retry
            )
            .unwrap()
        );
        assert_eq!(db.workspace.operations.backup.last_attempt, time + 300);
        assert_eq!(db.workspace.operations.backup.last_success, time + 300);
        assert_eq!(crate::backup::list(&db).unwrap().len(), 2);
        drop(db);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
