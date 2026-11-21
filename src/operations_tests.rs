// SPDX-License-Identifier: AGPL-3.0-only
use crate::{
    model::*,
    operations::*,
    store::{Store, now},
};
use serde_json::json;
struct Fixture {
    directory: std::path::PathBuf,
    db: Option<Store>,
}
impl Fixture {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(id("cumo-operations-tests"));
        let mut db = Store::open(&directory).unwrap();
        let document: serde_json::Value =
            serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
        db.workspace.tasks = serde_json::from_value(document["tasks"].clone()).unwrap();
        bootstrap(&mut db.workspace);
        db.save().unwrap();
        Self {
            directory,
            db: Some(db),
        }
    }
    fn db(&mut self) -> &mut Store {
        self.db.as_mut().unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.db.take();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

#[test]
fn recorded_fix_requires_positive_endpoint_evidence_and_reopens_on_recurrence() {
    let mut fixture = Fixture::new();
    let db = fixture.db();
    let mut assessment = db.workspace.tasks[0].clone();
    let finding = assessment.findings[0].clone();
    let key = finding_key(&finding);
    assert_eq!(finding.rule_id, "exposure-telnet");
    let baseline = db.workspace.operations.cases[&key].last_seen;

    assessment.id = "unanswered".into();
    assessment.created_at = baseline + 1;
    assessment.finished_at = Some(baseline + 2);
    assessment.findings.clear();
    assessment.assets.clear();
    db.workspace.tasks.push(assessment.clone());
    let ledger = |address: &str, refused: bool| crate::coverage::Run {
        started_at: baseline + 1,
        finished_at: baseline + 2,
        hosts: [(
            finding.host.clone(),
            crate::coverage::Host {
                address: address.into(),
                refused: refused.then_some(finding.port).into_iter().collect(),
                silent: (!refused).then_some(finding.port).into_iter().collect(),
                ..Default::default()
            },
        )]
        .into(),
        ..Default::default()
    };
    db.workspace
        .assurance
        .coverage
        .insert(assessment.id.clone(), ledger(&finding.host, false));
    let review = |id: &str| json!({"key":key,"task_id":id,"note":"Retired the old listener"});
    let silent = mutate(db, "verify-recorded", review(&assessment.id)).unwrap();
    assert_eq!(silent["status"], "inconclusive");
    assert_eq!(db.workspace.operations.cases[&key].state, "open");

    assessment.id = "different-peer".into();
    db.workspace.tasks.push(assessment.clone());
    db.workspace
        .assurance
        .coverage
        .insert(assessment.id.clone(), ledger("192.0.2.99", true));
    assert_eq!(
        mutate(db, "verify-recorded", review(&assessment.id)).unwrap()["status"],
        "inconclusive"
    );

    assessment.id = "refused".into();
    db.workspace.tasks.push(assessment.clone());
    db.workspace
        .assurance
        .coverage
        .insert(assessment.id.clone(), ledger(&finding.host, true));
    let fixed = mutate(db, "verify-recorded", review(&assessment.id)).unwrap();
    assert_eq!(fixed["status"], "fixed");
    assert_eq!(db.workspace.operations.cases[&key].state, "resolved");
    assert_eq!(db.workspace.tasks[0].findings[0].status, "resolved");
    assert_eq!(
        mutate(db, "verify-recorded", review(&assessment.id)).unwrap(),
        fixed
    );
    assert_eq!(db.workspace.operations.verifications.len(), 3);

    let mut recurrence = db.workspace.tasks[0].clone();
    recurrence.id = "recurrence".into();
    recurrence.finished_at = Some(baseline + 2);
    recurrence.findings = vec![finding.clone()];
    ingest(&mut db.workspace, &recurrence, false);
    assert_eq!(db.workspace.operations.cases[&key].state, "resolved");

    recurrence.created_at = baseline + 3;
    recurrence.finished_at = Some(baseline + 4);
    recurrence.findings = vec![finding];
    ingest(&mut db.workspace, &recurrence, false);
    let reopened = &db.workspace.operations.cases[&key];
    assert_eq!(reopened.state, "open");
    assert_eq!(reopened.history.last().unwrap().action, "reopened");
}

#[test]
fn recorded_tls_fix_uses_certificate_validity_and_the_pinned_peer() {
    let mut fixture = Fixture::new();
    let db = fixture.db();
    let time = now();
    let mut source = db.workspace.tasks[0].clone();
    source.created_at = time - 40;
    source.finished_at = Some(time - 30);
    let finding = &mut source.findings[0];
    finding.rule_id = "tls-cert-expired".into();
    let key = finding_key(finding);
    let host = finding.host.clone();
    let port = finding.port;
    let mut assessment = source.clone();
    assessment.id = "replacement-certificate".into();
    assessment.created_at = time - 20;
    assessment.finished_at = Some(time - 10);
    assessment.findings.clear();
    let service = assessment
        .assets
        .iter_mut()
        .find(|asset| asset.host == host)
        .unwrap()
        .services
        .iter_mut()
        .find(|service| service.port == port)
        .unwrap();
    service.fingerprint.resolved_address = Some(host);
    service.fingerprint.certificate = Some(crate::tls::CertificateInfo {
        sha256: "ab".repeat(32),
        not_before: Some(time as i64 - 15),
        not_after: Some(time as i64 + 86400),
        ..Default::default()
    });
    db.workspace.tasks = vec![source.clone(), assessment.clone()];
    ingest(&mut db.workspace, &source, false);
    let result = mutate(
        db,
        "verify-recorded",
        json!({
            "key":key, "task_id":assessment.id, "note":"Renewed the certificate"
        }),
    )
    .unwrap();
    assert_eq!(result["status"], "fixed");
    assert_eq!(db.workspace.operations.cases[&key].state, "resolved");
    assert!(
        db.workspace.operations.verifications[0]
            .current_evidence
            .contains("notAfter")
    );
}
#[test]
fn monitor_coalesces_missed_runs_and_never_copies_credentials() {
    let mut f = Fixture::new();
    let db = f.db();
    db.workspace.tasks[0].audit.passwords = vec!["fixture-only-do-not-copy".into()];
    let source = db.workspace.tasks[0].id.clone();
    mutate(db,"monitor",json!({"name":"Fixture monitor","source_task":source,"enabled":true,"interval_seconds":900,"next_run":100,"window_start":0,"window_end":0})).unwrap();
    assert!(maintenance(&mut db.workspace, 100));
    assert_eq!(db.workspace.tasks.len(), 2);
    assert!(db.workspace.tasks[0].audit.passwords.is_empty());
    assert!(!db.workspace.tasks[0].audit.enabled);
    assert_eq!(db.workspace.operations.monitors[0].next_run, 1000);
    maintenance(&mut db.workspace, 5000);
    assert_eq!(db.workspace.tasks.len(), 2);
    db.workspace.tasks[0].status = "completed".into();
    maintenance(&mut db.workspace, 5000);
    assert_eq!(db.workspace.tasks.len(), 3);
    assert_eq!(db.workspace.operations.monitors[0].next_run, 5900);
    assert!(!in_window(12 * 3600, 22, 4));
    assert!(in_window(23 * 3600, 22, 4));
    assert!(in_window(2 * 3600, 22, 4));
}
#[test]
fn decisions_require_expiry_and_reopen_when_expired() {
    let mut f = Fixture::new();
    let db = f.db();
    let key = db.workspace.operations.cases.keys().next().unwrap().clone();
    assert!(
        mutate(
            db,
            "case",
            json!({"key":key,"state":"false_positive","rationale":"","expires_at":now()+3600})
        )
        .is_err()
    );
    mutate(db,"case",json!({"key":key,"state":"false_positive","rationale":"Fixture reviewed evidence","expires_at":now()+10,"assignee":"Fixture team"})).unwrap();
    assert_eq!(db.workspace.tasks[0].findings[0].status, "accepted");
    maintenance(&mut db.workspace, now() + 20);
    assert_eq!(db.workspace.operations.cases[&key].state, "open");
    assert_eq!(db.workspace.tasks[0].findings[0].status, "open");
    assert!(
        db.workspace
            .operations
            .alerts
            .iter()
            .any(|a| a.kind == "decision_expired")
    );
}
#[test]
fn resolved_case_reopens_only_on_new_observation() {
    let mut f = Fixture::new();
    let db = f.db();
    let key = db.workspace.operations.cases.keys().next().unwrap().clone();
    mutate(db, "case", json!({"key":key,"state":"resolved"})).unwrap();
    let mut task = db.workspace.tasks[0].clone();
    task.id = "new-observation".into();
    task.finished_at = Some(task.finished_at.unwrap() + 100);
    task.findings[0].status = "open".into();
    ingest(&mut db.workspace, &task, true);
    assert_eq!(db.workspace.operations.cases[&key].state, "open");
    assert!(
        db.workspace.operations.cases[&key]
            .history
            .iter()
            .any(|e| e.action == "reopened")
    );
}
#[test]
fn profiles_require_explicit_alias_ownership_and_merge_split_preserve_observations() {
    let mut f = Fixture::new();
    let db = f.db();
    let before = serde_json::to_value(&db.workspace.tasks).unwrap();
    let a=mutate(db,"asset",json!({"name":"Fixture asset","aliases":["192.0.2.10"],"environment":"production","criticality":"critical","exposure":"internet"})).unwrap()["id"].as_str().unwrap().to_owned();
    assert!(mutate(db,"asset",json!({"name":"Duplicate","aliases":["192.0.2.10"],"environment":"test","criticality":"normal","exposure":"unknown"})).is_err());
    db.workspace.operations.assets.retain(|p| p.id == a);
    let b=mutate(db,"asset",json!({"name":"Fixture alias","aliases":["fixture.example"],"environment":"test","criticality":"normal","exposure":"unknown"})).unwrap()["id"].as_str().unwrap().to_owned();
    mutate(db, "asset-merge", json!({"target":a,"source":b})).unwrap();
    assert_eq!(db.workspace.operations.assets.len(), 1);
    assert_eq!(db.workspace.operations.assets[0].aliases.len(), 2);
    mutate(db, "asset-split", json!({"id":a,"alias":"fixture.example"})).unwrap();
    assert_eq!(db.workspace.operations.assets.len(), 2);
    assert_eq!(serde_json::to_value(&db.workspace.tasks).unwrap(), before);
}
#[test]
fn explainable_priority_uses_only_recorded_and_declared_context() {
    let mut o = Operations::default();
    let c = Case {
        host: "192.0.2.10".into(),
        severity: "high".into(),
        state: "open".into(),
        known_exploited: true,
        evidence_class: "version_match_candidate".into(),
        ..Default::default()
    };
    assert_eq!(priority(&o, &c)["score"], 50);
    o.assets.push(AssetProfile {
        id: "fixture".into(),
        name: "Fixture".into(),
        aliases: vec![c.host.clone()],
        environment: "production".into(),
        criticality: "critical".into(),
        exposure: "internet".into(),
        ..Default::default()
    });
    let p = priority(&o, &c);
    assert_eq!(p["score"], 90);
    assert!(
        p["factors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f.as_str().unwrap().contains("candidate"))
    );
    assert_eq!(p["active"], true);
}
#[test]
fn webhook_filter_deduplicates_and_keeps_payload_after_alert_retention() {
    let mut w = Workspace::default();
    w.operations.webhooks.push(Webhook {
        id: "fixture-hook".into(),
        name: "Fixture".into(),
        url: "https://example.invalid/events".into(),
        enabled: true,
        kinds: vec!["finding_added".into()],
        minimum_severity: "high".into(),
        ..Default::default()
    });
    emit(
        &mut w,
        "service_added",
        "medium",
        "Fixture".into(),
        "t",
        "192.0.2.10",
        "event".into(),
    );
    assert!(w.operations.deliveries.is_empty());
    emit(
        &mut w,
        "finding_added",
        "high",
        "Fixture".into(),
        "t",
        "192.0.2.10",
        "finding".into(),
    );
    emit(
        &mut w,
        "finding_added",
        "high",
        "Fixture".into(),
        "t",
        "192.0.2.10",
        "finding".into(),
    );
    assert_eq!(w.operations.deliveries.len(), 1);
    assert!(w.operations.deliveries[0].event.is_some());
    w.operations.alerts.clear();
    assert_eq!(
        w.operations.deliveries[0].event.as_ref().unwrap().host,
        "192.0.2.10"
    );
    let public = public(&w.operations);
    assert_eq!(public["webhooks"][0]["url"], "");
    assert!(
        !serde_json::to_string(&public)
            .unwrap()
            .contains("example.invalid")
    );
}
#[test]
fn changed_scope_never_emits_missing_service_alerts() {
    let mut f = Fixture::new();
    let db = f.db();
    let mut current = db.workspace.tasks[0].clone();
    current.id = "fixture-new".into();
    current.created_at += 100;
    current.finished_at = Some(current.created_at + 20);
    current.ports = "443".into();
    current.assets.clear();
    db.workspace.tasks.insert(0, current);
    completed(&mut db.workspace, "fixture-new");
    assert!(
        !db.workspace
            .operations
            .alerts
            .iter()
            .any(|a| a.kind == "service_missing")
    );
}
#[test]
fn verification_queue_is_explicit_and_never_changes_review_state() {
    let mut f = Fixture::new();
    let db = f.db();
    let key = db.workspace.operations.cases.keys().next().unwrap().clone();
    let prior = db.workspace.operations.cases[&key].state.clone();
    mutate(db, "verify", json!({"key":key})).unwrap();
    assert_eq!(db.workspace.operations.verifications[0].status, "queued");
    assert_eq!(db.workspace.operations.cases[&key].state, prior);
    assert!(mutate(db, "verify", json!({"key":key})).is_err());
}
#[test]
fn encrypted_backup_roundtrip_preview_guard_and_recovery_checkpoint() {
    let mut f = Fixture::new();
    let db = f.db();
    let pass = "fixture-backup-passphrase";
    let backup = crate::backup::create(db, pass).unwrap();
    assert!(crate::backup::preview(db, &backup, "incorrect-fixture-passphrase").is_err());
    let preview = crate::backup::preview(db, &backup, pass).unwrap();
    assert_eq!(preview["tasks"], 1);
    let before = db.workspace.tasks[0].name.clone();
    db.workspace.tasks[0].name = "Changed fixture".into();
    assert!(crate::backup::restore(db, &backup, pass, "invalid-preview").is_err());
    assert_eq!(db.workspace.tasks[0].name, "Changed fixture");
    let restored =
        crate::backup::restore(db, &backup, pass, preview["sha256"].as_str().unwrap()).unwrap();
    assert_eq!(db.workspace.tasks[0].name, before);
    assert!(
        restored["recovery_checkpoint"]
            .as_str()
            .unwrap()
            .starts_with("backup-")
    );
    let bytes = crate::backup::download(db, &backup).unwrap();
    assert!(!bytes.windows(before.len()).any(|w| w == before.as_bytes()));
    assert!(crate::backup::download(db, "../../workspace.json").is_err());
}
#[test]
fn old_workspace_loads_and_operations_persist_without_secrets_in_public_state() {
    let mut f = Fixture::new();
    let db = f.db();
    let source = db.workspace.tasks[0].id.clone();
    db.change(|db| {
        mutate(
            db,
            "monitor",
            json!({"name":"Fixture","source_task":source,"interval_seconds":900,"enabled":false}),
        )
    })
    .unwrap();
    let path = f.directory.clone();
    f.db.take();
    let reloaded = Store::open(&path).unwrap();
    assert_eq!(reloaded.workspace.operations.monitors.len(), 1);
    assert!(!reloaded.workspace.operations.cases.is_empty());
    drop(reloaded);
}
#[test]
fn backup_restores_referenced_png_and_rejects_tampering_without_mutation() {
    let mut f = Fixture::new();
    let db = f.db();
    let screenshots = db.screenshot_dir().unwrap();
    let name = "fixture-backup.png";
    let png = b"\x89PNG\r\n\x1a\nfixture-only";
    std::fs::write(screenshots.join(name), png).unwrap();
    let service = &mut db.workspace.tasks[0].assets[0].services[0];
    service.web_pages = vec![WebPage {
        url: format!("http://192.0.2.10:{}/", service.port),
        scheme: "http".into(),
        status_code: 200,
        content_type: "text/html".into(),
        title: "Fixture".into(),
        screenshot: Some(name.into()),
        screenshot_error: None,
        authenticated: false,
    }];
    let pass = "fixture-backup-passphrase";
    let backup = crate::backup::create(db, pass).unwrap();
    let preview = crate::backup::preview(db, &backup, pass).unwrap();
    assert_eq!(preview["screenshots"], 1);
    let mut changed = crate::backup::download(db, &backup).unwrap();
    *changed.last_mut().unwrap() ^= 1;
    let altered = crate::backup::upload(db, &changed).unwrap();
    let before = serde_json::to_value(&db.workspace).unwrap();
    assert!(crate::backup::restore(db, &altered, pass, &hash(&changed)).is_err());
    assert_eq!(serde_json::to_value(&db.workspace).unwrap(), before);
    std::fs::write(screenshots.join(name), b"\x89PNG\r\n\x1a\nchanged-fixture").unwrap();
    crate::backup::restore(db, &backup, pass, preview["sha256"].as_str().unwrap()).unwrap();
    assert_eq!(db.read_screenshot(name).unwrap(), png);
    assert!(!db.directory().join(".cumo-restore.json").exists());
}
#[test]
fn interrupted_restore_rolls_back_workspace_and_screenshots_on_open() {
    let mut f = Fixture::new();
    let db = f.db();
    let original = serde_json::to_value(&db.workspace).unwrap();
    let path = db.directory().to_path_buf();
    std::fs::create_dir(path.join("restore-previous-fixture")).unwrap();
    std::fs::write(
        path.join("restore-previous-fixture/original.png"),
        b"original fixture",
    )
    .unwrap();
    let shots = db.screenshot_dir().unwrap();
    std::fs::write(shots.join("replacement.png"), b"new fixture").unwrap();
    std::fs::write(path.join(".cumo-restore.json"),serde_json::to_vec(&json!({"stage":"restore-stage-fixture","previous":"restore-previous-fixture","had_previous":true,"workspace":original})).unwrap()).unwrap();
    db.workspace.tasks.clear();
    db.save().unwrap();
    f.db.take();
    let reopened = Store::open(&path).unwrap();
    assert_eq!(reopened.workspace.tasks.len(), 1);
    assert!(path.join("screenshots/original.png").exists());
    assert!(!path.join("screenshots/replacement.png").exists());
    assert!(!path.join(".cumo-restore.json").exists());
}
#[test]
fn invalid_operations_request_rolls_back_every_mutation() {
    let mut f = Fixture::new();
    let db = f.db();
    let before = serde_json::to_value(&db.workspace).unwrap();
    assert!(
        db.change(|db| mutate(
            db,
            "backup-policy",
            json!({"keep":0,"enabled":false,"interval_seconds":900})
        ))
        .is_err()
    );
    assert_eq!(serde_json::to_value(&db.workspace).unwrap(), before);
    assert!(db.change(|db|mutate(db,"asset",json!({"name":"Invalid profile","aliases":["not valid host"],"environment":"production","criticality":"critical","exposure":"internet"}))).is_err());
    assert_eq!(serde_json::to_value(&db.workspace).unwrap(), before);
}
#[cfg(unix)]
#[test]
fn scheduled_key_rejects_public_permissions_and_symlinks() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let f = Fixture::new();
    let key = f.directory.join("fixture.key");
    std::fs::write(&key, b"fixture-backup-passphrase").unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(crate::backup::read_secret(key.to_str().unwrap()).is_err());
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        crate::backup::read_secret(key.to_str().unwrap()).unwrap(),
        "fixture-backup-passphrase"
    );
    let link = f.directory.join("link.key");
    symlink(&key, &link).unwrap();
    assert!(crate::backup::read_secret(link.to_str().unwrap()).is_err());
}
#[test]
fn restart_keeps_delivery_attempt_limits_and_marks_verification_inconclusive() {
    let mut w = Workspace::default();
    w.operations.deliveries = vec![
        Delivery {
            id: "last-attempt".into(),
            status: "sending".into(),
            attempts: 5,
            ..Default::default()
        },
        Delivery {
            id: "retry".into(),
            status: "sending".into(),
            attempts: 1,
            ..Default::default()
        },
    ];
    w.operations.verifications.push(Verification {
        status: "running".into(),
        ..Default::default()
    });
    bootstrap(&mut w);
    assert_eq!(w.operations.deliveries[0].status, "failed");
    assert_eq!(w.operations.deliveries[1].status, "pending");
    assert_eq!(w.operations.verifications[0].status, "inconclusive");
}
#[test]
fn editing_monitor_keeps_last_run_history() {
    let mut f = Fixture::new();
    let db = f.db();
    let source = db.workspace.tasks[0].id.clone();
    let result=mutate(db,"monitor",json!({"name":"Fixture monitor","source_task":source,"enabled":true,"interval_seconds":900,"next_run":100})).unwrap();
    maintenance(&mut db.workspace, 100);
    let last_task = db.workspace.operations.monitors[0].last_task.clone();
    mutate(db,"monitor",json!({"id":result["id"],"name":"Edited fixture","source_task":source,"enabled":false,"interval_seconds":1800})).unwrap();
    assert_eq!(db.workspace.operations.monitors[0].last_run, 100);
    assert_eq!(db.workspace.operations.monitors[0].last_task, last_task);
}

#[test]
fn legacy_monitor_records_default_to_the_task_source() {
    let monitor: Monitor = serde_json::from_value(json!({
        "id":"monitor-1",
        "name":"Legacy monitor",
        "source_task":"task-1",
        "enabled":true,
        "interval_seconds":900,
        "next_run":100,
        "window_start":0,
        "window_end":0
    }))
    .unwrap();
    assert_eq!(monitor.source, "task");
    assert!(monitor.smb_scan_id.is_none());
    assert!(monitor.smb_baseline_id.is_none());
    assert!(monitor.smb_last_scan.is_none());
}

#[test]
fn smb_monitor_validation_requires_a_template_scan() {
    let monitor = Monitor {
        id: "monitor-2".into(),
        name: "SMB monitor".into(),
        source: "smb".into(),
        interval_seconds: 900,
        ..Default::default()
    };
    let operations = Operations {
        monitors: vec![monitor],
        ..Default::default()
    };
    assert!(validate(&operations).is_err());
}

#[test]
fn resaving_a_monitor_keeps_its_schedule_unless_the_cadence_changes() {
    let mut f = Fixture::new();
    let db = f.db();
    let source = db.workspace.tasks[0].id.clone();
    let result = mutate(
        db,
        "monitor",
        json!({"name":"Scheduled","source_task":source,"enabled":true,"interval_seconds":900,"next_run":5_000}),
    )
    .unwrap();
    let id = result["id"].clone();
    assert_eq!(db.workspace.operations.monitors[0].next_run, 5_000);

    // Renaming or toggling must not push the run out by a whole interval.
    mutate(
        db,
        "monitor",
        json!({"id":id,"name":"Renamed","source_task":source,"enabled":false,"interval_seconds":900}),
    )
    .unwrap();
    assert_eq!(
        db.workspace.operations.monitors[0].next_run, 5_000,
        "re-saving without a cadence change must keep the scheduled slot"
    );

    // A changed cadence does reschedule, because the old slot no longer matches.
    mutate(
        db,
        "monitor",
        json!({"id":id,"name":"Rescheduled","source_task":source,"enabled":true,"interval_seconds":1800}),
    )
    .unwrap();
    assert_ne!(
        db.workspace.operations.monitors[0].next_run, 5_000,
        "a changed interval must compute a new slot"
    );
}

#[test]
fn restore_disables_detection_and_ad_followups_and_rejects_invalid_new_state() {
    let mut f = Fixture::new();
    let db = f.db();
    let source = db.workspace.tasks[0].id.clone();
    let finished = db.workspace.tasks[0].finished_at;
    db.workspace.ad_discoveries.insert(
        source.clone(),
        crate::ad_discovery::Job {
            task_id: source.clone(),
            scope: db.workspace.tasks[0].targets.clone(),
            exclusions: db.workspace.tasks[0].exclusions.clone(),
            status: "queued".into(),
            ..Default::default()
        },
    );
    db.workspace.tasks[0].nuclei_report.status = "running".into();
    let pass = "fixture-review-backup-passphrase";
    let backup = crate::backup::create(db, pass).unwrap();
    let preview = crate::backup::preview(db, &backup, pass).unwrap();
    crate::backup::restore(db, &backup, pass, preview["sha256"].as_str().unwrap()).unwrap();
    for feed in crate::detection::FEEDS {
        assert_eq!(
            db.workspace
                .detection
                .schedules
                .get(feed)
                .unwrap()
                .interval_hours,
            0,
            "{feed} must require explicit reactivation"
        );
    }
    assert_eq!(db.workspace.tasks[0].nuclei_report.status, "interrupted");
    let job = &db.workspace.ad_discoveries[&source];
    assert_eq!(job.status, "failed");
    assert_eq!(job.source_finished_at, finished);
    db.workspace
        .detection
        .schedules
        .get_mut("nvd")
        .unwrap()
        .interval_hours = 721;
    let invalid = crate::backup::create(db, pass).unwrap();
    assert!(crate::backup::preview(db, &invalid, pass).is_err());
}

#[test]
fn failed_restore_preserves_custom_dictionaries_after_reopening() {
    let mut f = Fixture::new();
    let db = f.db();
    let pass = "fixture-rollback-passphrase";
    let backup = crate::backup::create(db, pass).unwrap();
    let preview = crate::backup::preview(db, &backup, pass).unwrap();
    crate::auth::replace_dictionary(
        &mut db.workspace.dictionary_overrides,
        "ssh",
        "operator:fixture-only-value\n",
    )
    .unwrap();
    let expected = db.workspace.dictionary_overrides["ssh"].clone();
    db.save().unwrap();
    let path = db.directory().to_path_buf();
    // Block only Store::save; journal recovery uses its separate atomic temporary name.
    std::fs::create_dir(path.join("workspace.json.tmp")).unwrap();
    assert!(
        crate::backup::restore(db, &backup, pass, preview["sha256"].as_str().unwrap()).is_err()
    );
    f.db.take();
    let reopened = Store::open(&path).unwrap();
    assert_eq!(
        reopened
            .workspace
            .dictionary_overrides
            .get("ssh")
            .map(String::as_str),
        Some(expected.as_str())
    );
}

#[test]
fn backup_preview_rejects_safe_task_with_a_missing_profile_index() {
    let mut f = Fixture::new();
    let db = f.db();
    let task = &mut db.workspace.tasks[0];
    task.safe_discovery = Some(Default::default());
    task.nuclei = None;
    task.audit = Default::default();
    task.advanced.host_liveness = false;
    let pass = "fixture-profile-integrity-passphrase";
    let backup = crate::backup::create(db, pass).unwrap();
    assert!(
        crate::backup::preview(db, &backup, pass)
            .unwrap_err()
            .contains("profile index")
    );
}

#[test]
fn legacy_case_records_load_as_workspace_scan_cases() {
    let legacy = json!({
        "key": "a".repeat(64),
        "task_id": "task-1",
        "finding_id": "finding-1",
        "host": "192.0.2.10",
        "port": 23,
        "title": "Telnet exposed",
        "severity": "medium",
        "evidence_class": "exposure_observation",
        "confidence": "observed",
        "state": "open"
    });
    let case: Case = serde_json::from_value(legacy).expect("legacy case");
    assert_eq!(case.source, "task");
    assert!(case.smb_scan_id.is_none());
    assert!(case.smb_finding_key.is_none());
    assert!(!case.smb_source_removed);
    let encoded = serde_json::to_value(&case).unwrap();
    assert_eq!(encoded["source"], "task");
    assert!(encoded.get("smb_scan_id").is_none());
    assert!(encoded.get("smb_finding_key").is_none());
    assert!(encoded.get("smb_source_removed").is_none());
}

#[test]
fn smb_cases_require_a_known_source_and_stable_finding_identity() {
    let key = "b".repeat(64);
    let mut operations = Operations::default();
    operations.cases.insert(
        key.clone(),
        Case {
            key: key.clone(),
            source: "smb".into(),
            host: "192.0.2.10".into(),
            state: "open".into(),
            ..Default::default()
        },
    );
    assert!(
        validate(&operations).is_err(),
        "an SMB case must keep the identity that survives scan deletion"
    );
    operations.cases.get_mut(&key).unwrap().smb_finding_key =
        Some("smb-file\n192.0.2.10\npublic\nusers\\a\\.aws\\credentials".into());
    validate(&operations).expect("bounded SMB case");
    operations.cases.get_mut(&key).unwrap().source = "other".into();
    assert!(
        validate(&operations).is_err(),
        "unknown sources are invalid"
    );
}
