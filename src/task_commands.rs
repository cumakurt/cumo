// SPDX-License-Identifier: AGPL-3.0-only
//! Task command eligibility and state transitions shared by every API entry point.
//!
//! This module validates commands and commits the resulting state transition.
//! Irreversible runtime actions such as session revocation or controller
//! signalling remain in the route layer.

use crate::model::Task;
use crate::store::{Store, now};
use serde_json::{Value, json};

/// Applies one `/api/tasks/{id}/{action}` command to the workspace.
///
/// Pause, resume and stop only touch task state, so they use the narrow
/// rollback journal. Rerun, append and delete also reset inventory, findings,
/// logs, coverage and AD jobs and therefore keep the full `Store::change`
/// snapshot. This function never touches runtime controllers or sessions.
pub(crate) fn apply(db: &mut Store, id: &str, action: &str) -> Result<Value, String> {
    reject_while_active(db, id, action)?;
    validate_selection(db, id, action)?;
    if action == "stop"
        && db
            .workspace
            .tasks
            .iter()
            .any(|task| task.id == id && task.status == "completed")
        && db.workspace.ad_discoveries.get(id).is_some_and(|job| {
            ["waiting_scan", "queued", "running", "blocked_policy"].contains(&job.status.as_str())
        })
    {
        return db.change(|db| {
            let job = db
                .workspace
                .ad_discoveries
                .get_mut(id)
                .ok_or("AD job removed")?;
            job.status = "stopped".into();
            db.event(format!("Task AD follow-up stopped: {id}"));
            Ok(json!({"ok":true}))
        });
    }
    if ["pause", "resume", "stop"].contains(&action) {
        db.change_task_transition_with_event(id, &format!("Task {action}: {id}"), |task| {
            transition_task(task, action)
        })?;
    } else {
        db.change(|db| {
            transition(db, id, action)?;
            if action == "rerun" || action == "append" {
                reset_reselection_state(db, id);
            }
            if action == "delete" {
                db.workspace.task_logs.remove(id);
                db.workspace
                    .ad_reports
                    .retain(|report| report.task_id != id);
            }
            db.event(format!("Task {action}: {id}"));
            Ok(())
        })?;
    }
    Ok(json!({"ok":true}))
}

/// Destructive commands must wait for the engine to release the task.
fn reject_while_active(db: &Store, id: &str, action: &str) -> Result<(), String> {
    if ["rerun", "append", "delete"].contains(&action) && db.active_tasks.contains(id) {
        return Err("The scan is still stopping. Wait for in-flight connections to finish".into());
    }
    Ok(())
}

/// A rerun or append reuses the task's frozen rule snapshot, so the current
/// selection and policy must still accept it before any state changes.
fn validate_selection(db: &Store, id: &str, action: &str) -> Result<(), String> {
    if action == "rerun" || action == "append" {
        let task = db
            .workspace
            .tasks
            .iter()
            .find(|task| task.id == id)
            .ok_or("Task not found")?;
        if task.discovery_mode == "ad" {
            return Err("Run the AD assessment again from its AD form and re-enter the directory credentials".into());
        }
        if crate::desktop_import::is_imported_evidence(task) {
            return Err("Imported remote desktop reports are historical. Create a new scan with an explicit scope".into());
        }
        crate::rules::validate_selection(task.rule_ids.as_deref(), &task.custom_rule_snapshot)?;
        crate::scan_policy::task(&db.workspace.assurance.policy, task, None)?;
    }
    Ok(())
}

/// Credential lists are cleared when a scan stops, so a rerun can only proceed
/// when the original workflow used a bundled dictionary that is still available.
fn ensure_credentials_retained(task: &Task) -> Result<(), String> {
    if task.audit.enabled
        && task.audit.passwords.is_empty()
        && !crate::auth::uses_bundled_dictionary(&task.audit)
    {
        return Err(
            "Credential passwords are not retained. Create a new scan and supply the credential list again"
                .into(),
        );
    }
    Ok(())
}

fn transition(db: &mut Store, id: &str, action: &str) -> Result<(), String> {
    let task = task_mut(db, id)?;
    match action {
        "pause" | "resume" | "stop" => return transition_task(task, action),
        "rerun" if !["queued", "running", "paused"].contains(&task.status.as_str()) => {
            ensure_credentials_retained(task)?;
            task.nuclei_report = Default::default();
            task.status = "queued".into();
            task.phase = "discovery".into();
            task.scheduled_at = 0;
            task.checked = 0;
            task.assets.clear();
            task.findings.clear();
            task.error = None;
            task.finished_at = None;
            task.append_mode = false;
        }
        "append" if !["queued", "running", "paused"].contains(&task.status.as_str()) => {
            ensure_credentials_retained(task)?;
            task.nuclei_report = Default::default();
            task.status = "queued".into();
            task.phase = "discovery".into();
            task.scheduled_at = 0;
            task.checked = 0;
            task.error = None;
            task.finished_at = None;
            task.append_mode = true;
        }
        "delete" if !["running", "paused"].contains(&task.status.as_str()) => {
            db.workspace.tasks.retain(|task| task.id != id);
        }
        _ => return Err("Action is not available for the task's current state".into()),
    }
    Ok(())
}

/// State-only transitions share one implementation for the narrow and full
/// transactional paths.
fn transition_task(task: &mut Task, action: &str) -> Result<(), String> {
    match action {
        "pause" if task.status == "running" => {
            task.status = "paused".into();
        }
        "resume" if task.status == "paused" => {
            task.status = "running".into();
        }
        "stop" if ["queued", "running", "paused"].contains(&task.status.as_str()) => {
            task.status = "stopped".into();
            task.phase = "stopped".into();
            task.audit.passwords.clear();
            task.finished_at = Some(now());
            task.append_mode = false;
            // Surface Nuclei stop immediately so the UI does not keep a stale "running" report.
            if matches!(task.nuclei_report.status.as_str(), "running" | "queued") {
                task.nuclei_report.status = "stopped".into();
                task.nuclei_report.finished_at = Some(now());
                if task
                    .nuclei_report
                    .error
                    .as_ref()
                    .is_none_or(String::is_empty)
                {
                    task.nuclei_report.error = Some("Nuclei scan stopped".into());
                }
            }
        }
        _ => return Err("Action is not available for the task's current state".into()),
    }
    Ok(())
}

fn task_mut<'a>(db: &'a mut Store, id: &str) -> Result<&'a mut Task, String> {
    db.workspace
        .tasks
        .iter_mut()
        .find(|task| task.id == id)
        .ok_or_else(|| "Task not found".into())
}

/// Reruns and appends start from a clean log, coverage, and AD discovery slate.
fn reset_reselection_state(db: &mut Store, id: &str) {
    db.workspace.task_logs.entry(id.into()).or_default().reset();
    db.workspace.assurance.coverage.remove(id);
    if let Some(job) = db.workspace.ad_discoveries.get_mut(id) {
        *job = crate::ad_discovery::Job {
            task_id: job.task_id.clone(),
            scope: job.scope.clone(),
            exclusions: job.exclusions.clone(),
            status: "waiting_scan".into(),
            ..Default::default()
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const UNAVAILABLE: &str = "Action is not available for the task's current state";
    const STOPPING: &str = "The scan is still stopping. Wait for in-flight connections to finish";
    const CREDENTIALS: &str = "Credential passwords are not retained. Create a new scan and supply the credential list again";

    fn sample_task() -> Task {
        let document: Value =
            serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
        serde_json::from_value(document["tasks"][0].clone()).unwrap()
    }

    struct Fixture {
        store: Option<Store>,
        directory: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let directory = std::env::temp_dir().join(crate::operations::id("cumo-task-commands"));
            let store = Store::open(&directory).unwrap();
            Self {
                store: Some(store),
                directory,
            }
        }

        fn with_task(mut self, id: &str, status: &str) -> Self {
            let mut task = sample_task();
            task.id = id.into();
            task.status = status.into();
            self.store().workspace.tasks.push(task);
            self
        }

        fn store(&mut self) -> &mut Store {
            self.store.as_mut().expect("fixture store is present")
        }

        fn task(&self, id: &str) -> &Task {
            self.store
                .as_ref()
                .expect("fixture store is present")
                .workspace
                .tasks
                .iter()
                .find(|task| task.id == id)
                .expect("task remains in the workspace")
        }

        /// Read the committed snapshot without reopening the store, because
        /// `Store::open` intentionally rewrites live statuses on recovery.
        fn persisted_workspace(&self) -> crate::model::Workspace {
            let document = std::fs::read(self.directory.join("workspace.json"))
                .expect("the transition committed a snapshot");
            serde_json::from_slice(&document).expect("the snapshot is a workspace document")
        }

        fn persisted_task(&self, id: &str) -> Task {
            self.persisted_workspace()
                .tasks
                .into_iter()
                .find(|task| task.id == id)
                .expect("the task remains in the snapshot")
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            // Release the workspace lock before removing the temporary directory.
            drop(self.store.take());
            let _ = std::fs::remove_dir_all(&self.directory);
        }
    }

    #[test]
    fn narrow_transition_event_is_persisted_with_the_snapshot() {
        let mut fixture = Fixture::new().with_task("event-task", "running");
        apply(fixture.store(), "event-task", "pause").unwrap();
        let persisted = fixture.persisted_workspace();
        assert!(
            persisted
                .events
                .iter()
                .any(|event| event.message == "Task pause: event-task"),
            "the narrow commit must persist the same event as the full path"
        );
        assert_eq!(fixture.persisted_task("event-task").status, "paused");
        assert_eq!(persisted.events[0].message, "Task pause: event-task");
        let log = persisted.task_logs.get("event-task").unwrap();
        assert_eq!(log.total, 1);
        assert_eq!(log.events.back().unwrap().message, "Task pause: event-task");
    }

    #[test]
    fn pause_only_applies_to_running_tasks() {
        let mut fixture = Fixture::new().with_task("running", "running");
        apply(fixture.store(), "running", "pause").unwrap();
        assert_eq!(fixture.task("running").status, "paused");
        assert_eq!(
            apply(fixture.store(), "running", "pause").unwrap_err(),
            UNAVAILABLE
        );

        let mut queued = Fixture::new().with_task("queued", "queued");
        assert_eq!(
            apply(queued.store(), "queued", "pause").unwrap_err(),
            UNAVAILABLE
        );
    }

    #[test]
    fn resume_only_applies_to_paused_tasks() {
        let mut fixture = Fixture::new().with_task("paused", "paused");
        apply(fixture.store(), "paused", "resume").unwrap();
        assert_eq!(fixture.task("paused").status, "running");
        assert_eq!(
            apply(fixture.store(), "paused", "resume").unwrap_err(),
            UNAVAILABLE
        );

        let mut completed = Fixture::new().with_task("completed", "completed");
        assert_eq!(
            apply(completed.store(), "completed", "resume").unwrap_err(),
            UNAVAILABLE
        );
    }

    #[test]
    fn stop_only_applies_to_live_tasks_and_surfaces_nuclei_stop() {
        let mut fixture = Fixture::new().with_task("running", "running");
        fixture.store().workspace.tasks[0].nuclei_report.status = "running".into();
        apply(fixture.store(), "running", "stop").unwrap();
        let task = fixture.task("running");
        assert_eq!(task.status, "stopped");
        assert_eq!(task.phase, "stopped");
        assert!(task.finished_at.is_some());
        assert!(!task.append_mode);
        assert_eq!(task.nuclei_report.status, "stopped");
        assert_eq!(
            task.nuclei_report.error.as_deref(),
            Some("Nuclei scan stopped")
        );

        let mut completed = Fixture::new().with_task("completed", "completed");
        assert_eq!(
            apply(completed.store(), "completed", "stop").unwrap_err(),
            UNAVAILABLE
        );
    }

    #[test]
    fn rerun_and_append_are_rejected_while_the_worker_is_active() {
        let mut fixture = Fixture::new().with_task("active", "completed");
        fixture.store().active_tasks.insert("active".into());
        assert_eq!(
            apply(fixture.store(), "active", "rerun").unwrap_err(),
            STOPPING
        );
        assert_eq!(
            apply(fixture.store(), "active", "append").unwrap_err(),
            STOPPING
        );
        assert_eq!(
            apply(fixture.store(), "active", "delete").unwrap_err(),
            STOPPING
        );
    }

    #[test]
    fn rerun_and_append_require_retained_credentials() {
        let mut fixture = Fixture::new().with_task("credentials", "completed");
        let task = &mut fixture.store().workspace.tasks[0];
        task.audit.enabled = true;
        task.audit.passwords.clear();
        task.audit.credential_mode = "password_only".into();

        assert_eq!(
            apply(fixture.store(), "credentials", "rerun").unwrap_err(),
            CREDENTIALS
        );
        assert_eq!(
            apply(fixture.store(), "credentials", "append").unwrap_err(),
            CREDENTIALS
        );
        assert_eq!(fixture.task("credentials").status, "completed");
    }

    #[test]
    fn bundled_credentials_allow_a_rerun_with_a_clean_state() {
        let mut fixture = Fixture::new().with_task("bundled", "completed");
        let task = &mut fixture.store().workspace.tasks[0];
        task.audit.enabled = true;
        task.audit.passwords.clear();
        task.audit.credential_mode = "bundled".into();
        assert!(!fixture.task("bundled").assets.is_empty());

        apply(fixture.store(), "bundled", "rerun").unwrap();
        let task = fixture.task("bundled");
        assert_eq!(task.status, "queued");
        assert_eq!(task.phase, "discovery");
        assert!(task.assets.is_empty());
        assert!(task.findings.is_empty());
        assert_eq!(task.scheduled_at, 0);
        assert_eq!(task.checked, 0);
        assert!(!task.append_mode);
        assert!(
            fixture
                .store
                .as_ref()
                .unwrap()
                .workspace
                .task_logs
                .contains_key("bundled")
        );
    }

    #[test]
    fn append_keeps_the_inventory_and_enables_append_mode() {
        let mut fixture = Fixture::new().with_task("append", "completed");
        let assets = fixture.task("append").assets.len();
        apply(fixture.store(), "append", "append").unwrap();
        let task = fixture.task("append");
        assert_eq!(task.status, "queued");
        assert_eq!(task.assets.len(), assets);
        assert!(task.append_mode);
    }

    #[test]
    fn delete_removes_the_task_and_its_logs() {
        let mut fixture = Fixture::new().with_task("delete-me", "completed");
        fixture
            .store()
            .workspace
            .task_logs
            .insert("delete-me".into(), Default::default());
        apply(fixture.store(), "delete-me", "delete").unwrap();
        assert!(
            fixture
                .store
                .as_ref()
                .unwrap()
                .workspace
                .tasks
                .iter()
                .all(|task| task.id != "delete-me")
        );
        assert!(
            !fixture
                .store
                .as_ref()
                .unwrap()
                .workspace
                .task_logs
                .contains_key("delete-me")
        );
        assert!(
            fixture
                .store
                .as_ref()
                .unwrap()
                .workspace
                .events
                .iter()
                .any(|event| event.message == "Task delete: delete-me")
        );
    }

    #[test]
    fn delete_is_unavailable_while_the_task_is_live() {
        let mut fixture = Fixture::new().with_task("live", "running");
        assert_eq!(
            apply(fixture.store(), "live", "delete").unwrap_err(),
            UNAVAILABLE
        );
    }

    #[test]
    fn unknown_action_and_missing_task_report_existing_errors() {
        let mut fixture = Fixture::new().with_task("known", "completed");
        assert_eq!(
            apply(fixture.store(), "known", "explode").unwrap_err(),
            UNAVAILABLE
        );
        assert_eq!(
            apply(fixture.store(), "missing", "pause").unwrap_err(),
            "Task not found"
        );
    }

    #[test]
    fn narrow_transitions_persist_and_leave_other_task_detail_unchanged() {
        let mut fixture = Fixture::new().with_task("running", "running");
        {
            let task = &mut fixture.store().workspace.tasks[0];
            task.audit.passwords = vec!["transient".into()];
            task.scheduled_at = 1234;
            task.checked = 7;
            task.error = Some("previous error".into());
            task.finished_at = Some(99);
            task.append_mode = true;
        }
        let before = serde_json::to_value(fixture.task("running")).unwrap();

        apply(fixture.store(), "running", "pause").unwrap();
        let mut expected = before.clone();
        expected["status"] = json!("paused");
        assert_eq!(
            serde_json::to_value(fixture.persisted_task("running")).unwrap(),
            expected
        );

        apply(fixture.store(), "running", "resume").unwrap();
        assert_eq!(
            serde_json::to_value(fixture.persisted_task("running")).unwrap(),
            before
        );
        assert_eq!(
            fixture.task("running").audit.passwords,
            vec!["transient".to_string()]
        );
    }

    #[test]
    fn narrow_transition_keeps_the_inventory_untouched() {
        // Behavior-only check: the narrow journal copies no asset/finding detail,
        // so the transition must leave both collections exactly as they were.
        let mut fixture = Fixture::new().with_task("running", "running");
        let before = fixture.task("running");
        assert!(!before.assets.is_empty());
        assert!(!before.findings.is_empty());
        let assets = serde_json::to_value(&before.assets).unwrap();
        let findings = serde_json::to_value(&before.findings).unwrap();

        apply(fixture.store(), "running", "stop").unwrap();

        let task = fixture.task("running");
        assert_eq!(serde_json::to_value(&task.assets).unwrap(), assets);
        assert_eq!(serde_json::to_value(&task.findings).unwrap(), findings);
    }

    #[test]
    fn failed_persistence_rolls_back_the_narrow_journal() {
        let mut fixture = Fixture::new().with_task("running", "running");
        {
            let task = &mut fixture.store().workspace.tasks[0];
            task.audit.passwords = vec!["transient".into(), "second".into()];
            task.phase = "discovery · probing".into();
            task.scheduled_at = 4321;
            task.checked = 17;
            task.error = Some("previous error".into());
            task.finished_at = Some(123);
            task.append_mode = true;
            task.nuclei_report.status = "running".into();
            task.nuclei_report.error = Some("in flight".into());
        }
        let before = serde_json::to_value(fixture.task("running")).unwrap();
        let passwords = fixture.task("running").audit.passwords.clone();
        let assets = serde_json::to_value(&fixture.task("running").assets).unwrap();
        let findings = serde_json::to_value(&fixture.task("running").findings).unwrap();

        for _ in 0..crate::task_log::LIMIT + 1 {
            fixture.store().event("Task running: prior event".into());
        }
        let events = serde_json::to_value(&fixture.store().workspace.events).unwrap();
        let logs = serde_json::to_value(&fixture.store().workspace.task_logs).unwrap();
        fixture.store().pause_persistence().unwrap();
        let error = apply(fixture.store(), "running", "stop").unwrap_err();
        fixture.store().resume_persistence();
        assert_eq!(error, "Workspace persistence is temporarily unavailable");
        assert_eq!(
            serde_json::to_value(&fixture.store().workspace.events).unwrap(),
            events
        );
        assert_eq!(
            serde_json::to_value(&fixture.store().workspace.task_logs).unwrap(),
            logs
        );

        let task = fixture.task("running");
        assert_eq!(serde_json::to_value(task).unwrap(), before);
        assert_eq!(task.audit.passwords, passwords);
        assert_eq!(serde_json::to_value(&task.assets).unwrap(), assets);
        assert_eq!(serde_json::to_value(&task.findings).unwrap(), findings);
    }

    #[test]
    fn stop_clears_transient_credentials_and_preserves_the_credential_mode() {
        let mut fixture = Fixture::new().with_task("running", "running");
        {
            let task = &mut fixture.store().workspace.tasks[0];
            task.audit.enabled = true;
            task.audit.passwords = vec!["transient".into()];
            task.audit.credential_mode = "password_only".into();
        }

        apply(fixture.store(), "running", "stop").unwrap();

        let task = fixture.persisted_task("running");
        assert!(task.audit.passwords.is_empty());
        assert_eq!(task.audit.credential_mode, "password_only");
        assert_eq!(
            apply(fixture.store(), "running", "rerun").unwrap_err(),
            CREDENTIALS
        );
    }
}
