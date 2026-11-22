// SPDX-License-Identifier: AGPL-3.0-only
use crate::{
    ad,
    model::Task,
    scanner::SharedStore,
    store::{Store, now},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{net::IpAddr, thread, time::Duration};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SavedAssessment {
    domains: Vec<String>,
    controllers: Vec<ad::Controller>,
    dns_server: Option<IpAddr>,
    allowed_networks: String,
    ca_certificate: String,
    directory_inventory: bool,
    #[serde(default)]
    named_inventory: bool,
    #[serde(default)]
    healthcheck: bool,
    allow_ntlm_fallback: bool,
    requires_credentials: bool,
}
impl From<&ad::Request> for SavedAssessment {
    fn from(request: &ad::Request) -> Self {
        Self {
            domains: request.domains.clone(),
            controllers: request.controllers.clone(),
            dns_server: request.dns_server,
            allowed_networks: request.allowed_networks.clone(),
            ca_certificate: request.ca_certificate.clone(),
            directory_inventory: request.directory_inventory,
            named_inventory: request.named_inventory,
            healthcheck: request.healthcheck,
            allow_ntlm_fallback: request.allow_ntlm_fallback,
            requires_credentials: !request.username.is_empty(),
        }
    }
}

fn save_report(db: &mut Store, report: ad::Report) -> Result<(), String> {
    if db.workspace.ad_reports.len() >= 10 {
        let index = db
            .workspace
            .ad_reports
            .iter()
            .position(|report| {
                !db.workspace
                    .ad_discoveries
                    .values()
                    .any(|job| job.status != "completed" && job.report_id == report.id)
            })
            .ok_or("AD report history is full of active discoveries")?;
        db.workspace.ad_reports.remove(index);
    }
    db.workspace.ad_reports.push(report);
    Ok(())
}

fn tracked(store: &SharedStore, body: &[u8]) -> Result<Value, String> {
    let mut value: Value =
        serde_json::from_slice(body).map_err(|_| "Invalid AD assessment request")?;
    let params = value
        .as_object_mut()
        .ok_or("Invalid AD assessment request")?;
    let name = params
        .remove("name")
        .and_then(|name| name.as_str().map(str::trim).map(str::to_owned))
        .unwrap_or_default();
    if name.is_empty() || name.len() > 120 || name.chars().any(char::is_control) {
        return Err("AD task name must contain 1 to 120 characters".into());
    }
    let previous = params
        .remove("task_id")
        .map(serde_json::from_value::<String>)
        .transpose()
        .map_err(|_| "Invalid AD task ID")?;
    let request: ad::Request = serde_json::from_value(value)
        .map_err(|_| "Invalid AD assessment request; check the input fields")?;
    ad::validate_request(&request)?;
    let saved = SavedAssessment::from(&request);
    let _busy = crate::detection_api::begin(store)?;
    let id = previous
        .clone()
        .unwrap_or_else(|| crate::operations::id("ad-task"));
    let task = Task {
        id: id.clone(),
        name,
        targets: saved.allowed_networks.clone(),
        ports: "88,389,445,636,3268,3269".into(),
        exclusions: String::new(),
        status: "running".into(),
        created_at: now(),
        scheduled_at: 0,
        finished_at: None,
        checked: 0,
        total: if saved.dns_server.is_some() && !saved.domains.is_empty() {
            8
        } else {
            saved
                .controllers
                .iter()
                .map(|dc| dc.address)
                .collect::<std::collections::BTreeSet<_>>()
                .len()
        },
        assets: vec![],
        findings: vec![],
        error: None,
        phase: "AD controller discovery".into(),
        discovery_mode: "ad".into(),
        scan_tuning: None,
        web_scan: false,
        safe_discovery: None,
        nuclei: None,
        nuclei_report: Default::default(),
        assessments: false,
        advanced: Default::default(),
        rule_ids: None,
        custom_rule_snapshot: vec![],
        random_scan_ip: false,
        deep_analysis: false,
        audit: Default::default(),
        append_mode: false,
        network_interface: String::new(),
        http_proxy: String::new(),
    };
    {
        let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
        db.change(|db| {
            if previous.is_some() {
                let existing = db.workspace.ad_assessments.get(&id).ok_or("AD task not found")?;
                if existing.requires_credentials && !saved.requires_credentials {
                    return Err("Re-enter the directory account and password before running this AD task again".into());
                }
                let row = db.workspace.tasks.iter_mut().find(|row| row.id == id && row.discovery_mode == "ad").ok_or("AD task not found")?;
                *row = task;
            } else {
                if db.workspace.tasks.len() >= 200 { return Err("Workspace task limit reached".into()); }
                db.workspace.tasks.insert(0, task);
            }
            db.workspace.ad_assessments.insert(id.clone(), saved);
            db.event(format!("Task AD assessment started: {id}"));
            Ok(())
        })?;
        db.active_tasks.insert(id.clone());
    }
    let shared = store.clone();
    let worker_id = id.clone();
    let started = thread::Builder::new()
        .name("cumo-ad-assessment".into())
        .spawn(move || {
            let _busy = _busy;
            let result = ad::assess_tracked(
                request,
                &mut crate::ad_transport::Native::new(),
                |phase, checked| checkpoint(&shared, &worker_id, phase, checked),
            );
            finish(&shared, &worker_id, result);
        });
    if started.is_err() {
        finish(store, &id, Err("Could not start the AD worker".into()));
        return Err("Could not start the AD worker".into());
    }
    Ok(json!({"id":id}))
}

fn checkpoint(store: &SharedStore, id: &str, phase: &str, checked: usize) -> Result<(), String> {
    loop {
        {
            let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
            let task = db
                .workspace
                .tasks
                .iter()
                .find(|task| task.id == id)
                .ok_or("AD task not found")?;
            if db.is_shutting_down() || !["running", "paused"].contains(&task.status.as_str()) {
                return Err("AD assessment stopped".into());
            }
            if task.status == "running" {
                if task.phase != phase || task.checked != checked {
                    db.change_task_transition_with_event(
                        id,
                        &format!("Task {phase}: {id}"),
                        |task| {
                            task.phase = phase.into();
                            task.checked = checked;
                            Ok(())
                        },
                    )?;
                }
                return Ok(());
            }
        }
        thread::sleep(Duration::from_millis(150));
    }
}

fn finish(store: &SharedStore, id: &str, result: Result<ad::Report, String>) {
    let Ok(mut db) = store.lock() else {
        return;
    };
    db.active_tasks.remove(id);
    let result = db.change(|db| {
        let position = db
            .workspace
            .tasks
            .iter()
            .position(|task| task.id == id)
            .ok_or("AD task not found")?;
        if db.workspace.tasks[position].status == "stopped" {
            return Ok(());
        }
        let result = result.and_then(|mut report| {
            report.name = db.workspace.tasks[position].name.clone();
            report.task_id = id.into();
            let controllers = report.controllers.len();
            save_report(db, report)?;
            Ok(controllers)
        });
        let task = &mut db.workspace.tasks[position];
        match result {
            Ok(controllers) => {
                task.status = "completed".into();
                task.total = controllers;
                task.checked = controllers;
            }
            Err(error) => {
                task.status = "failed".into();
                task.error = Some(error);
            }
        }
        task.phase = task.status.clone();
        task.finished_at = Some(now());
        db.event(format!("Task AD assessment finished: {id}"));
        Ok(())
    });
    if let Err(error) = result {
        eprintln!("Save AD task result: {error}");
    }
}
pub fn dispatch(
    store: &SharedStore,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<Value, String> {
    if method == "GET" {
        if let Some(result) = crate::ad_reporting::text_export(store, path) {
            return result;
        }
        let db = store.lock().map_err(|_| "Workspace lock failed")?;
        if let Some(id) = path.strip_prefix("/api/ad/tasks/") {
            return db
                .workspace
                .ad_assessments
                .get(id)
                .map(|assessment| json!(assessment))
                .ok_or("AD task not found".into());
        }
        if path == "/api/ad" {
            return Ok(
                json!({"reports":db.workspace.ad_reports,"discoveries":db.workspace.ad_discoveries.values().map(|j|json!({"task_id":j.task_id,"status":j.status,"scope":j.scope,"exclusions":j.exclusions,"processed":j.processed,"total":j.controllers.len(),"error":j.error,"scan_status":db.workspace.tasks.iter().find(|t|t.id==j.task_id).map(|t|t.status.as_str())})).collect::<Vec<_>>()}),
            );
        }
        if let Some(id) = path.strip_prefix("/api/ad/reports/") {
            return db
                .workspace
                .ad_reports
                .iter()
                .find(|r| r.id == id)
                .map(|r| json!(r))
                .ok_or("AD report not found".into());
        }
    }
    if method == "POST" && path == "/api/ad/discover" {
        return crate::ad_discovery::create(store, body);
    }
    if method == "POST" && matches!(path, "/api/ad/test-connection" | "/api/ad/tasks") {
        if body.len() > 131072 {
            return Err("AD request exceeds 128 KiB".into());
        }
        if path == "/api/ad/tasks" {
            return tracked(store, body);
        }
        let request =
            serde_json::from_slice(body).map_err(|_| "Invalid AD connection test request")?;
        let _busy = crate::detection_api::begin(store)?;
        let report = ad::test_connection(request, &mut crate::ad_transport::Native::new())?;
        return Ok(
            json!({"controllers":report.controllers,"findings":report.findings,"truncated":report.truncated}),
        );
    }
    if method == "POST" && path == "/api/ad/assess" {
        if body.len() > 131072 {
            return Err("AD request exceeds 128 KiB".into());
        }
        let request: crate::ad::Request = serde_json::from_slice(body)
            .map_err(|_| "Invalid AD assessment request; check the input fields")?;
        let _busy = crate::detection_api::begin(store)?;
        let report = crate::ad::assess(request, &mut crate::ad_transport::Native::new())?;
        let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
        return db.change(|db| {
            if db.workspace.ad_reports.len() >= 10 {
                let protected = db
                    .workspace
                    .ad_discoveries
                    .values()
                    .filter(|j| j.status != "completed")
                    .map(|j| j.report_id.as_str())
                    .collect::<std::collections::BTreeSet<_>>();
                let index = db
                    .workspace
                    .ad_reports
                    .iter()
                    .position(|r| !protected.contains(r.id.as_str()))
                    .ok_or("AD report history is full of active discoveries")?;
                db.workspace.ad_reports.remove(index);
            }
            db.workspace.ad_reports.push(report.clone());
            db.event(format!(
                "Read-only AD assessment completed: {} controller(s), {} control result(s)",
                report.controllers.len(),
                report.findings.len()
            ));
            Ok(json!(report))
        });
    }
    Err("AD route not found".into())
}
