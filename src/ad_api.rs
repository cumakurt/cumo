// SPDX-License-Identifier: AGPL-3.0-only
use crate::scanner::SharedStore;
use serde_json::{Value, json};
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
