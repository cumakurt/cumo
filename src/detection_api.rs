// SPDX-License-Identifier: AGPL-3.0-only
//! Detection endpoints. Remote work never holds the workspace mutex.
use crate::{detection::Report, model::Service, scanner::SharedStore, store::now};
use serde::Deserialize;
use serde_json::{Value, json};
pub(crate) struct Busy(std::sync::Weak<std::sync::Mutex<crate::store::Store>>);
impl Drop for Busy {
    fn drop(&mut self) {
        if let Some(store) = self.0.upgrade()
            && let Ok(mut db) = store.lock()
        {
            db.detection_busy = false;
        }
    }
}
fn decode<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, String> {
    serde_json::from_slice(body).map_err(|e| format!("Invalid detection request: {e}"))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Endpoint {
    task_id: String,
    host: String,
    port: u16,
}
fn service(db: &crate::store::Store, e: &Endpoint) -> Result<Service, String> {
    db.workspace
        .tasks
        .iter()
        .find(|t| t.id == e.task_id)
        .and_then(|t| t.assets.iter().find(|a| a.host == e.host))
        .and_then(|a| a.services.iter().find(|s| s.port == e.port))
        .cloned()
        .ok_or("Observed endpoint not found".into())
}
fn check(db: &crate::store::Store) -> Result<(), String> {
    if db.detection_busy
        || db.has_active_scan()
        || db.nuclei.running()
        || db
            .workspace
            .operations
            .verifications
            .iter()
            .any(|v| ["queued", "running"].contains(&v.status.as_str()))
    {
        return Err(
            "Wait for scans, verification and template updates before remote detection work".into(),
        );
    }
    if db.workspace.assurance.policy.enabled {
        return Err("Remote inventory and authenticated API tools require an unenforced external-tool policy".into());
    }
    Ok(())
}
/// Check availability without taking the busy gate. Interactive recording spans multiple
/// requests and must not block unrelated read-only workspace operations for its lifetime.
pub(crate) fn available(store: &SharedStore) -> Result<(), String> {
    let db = store.lock().map_err(|_| "Workspace lock failed")?;
    check(&db)
}
pub(crate) fn begin(store: &SharedStore) -> Result<Busy, String> {
    let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
    check(&db)?;
    db.detection_busy = true;
    Ok(Busy(std::sync::Arc::downgrade(store)))
}
pub fn dispatch(
    store: &SharedStore,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<Value, String> {
    if body.len() > crate::inventory::MAX_BYTES {
        return Err("Detection request exceeds 8 MiB".into());
    }
    if method == "GET" && path == "/api/detection" {
        let db = store.lock().map_err(|_| "Workspace lock failed")?;
        return crate::detection::snapshot(&db);
    }
    if method == "GET" && path == "/api/detection/reassessment" {
        let db = store.lock().map_err(|_| "Workspace lock failed")?;
        return crate::detection::reassessment_status(&db);
    }
    if method != "POST" {
        return Err("Method not allowed".into());
    }
    match path {
        "/api/detection/vex/import" => {
            use crate::detection::vex;
            let input = vex::decode_import(body)?;
            let (document, skipped) = vex::parse(input, now())?;
            let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
            db.change(|db| {
                let detection = &mut db.workspace.detection;
                let summary = json!(vex::insert(&mut detection.vex_documents, document)?);
                detection.evaluated_revision.clear();
                Ok(json!({"document":summary,"skipped":skipped}))
            })
        }
        "/api/detection/vex/remove" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Remove {
                id: String,
                digest: String,
            }
            let request: Remove = decode(body)?;
            let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
            db.change(|db| {
                let detection = &mut db.workspace.detection;
                crate::detection::vex::remove(
                    &mut detection.vex_documents,
                    &request.id,
                    &request.digest,
                )?;
                detection.evaluated_revision.clear();
                Ok(json!({"ok":true}))
            })
        }
        "/api/detection/vex/assess" => {
            let request: Endpoint = decode(body)?;
            let db = store.lock().map_err(|_| "Workspace lock failed")?;
            service(&db, &request)?;
            // Match against the retained inventory attachment, not banner-derived packages.
            let inventory = db.workspace.detection.inventory.iter().find(|i| {
                i.task_id == request.task_id && i.host == request.host && i.port == request.port
            });
            Ok(json!({
                "observed_at": inventory.map(|i| i.observed_at),
                "assessment": crate::detection::vex::assess(
                    &db.workspace.detection.vex_documents,
                    inventory.map_or(&[], |i| i.packages.as_slice()),
                    None
                ),
            }))
        }
        "/api/detection/applicability" => {
            let endpoint: Endpoint = decode(body)?;
            let (service, catalog, observed_at, inventory_observed_at) = {
                let db = store.lock().map_err(|_| "Workspace lock failed")?;
                let task = db
                    .workspace
                    .tasks
                    .iter()
                    .find(|task| {
                        task.id == endpoint.task_id
                            && !matches!(task.status.as_str(), "queued" | "running" | "paused")
                    })
                    .ok_or("Recorded scan not found or still in progress")?;
                let service = service(&db, &endpoint)?;
                let catalog = db.nvd_mirror.snapshot(
                    db.workspace.vulnerability_intel.clone(),
                    db.workspace.kev_ids.clone(),
                    db.workspace.epss_scores.clone(),
                )?;
                let inventory_observed_at = db
                    .workspace
                    .detection
                    .inventory
                    .iter()
                    .find(|row| {
                        row.task_id == endpoint.task_id
                            && row.host == endpoint.host
                            && row.port == endpoint.port
                    })
                    .map(|row| row.observed_at);
                (
                    service,
                    catalog,
                    task.finished_at.unwrap_or(task.created_at),
                    inventory_observed_at,
                )
            };
            let mut rows = catalog.applicability_review(&service);
            let mut counts = std::collections::BTreeMap::<&str, usize>::from([
                ("affected", 0),
                ("not_affected", 0),
                ("unknown", 0),
            ]);
            for row in &rows {
                *counts.entry(row.status).or_default() += 1;
            }
            rows.sort_unstable_by(|a, b| {
                b.rank()
                    .cmp(&a.rank())
                    .then_with(|| a.cve_id.cmp(&b.cve_id))
            });
            let total = rows.len();
            rows.truncate(100);
            Ok(json!({
                "task_id":endpoint.task_id,"host":endpoint.host,"port":endpoint.port,
                "observed_at":observed_at,"inventory_observed_at":inventory_observed_at,"evaluated_at":now(),
                "catalog_revision":catalog.catalog_revision,
                "catalog_complete":catalog.catalog_complete,"total":total,
                "counts":counts,"rows":rows
            }))
        }
        "/api/detection/schedules" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Input {
                interval_hours: u64,
            }
            let schedules: std::collections::BTreeMap<String, Input> = decode(body)?;
            let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
            db.change(|db| {
                for (name, input) in schedules {
                    if !crate::detection::FEEDS.contains(&name.as_str())
                        || input.interval_hours > 720
                    {
                        return Err(
                            "Use a known feed and an interval of 0–720 hours (0 disables)".into(),
                        );
                    }
                    db.workspace
                        .detection
                        .schedules
                        .entry(name)
                        .or_default()
                        .interval_hours = input.interval_hours;
                }
                Ok(json!({"ok":true}))
            })
        }
        "/api/detection/reassess" => {
            let _: serde_json::Map<String, Value> = decode(body)?;
            let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
            db.change(crate::detection::reassess)
        }
        "/api/detection/inventory/import" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Input {
                task_id: String,
                host: String,
                port: u16,
                document: Value,
            }
            let r: Input = decode(body)?;
            let i = crate::inventory::parse_sbom(&r.document)?;
            let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
            if db.detection_busy {
                return Err("Wait for the remote detection operation".into());
            }
            db.change(|db| {
                crate::inventory::attach(&mut db.workspace, i, &r.task_id, &r.host, r.port)
            })
        }
        "/api/detection/inventory/collect" => {
            let r: crate::remote_inventory::Request = decode(body)?;
            let _busy = begin(store)?;
            let address = {
                let db = store.lock().map_err(|_| "Workspace lock failed")?;
                let s = service(
                    &db,
                    &Endpoint {
                        task_id: r.task_id.clone(),
                        host: r.host.clone(),
                        port: r.port,
                    },
                )?;
                // A remote process must never independently resolve an unchecked hostname.
                s.fingerprint.resolved_address.as_deref()
                    .unwrap_or(&r.host).parse::<std::net::IpAddr>()
                    .map_err(|_| "Inventory collection requires an observed literal IP or pinned resolved address")?
            };
            let inventory = crate::remote_inventory::collect(&r, address)?;
            let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
            db.change(|db| {
                crate::inventory::attach(&mut db.workspace, inventory, &r.task_id, &r.host, r.port)
            })
        }
        "/api/detection/packages/assess" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Input {
                task_id: String,
                host: String,
                port: u16,
                #[serde(default)]
                offset: usize,
            }
            let r: Input = decode(body)?;
            let e = Endpoint {
                task_id: r.task_id,
                host: r.host,
                port: r.port,
            };
            let _busy = begin(store)?;
            let (mut s, cache, observed_at) = {
                let db = store.lock().map_err(|_| "Workspace lock failed")?;
                let s = service(&db, &e)?;
                let observed = db
                    .workspace
                    .detection
                    .inventory
                    .iter()
                    .find(|i| i.task_id == e.task_id && i.host == e.host && i.port == e.port)
                    .map_or(0, |i| i.observed_at);
                (s, db.directory().join("osv-cache"), observed)
            };
            let unsupported = s
                .fingerprint
                .packages
                .iter()
                .filter(|p| !crate::osv::supported_ecosystem(&p.ecosystem))
                .count();
            let all = s
                .fingerprint
                .packages
                .iter()
                .filter(|p| crate::osv::supported_ecosystem(&p.ecosystem))
                .cloned()
                .collect::<Vec<_>>();
            if all.is_empty() {
                let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
                return db.change(|db|{push_report(db,Report{task_id:e.task_id.clone(),host:e.host.clone(),port:e.port,engine:"osv_inventory".into(),outcome:"unsupported".into(),reason:format!("{unsupported} packages have no supported OSV ecosystem mapping; no query was sent"),observed_at,evaluated_at:now(),revision:"osv-package-v1".into(),..Default::default()});Ok(json!({"ok":true,"outcome":"unsupported","total":0,"unsupported":unsupported,"next_offset":null}))});
            }
            if r.offset >= all.len() {
                return Err("Package offset exceeds available inventory".into());
            }
            let end = (r.offset + 8).min(all.len());
            s.fingerprint.packages = all[r.offset..end].to_vec();
            s.fingerprint.technologies.clear();
            s.fingerprint.product = None;
            let mut budget = crate::osv::QueryBudget::new(cache, 8);
            let found = crate::osv::analyze(&e.host, &s, &mut budget);
            let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
            db.change(|db|{
                let mut report=Report{task_id:e.task_id.clone(),host:e.host.clone(),port:e.port,engine:"osv_inventory".into(),observed_at,evaluated_at:now(),revision:"osv-package-v1".into(),..Default::default()};
                match found {Ok(findings)=>{report.outcome=if findings.is_empty(){"no_match"}else{"candidate"}.into();report.reason=format!("Packages {}–{} of {}; remaining packages require another page",r.offset+1,end,all.len());report.reason.push_str(&format!(" {unsupported} inventory packages have unsupported ecosystem mappings."));let task=db.workspace.tasks.iter_mut().find(|t|t.id==e.task_id).ok_or("Task removed during assessment")?;for f in findings{if !task.findings.iter().any(|old|old.id==f.id){task.findings.push(f);report.new_findings+=1;}}},Err(error)=>{report.outcome="error".into();report.reason=error;}}
                let outcome=report.outcome.clone();push_report(db,report);Ok(json!({"ok":true,"outcome":outcome,"next_offset":if end<all.len(){Some(end)}else{None},"total":all.len()}))
            })
        }
        "/api/detection/openapi/preview" => {
            let spec =
                crate::native_metadata::json_with_limit::<512>(body, crate::inventory::MAX_BYTES)
                    .map_err(|_| "Invalid, ambiguous or oversized OpenAPI JSON")?;
            Ok(
                json!({"routes":crate::web_assessment::import_routes(&spec)?,"catalog":crate::web_scanner::contracts::openapi(&spec,"/")?,"network_requests":0}),
            )
        }
        "/api/detection/web/assess" => {
            let r: crate::web_assessment::Request =
                serde_json::from_slice(body).map_err(|_| "Invalid authenticated role request")?;
            crate::web_assessment::validate(&r)?;
            let _busy = begin(store)?;
            let (binding, registry) = {
                let db = store.lock().map_err(|_| "Workspace lock failed")?;
                (
                    crate::web_sessions::observed_binding(
                        &db, &r.task_id, &r.host, r.port, &r.scheme, "/",
                    )?,
                    db.web_sessions.clone(),
                )
            };
            let report = crate::web_assessment::assess(r, &binding, &registry, &mut || {
                crate::web_sessions::binding_live(store, &binding)
            })?;
            let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
            crate::web_sessions::observed_binding(
                &db,
                &binding.task_id,
                &binding.asset_host,
                binding.address.port(),
                if binding.tls { "https" } else { "http" },
                "/",
            )?;
            db.change(|db| {
                if db.workspace.detection.web_reports.len() >= 100 {
                    db.workspace.detection.web_reports.remove(0);
                }
                db.workspace.detection.web_reports.push(report.clone());
                Ok(json!(report))
            })
        }
        "/api/detection/verify" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Input {
                task_id: String,
                finding_id: String,
                #[serde(default)]
                rule_id: Option<String>,
            }
            let r: Input = decode(body)?;
            let _busy = begin(store)?;
            let (finding, rule, observed, binding) = {
                let db = store.lock().map_err(|_| "Workspace lock failed")?;
                let task = db
                    .workspace
                    .tasks
                    .iter()
                    .find(|t| t.id == r.task_id)
                    .ok_or("Task not found")?;
                let f = task
                    .findings
                    .iter()
                    .find(|f| f.id == r.finding_id)
                    .cloned()
                    .ok_or("Finding not found")?;
                let rule = if let Some(id) = &r.rule_id {
                    Some(
                        crate::vulnerability::catalog()
                            .iter()
                            .chain(task.custom_rule_snapshot.iter())
                            .find(|rule| &rule.id == id)
                            .cloned()
                            .ok_or("Evidence rule not found")?,
                    )
                } else {
                    None
                };
                (
                    f.clone(),
                    rule,
                    task.finished_at.unwrap_or(task.created_at),
                    crate::scanner::VerificationBinding::from_task(task, &f.host, f.port),
                )
            };
            let revision = rule
                .as_ref()
                .map(|r| serde_json::to_vec(r).map(|b| crate::operations::hash(&b)))
                .transpose()
                .map_err(|e| e.to_string())?
                .unwrap_or("current-catalog-version-check".into());
            let result = if let Some(rule) = &rule {
                crate::scanner::verify_endpoint(&binding, rule)
            } else {
                crate::scanner::verify_version_candidate(store, &finding)
            };
            let report = Report {
                task_id: r.task_id,
                host: finding.host,
                port: finding.port,
                engine: if rule.is_some() {
                    "evidence_verification"
                } else {
                    "version_verification"
                }
                .into(),
                outcome: match &result {
                    Ok((true, _)) => "matched",
                    Ok((false, _)) => "not_matched",
                    Err(_) => "error",
                }
                .into(),
                reason: match result {
                    Ok((_, text)) => format!(
                        "Candidate {}. {} {}",
                        finding.rule_id,
                        if rule.is_some() {
                            "Independent exposure check; CVE applicability remains unconfirmed."
                        } else {
                            "Version match remains a candidate."
                        },
                        text
                    ),
                    Err(e) => e,
                },
                observed_at: observed,
                inventory_observed_at: None,
                evaluated_at: now(),
                revision,
                new_findings: 0,
            };
            let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
            db.change(|db| {
                push_report(db, report.clone());
                Ok(json!(report))
            })
        }
        _ => Err("Detection route not found".into()),
    }
}
fn push_report(db: &mut crate::store::Store, r: Report) {
    db.workspace.detection.reports.insert(0, r);
    db.workspace
        .detection
        .reports
        .truncate(crate::detection::MAX_REPORTS);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    fn fixture() -> SharedStore {
        let path = std::env::temp_dir().join(crate::operations::id("cumo-detection-test"));
        let mut db = crate::store::Store::open(&path).unwrap();
        let example: Value =
            serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
        db.workspace.tasks = serde_json::from_value(example["tasks"].clone()).unwrap();
        let s = &mut db.workspace.tasks[0].assets[0].services[1];
        s.fingerprint.product = Some("nginx".into());
        s.fingerprint.vendor = Some("nginx".into());
        s.fingerprint.version = Some("1.0".into());
        db.workspace.vulnerability_intel = vec![crate::vuln_intel::VulnerabilityRecord {
            cve_id: "CVE-2026-12345".into(),
            vendor: "nginx".into(),
            product: "nginx".into(),
            exact_version: Some("1.0".into()),
            severity: "high".into(),
            summary: "Synthetic advisory fixture".into(),
            ..Default::default()
        }];
        Arc::new(Mutex::new(db))
    }
    #[test]
    fn applicability_review_uses_attached_inventory_without_changing_findings() {
        let store = fixture();
        let endpoint = {
            let mut db = store.lock().unwrap();
            let task = &mut db.workspace.tasks[0];
            let asset = &mut task.assets[0];
            let service = &mut asset.services[1];
            service.fingerprint.inventory_cpes =
                vec!["cpe:2.3:a:nginx:nginx:1.0:*:*:*:*:*:*:*".into()];
            serde_json::to_vec(&json!({"task_id":task.id,"host":asset.host,"port":service.port}))
                .unwrap()
        };
        let before = store.lock().unwrap().workspace.tasks[0].findings.len();
        let report = dispatch(&store, "POST", "/api/detection/applicability", &endpoint).unwrap();
        assert_eq!(
            report["counts"],
            json!({"affected":1,"not_affected":0,"unknown":0})
        );
        assert_eq!(report["rows"][0]["cve_id"], "CVE-2026-12345");
        assert_eq!(report["rows"][0]["status"], "affected");
        assert_eq!(
            store.lock().unwrap().workspace.tasks[0].findings.len(),
            before
        );
        {
            let mut db = store.lock().unwrap();
            db.workspace.tasks[0].assets[0].services[1]
                .fingerprint
                .inventory_cpes
                .clear();
        }
        let report = dispatch(&store, "POST", "/api/detection/applicability", &endpoint).unwrap();
        assert_eq!(report["rows"][0]["status"], "unknown");
    }
    #[test]
    fn reviewed_vex_replays_exact_package_identity_and_preserves_conflicts() {
        let store = fixture();
        let endpoint = json!({"task_id":"sample-offline","host":"192.0.2.10","port":80});
        let mut inventory = endpoint.clone();
        inventory["document"] = json!({"bomFormat":"CycloneDX","components":[
            {"purl":"pkg:npm/test-package@1.2.3"}, {"purl":"pkg:npm/test-package@1.2.4"}
        ]});
        let post = |path, value: &Value| {
            dispatch(&store, "POST", path, &serde_json::to_vec(value).unwrap())
        };
        post("/api/detection/inventory/import", &inventory).unwrap();
        let advisory = |id, status| {
            json!({
                "@context":"https://openvex.dev/ns/v0.2.0", "@id":id, "author":"Fixture assertions",
                "timestamp":"2025-01-01T00:00:00Z","version":1,
                "statements":[{
                    "vulnerability":{"name":"CVE-2099-12345"},
                    "products":[{"@id":"pkg:npm/test-package@1.2.3"}],
                    "status":status,"justification":"vulnerable_code_not_present"
                }]
            })
        };
        let import = |reviewed, document: Value| json!({"reviewed":reviewed,"document":document.to_string()});
        let first = advisory("urn:fixture:a", "not_affected");
        assert!(post("/api/detection/vex/import", &import(false, first.clone())).is_err());
        post("/api/detection/vex/import", &import(true, first)).unwrap();
        let assessment = post("/api/detection/vex/assess", &endpoint).unwrap();
        assert_eq!(assessment["assessment"]["total"], 1);
        assert_eq!(
            assessment["assessment"]["rows"][0]["package_id"],
            "pkg:npm/test-package@1.2.3"
        );
        assert_eq!(
            assessment["assessment"]["rows"][0]["status"],
            "not_affected"
        );
        post(
            "/api/detection/vex/import",
            &import(true, advisory("urn:fixture:b", "affected")),
        )
        .unwrap();
        let assessment = post("/api/detection/vex/assess", &endpoint).unwrap();
        assert_eq!(assessment["assessment"]["conflicts"], 1);
        assert!(assessment["assessment"]["rows"][0]["status"].is_null());
        post("/api/detection/reassess", &json!({})).unwrap();
        let db = store.lock().unwrap();
        assert!(db.workspace.detection.reports.iter().any(|report| {
            report.engine == "vex_replay" && report.outcome == "conflicting_advisories"
        }));
    }
    #[test]
    fn replay_is_idempotent_preserves_review_and_marks_historical_evidence() {
        let store = fixture();
        let result = dispatch(&store, "POST", "/api/detection/reassess", b"{}").unwrap();
        assert_eq!(result["new_findings"], 1);
        {
            let mut db = store.lock().unwrap();
            let f = db.workspace.tasks[0]
                .findings
                .iter_mut()
                .find(|f| f.rule_id.starts_with("intel-"))
                .unwrap();
            assert!(f.evidence.contains("source observation at"));
            f.status = "accepted".into();
        }
        assert_eq!(
            dispatch(&store, "POST", "/api/detection/reassess", b"{}").unwrap()["new_findings"],
            0
        );
        {
            let db = store.lock().unwrap();
            assert_eq!(
                db.workspace.tasks[0]
                    .findings
                    .iter()
                    .find(|f| f.rule_id.starts_with("intel-"))
                    .unwrap()
                    .status,
                "accepted"
            );
            assert!(!db.workspace.operations.alerts.is_empty());
        }
    }
    #[test]
    fn retrospective_findings_export_and_import_with_their_evidence_history() {
        let store = fixture();
        dispatch(&store, "POST", "/api/detection/reassess", b"{}").unwrap();
        let document = crate::api::dispatch(&store, "GET", "/api/export", b"").unwrap();
        crate::api::dispatch(
            &store,
            "POST",
            "/api/import",
            &serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
        assert!(
            store.lock().unwrap().workspace.tasks[0]
                .findings
                .iter()
                .any(|f| f
                    .history
                    .iter()
                    .any(|e| e.action == "intelligence_reassessment"))
        );
    }
    #[test]
    fn invalid_schedule_and_sbom_are_transactional() {
        let store = fixture();
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/detection/schedules",
                br#"{"nvd":{"interval_hours":1},"evil":{"interval_hours":1}}"#
            )
            .is_err()
        );
        assert!(
            store
                .lock()
                .unwrap()
                .workspace
                .detection
                .schedules
                .is_empty()
        );
        let r = json!({"task_id":"sample-offline","host":"192.0.2.10","port":80,"document":{"bomFormat":"CycloneDX","components":[{"purl":"pkg:npm/test-package@1.2.3"}]}});
        for _ in 0..2 {
            dispatch(
                &store,
                "POST",
                "/api/detection/inventory/import",
                &serde_json::to_vec(&r).unwrap(),
            )
            .unwrap();
        }
        let db = store.lock().unwrap();
        assert_eq!(db.workspace.detection.inventory.len(), 1);
        assert_eq!(
            db.workspace.tasks[0].assets[0].services[1]
                .fingerprint
                .packages
                .len(),
            1
        );
    }
    #[test]
    fn busy_guard_blocks_scan_start_and_resets_after_error() {
        let store = fixture();
        {
            let _busy = begin(&store).unwrap();
            assert!(store.lock().unwrap().has_active_scan());
            assert!(begin(&store).is_err());
        }
        assert!(!store.lock().unwrap().has_active_scan());
    }
    #[test]
    fn remote_collection_rejects_scope_and_permission_before_subprocesses() {
        let store = fixture();
        let mut r = json!({"authorized":false,"task_id":"sample-offline","host":"192.0.2.10","port":80,"transport":"ssh","username":"operator","configuration":true});
        let error = dispatch(
            &store,
            "POST",
            "/api/detection/inventory/collect",
            &serde_json::to_vec(&r).unwrap(),
        )
        .unwrap_err();
        assert!(error.contains("authorization"));
        r["authorized"] = json!(true);
        r["host"] = json!("198.51.100.99");
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/detection/inventory/collect",
                &serde_json::to_vec(&r).unwrap()
            )
            .unwrap_err()
            .contains("Observed endpoint")
        );
        let db = store.lock().unwrap();
        assert!(!db.detection_busy);
        assert!(db.workspace.detection.inventory.is_empty());
    }
    #[test]
    fn ad_requires_authorization_without_mutation_or_retained_input() {
        let store = fixture();
        let r = json!({"authorized":false,"domains":["example.test"],"allowed_networks":"192.0.2.0/24","dns_server":"192.0.2.53","username":"audit@example.test","password":"ephemeral-value"});
        let result = crate::api::dispatch(
            &store,
            "POST",
            "/api/ad/assess",
            &serde_json::to_vec(&r).unwrap(),
        );
        assert!(result.is_err());
        let db = store.lock().unwrap();
        assert!(!db.detection_busy);
        assert!(db.workspace.ad_reports.is_empty());
        assert!(
            !serde_json::to_string(&db.workspace)
                .unwrap()
                .contains("ephemeral-value")
        );
    }
}
