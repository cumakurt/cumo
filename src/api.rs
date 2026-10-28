// SPDX-License-Identifier: AGPL-3.0-only
use crate::{
    model::*,
    scanner::SharedStore,
    store::{Store, now},
};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU64, Ordering};
static SEQUENCE: AtomicU64 = AtomicU64::new(1);
fn identifier() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!(
        "{nanos}-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )
}
fn decode<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, String> {
    serde_json::from_slice(body).map_err(|e| format!("Invalid request: {e}"))
}
fn validate_imported_audit(audit: &crate::auth::AuditConfig) -> Result<(), String> {
    // JSON export omits passwords and import never starts a scan. Structural
    // checks still apply; empty secret lists are filled only for that validation.
    let mut checked = audit.clone();
    if checked.enabled
        && checked.passwords.is_empty()
        && !crate::auth::uses_bundled_dictionary(&checked)
    {
        checked.passwords.push("import-check".into());
        if checked.usernames.is_empty() {
            checked.usernames.push("import-check".into());
        }
    }
    crate::auth::validate(&checked)
}

fn task_mut<'a>(db: &'a mut Store, id: &str) -> Result<&'a mut Task, String> {
    db.workspace
        .tasks
        .iter_mut()
        .find(|t| t.id == id)
        .ok_or_else(|| "Task not found".into())
}

fn live_poc_phase_status(
    catalog_index: Option<u64>,
    phase: crate::poc::Phase,
) -> (String, Vec<String>) {
    let Some(index) = catalog_index.map(|value| value as usize) else {
        return (
            "no_recovered_program".into(),
            vec!["No recovered catalog index for this source record".into()],
        );
    };
    let Some(rule) = crate::poc::catalog().get(index) else {
        return (
            "unsupported_with_reasons".into(),
            vec!["Catalog index is outside the typed PoC catalog".into()],
        );
    };
    let problems = crate::poc::preflight(rule, phase);
    if problems.is_empty() {
        ("portable_offline_fixtures_passed".into(), Vec::new())
    } else {
        ("unsupported_with_reasons".into(), problems)
    }
}

fn overlay_reference_inventory(mut inventory: Value) -> Result<Value, String> {
    let records = inventory
        .get_mut("examples")
        .and_then(|value| value.as_array_mut())
        .ok_or("Reference inventory has no examples")?;
    for record in records.iter_mut() {
        let catalog_index = record.get("catalog_index").and_then(|value| value.as_u64());
        if catalog_index.is_none() {
            continue;
        }
        let (scan_status, scan_problems) =
            live_poc_phase_status(catalog_index, crate::poc::Phase::Scan);
        let (exploit_status, exploit_problems) =
            live_poc_phase_status(catalog_index, crate::poc::Phase::Exploit);
        record["rust_scan_status"] = json!(scan_status);
        record["rust_exploit_status"] = json!(exploit_status);
        record["rust_scan_problems"] = json!(scan_problems);
        record["rust_exploit_problems"] = json!(exploit_problems);
    }
    // Unique catalog objects may appear in multiple inventory examples; count unique
    // supported phases from the live typed catalog instead of per-example rows.
    let mut unique_scan = 0usize;
    let mut unique_exploit = 0usize;
    for rule in crate::poc::catalog() {
        if crate::poc::preflight(rule, crate::poc::Phase::Scan).is_empty() {
            unique_scan += 1;
        }
        if crate::poc::preflight(rule, crate::poc::Phase::Exploit).is_empty() {
            unique_exploit += 1;
        }
    }
    if let Some(summary) = inventory.get_mut("summary")
        && let Some(coverage) = summary.get_mut("typed_rust_phase_coverage")
    {
        coverage["portable_scan_phases"] = json!(unique_scan);
        coverage["portable_exploit_phases"] = json!(unique_exploit);
        coverage["live_preflight_overlay"] = json!(true);
    }
    Ok(inventory)
}

fn triage_finding(db: &mut Store, task_id: &str, id: &str, status: &str) -> Result<(), String> {
    if !["open", "reviewed", "accepted", "resolved", "not_applicable"].contains(&status) {
        return Err("Unsupported finding status".into());
    }
    let finding = task_mut(db, task_id)?
        .findings
        .iter_mut()
        .find(|finding| finding.id == id)
        .ok_or("Finding not found")?;
    if finding.status != status {
        finding.status = status.into();
        finding.history.push(FindingEvent {
            timestamp: now(),
            action: "status_changed".into(),
            status: status.into(),
            evidence: finding.evidence.clone(),
        });
        if finding.history.len() > 64 {
            finding.history.drain(..finding.history.len() - 64);
        }
    }
    let reviewed = finding.clone();
    if let Some(case) = db
        .workspace
        .operations
        .cases
        .get_mut(&crate::operations::finding_key(&reviewed))
    {
        case.state = status.into();
        case.history.push(crate::operations::CaseEvent {
            timestamp: now(),
            action: "legacy_triage".into(),
            note: format!("Review state changed to {status} in the evidence dialog"),
        });
        if case.history.len() > 128 {
            case.history.remove(0);
        }
    }
    Ok(())
}

fn merge_vulnerability_intel(
    db: &mut Store,
    incoming: Vec<crate::vuln_intel::VulnerabilityRecord>,
) -> Result<usize, String> {
    let incoming_count = incoming.len();
    for record in incoming {
        if let Some(existing) = db
            .workspace
            .vulnerability_intel
            .iter_mut()
            .find(|existing| {
                existing.cve_id == record.cve_id
                    && existing.vendor == record.vendor
                    && existing.product == record.product
                    && existing.platform == record.platform
                    && existing.applicability == record.applicability
                    && existing.exact_version == record.exact_version
                    && existing.version_start_including == record.version_start_including
                    && existing.version_start_excluding == record.version_start_excluding
                    && existing.version_end_including == record.version_end_including
                    && existing.version_end_excluding == record.version_end_excluding
            })
        {
            *existing = record;
        } else {
            db.workspace.vulnerability_intel.push(record);
        }
    }
    if db.workspace.vulnerability_intel.len() > crate::vuln_intel::MAX_RECORDS {
        return Err("Combined NVD intelligence exceeds 20,000 records; narrow the product query or remove older records".into());
    }
    crate::vuln_intel::validate(&db.workspace.vulnerability_intel)?;
    Ok(incoming_count)
}

fn scans_are_stopped(db: &Store) -> Result<(), String> {
    if db.has_active_scan()
        || db
            .workspace
            .operations
            .verifications
            .iter()
            .any(|v| ["queued", "running"].contains(&v.status.as_str()))
    {
        Err("Stop queued and active scans before updating vulnerability intelligence".into())
    } else {
        Ok(())
    }
}

fn nvd_keyword_update(store: &SharedStore, keyword: &str) -> Result<Value, String> {
    {
        let db = store.lock().map_err(|_| "Workspace lock failed")?;
        scans_are_stopped(&db)?;
    }
    let bytes = crate::vuln_intel::fetch_nvd_keyword(keyword)?;
    let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
    scans_are_stopped(&db)?;
    let incoming = crate::vuln_intel::import_nvd(&bytes, &db.workspace.kev_ids)?;
    if incoming.is_empty() {
        return Err("NVD returned no unambiguous product/version records for this keyword".into());
    }
    db.change(|db| {
        let imported = merge_vulnerability_intel(db, incoming)?;
        db.workspace.nvd_imported_at = Some(now());
        db.workspace.detection.evaluated_revision.clear();
        let total = db.workspace.vulnerability_intel.len();
        db.event(format!(
            "NVD keyword update: {imported} imported, {total} product/version ranges total"
        ));
        Ok(json!({"ok":true,"imported":imported,"records":total}))
    })
}

fn cisa_kev_update(store: &SharedStore) -> Result<Value, String> {
    {
        let db = store.lock().map_err(|_| "Workspace lock failed")?;
        scans_are_stopped(&db)?;
    }
    let bytes = crate::vuln_intel::fetch_cisa_kev()?;
    let incoming = crate::vuln_intel::import_kev(&bytes)?;
    let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
    scans_are_stopped(&db)?;
    db.change(|db| {
        db.workspace.kev_ids = incoming;
        db.workspace.kev_imported_at = Some(now());
        db.workspace.detection.evaluated_revision.clear();
        crate::vuln_intel::validate_kev_ids(&db.workspace.kev_ids)?;
        crate::vuln_intel::apply_kev(&mut db.workspace.vulnerability_intel, &db.workspace.kev_ids);
        let ids = db.workspace.kev_ids.len();
        let matched = db
            .workspace
            .vulnerability_intel
            .iter()
            .filter(|r| r.known_exploited)
            .map(|r| r.cve_id.as_str())
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        db.event(format!(
            "CISA KEV update: {ids} CVE IDs, {matched} matched imported product/version ranges"
        ));
        Ok(json!({"ok":true,"kev_ids":ids,"matched_cves":matched}))
    })
}

fn epss_update(store: &SharedStore) -> Result<Value, String> {
    {
        let db = store.lock().map_err(|_| "Workspace lock failed")?;
        scans_are_stopped(&db)?;
    }
    let bytes = crate::epss::fetch_epss_csv()?;
    let incoming = crate::epss::import_epss(&bytes)?;
    let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
    scans_are_stopped(&db)?;
    db.change(|db| {
        let count = incoming.len();
        db.workspace.epss_scores = incoming;
        db.workspace.epss_imported_at = Some(now());
        db.workspace.detection.evaluated_revision.clear();
        db.event(format!("FIRST EPSS catalog update: {count} CVE scores"));
        Ok(json!({"ok":true,"epss_scores":count}))
    })
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(v) =
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
pub fn dispatch(
    store: &SharedStore,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<Value, String> {
    if path.starts_with("/api/surface/") {
        return crate::surface_api::dispatch(store, method, path, body);
    }
    if path == "/api/ad" || path.starts_with("/api/ad/") {
        return crate::ad_api::dispatch(store, method, path, body);
    }
    if path == "/api/detection" || path.starts_with("/api/detection/") {
        return crate::detection_api::dispatch(store, method, path, body);
    }
    if method == "POST" && path == "/api/native/geolocation-kml" {
        if body.len() > 262144 {
            return Err("Location map request exceeds 256 KiB".into());
        }
        let request = serde_json::from_slice::<crate::native_geo_export::Request>(body)
            .map_err(|_| "Invalid location map request")?;
        return serde_json::to_value(crate::native_geo_export::render(request)?)
            .map_err(|_| "Location map encoding failed".into());
    }
    if method == "POST" && path == "/api/native/unittest-selfcheck" {
        if body.len() > 4096 {
            return Err("Unittest self-check request exceeds 4 KiB".into());
        }
        return serde_json::to_value(crate::native_unittest::selfcheck()?)
            .map_err(|_| "Unittest self-check encoding failed".into());
    }
    if method == "POST" && path == "/api/native/prepare-sap-ports" {
        if body.len() > 2048 {
            return Err("SAP port preparation request exceeds 2 KiB".into());
        }
        let request = serde_json::from_slice::<crate::native_sap_ports::Request>(body)
            .map_err(|_| "Invalid SAP instance request")?;
        return serde_json::to_value(crate::native_sap_ports::prepare(request)?)
            .map_err(|_| "SAP port preparation encoding failed".into());
    }
    if method == "POST" && path == "/api/native/prepare-targets" {
        if body.len() > 65536 {
            return Err("Target preparation request exceeds 64 KiB".into());
        }
        let request = serde_json::from_slice::<crate::native_target_planner::Request>(body)
            .map_err(|_| "Invalid target preparation request")?;
        return serde_json::to_value(crate::native_target_planner::prepare(request)?)
            .map_err(|_| "Target preparation encoding failed".into());
    }
    let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
    if method == "POST" && path == "/api/native/saved-analysis" {
        if body.len() > 2 * 1024 * 1024 {
            return Err("Saved-analysis request exceeds 2 MiB".into());
        }
        let request = serde_json::from_slice::<crate::native_saved_analysis::Request>(body)
            .map_err(|_| "Invalid saved-analysis request")?;
        return crate::native_saved_analysis::analyze(&db.workspace, request);
    }
    if method == "GET" && path == "/api/assurance" {
        return Ok(crate::assurance::snapshot(&db.workspace));
    }
    if method == "GET" && path.starts_with("/api/assurance/coverage?") {
        let query = path
            .split_once('?')
            .unwrap()
            .1
            .split('&')
            .filter_map(|part| part.split_once('='))
            .map(|(k, v)| (k.to_owned(), percent_decode(v)))
            .collect();
        return crate::coverage::page(&db.workspace, &query);
    }
    if method == "GET" && path == "/api/operations" {
        return Ok(crate::operations::snapshot(&db));
    }
    if method == "POST" && path == "/api/scan/preview" {
        let request: NewTask = decode(body)?;
        if request.advanced.arp_discovery {
            crate::native_broadcast_scope::require_interface(
                &db.workspace.settings.network_interface,
            )?;
        }
        let (hosts, ports) = crate::model::preview_task_endpoints(&request)?;
        crate::scan_policy::check(
            &db.workspace.assurance.policy,
            &hosts,
            &ports,
            &request.advanced,
            request.audit.enabled,
            request
                .nuclei
                .unwrap_or(db.workspace.settings.nuclei.enabled),
            None,
        )?;
        let ipv6 = hosts.iter().any(|host| {
            crate::targets::Target::parse(host)
                .is_ok_and(|target| target.host.parse::<std::net::Ipv6Addr>().is_ok())
        });
        return Ok(
            json!({"preflight":crate::scan_runtime::preflight(&db.workspace.settings,ipv6),"targets":hosts.len(),"progress_units":total_endpoints(&request,&hosts,&ports),"retry_limit":1,"trace_route":request.advanced.trace_route,"trace_port":request.advanced.trace_port,"local_neighbor":request.advanced.local_neighbor,"extended_checks":request.advanced.extended_checks,"resolved":false,"queued":false,"credentials_verified":false}),
        );
    }
    if method == "GET" && path == "/api/scan/preflight" {
        return Ok(json!(crate::scan_runtime::preflight(
            &db.workspace.settings,
            false
        )));
    }
    if method == "GET" && path == "/api/scan/check-catalog" {
        return Ok(crate::check_catalog::snapshot());
    }
    if method == "GET" && path == "/api/network-interfaces" {
        return Ok(json!({"interfaces": crate::net_policy::list_interfaces()}));
    }
    if method == "GET" {
        if let Some(tail) = path.strip_prefix("/api/tasks/") {
            let (route, query) = tail.split_once('?').unwrap_or((tail, ""));
            if let Some(id) = route.strip_suffix("/logs") {
                let task = db
                    .workspace
                    .tasks
                    .iter()
                    .find(|task| task.id == id)
                    .ok_or("Task not found")?;
                let mut after = 0;
                let mut generation = None;
                for part in query.split('&').filter(|p| !p.is_empty()) {
                    let (key, value) = part.split_once('=').ok_or("Invalid task log query")?;
                    let value = value
                        .parse::<u64>()
                        .map_err(|_| "Invalid task log cursor")?;
                    match key {
                        "after" => after = value,
                        "generation" => generation = Some(value),
                        _ => return Err("Invalid task log query".into()),
                    }
                }
                let empty = crate::task_log::Log::default();
                return Ok(db
                    .workspace
                    .task_logs
                    .get(id)
                    .unwrap_or(&empty)
                    .reply(task, after, generation));
            }
        }
        if let Some(index) = path.strip_prefix("/api/poc-rules/") {
            let index: usize = index.parse().map_err(|_| "Invalid Rust rule index")?;
            return crate::poc::rule(index)
                .map(|rule| json!(rule))
                .ok_or("Rust rule index not found".into());
        }
        if let Some(profile) = path.strip_prefix("/api/dictionaries/") {
            if profile.is_empty() || profile.contains('/') {
                return Err("Route not found".into());
            }
            return crate::auth::dictionary_document(profile, &db.workspace.dictionary_overrides);
        }
        if let Some(query) = path.strip_prefix("/api/tasks/compare?") {
            let mut baseline_id = None;
            let mut current_id = None;
            for pair in query.split('&') {
                let Some((key, value)) = pair.split_once('=') else {
                    return Err("Invalid scan comparison query".into());
                };
                if value.is_empty()
                    || value.len() > 80
                    || !value.chars().all(|character| {
                        character.is_ascii_alphanumeric() || character == '-' || character == '_'
                    })
                {
                    return Err("Invalid scan task identifier".into());
                }
                match key {
                    "baseline" if baseline_id.is_none() => baseline_id = Some(value),
                    "current" if current_id.is_none() => current_id = Some(value),
                    _ => return Err("Unknown or duplicate scan comparison parameter".into()),
                }
            }
            let baseline_id = baseline_id.ok_or("Missing baseline task")?;
            let current_id = current_id.ok_or("Missing current task")?;
            let baseline = db
                .workspace
                .tasks
                .iter()
                .find(|task| task.id == baseline_id)
                .ok_or("Baseline task not found")?;
            let current = db
                .workspace
                .tasks
                .iter()
                .find(|task| task.id == current_id)
                .ok_or("Current task not found")?;
            return serde_json::to_value(crate::comparison::compare(baseline, current)?)
                .map_err(|error| error.to_string());
        }
        return match path {
            "/api/nuclei/status" => {
                crate::nuclei::status(&db.workspace.settings.nuclei, &db.nuclei)
            }
            "/api/vulnerability-intel/nvd/status" => Ok(json!(db.nvd_mirror.status()?)),
            "/api/vulnerability-intel" => Ok(json!({
                "records":db.workspace.vulnerability_intel.len(),
                "cves":db.workspace.vulnerability_intel.iter().map(|r|r.cve_id.as_str()).collect::<std::collections::BTreeSet<_>>().len(),
                "kev_ids":db.workspace.kev_ids.len(),
                "kev_matches":db.workspace.vulnerability_intel.iter().filter(|r|r.known_exploited).map(|r|r.cve_id.as_str()).collect::<std::collections::BTreeSet<_>>().len(),
                "epss_scores":db.workspace.epss_scores.len(),
                "nvd_imported_at":db.workspace.nvd_imported_at,
                "kev_imported_at":db.workspace.kev_imported_at,
                "epss_imported_at":db.workspace.epss_imported_at,
                "mirror":db.nvd_mirror.status()?
            })),
            "/api/poc-rules" => Ok(json!({
                "language":"rust", "total":crate::poc::catalog().len(), "source_sha256":crate::poc_rules::SOURCE_SHA256,
                "execution_scope":"explicit-loopback-fixture",
                "rules":crate::poc::catalog().iter().map(|rule| {
                    let scan = crate::poc::preflight(rule, crate::poc::Phase::Scan);
                    let exploit = crate::poc::preflight(rule, crate::poc::Phase::Exploit);
                    json!({"index":rule.catalog_index,"id":rule.id,"name":rule.name,"disabled":rule.disabled,
                        "scan_supported":scan.is_empty(),"exploit_supported":exploit.is_empty(),
                        "scan_issues":scan,"exploit_issues":exploit,
                        "scan_steps":rule.scan.steps.len(),"exploit_steps":rule.exploit.steps.len(),
                        "planned_scan_requests":crate::poc::plan(rule, crate::poc::Phase::Scan).map(|steps| steps.len()).ok()})
                }).collect::<Vec<_>>()
            })),
            "/api/state" => {
                let mut settings =
                    serde_json::to_value(&db.workspace.settings).map_err(|e| e.to_string())?;
                if let Some(proxy) = settings.get("http_proxy").and_then(|v| v.as_str()) {
                    settings["http_proxy"] = json!(crate::net_policy::redact_http_proxy(proxy));
                }
                let tasks = db
                    .workspace
                    .tasks
                    .iter()
                    .map(|task| {
                        let mut value = serde_json::to_value(task).map_err(|e| e.to_string())?;
                        if let Some(proxy) = value.get("http_proxy").and_then(|v| v.as_str()) {
                            value["http_proxy"] =
                                json!(crate::net_policy::redact_http_proxy(proxy));
                        }
                        Ok(value)
                    })
                    .collect::<Result<Vec<_>, String>>()?;
                let mut value = json!({
                    "version": db.workspace.version, "settings": settings,
                    "tasks": tasks, "events": db.workspace.events,
                    "custom_rules": db.workspace.custom_rules,
                    "operations_status":{"alerts":db.workspace.operations.alerts.iter().filter(|a|!a.acknowledged).count(),"monitors":db.workspace.operations.monitors.iter().filter(|m|m.enabled).count()},
                    "nvd_imported_at": db.workspace.nvd_imported_at,
                    "kev_imported_at": db.workspace.kev_imported_at,
                });
                value["vulnerability_intel_status"] = json!({
                    "records": db.workspace.vulnerability_intel.len(),
                    "cves": db.workspace.vulnerability_intel.iter().map(|r| r.cve_id.as_str()).collect::<std::collections::BTreeSet<_>>().len(),
                    "kev_ids": db.workspace.kev_ids.len(),
                    "kev_matches": db.workspace.vulnerability_intel.iter().filter(|r|r.known_exploited).map(|r|r.cve_id.as_str()).collect::<std::collections::BTreeSet<_>>().len(),
                    "epss_scores": db.workspace.epss_scores.len(),
                    "nvd_imported_at":db.workspace.nvd_imported_at,
                    "kev_imported_at":db.workspace.kev_imported_at,
                    "epss_imported_at":db.workspace.epss_imported_at,
                    "mirror":db.nvd_mirror.status()?,
                });
                value["nuclei_status"] =
                    crate::nuclei::status(&db.workspace.settings.nuclei, &db.nuclei)?;
                value["factory_credentials"] = crate::factory_credentials::catalog();
                value["exposure_rules"] = json!(
                    crate::vulnerability::catalog()
                        .iter()
                        .chain(db.workspace.custom_rules.iter())
                        .collect::<Vec<_>>()
                );
                value["dictionaries"] =
                    crate::auth::dictionary_catalog(&db.workspace.dictionary_overrides);
                Ok(value)
            }
            "/api/unified-rules" => {
                let inventory = overlay_reference_inventory(
                    serde_json::from_str(include_str!(
                        "../docs/reference/cumo-reference-inventory.json"
                    ))
                    .map_err(|e| format!("Invalid embedded inventory: {e}"))?,
                )?;
                let records = inventory["examples"]
                    .as_array()
                    .ok_or("Reference inventory has no examples")?;
                let mut entries = Vec::with_capacity(
                    crate::vulnerability::catalog().len()
                        + db.workspace.custom_rules.len()
                        + records.len(),
                );
                for rule in crate::vulnerability::catalog()
                    .iter()
                    .chain(db.workspace.custom_rules.iter())
                {
                    entries.push(json!({"id":rule.id,"name":rule.name,"kind":if rule.id.starts_with("custom-") {"workspace_passive"} else {"mandatory_evidence"},"status":"assessment_enabled_on_scan","matcher":rule.matcher,"severity":rule.severity,"dependency":"None; Rust native evidence matcher"}));
                }
                for record in records {
                    entries.push(json!({"id":record["id"],"name":record["name"],"kind":"recovered_reference","status":record["status"],"scan_status":record["rust_scan_status"],"exploit_status":record["rust_exploit_status"],"dependencies":record["dependencies"],"reason_codes":record["reason_codes"],"catalog_index":record["catalog_index"],"source":record["source"],"validation":record["validation"]}));
                }
                Ok(
                    json!({"entries":entries,"mandatory_evidence_rules":crate::vulnerability::catalog().len(),"reference_source_records":records.len(),"common_entry_count":entries.len(),"portable_scan_phases":inventory["summary"]["typed_rust_phase_coverage"]["portable_scan_phases"]}),
                )
            }
            "/api/reference-rules" => {
                serde_json::from_str(include_str!("../resources/cumo-reference-rules.json"))
                    .map_err(|e| format!("Invalid embedded reference catalog: {e}"))
            }
            "/api/reference-inventory" => overlay_reference_inventory(
                serde_json::from_str(include_str!(
                    "../docs/reference/cumo-reference-inventory.json"
                ))
                .map_err(|e| format!("Invalid embedded reference inventory: {e}"))?,
            ),
            "/api/rules" => Ok(json!(
                crate::vulnerability::catalog()
                    .iter()
                    .chain(db.workspace.custom_rules.iter())
                    .collect::<Vec<_>>()
            )),
            "/api/rules/export" => Ok(json!(crate::rules::export(&db.workspace.custom_rules))),
            "/api/vulnerability-intel/export" => Ok(
                json!({"version":1,"source":"NVD CVE API 2.0 + CISA KEV","records":db.workspace.vulnerability_intel,"kev_ids":db.workspace.kev_ids,"nvd_imported_at":db.workspace.nvd_imported_at,"kev_imported_at":db.workspace.kev_imported_at}),
            ),
            "/api/dictionaries" => Ok(crate::auth::dictionary_catalog(
                &db.workspace.dictionary_overrides,
            )),
            "/api/export" => {
                // JSON export is operator-facing; redact proxy userinfo (encrypted backup keeps secrets).
                let tasks = db
                    .workspace
                    .tasks
                    .iter()
                    .map(|task| {
                        let mut value = serde_json::to_value(task).map_err(|e| e.to_string())?;
                        if let Some(proxy) = value.get("http_proxy").and_then(|v| v.as_str()) {
                            value["http_proxy"] =
                                json!(crate::net_policy::redact_http_proxy(proxy));
                        }
                        Ok(value)
                    })
                    .collect::<Result<Vec<_>, String>>()?;
                Ok(
                    json!({"version":1,"tasks":tasks,"custom_rules":db.workspace.custom_rules,"vulnerability_intel":db.workspace.vulnerability_intel,"kev_ids":db.workspace.kev_ids,"nvd_imported_at":db.workspace.nvd_imported_at,"kev_imported_at":db.workspace.kev_imported_at}),
                )
            }
            _ => Err("Route not found".into()),
        };
    }
    if method != "POST" {
        return Err("Method not allowed".into());
    }
    if let Some(action) = path.strip_prefix("/api/assurance/") {
        let value: Value = decode(body)?;
        if ["policy-preview", "sla-preview", "inventory-preview"].contains(&action) {
            return crate::assurance::mutate(&mut db, action, value);
        }
        return db.change(|db| crate::assurance::mutate(db, action, value));
    }
    if let Some(action) = path.strip_prefix("/api/operations/") {
        let value: Value = decode(body)?;
        let pass = value["passphrase"].as_str().unwrap_or("");
        return match action {
            "backups/create" => crate::backup::create(&db, pass).map(|id| json!({"id":id})),
            "backups/preview" => {
                crate::backup::preview(&db, value["id"].as_str().ok_or("Missing backup id")?, pass)
            }
            "backups/restore" => {
                if value["confirmation"] != "RESTORE" {
                    return Err("Type RESTORE after reviewing the backup preview".into());
                }
                crate::backup::restore(
                    &mut db,
                    value["id"].as_str().ok_or("Missing backup id")?,
                    pass,
                    value["sha256"].as_str().ok_or("Preview the backup first")?,
                )
            }
            "backups/upload" => {
                let bytes = crate::digest::base64_decode(
                    value["data"].as_str().ok_or("Missing encrypted backup")?,
                )
                .ok_or("Invalid backup encoding")?;
                crate::backup::upload(&db, &bytes).map(|id| json!({"id":id}))
            }
            _ => db.change(|db| crate::operations::mutate(db, action, value)),
        };
    }
    if path == "/api/integrations/fofa/search" {
        let request: crate::integrations::FofaRequest = decode(body)?;
        drop(db);
        return crate::integrations::fofa_search(request);
    }
    if path == "/api/nuclei/templates/update" {
        let _: serde_json::Map<String, Value> = decode(body)?;
        scans_are_stopped(&db)?;
        db.nuclei.start(db.workspace.settings.nuclei.clone())?;
        return Ok(json!({"ok":true}));
    }
    if path == "/api/vulnerability-intel/nvd/update" {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct UpdateRequest {}
        let _: UpdateRequest = decode(body)?;
        let mirror = db.nvd_mirror.clone();
        drop(db);
        let started = mirror.start()?;
        return Ok(json!({"ok":true,"started":started,"mirror":mirror.status()?}));
    }
    if path == "/api/vulnerability-intel/nvd/search" {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Query {
            keyword: String,
        }
        let query: Query = decode(body)?;
        drop(db);
        return nvd_keyword_update(store, &query.keyword);
    }
    if path == "/api/vulnerability-intel/kev/update" {
        drop(db);
        return cisa_kev_update(store);
    }
    if path == "/api/vulnerability-intel/epss/update" {
        drop(db);
        return epss_update(store);
    }
    if path == "/api/poc-rules/run" {
        if db.workspace.assurance.policy.enabled {
            return Err("Network PoC fixture execution is disabled by the central scan policy; offline evaluation remains available".into());
        }
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RunRequest {
            index: usize,
            phase: crate::poc::Phase,
            target: String,
        }
        let request: RunRequest = decode(body)?;
        drop(db);
        return crate::poc_transport::run(request.index, request.phase, &request.target)
            .map(|result| json!(result));
    }
    if path == "/api/poc-rules/evaluate" {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Evaluation {
            index: usize,
            phase: crate::poc::Phase,
            responses: Vec<crate::poc::Response>,
        }
        let request: Evaluation = decode(body)?;
        if request.responses.len() > 32
            || request.responses.iter().any(|r| {
                r.body.len() > 1024 * 1024 || r.head.len() > 65536 || !(100..=599).contains(&r.code)
            })
        {
            return Err("Offline response samples exceed the allowed limits".into());
        }
        let rule = crate::poc::rule(request.index).ok_or("Rust rule index not found")?;
        return match crate::poc::evaluate(rule, request.phase, &request.responses) {
            Ok(matched) => Ok(
                json!({"mode":"offline-response-only","status":if matched {"matched"} else {"not_matched"},"matched":matched,"issues":[]}),
            ),
            Err(issues) => Ok(
                json!({"mode":"offline-response-only","status":"unsupported","matched":false,"issues":issues}),
            ),
        };
    }
    if path == "/api/rules/validate" {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RulePreview {
            rule: crate::vulnerability::ExposureRule,
            service: Service,
            host: String,
        }
        let preview: RulePreview = decode(body)?;
        crate::rules::validate_rule(&preview.rule)?;
        if preview.host.is_empty()
            || preview.host.len() > 253
            || preview.host.chars().any(char::is_control)
            || preview.service.port == 0
            || serde_json::to_vec(&preview.service)
                .map_err(|e| e.to_string())?
                .len()
                > 65536
        {
            return Err("Offline sample host/service exceeds the allowed limits".into());
        }
        let selected = vec![preview.rule.id.clone()];
        let findings = crate::vulnerability::analyze_custom(
            &preview.host,
            &preview.service,
            Some(&selected),
            &[preview.rule],
        );
        return Ok(
            json!({"valid":true,"mode":"offline-evidence-only","matched":!findings.is_empty(),"findings":findings}),
        );
    }
    let stale_screenshots = if path.ends_with("/delete") || path.ends_with("/rerun") {
        let id = path.split('/').nth(3).unwrap_or("");
        db.workspace
            .tasks
            .iter()
            .find(|task| task.id == id)
            .into_iter()
            .flat_map(|task| &task.assets)
            .flat_map(|asset| &asset.services)
            .flat_map(|service| service.screenshot_names().map(str::to_owned))
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let result=db.change(|db| {
        if let Some(rest) = path.strip_prefix("/api/dictionaries/") {
            return update_dictionary(db, rest, body);
        }
        match path {
        "/api/vulnerability-intel/nvd/import" => {
            if db.has_active_scan() { return Err("Stop queued and active scans before importing vulnerability intelligence".into()); }
            let incoming=crate::vuln_intel::import_nvd(body,&db.workspace.kev_ids)?;
            if incoming.is_empty(){return Err("The NVD document contained no unambiguous product/version ranges to import".into());}
            let updated=merge_vulnerability_intel(db,incoming)?;
            db.workspace.nvd_imported_at=Some(now());db.workspace.detection.evaluated_revision.clear();
            let total=db.workspace.vulnerability_intel.len();
            db.event(format!("NVD vulnerability intelligence imported: {updated} records, {total} product/version ranges total"));
            Ok(json!({"ok":true,"imported":updated,"records":total}))
        },
        "/api/vulnerability-intel/kev/import" => {
            if db.has_active_scan() { return Err("Stop queued and active scans before importing vulnerability intelligence".into()); }
            let incoming=crate::vuln_intel::import_kev(body)?;
            db.workspace.kev_ids = incoming;
            db.workspace.kev_imported_at=Some(now());db.workspace.detection.evaluated_revision.clear();
            crate::vuln_intel::apply_kev(&mut db.workspace.vulnerability_intel,&db.workspace.kev_ids);
            let ids=db.workspace.kev_ids.len();
            let matched=db.workspace.vulnerability_intel.iter().filter(|r|r.known_exploited).map(|r|r.cve_id.as_str()).collect::<std::collections::BTreeSet<_>>().len();
            db.event(format!("CISA KEV catalog imported: {ids} CVE IDs, {matched} matched to version-range records"));
            Ok(json!({"ok":true,"kev_ids":ids,"matched_cves":matched}))
        },
        "/api/vulnerability-intel/epss/import" => {
            if db.has_active_scan() { return Err("Stop queued and active scans before importing vulnerability intelligence".into()); }
            // UI sends a JSON string; curl/file uploads may send raw CSV bytes.
            let csv = match serde_json::from_slice::<serde_json::Value>(body) {
                Ok(serde_json::Value::String(text)) => text.into_bytes(),
                _ => body.to_vec(),
            };
            let incoming = crate::epss::import_epss(&csv)?;
            let count = incoming.len();
            db.workspace.epss_scores = incoming;
            db.workspace.epss_imported_at = Some(now());
        db.workspace.detection.evaluated_revision.clear();
            db.event(format!("FIRST EPSS catalog imported: {count} CVE scores"));
            Ok(json!({"ok":true,"epss_scores":count}))
        },
        "/api/rules/import" => {
            if db.has_active_scan() {
                return Err("Stop queued and active tasks before replacing the custom rule library".into());
            }
            let rules = crate::rules::import(body)?;
            let count = rules.len();
            db.workspace.custom_rules = rules;
            db.event(format!("Custom passive rule library replaced: {count} rules"));
            Ok(json!({"ok":true,"imported":count}))
        },
        "/api/tasks"=> {
            let request:NewTask=decode(body)?;
            if request.advanced.arp_discovery { crate::native_broadcast_scope::require_interface(&db.workspace.settings.network_interface)?; }
            if request.advanced.netbus_inventory {
                crate::auth::validate_netbus_inventory(&request.audit)?;
            } else {
                crate::auth::validate(&request.audit)?;
            }
            if let Some(config)=&request.safe_discovery {crate::surface_api::validate_new(&request,config)?;}
            if request.ad_discovery {crate::ad_discovery::validate_new(&request)?;if db.workspace.ad_discoveries.len()>=10{return Err("Remove an old AD discovery task before creating more than 10 jobs".into());}}
            // The assessment switch is task-scoped; individual rule selection remains disabled.
            let _legacy_rule_selection = &request.rule_ids;
            if request.name.trim().is_empty() || request.name.len()>120 {return Err("Task name must contain 1 to 120 characters".into());}
            if db.workspace.tasks.len()>=200 {return Err("Export and remove tasks before exceeding 200 tasks".into());}
            let (hosts,ports)=task_endpoints(&request)?;
            crate::scan_policy::check(&db.workspace.assurance.policy,&hosts,&ports,&request.advanced,request.audit.enabled,request.nuclei.unwrap_or(db.workspace.settings.nuclei.enabled),None)?;
            let id=identifier();
            let total=total_endpoints(&request,&hosts,&ports);
            let random_scan_ip=db.workspace.settings.random_scan_ip;
            let deep_analysis=true;
            let assessments=request.assessments;
            let network_interface=db.workspace.settings.network_interface.clone();
            let http_proxy=db.workspace.settings.http_proxy.clone();
            crate::net_policy::validate_interface_name(&network_interface)?;
            crate::net_policy::validate_http_proxy(&http_proxy)?;
            let nuclei=if request.nuclei.unwrap_or(db.workspace.settings.nuclei.enabled) {Some(db.workspace.settings.nuclei.clone())} else {None};
            db.workspace.tasks.insert(0,Task{safe_discovery:request.safe_discovery.clone(),nuclei,nuclei_report:Default::default(),id:id.clone(),name:request.name.trim().into(),targets:request.targets,ports:request.ports,exclusions:request.exclusions,status:"queued".into(),created_at:now(),scheduled_at:request.scheduled_at,finished_at:None,checked:0,total,assets:vec![],findings:vec![],error:None,phase:"discovery".into(),discovery_mode:String::new(),random_scan_ip,deep_analysis,advanced:request.advanced,audit:request.audit,rule_ids:None,custom_rule_snapshot:db.workspace.custom_rules.clone(),assessments,append_mode:false,network_interface,http_proxy});
            if let Some(config)=request.safe_discovery {db.workspace.safe_scans.insert(id.clone(),config);}
            if request.ad_discovery {let task=&db.workspace.tasks[0];db.workspace.ad_discoveries.insert(id.clone(),crate::ad_discovery::Job{task_id:id.clone(),status:"waiting_scan".into(),scope:task.targets.clone(),exclusions:task.exclusions.clone(),..Default::default()});}
            db.event(format!("Task created: {id}"));Ok(json!({"id":id}))
        },
        "/api/nuclei/settings"=> {
            let config:crate::nuclei::Config=decode(body)?;
            crate::nuclei::validate(&config)?;scans_are_stopped(db)?;
            if db.nuclei.running(){return Err("Wait for the Nuclei template update before changing settings".into());}
            db.workspace.settings.nuclei=config;db.event("Nuclei settings updated".into());Ok(json!({"ok":true}))
        },
        "/api/settings"=> {
            let mut settings:Settings=decode(body)?;
            if decode::<Value>(body)?.get("nuclei").is_none() { settings.nuclei=db.workspace.settings.nuclei.clone(); }
            // State redacts proxy userinfo as ***; merge host/scheme changes with stored credentials.
            if settings.http_proxy.contains("***@") {
                settings.http_proxy = crate::net_policy::merge_redacted_http_proxy(
                    &db.workspace.settings.http_proxy,
                    &settings.http_proxy,
                )?;
            }
            apply_scan_rate_preset(&mut settings)?;
            validate_settings(&settings)?;
            if settings.nuclei != db.workspace.settings.nuclei { scans_are_stopped(db)?; if db.nuclei.running() {return Err("Wait for the Nuclei template update before changing settings".into());} }
            db.workspace.settings=settings;db.event("Settings updated".into());Ok(json!({"ok":true}))
        },
        "/api/asset"=> {
            let value:Value=decode(body)?;
            let task_id=value["task_id"].as_str().ok_or("Missing task_id")?;
            let host=value["host"].as_str().ok_or("Missing host")?;
            let notes=value["notes"].as_str().ok_or("Missing notes")?;
            let tags=value["tags"].as_str().ok_or("Missing tags")?;
            if notes.len()>8000 || tags.len()>300 {return Err("Notes or tags exceed the allowed length".into());}
            let asset=task_mut(db,task_id)?.assets.iter_mut().find(|a|a.host==host).ok_or("Asset not found")?;
            asset.notes=notes.into();asset.tags=tags.into();Ok(json!({"ok":true}))
        },
        "/api/finding"=> {
            let value:Value=decode(body)?;
            let task_id=value["task_id"].as_str().ok_or("Missing task_id")?;
            let id=value["id"].as_str().ok_or("Missing finding id")?;
            let status=value["status"].as_str().ok_or("Missing status")?;
            triage_finding(db, task_id, id, status)?;
            db.event(format!("Finding triaged: {id} → {status}"));Ok(json!({"ok":true}))
        },
        "/api/findings/bulk"=> {
            let value:Value=decode(body)?;
            let status=value["status"].as_str().ok_or("Missing status")?;
            let items=value["items"].as_array().ok_or("Missing items")?;
            if items.is_empty(){return Err("Select at least one finding".into());}
            if items.len()>100{return Err("Bulk triage is limited to 100 findings".into());}
            let mut updated=0usize;
            for item in items {
                let task_id=item["task_id"].as_str().ok_or("Missing task_id")?;
                let id=item["id"].as_str().ok_or("Missing finding id")?;
                triage_finding(db, task_id, id, status)?;
                updated+=1;
            }
            db.event(format!("Bulk finding triage: {updated} → {status}"));Ok(json!({"ok":true,"updated":updated}))
        },
        "/api/import"=> {
            let mut value:Value=decode(body)?;
            crate::import_migrate::normalize_cumo_import(&mut value)?;
            if value["version"]!=1 {return Err("Import requires Cumo JSON format version 1; proprietary Cumo files are not supported".into());}
            if let Some(incoming) = value.get("custom_rules") {
                let incoming: Vec<crate::vulnerability::ExposureRule> = serde_json::from_value(incoming.clone())
                    .map_err(|e| format!("Invalid custom rules in task backup: {e}"))?;
                crate::rules::validate(&incoming)?;
                let mut combined = db.workspace.custom_rules.clone();
                for rule in incoming {
                    if let Some(existing) = combined.iter().find(|existing| existing.id == rule.id) {
                        if serde_json::to_value(existing).map_err(|e| e.to_string())? != serde_json::to_value(&rule).map_err(|e| e.to_string())? {
                            return Err(format!("Task backup has a conflicting custom rule: {}", rule.id));
                        }
                    } else {
                        combined.push(rule);
                    }
                }
                crate::rules::validate(&combined)?;
                if combined.len() != db.workspace.custom_rules.len() && db.has_active_scan() {
                    return Err("Stop queued and active tasks before importing additional custom rules".into());
                }
                db.workspace.custom_rules = combined;
            }
            if let Some(incoming)=value.get("vulnerability_intel") {
                let records:Vec<crate::vuln_intel::VulnerabilityRecord>=serde_json::from_value(incoming.clone()).map_err(|e|format!("Invalid vulnerability intelligence in backup: {e}"))?;
                crate::vuln_intel::validate(&records)?;
                if !records.is_empty(){
                    if db.has_active_scan() { return Err("Stop queued and active scans before importing vulnerability intelligence".into()); }
                    merge_vulnerability_intel(db,records)?;
                    db.workspace.nvd_imported_at=value.get("nvd_imported_at").and_then(Value::as_u64).or(Some(now()));
                }
            }
            if let Some(incoming)=value.get("kev_ids") {
                let ids:std::collections::BTreeSet<String>=serde_json::from_value(incoming.clone()).map_err(|e|format!("Invalid KEV identifiers in backup: {e}"))?;
                crate::vuln_intel::validate_kev_ids(&ids)?;
                if !ids.is_empty(){
                    if db.has_active_scan() { return Err("Stop queued and active scans before importing vulnerability intelligence".into()); }
                    db.workspace.kev_ids.extend(ids);
                    crate::vuln_intel::validate_kev_ids(&db.workspace.kev_ids)?;
                    db.workspace.kev_imported_at=value.get("kev_imported_at").and_then(Value::as_u64).max(db.workspace.kev_imported_at).or(Some(now()));
                    crate::vuln_intel::apply_kev(&mut db.workspace.vulnerability_intel,&db.workspace.kev_ids);
                }
            }
            crate::auth::migrate_legacy_audit_profiles(&mut value);
            let mut tasks:Vec<Task>=serde_json::from_value(value["tasks"].clone()).map_err(|e|format!("Invalid task export: {e}"))?;
            if tasks.is_empty() || tasks.len()+db.workspace.tasks.len()>200 {return Err("Import must contain tasks, with at most 200 tasks in the workspace".into());}
            for task in &mut tasks {
                crate::surface_api::validate_task(task)?;
                validate_imported_audit(&task.audit)?;
                crate::rules::validate(&task.custom_rule_snapshot)?;
                if task.custom_rule_snapshot.is_empty() && task.rule_ids.as_ref().is_some_and(|ids| ids.iter().any(|id| id.starts_with("custom-"))) {
                    task.custom_rule_snapshot = db.workspace.custom_rules.clone();
                }
                crate::rules::validate_selection(task.rule_ids.as_deref(), &task.custom_rule_snapshot)?;
                if task.name.is_empty() || task.name.len()>120 || task.assets.len()>crate::targets::MAX_TARGETS || task.findings.len()>10000 {return Err("Imported task exceeds workspace limits".into());}
                let (hosts,ports)=task_endpoints(&NewTask{safe_discovery:None,ad_discovery:false,nuclei:Some(false),name:task.name.clone(),targets:task.targets.clone(),ports:task.ports.clone(),exclusions:task.exclusions.clone(),scheduled_at:0,assessments:true,rule_ids:None,advanced:task.advanced.clone(),audit:Default::default()})?;
                task.total=hosts.iter().map(|host| if task.advanced.tcp {crate::targets::port_count(host,&ports)}else{0}).sum::<usize>()+hosts.len()*crate::advanced::probe_count(&task.advanced)+hosts.len()*crate::advanced::liveness_probe_budget(&task.advanced,&ports);
                if task.checked>task.total {return Err("Imported progress exceeds task size".into());}
                for asset in &mut task.assets {
                    crate::advanced::validate_report(&asset.discovery)?;
                    for service in &mut asset.services {
                        crate::identification::validate_fingerprint(&service.fingerprint)?;
                        crate::auth::validate_report(&service.audit)?;
                        if !service.valid_desktop_captures() {return Err("Invalid imported remote desktop capture".into());}
                        for capture in &mut service.desktop_captures {
                            if capture.screenshot.take().is_some() {
                                capture.screenshot_error=Some("Screenshot files are not included in JSON backups; run a new port analysis to capture again".into());
                                capture.width=None; capture.height=None;
                            }
                        }
                        if service.web_pages.len()>2 {return Err("A service can contain at most two web endpoints".into());}
                        for page in &mut service.web_pages {
                            if !crate::web::valid_page(page, &asset.host, service.port) {return Err("Invalid imported web endpoint".into());}
                            if page.screenshot.take().is_some() {page.screenshot_error=Some("Screenshot files are not included in JSON backups; run a new port analysis to capture again".into());}
                        }
                    }
                    let valid_host = if let Some(interface) = asset.host.strip_prefix("local-link:") {
                        crate::net_policy::validate_interface_name(interface).is_ok() && asset.services.is_empty()
                    } else { parse_targets(&asset.host)?.len() == 1 };
                    if !valid_host || asset.services.len()>65535 || asset.notes.len()>8000 || asset.tags.len()>300 || asset.services.iter().any(|s|s.port==0 || s.evidence.len()>8192 || s.name.len()>120) {return Err("Invalid imported asset".into());}
                }
                if task.findings.iter().any(|f|! ["critical","high","medium","low","info"].contains(&f.severity.as_str()) || !["open","reviewed","accepted","resolved","not_applicable"].contains(&f.status.as_str()) || f.evidence.len()>16000 || f.title.len()>300 || f.references.len()>8 || f.references.iter().any(|url|url.len()>2048 || !(url.starts_with("https://")||url.starts_with("http://"))) || f.cvss_score.is_some_and(|score|!score.is_finite()||!(0.0..=10.0).contains(&score)) || f.history.len()>64 || f.history.iter().any(|event| !["observed","status_changed","intelligence_reassessment"].contains(&event.action.as_str()) || !["open","reviewed","accepted","resolved","not_applicable"].contains(&event.status.as_str()) || event.evidence.len()>16000)) {return Err("Invalid imported finding".into());}
                crate::nuclei::validate_report(&task.nuclei_report)?;
                task.nuclei=None;task.id=identifier();task.status="imported".into();task.error=None;task.audit.passwords.clear();
            }
            let count=tasks.len();crate::operations::register_imports(&mut db.workspace,&tasks);db.workspace.tasks.splice(0..0,tasks);db.event(format!("Imported {count} tasks; no scan started"));Ok(json!({"imported":count}))
        },
        _=> {
            let parts:Vec<_>=path.split('/').collect();
            if parts.len()!=5 || parts[1]!="api" || parts[2]!="tasks" {return Err("Route not found".into());}
            let id=parts[3];let action=parts[4];
            if ["rerun","delete"].contains(&action) && db.active_tasks.contains(id) {
                return Err("The scan is still stopping. Wait for in-flight connections to finish".into());
            }
            if action == "rerun" || action == "append" {
                let task = db.workspace.tasks.iter().find(|task| task.id == id).ok_or("Task not found")?;
                crate::rules::validate_selection(task.rule_ids.as_deref(), &task.custom_rule_snapshot)?;
                crate::scan_policy::task(&db.workspace.assurance.policy,task,None)?;
            }
            let task=task_mut(db,id)?;
            match action {
                "pause" if task.status=="running"=>task.status="paused".into(),
                "resume" if task.status=="paused"=>task.status="running".into(),
                "stop" if ["queued","running","paused"].contains(&task.status.as_str())=>{
                    task.status="stopped".into();
                    task.phase="stopped".into();
                    task.audit.passwords.clear();
                    task.finished_at=Some(now());
                    task.append_mode=false;
                    // Surface Nuclei stop immediately so the UI does not keep a stale "running" report.
                    if matches!(task.nuclei_report.status.as_str(), "running" | "queued") {
                        task.nuclei_report.status="stopped".into();
                        task.nuclei_report.finished_at=Some(now());
                        if task.nuclei_report.error.as_ref().is_none_or(String::is_empty) {
                            task.nuclei_report.error=Some("Nuclei scan stopped".into());
                        }
                    }
                },
                "rerun" if !["queued","running","paused"].contains(&task.status.as_str())=> {
                    if task.audit.enabled && task.audit.passwords.is_empty() && !crate::auth::uses_bundled_dictionary(&task.audit) {return Err("Credential passwords are not retained. Create a new scan and supply the credential list again".into());}
                    task.nuclei_report=Default::default();task.status="queued".into();task.phase="discovery".into();task.scheduled_at=0;task.checked=0;task.assets.clear();task.findings.clear();task.error=None;task.finished_at=None;task.append_mode=false;
                },
                "append" if !["queued","running","paused"].contains(&task.status.as_str())=> {
                    if task.audit.enabled && task.audit.passwords.is_empty() && !crate::auth::uses_bundled_dictionary(&task.audit) {return Err("Credential passwords are not retained. Create a new scan and supply the credential list again".into());}
                    task.nuclei_report=Default::default();task.status="queued".into();task.phase="discovery".into();task.scheduled_at=0;task.checked=0;task.error=None;task.finished_at=None;task.append_mode=true;
                },
                "delete" if !["running","paused"].contains(&task.status.as_str())=>db.workspace.tasks.retain(|t|t.id!=id),
                _=>return Err("Action is not available for the task's current state".into()),
            }
            if action=="rerun" || action=="append" {
                db.workspace.task_logs.entry(id.into()).or_default().reset();db.workspace.assurance.coverage.remove(id);
                if let Some(job)=db.workspace.ad_discoveries.get_mut(id) {
                    *job=crate::ad_discovery::Job {task_id:job.task_id.clone(),scope:job.scope.clone(),exclusions:job.exclusions.clone(),status:"waiting_scan".into(),..Default::default()};
                }
            }
            if action=="delete" {db.workspace.task_logs.remove(id);}
            db.event(format!("Task {action}: {id}"));Ok(json!({"ok":true}))
        }
        }
    });
    if result.is_ok() {
        db.remove_unreferenced_screenshots(&stale_screenshots);
    }
    result
}

fn update_dictionary(db: &mut Store, rest: &str, body: &[u8]) -> Result<Value, String> {
    let mut parts = rest.split('/');
    let profile = parts.next().unwrap_or("");
    let action = parts.next();
    if profile.is_empty() || parts.next().is_some() {
        return Err("Route not found".into());
    }
    match action {
        None => {
            let value: Value = decode(body)?;
            let content = value
                .get("content")
                .and_then(Value::as_str)
                .ok_or("Missing dictionary content")?;
            let customized = crate::auth::replace_dictionary(
                &mut db.workspace.dictionary_overrides,
                profile,
                content,
            )?;
            db.event(if customized {
                format!("Credential dictionary updated: {profile}")
            } else {
                format!("Credential dictionary matches the bundled file: {profile}")
            });
            Ok(json!({"ok": true, "customized": customized}))
        }
        Some("reset") => {
            crate::auth::reset_dictionary(&mut db.workspace.dictionary_overrides, profile)?;
            db.event(format!("Credential dictionary restored: {profile}"));
            Ok(json!({"ok": true, "customized": false}))
        }
        _ => Err("Route not found".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        sync::{Arc, Mutex},
    };
    fn rule_test_store() -> (std::path::PathBuf, SharedStore) {
        let directory = std::env::temp_dir().join(format!("cumo-rule-api-{}", identifier()));
        let store = Arc::new(Mutex::new(Store::open(&directory).unwrap()));
        (directory, store)
    }

    #[test]
    fn manual_intelligence_merge_preserves_distinct_companion_conditions() {
        let (_dir, store) = rule_test_store();
        let mut db = store.lock().unwrap();
        let record = crate::vuln_intel::VulnerabilityRecord {
            cve_id: "CVE-2026-12345".into(),
            vendor: "acme".into(),
            product: "widget".into(),
            exact_version: Some("1".into()),
            severity: "high".into(),
            summary: "Synthetic condition fixture".into(),
            applicability: Some(
                json!({"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:acme:widget:1:*:*:*:*:*:x64:*"}]}),
            ),
            ..Default::default()
        };
        let mut other = record.clone();
        other.applicability = Some(
            json!({"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:acme:widget:1:*:*:*:*:*:arm64:*"}]}),
        );
        merge_vulnerability_intel(&mut db, vec![record.clone(), other]).unwrap();
        assert_eq!(db.workspace.vulnerability_intel.len(), 2);
        merge_vulnerability_intel(&mut db, vec![record]).unwrap();
        assert_eq!(db.workspace.vulnerability_intel.len(), 2);
    }
    #[test]
    fn vulnerability_feeds_import_atomically_and_apply_kev_tags() {
        let (directory, store) = rule_test_store();
        let kev = br#"{"vulnerabilities":[{"cveID":"CVE-2024-12345"}]}"#;
        assert_eq!(
            dispatch(&store, "POST", "/api/vulnerability-intel/kev/import", kev).unwrap()["kev_ids"],
            1
        );
        let nvd = br#"{"vulnerabilities":[{"cve":{"id":"CVE-2024-12345","descriptions":[{"lang":"en","value":"Test flaw"}],"configurations":[{"nodes":[{"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*","versionStartIncluding":"2.4.0","versionEndExcluding":"2.4.60"}]}]}]}}]}"#;
        let result = dispatch(&store, "POST", "/api/vulnerability-intel/nvd/import", nvd).unwrap();
        assert_eq!(result["records"], 1);
        assert_eq!(
            dispatch(&store, "GET", "/api/vulnerability-intel", b"").unwrap()["kev_matches"],
            1
        );
        let before = store.lock().unwrap().workspace.vulnerability_intel.len();
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/vulnerability-intel/nvd/import",
                br#"{"vulnerabilities":[]}"#
            )
            .is_err()
        );
        assert_eq!(
            store.lock().unwrap().workspace.vulnerability_intel.len(),
            before
        );
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/vulnerability-intel/nvd/search",
                br#"{"keyword":" "}"#
            )
            .is_err()
        );
        let state = dispatch(&store, "GET", "/api/state", b"").unwrap();
        assert!(state.get("vulnerability_intel").is_none());
        assert_eq!(state["vulnerability_intel_status"]["records"], 1);
        dispatch(
            &store,
            "POST",
            "/api/tasks",
            br#"{"name":"Queued scan","targets":"192.0.2.2","ports":"80"}"#,
        )
        .unwrap();
        assert!(dispatch(&store, "POST", "/api/vulnerability-intel/nvd/import", nvd).is_err());
        drop(store);
        let reopened = Store::open(&directory).unwrap();
        assert_eq!(reopened.workspace.vulnerability_intel.len(), 1);
        assert!(reopened.workspace.vulnerability_intel[0].known_exploited);
        drop(reopened);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn unified_catalog_has_one_common_shape_for_all_mandatory_and_recovered_records() {
        let (directory, store) = rule_test_store();
        let catalog = dispatch(&store, "GET", "/api/unified-rules", b"").unwrap();
        assert_eq!(catalog["mandatory_evidence_rules"], 62);
        assert_eq!(catalog["reference_source_records"], 1522);
        assert_eq!(catalog["common_entry_count"], 1584);
        assert_eq!(catalog["portable_scan_phases"], 571);
        let entries = catalog["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 1584);
        assert!(
            entries
                .iter()
                .filter(|entry| entry["kind"] == "mandatory_evidence")
                .all(|entry| entry["status"] == "assessment_enabled_on_scan")
        );
        assert!(
            entries
                .iter()
                .any(|entry| entry["kind"] == "recovered_reference"
                    && entry.get("dependencies").is_some())
        );
        // Live preflight overlay keeps unified catalog aligned with /api/poc-rules.
        let unblocked = entries
            .iter()
            .find(|entry| entry["catalog_index"] == 231)
            .expect("catalog index 231 inventory example");
        assert_eq!(unblocked["scan_status"], "portable_offline_fixtures_passed");
        let inventory = dispatch(&store, "GET", "/api/reference-inventory", b"").unwrap();
        assert_eq!(
            inventory["summary"]["typed_rust_phase_coverage"]["portable_scan_phases"],
            571
        );
        assert_eq!(
            inventory["summary"]["typed_rust_phase_coverage"]["live_preflight_overlay"],
            true
        );
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn task_comparison_api_is_read_only_and_requires_completed_scans() {
        let (directory, store) = rule_test_store();
        let mut ids = Vec::new();
        for name in ["Baseline", "Current"] {
            let response = dispatch(
                &store,
                "POST",
                "/api/tasks",
                &serde_json::to_vec(&json!({
                    "name": name,
                    "targets": "192.0.2.1",
                    "ports": "22,80"
                }))
                .unwrap(),
            )
            .unwrap();
            ids.push(response["id"].as_str().unwrap().to_owned());
        }
        {
            let mut db = store.lock().unwrap();
            for task in &mut db.workspace.tasks {
                task.status = "completed".into();
                task.nuclei_report.status = "no_web_targets".into();
                task.checked = task.total;
            }
        }
        let path = format!("/api/tasks/compare?baseline={}&current={}", ids[0], ids[1]);
        let before = dispatch(&store, "GET", "/api/state", b"").unwrap();
        let result = dispatch(&store, "GET", &path, b"").unwrap();
        assert_eq!(result["same_scope"], true);
        assert_eq!(result["baseline_id"], ids[0]);
        assert_eq!(result["current_id"], ids[1]);
        assert_eq!(dispatch(&store, "GET", "/api/state", b"").unwrap(), before);
        assert!(dispatch(&store, "GET", &format!("{path}&current={}", ids[0]), b"").is_err());
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn bulk_finding_triage_updates_many_records() {
        let (directory, store) = rule_test_store();
        let response = dispatch(
            &store,
            "POST",
            "/api/tasks",
            br#"{"name":"Bulk triage","targets":"192.0.2.1","ports":"80"}"#,
        )
        .unwrap();
        let task_id = response["id"].as_str().unwrap().to_owned();
        {
            let mut db = store.lock().unwrap();
            for index in 1..=3 {
                db.workspace.tasks[0].findings.push(Finding {
                    id: format!("f-{index}"),
                    host: "192.0.2.1".into(),
                    port: 80,
                    title: format!("Fixture {index}"),
                    severity: "low".into(),
                    evidence: "fixture".into(),
                    recommendation: "Review".into(),
                    rule_id: format!("fixture-{index}"),
                    status: "open".into(),
                    history: vec![],
                    finding_type: "exposure_observation".into(),
                    confidence: "observed".into(),
                    vulnerability_id: None,
                    cvss_score: None,
                    known_exploited: false,
                    epss_score: None,
                    epss_percentile: None,
                    references: Vec::new(),
                });
            }
        }
        let body = json!({"status":"reviewed","items":[
            {"task_id":task_id,"id":"f-1"},
            {"task_id":task_id,"id":"f-2"},
            {"task_id":task_id,"id":"f-3"}
        ]});
        let result = dispatch(
            &store,
            "POST",
            "/api/findings/bulk",
            &serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
        assert_eq!(result["updated"], 3);
        let db = store.lock().unwrap();
        assert!(
            db.workspace.tasks[0]
                .findings
                .iter()
                .all(|finding| finding.status == "reviewed")
        );
        drop(db);
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn append_scan_preserves_assets_and_sets_append_mode() {
        let (directory, store) = rule_test_store();
        let response = dispatch(
            &store,
            "POST",
            "/api/tasks",
            br#"{"name":"Append fixture","targets":"192.0.2.1","ports":"80"}"#,
        )
        .unwrap();
        let task_id = response["id"].as_str().unwrap().to_owned();
        {
            let mut db = store.lock().unwrap();
            let task = &mut db.workspace.tasks[0];
            task.status = "completed".into();
            task.finished_at = Some(now());
            task.assets.push(crate::model::Asset {
                host: "192.0.2.1".into(),
                services: vec![],
                notes: "keep-me".into(),
                tags: String::new(),
                discovery: Default::default(),
            });
            task.findings.push(Finding {
                id: "f-keep".into(),
                host: "192.0.2.1".into(),
                port: 80,
                title: "Prior finding".into(),
                severity: "low".into(),
                evidence: "prior".into(),
                recommendation: "Review".into(),
                rule_id: "fixture-rule".into(),
                status: "reviewed".into(),
                history: vec![],
                finding_type: "exposure_observation".into(),
                confidence: "observed".into(),
                vulnerability_id: None,
                cvss_score: None,
                known_exploited: false,
                epss_score: None,
                epss_percentile: None,
                references: Vec::new(),
            });
        }
        dispatch(
            &store,
            "POST",
            &format!("/api/tasks/{task_id}/append"),
            b"{}",
        )
        .unwrap();
        let db = store.lock().unwrap();
        let task = &db.workspace.tasks[0];
        assert_eq!(task.status, "queued");
        assert!(task.append_mode);
        assert_eq!(task.assets.len(), 1);
        assert_eq!(task.assets[0].notes, "keep-me");
        assert_eq!(task.findings.len(), 1);
        assert_eq!(task.findings[0].id, "f-keep");
        drop(db);
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn finding_triage_appends_a_persistable_evidence_event() {
        let (directory, store) = rule_test_store();
        let response = dispatch(
            &store,
            "POST",
            "/api/tasks",
            br#"{"name":"Finding history","targets":"192.0.2.1","ports":"80"}"#,
        )
        .unwrap();
        let task_id = response["id"].as_str().unwrap().to_owned();
        {
            let mut db = store.lock().unwrap();
            db.workspace.tasks[0].findings.push(Finding {
                id: "f-1".into(),
                host: "192.0.2.1".into(),
                port: 80,
                title: "Fixture observation".into(),
                severity: "low".into(),
                evidence: "header fixture".into(),
                recommendation: "Review".into(),
                rule_id: "fixture-rule".into(),
                status: "open".into(),
                history: vec![FindingEvent {
                    timestamp: 100,
                    action: "observed".into(),
                    status: "open".into(),
                    evidence: "header fixture".into(),
                }],
                finding_type: "exposure_observation".into(),
                confidence: "observed".into(),
                vulnerability_id: None,
                cvss_score: None,
                known_exploited: false,
                epss_score: None,
                epss_percentile: None,
                references: Vec::new(),
            });
        }
        dispatch(
            &store,
            "POST",
            "/api/finding",
            &serde_json::to_vec(&json!({"task_id":task_id,"id":"f-1","status":"resolved"}))
                .unwrap(),
        )
        .unwrap();
        let db = store.lock().unwrap();
        let finding = &db.workspace.tasks[0].findings[0];
        assert_eq!(finding.status, "resolved");
        assert_eq!(finding.history.len(), 2);
        assert_eq!(finding.history[1].action, "status_changed");
        assert_eq!(finding.history[1].evidence, "header fixture");
        drop(db);
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn configured_inventory_readiness_needs_no_secret_but_enqueue_still_requires_one() {
        let (directory, store) = rule_test_store();
        let before = dispatch(&store, "GET", "/api/export", b"").unwrap();
        let request = json!({"name":"Configured inventory preview","targets":"192.0.2.10","ports":"12345","audit":{"enabled":true},"nuclei":false,"advanced":{"tcp":true,"extended_checks":true,"netbus_inventory":true}});
        let response = dispatch(
            &store,
            "POST",
            "/api/scan/preview",
            &serde_json::to_vec(&request).unwrap(),
        )
        .unwrap();
        assert_eq!(response["credentials_verified"], false);
        assert_eq!(response["resolved"], false);
        assert_eq!(response["queued"], false);
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/tasks",
                &serde_json::to_vec(&request).unwrap()
            )
            .unwrap_err()
            .contains("exactly one supplied password")
        );
        assert_eq!(dispatch(&store, "GET", "/api/export", b"").unwrap(), before);
        let mut configured = request;
        configured["audit"]["passwords"] = json!(["isolated-fixture-password"]);
        let parsed: NewTask = serde_json::from_value(configured).unwrap();
        assert!(crate::model::task_endpoints(&parsed).is_ok());
        let accepted=dispatch(&store,"POST","/api/tasks",&serde_json::to_vec(&serde_json::json!({"name":"Password-only inventory","targets":"192.0.2.10","ports":"12345","audit":{"enabled":true,"passwords":["isolated-fixture-password"]},"nuclei":false,"advanced":{"tcp":true,"extended_checks":true,"netbus_inventory":true}})).unwrap()).unwrap();
        assert!(accepted["id"].as_str().is_some());
        assert!(
            !dispatch(&store, "GET", "/api/export", b"")
                .unwrap()
                .to_string()
                .contains("isolated-fixture-password")
        );
        assert!(
            store.lock().unwrap().workspace.tasks.iter().any(|task| task
                .audit
                .usernames
                .is_empty()
                && task.advanced.netbus_inventory)
        );
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn smb_preview_does_not_need_secrets_and_enqueue_enforces_one_explicit_pair() {
        let (directory, store) = rule_test_store();
        let before = dispatch(&store, "GET", "/api/export", b"").unwrap();
        let mut request = json!({"name":"Signed SMB inventory","targets":"192.0.2.10","ports":"445","nuclei":false,
            "audit":{"enabled":true},"advanced":{"tcp":true,"extended_checks":true,"smb_inventory":true,"smb_share":"Public","smb_directory":"reports"}});
        let preview = dispatch(
            &store,
            "POST",
            "/api/scan/preview",
            &serde_json::to_vec(&request).unwrap(),
        )
        .unwrap();
        assert_eq!(preview["credentials_verified"], false);
        assert_eq!(preview["queued"], false);
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/tasks",
                &serde_json::to_vec(&request).unwrap()
            )
            .unwrap_err()
            .contains("exactly one supplied")
        );
        assert_eq!(dispatch(&store, "GET", "/api/export", b"").unwrap(), before);
        request["audit"]["usernames"] = json!(["fixture-user"]);
        request["audit"]["passwords"] = json!(["placeholder-only"]);
        dispatch(
            &store,
            "POST",
            "/api/tasks",
            &serde_json::to_vec(&request).unwrap(),
        )
        .unwrap();
        let exported = dispatch(&store, "GET", "/api/export", b"").unwrap();
        assert!(!exported.to_string().contains("placeholder-only"));
        assert!(
            exported["tasks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|task| task["advanced"]["smb_share"] == "Public")
        );
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn explicit_service_and_manager_tasks_require_and_accept_factory_defaults_off() {
        let (directory, store) = rule_test_store();
        for flag in [
            "smb_service_inventory",
            "smb_registry_inventory",
            "omp_target_inventory",
        ] {
            let mut request = json!({"name":"Single supplied inventory","targets":"192.0.2.10","ports":"445,9390","nuclei":false,
                "audit":{"enabled":true,"factory_defaults":true,"dictionary_source":"custom","usernames":["fixture-user"],"passwords":["fixture-only"]},
                "advanced":{"tcp":true,"extended_checks":true,(flag):true}});
            assert!(
                dispatch(
                    &store,
                    "POST",
                    "/api/tasks",
                    &serde_json::to_vec(&request).unwrap()
                )
                .is_err()
            );
            request["audit"]["factory_defaults"] = json!(false);
            let response = dispatch(
                &store,
                "POST",
                "/api/tasks",
                &serde_json::to_vec(&request).unwrap(),
            )
            .unwrap();
            assert!(response["id"].is_string());
        }
        let exported = dispatch(&store, "GET", "/api/export", b"").unwrap();
        assert!(!exported.to_string().contains("fixture-only"));
        assert_eq!(exported["tasks"].as_array().unwrap().len(), 3);
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn location_export_and_configured_inventory_previews_never_mutate_or_launch_tasks() {
        let (directory, store) = rule_test_store();
        let before = dispatch(&store, "GET", "/api/export", b"").unwrap();
        let body = serde_json::to_vec(&json!({"values":"192.0.2.5,41,29,Office & lab"})).unwrap();
        let result = dispatch(&store, "POST", "/api/native/geolocation-kml", &body).unwrap();
        assert_eq!(result["points"], 1);
        assert_eq!(result["network_requests"], 0);
        assert_eq!(result["task_created"], false);
        assert!(result["kml"].as_str().unwrap().contains("29,41,0"));
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/native/geolocation-kml",
                br#"{"values":"192.0.2.1,NaN,0"}"#
            )
            .is_err()
        );
        let selfcheck = dispatch(&store, "POST", "/api/native/unittest-selfcheck", b"{}").unwrap();
        assert_eq!(selfcheck["status"], "passed");
        assert_eq!(selfcheck["failed"], 0);
        assert_eq!(selfcheck["network_requests"], 0);
        assert_eq!(selfcheck["task_created"], false);
        assert_eq!(selfcheck["result_rows"], 0);
        for flag in [
            "smb_server_inventory",
            "smb_account_inventory",
            "smb_service_inventory",
            "smb_registry_inventory",
            "omp_target_inventory",
        ] {
            let req = json!({"name":"Inventory readiness","targets":"192.0.2.10","ports":"445,9390","nuclei":false,"audit":{"enabled":true},"advanced":{"tcp":true,"extended_checks":true,(flag):true}});
            let preview = dispatch(
                &store,
                "POST",
                "/api/scan/preview",
                &serde_json::to_vec(&req).unwrap(),
            )
            .unwrap();
            assert_eq!(preview["credentials_verified"], false);
            assert_eq!(preview["queued"], false);
            assert!(
                dispatch(
                    &store,
                    "POST",
                    "/api/tasks",
                    &serde_json::to_vec(&req).unwrap()
                )
                .is_err()
            );
        }
        assert_eq!(dispatch(&store, "GET", "/api/export", b"").unwrap(), before);
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn offline_target_preparation_never_creates_a_task_or_mutates_the_workspace() {
        let (directory, store) = rule_test_store();
        let before = dispatch(&store, "GET", "/api/export", b"").unwrap();
        let request =
            json!({"mode":"ipv6_eui64","prefix":"2001:db8::/64","values":"00:11:22:33:44:55"});
        let result = dispatch(
            &store,
            "POST",
            "/api/native/prepare-targets",
            &serde_json::to_vec(&request).unwrap(),
        )
        .unwrap();
        assert_eq!(result["targets"], json!(["2001:db8::211:22ff:fe33:4455"]));
        assert_eq!(result["network_requests"], 0);
        assert_eq!(result["task_created"], false);
        let observed_path = json!({"mode":"observed_path","values":json!({"status":"partial","target":"192.0.2.99","port":33434,"hops":[{"ttl":1,"address":"192.0.2.1"}]}).to_string()});
        let prepared = dispatch(
            &store,
            "POST",
            "/api/native/prepare-targets",
            &serde_json::to_vec(&observed_path).unwrap(),
        )
        .unwrap();
        assert_eq!(prepared["targets"], json!(["192.0.2.1"]));
        assert_eq!(prepared["network_requests"], 0);
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/native/prepare-targets",
                &vec![b'x'; 65537]
            )
            .is_err()
        );
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/native/prepare-targets",
                br#"{"mode":"xml","values":"<host>"}"#
            )
            .is_err()
        );
        for (request, count) in [
            (
                json!({"mode":"xml","host_state":"down","address_family":"ipv6","values":"<scan><host><status state='down'/><address addr='2001:db8::1' addrtype='ipv6'/></host></scan>"}),
                1,
            ),
            (
                json!({"mode":"ipv4_in_ipv6","prefix":"2001:db8::/96","values":"192.0.2.0/30"}),
                4,
            ),
            (
                json!({"mode":"ipv6_suffixes","prefix":"2001:db8::/64","values":"","segments":2}),
                2,
            ),
        ] {
            let response = dispatch(
                &store,
                "POST",
                "/api/native/prepare-targets",
                &serde_json::to_vec(&request).unwrap(),
            )
            .unwrap();
            assert_eq!(response["targets"].as_array().unwrap().len(), count);
            assert_eq!(response["network_requests"], 0);
            assert_eq!(response["task_created"], false);
        }
        assert_eq!(dispatch(&store, "GET", "/api/export", b"").unwrap(), before);
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn advanced_scope_options_and_progress_round_trip_without_starting_network() {
        // Base64 of string("ssh-ed25519") + string(32 bytes of 0x07).
        const PUBLIC_KEY: &str =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH";
        // SHA-256 of "cumo-ssh-host-key-fixture", base64 without padding.
        const HOSTKEY: &str = "SHA256:Jc/Beb1A1ui9M5bd4DNWEv6JYPn+fzW4BvAyqKLL/f4";
        let (directory, store) = rule_test_store();
        let request = json!({"name":"Advanced scope fixture","targets":"https://[::1]:8443/app?q=1 2001:db8::1 192.0.2.1","ports":"80,443","advanced":{"udp":true,"udp_ports":"53","mdns":true,"upnp":true,"icmp_ping":true,"extended_checks":true,"dns_zone":"example.test","ldap_search_base":"DC=example,DC=test","http_metadata_paths":["/~reader","/settings.ini.bak"],"http_virtual_hosts":["app.example.test"],"socks_echo_target":"192.0.2.10:7007","ssh_userauth_username":"audit-reader","ssh_userauth_public_key":PUBLIC_KEY,"ssh_userauth_hostkey":HOSTKEY,"mms_identify":true,"afp_guest_inventory":true}});
        dispatch(
            &store,
            "POST",
            "/api/tasks",
            &serde_json::to_vec(&request).unwrap(),
        )
        .unwrap();
        let backup = dispatch(&store, "GET", "/api/export", b"").unwrap();
        // 17 discovery probes + 3 hosts × (ICMP + 2 preferred TCP liveness ports).
        assert_eq!(backup["tasks"][0]["total"], 26);
        assert_eq!(backup["tasks"][0]["advanced"]["udp"], true);
        assert_eq!(backup["tasks"][0]["advanced"]["dns_zone"], "example.test");
        assert_eq!(backup["tasks"][0]["advanced"]["afp_guest_inventory"], true);
        assert_eq!(
            backup["tasks"][0]["advanced"]["ldap_search_base"],
            "DC=example,DC=test"
        );
        assert_eq!(
            backup["tasks"][0]["advanced"]["http_metadata_paths"],
            json!(["/~reader", "/settings.ini.bak"])
        );
        assert_eq!(
            backup["tasks"][0]["advanced"]["http_virtual_hosts"],
            json!(["app.example.test"])
        );
        assert_eq!(
            backup["tasks"][0]["advanced"]["socks_echo_target"],
            "192.0.2.10:7007"
        );
        assert_eq!(
            backup["tasks"][0]["advanced"]["ssh_userauth_username"],
            "audit-reader"
        );
        assert_eq!(
            backup["tasks"][0]["advanced"]["ssh_userauth_public_key"],
            PUBLIC_KEY
        );
        assert_eq!(
            backup["tasks"][0]["advanced"]["ssh_userauth_hostkey"],
            HOSTKEY
        );
        assert_eq!(backup["tasks"][0]["advanced"]["mms_identify"], true);
        dispatch(
            &store,
            "POST",
            "/api/import",
            &serde_json::to_vec(&backup).unwrap(),
        )
        .unwrap();
        assert_eq!(store.lock().unwrap().workspace.tasks[0].status, "imported");
        assert!(
            store.lock().unwrap().workspace.tasks[0]
                .advanced
                .afp_guest_inventory
        );
        assert_eq!(
            store.lock().unwrap().workspace.tasks[0].advanced.dns_zone,
            "example.test"
        );
        assert_eq!(
            store.lock().unwrap().workspace.tasks[0]
                .advanced
                .ldap_search_base,
            "DC=example,DC=test"
        );
        assert_eq!(
            store.lock().unwrap().workspace.tasks[0]
                .advanced
                .http_virtual_hosts,
            vec!["app.example.test"]
        );
        assert_eq!(
            store.lock().unwrap().workspace.tasks[0]
                .advanced
                .socks_echo_target,
            "192.0.2.10:7007"
        );
        assert_eq!(
            store.lock().unwrap().workspace.tasks[0]
                .advanced
                .ssh_userauth_username,
            "audit-reader"
        );
        assert_eq!(
            store.lock().unwrap().workspace.tasks[0]
                .advanced
                .ssh_userauth_public_key,
            PUBLIC_KEY
        );
        assert_eq!(
            store.lock().unwrap().workspace.tasks[0]
                .advanced
                .ssh_userauth_hostkey,
            HOSTKEY
        );
        assert!(
            store.lock().unwrap().workspace.tasks[0]
                .advanced
                .mms_identify
        );
        let before = dispatch(&store, "GET", "/api/state", b"").unwrap();
        let mut invalid = request.clone();
        invalid["advanced"]["udp_ports"] = json!("1-129");
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/tasks",
                &serde_json::to_vec(&invalid).unwrap()
            )
            .is_err()
        );
        assert_eq!(dispatch(&store, "GET", "/api/state", b"").unwrap(), before);
        let mut invalid_guest = request.clone();
        invalid_guest["advanced"]["extended_checks"] = json!(false);
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/tasks",
                &serde_json::to_vec(&invalid_guest).unwrap()
            )
            .is_err()
        );
        assert_eq!(dispatch(&store, "GET", "/api/state", b"").unwrap(), before);
        let mut whitespace_username = request.clone();
        whitespace_username["advanced"]["ssh_userauth_username"] = json!("two words");
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/tasks",
                &serde_json::to_vec(&whitespace_username).unwrap()
            )
            .is_err()
        );
        assert_eq!(dispatch(&store, "GET", "/api/state", b"").unwrap(), before);
        let mut malformed_public_key = request.clone();
        malformed_public_key["advanced"]["ssh_userauth_public_key"] =
            json!("ssh-ed25519 not-base64");
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/tasks",
                &serde_json::to_vec(&malformed_public_key).unwrap()
            )
            .is_err()
        );
        assert_eq!(dispatch(&store, "GET", "/api/state", b"").unwrap(), before);
        let mut abbreviated_hostkey = request.clone();
        abbreviated_hostkey["advanced"]["ssh_userauth_hostkey"] = json!("SHA256:abc");
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/tasks",
                &serde_json::to_vec(&abbreviated_hostkey).unwrap()
            )
            .is_err()
        );
        assert_eq!(dispatch(&store, "GET", "/api/state", b"").unwrap(), before);
        let mut public_key_without_username = request.clone();
        public_key_without_username["advanced"]["ssh_userauth_username"] = json!("");
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/tasks",
                &serde_json::to_vec(&public_key_without_username).unwrap()
            )
            .is_err()
        );
        assert_eq!(dispatch(&store, "GET", "/api/state", b"").unwrap(), before);
        let mut invalid_private_key = request.clone();
        invalid_private_key["advanced"]["ssh_userauth_public_key"] =
            json!("-----BEGIN OPENSSH PRIVATE KEY-----");
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/tasks",
                &serde_json::to_vec(&invalid_private_key).unwrap()
            )
            .is_err()
        );
        assert_eq!(dispatch(&store, "GET", "/api/state", b"").unwrap(), before);
        let mut noncanonical_pin = request.clone();
        noncanonical_pin["advanced"]["ssh_userauth_hostkey"] =
            json!("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB");
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/tasks",
                &serde_json::to_vec(&noncanonical_pin).unwrap()
            )
            .is_err()
        );
        assert_eq!(dispatch(&store, "GET", "/api/state", b"").unwrap(), before);
        // The MMS and SSH scope gates follow the other extended-check gates, so
        // clear those independently rejected fields first; otherwise AFP, DNS,
        // LDAP, HTTP or SOCKS validation would mask the gate under test.
        let mut scope_gate = request.clone();
        scope_gate["advanced"]["afp_guest_inventory"] = json!(false);
        scope_gate["advanced"]["dns_zone"] = json!("");
        scope_gate["advanced"]["ldap_search_base"] = json!("");
        scope_gate["advanced"]["http_metadata_paths"] = json!([]);
        scope_gate["advanced"]["http_virtual_hosts"] = json!([]);
        scope_gate["advanced"]["socks_echo_target"] = json!("");
        let mut mms_without_extended_checks = scope_gate.clone();
        mms_without_extended_checks["advanced"]["extended_checks"] = json!(false);
        mms_without_extended_checks["advanced"]["ssh_userauth_username"] = json!("");
        mms_without_extended_checks["advanced"]["ssh_userauth_public_key"] = json!("");
        mms_without_extended_checks["advanced"]["ssh_userauth_hostkey"] = json!("");
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/tasks",
                &serde_json::to_vec(&mms_without_extended_checks).unwrap()
            )
            .is_err()
        );
        assert_eq!(dispatch(&store, "GET", "/api/state", b"").unwrap(), before);
        let mut username_without_extended_checks = scope_gate.clone();
        username_without_extended_checks["advanced"]["extended_checks"] = json!(false);
        username_without_extended_checks["advanced"]["mms_identify"] = json!(false);
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/tasks",
                &serde_json::to_vec(&username_without_extended_checks).unwrap()
            )
            .is_err()
        );
        assert_eq!(dispatch(&store, "GET", "/api/state", b"").unwrap(), before);
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn udp_only_and_ipv6_url_imports_preserve_evidence_and_reject_off_scope_pages() {
        let (directory, store) = rule_test_store();
        dispatch(&store,"POST","/api/tasks",br#"{"name":"Datagram only","targets":"::1","advanced":{"tcp":false,"udp":true,"udp_ports":"53"}}"#).unwrap();
        // One UDP probe plus default host-liveness ICMP budget (no TCP ports selected).
        assert_eq!(store.lock().unwrap().workspace.tasks[0].total, 2);
        let mut backup = dispatch(&store, "GET", "/api/export", b"").unwrap();
        backup["tasks"][0]["assets"] = json!([{"host":"::1","services":[],"notes":"","tags":"","discovery":{"address":"::1","udp":[{"port":53,"status":"responded","protocol":"DNS","evidence":"controlled fixture","records":[]}]}}]);
        dispatch(
            &store,
            "POST",
            "/api/import",
            &serde_json::to_vec(&backup).unwrap(),
        )
        .unwrap();
        assert_eq!(
            store.lock().unwrap().workspace.tasks[0].assets[0]
                .discovery
                .udp[0]
                .protocol,
            "DNS"
        );
        backup["tasks"][0]["assets"][0]["discovery"]["udp"][0]["status"] =
            json!("open_from_silence");
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/import",
                &serde_json::to_vec(&backup).unwrap()
            )
            .is_err()
        );
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn rust_phase_capabilities_and_offline_evaluation_are_real_and_read_only() {
        let (directory, store) = rule_test_store();
        let catalog = dispatch(&store, "GET", "/api/poc-rules", b"").unwrap();
        assert_eq!(catalog["total"], 1096);
        assert_eq!(catalog["language"], "rust");
        assert_eq!(catalog["rules"][0]["id"], "cumo-poc-0000");
        let available = catalog["rules"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["scan_supported"] == true)
            .count();
        assert_eq!(available, 571);
        let before = serde_json::to_value(&store.lock().unwrap().workspace).unwrap();
        let sample = json!({"index":358,"phase":"scan","responses":[{"code":200,"body":"root","head":"HTTP/1.1 200 OK"}]});
        let result = dispatch(
            &store,
            "POST",
            "/api/poc-rules/evaluate",
            &serde_json::to_vec(&sample).unwrap(),
        )
        .unwrap();
        assert_eq!(result["matched"], true);
        let unsupported = json!({"index":0,"phase":"scan","target":"http://127.0.0.1:1"});
        let result = dispatch(
            &store,
            "POST",
            "/api/poc-rules/run",
            &serde_json::to_vec(&unsupported).unwrap(),
        )
        .unwrap();
        assert_eq!(result["status"], "unsupported");
        assert!(result["steps"].as_array().unwrap().is_empty());
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/poc-rules/run",
                br#"{"index":358,"phase":"scan","target":"http://example.com"}"#
            )
            .is_err()
        );
        assert_eq!(
            serde_json::to_value(&store.lock().unwrap().workspace).unwrap(),
            before
        );
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn custom_library_persists_and_import_failure_is_atomic() {
        let (directory, store) = rule_test_store();
        let document: Value =
            serde_json::from_str(include_str!("../resources/custom-rule-example.json")).unwrap();
        dispatch(
            &store,
            "POST",
            "/api/rules/import",
            &serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
        let exported = dispatch(&store, "GET", "/api/rules/export", b"").unwrap();
        assert_eq!(exported, document);
        let state = dispatch(&store, "GET", "/api/state", b"").unwrap();
        assert_eq!(
            state["exposure_rules"].as_array().unwrap().len(),
            crate::vulnerability::catalog().len() + 2
        );
        let mut invalid = document.clone();
        invalid["rules"][1]["id"] = invalid["rules"][0]["id"].clone();
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/rules/import",
                &serde_json::to_vec(&invalid).unwrap()
            )
            .is_err()
        );
        assert_eq!(
            dispatch(&store, "GET", "/api/rules/export", b"").unwrap(),
            exported
        );
        drop(store);
        let reopened = Store::open(&directory).unwrap();
        assert_eq!(reopened.workspace.custom_rules.len(), 2);
        drop(reopened);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn custom_rule_preview_is_offline_and_disabled_rules_can_be_tested() {
        let (directory, store) = rule_test_store();
        let document: Value =
            serde_json::from_str(include_str!("../resources/custom-rule-example.json")).unwrap();
        let mut rule = document["rules"][0].clone();
        rule["default_enabled"] = json!(false);
        rule["matcher"] = json!({"kind":"port","ports":[8080]});
        let sample = json!({"rule":rule,"host":"127.0.0.1","service":{"port":8080,"protocol":"tcp","name":"unknown","evidence":"","basis":"offline fixture"}});
        let before = serde_json::to_value(&store.lock().unwrap().workspace).unwrap();
        let result = dispatch(
            &store,
            "POST",
            "/api/rules/validate",
            &serde_json::to_vec(&sample).unwrap(),
        )
        .unwrap();
        assert_eq!(result["matched"], true);
        assert_eq!(result["mode"], "offline-evidence-only");
        assert_eq!(
            serde_json::to_value(&store.lock().unwrap().workspace).unwrap(),
            before
        );
        assert!(!directory.join("workspace.json").exists());
        let mut invalid = sample.clone();
        invalid["rule"]["matcher"] = json!({"kind":"tcp_exposure","probe":"redis_info"});
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/rules/validate",
                &serde_json::to_vec(&invalid).unwrap()
            )
            .is_err()
        );
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn task_backups_transfer_custom_rules_without_starting_scans() {
        let (source_dir, source) = rule_test_store();
        let (target_dir, target) = rule_test_store();
        let document: Value =
            serde_json::from_str(include_str!("../resources/custom-rule-example.json")).unwrap();
        dispatch(
            &source,
            "POST",
            "/api/rules/import",
            &serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
        let task = json!({"name":"Portable offline task","targets":"127.0.0.1","ports":"8080","rule_ids":[document["rules"][0]["id"]]});
        dispatch(
            &source,
            "POST",
            "/api/tasks",
            &serde_json::to_vec(&task).unwrap(),
        )
        .unwrap();
        let backup = dispatch(&source, "GET", "/api/export", b"").unwrap();
        dispatch(
            &target,
            "POST",
            "/api/import",
            &serde_json::to_vec(&backup).unwrap(),
        )
        .unwrap();
        assert_eq!(target.lock().unwrap().workspace.tasks[0].status, "imported");
        assert_eq!(target.lock().unwrap().workspace.custom_rules.len(), 2);
        let before = dispatch(&target, "GET", "/api/state", b"").unwrap();
        let mut conflict = backup.clone();
        conflict["custom_rules"][0]["name"] = json!("Conflicting content");
        assert!(
            dispatch(
                &target,
                "POST",
                "/api/import",
                &serde_json::to_vec(&conflict).unwrap()
            )
            .is_err()
        );
        assert_eq!(dispatch(&target, "GET", "/api/state", b"").unwrap(), before);
        drop(source);
        drop(target);
        fs::remove_dir_all(source_dir).unwrap();
        fs::remove_dir_all(target_dir).unwrap();
    }

    #[test]
    fn custom_selection_and_busy_library_guards_preserve_task_contract() {
        let (directory, store) = rule_test_store();
        let document: Value =
            serde_json::from_str(include_str!("../resources/custom-rule-example.json")).unwrap();
        dispatch(
            &store,
            "POST",
            "/api/rules/import",
            &serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
        let selected = document["rules"][0]["id"].clone();
        let task = json!({"name":"Offline queued fixture","targets":"127.0.0.1","ports":"8080","rule_ids":[selected]});
        let created = dispatch(
            &store,
            "POST",
            "/api/tasks",
            &serde_json::to_vec(&task).unwrap(),
        )
        .unwrap();
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/rules/import",
                br#"{"version":1,"rules":[]}"#
            )
            .is_err()
        );
        let id = created["id"].as_str().unwrap();
        dispatch(&store, "POST", &format!("/api/tasks/{id}/stop"), b"{}").unwrap();
        dispatch(
            &store,
            "POST",
            "/api/rules/import",
            br#"{"version":1,"rules":[]}"#,
        )
        .unwrap();
        dispatch(&store, "POST", &format!("/api/tasks/{id}/rerun"), b"{}").unwrap();
        assert_eq!(
            store.lock().unwrap().workspace.tasks[0]
                .custom_rule_snapshot
                .len(),
            2
        );
        let catalog = dispatch(&store, "GET", "/api/reference-rules", b"").unwrap();
        assert_eq!(
            catalog["count"].as_u64().unwrap() as usize,
            catalog["rules"].as_array().unwrap().len()
        );
        assert!(catalog["rules"].as_array().unwrap().len() > 986);
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn factory_catalog_and_accepted_default_provenance_round_trip_without_network() {
        let (source_dir, source) = rule_test_store();
        let (target_dir, target) = rule_test_store();
        let state = dispatch(&source, "GET", "/api/state", b"").unwrap();
        assert_eq!(
            state["factory_credentials"]["profiles"]
                .as_array()
                .unwrap()
                .len(),
            8
        );
        assert!(!state["factory_credentials"].to_string().contains("calvin"));
        let task = json!({"name":"Offline factory result","targets":"127.0.0.1","ports":"15672","audit":{"enabled":true}});
        dispatch(
            &source,
            "POST",
            "/api/tasks",
            &serde_json::to_vec(&task).unwrap(),
        )
        .unwrap();
        {
            let mut db = source.lock().unwrap();
            db.workspace.tasks[0].assets.push(serde_json::from_value(json!({"host":"127.0.0.1","notes":"","tags":"","services":[{"port":15672,"protocol":"tcp","name":"http","evidence":"fixture","basis":"fixture","audit":{"attempts":1,"matches":[{"protocol":"http-basic","username":"guest","password_index":0,"factory_profile":"rabbitmq-factory-guest"}],"errors":[]}}]})).unwrap());
        }
        let mut backup = dispatch(&source, "GET", "/api/export", b"").unwrap();
        dispatch(
            &target,
            "POST",
            "/api/import",
            &serde_json::to_vec(&backup).unwrap(),
        )
        .unwrap();
        let saved = dispatch(&target, "GET", "/api/state", b"").unwrap();
        assert_eq!(
            saved["tasks"][0]["assets"][0]["services"][0]["audit"]["matches"][0]["factory_profile"],
            "rabbitmq-factory-guest"
        );
        assert_eq!(saved["tasks"][0]["status"], "imported");
        backup["tasks"][0]["assets"][0]["services"][0]["audit"]["matches"][0]["factory_profile"] =
            json!("unknown-profile");
        assert!(
            dispatch(
                &target,
                "POST",
                "/api/import",
                &serde_json::to_vec(&backup).unwrap()
            )
            .is_err()
        );
        assert_eq!(target.lock().unwrap().workspace.tasks.len(), 1);
        drop(source);
        drop(target);
        std::fs::remove_dir_all(source_dir).unwrap();
        std::fs::remove_dir_all(target_dir).unwrap();
    }

    #[test]
    fn wider_network_tasks_round_trip_without_scanning() {
        let (source_dir, source) = rule_test_store();
        let (target_dir, target) = rule_test_store();
        let request =
            json!({"name":"Offline /23 regression", "targets":"192.168.1.0/23", "ports":"1-65535"});
        dispatch(
            &source,
            "POST",
            "/api/tasks",
            &serde_json::to_vec(&request).unwrap(),
        )
        .unwrap();
        let backup = dispatch(&source, "GET", "/api/export", b"").unwrap();
        // Full TCP matrix plus per-host liveness budget (ICMP + 4 TCP probes).
        assert_eq!(backup["tasks"][0]["total"], 510u64 * 65535 + 510 * 5);
        assert_eq!(backup["tasks"][0]["status"], "queued");
        dispatch(
            &target,
            "POST",
            "/api/import",
            &serde_json::to_vec(&backup).unwrap(),
        )
        .unwrap();
        let saved = dispatch(&target, "GET", "/api/export", b"").unwrap();
        assert_eq!(saved["tasks"][0]["total"], 510u64 * 65535 + 510 * 5);
        assert_eq!(saved["tasks"][0]["status"], "imported");
        assert!(saved["tasks"][0]["assets"].as_array().unwrap().is_empty());
        drop(source);
        drop(target);
        std::fs::remove_dir_all(source_dir).unwrap();
        std::fs::remove_dir_all(target_dir).unwrap();
    }

    #[test]
    fn task_lifecycle_settings_and_persistence() {
        let directory =
            std::env::temp_dir().join(format!("cumo-test-{}-{}", std::process::id(), identifier()));
        let store = Arc::new(Mutex::new(Store::open(&directory).unwrap()));
        let created = dispatch(
            &store,
            "POST",
            "/api/tasks",
            br#"{"name":"Local test","targets":"127.0.0.1","ports":"80,443"}"#,
        )
        .unwrap();
        let id = created["id"].as_str().unwrap();
        assert!(dispatch(&store, "POST", &format!("/api/tasks/{id}/pause"), b"{}").is_err());
        dispatch(&store, "POST", &format!("/api/tasks/{id}/stop"), b"{}").unwrap();
        assert_eq!(
            dispatch(&store, "GET", "/api/state", b"").unwrap()["tasks"][0]["status"],
            "stopped"
        );
        let backup = dispatch(&store, "GET", "/api/export", b"").unwrap();
        dispatch(
            &store,
            "POST",
            "/api/import",
            &serde_json::to_vec(&backup).unwrap(),
        )
        .unwrap();
        assert_eq!(store.lock().unwrap().workspace.tasks[0].status, "imported");
        assert_ne!(store.lock().unwrap().workspace.tasks[0].id, id);
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/settings",
                br#"{"workers":99,"timeout_ms":600,"theme":"light"}"#
            )
            .is_err()
        );
        drop(store);
        let reopened = Store::open(&directory).unwrap();
        assert_eq!(reopened.workspace.tasks.len(), 2);
        drop(reopened);
        fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn malformed_import_does_not_mutate_workspace() {
        let directory = std::env::temp_dir().join(format!("cumo-invalid-{}", identifier()));
        let store = Arc::new(Mutex::new(Store::open(&directory).unwrap()));
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/import",
                br#"{"version":1,"tasks":[{}]}"#
            )
            .is_err()
        );
        assert!(store.lock().unwrap().workspace.tasks.is_empty());
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn import_rejects_an_unsafe_audit_path_without_starting_a_scan() {
        let directory = std::env::temp_dir().join(format!("cumo-import-audit-{}", identifier()));
        let store = Arc::new(Mutex::new(Store::open(&directory).unwrap()));
        dispatch(
            &store,
            "POST",
            "/api/tasks",
            br#"{"name":"Import source","targets":"192.0.2.10","ports":"80"}"#,
        )
        .unwrap();
        let mut backup = dispatch(&store, "GET", "/api/export", b"").unwrap();
        backup["tasks"][0]["audit"]["enabled"] = json!(true);
        backup["tasks"][0]["audit"]["http_path"] = json!("not-a-path");
        let error = dispatch(
            &store,
            "POST",
            "/api/import",
            &serde_json::to_vec(&backup).unwrap(),
        )
        .unwrap_err();
        assert!(error.to_lowercase().contains("path"), "{error}");
        assert_eq!(store.lock().unwrap().workspace.tasks.len(), 1);
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn credential_option_is_independent_and_passwords_clear_on_stop() {
        let directory = std::env::temp_dir().join(format!("cumo-audit-options-{}", identifier()));
        let store = Arc::new(Mutex::new(Store::open(&directory).unwrap()));
        let created=dispatch(&store,"POST","/api/tasks",br#"{"name":"Credential only","targets":"127.0.0.1","ports":"22","assessments":false,"audit":{"enabled":true,"safety_profile":"custom","usernames":["fixture"],"passwords":["not-a-real-password"],"max_attempts":1,"delay_ms":250}}"#).unwrap();
        let id = created["id"].as_str().unwrap();
        assert!(
            !store
                .lock()
                .unwrap()
                .workspace
                .tasks
                .iter()
                .find(|task| task.id == id)
                .unwrap()
                .assessments
        );
        dispatch(
            &store,
            "POST",
            "/api/tasks",
            br#"{"name":"Default vulnerability scan","targets":"127.0.0.2","ports":"80"}"#,
        )
        .unwrap();
        assert!(store.lock().unwrap().workspace.tasks[0].assessments);
        assert!(store.lock().unwrap().workspace.tasks[0].rule_ids.is_none());
        assert_eq!(
            store
                .lock()
                .unwrap()
                .workspace
                .tasks
                .iter()
                .find(|task| task.id == id)
                .unwrap()
                .audit
                .passwords
                .len(),
            1
        );
        assert!(
            !dispatch(&store, "GET", "/api/state", b"")
                .unwrap()
                .to_string()
                .contains("not-a-real-password")
        );
        assert!(
            !fs::read_to_string(directory.join("workspace.json"))
                .unwrap()
                .contains("not-a-real-password")
        );
        dispatch(&store, "POST", &format!("/api/tasks/{id}/stop"), b"{}").unwrap();
        assert!(
            store
                .lock()
                .unwrap()
                .workspace
                .tasks
                .iter()
                .find(|task| task.id == id)
                .unwrap()
                .audit
                .passwords
                .is_empty()
        );
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn active_workers_block_destructive_reuse_and_pause_resumes() {
        let directory = std::env::temp_dir().join(format!("cumo-active-{}", identifier()));
        let store = Arc::new(Mutex::new(Store::open(&directory).unwrap()));
        let result = dispatch(
            &store,
            "POST",
            "/api/tasks",
            br#"{"name":"Lifecycle","targets":"127.0.0.1","ports":"80"}"#,
        )
        .unwrap();
        let id = result["id"].as_str().unwrap();
        {
            let mut db = store.lock().unwrap();
            db.workspace.tasks[0].status = "running".into();
            db.active_tasks.insert(id.into());
        }
        dispatch(&store, "POST", &format!("/api/tasks/{id}/pause"), b"{}").unwrap();
        assert_eq!(store.lock().unwrap().workspace.tasks[0].status, "paused");
        dispatch(&store, "POST", &format!("/api/tasks/{id}/resume"), b"{}").unwrap();
        {
            let mut db = store.lock().unwrap();
            db.workspace.tasks[0].phase = "nuclei".into();
            db.workspace.tasks[0].nuclei_report.status = "running".into();
        }
        dispatch(&store, "POST", &format!("/api/tasks/{id}/stop"), b"{}").unwrap();
        {
            let task = &store.lock().unwrap().workspace.tasks[0];
            assert_eq!(task.status, "stopped");
            assert_eq!(task.phase, "stopped");
            assert_eq!(task.nuclei_report.status, "stopped");
            assert!(task.finished_at.is_some());
        }
        assert!(dispatch(&store, "POST", &format!("/api/tasks/{id}/rerun"), b"{}").is_err());
        assert!(dispatch(&store, "POST", &format!("/api/tasks/{id}/delete"), b"{}").is_err());
        store.lock().unwrap().active_tasks.clear();
        dispatch(&store, "POST", &format!("/api/tasks/{id}/rerun"), b"{}").unwrap();
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn exclusive_workspace_lock_and_failed_save_rollback() {
        let directory = std::env::temp_dir().join(format!("cumo-lock-{}", identifier()));
        let store = Arc::new(Mutex::new(Store::open(&directory).unwrap()));
        assert!(Store::open(&directory).is_err());
        // A directory at the temporary file path deterministically prevents a snapshot write.
        fs::create_dir(directory.join("workspace.json.tmp")).unwrap();
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/settings",
                br#"{"workers":2,"timeout_ms":200,"theme":"dark"}"#
            )
            .is_err()
        );
        assert_eq!(store.lock().unwrap().workspace.settings.workers, 16);
        assert!(store.lock().unwrap().workspace.events.is_empty());
        drop(store);
        let reopened = Store::open(&directory).unwrap();
        drop(reopened);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn scan_mode_defaults_to_pcap_and_socket_settings_round_trip() {
        let directory = std::env::temp_dir().join(format!("cumo-scan-mode-{}", identifier()));
        let store = Arc::new(Mutex::new(Store::open(&directory).unwrap()));
        let state = dispatch(&store, "GET", "/api/state", b"").unwrap();
        assert_eq!(state["settings"]["scan_mode"], "pcap");
        assert_eq!(state["settings"]["scan_rate"], 2000);
        assert_eq!(state["settings"]["socket_concurrency"], 256);
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/settings",
                br#"{"workers":16,"timeout_ms":600,"theme":"light","scan_mode":"raw","scan_rate_preset":"normal","scan_rate":2000,"socket_concurrency":256}"#
            )
            .is_err()
        );
        dispatch(
            &store,
            "POST",
            "/api/settings",
            br#"{"workers":16,"timeout_ms":600,"theme":"dark","scan_mode":"socket","scan_rate_preset":"high","scan_rate":5000,"socket_concurrency":512}"#,
        )
        .unwrap();
        assert_eq!(store.lock().unwrap().workspace.settings.scan_mode, "socket");
        assert_eq!(
            store.lock().unwrap().workspace.settings.scan_rate_preset,
            "high"
        );
        assert_eq!(store.lock().unwrap().workspace.settings.scan_rate, 5000);
        let persisted = fs::read_to_string(directory.join("workspace.json")).unwrap();
        assert!(persisted.contains("\"scan_mode\": \"socket\""));
        assert!(persisted.contains("\"socket_concurrency\": 512"));
        assert!(persisted.contains("\"scan_rate\": 5000"));
        assert!(persisted.contains("\"scan_rate_preset\": \"high\""));
        assert!(persisted.contains("\"random_scan_ip\": true"));
        assert!(persisted.contains("\"deep_analysis\": true"));
        dispatch(
            &store,
            "POST",
            "/api/settings",
            br#"{"workers":16,"timeout_ms":600,"theme":"dark","language":"tr","scan_mode":"socket","scan_rate_preset":"high","scan_rate":5000,"socket_concurrency":512,"random_scan_ip":false,"deep_analysis":false}"#,
        )
        .unwrap();
        let persisted = fs::read_to_string(directory.join("workspace.json")).unwrap();
        assert!(persisted.contains("\"random_scan_ip\": false"));
        assert!(persisted.contains("\"deep_analysis\": false"));
        assert!(persisted.contains("\"language\": \"tr\""));
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn settings_merge_redacted_proxy_host_changes() {
        let directory = std::env::temp_dir().join(format!("cumo-proxy-merge-{}", identifier()));
        let store = Arc::new(Mutex::new(Store::open(&directory).unwrap()));
        {
            let mut db = store.lock().unwrap();
            db.workspace.settings.http_proxy = "http://user:super-secret@127.0.0.1:8080".into();
            db.save().unwrap();
        }
        let state = dispatch(&store, "GET", "/api/state", b"").unwrap();
        assert_eq!(state["settings"]["http_proxy"], "http://***@127.0.0.1:8080");
        let body = serde_json::json!({
            "workers": 16,
            "timeout_ms": 600,
            "theme": "light",
            "scan_mode": "pcap",
            "scan_rate_preset": "normal",
            "scan_rate": 2000,
            "socket_concurrency": 256,
            "http_proxy": "http://***@10.0.0.1:9090"
        });
        dispatch(&store, "POST", "/api/settings", body.to_string().as_bytes()).unwrap();
        assert_eq!(
            store.lock().unwrap().workspace.settings.http_proxy,
            "http://user:super-secret@10.0.0.1:9090"
        );
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn credential_dictionaries_can_be_replaced_and_restored() {
        let directory = std::env::temp_dir().join(format!("cumo-dictionaries-{}", identifier()));
        let store = Arc::new(Mutex::new(Store::open(&directory).unwrap()));
        let state = dispatch(&store, "GET", "/api/state", b"").unwrap();
        let ssh = state["dictionaries"]["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["profile"] == "ssh")
            .unwrap();
        assert_eq!(ssh["customized"], false);
        assert_eq!(ssh["lines"], 3);
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/dictionaries/ssh",
                br#"{"content":"not a pair"}"#
            )
            .is_err()
        );
        dispatch(
            &store,
            "POST",
            "/api/dictionaries/ssh",
            br#"{"content":"admin:admin\nextra:workspace-only-secret\n"}"#,
        )
        .unwrap();
        let state = dispatch(&store, "GET", "/api/state", b"").unwrap();
        assert!(!state.to_string().contains("workspace-only-secret"));
        let ssh = state["dictionaries"]["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["profile"] == "ssh")
            .unwrap();
        assert_eq!(ssh["customized"], true);
        assert_eq!(ssh["lines"], 2);
        let document = dispatch(&store, "GET", "/api/dictionaries/ssh", b"").unwrap();
        assert_eq!(
            document["content"],
            "admin:admin\nextra:workspace-only-secret"
        );
        let export = dispatch(&store, "GET", "/api/export", b"").unwrap();
        assert!(!export.to_string().contains("workspace-only-secret"));
        dispatch(
            &store,
            "POST",
            "/api/tasks",
            br#"{"name":"Proxy redact fixture","targets":"192.0.2.1","ports":"80"}"#,
        )
        .unwrap();
        {
            let mut db = store.lock().unwrap();
            db.workspace.tasks[0].http_proxy = "http://user:super-secret@127.0.0.1:8080".into();
        }
        let export = dispatch(&store, "GET", "/api/export", b"").unwrap();
        assert!(!export.to_string().contains("super-secret"));
        assert_eq!(
            export["tasks"][0]["http_proxy"],
            "http://***@127.0.0.1:8080"
        );
        dispatch(&store, "POST", "/api/dictionaries/ssh/reset", b"{}").unwrap();
        let document = dispatch(&store, "GET", "/api/dictionaries/ssh", b"").unwrap();
        assert_eq!(document["customized"], false);
        assert!(
            document["content"]
                .as_str()
                .unwrap()
                .contains("root:password")
        );
        assert!(
            dispatch(
                &store,
                "POST",
                "/api/dictionaries/nope",
                br#"{"content":"a:b"}"#
            )
            .is_err()
        );
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }
}
