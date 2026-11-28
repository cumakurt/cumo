// SPDX-License-Identifier: AGPL-3.0-only
use crate::{
    model::*,
    scanner::SharedStore,
    store::{Store, now},
};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::Mutex;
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

/// Bounded recheck outcome. Evidence bodies and secrets are never retained here.
enum RecheckOutcome {
    Confirmed,
    NotReproduced,
    Inconclusive { error_class: &'static str },
}

impl RecheckOutcome {
    fn label(&self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::NotReproduced => "not_reproduced",
            Self::Inconclusive { .. } => "inconclusive",
        }
    }

    /// Hashes and counters only; safe for history, reports and exports.
    fn summary(&self, evidence_sha256: &str) -> String {
        match self {
            Self::Confirmed => format!(
                "recheck=confirmed rule_matches=1 evidence_sha256={evidence_sha256} requests=1"
            ),
            Self::NotReproduced => format!(
                "recheck=not_reproduced rule_matches=0 evidence_sha256={evidence_sha256} requests=1"
            ),
            Self::Inconclusive { error_class } => format!(
                "recheck=inconclusive error_class={error_class} evidence_sha256={evidence_sha256} requests=1"
            ),
        }
    }
}

fn recheck_error_class(error: &str) -> &'static str {
    let lowered = error.to_ascii_lowercase();
    if lowered.contains("no independently executable") || lowered.contains("no supported") {
        "unsupported"
    } else if lowered.contains("connection")
        || lowered.contains("unavailable")
        || lowered.contains("refused")
        || lowered.contains("resolve")
    {
        "unreachable"
    } else if lowered.contains("inconclusive") {
        "inconclusive"
    } else if lowered.contains("scope") || lowered.contains("policy") {
        "policy"
    } else {
        "error"
    }
}

/// Append one recheck outcome and mirror it onto the operations case.
/// Triage status and original evidence stay untouched (monotonic history).
fn record_finding_recheck(
    db: &mut Store,
    task_id: &str,
    finding_id: &str,
    outcome: &RecheckOutcome,
    evidence_sha256: &str,
) -> Result<Value, String> {
    let summary = outcome.summary(evidence_sha256);
    let finding = task_mut(db, task_id)?
        .findings
        .iter_mut()
        .find(|finding| finding.id == finding_id)
        .ok_or("Finding not found")?;
    finding.record_recheck(now(), summary.clone());
    let recorded = finding.clone();
    if let Some(case) = db
        .workspace
        .operations
        .cases
        .get_mut(&crate::operations::finding_key(&recorded))
    {
        case.history.push(crate::operations::CaseEvent {
            timestamp: now(),
            action: "recheck".into(),
            note: format!(
                "Finding recheck {}; review state was not automatically changed",
                outcome.label()
            ),
        });
        if case.history.len() > 128 {
            case.history.remove(0);
        }
    }
    Ok(json!({
        "ok": true,
        "outcome": outcome.label(),
        "status": recorded.status,
        "summary": summary,
    }))
}

/// Maximum concurrent finding rechecks across all workspaces in this process.
const MAX_IN_FLIGHT_RECHECKS: usize = 64;
static IN_FLIGHT_RECHECKS: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

/// Process-wide recheck identity: workspace directory, task and finding.
///
/// Two requests that resolve to the same finding must not verify concurrently;
/// distinct findings stay independent.
fn recheck_key(directory: &std::path::Path, task_id: &str, finding_id: &str) -> String {
    format!("{}\0{task_id}\0{finding_id}", directory.display())
}

/// Releases its recheck registration on every exit path, including a panic.
#[derive(Debug)]
struct RecheckInFlight {
    key: String,
}

impl RecheckInFlight {
    fn acquire(key: String) -> Result<Self, String> {
        let mut in_flight = IN_FLIGHT_RECHECKS
            .lock()
            .map_err(|_| "Recheck registry lock was poisoned; restart Cumo")?;
        if in_flight.contains(&key) {
            return Err("A verification for this finding is already running".into());
        }
        if in_flight.len() >= MAX_IN_FLIGHT_RECHECKS {
            return Err("Server is busy with verification work; retry shortly".into());
        }
        in_flight.insert(key.clone());
        Ok(Self { key })
    }
}

impl Drop for RecheckInFlight {
    fn drop(&mut self) {
        // A poisoned registry must still release this entry; callers report the
        // poisoning themselves when they next acquire.
        let mut in_flight = IN_FLIGHT_RECHECKS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        in_flight.remove(&self.key);
    }
}

/// One bounded recheck of a recorded finding against its recorded location.
///
/// Validation uses the workspace binding and the existing assurance policy.
/// At most one verification transport runs per attempt: no scan start, no new
/// target, no credential and no inventory mutation. A completed attempt always
/// appends a history event; transport failures become `inconclusive`.
fn finding_recheck(store: &SharedStore, task_id: &str, finding_id: &str) -> Result<Value, String> {
    // Registration happens before any transport work and is released by Drop on
    // success, validation failure, transport failure or panic.
    let key = {
        let db = store.lock().map_err(|_| "Workspace lock failed")?;
        recheck_key(db.directory(), task_id, finding_id)
    };
    let _in_flight = RecheckInFlight::acquire(key)?;
    let (finding_type, rule, prior_evidence, binding) = {
        let db = store.lock().map_err(|_| "Workspace lock failed")?;
        let task = db
            .workspace
            .tasks
            .iter()
            .find(|task| task.id == task_id)
            .ok_or("Task not found")?;
        let finding = task
            .findings
            .iter()
            .find(|finding| finding.id == finding_id)
            .ok_or("Finding not found")?;
        if db.workspace.operations.verifications.iter().any(|v| {
            v.finding_id == finding_id && matches!(v.status.as_str(), "queued" | "running")
        }) {
            return Err("Wait for the current verification".into());
        }
        let bound = task
            .assets
            .iter()
            .find(|asset| asset.host == finding.host)
            .and_then(|asset| {
                asset
                    .services
                    .iter()
                    .find(|service| service.port == finding.port)
            });
        if bound.is_none() {
            return Err("Finding location has no observed service binding in this task".into());
        }
        crate::scan_policy::check(
            &db.workspace.assurance.policy,
            std::slice::from_ref(&finding.host),
            &[finding.port],
            &Default::default(),
            false,
            finding.finding_type == "nuclei_template_match",
            Some(now()),
        )?;
        let rule = if finding.finding_type == "nuclei_template_match"
            || finding.finding_type == "version_match_candidate"
            || finding.finding_type == "vendor_version_candidate"
        {
            None
        } else {
            Some(
                crate::vulnerability::catalog()
                    .iter()
                    .chain(task.custom_rule_snapshot.iter())
                    .find(|rule| rule.id == finding.rule_id)
                    .cloned()
                    .ok_or(
                        "This evidence class has no independently executable single-rule check; inspect the recorded evidence or run an authorized assessment",
                    )?,
            )
        };
        (
            finding.finding_type.clone(),
            rule,
            finding.evidence.clone(),
            crate::scanner::VerificationBinding::from_task(task, &finding.host, finding.port),
        )
    };
    // At most one bounded verification transport; errors are outcomes, not losses.
    let attempt: Result<(bool, String), String> = if finding_type == "nuclei_template_match" {
        let task = {
            let db = store.lock().map_err(|_| "Workspace lock failed")?;
            db.workspace
                .tasks
                .iter()
                .find(|task| task.id == task_id)
                .cloned()
                .ok_or("Task not found")?
        };
        let finding = task
            .findings
            .iter()
            .find(|finding| finding.id == finding_id)
            .cloned()
            .ok_or("Finding not found")?;
        crate::nuclei::verify_finding(&task, &finding)
    } else if finding_type == "vendor_version_candidate" {
        let finding = {
            let db = store.lock().map_err(|_| "Workspace lock failed")?;
            db.workspace
                .tasks
                .iter()
                .find(|task| task.id == task_id)
                .and_then(|task| {
                    task.findings
                        .iter()
                        .find(|finding| finding.id == finding_id)
                })
                .cloned()
                .ok_or("Finding not found")?
        };
        crate::scanner::verify_vendor_candidate(store, &finding)
    } else if finding_type == "version_match_candidate" {
        let finding = {
            let db = store.lock().map_err(|_| "Workspace lock failed")?;
            db.workspace
                .tasks
                .iter()
                .find(|task| task.id == task_id)
                .and_then(|task| {
                    task.findings
                        .iter()
                        .find(|finding| finding.id == finding_id)
                })
                .cloned()
                .ok_or("Finding not found")?
        };
        crate::scanner::verify_version_candidate(store, &finding)
    } else {
        let rule = rule.expect("rule resolved above for exposure observations");
        crate::scanner::verify_endpoint(&binding, &rule)
    };
    let (outcome, digest_source) = match attempt {
        Ok((true, evidence)) => (RecheckOutcome::Confirmed, evidence),
        Ok((false, evidence)) => (RecheckOutcome::NotReproduced, evidence),
        Err(error) => (
            RecheckOutcome::Inconclusive {
                error_class: recheck_error_class(&error),
            },
            error,
        ),
    };
    // Hash both the fresh evidence and the prior body so a comparison stays
    // possible without retaining either body in history.
    let evidence_sha256 =
        crate::operations::hash(format!("{digest_source}\0{prior_evidence}").as_bytes());
    let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
    db.change(|db| record_finding_recheck(db, task_id, finding_id, &outcome, &evidence_sha256))
}

/// Parse `baseline`/`current` task identifiers from a two-task comparison query.
fn two_task_query(query: &str) -> Result<(&str, &str), String> {
    let mut baseline_id = None;
    let mut current_id = None;
    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            return Err("Invalid comparison query".into());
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
            _ => return Err("Unknown or duplicate comparison parameter".into()),
        }
    }
    Ok((
        baseline_id.ok_or("Missing baseline task")?,
        current_id.ok_or("Missing current task")?,
    ))
}

fn valid_report_task_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 80
        && value.chars().all(|character| {
            character.is_ascii_alphanumeric() || character == '-' || character == '_'
        })
}

/// Serialise the operator-facing JSON export from an owned workspace snapshot.
///
/// The caller clones the workspace under the lock and invokes this after
/// releasing it so a large export cannot block scan or API traffic.
fn export_document(workspace: &Workspace) -> Result<Value, String> {
    // JSON export is operator-facing; redact proxy userinfo (encrypted backup keeps secrets).
    let tasks = workspace
        .tasks
        .iter()
        .map(|task| {
            let mut value = serde_json::to_value(task).map_err(|e| e.to_string())?;
            if let Some(advanced) = value.get_mut("advanced") {
                crate::advanced::redact_export_secrets(advanced);
            }
            if let Some(proxy) = value.get("http_proxy").and_then(|v| v.as_str()) {
                value["http_proxy"] = json!(crate::net_policy::redact_http_proxy(proxy));
            }
            Ok(value)
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok(
        json!({"version":1,"tasks":tasks,"custom_rules":workspace.custom_rules,"vulnerability_intel":workspace.vulnerability_intel,"kev_ids":workspace.kev_ids,"nvd_imported_at":workspace.nvd_imported_at,"kev_imported_at":workspace.kev_imported_at}),
    )
}

/// Parse the optional `baseline` parameter of a report pack route.
fn report_baseline(query: &str) -> Result<Option<&str>, String> {
    if query.is_empty() {
        return Ok(None);
    }
    let mut baseline = None;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').ok_or("Invalid report query")?;
        if key != "baseline" {
            return Err("Unknown report parameter".into());
        }
        if baseline.is_some() {
            return Err("Duplicate baseline parameter".into());
        }
        if !valid_report_task_id(value) {
            return Err("Invalid baseline task identifier".into());
        }
        baseline = Some(value);
    }
    Ok(baseline)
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
            && i + 3 <= bytes.len()
            // from_str_radix alone would also accept a leading '+' sign.
            && bytes[i + 1..i + 3].iter().all(u8::is_ascii_hexdigit)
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
/// Payload builder for the dedicated web scan launcher.
///
/// This module only normalises and validates a request. It performs no DNS
/// resolution, socket I/O, task creation or workspace mutation, so the UI can
/// preview the exact task body that `POST /api/tasks` will later accept.
pub(crate) mod web_scan {
    use serde::Deserialize;
    use serde_json::{Value, json};
    use std::collections::BTreeSet;

    use crate::web_scanner::{
        Config, MAX_BYTES_CEILING, MAX_DEPTH_CEILING, MAX_PAGES_CEILING, MAX_REQUESTS_CEILING,
        MAX_SECONDS_CEILING,
    };

    const MAX_TARGET_BYTES: usize = 2048;
    const MAX_PATH_BYTES: usize = 1024;
    const MAX_NAME_CHARS: usize = 120;
    const MAX_TARGETS: usize = 1000;
    /// Sized for 1,000 targets of 2,048 bytes each plus the JSON envelope.
    const MAX_REQUEST_BYTES: usize = 3 * 1024 * 1024;

    /// Unknown fields are rejected so an old client that still sends `limits`
    /// gets a clear error instead of a silently ignored operator limit.
    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        #[serde(default)]
        target: Option<String>,
        #[serde(default)]
        targets: Option<Vec<String>>,
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        scheme: Option<String>,
        #[serde(default)]
        port: Option<u64>,
        #[serde(default)]
        nuclei: Option<bool>,
        #[serde(default)]
        profile: Option<String>,
        #[serde(default)]
        reviewed_build_sha256: Vec<String>,
    }

    /// A profile selects web-scanner family flags and raises each selected
    /// family's insertion-point cap to the engine maximum (eight for
    /// reflection, four for every other family) so a preset does not silently
    /// stop at the conservative default of two.
    struct Profile {
        name: &'static str,
        families: &'static [&'static str],
    }

    const FULL_FAMILIES: &[&str] = &[
        "reflection",
        "markup",
        "sql",
        "sql_diff",
        "traversal",
        "template",
        "nosql",
        "ssrf",
        "xss_execution",
        "command",
        "ldap",
        "xpath",
        "crlf",
        "redirect",
    ];

    /// Deep adds bounded sensitive discovery to every implemented family: the
    /// backup, VCS, directory, configuration and archive classes are only
    /// reachable through that corpus.
    const DEEP_FAMILIES: &[&str] = &[
        "reflection",
        "markup",
        "sql",
        "sql_diff",
        "traversal",
        "template",
        "nosql",
        "ssrf",
        "xss_execution",
        "command",
        "ldap",
        "xpath",
        "crlf",
        "redirect",
        "sensitive",
    ];

    const PROFILES: &[Profile] = &[
        Profile {
            name: "full",
            families: FULL_FAMILIES,
        },
        // Every implemented family with bounded, path-scoped discovery. An
        // operator who already knows the URLs to assess does not need a
        // whole-site crawl per URL, and N documented paths must not cost N
        // full-site crawls.
        Profile {
            name: "deep",
            families: DEEP_FAMILIES,
        },
        Profile {
            name: "discovery",
            families: &[],
        },
        Profile {
            name: "headers",
            families: &["passive_policy"],
        },
        Profile {
            name: "passive",
            families: &["passive_policy"],
        },
        Profile {
            name: "api",
            families: &[
                "passive_policy",
                "sql",
                "sql_diff",
                "nosql",
                "ssrf",
                "command",
                "crlf",
            ],
        },
        Profile {
            name: "quick",
            families: &["reflection", "sql", "crlf"],
        },
        Profile {
            name: "owasp",
            families: &[
                "passive_policy",
                "reflection",
                "markup",
                "sql",
                "sql_diff",
                "traversal",
                "template",
                "nosql",
                "ssrf",
                "xss_execution",
                "command",
                "crlf",
                "redirect",
            ],
        },
        // Reflected XSS uses both the reflection and reflected-markup families.
        Profile {
            name: "xss",
            families: &["reflection", "markup"],
        },
        Profile {
            name: "sqli",
            families: &["sql", "sql_diff"],
        },
        Profile {
            name: "sql_diff",
            families: &["sql_diff"],
        },
        Profile {
            name: "sql_timing",
            families: &["sql_timing"],
        },
        Profile {
            name: "traversal",
            families: &["traversal"],
        },
        Profile {
            name: "template",
            families: &["template"],
        },
        Profile {
            name: "nosql",
            families: &["nosql"],
        },
        Profile {
            name: "ssrf",
            families: &["ssrf"],
        },
        Profile {
            name: "xss_execution",
            families: &["xss_execution"],
        },
        Profile {
            name: "command",
            families: &["command"],
        },
        Profile {
            name: "ldap",
            families: &["ldap"],
        },
        Profile {
            name: "xpath",
            families: &["xpath"],
        },
        Profile {
            name: "crlf",
            families: &["crlf"],
        },
        Profile {
            name: "redirect",
            families: &["redirect"],
        },
    ];

    struct ParsedTarget {
        host: String,
        scheme: Option<&'static str>,
        port: Option<u16>,
        path: String,
        explicit_url: bool,
    }

    struct ResolvedTarget {
        text: String,
        host: String,
        scheme: &'static str,
        port: u16,
    }

    #[cfg(test)]
    pub(crate) fn prepare(body: &[u8]) -> Result<Value, String> {
        prepare_with_policy(body, None)
    }

    /// Build and validate the task body. When the caller supplies the workspace
    /// assurance policy, the enqueue-time policy gate runs here too, so the preview
    /// cannot be accepted while `POST /api/tasks` would reject it.
    pub(crate) fn prepare_with_policy(
        body: &[u8],
        policy: Option<&crate::scan_policy::Policy>,
    ) -> Result<Value, String> {
        if body.len() > MAX_REQUEST_BYTES {
            return Err(format!(
                "Web scan preparation request exceeds {} KiB",
                MAX_REQUEST_BYTES / 1024
            ));
        }
        let request: Request = serde_json::from_slice(body)
            .map_err(|error| format!("Invalid web scan request: {error}"))?;
        let raw_targets: Vec<&str> = match (request.target.as_deref(), request.targets.as_deref()) {
            (Some(_), Some(_)) => {
                return Err("Specify either target or targets, not both".into());
            }
            (None, None) => return Err("At least one target is required".into()),
            (Some(target), None) => vec![target],
            (None, Some(targets)) => {
                if targets.is_empty() {
                    return Err("At least one target is required".into());
                }
                if targets.len() > MAX_TARGETS {
                    return Err(format!("A web scan accepts at most {MAX_TARGETS} targets"));
                }
                targets.iter().map(String::as_str).collect()
            }
        };
        let requested_port = resolve_requested_port(request.port)?;
        let requested_scheme = request.scheme.as_deref().unwrap_or("auto");
        let mut resolved = Vec::with_capacity(raw_targets.len());
        let mut normalised = BTreeSet::new();
        for raw in raw_targets {
            let target = parse_target(raw)?;
            let scheme = resolve_scheme(requested_scheme, target.scheme, requested_port)
                .map_err(|error| format!("{error} for target {raw}"))?;
            let port = resolve_port(scheme, requested_port, target.port)
                .map_err(|error| format!("{error} for target {raw}"))?;
            // A bare host makes discovery probe both HTTP and HTTPS. Keep that only
            // when the operator left both scheme and port on `auto`; an explicit
            // scheme or port must be the only protocol the task probes.
            let text = if target.explicit_url
                || target.path != "/"
                || requested_scheme != "auto"
                || requested_port.is_some()
            {
                format!(
                    "{scheme}://{}:{port}{path}",
                    crate::targets::authority(&target.host),
                    path = target.path
                )
            } else {
                target.host.clone()
            };
            // Re-parse the canonical target so this module and the scan pipeline
            // cannot disagree about what the task will actually scan.
            crate::targets::Target::parse(&text)?;
            let identity = format!("{scheme}|{}|{port}|{}", target.host, target.path);
            if !normalised.insert(identity) {
                return Err(format!("Duplicate target after normalisation: {text}"));
            }
            resolved.push(ResolvedTarget {
                text,
                host: target.host,
                scheme,
                port,
            });
        }
        let name = resolve_name(request.name.as_deref(), &resolved[0].host)?;
        let profile = resolve_profile(request.profile.as_deref().unwrap_or("full"))?;
        let nuclei = request.nuclei.unwrap_or(false);

        // No operator limits: the launcher always sets the internal ceilings.
        let mut config = Config {
            reviewed_build_sha256: request.reviewed_build_sha256,
            retain_http_evidence: true,
            full_site: true,
            enabled: true,
            max_pages: MAX_PAGES_CEILING,
            max_requests: MAX_REQUESTS_CEILING,
            max_depth: MAX_DEPTH_CEILING,
            max_bytes: MAX_BYTES_CEILING,
            max_seconds: MAX_SECONDS_CEILING,
            ..Default::default()
        };
        for family in profile.families {
            apply_family(&mut config, family)?;
        }
        config.browser.enabled = true;
        config.browser.profile = crate::web_scanner::browser::Profile::Workflow;
        config.browser.max_states = 8;
        config.browser.max_interactions = 8;
        config.browser.max_resource_bytes = 2097152;
        config.browser.max_cpu_seconds = 20;
        // Crawling always runs with bounded directory/path discovery in the launcher.
        config.discover_paths = true;
        config.max_path_probes = crate::web_scanner::MAX_DISCOVERY_PATHS;
        config.sessions.clear();
        // These presets select implemented Cumo behavior, independently of any
        // third-party profile text. API GET discovery keeps contract binding,
        // same-origin and method gates in the existing inventory scheduler.
        config.api_get_discovery = profile.name == "api";
        if profile.name == "quick" {
            config.full_site = false;
            config.max_pages = 32;
            config.max_requests = 256;
            config.max_depth = 4;
            config.max_seconds = 120;
            config.max_bytes = 16 * 1024 * 1024;
            config.max_query_variants = 2;
            config.max_path_probes = 8;
        }
        if profile.name == "deep" {
            // Path-scoped budgets sized for a documented endpoint rather than
            // for a whole site: 256 pages, 8,192 requests, depth 8, 64 MiB and
            // 600 seconds per target.
            config.full_site = false;
            config.max_pages = 256;
            config.max_requests = 8_192;
            config.max_depth = 8;
            config.max_seconds = 600;
            config.max_bytes = 64 * 1024 * 1024;
            config.max_query_variants = 8;
            config.max_path_probes = 32;
        }
        config.validate()?;
        // The dedicated Web Scan keeps its own bounded native engine and does not
        // inherit the normal-scan default for extended protocol checks.
        let advanced = crate::advanced::Options {
            web_scanner: config,
            extended_checks: false,
            ..Default::default()
        };
        crate::advanced::validate(&advanced)?;
        let config = &advanced.web_scanner;

        let ports: Vec<u16> = resolved
            .iter()
            .map(|target| target.port)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let ports_text = ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let targets: Vec<String> = resolved.iter().map(|target| target.text.clone()).collect();
        let targets_text = targets.join("\n");
        let schemes: BTreeSet<&str> = resolved.iter().map(|target| target.scheme).collect();
        let scheme = if schemes.len() == 1 {
            schemes.first().copied().unwrap_or("http")
        } else {
            "mixed"
        };

        let new_task = crate::model::NewTask {
            web_scan: true,
            safe_discovery: None,
            ad_discovery: false,
            nuclei: Some(nuclei),
            name: name.clone(),
            targets: targets_text.clone(),
            ports: ports_text.clone(),
            exclusions: String::new(),
            scheduled_at: 0,
            assessments: true,
            advanced: advanced.clone(),
            rule_ids: None,
            audit: Default::default(),
        };
        // Same scope/limit validation the enqueue path applies, without enqueueing.
        let (hosts, resolved_ports) = crate::model::task_endpoints(&new_task)?;
        if let Some(policy) = policy {
            crate::scan_policy::check(
                policy,
                &hosts,
                &resolved_ports,
                &new_task.advanced,
                new_task.audit.enabled,
                new_task.nuclei.unwrap_or(false),
                None,
            )?;
        }

        let mut warnings = vec![
            "Only the native Cumo web engine is enabled; every other advanced option keeps its default value.".to_string(),
            format!(
                "Port discovery covers the union of the per-target HTTP(S) ports ({ports_text}); a bare host is probed on every listed port."
            ),
            format!("Profile {} enables {}.", profile.name, describe_profile(profile)),
            if config.full_site {
                "Discovery and verification alternate as new inputs are found; whole-site mode has no aggregate page, request, depth or duration quotas.".to_string()
            } else {
                "Quick discovery and verification share bounded budgets: 32 pages, 256 requests, depth 4, 16 MiB and 120 seconds; omitted work remains unassessed.".to_string()
            },
        ];
        if scheme == "mixed" {
            warnings.push(
                "Targets resolve to different schemes; each target keeps its own scheme and the task port list is their union.".into(),
            );
        }
        warnings.push(if config.full_site {
            "Whole-site discovery starts at the origin root and supplied paths; URL paths do not restrict it to a subtree. Cross-origin addresses are suggestions, never automatically scanned.".to_string()
        } else {
            "Quick discovery respects the supplied target path scope; cross-origin addresses remain suggestions and are never automatically scanned.".to_string()
        });
        warnings.extend(
            profile_limitations(profile.name)
                .into_iter()
                .map(String::from),
        );
        if nuclei {
            warnings.push(
                "Nuclei findings are template observations from the installed templates, not confirmed exploitability.".into(),
            );
        } else {
            warnings.push("Nuclei is disabled; only first-party Cumo web checks run.".into());
        }

        let mut advanced_value = serde_json::to_value(&advanced)
            .map_err(|_| "Web scan request encoding failed".to_string())?;
        // `Config` skips empty session lists when serialising; the launcher
        // contract states the list explicitly so the UI can rely on it.
        advanced_value["web_scanner"]["sessions"] = json!([]);
        let request_body = json!({
            "name": name,
            "web_scan": true,
            "targets": targets_text,
            "ports": ports_text,
            "exclusions": "",
            "assessments": true,
            "nuclei": nuclei,
            "advanced": advanced_value,
        });
        Ok(json!({
            "request": request_body,
            "effective": {
                "targets": targets,
                "ports": ports_text,
                "scheme": scheme,
                "profile": profile.name,
                "families": profile.families,
                "crawl": {"paths": true, "api_get_discovery": config.api_get_discovery},
                "mode": if config.full_site { "whole_site" } else { "bounded" },
                "description": describe_profile(profile),
                "limitations": profile_limitations(profile.name),
                "limits": if config.full_site { Value::Null } else { json!({
                    "pages": config.max_pages,
                    "requests": config.max_requests,
                    "depth": config.max_depth,
                    "bytes": config.max_bytes,
                    "seconds": config.max_seconds,
                }) },
                "nuclei": nuclei,
            },
            "warnings": warnings,
        }))
    }

    fn profile_label(name: &str) -> &'static str {
        match name {
            "full" => "Full native scan",
            "discovery" => "Discovery",
            "headers" => "Headers and cookies",
            "passive" => "Response policy review",
            "api" => "API review",
            "quick" => "Quick bounded scan",
            "deep" => "Deep bounded scan",
            "owasp" => "OWASP web risk review",
            "xss" => "Reflected input review",
            "sqli" => "SQL injection indicators",
            "sql_diff" => "SQL response differential",
            "sql_timing" => "SQL timing differential",
            "traversal" => "Path traversal indicators",
            "template" => "Template injection indicators",
            "nosql" => "NoSQL injection indicators",
            "ssrf" => "SSRF indicators",
            "xss_execution" => "Browser XSS execution",
            "command" => "Command injection indicators",
            "ldap" => "LDAP injection indicators",
            "xpath" => "XPath injection indicators",
            "crlf" => "Response splitting indicators",
            "redirect" => "Open redirect indicators",
            _ => "Native web scan",
        }
    }

    fn profile_limitations(name: &str) -> Vec<&'static str> {
        let mut notes = vec![
            "Discoveries and response differences do not establish exploitability; inspect each check's evidence and confidence.",
            "Authenticated role/object access and business logic require configured sessions and declared expectations; this launcher creates no test accounts or authenticated sessions.",
        ];
        match name {
            "api" => notes.push("API declarations enable only eligible same-origin GET operations with bound required inputs. POST/PUT/PATCH/DELETE bodies and unbound object identifiers are not inferred or replayed."),
            "passive" | "headers" | "discovery" => notes.push("No query injection families are selected. Discovery still sends HTTP requests and evaluates observed response policies."),
            "owasp" => notes.push("This selects implemented Cumo checks for a web risk review; it is not complete OWASP Top 10 coverage or a compliance certification."),
            "deep" => {
                notes.push("Path-scoped budgets cover the supplied paths only. 256 pages, 8,192 requests, depth 8, 64 MiB and 600 seconds bound the native stage per target.");
                notes.push("Sensitive discovery sends one HEAD/GET per generated candidate under the supplied paths; candidates that match the catch-all control are suppressed, never reported.");
                notes.push("Bounded mode hands the crawl to the browser stage after the first page job, so a sensitive-discovery corpus that has not been fetched before that handover is omitted and reported.");
                notes.push("Budget exhaustion is partial coverage, not a clean result.");
            }
            "quick" => {
                notes.push("Budget exhaustion is partial coverage, not a clean result. The quick preset omits timing and browser-execution verification families.");
                notes.push("Quick budgets bound the native web stage; service identification, screenshots and optional Nuclei execution use their separate limits.");
            }
            _ => {}
        }
        notes
    }

    /// UI and API clients can inspect actual presets without creating a scan or
    /// depending on a second manually maintained family catalog.
    pub(crate) fn catalog() -> Value {
        json!({
            "version": 1,
            "default": "full",
            "profiles": PROFILES.iter().map(|profile| json!({
                "id": profile.name,
                "label": profile_label(profile.name),
                "description": describe_profile(profile),
                "families": profile.families,
                "mode": if matches!(profile.name, "quick" | "deep") { "bounded" } else { "whole_site" },
                "limitations": profile_limitations(profile.name),
            })).collect::<Vec<_>>(),
            "capability_notes": [
                "Profiles configure the independently implemented native Cumo engine; third-party engine and signature databases are not loaded.",
                "Credential testing, LLM testing, malware classification, compliance certification and complete business-logic coverage are not capabilities of these web launcher presets.",
                "Stored XSS and XXE fixture checks, authenticated authorization and function-level access checks require explicit fixture/session declarations through their existing configuration interfaces.",
            ],
        })
    }

    fn describe_profile(profile: &Profile) -> String {
        match profile.families {
            [] => "no detection families (crawl and bounded path discovery only)".into(),
            ["passive_policy"] => {
                "passive cookie/header policy checks that run during discovery".into()
            }
            families => families.join(", "),
        }
    }

    fn resolve_name(raw: Option<&str>, first_host: &str) -> Result<String, String> {
        let Some(raw) = raw else {
            // Keep both the character and byte bound so `POST /api/tasks`
            // accepts the derived name for a maximum-length host too.
            let mut name = format!("Web scan · {first_host}");
            while name.chars().count() > MAX_NAME_CHARS || name.len() > MAX_NAME_CHARS {
                name.pop();
            }
            return Ok(name);
        };
        let name = raw.trim();
        if name.is_empty() || name.chars().count() > MAX_NAME_CHARS {
            return Err(format!(
                "Web scan name must contain 1 to {MAX_NAME_CHARS} characters"
            ));
        }
        if name.chars().any(char::is_control) {
            return Err("Web scan name must not contain control characters".into());
        }
        // The enqueue path bounds names by bytes; reject here instead of
        // returning a request `POST /api/tasks` would refuse.
        if name.len() > MAX_NAME_CHARS {
            return Err(format!(
                "Web scan name must be at most {MAX_NAME_CHARS} bytes for task creation"
            ));
        }
        Ok(name.to_string())
    }

    fn resolve_profile(name: &str) -> Result<&'static Profile, String> {
        PROFILES
            .iter()
            .find(|profile| profile.name == name)
            .ok_or_else(|| {
                format!(
                    "Unknown web scan profile {name}; valid profiles: {}",
                    PROFILES
                        .iter()
                        .map(|profile| profile.name)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            })
    }

    /// Enables exactly one detection family and raises its insertion-point cap
    /// to the engine maximum. Unselected families stay at their defaults.
    fn apply_family(config: &mut Config, family: &str) -> Result<(), String> {
        match family {
            "reflection" => {
                config.reflection_checks = true;
                config.max_reflection_checks = 8;
            }
            "markup" => {
                config.markup_checks = true;
                config.max_markup_checks = 4;
            }
            "sql" => {
                config.sql_checks = true;
                config.max_sql_checks = 4;
            }
            "sql_diff" => {
                config.sql_diff_checks = true;
                config.max_sql_diff_checks = 4;
            }
            "sql_timing" => {
                config.sql_timing_checks = true;
                config.max_sql_timing_checks = 4;
            }
            "traversal" => {
                config.traversal_checks = true;
                config.max_traversal_checks = 4;
            }
            "template" => {
                config.template_checks = true;
                config.max_template_checks = 4;
            }
            "nosql" => {
                config.nosql_checks = true;
                config.max_nosql_checks = 4;
            }
            "ssrf" => {
                config.ssrf_checks = true;
                config.max_ssrf_checks = 4;
            }
            "xss_execution" => {
                config.xss_execution_checks = true;
                config.max_xss_execution_checks = 4;
            }
            "command" => {
                config.command_checks = true;
                config.max_command_checks = 4;
            }
            "ldap" => {
                config.ldap_checks = true;
                config.max_ldap_checks = 4;
            }
            "xpath" => {
                config.xpath_checks = true;
                config.max_xpath_checks = 4;
            }
            "crlf" => {
                config.crlf_checks = true;
                config.max_crlf_checks = 4;
            }
            "redirect" => {
                config.redirect_checks = true;
                config.max_redirect_checks = 4;
            }
            // Bounded seed corpus of backup, archive, configuration, database,
            // log, VCS, server and directory candidates. It is opt-in because it
            // sends one HEAD/GET per candidate, so only an explicitly selected
            // profile enables it.
            "sensitive" => {
                config.sensitive_checks = true;
            }
            // Marker only: passive cookie/header policy runs during discovery.
            "passive_policy" => {}
            other => return Err(format!("Unknown web scan family {other}")),
        }
        Ok(())
    }

    fn resolve_requested_port(port: Option<u64>) -> Result<Option<u16>, String> {
        match port {
            Some(port) if (1..=65535).contains(&port) => Ok(Some(port as u16)),
            Some(_) => Err("Port must be between 1 and 65535".into()),
            None => Ok(None),
        }
    }

    fn resolve_scheme(
        requested: &str,
        url_scheme: Option<&'static str>,
        requested_port: Option<u16>,
    ) -> Result<&'static str, String> {
        match requested {
            // `auto` follows an explicit URL scheme; for a bare host an explicit port 443
            // selects HTTPS, everything else stays HTTP.
            "auto" => Ok(url_scheme.unwrap_or(if requested_port == Some(443) {
                "https"
            } else {
                "http"
            })),
            "http" | "https" => {
                let requested: &'static str = if requested == "https" {
                    "https"
                } else {
                    "http"
                };
                if let Some(url) = url_scheme
                    && url != requested
                {
                    return Err(format!(
                        "Scheme {requested} conflicts with the target URL scheme {url}"
                    ));
                }
                Ok(requested)
            }
            _ => Err("Scheme must be auto, http or https".into()),
        }
    }

    fn resolve_port(
        scheme: &str,
        requested: Option<u16>,
        url_port: Option<u16>,
    ) -> Result<u16, String> {
        match (requested, url_port) {
            (Some(requested), Some(url)) if requested != url => Err(format!(
                "Port {requested} conflicts with the target URL port {url}"
            )),
            (_, Some(url)) => Ok(url),
            (Some(port), None) => Ok(port),
            (None, None) => Ok(if scheme == "https" { 443 } else { 80 }),
        }
    }

    fn parse_target(raw: &str) -> Result<ParsedTarget, String> {
        if raw.is_empty() {
            return Err("Target is required".into());
        }
        if raw.len() > MAX_TARGET_BYTES {
            return Err("Target exceeds 2048 bytes".into());
        }
        if raw.chars().any(char::is_control) {
            return Err("Target must not contain control characters".into());
        }
        if raw.chars().any(char::is_whitespace) {
            return Err("Target must not contain whitespace".into());
        }
        if raw.contains('*') {
            return Err("Wildcard hosts are not supported; enter one explicit host".into());
        }
        if raw.contains('@') {
            return Err("Credentials in target URLs are not allowed".into());
        }
        if raw.contains('#') {
            return Err("Fragments are not allowed in the target".into());
        }
        if raw.contains('\\') {
            return Err("Target must not contain backslashes".into());
        }

        if let Some((scheme, rest)) = raw.split_once("://") {
            let scheme = scheme.to_ascii_lowercase();
            if !matches!(scheme.as_str(), "http" | "https") {
                return Err("Only http and https URLs are supported".into());
            }
            let parsed = crate::targets::Target::parse(raw)?;
            if let Some((first, _)) = parsed.host.split_once('-')
                && first.parse::<std::net::IpAddr>().is_ok()
            {
                return Err("IP ranges are not supported; enter one explicit host".into());
            }
            let split = rest.find(['/', '?']).unwrap_or(rest.len());
            let origin = &rest[..split];
            let url_port = explicit_url_port(origin)?;
            let path = normalise_path(&parsed.path)?;
            return Ok(ParsedTarget {
                host: parsed.host,
                scheme: Some(if scheme == "https" { "https" } else { "http" }),
                port: url_port,
                path,
                explicit_url: true,
            });
        }

        if raw.contains('?') {
            return Err("Enter an http(s) URL to include a query string".into());
        }
        let (host_part, path) = match raw.split_once('/') {
            Some((host, rest)) => (host, format!("/{rest}")),
            None => (raw, "/".to_string()),
        };
        let host = crate::targets::valid_host(host_part)?;
        // `valid_host` accepts range-shaped text as a DNS label; the task target
        // expansion would then turn one entry into thousands of hosts, bypassing
        // the documented "one explicit host / 1000 targets" contract.
        if let Some((first, _)) = host.split_once('-')
            && first.parse::<std::net::IpAddr>().is_ok()
        {
            return Err("IP ranges are not supported; enter one explicit host".into());
        }
        let path = normalise_path(&path)?;
        if host.parse::<std::net::IpAddr>().is_ok() && path != "/" {
            return Err("Enter an http(s) URL to combine an IP address with a path".into());
        }
        Ok(ParsedTarget {
            host,
            scheme: None,
            port: None,
            path,
            explicit_url: false,
        })
    }

    /// Returns the port only when the URL authority states one explicitly, so
    /// the launcher's `port` field can override the scheme default.
    fn explicit_url_port(origin: &str) -> Result<Option<u16>, String> {
        let tail = if let Some(rest) = origin.strip_prefix('[') {
            let end = rest.find(']').ok_or("Unclosed IPv6 URL authority")?;
            &rest[end + 1..]
        } else if origin.matches(':').count() > 1 {
            return Err("IPv6 URL authorities must be bracketed".into());
        } else {
            return match origin.rsplit_once(':') {
                Some((_, port)) => port
                    .parse::<u16>()
                    .map(Some)
                    .map_err(|_| "Invalid URL port".to_string()),
                None => Ok(None),
            };
        };
        if tail.is_empty() {
            return Ok(None);
        }
        let port = tail
            .strip_prefix(':')
            .ok_or("Invalid URL authority")?
            .parse::<u16>()
            .map_err(|_| "Invalid URL port".to_string())?;
        if port == 0 {
            return Err("URL port must be between 1 and 65535".into());
        }
        Ok(Some(port))
    }

    fn normalise_path(path: &str) -> Result<String, String> {
        if path.len() > MAX_PATH_BYTES {
            return Err("Target path exceeds 1024 bytes".into());
        }
        let path = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        // The native crawler rejects percent-encoded and empty-segment paths. Rejecting
        // them here prevents a task that would silently return an `unassessed` report.
        if path.contains('%') {
            return Err(
                "Percent-encoded target paths are not supported; use literal ASCII paths".into(),
            );
        }
        if path
            .split_once('?')
            .map_or(path.as_str(), |(route, _)| route)
            .contains("//")
        {
            return Err("Target path must not contain empty segments ('//')".into());
        }
        for segment in path.split('/') {
            if segment == ".." {
                return Err("Target path must not contain '..' segments".into());
            }
        }
        Ok(path)
    }
}

pub fn dispatch(
    store: &SharedStore,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<Value, String> {
    if path == "/api/native/web-sessions" || path.starts_with("/api/native/web-sessions/") {
        return crate::web_sessions::dispatch(store, method, path, body);
    }
    if path.starts_with("/api/surface/") {
        return crate::surface_api::dispatch(store, method, path, body);
    }
    if path == "/api/ad" || path.starts_with("/api/ad/") {
        return crate::ad_api::dispatch(store, method, path, body);
    }
    if path == "/api/smb-scan" || path.starts_with("/api/smb-scan/") {
        return crate::smb_scan::dispatch(store, method, path, body);
    }
    if path == "/api/detection" || path.starts_with("/api/detection/") {
        return crate::detection_api::dispatch(store, method, path, body);
    }
    if method == "POST" && path == "/api/finding/recheck" {
        let value: Value = decode(body)?;
        let task_id = value["task_id"].as_str().ok_or("Missing task_id")?;
        let id = value["id"].as_str().ok_or("Missing finding id")?;
        return finding_recheck(store, task_id, id);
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
    // Pure payload builder: handled before the workspace lock so a preview can
    // never create a task or modify the workspace.
    if method == "GET" && path == "/api/web-scan/rules" {
        return Ok(crate::web_scanner::rules::catalog());
    }
    if method == "GET" && path == "/api/web-scan/profiles" {
        return Ok(web_scan::catalog());
    }
    if method == "POST" && path == "/api/web-scan/prepare" {
        // A short read of the assurance policy lets the preview apply the same
        // enqueue-time gate. No workspace mutation or scan is started.
        let policy = store
            .lock()
            .map_err(|_| "Workspace lock failed")?
            .workspace
            .assurance
            .policy
            .clone();
        return web_scan::prepare_with_policy(body, Some(&policy));
    }
    if method == "POST" && path == "/api/native/web-api/preview" {
        if body.len() > 262144 {
            return Err("API contract preview request exceeds 256 KiB".into());
        }
        let request = serde_json::from_slice::<crate::web_scanner::contracts::Preview>(body)
            .map_err(|_| "Invalid API contract preview request")?;
        let catalog = crate::web_scanner::contracts::preview(request)?;
        return Ok(json!({"catalog":catalog,"network_requests":0,"task_created":false}));
    }
    if method == "POST"
        && let Some(id) = path
            .strip_prefix("/api/tasks/")
            .and_then(|tail| tail.strip_suffix("/restart"))
    {
        return crate::scan_runtime::live::restart(store, id);
    }
    if method == "POST"
        && let Some(id) = path
            .strip_prefix("/api/tasks/")
            .and_then(|tail| tail.strip_suffix("/speed"))
    {
        return crate::scan_runtime::live::update(store, id, body);
    }
    // Read-only exports and report packs are rendered from an owned workspace
    // snapshot: the lock is only held while cloning, so a large document cannot
    // block scan or API traffic.
    if method == "GET" && (path == "/api/export/sarif" || path.starts_with("/api/export/sarif/")) {
        let task_id = path
            .strip_prefix("/api/export/sarif/")
            .filter(|value| !value.is_empty() && !value.contains('/'));
        if path != "/api/export/sarif" && task_id.is_none() {
            return Err("Task not found".into());
        }
        let workspace = {
            let db = store.lock().map_err(|_| "Workspace lock failed")?;
            db.workspace.clone()
        };
        return crate::sarif::export(&workspace, task_id);
    }
    if method == "GET" && path == "/api/export" {
        let workspace = {
            let db = store.lock().map_err(|_| "Workspace lock failed")?;
            db.workspace.clone()
        };
        return export_document(&workspace);
    }
    if method == "GET"
        && let Some(rest) = path.strip_prefix("/api/report/")
    {
        let (route, query) = rest.split_once('?').unwrap_or((rest, ""));
        let mut segments = route.split('/');
        let scope_text = segments.next().unwrap_or("");
        let task_id = segments.next();
        if segments.next().is_some() {
            return Err("Route not found".into());
        }
        let scope = crate::report::ReportScope::parse(scope_text).ok_or("Unknown report scope")?;
        let task_id = match task_id {
            Some(id) if valid_report_task_id(id) => Some(id),
            Some(_) => return Err("Task selection is invalid".into()),
            None => None,
        };
        let baseline = report_baseline(query)?;
        let document = crate::report::render_scope_snapshot(store, scope, task_id, baseline)?;
        return Ok(json!({
            "scope": scope.as_str(),
            "content_type": "text/html; charset=utf-8",
            "document": document,
            "read_only": true,
        }));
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
            if let Some(id) = route.strip_suffix("/workspace") {
                let task = db
                    .workspace
                    .tasks
                    .iter()
                    .find(|task| task.id == id)
                    .ok_or("Task not found")?;
                let task_value =
                    workspace_task_value_page(task, &db, true, workspace_page(query)?)?;
                return Ok(json!({
                    "task": task_value,
                    "events": db.workspace.events.iter().filter(|event| crate::task_log::belongs(&event.message, &task.id)).collect::<Vec<_>>()
                }));
            }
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
        if let Some(query) = path.strip_prefix("/api/vendor-catalog/search?") {
            let mut text = String::new();
            let mut limit = 20usize;
            for part in query.split('&').filter(|part| !part.is_empty()) {
                let (key, value) = part.split_once('=').ok_or("Invalid vendor catalog query")?;
                match key {
                    "q" => text = percent_decode(value).chars().take(120).collect(),
                    "limit" => {
                        limit = value
                            .parse::<usize>()
                            .map_err(|_| "Invalid vendor catalog limit")?
                    }
                    _ => return Err("Invalid vendor catalog query".into()),
                }
            }
            return Ok(crate::vendor_catalog::search(&text, limit));
        }
        if let Some(query) = path.strip_prefix("/api/vendor-catalog/lookup?") {
            let mut application = None;
            let mut version: Option<String> = None;
            for part in query.split('&').filter(|part| !part.is_empty()) {
                let (key, value) = part.split_once('=').ok_or("Invalid vendor catalog query")?;
                match key {
                    "app" => {
                        application = Some(
                            value
                                .parse::<i64>()
                                .map_err(|_| "Invalid vendor catalog application")?,
                        )
                    }
                    "version" => version = Some(percent_decode(value).chars().take(120).collect()),
                    _ => return Err("Invalid vendor catalog query".into()),
                }
            }
            let application = application.ok_or("Missing vendor catalog application")?;
            return Ok(crate::vendor_catalog::lookup(
                application,
                version.as_deref(),
            ));
        }
        if let Some(query) = path.strip_prefix("/api/tasks/compare?") {
            let (baseline_id, current_id) = two_task_query(query)?;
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
        if let Some(query) = path.strip_prefix("/api/tasks/remediation?") {
            let (baseline_id, current_id) = two_task_query(query)?;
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
            let changes = crate::comparison::remediation_changes(baseline, current)?;
            // Per-finding trajectory from recorded history complements the
            // two-task classification without reading a clock.
            let histories = current
                .findings
                .iter()
                .map(crate::comparison::classify_finding_history)
                .collect::<Vec<_>>();
            return Ok(json!({"changes": changes, "histories": histories}));
        }
        return match path {
            "/api/nuclei/status" => {
                crate::nuclei::status(&db.workspace.settings.nuclei, &db.nuclei)
            }
            "/api/vulnerability-intel/nvd/status" => Ok(json!(db.nvd_mirror.status()?)),
            "/api/vendor-catalog" => Ok(json!({
                "catalog": crate::vendor_catalog::status(),
                "read_only": true,
            })),
            "/api/vulnerability-intel" => Ok(json!({
                "records":db.workspace.vulnerability_intel.len(),
                "cves":db.workspace.vulnerability_intel.iter().map(|r|r.cve_id.as_str()).collect::<std::collections::BTreeSet<_>>().len(),
                "kev_ids":db.workspace.kev_ids.len(),
                "kev_matches":db.workspace.vulnerability_intel.iter().filter(|r|r.known_exploited).map(|r|r.cve_id.as_str()).collect::<std::collections::BTreeSet<_>>().len(),
                "epss_scores":db.workspace.epss_scores.len(),
                "nvd_imported_at":db.workspace.nvd_imported_at,
                "kev_imported_at":db.workspace.kev_imported_at,
                "epss_imported_at":db.workspace.epss_imported_at,
                "mirror":db.nvd_mirror.status()?,
                "vendor_catalog":crate::vendor_catalog::status()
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
            "/api/state/revision" => Ok(json!({
                "revision": db.revision(),
                "tasks": db.workspace.tasks.len(),
                // Background catalog updates do not commit workspace snapshots.
                "runtime": {
                    "nvd": db.nvd_mirror.status()?,
                    "nuclei": db.nuclei.status()?
                }
            })),
            "/api/state?view=summary" => {
                let mut settings =
                    serde_json::to_value(&db.workspace.settings).map_err(|e| e.to_string())?;
                if let Some(proxy) = settings.get("http_proxy").and_then(|v| v.as_str()) {
                    settings["http_proxy"] = json!(crate::net_policy::redact_http_proxy(proxy));
                }
                // Lightweight poll view: metadata and cheap per-task counts only.
                // Events are already bounded to the workspace tail.
                Ok(json!({
                    "version": db.workspace.version,
                    "settings": settings,
                    "revision": db.revision(),
                    "tasks": db.workspace.tasks.iter().map(workspace_summary_task_value).collect::<Vec<_>>(),
                    "events": db.workspace.events,
                    "custom_rules": db.workspace.custom_rules,
                    "operations_status": {
                        "alerts": db.workspace.operations.alerts.iter().filter(|a| !a.acknowledged).count(),
                        "monitors": db.workspace.operations.monitors.iter().filter(|m| m.enabled).count(),
                    },
                    "nvd_imported_at": db.workspace.nvd_imported_at,
                    "kev_imported_at": db.workspace.kev_imported_at,
                }))
            }
            "/api/state" | "/api/state?view=workspace" => {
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
                        workspace_task_value(task, &db, path == "/api/state?view=workspace")
                    })
                    .collect::<Result<Vec<_>, String>>()?;
                let mut value = json!({
                    "version": db.workspace.version, "settings": settings,
                    "revision": db.revision(),
                    "tasks": tasks, "events": db.workspace.events,
                    "custom_rules": db.workspace.custom_rules,
                    "operations_status":{"alerts":db.workspace.operations.alerts.iter().filter(|a|!a.acknowledged).count(),"monitors":db.workspace.operations.monitors.iter().filter(|m|m.enabled).count()},
                    "nvd_imported_at": db.workspace.nvd_imported_at,
                    "kev_imported_at": db.workspace.kev_imported_at,
                });
                // Records set aside at load time must be visible in the UI; a silent
                // drop would be worse than refusing to start (AUD-0021).
                value["quarantine"] =
                    serde_json::to_value(&db.workspace.quarantine).map_err(|e| e.to_string())?;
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
                        "../resources/cumo-reference-inventory.json"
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
                serde_json::from_str(include_str!("../resources/cumo-reference-inventory.json"))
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
        let pass = value["passphrase"].as_str().unwrap_or("").to_owned();
        // PBKDF2 (600k) + AES must not hold the workspace lock: gather under the lock,
        // then derive/encrypt/decrypt after dropping it. Restore still needs the lock.
        if action == "backups/create" {
            let (dir, archive) = crate::backup::prepare_archive(&db)?;
            drop(db);
            return crate::backup::seal_archive(&dir, &archive, &pass)
                .map(|id| json!({"id": id}));
        }
        if action == "backups/preview" {
            let id = value["id"].as_str().ok_or("Missing backup id")?.to_owned();
            let current_tasks = db.workspace.tasks.len();
            let bytes = crate::backup::load_encrypted(&db, &id)?;
            drop(db);
            return crate::backup::preview_bytes(&id, &bytes, &pass, current_tasks);
        }
        return match action {
            "backups/restore" => {
                if value["confirmation"] != "RESTORE" {
                    return Err("Type RESTORE after reviewing the backup preview".into());
                }
                crate::backup::restore(
                    &mut db,
                    value["id"].as_str().ok_or("Missing backup id")?,
                    &pass,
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
    // Task commands own their transactional path: pause/resume/stop use a narrow
    // field journal, while rerun/append/delete take a full snapshot. Running them
    // inside the outer `change` would clone the whole workspace needlessly and
    // nest two commits.
    if let Some((id, action)) = path
        .strip_prefix("/api/tasks/")
        .and_then(|tail| tail.split_once('/'))
        && !id.is_empty()
        && !action.is_empty()
        && !action.contains('/')
    {
        let result = crate::task_commands::apply(&mut db, id, action);
        if result.is_ok() {
            if ["delete", "rerun", "stop"].contains(&action) {
                db.web_sessions.revoke_task(id);
            }
            if action == "delete" {
                db.scan_controls.remove(id);
            }
            if let Some(control) = db.scan_controls.get(id) {
                let status = db
                    .workspace
                    .tasks
                    .iter()
                    .find(|task| task.id == id)
                    .map(|task| task.status.as_str())
                    .unwrap_or("stopped");
                control.signal(status);
            }
            db.remove_unreferenced_screenshots(&stale_screenshots);
        }
        return result;
    }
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
            let mut audit=request.audit;
            // Freeze the credential workflow now; the secret vector is cleared on stop.
            audit.credential_mode=crate::auth::classify_credential_mode(&audit).into();
            db.workspace.tasks.insert(0,Task{scan_tuning:None,web_scan:request.web_scan,safe_discovery:request.safe_discovery.clone(),nuclei,nuclei_report:Default::default(),id:id.clone(),name:request.name.trim().into(),targets:request.targets,ports:request.ports,exclusions:request.exclusions,status:"queued".into(),created_at:now(),scheduled_at:request.scheduled_at,finished_at:None,checked:0,total,assets:vec![],findings:vec![],error:None,phase:"discovery".into(),discovery_mode:String::new(),random_scan_ip,deep_analysis,advanced:request.advanced,audit,rule_ids:None,custom_rule_snapshot:db.workspace.custom_rules.clone(),assessments,append_mode:false,network_interface,http_proxy});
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
        "/api/import/remote-desktop"=> crate::desktop_import::import(db,body),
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
                // Import never starts a scan and JSON export omits passwords, so the
                // reconstruction only needs scope/limit validation. The audit is
                // validated separately above (`validate_imported_audit`).
                let (hosts,ports)=preview_task_endpoints(&NewTask{web_scan:task.web_scan,safe_discovery:None,ad_discovery:false,nuclei:Some(false),name:task.name.clone(),targets:task.targets.clone(),ports:task.ports.clone(),exclusions:task.exclusions.clone(),scheduled_at:0,assessments:true,rule_ids:None,advanced:task.advanced.clone(),audit:Default::default()})?;
                if crate::desktop_import::is_imported_evidence(task) {
                    task.total=task.assets.iter().map(|asset|asset.services.len()).sum();
                }else{
                    task.total=hosts.iter().map(|host| if task.advanced.tcp {crate::targets::port_count(host,&ports)}else{0}).sum::<usize>()+hosts.len()*crate::advanced::probe_count(&task.advanced)+hosts.len()*crate::advanced::liveness_probe_budget(&task.advanced,&ports);
                }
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
                        if service.web_pages.len()>crate::web::MAX_WEB_PAGES {return Err(format!("A service can contain at most {} web endpoints",crate::web::MAX_WEB_PAGES));}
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
                if task.findings.iter().any(|f|! ["critical","high","medium","low","info"].contains(&f.severity.as_str()) || !["open","reviewed","accepted","resolved","not_applicable"].contains(&f.status.as_str()) || f.evidence.len()>16000 || f.title.len()>300 || f.references.len()>8 || f.references.iter().any(|url|url.len()>2048 || !(url.starts_with("https://")||url.starts_with("http://"))) || f.cvss_score.is_some_and(|score|!score.is_finite()||!(0.0..=10.0).contains(&score)) || f.history.len()>64 || f.history.iter().any(|event| !["observed","status_changed","intelligence_reassessment",crate::model::FINDING_RECHECK_ACTION].contains(&event.action.as_str()) || !["open","reviewed","accepted","resolved","not_applicable"].contains(&event.status.as_str()) || event.evidence.len()>16000)) {return Err("Invalid imported finding".into());}
                crate::nuclei::validate_report(&task.nuclei_report)?;
                task.nuclei=None;task.id=identifier();task.status="imported".into();task.error=None;
                task.audit.credential_mode=crate::auth::classify_imported_credential_mode(&task.audit).into();
                task.audit.passwords.clear();
            }
            let count=tasks.len();crate::operations::register_imports(&mut db.workspace,&tasks);db.workspace.tasks.splice(0..0,tasks);db.event(format!("Imported {count} tasks; no scan started"));Ok(json!({"imported":count}))
        },
        _=> {
            let parts:Vec<_>=path.split('/').collect();
            if parts.len()!=5 || parts[1]!="api" || parts[2]!="tasks" {return Err("Route not found".into());}
            crate::task_commands::apply(db, parts[3], parts[4])
        }
        }
    });
    if result.is_ok()
        && let Some((id, action)) = path
            .strip_prefix("/api/tasks/")
            .and_then(|tail| tail.split_once('/'))
    {
        // Session revocation is an irreversible runtime action; perform it only
        // after the persistent task mutation has committed.
        if ["delete", "rerun", "stop"].contains(&action) {
            db.web_sessions.revoke_task(id);
        }
        if action == "delete" {
            // A deleted task has no execution left; drop its runtime controller
            // instead of retaining progress previews for the process lifetime.
            db.scan_controls.remove(id);
        }
        if let Some(control) = db.scan_controls.get(id) {
            let status = db
                .workspace
                .tasks
                .iter()
                .find(|t| t.id == id)
                .map(|t| t.status.as_str())
                .unwrap_or("stopped");
            control.signal(status);
        }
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

/// Upper bound for assets or findings in one paged task-detail response.
const MAX_TASK_DETAIL_PAGE: usize = 1000;

/// Parse optional `offset`/`limit` pagination for `/api/tasks/{id}/workspace`.
/// An empty query keeps the historical unbounded response.
fn workspace_page(query: &str) -> Result<Option<(usize, usize)>, String> {
    if query.is_empty() {
        return Ok(None);
    }
    let mut offset = 0usize;
    let mut limit = MAX_TASK_DETAIL_PAGE;
    for part in query.split('&').filter(|part| !part.is_empty()) {
        let (key, value) = part.split_once('=').ok_or("Invalid task workspace query")?;
        let value: usize = value.parse().map_err(|_| "Invalid task workspace query")?;
        match key {
            "offset" => offset = value,
            "limit" => limit = value.min(MAX_TASK_DETAIL_PAGE),
            _ => return Err("Invalid task workspace query".into()),
        }
    }
    Ok(Some((offset, limit)))
}

fn apply_workspace_page(value: &mut Value, (offset, limit): (usize, usize)) {
    for key in ["assets", "findings"] {
        let Some(array) = value.get_mut(key).and_then(Value::as_array_mut) else {
            continue;
        };
        let total = array.len();
        *array = array.iter().skip(offset).take(limit).cloned().collect();
        value["pagination"][key] = json!({
            "offset": offset,
            "limit": limit,
            "total": total,
        });
    }
}

/// The window `(offset, limit)` selects from `items`, clamped to its length.
fn page_slice<T>(items: &[T], (offset, limit): (usize, usize)) -> &[T] {
    let start = offset.min(items.len());
    let end = start.saturating_add(limit).min(items.len());
    &items[start..end]
}

/// Task projection for `GET /api/state?view=summary`: status/progress fields and
/// cheap counts, without assets, findings, or web-scan detail.
fn workspace_summary_task_value(task: &crate::model::Task) -> Value {
    let service_count: usize = task.assets.iter().map(|asset| asset.services.len()).sum();
    let open_finding_count = task
        .findings
        .iter()
        .filter(|finding| finding.status == "open")
        .count();
    json!({
        "id": task.id,
        "name": task.name,
        "targets": task.targets,
        "ports": task.ports,
        "status": task.status,
        "phase": task.phase,
        "checked": task.checked,
        "total": task.total,
        "created_at": task.created_at,
        "scheduled_at": task.scheduled_at,
        "finished_at": task.finished_at,
        "error": task.error,
        "append_mode": task.append_mode,
        "web_scan": task.web_scan,
        "asset_count": task.assets.len(),
        "service_count": service_count,
        "finding_count": task.findings.len(),
        "open_finding_count": open_finding_count,
    })
}

fn workspace_task_value(
    task: &crate::model::Task,
    db: &crate::store::Store,
    preview: bool,
) -> Result<Value, String> {
    workspace_task_value_page(task, db, preview, None)
}

/// Task projection for `/api/tasks/{id}/workspace`.
///
/// When `page` is set, the derived `web_execution` and `web_finding_contexts`
/// arrays are computed from the same window as the paged `assets`/`findings`
/// so response size stays bounded by `limit`.
fn workspace_task_value_page(
    task: &crate::model::Task,
    db: &crate::store::Store,
    preview: bool,
    page: Option<(usize, usize)>,
) -> Result<Value, String> {
    let mut value =
        crate::web_scanner::browser::with_event_preview(preview, || serde_json::to_value(task))
            .map_err(|e| e.to_string())?;
    if let Some(job) = db.workspace.ad_discoveries.get(&task.id) {
        value["ad_follow_up"] =
            json!({"status":job.status,"processed":job.processed,"total":job.controllers.len()});
    }
    if preview {
        let mut previews = Vec::new();
        for (asset_index, asset) in task.assets.iter().enumerate() {
            for (service_index, service) in asset.services.iter().enumerate() {
                for (report_index, report) in service.fingerprint.web_scans.iter().enumerate() {
                    if let Some(browser) = &report.browser
                        && browser.events.len() > 256
                    {
                        previews.push(json!({"asset_index":asset_index,"service_index":service_index,"report_index":report_index,"event_count":browser.events.len()}));
                    }
                }
            }
        }
        value["web_event_previews"] = json!(previews);
    }
    let (assets, findings) = match page {
        Some(page) => (
            page_slice(&task.assets, page),
            page_slice(&task.findings, page),
        ),
        None => (&task.assets[..], &task.findings[..]),
    };
    if task.web_scan
        || task.advanced.web_scanner.enabled
        || task
            .assets
            .iter()
            .flat_map(|asset| &asset.services)
            .any(|service| !service.fingerprint.web_scans.is_empty())
    {
        value["web_coverage"] = json!(crate::web_coverage::summarize(task));
    }
    value["web_execution"] = json!(assets.iter().flat_map(|asset| asset.services.iter()).flat_map(|service| service.fingerprint.web_scans.iter()).map(|report| json!({
        "origin":report.origin,
        "status":report.status,
        "assessed_at":report.assessed_at,
        "role":report.session.as_ref().map(|session| session.reference.role.as_str()).unwrap_or("anonymous"),
        "rule_checks":crate::scan_runtime::web_progress::recorded_checks(report),
        "families":crate::scan_runtime::web_progress::families(report, &task.advanced.web_scanner, None, true)
    })).collect::<Vec<_>>());
    value["web_finding_contexts"] = json!(crate::web_findings::contexts_for(task, findings));
    value["speed_limits"] = json!(crate::scan_runtime::live::limits(
        task,
        &db.workspace.assurance.policy
    ));
    if let Some(control) = db.scan_controls.get(&task.id) {
        value["live_scan"] = json!(control.snapshot());
    }
    if task.status == "queued"
        && task.assessments
        && task.safe_discovery.is_none()
        && !db.nvd_mirror.scan_ready()
    {
        value["waiting_reason"] = json!("Loading vulnerability catalog");
    }
    if db.restart_pending.contains(&task.id) {
        value["restart_pending"] = json!(true);
    }
    if let Some(proxy) = value.get("http_proxy").and_then(|v| v.as_str()) {
        value["http_proxy"] = json!(crate::net_policy::redact_http_proxy(proxy));
    }
    // Workspace projections are read-only views served without the mutation token.
    // Provider credentials remain in the live runtime configuration and encrypted
    // backups; they must never be echoed back to any workspace reader.
    if let Some(advanced) = value.get_mut("advanced") {
        crate::advanced::redact_export_secrets(advanced);
    }
    if let Some(page) = page {
        apply_workspace_page(&mut value, page);
    }
    Ok(value)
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
    fn percent_decode_handles_trailing_and_malformed_escapes() {
        assert_eq!(percent_decode("abc%41"), "abcA");
        assert_eq!(percent_decode("%41%42"), "AB");
        assert_eq!(percent_decode("a+b%20c"), "a b c");
        assert_eq!(percent_decode("%+1"), "% 1");
        assert_eq!(percent_decode("%-1"), "%-1");
        assert_eq!(percent_decode("%4"), "%4");
        assert_eq!(percent_decode("%"), "%");
        assert_eq!(percent_decode("%zz"), "%zz");
    }

    #[test]
    fn report_and_export_routes_release_the_workspace_lock_before_rendering() {
        // Cloning under the lock is fine; the render must not hold it. The probe
        // runs from inside the lock-free section, so `try_lock` succeeding there
        // proves the guard was dropped before rendering began.
        for path in ["/api/report/executive", "/api/report/developer"] {
            let (directory, store) = rule_test_store();
            reachable_document_fixture(&store);
            let observed = Arc::new(std::sync::Mutex::new(None));
            let probe = {
                let store = store.clone();
                let observed = observed.clone();
                Box::new(move || {
                    *observed.lock().unwrap() = Some(store.try_lock().is_ok());
                })
            };
            crate::report::test_hooks::set_after_snapshot(Some(probe));
            let value = dispatch(&store, "GET", path, b"").unwrap();
            crate::report::test_hooks::set_after_snapshot(None);
            let lock_was_free = observed
                .lock()
                .unwrap()
                .expect("the render must reach the lock-free section");
            let document = value["document"].as_str().unwrap_or_default();
            assert!(
                lock_was_free,
                "{path} held the workspace mutex while rendering"
            );
            assert!(document.contains("<html"), "{path} must still render");
            assert_eq!(value["read_only"], true);
            drop(store);
            fs::remove_dir_all(directory).unwrap();
        }
    }

    #[test]
    fn export_routes_return_the_workspace_document() {
        for path in ["/api/export", "/api/export/sarif"] {
            let (directory, store) = rule_test_store();
            reachable_document_fixture(&store);
            let value = dispatch(&store, "GET", path, b"").unwrap();
            assert!(value.is_object(), "{path} must return a document");
            drop(store);
            fs::remove_dir_all(directory).unwrap();
        }
    }

    fn reachable_document_fixture(store: &SharedStore) {
        let sample: serde_json::Value =
            serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
        let mut db = store.lock().unwrap();
        let task: crate::model::Task = serde_json::from_value(sample["tasks"][0].clone()).unwrap();
        db.workspace.tasks.push(task);
    }

    #[test]
    fn web_coverage_is_derived_in_detail_without_changing_export_or_summary() {
        let (directory, store) = rule_test_store();
        let created = dispatch(
            &store,
            "POST",
            "/api/tasks",
            br#"{"name":"Coverage fixture","targets":"127.0.0.1","ports":"80","nuclei":false}"#,
        )
        .unwrap();
        let id = created["id"].as_str().unwrap();
        {
            let mut db = store.lock().unwrap();
            let task = db
                .workspace
                .tasks
                .iter_mut()
                .find(|task| task.id == id)
                .unwrap();
            task.web_scan = true;
            task.advanced.web_scanner.enabled = true;
            task.status = "completed".into();
            db.save().unwrap();
        }
        let export = dispatch(&store, "GET", "/api/export", b"").unwrap();
        let detail = dispatch(&store, "GET", &format!("/api/tasks/{id}/workspace"), b"").unwrap();
        assert_eq!(detail["task"]["web_coverage"]["state"], "unassessed");
        assert_eq!(detail["task"]["web_coverage"]["reports"], 0);
        let summary = dispatch(&store, "GET", "/api/state?view=summary", b"").unwrap();
        assert!(summary["tasks"][0].get("web_coverage").is_none());
        assert!(export["tasks"][0].get("web_coverage").is_none());
        assert_eq!(dispatch(&store, "GET", "/api/export", b"").unwrap(), export);
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn recheck_in_flight_registry_deduplicates_and_releases() {
        let directory = std::path::Path::new("/fixture/workspace");
        let key = recheck_key(directory, "task-guard", "finding-guard");
        let first = RecheckInFlight::acquire(key.clone()).unwrap();
        assert_eq!(
            RecheckInFlight::acquire(key.clone()).unwrap_err().as_str(),
            "A verification for this finding is already running"
        );
        // A different finding is independent while the first is in flight.
        let different_key = recheck_key(directory, "task-guard", "finding-other");
        let different = RecheckInFlight::acquire(different_key).unwrap();
        drop(first);
        // Dropping the guard releases the key for the next attempt.
        let _reacquired = RecheckInFlight::acquire(key).unwrap();
        drop(different);
    }

    #[test]
    fn recheck_in_flight_registry_enforces_its_bound() {
        let directory = std::path::Path::new("/fixture/bound");
        let mut held = Vec::new();
        let mut index = 0;
        while IN_FLIGHT_RECHECKS.lock().unwrap().len() < MAX_IN_FLIGHT_RECHECKS {
            let key = recheck_key(directory, "task-bound", &format!("finding-{index}"));
            held.push(RecheckInFlight::acquire(key).unwrap());
            index += 1;
            assert!(
                index < MAX_IN_FLIGHT_RECHECKS * 2,
                "registry did not reach its bound"
            );
        }
        let overflow = recheck_key(directory, "task-bound", "finding-overflow");
        assert_eq!(
            RecheckInFlight::acquire(overflow).unwrap_err().as_str(),
            "Server is busy with verification work; retry shortly"
        );
        held.clear();
        let _reacquired =
            RecheckInFlight::acquire(recheck_key(directory, "task-bound", "finding-0")).unwrap();
    }

    fn fixture_asset(host: &str) -> Asset {
        Asset {
            host: host.into(),
            services: vec![fixture_service(80)],
            notes: String::new(),
            tags: String::new(),
            discovery: Default::default(),
        }
    }

    #[test]
    fn workspace_poll_is_scoped_to_the_selected_task() {
        let (directory, store) = rule_test_store();
        let created = dispatch(&store, "POST", "/api/tasks", br#"{"name":"Selected","targets":"192.0.2.1","ports":"80","nuclei":false,"assessments":false}"#).unwrap();
        dispatch(&store, "POST", "/api/tasks", br#"{"name":"Other","targets":"192.0.2.2","ports":"80","nuclei":false,"assessments":false}"#).unwrap();
        let id = created["id"].as_str().unwrap();
        store
            .lock()
            .unwrap()
            .workspace
            .events
            .push(crate::model::Event {
                timestamp: 0,
                message: format!("Task {id}-other: unrelated event"),
            });
        let reply = dispatch(&store, "GET", &format!("/api/tasks/{id}/workspace"), b"").unwrap();
        assert_eq!(reply["task"]["id"], id);
        assert_eq!(reply["task"]["name"], "Selected");
        assert!(!reply["events"].to_string().contains("unrelated event"));
        assert!(reply.get("tasks").is_none());
        assert!(
            reply["events"]
                .as_array()
                .unwrap()
                .iter()
                .all(|event| event["message"].as_str().unwrap().contains(id))
        );
        assert!(dispatch(&store, "GET", "/api/tasks/missing/workspace", b"").is_err());
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn live_speed_api_preserves_results_status_and_worker_and_rolls_back_failed_save() {
        let (directory, store) = rule_test_store();
        let created=dispatch(&store,"POST","/api/tasks",br#"{"name":"Live tuning","targets":"192.0.2.1","ports":"80","nuclei":false,"assessments":false}"#).unwrap();
        let id = created["id"].as_str().unwrap();
        let control =
            crate::scan_runtime::live::Controller::new(crate::scan_runtime::live::Tuning {
                operations_per_second: 10,
                concurrency: 1,
            });
        {
            let mut db = store.lock().unwrap();
            db.workspace.tasks[0].status = "running".into();
            db.workspace.tasks[0].checked = 7;
            db.scan_controls.insert(id.into(), control.clone());
            db.save().unwrap();
        }
        let route = format!("/api/tasks/{id}/speed");
        dispatch(
            &store,
            "POST",
            &route,
            br#"{"operations_per_second":20,"concurrency":4}"#,
        )
        .unwrap();
        {
            let db = store.lock().unwrap();
            let task = &db.workspace.tasks[0];
            assert_eq!(task.status, "running");
            assert_eq!(task.checked, 7);
            assert!(std::sync::Arc::ptr_eq(
                db.scan_controls.get(id).unwrap(),
                &control
            ));
            assert_eq!(task.scan_tuning.unwrap(), control.snapshot().tuning);
        }
        fs::create_dir(directory.join("workspace.json.tmp")).unwrap();
        assert!(
            dispatch(
                &store,
                "POST",
                &route,
                br#"{"operations_per_second":5,"concurrency":2}"#
            )
            .is_err()
        );
        assert_eq!(control.snapshot().tuning.operations_per_second, 20);
        assert_eq!(
            store.lock().unwrap().workspace.tasks[0]
                .scan_tuning
                .unwrap()
                .concurrency,
            4
        );
        fs::remove_dir(directory.join("workspace.json.tmp")).unwrap();
        store.lock().unwrap().workspace.tasks[0].phase = "nuclei".into();
        assert!(
            dispatch(
                &store,
                "POST",
                &route,
                br#"{"operations_per_second":5,"concurrency":2}"#
            )
            .unwrap_err()
            .contains("startup request-rate")
        );
        let concurrency = dispatch(
            &store,
            "POST",
            &route,
            br#"{"operations_per_second":20,"concurrency":2}"#,
        )
        .unwrap();
        assert_eq!(concurrency["live_scan"]["tuning"]["concurrency"], 2);
        assert_eq!(control.snapshot().tuning.operations_per_second, 20);
        store.lock().unwrap().workspace.tasks[0].phase = "service analysis".into();
        {
            let mut db = store.lock().unwrap();
            db.workspace.assurance.policy.enabled = true;
            db.workspace.assurance.policy.max_rate = 10;
            db.workspace.assurance.policy.max_concurrency = 2;
        }
        assert!(
            dispatch(
                &store,
                "POST",
                &route,
                br#"{"operations_per_second":20,"concurrency":4}"#
            )
            .is_err()
        );
        assert!(
            dispatch(
                &store,
                "POST",
                &route,
                br#"{"operations_per_second":0,"concurrency":1}"#
            )
            .is_err()
        );
        let state = dispatch(&store, "GET", "/api/state", b"").unwrap();
        assert_eq!(
            state["tasks"][0]["speed_limits"]["operations_per_second"],
            10
        );
        store.lock().unwrap().workspace.tasks[0].status = "completed".into();
        assert!(
            dispatch(
                &store,
                "POST",
                &route,
                br#"{"operations_per_second":1,"concurrency":1}"#
            )
            .is_err()
        );
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn report_scope_routes_are_read_only_and_validate_requests() {
        let (directory, store) = rule_test_store();
        let mut ids = Vec::new();
        for name in ["Baseline pack", "Current pack"] {
            let response = dispatch(
                &store,
                "POST",
                "/api/tasks",
                &serde_json::to_vec(&json!({
                    "name": name,
                    "targets": "192.0.2.1",
                    "ports": "80"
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
            let finding = Finding {
                id: "f-report-pack".into(),
                host: "192.0.2.1".into(),
                port: 443,
                title: "Report <pack> finding".into(),
                severity: "high".into(),
                evidence: "body secret-report-token".into(),
                recommendation: "Review <now>.".into(),
                rule_id: "web-reflected-markup-fixture".into(),
                status: "open".into(),
                history: vec![],
                finding_type: "web_reflected_markup".into(),
                confidence: "verified_markup_reflection".into(),
                vulnerability_id: None,
                cvss_score: None,
                known_exploited: false,
                epss_score: None,
                epss_percentile: None,
                description: None,
                http_exchange: None,
                references: vec!["https://cwe.mitre.org/data/definitions/79.html".into()],
            };
            db.workspace
                .tasks
                .iter_mut()
                .find(|task| task.id == ids[1])
                .unwrap()
                .findings
                .push(finding);
        }
        let before = dispatch(&store, "GET", "/api/state", b"").unwrap();
        for scope in ["executive", "developer", "compliance"] {
            let value = dispatch(&store, "GET", &format!("/api/report/{scope}"), b"").unwrap();
            assert_eq!(value["scope"], scope);
            assert_eq!(value["content_type"], "text/html; charset=utf-8");
            assert_eq!(value["read_only"], true);
            let document = value["document"].as_str().unwrap();
            assert!(document.starts_with("<!doctype html>"));
            assert!(!document.contains("secret-report-token"));
            assert_eq!(
                document,
                dispatch(&store, "GET", &format!("/api/report/{scope}"), b"").unwrap()["document"]
                    .as_str()
                    .unwrap()
            );
        }
        assert_eq!(dispatch(&store, "GET", "/api/state", b"").unwrap(), before);
        let scoped = dispatch(
            &store,
            "GET",
            &format!("/api/report/developer/{}", ids[1]),
            b"",
        )
        .unwrap();
        let scoped_document = scoped["document"].as_str().unwrap();
        assert!(scoped_document.contains("Evidence SHA-256"));
        assert!(scoped_document.contains("Report &lt;pack&gt; finding"));
        assert!(!scoped_document.contains("Report <pack> finding"));
        assert!(dispatch(&store, "GET", "/api/report/unknown", b"").is_err());
        assert!(dispatch(&store, "GET", "/api/report/executive/missing-task", b"").is_err());
        assert!(dispatch(&store, "GET", "/api/report/developer/index.html", b"").is_err());
        assert!(dispatch(&store, "GET", "/api/report/executive?baseline=missing", b"").is_err());
        let trend = dispatch(
            &store,
            "GET",
            &format!("/api/report/executive/{}?baseline={}", ids[1], ids[0]),
            b"",
        )
        .unwrap();
        let trend_document = trend["document"].as_str().unwrap();
        assert!(trend_document.contains("Trend against baseline"));
        assert!(!trend_document.contains("Trend unavailable"));
        assert!(
            dispatch(
                &store,
                "GET",
                &format!("/api/report/executive?baseline={}", ids[0]),
                b""
            )
            .is_err()
        );
        drop(store);
        fs::remove_dir_all(directory).unwrap();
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
        assert_eq!(catalog["mandatory_evidence_rules"], 68);
        assert_eq!(catalog["reference_source_records"], 1522);
        assert_eq!(catalog["common_entry_count"], 1590);
        assert_eq!(catalog["portable_scan_phases"], 571);
        let entries = catalog["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 1590);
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
                    description: None,
                    http_exchange: None,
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
    fn state_revision_advances_with_committed_workspace_changes() {
        let (directory, store) = rule_test_store();
        let first = dispatch(&store, "GET", "/api/state/revision", b"").unwrap();
        let revision = first["revision"].as_u64().unwrap();
        store
            .lock()
            .unwrap()
            .change(|db| {
                db.event("Revision fixture".into());
                Ok(())
            })
            .unwrap();
        let second = dispatch(&store, "GET", "/api/state/revision", b"").unwrap();
        assert!(second["revision"].as_u64().unwrap() > revision);
        let state = dispatch(&store, "GET", "/api/state", b"").unwrap();
        assert_eq!(state["revision"], second["revision"]);
        assert_eq!(
            second["runtime"]["nvd"],
            state["vulnerability_intel_status"]["mirror"]
        );
        for field in ["running", "phase", "error", "log"] {
            assert_eq!(
                second["runtime"]["nuclei"][field],
                state["nuclei_status"]["update"][field]
            );
        }
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn workspace_state_omits_provider_credentials_but_keeps_other_advanced_options() {
        let (directory, store) = rule_test_store();
        let created = dispatch(
            &store,
            "POST",
            "/api/tasks",
            br#"{"name":"Credential projection","targets":"192.0.2.1","ports":"80","nuclei":false,"assessments":false}"#,
        )
        .unwrap();
        let id = created["id"].as_str().unwrap().to_owned();
        let canary = "CANARY-PROVIDER-KEY-0000";
        {
            let mut db = store.lock().unwrap();
            let task = db
                .workspace
                .tasks
                .iter_mut()
                .find(|task| task.id == id)
                .unwrap();
            task.advanced.external_service_api_key = canary.into();
            task.advanced.external_service_endpoint = "https://provider.invalid/api".into();
            task.advanced.external_service_queries = true;
        }
        for path in [
            "/api/state".to_string(),
            "/api/state?view=workspace".to_string(),
            format!("/api/tasks/{id}/workspace"),
            format!("/api/tasks/{id}/workspace?offset=0&limit=1"),
        ] {
            let value = dispatch(&store, "GET", &path, b"").unwrap();
            let serialized = value.to_string();
            assert!(
                !serialized.contains(canary),
                "{path} disclosed the configured provider credential"
            );
            let task = if path.starts_with("/api/tasks/") {
                &value["task"]
            } else {
                &value["tasks"][0]
            };
            // Positive control: the projection must keep every non-secret option.
            assert_eq!(task["advanced"]["external_service_queries"], true);
            assert_eq!(
                task["advanced"]["external_service_endpoint"],
                "https://provider.invalid/api"
            );
        }
        // A bypass attempt through the summary view: it must not grow an
        // `advanced` object just to satisfy this check, and it must stay clean.
        let summary = dispatch(&store, "GET", "/api/state?view=summary", b"").unwrap();
        assert!(!summary.to_string().contains(canary));
        assert!(summary["tasks"][0]["advanced"].is_null());
        // The live workspace state keeps the credential for authorized scans.
        assert_eq!(
            store.lock().unwrap().workspace.tasks[0]
                .advanced
                .external_service_api_key,
            canary
        );
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn summary_state_view_omits_detail_and_reports_counts() {
        let (directory, store) = rule_test_store();
        let created = dispatch(&store, "POST", "/api/tasks", br#"{"name":"Summary","targets":"192.0.2.1","ports":"80","nuclei":false,"assessments":false}"#).unwrap();
        let id = created["id"].as_str().unwrap().to_owned();
        {
            let mut db = store.lock().unwrap();
            let task = db
                .workspace
                .tasks
                .iter_mut()
                .find(|task| task.id == id)
                .unwrap();
            task.assets.push(fixture_asset("192.0.2.1"));
            task.assets.push(fixture_asset("192.0.2.2"));
            task.findings.push(fixture_finding("f-open", "open"));
            task.findings
                .push(fixture_finding("f-reviewed", "reviewed"));
        }
        let summary = dispatch(&store, "GET", "/api/state?view=summary", b"").unwrap();
        let summary_task = &summary["tasks"][0];
        assert!(summary["revision"].as_u64().is_some());
        assert_eq!(summary_task["asset_count"], 2);
        assert_eq!(summary_task["service_count"], 2);
        assert_eq!(summary_task["finding_count"], 2);
        assert_eq!(summary_task["open_finding_count"], 1);
        assert_eq!(summary_task["id"], id);
        assert!(summary_task.get("assets").is_none());
        assert!(summary_task.get("findings").is_none());
        assert!(summary_task.get("web_execution").is_none());
        // The full views keep their existing detailed payloads.
        for path in ["/api/state", "/api/state?view=workspace"] {
            let full = dispatch(&store, "GET", path, b"").unwrap();
            assert_eq!(full["tasks"][0]["assets"].as_array().unwrap().len(), 2);
            assert_eq!(full["tasks"][0]["findings"].as_array().unwrap().len(), 2);
        }
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn task_workspace_detail_is_paged_only_when_requested() {
        let (directory, store) = rule_test_store();
        let created = dispatch(&store, "POST", "/api/tasks", br#"{"name":"Paged","targets":"192.0.2.1","ports":"80","nuclei":false,"assessments":false}"#).unwrap();
        let id = created["id"].as_str().unwrap().to_owned();
        {
            let mut db = store.lock().unwrap();
            let task = db
                .workspace
                .tasks
                .iter_mut()
                .find(|task| task.id == id)
                .unwrap();
            for host in ["192.0.2.1", "192.0.2.2", "192.0.2.3"] {
                task.assets.push(fixture_asset(host));
            }
            task.findings.push(fixture_finding("f-1", "open"));
            task.findings.push(fixture_finding("f-2", "open"));
        }
        let full = dispatch(&store, "GET", &format!("/api/tasks/{id}/workspace"), b"").unwrap();
        assert_eq!(full["task"]["assets"].as_array().unwrap().len(), 3);
        assert_eq!(full["task"]["findings"].as_array().unwrap().len(), 2);
        assert!(full["task"].get("pagination").is_none());

        let page = dispatch(
            &store,
            "GET",
            &format!("/api/tasks/{id}/workspace?offset=1&limit=1"),
            b"",
        )
        .unwrap();
        assert_eq!(page["task"]["assets"].as_array().unwrap().len(), 1);
        assert_eq!(page["task"]["assets"][0]["host"], "192.0.2.2");
        assert_eq!(page["task"]["pagination"]["assets"]["total"], 3);
        assert_eq!(page["task"]["findings"].as_array().unwrap().len(), 1);
        assert_eq!(page["task"]["pagination"]["findings"]["total"], 2);

        assert!(
            dispatch(
                &store,
                "GET",
                &format!("/api/tasks/{id}/workspace?limit=unbounded"),
                b""
            )
            .is_err()
        );
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn task_workspace_page_bounds_derived_web_fields() {
        let (directory, store) = rule_test_store();
        let created = dispatch(&store, "POST", "/api/tasks", br#"{"name":"Bounded","targets":"10.1.0.1","ports":"80","nuclei":false,"assessments":false}"#).unwrap();
        let id = created["id"].as_str().unwrap().to_owned();
        const SERVICES: usize = 200;
        {
            let mut db = store.lock().unwrap();
            let task = db
                .workspace
                .tasks
                .iter_mut()
                .find(|task| task.id == id)
                .unwrap();
            for index in 0..SERVICES {
                let host = format!("10.1.{}.{}", index / 250, index % 250 + 1);
                let mut asset = fixture_asset(&host);
                asset.services[0]
                    .fingerprint
                    .web_scans
                    .push(fixture_web_report(&host));
                task.assets.push(asset);
                let mut finding = fixture_finding(&format!("f-{index}"), "open");
                finding.host = host;
                finding.finding_type = "web_policy_indicator".into();
                task.findings.push(finding);
            }
        }
        let base = format!("/api/tasks/{id}/workspace");
        let full = dispatch(&store, "GET", &base, b"").unwrap();
        let page = dispatch(&store, "GET", &format!("{base}?offset=0&limit=5"), b"").unwrap();

        assert_eq!(full["task"]["assets"].as_array().unwrap().len(), SERVICES);
        assert_eq!(full["task"]["findings"].as_array().unwrap().len(), SERVICES);
        assert_eq!(
            full["task"]["web_execution"].as_array().unwrap().len(),
            SERVICES
        );
        assert_eq!(
            full["task"]["web_finding_contexts"]
                .as_array()
                .unwrap()
                .len(),
            SERVICES
        );

        let paged_assets = page["task"]["assets"].as_array().unwrap();
        assert_eq!(paged_assets.len(), 5);
        let paged_findings = page["task"]["findings"].as_array().unwrap();
        assert_eq!(paged_findings.len(), 5);
        // One web scan per service and one classified finding per finding entry.
        assert_eq!(
            page["task"]["web_execution"].as_array().unwrap().len(),
            paged_assets.len()
        );
        assert_eq!(
            page["task"]["web_finding_contexts"]
                .as_array()
                .unwrap()
                .len(),
            paged_findings.len()
        );
        let paged_ids: Vec<_> = paged_findings
            .iter()
            .map(|finding| finding["id"].as_str().unwrap())
            .collect();
        for context in page["task"]["web_finding_contexts"].as_array().unwrap() {
            assert!(
                paged_ids.contains(&context["finding_id"].as_str().unwrap()),
                "context referenced a finding outside the page"
            );
        }
        assert_eq!(page["task"]["pagination"]["assets"]["total"], SERVICES);
        assert_eq!(page["task"]["pagination"]["findings"]["total"], SERVICES);

        let full_bytes = serde_json::to_vec(&full).unwrap().len();
        let page_bytes = serde_json::to_vec(&page).unwrap().len();
        assert!(
            page_bytes * 2 < full_bytes,
            "paged payload {page_bytes} bytes is not substantially smaller than full {full_bytes} bytes"
        );
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    fn fixture_web_report(host: &str) -> crate::web_scanner::Report {
        serde_json::from_value(json!({
            "version": 1,
            "assessed_at": 0,
            "origin": format!("http://{host}"),
            "root": "/",
            "status": "completed",
            "requests": 1,
            "bytes": 0,
            "blocked": 0,
            "pages": [],
            "surfaces": [],
            "limitations": [],
        }))
        .unwrap()
    }

    fn fixture_finding(id: &str, status: &str) -> Finding {
        Finding {
            id: id.into(),
            host: "192.0.2.1".into(),
            port: 80,
            title: "Fixture".into(),
            severity: "low".into(),
            evidence: "original evidence body".into(),
            recommendation: "Review".into(),
            rule_id: id.into(),
            status: status.into(),
            history: vec![],
            finding_type: "exposure_observation".into(),
            confidence: "observed".into(),
            vulnerability_id: None,
            cvss_score: None,
            known_exploited: false,
            epss_score: None,
            epss_percentile: None,
            description: None,
            http_exchange: None,
            references: Vec::new(),
        }
    }

    fn fixture_service(port: u16) -> crate::model::Service {
        serde_json::from_value(json!({
            "port": port, "protocol": "TCP", "name": "HTTP",
            "evidence": "observed", "basis": "fixture"
        }))
        .unwrap()
    }

    #[test]
    fn finding_recheck_rejects_unknown_finding_and_missing_observation() {
        let (directory, store) = rule_test_store();
        let response = dispatch(
            &store,
            "POST",
            "/api/tasks",
            br#"{"name":"Recheck fixture","targets":"192.0.2.1","ports":"80"}"#,
        )
        .unwrap();
        let task_id = response["id"].as_str().unwrap().to_owned();
        {
            let mut db = store.lock().unwrap();
            db.workspace.tasks[0].status = "completed".into();
            db.workspace.tasks[0]
                .findings
                .push(fixture_finding("f-missing-bind", "open"));
        }
        let body = json!({"task_id":task_id,"id":"no-such-finding"});
        let missing_finding = dispatch(
            &store,
            "POST",
            "/api/finding/recheck",
            &serde_json::to_vec(&body).unwrap(),
        );
        assert_eq!(missing_finding.unwrap_err(), "Finding not found");
        let body = json!({"task_id":task_id,"id":"f-missing-bind"});
        let missing_observation = dispatch(
            &store,
            "POST",
            "/api/finding/recheck",
            &serde_json::to_vec(&body).unwrap(),
        );
        assert_eq!(
            missing_observation.unwrap_err(),
            "Finding location has no observed service binding in this task"
        );
        let body = json!({"task_id":"no-such-task","id":"f-missing-bind"});
        assert_eq!(
            dispatch(
                &store,
                "POST",
                "/api/finding/recheck",
                &serde_json::to_vec(&body).unwrap()
            )
            .unwrap_err(),
            "Task not found"
        );
        {
            let mut db = store.lock().unwrap();
            db.workspace.tasks[0].assets.push(crate::model::Asset {
                host: "192.0.2.1".into(),
                services: vec![fixture_service(80)],
                notes: String::new(),
                tags: String::new(),
                discovery: Default::default(),
            });
            db.workspace.tasks[0]
                .findings
                .push(fixture_finding("f-unsupported", "open"));
        }
        let body = json!({"task_id":task_id,"id":"f-unsupported"});
        assert_eq!(
            dispatch(
                &store,
                "POST",
                "/api/finding/recheck",
                &serde_json::to_vec(&body).unwrap()
            )
            .unwrap_err(),
            "This evidence class has no independently executable single-rule check; inspect the recorded evidence or run an authorized assessment"
        );
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn finding_recheck_appends_history_and_keeps_triage_monotonic() {
        let (directory, store) = rule_test_store();
        let response = dispatch(
            &store,
            "POST",
            "/api/tasks",
            br#"{"name":"Recheck history","targets":"192.0.2.1","ports":"80"}"#,
        )
        .unwrap();
        let task_id = response["id"].as_str().unwrap().to_owned();
        {
            let mut db = store.lock().unwrap();
            db.workspace.tasks[0].status = "completed".into();
            db.workspace.tasks[0]
                .findings
                .push(fixture_finding("f-recheck", "reviewed"));
        }
        for status in ["open", "reviewed", "accepted", "resolved", "not_applicable"] {
            let mut db = store.lock().unwrap();
            db.workspace.tasks[0].findings[0].status = status.into();
            record_finding_recheck(
                &mut db,
                &task_id,
                "f-recheck",
                &RecheckOutcome::Confirmed,
                "aa",
            )
            .unwrap();
            record_finding_recheck(
                &mut db,
                &task_id,
                "f-recheck",
                &RecheckOutcome::NotReproduced,
                "bb",
            )
            .unwrap();
            let finding = &db.workspace.tasks[0].findings[0];
            assert_eq!(finding.status, status);
            assert_eq!(finding.evidence, "original evidence body");
            assert!(finding.history.len() >= 2);
            let last = finding.history.last().unwrap();
            assert_eq!(last.action, FINDING_RECHECK_ACTION);
            assert_eq!(last.status, status);
            assert!(last.evidence.starts_with("recheck=not_reproduced"));
            assert!(
                finding
                    .latest_recheck_summary()
                    .unwrap()
                    .starts_with("recheck=not_reproduced")
            );
            // Idempotent-safe: a repeated attempt appends rather than replaces.
            let before = finding.history.len();
            record_finding_recheck(
                &mut db,
                &task_id,
                "f-recheck",
                &RecheckOutcome::Confirmed,
                "aa",
            )
            .unwrap();
            assert_eq!(db.workspace.tasks[0].findings[0].history.len(), before + 1);
            db.workspace.tasks[0].findings[0].history.clear();
            drop(db);
        }
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn finding_recheck_summary_is_hashes_and_counters_only() {
        let confirmed = RecheckOutcome::Confirmed.summary("deadbeef");
        assert_eq!(
            confirmed,
            "recheck=confirmed rule_matches=1 evidence_sha256=deadbeef requests=1"
        );
        let not_reproduced = RecheckOutcome::NotReproduced.summary("cafe");
        assert_eq!(
            not_reproduced,
            "recheck=not_reproduced rule_matches=0 evidence_sha256=cafe requests=1"
        );
        let inconclusive = RecheckOutcome::Inconclusive {
            error_class: "unreachable",
        }
        .summary("feed");
        assert_eq!(
            inconclusive,
            "recheck=inconclusive error_class=unreachable evidence_sha256=feed requests=1"
        );
        for summary in [confirmed, not_reproduced, inconclusive] {
            assert!(!summary.contains("password"));
            assert!(!summary.contains('\n'));
            assert!(summary.len() < 200);
        }
        assert_eq!(
            recheck_error_class("Service did not accept a connection"),
            "unreachable"
        );
        assert_eq!(
            recheck_error_class(
                "This evidence class has no independently executable single-rule check"
            ),
            "unsupported"
        );
        assert_eq!(
            recheck_error_class(
                "Some endpoint evidence could not be collected; verification is inconclusive"
            ),
            "inconclusive"
        );
    }

    #[test]
    fn remediation_comparison_api_is_read_only_and_classifies_histories() {
        let (directory, store) = rule_test_store();
        let mut ids = Vec::new();
        for name in ["Baseline", "Current"] {
            let response = dispatch(
                &store,
                "POST",
                "/api/tasks",
                &serde_json::to_vec(&json!({
                    "name": name, "targets": "192.0.2.1", "ports": "80"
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
            let baseline = db
                .workspace
                .tasks
                .iter_mut()
                .find(|t| t.id == ids[0])
                .unwrap();
            baseline.findings = vec![
                fixture_finding("f-keep", "open"),
                fixture_finding("f-fix", "open"),
                fixture_finding("f-gone", "open"),
            ];
            let current = db
                .workspace
                .tasks
                .iter_mut()
                .find(|t| t.id == ids[1])
                .unwrap();
            current.findings = vec![
                fixture_finding("f-keep", "open"),
                fixture_finding("f-fix", "resolved"),
                fixture_finding("f-fresh", "open"),
            ];
        }
        let path = format!(
            "/api/tasks/remediation?baseline={}&current={}",
            ids[0], ids[1]
        );
        let before = dispatch(&store, "GET", "/api/state", b"").unwrap();
        let result = dispatch(&store, "GET", &path, b"").unwrap();
        assert_eq!(dispatch(&store, "GET", "/api/state", b"").unwrap(), before);
        let changes = result["changes"].as_array().unwrap();
        assert_eq!(changes.len(), 4);
        let by_rule = |id: &str| {
            changes.iter().find(|row| row["rule_id"] == id).unwrap()["change"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        assert_eq!(by_rule("f-keep"), "persistent");
        assert_eq!(by_rule("f-fix"), "remediated");
        assert_eq!(by_rule("f-gone"), "remediated");
        assert_eq!(by_rule("f-fresh"), "new");
        let histories = result["histories"].as_array().unwrap();
        assert_eq!(histories.len(), 3);
        assert!(histories.iter().any(|row| row["change"] == "new"));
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
                description: None,
                http_exchange: None,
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
                description: None,
                http_exchange: None,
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
        let persisted: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(directory.join("workspace.json")).unwrap())
                .unwrap();
        assert_eq!(persisted["settings"]["scan_mode"], "socket");
        assert_eq!(persisted["settings"]["socket_concurrency"], 512);
        assert_eq!(persisted["settings"]["scan_rate"], 5000);
        assert_eq!(persisted["settings"]["scan_rate_preset"], "high");
        assert_eq!(persisted["settings"]["random_scan_ip"], true);
        assert_eq!(persisted["settings"]["deep_analysis"], true);
        dispatch(
            &store,
            "POST",
            "/api/settings",
            br#"{"workers":16,"timeout_ms":600,"theme":"dark","language":"tr","scan_mode":"socket","scan_rate_preset":"high","scan_rate":5000,"socket_concurrency":512,"random_scan_ip":false,"deep_analysis":false}"#,
        )
        .unwrap();
        let persisted: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(directory.join("workspace.json")).unwrap())
                .unwrap();
        assert_eq!(persisted["settings"]["random_scan_ip"], false);
        assert_eq!(persisted["settings"]["deep_analysis"], false);
        assert_eq!(persisted["settings"]["language"], "tr");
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

    fn sarif_finding(id: &str, rule_id: &str) -> Finding {
        Finding {
            id: id.into(),
            host: "192.0.2.1".into(),
            port: 443,
            title: format!("SARIF {id}"),
            severity: "high".into(),
            evidence: format!("evidence {id}"),
            recommendation: "Apply the vendor update".into(),
            rule_id: rule_id.into(),
            status: "open".into(),
            history: vec![],
            finding_type: "exposure_observation".into(),
            confidence: "observed".into(),
            vulnerability_id: Some("CVE-2024-0001".into()),
            cvss_score: None,
            known_exploited: false,
            epss_score: None,
            epss_percentile: None,
            description: None,
            http_exchange: None,
            references: Vec::new(),
        }
    }

    #[test]
    fn sarif_export_routes_are_read_only_and_task_scoped() {
        let (directory, store) = rule_test_store();
        let first = dispatch(
            &store,
            "POST",
            "/api/tasks",
            br#"{"name":"SARIF first","targets":"192.0.2.1","ports":"443"}"#,
        )
        .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let second = dispatch(
            &store,
            "POST",
            "/api/tasks",
            br#"{"name":"SARIF second","targets":"192.0.2.2","ports":"443"}"#,
        )
        .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_ne!(first, second);
        {
            let mut db = store.lock().unwrap();
            for task in &mut db.workspace.tasks {
                let id = if task.id == first { "f1" } else { "f2" };
                task.findings.push(sarif_finding(id, "cumo-sarif-rule"));
            }
        }
        let before = serde_json::to_value(&store.lock().unwrap().workspace.tasks).unwrap();
        let all = dispatch(&store, "GET", "/api/export/sarif", b"").unwrap();
        assert_eq!(all["version"], "2.1.0");
        assert_eq!(all["runs"].as_array().unwrap().len(), 1);
        assert_eq!(all["runs"][0]["results"].as_array().unwrap().len(), 2);
        assert_eq!(
            all["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let scoped = dispatch(&store, "GET", &format!("/api/export/sarif/{first}"), b"").unwrap();
        assert_eq!(scoped["runs"][0]["results"].as_array().unwrap().len(), 1);
        assert_eq!(
            scoped["runs"][0]["results"][0]["properties"]["host"],
            "192.0.2.1"
        );
        assert_eq!(
            dispatch(&store, "GET", "/api/export/sarif/missing", b"").unwrap_err(),
            "Task not found"
        );
        assert!(dispatch(&store, "GET", "/api/export/sarif/", b"").is_err());
        assert!(dispatch(&store, "GET", "/api/export/sarif/a/b", b"").is_err());
        let after = serde_json::to_value(&store.lock().unwrap().workspace.tasks).unwrap();
        assert_eq!(before, after);
        let statuses = after
            .as_array()
            .unwrap()
            .iter()
            .map(|task| task["status"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(statuses, vec!["queued", "queued"]);
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn sarif_export_omits_synthetic_secret_markers() {
        let (directory, store) = rule_test_store();
        let task_id = dispatch(
            &store,
            "POST",
            "/api/tasks",
            br#"{"name":"SARIF secrets","targets":"192.0.2.1","ports":"443"}"#,
        )
        .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        {
            let mut db = store.lock().unwrap();
            let mut finding = sarif_finding("f1", "cumo-sarif-rule");
            finding.evidence = "password=synthetic-password-marker token=synthetic-token-marker http://user:synthetic-proxy-marker@192.0.2.1/login".into();
            db.workspace.tasks[0].findings.push(finding);
        }
        let export = dispatch(&store, "GET", &format!("/api/export/sarif/{task_id}"), b"").unwrap();
        let serialized = export.to_string();
        for marker in [
            "synthetic-password-marker",
            "synthetic-token-marker",
            "synthetic-proxy-marker",
        ] {
            assert!(!serialized.contains(marker), "{marker} leaked");
        }
        assert!(serialized.contains("[redacted]"));
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn web_scan_identity_survives_custom_names_and_workspace_reload() {
        let (directory, store) = rule_test_store();
        let prepared = web_scan::prepare(&serde_json::to_vec(&json!({
            "name": "Custom legal target", "targets": ["https://example.test/"], "profile": "full"
        })).unwrap()).unwrap();
        assert_eq!(prepared["request"]["web_scan"], true);
        dispatch(
            &store,
            "POST",
            "/api/tasks",
            &serde_json::to_vec(&prepared["request"]).unwrap(),
        )
        .unwrap();
        assert!(store.lock().unwrap().workspace.tasks[0].web_scan);
        drop(store);
        let reopened = Store::open(&directory).unwrap();
        assert!(reopened.workspace.tasks[0].web_scan);
        assert_eq!(reopened.workspace.tasks[0].name, "Custom legal target");
        drop(reopened);
        fs::remove_dir_all(directory).unwrap();
    }

    fn web_prepare(value: Value) -> Result<Value, String> {
        web_scan::prepare(&serde_json::to_vec(&value).unwrap())
    }

    const WEB_FAMILY_FLAGS: &[(&str, &str)] = &[
        ("reflection", "reflection_checks"),
        ("markup", "markup_checks"),
        ("sql", "sql_checks"),
        ("sql_diff", "sql_diff_checks"),
        ("sql_timing", "sql_timing_checks"),
        ("traversal", "traversal_checks"),
        ("template", "template_checks"),
        ("nosql", "nosql_checks"),
        ("ssrf", "ssrf_checks"),
        ("xss_execution", "xss_execution_checks"),
        ("command", "command_checks"),
        ("ldap", "ldap_checks"),
        ("xpath", "xpath_checks"),
        ("crlf", "crlf_checks"),
        ("redirect", "redirect_checks"),
    ];

    fn configured_family(value: &Value, flag: &str) -> bool {
        value["request"]["advanced"]["web_scanner"][flag]
            .as_bool()
            .unwrap_or(false)
    }

    fn assert_launcher_ceilings(scanner: &Value) {
        assert_eq!(scanner["enabled"], true);
        assert_eq!(scanner["max_pages"], crate::web_scanner::MAX_PAGES_CEILING);
        assert_eq!(
            scanner["max_requests"],
            crate::web_scanner::MAX_REQUESTS_CEILING
        );
        assert_eq!(scanner["max_depth"], crate::web_scanner::MAX_DEPTH_CEILING);
        assert_eq!(scanner["max_bytes"], crate::web_scanner::MAX_BYTES_CEILING);
        assert_eq!(
            scanner["max_seconds"],
            crate::web_scanner::MAX_SECONDS_CEILING
        );
    }

    #[test]
    fn web_scan_normalises_ip_domain_url_and_path_targets() {
        let ip = web_prepare(json!({"target": "192.0.2.10"})).unwrap();
        assert_eq!(ip["effective"]["scheme"], "http");
        assert_eq!(ip["effective"]["targets"], json!(["192.0.2.10"]));
        assert_eq!(ip["effective"]["ports"], "80");
        assert_eq!(ip["effective"]["profile"], "full");
        assert_eq!(ip["request"]["targets"], "192.0.2.10");
        assert_eq!(ip["request"]["ports"], "80");
        assert_eq!(ip["request"]["name"], "Web scan · 192.0.2.10");
        assert_eq!(ip["request"]["assessments"], true);
        assert_eq!(ip["request"]["nuclei"], false);
        assert_launcher_ceilings(&ip["request"]["advanced"]["web_scanner"]);
        assert_eq!(
            ip["request"]["advanced"]["web_scanner"]["sessions"],
            json!([])
        );
        assert!(
            ip["effective"]["families"]
                .as_array()
                .unwrap()
                .iter()
                .any(|family| family == "reflection")
        );
        assert_eq!(ip["effective"]["crawl"]["paths"], true);

        let domain = web_prepare(json!({"target": "EXAMPLE.COM"})).unwrap();
        assert_eq!(domain["effective"]["targets"], json!(["example.com"]));
        assert_eq!(domain["request"]["targets"], "example.com");

        let url = web_prepare(json!({"target": "https://example.com/app"})).unwrap();
        assert_eq!(url["effective"]["scheme"], "https");
        assert_eq!(
            url["effective"]["targets"],
            json!(["https://example.com:443/app"])
        );
        assert_eq!(url["request"]["targets"], "https://example.com:443/app");
        assert_eq!(url["request"]["ports"], "443");

        let relative_path = web_prepare(json!({"target": "example.com/app"})).unwrap();
        assert_eq!(relative_path["effective"]["scheme"], "http");
        assert_eq!(
            relative_path["request"]["targets"],
            "http://example.com:80/app"
        );

        let ipv6 = web_prepare(json!({"target": "2001:db8::1"})).unwrap();
        assert_eq!(ipv6["effective"]["targets"], json!(["2001:db8::1"]));
        assert_eq!(ipv6["request"]["targets"], "2001:db8::1");

        let ipv6_url = web_prepare(json!({"target": "http://[2001:db8::1]/x"})).unwrap();
        assert_eq!(ipv6_url["request"]["targets"], "http://[2001:db8::1]:80/x");
    }

    #[test]
    fn web_scan_accepts_target_lists_and_unions_their_ports() {
        let mixed = web_prepare(json!({
            "targets": ["example.com", "https://app.test/x", "192.0.2.1"]
        }))
        .unwrap();
        assert_eq!(
            mixed["effective"]["targets"],
            json!(["example.com", "https://app.test:443/x", "192.0.2.1"])
        );
        assert_eq!(mixed["effective"]["ports"], "80,443");
        assert_eq!(mixed["effective"]["scheme"], "mixed");
        assert_eq!(
            mixed["request"]["targets"],
            "example.com\nhttps://app.test:443/x\n192.0.2.1"
        );
        assert_eq!(mixed["request"]["ports"], "80,443");

        let explicit_ports = web_prepare(json!({
            "targets": ["http://a.test:8080/", "https://b.test:8443/"]
        }))
        .unwrap();
        assert_eq!(explicit_ports["effective"]["ports"], "8080,8443");
        assert_eq!(explicit_ports["effective"]["scheme"], "mixed");

        let uniform =
            web_prepare(json!({"targets": ["https://a.test", "https://b.test"]})).unwrap();
        assert_eq!(uniform["effective"]["ports"], "443");
        assert_eq!(uniform["effective"]["scheme"], "https");

        // `target` and `targets` are alternatives, never combined.
        let both =
            web_prepare(json!({"target": "example.com", "targets": ["a.test"]})).unwrap_err();
        assert!(both.contains("either target or targets"));

        // Duplicates are rejected after normalisation (case folding included).
        let duplicate =
            web_prepare(json!({"targets": ["example.com", "EXAMPLE.COM"]})).unwrap_err();
        assert!(duplicate.contains("Duplicate target"));

        // A bare host and an equivalent explicit URL are the same scan identity.
        let semantic_duplicate =
            web_prepare(json!({"targets": ["example.com", "http://example.com"]})).unwrap_err();
        assert!(semantic_duplicate.contains("Duplicate target"));
    }

    #[test]
    fn web_scan_applies_scheme_and_port_precedence_per_target() {
        let https = web_prepare(json!({"target": "example.com", "scheme": "https"})).unwrap();
        assert_eq!(https["effective"]["scheme"], "https");
        assert_eq!(https["effective"]["ports"], "443");
        // An explicit scheme must be the only protocol the task probes.
        assert_eq!(https["request"]["targets"], "https://example.com:443/");

        let explicit_http =
            web_prepare(json!({"target": "example.com", "scheme": "http", "port": 8443})).unwrap();
        assert_eq!(
            explicit_http["request"]["targets"],
            "http://example.com:8443/"
        );

        let auto_443 =
            web_prepare(json!({"target": "example.com", "scheme": "auto", "port": 443})).unwrap();
        assert_eq!(auto_443["effective"]["scheme"], "https");
        assert_eq!(auto_443["request"]["targets"], "https://example.com:443/");

        let explicit_port_wins =
            web_prepare(json!({"target": "https://example.com/app", "port": 8443})).unwrap();
        assert_eq!(explicit_port_wins["effective"]["ports"], "8443");
        assert_eq!(
            explicit_port_wins["request"]["targets"],
            "https://example.com:8443/app"
        );

        let matching_url_port =
            web_prepare(json!({"target": "https://example.com:8443/app", "port": 8443})).unwrap();
        assert_eq!(matching_url_port["effective"]["ports"], "8443");

        let url_port_only = web_prepare(json!({"target": "http://example.com:8080/"})).unwrap();
        assert_eq!(url_port_only["effective"]["scheme"], "http");
        assert_eq!(url_port_only["effective"]["ports"], "8080");

        let conflict = web_prepare(
            json!({"target": "https://example.com:8443/app", "scheme": "auto", "port": 9443}),
        )
        .unwrap_err();
        assert!(conflict.contains("conflicts with the target URL port"));
        assert!(conflict.contains("https://example.com:8443/app"));

        let multi_conflict = web_prepare(json!({
            "targets": ["example.com", "https://app.test:8443/x"],
            "port": 9443
        }))
        .unwrap_err();
        assert!(multi_conflict.contains("conflicts with the target URL port"));
        assert!(multi_conflict.contains("https://app.test:8443/x"));

        let scheme_conflict =
            web_prepare(json!({"target": "https://example.com", "scheme": "http"})).unwrap_err();
        assert!(scheme_conflict.contains("conflicts with the target URL scheme"));

        assert!(web_prepare(json!({"target": "example.com", "port": 0})).is_err());
        assert!(web_prepare(json!({"target": "example.com", "port": 65536})).is_err());
        assert!(web_prepare(json!({"target": "example.com", "scheme": "ftp"})).is_err());
    }

    #[test]
    fn web_scan_rejects_ambiguous_or_hostile_targets() {
        let cases = [
            json!({}),
            json!({"targets": []}),
            json!({"target": ""}),
            json!({"targets": [""]}),
            json!({"target": "https://user:pass@example.com/"}),
            json!({"target": "https://example.com/#fragment"}),
            json!({"target": "ftp://example.com/"}),
            json!({"target": "*.example.com"}),
            json!({"target": "example.com\n"}),
            json!({"target": "example.com:8080"}),
            json!({"target": "example.com?x=1"}),
            json!({"target": "example.com/../etc"}),
            json!({"target": "192.0.2.10/app"}),
            json!({"target": "192.0.2.1-192.0.2.250"}),
            json!({"target": "192.0.2.1-3"}),
            json!({"target": "http://192.0.2.1-192.0.2.250/"}),
            json!({"target": "https://example.com/a%20b"}),
            json!({"target": "https://example.com/a//b"}),
            json!({"target": "a".repeat(2049)}),
            json!({"targets": ["a".repeat(2049)]}),
        ];
        for case in cases {
            let error = web_prepare(case.clone()).unwrap_err();
            assert!(!error.is_empty(), "{case}");
        }
        let oversized = format!(
            "{{\"target\":\"example.com\",\"pad\":\"{}\"}}",
            "a".repeat(9000)
        );
        assert!(
            dispatch(
                &std::sync::Arc::new(std::sync::Mutex::new(
                    Store::open(
                        &std::env::temp_dir().join(format!("cumo-web-scan-body-{}", identifier()))
                    )
                    .unwrap(),
                )),
                "POST",
                "/api/web-scan/prepare",
                oversized.as_bytes(),
            )
            .is_err()
        );
        const MAX_REQUEST_BYTES: usize = 3 * 1024 * 1024;
        assert!(
            web_scan::prepare(&vec![b' '; MAX_REQUEST_BYTES + 1])
                .unwrap_err()
                .contains("exceeds")
        );
    }

    #[test]
    fn web_scan_names_are_bounded_and_trimmed() {
        let default =
            web_prepare(json!({"targets": ["https://app.test/x", "example.com"]})).unwrap();
        assert_eq!(default["request"]["name"], "Web scan · app.test");

        let custom =
            web_prepare(json!({"target": "example.com", "name": "  Quarter close  "})).unwrap();
        assert_eq!(custom["request"]["name"], "Quarter close");
        assert_eq!(custom["effective"]["profile"], "full");

        let empty = web_prepare(json!({"target": "example.com", "name": "   "})).unwrap_err();
        assert!(empty.contains("1 to 120 characters"));
        let oversized =
            web_prepare(json!({"target": "example.com", "name": "a".repeat(121)})).unwrap_err();
        assert!(oversized.contains("1 to 120 characters"));
        let control =
            web_prepare(json!({"target": "example.com", "name": "a\u{0007}b"})).unwrap_err();
        assert!(control.contains("control characters"));
    }

    #[test]
    fn web_scan_profiles_map_to_exactly_their_families() {
        let profiles: &[(&str, &[&str])] = &[
            (
                "full",
                &[
                    "reflection",
                    "markup",
                    "sql",
                    "sql_diff",
                    "traversal",
                    "template",
                    "nosql",
                    "ssrf",
                    "xss_execution",
                    "command",
                    "ldap",
                    "xpath",
                    "crlf",
                    "redirect",
                ],
            ),
            ("discovery", &[]),
            ("headers", &[]),
            ("xss", &["reflection", "markup"]),
            ("sqli", &["sql", "sql_diff"]),
            ("sql_diff", &["sql_diff"]),
            ("sql_timing", &["sql_timing"]),
            ("traversal", &["traversal"]),
            ("template", &["template"]),
            ("nosql", &["nosql"]),
            ("ssrf", &["ssrf"]),
            ("xss_execution", &["xss_execution"]),
            ("command", &["command"]),
            ("ldap", &["ldap"]),
            ("xpath", &["xpath"]),
            ("crlf", &["crlf"]),
            ("redirect", &["redirect"]),
        ];
        for (profile, families) in profiles {
            let value = web_prepare(json!({"target": "example.com", "profile": profile}))
                .unwrap_or_else(|error| panic!("{profile}: {error}"));
            let scanner = &value["request"]["advanced"]["web_scanner"];
            assert_launcher_ceilings(scanner);
            for (family, flag) in WEB_FAMILY_FLAGS {
                assert_eq!(
                    configured_family(&value, flag),
                    families.contains(family),
                    "{profile} must set {flag}={}",
                    families.contains(family)
                );
                let cap = if *family == "reflection" { 8 } else { 4 };
                let max_key = format!("max_{flag}");
                if families.contains(family) {
                    assert_eq!(
                        scanner[&max_key], cap,
                        "{profile} must raise {max_key} to the engine maximum"
                    );
                }
            }
            // Fixture-only and slow families stay opt-in.
            assert!(!configured_family(&value, "stored_xss_checks"));
            assert!(!configured_family(&value, "xxe_checks"));
            let effective_families: Vec<&str> = value["effective"]["families"]
                .as_array()
                .unwrap()
                .iter()
                .map(|family| family.as_str().unwrap())
                .collect();
            if *profile == "headers" {
                assert_eq!(effective_families, ["passive_policy"]);
            } else {
                assert_eq!(effective_families, *families);
            }
        }
        // `full` never turns on the slow time-based family.
        let full = web_prepare(json!({"target": "example.com", "profile": "full"})).unwrap();
        assert!(!configured_family(&full, "sql_timing_checks"));
    }

    #[test]
    fn web_scan_review_profiles_select_implemented_families_and_bounded_quick_limits() {
        for (profile, families) in [
            ("passive", vec![]),
            (
                "api",
                vec!["sql", "sql_diff", "nosql", "ssrf", "command", "crlf"],
            ),
            ("quick", vec!["reflection", "sql", "crlf"]),
            (
                "owasp",
                vec![
                    "reflection",
                    "markup",
                    "sql",
                    "sql_diff",
                    "traversal",
                    "template",
                    "nosql",
                    "ssrf",
                    "xss_execution",
                    "command",
                    "crlf",
                    "redirect",
                ],
            ),
        ] {
            let prepared =
                web_prepare(json!({"target":"http://example.test/app/", "profile":profile}))
                    .unwrap();
            let config = &prepared["request"]["advanced"]["web_scanner"];
            for (family, flag) in WEB_FAMILY_FLAGS {
                assert_eq!(
                    configured_family(&prepared, flag),
                    families.contains(family),
                    "{profile}: {family}"
                );
            }
            assert_eq!(config["api_get_discovery"], profile == "api");
            assert!(!configured_family(&prepared, "authorization_checks"));
            assert!(!configured_family(&prepared, "stored_xss_checks"));
            assert!(!configured_family(&prepared, "xxe_checks"));
            if profile == "quick" {
                assert_eq!(config["full_site"], Value::Null); // false is omitted by serialization
                assert_eq!(config["max_pages"], 32);
                assert_eq!(config["max_requests"], 256);
                assert_eq!(config["max_seconds"], 120);
                assert_eq!(config["max_bytes"], 16 * 1024 * 1024);
                assert_eq!(config["max_depth"], 4);
                assert_eq!(prepared["effective"]["mode"], "bounded");
                assert_eq!(prepared["effective"]["limits"]["requests"], 256);
                assert!(prepared["warnings"].as_array().unwrap().iter().any(|v| {
                    v.as_str()
                        .unwrap_or("")
                        .contains("omitted work remains unassessed")
                }));
                let task: crate::model::NewTask =
                    serde_json::from_value(prepared["request"].clone()).unwrap();
                crate::model::task_endpoints(&task).unwrap();
                task.advanced.web_scanner.validate().unwrap();
            } else {
                assert_eq!(prepared["effective"]["mode"], "whole_site");
                assert_eq!(prepared["effective"]["limits"], Value::Null);
                assert_launcher_ceilings(config);
            }
        }
    }

    #[test]
    fn web_scan_profile_catalog_is_read_only_and_matches_preparation() {
        let (directory, store) = rule_test_store();
        let before = store.lock().unwrap().workspace.tasks.len();
        let catalog = dispatch(&store, "GET", "/api/web-scan/profiles", b"").unwrap();
        assert_eq!(catalog["version"], 1);
        assert_eq!(catalog["default"], "full");
        let profiles = catalog["profiles"].as_array().unwrap();
        let mut ids = std::collections::BTreeSet::new();
        for profile in profiles {
            let id = profile["id"].as_str().unwrap();
            assert!(ids.insert(id));
            assert!(!profile["label"].as_str().unwrap().is_empty());
            assert!(!profile["limitations"].as_array().unwrap().is_empty());
            let prepared = web_prepare(json!({"target":"example.test", "profile":id})).unwrap();
            assert_eq!(prepared["effective"]["families"], profile["families"]);
            assert_eq!(prepared["effective"]["mode"], profile["mode"]);
        }
        for unsupported in ["weak_passwords", "llm", "malware", "pci_compliance"] {
            assert!(!ids.contains(unsupported));
            assert!(web_prepare(json!({"target":"example.test","profile":unsupported})).is_err());
        }
        assert_eq!(store.lock().unwrap().workspace.tasks.len(), before);
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn deep_profile_is_bounded_and_selects_every_implemented_family() {
        // A documented endpoint must be assessable without paying for a
        // whole-site crawl, and the bounded mode must still run every family
        // the engine implements.
        let prepared = web_prepare(
            json!({"target":"http://example.test/app/search.php?id=1", "profile":"deep"}),
        )
        .unwrap();
        assert_eq!(prepared["effective"]["mode"], "bounded");
        let families = prepared["effective"]["families"].as_array().unwrap();
        assert!(families.iter().any(|family| family == "sensitive"));
        assert_eq!(
            prepared["request"]["advanced"]["web_scanner"]["sensitive_checks"], true,
            "the deep profile must run bounded sensitive discovery"
        );
        let limits = &prepared["effective"]["limits"];
        assert_eq!(limits["pages"], 256);
        assert_eq!(limits["requests"], 8192);
        assert_eq!(limits["depth"], 8);
        assert_eq!(limits["bytes"], 64 * 1024 * 1024);
        assert_eq!(limits["seconds"], 600);
        let request = &prepared["request"]["advanced"]["web_scanner"];
        let selected: Vec<&str> = prepared["effective"]["families"]
            .as_array()
            .unwrap()
            .iter()
            .map(|family| family.as_str().unwrap())
            .collect();
        for (family, flag) in WEB_FAMILY_FLAGS {
            if selected.contains(family) {
                assert_eq!(request[flag], true, "{flag} must run in the deep profile");
            }
        }
        assert_ne!(
            request["full_site"], true,
            "the deep profile must stay path-scoped"
        );
        // The scope keeps the supplied path instead of widening to the origin root.
        assert_eq!(
            prepared["effective"]["targets"][0],
            "http://example.test:80/app/search.php?id=1"
        );
    }

    #[test]
    fn web_scan_rule_catalog_is_read_only_and_separates_execution_prerequisites() {
        let (directory, store) = rule_test_store();
        let before = store.lock().unwrap().workspace.tasks.len();
        let catalog = dispatch(&store, "GET", "/api/web-scan/rules", b"").unwrap();
        assert_eq!(catalog["version"], 1);
        let rules = catalog["rules"].as_array().unwrap();
        assert_eq!(
            catalog["active_detector_order"].as_array().unwrap().len(),
            17
        );
        let stored = rules
            .iter()
            .find(|rule| rule["id"] == "stored_xss")
            .unwrap();
        assert_eq!(stored["prerequisites"]["declared_fixture"], true);
        let authorization = rules
            .iter()
            .find(|rule| rule["id"] == "authorization")
            .unwrap();
        assert_eq!(authorization["executor"], "session_orchestrator");
        assert_eq!(
            authorization["prerequisites"]["minimum_session_references"],
            2
        );
        assert_eq!(store.lock().unwrap().workspace.tasks.len(), before);
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn web_scan_unknown_profile_lists_the_valid_profiles() {
        let error =
            web_prepare(json!({"target": "example.com", "profile": "everything"})).unwrap_err();
        assert!(error.contains("Unknown web scan profile"));
        for profile in ["full", "discovery", "headers", "sqli", "crlf"] {
            assert!(error.contains(profile), "{profile} missing from {error}");
        }
    }

    #[test]
    fn web_scan_rejects_operator_limits_and_uses_internal_ceilings() {
        for limits in [
            json!({"pages": 8}),
            json!({"requests": 12, "depth": 2}),
            json!({"kib": 256, "seconds": 10}),
        ] {
            let error = web_prepare(json!({"target": "example.com", "limits": limits.clone()}))
                .unwrap_err();
            assert!(error.contains("limits"), "{limits}: {error}");
        }

        let prepared = web_prepare(json!({"target": "example.com"})).unwrap();
        let scanner = &prepared["request"]["advanced"]["web_scanner"];
        assert_launcher_ceilings(scanner);
        // A launcher request carrying the ceilings validates against the real
        // scanner configuration, and one larger than a ceiling is rejected.
        let accepted = crate::web_scanner::Config {
            enabled: true,
            max_pages: crate::web_scanner::MAX_PAGES_CEILING,
            max_requests: crate::web_scanner::MAX_REQUESTS_CEILING,
            max_depth: crate::web_scanner::MAX_DEPTH_CEILING,
            max_bytes: crate::web_scanner::MAX_BYTES_CEILING,
            max_seconds: crate::web_scanner::MAX_SECONDS_CEILING,
            ..Default::default()
        };
        accepted.validate().unwrap();
        for oversized in [
            crate::web_scanner::Config {
                max_pages: crate::web_scanner::MAX_PAGES_CEILING + 1,
                ..accepted.clone()
            },
            crate::web_scanner::Config {
                max_requests: crate::web_scanner::MAX_REQUESTS_CEILING + 1,
                ..accepted.clone()
            },
            crate::web_scanner::Config {
                max_depth: crate::web_scanner::MAX_DEPTH_CEILING + 1,
                ..accepted.clone()
            },
            crate::web_scanner::Config {
                max_bytes: crate::web_scanner::MAX_BYTES_CEILING + 1,
                ..accepted.clone()
            },
            crate::web_scanner::Config {
                max_seconds: crate::web_scanner::MAX_SECONDS_CEILING + 1,
                ..accepted
            },
        ] {
            assert!(oversized.validate().is_err());
        }
    }

    #[test]
    fn web_scan_target_lists_are_bounded() {
        let targets: Vec<String> = (0..1000)
            .map(|index| format!("host{index}.example"))
            .collect();
        let prepared = web_prepare(json!({ "targets": targets })).unwrap();
        assert_eq!(
            prepared["effective"]["targets"].as_array().unwrap().len(),
            1000
        );
        assert_eq!(
            prepared["request"]["targets"]
                .as_str()
                .unwrap()
                .lines()
                .count(),
            1000
        );
        assert_eq!(prepared["request"]["ports"], "80");

        let too_many: Vec<String> = (0..=1000)
            .map(|index| format!("host{index}.example"))
            .collect();
        let error = web_prepare(json!({ "targets": too_many })).unwrap_err();
        assert!(error.contains("at most 1000 targets"));
    }

    #[test]
    fn web_scan_prepare_applies_the_enforced_scope_policy() {
        let (directory, store) = rule_test_store();
        {
            let mut db = store.lock().unwrap();
            db.workspace.assurance.policy.enabled = true;
            db.workspace.assurance.policy.allowed = "192.0.2.0/24".into();
            db.workspace.assurance.policy.denied = String::new();
            db.workspace.assurance.policy.ports = "80,443".into();
        }
        let body = |target: &str, nuclei: bool| {
            serde_json::to_vec(&json!({
                "targets": [target], "nuclei": nuclei, "profile": "discovery"
            }))
            .unwrap()
        };
        // A hostname and a Nuclei request are both rejected by enqueue; the preview
        // must reject them too instead of presenting a start that can never succeed.
        let hostname = dispatch(
            &store,
            "POST",
            "/api/web-scan/prepare",
            &body("https://example.test/", false),
        )
        .unwrap_err();
        assert!(hostname.contains("literal IP"), "{hostname}");
        let nuclei = dispatch(
            &store,
            "POST",
            "/api/web-scan/prepare",
            &body("192.0.2.10", true),
        )
        .unwrap_err();
        assert!(nuclei.contains("Nuclei"), "{nuclei}");
        let outside = dispatch(
            &store,
            "POST",
            "/api/web-scan/prepare",
            &body("https://198.51.100.10/", false),
        )
        .unwrap_err();
        assert!(
            outside.contains("approved scope")
                || outside.contains("permitted scope")
                || outside.contains("denied"),
            "{outside}"
        );
        dispatch(
            &store,
            "POST",
            "/api/web-scan/prepare",
            &body("192.0.2.10", false),
        )
        .unwrap();
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn web_scan_prepare_is_read_only_and_starts_no_scan() {
        let (directory, store) = rule_test_store();
        {
            let mut db = store.lock().unwrap();
            db.workspace.tasks.clear();
            db.workspace.events.clear();
        }
        let before = serde_json::to_value(&store.lock().unwrap().workspace).unwrap();
        let response = dispatch(
            &store,
            "POST",
            "/api/web-scan/prepare",
            &serde_json::to_vec(&json!({"targets":["example.com"],"scheme":"auto","port":443,"nuclei":true,"profile":"full","reviewed_build_sha256":["a".repeat(64)]})).unwrap(),
        )
        .unwrap();
        assert_eq!(response["effective"]["scheme"], "https");
        assert_eq!(response["effective"]["ports"], "443");
        assert_eq!(response["request"]["advanced"]["web_scanner"]["reviewed_build_sha256"][0],"a".repeat(64));
        assert!(response["warnings"].as_array().unwrap().len() >= 5);
        let after = serde_json::to_value(&store.lock().unwrap().workspace).unwrap();
        assert_eq!(before, after);
        let db = store.lock().unwrap();
        assert!(db.workspace.tasks.is_empty());
        assert!(db.workspace.events.is_empty());
        drop(db);
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn web_scan_derived_request_is_accepted_by_task_creation() {
        let (directory, store) = rule_test_store();
        let prepared = dispatch(
            &store,
            "POST",
            "/api/web-scan/prepare",
            br#"{"targets":["https://192.0.2.1/app","example.com"],"name":"Quarter close","nuclei":true,"profile":"xss"}"#,
        )
        .unwrap();
        let created = dispatch(
            &store,
            "POST",
            "/api/tasks",
            &serde_json::to_vec(&prepared["request"]).unwrap(),
        )
        .unwrap();
        let id = created["id"].as_str().unwrap();
        let db = store.lock().unwrap();
        let task = db
            .workspace
            .tasks
            .iter()
            .find(|task| task.id == id)
            .unwrap();
        assert_eq!(task.name, "Quarter close");
        assert_eq!(task.targets, "https://192.0.2.1:443/app\nexample.com");
        assert_eq!(task.ports, "80,443");
        assert!(task.assessments);
        assert!(task.nuclei.is_some());
        assert!(task.advanced.web_scanner.enabled);
        assert_eq!(
            task.advanced.web_scanner.max_pages,
            crate::web_scanner::MAX_PAGES_CEILING
        );
        assert_eq!(
            task.advanced.web_scanner.max_requests,
            crate::web_scanner::MAX_REQUESTS_CEILING
        );
        assert_eq!(
            task.advanced.web_scanner.max_depth,
            crate::web_scanner::MAX_DEPTH_CEILING
        );
        assert_eq!(
            task.advanced.web_scanner.max_bytes,
            crate::web_scanner::MAX_BYTES_CEILING
        );
        assert_eq!(
            task.advanced.web_scanner.max_seconds,
            crate::web_scanner::MAX_SECONDS_CEILING
        );
        assert_eq!(task.advanced.web_scanner.max_reflection_checks, 8);
        assert_eq!(task.advanced.web_scanner.max_markup_checks, 4);
        assert!(task.advanced.web_scanner.reflection_checks);
        assert!(task.advanced.web_scanner.markup_checks);
        assert!(!task.advanced.web_scanner.sql_checks);
        assert!(task.advanced.web_scanner.sessions.is_empty());
        assert!(task.advanced.tcp);
        assert_eq!(task.status, "queued");
        drop(db);
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    fn snapshot_fixture_finding(id: &str) -> Finding {
        Finding {
            id: id.to_owned(),
            host: "203.0.113.10".into(),
            port: 80,
            title: "Snapshot finding".into(),
            severity: "medium".into(),
            evidence: "evidence body".into(),
            recommendation: "Review the exposed service.".into(),
            rule_id: "example".into(),
            status: "open".into(),
            history: Vec::new(),
            finding_type: "exposure_observation".into(),
            confidence: "observed".into(),
            vulnerability_id: None,
            cvss_score: None,
            known_exploited: false,
            epss_score: None,
            epss_percentile: None,
            description: None,
            http_exchange: None,
            references: Vec::new(),
        }
    }

    #[test]
    fn read_only_export_and_report_match_the_workspace_snapshot() {
        let (directory, store) = rule_test_store();
        let created = dispatch(
            &store,
            "POST",
            "/api/tasks",
            br#"{"name":"Snapshot fixture","targets":"127.0.0.1","ports":"80","nuclei":false}"#,
        )
        .unwrap();
        let id = created["id"].as_str().unwrap().to_owned();
        {
            let mut db = store.lock().unwrap();
            db.workspace.settings.report_org_name = "Snapshot Org".into();
            let task = db
                .workspace
                .tasks
                .iter_mut()
                .find(|task| task.id == id)
                .unwrap();
            task.findings
                .push(snapshot_fixture_finding("finding-snapshot"));
            db.save().unwrap();
        }

        let export = dispatch(&store, "GET", "/api/export", b"").unwrap();
        let report = dispatch(&store, "GET", "/api/report/executive", b"").unwrap();

        let db = store.lock().unwrap();
        let workspace_value = serde_json::to_value(&db.workspace).unwrap();
        let expected_document =
            crate::report::render_scope(&db, crate::report::ReportScope::Executive, None, None)
                .unwrap();
        assert_eq!(export["version"], 1);
        assert_eq!(export["tasks"].as_array().unwrap().len(), 1);
        assert_eq!(export["tasks"][0]["id"], id.as_str());
        assert_eq!(export["tasks"][0]["findings"][0]["id"], "finding-snapshot");
        assert_eq!(export["custom_rules"], workspace_value["custom_rules"]);
        assert_eq!(
            export["vulnerability_intel"],
            workspace_value["vulnerability_intel"]
        );
        assert_eq!(export["kev_ids"], workspace_value["kev_ids"]);
        assert_eq!(report["scope"], "executive");
        assert_eq!(report["content_type"], "text/html; charset=utf-8");
        assert_eq!(report["read_only"], true);
        assert_eq!(report["document"], expected_document);
        drop(db);

        // Existing route errors stay unchanged after moving the render outside the lock.
        assert_eq!(
            dispatch(&store, "GET", "/api/report/unknown", b"").unwrap_err(),
            "Unknown report scope"
        );
        assert_eq!(
            dispatch(&store, "GET", "/api/report/developer/missing", b"").unwrap_err(),
            "Task not found"
        );
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
