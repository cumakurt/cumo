// SPDX-License-Identifier: AGPL-3.0-only
//! Self-contained assessment report. Passwords and dictionary rows are never included.
mod owasp_2025;
use crate::{
    model::{Finding, Task, Workspace},
    scanner::SharedStore,
    store::Store,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// Lock-free report input: selected workspace data plus the storage directory.
///
/// Reports are assembled outside the workspace mutex so a render cannot block
/// scan and API traffic.
struct ReportSnapshot {
    workspace: Workspace,
    workspace_dir: PathBuf,
    network_coverage: BTreeMap<String, String>,
    screenshot_names: std::sync::OnceLock<BTreeSet<String>>,
}

impl ReportSnapshot {
    fn from_store(db: &Store, ids: &[String], include_activity: bool) -> Result<Self, String> {
        let tasks = select_tasks(&db.workspace, ids)?;
        let network_coverage = tasks.iter().filter_map(|task| {
            let run = db.workspace.assurance.coverage.get(&task.id)?;
            let silent: usize = run.hosts.values().map(|host| host.silent.len()).sum();
            let errors: usize = run.hosts.values().map(|host| host.errors.len()).sum();
            let limit = if run.truncated { "; record limit reached" } else { "" };
            Some((task.id.clone(), format!("{} hosts with recorded probe data; {silent} TCP outcomes without a positive response; {errors} TCP errors; {} name resolution failures{limit}", run.hosts.len(), run.resolution_errors.len())))
        }).collect();
        Ok(Self {
            network_coverage,
            workspace: Workspace {
                settings: db.workspace.settings.clone(),
                tasks: tasks.into_iter().cloned().collect(),
                events: if include_activity {
                    db.workspace.events.clone()
                } else {
                    Vec::new()
                },
                ..Workspace::default()
            },
            workspace_dir: db.directory().to_path_buf(),
            screenshot_names: Default::default(),
        })
    }

    fn read_screenshot(&self, name: &str) -> Result<Vec<u8>, String> {
        let names = self.screenshot_names.get_or_init(|| {
            self.workspace
                .tasks
                .iter()
                .flat_map(|task| &task.assets)
                .flat_map(|asset| &asset.services)
                .flat_map(|service| service.screenshot_names())
                .map(str::to_owned)
                .collect()
        });
        if !crate::web::safe_filename(name) || !names.contains(name) {
            return Err("Screenshot is not referenced by this workspace".into());
        }
        crate::store::read_screenshot_file(&self.workspace_dir, name)
    }
}

pub fn html_report(store: &SharedStore, path: &str) -> Result<String, String> {
    let ids = task_ids(path)?;
    let template = report_template(path);
    let snapshot = {
        let db = store
            .lock()
            .map_err(|_| "Workspace lock failed".to_string())?;
        ReportSnapshot::from_store(&db, &ids, template == "technical")?
    };
    let tasks = snapshot.workspace.tasks.iter().collect::<Vec<_>>();
    Ok(render_selected_html(
        &snapshot,
        &tasks,
        template,
        !ids.is_empty(),
    ))
}

pub fn pdf_report(store: &SharedStore, path: &str) -> Result<Vec<u8>, String> {
    let html = html_report(store, path)?;
    let bytes = crate::chromium::render_pdf(&html)?;
    if !bytes.starts_with(b"%PDF") {
        return Err("PDF output was not a valid document.".into());
    }
    Ok(bytes)
}

/// Bounded report packs rendered over the existing workspace store.
///
/// Scopes are pure views: they add no data collection, perform no network
/// access and never read a clock, so two renders of the same workspace are
/// byte-identical.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportScope {
    Executive,
    Developer,
    Compliance,
}

impl ReportScope {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "executive" => Some(Self::Executive),
            "developer" => Some(Self::Developer),
            "compliance" => Some(Self::Compliance),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Executive => "executive",
            Self::Developer => "developer",
            Self::Compliance => "compliance",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Executive => "Executive pack",
            Self::Developer => "Developer pack",
            Self::Compliance => "Compliance mapping pack",
        }
    }

    fn description(self) -> &'static str {
        match self {
            Self::Executive => {
                "Risk summary by severity, finding family and task, verified versus unconfirmed evidence, coverage and trend."
            }
            Self::Developer => {
                "Per-finding technical detail with evidence hashes, verification history and remediation."
            }
            Self::Compliance => "Mapping aid only. It is not a certification or audit result.",
        }
    }
}

/// Render a report pack from a workspace snapshot.
///
/// The workspace is cloned under the lock and the pack is rendered after the
/// lock is released so a large report cannot block scan or API traffic.
pub fn render_scope_snapshot(
    store: &SharedStore,
    scope: ReportScope,
    task_id: Option<&str>,
    baseline_id: Option<&str>,
) -> Result<String, String> {
    let workspace = {
        let db = store
            .lock()
            .map_err(|_| "Workspace lock failed".to_string())?;
        Workspace {
            settings: db.workspace.settings.clone(),
            tasks: db
                .workspace
                .tasks
                .iter()
                .filter(|task| {
                    task_id.is_none_or(|id| task.id == id) || baseline_id == Some(task.id.as_str())
                })
                .cloned()
                .collect(),
            ..Workspace::default()
        }
    };
    // Runs inside the lock-free section on purpose: the assertion hook checks
    // that the workspace mutex is already released. See `lock_scope` in api.rs.
    #[cfg(test)]
    test_hooks::after_snapshot();
    render_scope_workspace(&workspace, scope, task_id, baseline_id)
}

/// Test-only instrumentation for lock-scope assertions. Compiled out of the
/// production binary. A timing-based test cannot tell "lock released before the
/// render" from "render never started", so the hook runs a caller-supplied
/// closure from inside the lock-free section and asserts the mutex is free there.
#[cfg(test)]
pub(crate) mod test_hooks {
    use std::sync::Mutex;

    type Probe = Box<dyn FnOnce() + Send>;

    static PROBE: Mutex<Option<Probe>> = Mutex::new(None);

    pub(crate) fn set_after_snapshot(probe: Option<Probe>) {
        *PROBE.lock().unwrap_or_else(|error| error.into_inner()) = probe;
    }

    pub(crate) fn after_snapshot() {
        let probe = PROBE
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take();
        if let Some(probe) = probe {
            probe();
        }
    }
}

/// Pure scope renderer over an already locked store.
///
/// `task_id` restricts the pack to one task; `baseline_id` adds an executive
/// trend against an existing task.
///
/// Test-only: production callers use [`render_scope_snapshot`] so the lock is
/// released before rendering.
#[cfg(test)]
pub fn render_scope(
    db: &Store,
    scope: ReportScope,
    task_id: Option<&str>,
    baseline_id: Option<&str>,
) -> Result<String, String> {
    render_scope_workspace(&db.workspace, scope, task_id, baseline_id)
}

fn render_scope_workspace(
    workspace: &Workspace,
    scope: ReportScope,
    task_id: Option<&str>,
    baseline_id: Option<&str>,
) -> Result<String, String> {
    let tasks: Vec<&Task> = match task_id {
        Some(id) => vec![
            workspace
                .tasks
                .iter()
                .find(|task| task.id == id)
                .ok_or_else(|| "Task not found".to_string())?,
        ],
        None => workspace.tasks.iter().collect(),
    };
    let baseline = match baseline_id {
        Some(id) => Some(
            workspace
                .tasks
                .iter()
                .find(|task| task.id == id)
                .ok_or_else(|| "Baseline task not found".to_string())?,
        ),
        None => None,
    };
    if baseline.is_some() && tasks.len() != 1 {
        return Err("Baseline comparison requires one current task".into());
    }
    let mut document = String::from(STYLE);
    document.push_str(&scope_cover(workspace, scope, &tasks));
    match scope {
        ReportScope::Executive => document.push_str(&executive_pack(&tasks, baseline)),
        ReportScope::Developer => document.push_str(&developer_pack(&tasks)),
        ReportScope::Compliance => document.push_str(&compliance_pack(&tasks)),
    }
    document.push_str("</body></html>");
    Ok(document)
}

fn scope_cover(workspace: &Workspace, scope: ReportScope, tasks: &[&Task]) -> String {
    let settings = &workspace.settings;
    let org = if settings.report_org_name.trim().is_empty() {
        String::new()
    } else {
        format!(
            "<p class=\"cover-org\">{}</p>",
            esc(settings.report_org_name.trim())
        )
    };
    let count = if tasks.len() == 1 {
        format!("1 assessment task · {}", esc(&tasks[0].name))
    } else {
        format!("{} assessment tasks", tasks.len())
    };
    format!(
        "<section class=\"cover\">{org}<p class=\"eyebrow\">Cumo · Report pack</p><h1>{label}</h1><p class=\"lede\">{count}</p><p>{description}</p><p class=\"prepared\">Cumo 0.1.0 · Cuma KURT · AGPL-3.0-only</p></section>",
        label = scope.label(),
        description = scope.description(),
    )
}

const REPORT_PACK_LIMITATIONS: &str = "UDP discovery is opt-in; silence means unknown, not open. ICMP silence does not establish a down host. A conventional port name or version header is not proof of the service. Exposure findings are observations; only evidence classes recorded as verified are presented as independently confirmed. Absence of a finding does not establish absence of a vulnerability.";

fn finding_is_open(status: &str) -> bool {
    status.trim().eq_ignore_ascii_case("open")
}
fn severity_index(value: &str) -> usize {
    // Findings can arrive through JSON import or Nuclei output, where the
    // severity spelling is not normalised. Reports and SARIF must agree on the
    // same classification, so trim and fold case here.
    match value.trim().to_ascii_lowercase().as_str() {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    }
}

fn is_verified(finding: &Finding) -> bool {
    finding.confidence.starts_with("verified_")
}

fn hallmark(total: usize, label: &str) -> String {
    format!("<div><b>{total}</b><span>{label}</span></div>")
}

fn executive_pack(tasks: &[&Task], baseline: Option<&Task>) -> String {
    let all_findings = tasks.iter().flat_map(|task| &task.findings);
    let closed = all_findings
        .clone()
        .filter(|finding| !finding_is_open(&finding.status))
        .count();
    let findings: Vec<&Finding> = all_findings
        .filter(|finding| finding_is_open(&finding.status))
        .collect();
    let mut severity = [0usize; 5];
    let mut families: BTreeMap<&str, (usize, usize, usize)> = BTreeMap::new();
    for finding in &findings {
        severity[severity_index(&finding.severity)] += 1;
        let entry = families.entry(finding_family(finding)).or_insert((0, 0, 0));
        entry.0 += 1;
        if is_verified(finding) {
            entry.1 += 1;
        } else {
            entry.2 += 1;
        }
    }
    let verified = findings
        .iter()
        .filter(|finding| is_verified(finding))
        .count();
    let unconfirmed = findings.len() - verified;
    let hosts: usize = tasks
        .iter()
        .map(|task| {
            task.assets
                .iter()
                .filter(|asset| !asset.host.starts_with("local-link:"))
                .count()
        })
        .sum();
    let services: usize = tasks
        .iter()
        .flat_map(|task| &task.assets)
        .map(|asset| {
            asset
                .services
                .iter()
                .filter(|service| service.is_endpoint())
                .count()
        })
        .sum();
    let mut family_rows = String::new();
    for (family, (total, verified, unconfirmed)) in &families {
        family_rows.push_str(&format!(
            "<tr><td>{}</td><td>{total}</td><td>{verified}</td><td>{unconfirmed}</td></tr>",
            esc(family)
        ));
    }
    if family_rows.is_empty() {
        family_rows.push_str("<tr><td>None recorded</td><td>0</td><td>0</td><td>0</td></tr>");
    }
    let mut task_rows = String::new();
    for task in tasks {
        let open: Vec<&Finding> = task
            .findings
            .iter()
            .filter(|f| finding_is_open(&f.status))
            .collect();
        let mut counts = [0usize; 5];
        for finding in &open {
            counts[severity_index(&finding.severity)] += 1;
        }
        let task_verified = open.iter().filter(|f| is_verified(f)).count();
        task_rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&task.name),
            esc(&task.status),
            open.len(),
            counts[0],
            counts[1],
            counts[2],
            counts[3],
            counts[4],
            task_verified,
            open.len() - task_verified,
        ));
    }
    if task_rows.is_empty() {
        task_rows.push_str("<tr><td>No tasks</td><td>—</td><td>0</td><td>0</td><td>0</td><td>0</td><td>0</td><td>0</td><td>0</td><td>0</td></tr>");
    }
    let completed = tasks
        .iter()
        .filter(|task| matches!(task.status.as_str(), "completed" | "imported"))
        .count();
    let assessed = tasks.iter().filter(|task| task.assessments).count();
    let trend = match baseline {
        Some(baseline) => executive_trend(baseline, tasks[0]),
        None => "<p class=\"note\">No baseline task was supplied. Pass <code>baseline=&lt;task-id&gt;</code> to add a trend.</p>".to_owned(),
    };
    format!(
        "<section class=\"chapter\"><h2>Executive pack · risk summary</h2><div class=\"stats\">{tasks}{hosts}{services}{findings}{verified}{unconfirmed}{closed}</div><h3>Open findings by severity</h3><table><thead><tr><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Info</th></tr></thead><tbody><tr><td>{c0}</td><td>{c1}</td><td>{c2}</td><td>{c3}</td><td>{c4}</td></tr></tbody></table><h3>Open findings by family</h3><table><thead><tr><th>Family</th><th>Total</th><th>Verified</th><th>Unconfirmed</th></tr></thead><tbody>{family_rows}</tbody></table><h3>Open findings by task</h3><table><thead><tr><th>Task</th><th>Status</th><th>Findings</th><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Info</th><th>Verified</th><th>Unconfirmed</th></tr></thead><tbody>{task_rows}</tbody></table><h3>Coverage and limitations</h3><p>{completed} of {tasks_len} tasks completed or imported; {assessed} of {tasks_len} requested vulnerability assessment. A request flag records operator intent, not completed check evidence.</p><p class=\"note\">{limitations}</p>{trend}</section>",
        tasks = hallmark(tasks.len(), "Tasks"),
        hosts = hallmark(hosts, "Target evidence records"),
        services = hallmark(services, "Open services"),
        findings = hallmark(findings.len(), "Open findings"),
        verified = hallmark(verified, "Verified evidence classes"),
        unconfirmed = hallmark(unconfirmed, "Unconfirmed observations"),
        closed = hallmark(closed, "Closed or accepted findings"),
        c0 = severity[0],
        c1 = severity[1],
        c2 = severity[2],
        c3 = severity[3],
        c4 = severity[4],
        tasks_len = tasks.len(),
        limitations = REPORT_PACK_LIMITATIONS,
    )
}

fn executive_trend(baseline: &Task, current: &Task) -> String {
    let comparison = match crate::comparison::compare(baseline, current) {
        Ok(comparison) => comparison,
        Err(error) => {
            return format!(
                "<h3>Trend against baseline</h3><p class=\"warn\">Trend unavailable: {}</p>",
                esc(&error)
            );
        }
    };
    let mut changes: BTreeMap<&str, usize> = BTreeMap::new();
    for change in &comparison.finding_changes {
        *changes.entry(change.change.as_str()).or_insert(0) += 1;
    }
    let mut change_rows = String::new();
    for (kind, count) in &changes {
        change_rows.push_str(&format!("<tr><td>{}</td><td>{count}</td></tr>", esc(kind)));
    }
    if change_rows.is_empty() {
        change_rows.push_str("<tr><td>No finding deltas</td><td>0</td></tr>");
    }
    let scope_note = if comparison.same_scope {
        "The two tasks declare the same scope, so missing observations may be read as removals."
    } else {
        "The tasks declare different scope; missing observations are not reported as removals."
    };
    format!(
        "<h3>Trend against baseline</h3><table class=\"facts\"><tbody><tr><th>Baseline</th><td>{} · {}</td></tr><tr><th>Current</th><td>{} · {}</td></tr></tbody></table><table><thead><tr><th>Finding change</th><th>Count</th></tr></thead><tbody>{change_rows}</tbody></table><p class=\"note\">{scope_note} Added hosts {added_hosts}; missing hosts {missing_hosts}; added services {added_services}; missing services {missing_services}; changed services {changed_services}.</p>",
        esc(&comparison.baseline_name),
        esc(&comparison.baseline_id),
        esc(&comparison.current_name),
        esc(&comparison.current_id),
        added_hosts = comparison.added_hosts.len(),
        missing_hosts = comparison.missing_hosts.len(),
        added_services = comparison.added_services.len(),
        missing_services = comparison.missing_services.len(),
        changed_services = comparison.changed_services.len(),
    )
}

fn finding_family(finding: &Finding) -> &str {
    if finding.finding_type.is_empty() {
        "unknown"
    } else {
        &finding.finding_type
    }
}

fn developer_pack(tasks: &[&Task]) -> String {
    let mut articles = String::new();
    for task in tasks {
        for finding in &task.findings {
            articles.push_str(&developer_finding(task, finding));
        }
    }
    if articles.is_empty() {
        articles.push_str("<p>No exposure findings were recorded in this scope.</p>");
    }
    format!(
        "<section class=\"chapter\"><h2>Developer pack · finding detail</h2><p class=\"note\">Evidence bodies are not reproduced. Each finding carries a SHA-256 hash of its retained evidence and the bounded recheck history.</p>{articles}</section><section class=\"chapter\"><h2>Unassessed and inconclusive</h2>{unassessed}</section>",
        unassessed = developer_unassessed(tasks),
    )
}

fn developer_finding(task: &Task, finding: &Finding) -> String {
    let evidence_sha256 = crate::operations::hash(finding.evidence.as_bytes());
    let cwes = cwe_ids(finding);
    let cwe = if cwes.is_empty() {
        "Not recorded".to_owned()
    } else {
        esc(&cwes.join(", "))
    };
    let mut history = String::new();
    if finding.history.is_empty() {
        history.push_str("<p>No recheck history was recorded.</p>");
    } else {
        let mut rows = String::new();
        for event in &finding.history {
            rows.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                format_unix(event.timestamp),
                esc(&event.action),
                esc(&event.status),
                esc(&event.evidence)
            ));
        }
        history.push_str(&format!(
            "<table><thead><tr><th>Time (UTC)</th><th>Action</th><th>Status</th><th>Recorded summary</th></tr></thead><tbody>{rows}</tbody></table>"
        ));
    }
    format!(
        "<article class=\"card\"><h4><span class=\"severity {severity_class}\">{severity}</span> {title}</h4><table class=\"facts\"><tbody><tr><th>Task</th><td>{task_name} · {task_id}</td></tr><tr><th>Endpoint</th><td class=\"mono\">{host}:{port}</td></tr><tr><th>Location or path</th><td class=\"mono\">{location}</td></tr><tr><th>Status</th><td>{status}</td></tr><tr><th>Finding family</th><td>{family}</td></tr><tr><th>Verification</th><td>{confidence} · {verified}</td></tr><tr><th>Rule</th><td>{rule}</td></tr><tr><th>CWE</th><td>{cwe}</td></tr><tr><th>WSTG</th><td>Not recorded in rule metadata</td></tr><tr><th>CVE</th><td>{cve}</td></tr><tr><th>CVSS</th><td>{cvss}</td></tr><tr><th>EPSS</th><td>{epss}</td></tr><tr><th>CISA KEV</th><td>{kev}</td></tr><tr><th>Evidence SHA-256</th><td class=\"mono\">{evidence_sha256}</td></tr></tbody></table><h5>Recheck history</h5>{history}<h5>Recommended remediation</h5><p>{recommendation}</p></article>",
        severity_class = severity_class(&finding.severity),
        severity = esc(&finding.severity),
        title = esc(&finding.title),
        task_name = esc(&task.name),
        task_id = esc(&task.id),
        host = esc(&finding.host),
        port = finding.port,
        location = esc(&finding_location(finding)),
        status = esc(&finding.status),
        family = esc(finding_family(finding)),
        confidence = esc(&finding.confidence),
        verified = if is_verified(finding) {
            "verified evidence class"
        } else {
            "observation, not independently confirmed"
        },
        rule = esc(&finding.rule_id),
        cwe = cwe,
        cve = esc(finding.vulnerability_id.as_deref().unwrap_or("—")),
        cvss = finding
            .cvss_score
            .map_or_else(|| "—".into(), |score| score.to_string()),
        epss = finding
            .epss_score
            .map_or_else(|| "—".into(), |score| format!("{score:.4}")),
        kev = if finding.known_exploited { "yes" } else { "no" },
        recommendation = esc(&finding.recommendation),
    )
}

fn developer_unassessed(tasks: &[&Task]) -> String {
    let mut items = String::new();
    for task in tasks {
        if !matches!(task.status.as_str(), "completed" | "imported") {
            items.push_str(&format!(
                "<li>Task {} is {}; discovery coverage is incomplete.</li>",
                esc(&task.name),
                esc(&task.status)
            ));
        }
        if let Some(error) = task.error.as_deref() {
            items.push_str(&format!(
                "<li>Task {} recorded an error: {}.</li>",
                esc(&task.name),
                esc(error)
            ));
        }
        if !task.assessments {
            items.push_str(&format!(
                "<li>Task {} ran without vulnerability assessment.</li>",
                esc(&task.name)
            ));
        }
        for finding in &task.findings {
            if !is_verified(finding) {
                items.push_str(&format!(
                    "<li>{}:{} · {} · evidence class {} is an observation, not an independently confirmed issue.</li>",
                    esc(&finding.host),
                    finding.port,
                    esc(&finding.title),
                    esc(&finding.confidence)
                ));
            }
        }
    }
    if items.is_empty() {
        "<p>No unassessed or inconclusive items were recorded in this scope.</p>".to_owned()
    } else {
        format!("<ul>{items}</ul>")
    }
}

fn cwe_ids(finding: &Finding) -> Vec<String> {
    let mut ids = BTreeSet::new();
    for reference in &finding.references {
        let reference = reference
            .strip_prefix("https://")
            .or_else(|| reference.strip_prefix("http://"))
            .unwrap_or(reference);
        let Some(rest) = reference.strip_prefix("cwe.mitre.org/data/definitions/") else {
            continue;
        };
        let Some(number) = rest.strip_suffix(".html") else {
            continue;
        };
        if number.is_empty()
            || number.len() > 6
            || !number.chars().all(|character| character.is_ascii_digit())
        {
            continue;
        }
        ids.insert(format!("CWE-{number}"));
    }
    ids.into_iter().collect()
}

fn mapping_for(
    cwes: &[String],
    table: &'static [(&'static str, &'static str)],
) -> Vec<&'static str> {
    let mut mapped = BTreeSet::new();
    for cwe in cwes {
        for (key, value) in table {
            if key == cwe {
                mapped.insert(*value);
            }
        }
    }
    mapped.into_iter().collect()
}

/// Published CWE-to-OWASP Top 10 (2021) pairs used by rule references that
/// already carry a CWE link. Unlisted CWEs stay unmapped.
const CWE_OWASP: &[(&str, &str)] = &[
    ("CWE-22", "A01:2021 Broken Access Control"),
    ("CWE-79", "A03:2021 Injection"),
    ("CWE-89", "A03:2021 Injection"),
    ("CWE-285", "A01:2021 Broken Access Control"),
    ("CWE-639", "A01:2021 Broken Access Control"),
    ("CWE-862", "A01:2021 Broken Access Control"),
    ("CWE-918", "A10:2021 Server-Side Request Forgery"),
    ("CWE-943", "A03:2021 Injection"),
    ("CWE-1336", "A03:2021 Injection"),
];

/// WSTG families are only derived from the same CWE links. No test identifier
/// is invented when the rule metadata does not carry one.
const CWE_WSTG: &[(&str, &str)] = &[
    ("CWE-22", "WSTG-ATHZ"),
    ("CWE-79", "WSTG-INPV"),
    ("CWE-89", "WSTG-INPV"),
    ("CWE-285", "WSTG-ATHZ"),
    ("CWE-639", "WSTG-ATHZ"),
    ("CWE-862", "WSTG-ATHZ"),
    ("CWE-918", "WSTG-INPV"),
    ("CWE-943", "WSTG-INPV"),
    ("CWE-1336", "WSTG-INPV"),
];

const COMPLIANCE_BANNER: &str = "<section class=\"chapter\"><h2>Compliance mapping pack</h2><p class=\"warn\"><strong>Mapping aid, not a certification or audit result.</strong> Mappings are derived only from CWE identifiers already recorded in finding references. PCI DSS and ISO controls are not mapped because the current rule metadata does not carry a defensible control mapping. A mapping does not assert control effectiveness, coverage or compliance.</p>";

struct FamilyMapping {
    count: usize,
    cwes: BTreeSet<String>,
    owasp: BTreeSet<&'static str>,
    wstg: BTreeSet<&'static str>,
}

fn compliance_pack(tasks: &[&Task]) -> String {
    let mut rows = String::new();
    let mut families: BTreeMap<&str, FamilyMapping> = BTreeMap::new();
    for task in tasks {
        for finding in &task.findings {
            let cwes = cwe_ids(finding);
            let owasp = mapping_for(&cwes, CWE_OWASP);
            let wstg = mapping_for(&cwes, CWE_WSTG);
            let cwe_text = joined_or_unmapped(&cwes);
            let owasp_text = joined_or_unmapped(&owasp);
            let wstg_text = joined_or_unmapped(&wstg);
            rows.push_str(&format!(
                "<tr><td>{}</td><td class=\"mono\">{}:{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>Not mapped by current rule metadata</td></tr>",
                esc(&task.name),
                esc(&finding.host),
                finding.port,
                esc(&finding.title),
                esc(&finding.severity),
                esc(&cwe_text),
                esc(&owasp_text),
                esc(&wstg_text),
            ));
            let entry = families
                .entry(finding_family(finding))
                .or_insert_with(|| FamilyMapping {
                    count: 0,
                    cwes: BTreeSet::new(),
                    owasp: BTreeSet::new(),
                    wstg: BTreeSet::new(),
                });
            entry.count += 1;
            entry.cwes.extend(cwes);
            entry.owasp.extend(owasp);
            entry.wstg.extend(wstg);
        }
    }
    if rows.is_empty() {
        rows.push_str("<tr><td>No findings</td><td>—</td><td>—</td><td>—</td><td>—</td><td>—</td><td>—</td><td>—</td></tr>");
    }
    let mut family_rows = String::new();
    for (family, mapping) in &families {
        let cwes: Vec<String> = mapping.cwes.iter().cloned().collect();
        let owasp: Vec<&str> = mapping.owasp.iter().copied().collect();
        let wstg: Vec<&str> = mapping.wstg.iter().copied().collect();
        family_rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(family),
            mapping.count,
            esc(&joined_or_unmapped(&cwes)),
            esc(&joined_or_unmapped(&owasp)),
            esc(&joined_or_unmapped(&wstg)),
        ));
    }
    if family_rows.is_empty() {
        family_rows
            .push_str("<tr><td>No findings</td><td>0</td><td>—</td><td>—</td><td>—</td></tr>");
    }
    format!(
        "{COMPLIANCE_BANNER}<section class=\"chapter\"><h2>Finding mappings</h2><p>Each row is a mapping aid derived from the CWE links stored on the finding. A blank mapping means the current metadata does not support one.</p><table><thead><tr><th>Task</th><th>Endpoint</th><th>Finding</th><th>Severity</th><th>CWE</th><th>OWASP Top 10 (aid)</th><th>WSTG family (aid)</th><th>PCI DSS / ISO</th></tr></thead><tbody>{rows}</tbody></table><h3>Mapping coverage by family</h3><table><thead><tr><th>Family</th><th>Findings</th><th>CWE</th><th>OWASP Top 10 (aid)</th><th>WSTG family (aid)</th></tr></thead><tbody>{family_rows}</tbody></table><h3>Controls not mapped</h3><p class=\"note\">PCI DSS and ISO 27001 control mappings are not generated. The finding and rule metadata does not carry control identifiers, and inferring them would create unsupported compliance claims.</p></section>"
    )
}

fn joined_or_unmapped(values: &[impl AsRef<str>]) -> String {
    if values.is_empty() {
        "Not mapped".to_owned()
    } else {
        values
            .iter()
            .map(|value| value.as_ref())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn finding_location(finding: &Finding) -> String {
    let endpoint = format!("{}:{}", finding.host, finding.port);
    first_http_location(&finding.evidence).unwrap_or(endpoint)
}

fn first_http_location(evidence: &str) -> Option<String> {
    evidence
        .split_whitespace()
        .find(|token| {
            (token.starts_with("http://") || token.starts_with("https://")) && token.len() <= 512
        })
        .map(|token| {
            token
                .trim_end_matches([',', ';', ')', ']', '.', ':'])
                .to_owned()
        })
}

/// Link by the recorded origin and path, not merely by a matching host.
fn finding_exchanges<'a>(
    task: &'a Task,
    finding: &Finding,
) -> Vec<&'a crate::web_scanner::http_evidence::Exchange> {
    if finding.finding_type == "nuclei_template_match" {
        return Vec::new();
    }
    task.assets
        .iter()
        .filter(|asset| asset.host == finding.host)
        .flat_map(|asset| &asset.services)
        .filter(|service| service.port == finding.port)
        .flat_map(|service| &service.fingerprint.web_scans)
        .flat_map(|report| {
            report.exchanges.iter().filter(move |exchange| {
                let location = format!("{}{}", report.origin, exchange.path);
                finding.evidence.split_whitespace().any(|token| {
                    let token = token.trim_end_matches([',', ';', ')', ']', '.', ':']);
                    token == location
                        || token
                            .strip_prefix(&location)
                            .is_some_and(|tail| tail.starts_with('?'))
                })
            })
        })
        .collect()
}
fn exchange_anchor(exchange: &crate::web_scanner::http_evidence::Exchange) -> String {
    format!(
        "http-{}",
        crate::operations::hash(
            format!("{}:{}", exchange.request_sha256, exchange.response_sha256).as_bytes()
        )
    )
}
fn http_exchange(exchange: &crate::web_scanner::http_evidence::Exchange, index: usize) -> String {
    format!(
        "<section id=\"{anchor}\" class=\"http-exchange\"><h5>HTTP exchange {index} · status {status}</h5><p class=\"note\">Recorded for this finding's origin and path. Multiple exchanges may include baseline, control and verification requests; path correlation alone does not establish which response confirmed the finding. {note}{truncated}</p><h5>Sent request</h5><pre>{request}</pre><p class=\"evidence-hash\">Original request SHA-256: {request_hash}</p><h5>Received response headers</h5><pre>{headers}</pre><h5>Received response body</h5><pre>{body}</pre><p class=\"evidence-hash\">Original wire response SHA-256: {response_hash}</p></section>",
        anchor = exchange_anchor(exchange),
        status = exchange.status,
        note = esc(&exchange.body_note),
        truncated = if exchange.truncated {
            " Evidence truncated at the retention limit."
        } else {
            ""
        },
        request = esc(&exchange.request),
        request_hash = esc(&exchange.request_sha256),
        headers = esc(&exchange.response_headers),
        body = esc(if exchange.response_body.is_empty() {
            "No text body retained."
        } else {
            &exchange.response_body
        }),
        response_hash = esc(&exchange.response_sha256)
    )
}
fn header_lines(headers: &[(String, String)]) -> String {
    if headers.is_empty() {
        return "Not retained.".into();
    }
    headers
        .iter()
        .map(|(name, value)| format!("{name}: {value}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Render one bounded, already-redacted finding exchange in a collapsed block.
fn finding_exchange_detail(exchange: &crate::model::HttpExchange) -> String {
    format!(
        "<details class=\"finding-http-exchange\"><summary>Captured exchange: {method} {path} · HTTP {status}{truncated}</summary><h5>Sent request headers</h5><pre>{request_headers}</pre><h5>Request body prefix</h5><pre>{request_body}</pre><h5>Response headers</h5><pre>{response_headers}</pre><h5>Response body prefix</h5><pre>{response_body}</pre><p class=\"evidence-hash\">Response SHA-256: {digest} · {length} bytes</p></details>",
        method = esc(&exchange.method),
        path = esc(&exchange.path),
        status = exchange.status,
        truncated = if exchange.truncated {
            " · truncated"
        } else {
            ""
        },
        request_headers = esc(&header_lines(&exchange.request_headers)),
        request_body = esc(exchange
            .request_body_prefix
            .as_deref()
            .unwrap_or("Not retained.")),
        response_headers = esc(&header_lines(&exchange.response_headers)),
        response_body = esc(exchange
            .response_body_prefix
            .as_deref()
            .unwrap_or("Not retained.")),
        digest = esc(&exchange.response_sha256),
        length = exchange.response_length
    )
}

/// Readable CVE block: identifiers, triage metadata, description and references.
fn cve_description_block(finding: &Finding) -> String {
    let Some(vulnerability_id) = finding.vulnerability_id.as_deref() else {
        return finding
            .description
            .as_deref()
            .map(|description| {
                format!(
                    "<h4>Description</h4><p class=\"finding-description\">{}</p>",
                    esc(description)
                )
            })
            .unwrap_or_default();
    };
    let references = finding
        .references
        .iter()
        .filter(|url| url.starts_with("https://") || url.starts_with("http://"))
        .map(|url| format!("<li><a href=\"{}\">{}</a></li>", esc(url), esc(url)))
        .collect::<String>();
    let references = if references.is_empty() {
        "<p>No references were recorded.</p>".to_string()
    } else {
        format!("<ul>{references}</ul>")
    };
    let description = finding
        .description
        .as_deref()
        .map(|description| format!("<p class=\"finding-description\">{}</p>", esc(description)))
        .unwrap_or_else(|| {
            "<p class=\"note\">No readable description was recorded for this identifier.</p>".into()
        });
    format!(
        "<section class=\"cve-detail\"><h4>Vulnerability detail</h4><p class=\"cve-id\">{id}</p><p class=\"cve-metadata\"><strong>{severity}</strong> · CVSS {cvss} · EPSS {epss} · CISA KEV {kev}</p>{description}<h4>Affected product and version</h4><p>{product}</p><h4>References</h4>{references}</section>",
        id = esc(vulnerability_id),
        severity = esc(&finding.severity),
        cvss = finding
            .cvss_score
            .map_or_else(|| "Not recorded".into(), |score| score.to_string()),
        epss = finding.epss_score.map_or_else(
            || "Not recorded".into(),
            |score| format!(
                "{score:.3} (percentile {:.3})",
                finding.epss_percentile.unwrap_or(0.0)
            )
        ),
        kev = if finding.known_exploited {
            "known exploited"
        } else {
            "not listed"
        },
        product = esc(&finding.title),
        references = references
    )
}

fn pentest_finding(task: &Task, finding: &Finding, include_legacy_evidence: bool) -> String {
    let exchanges = finding_exchanges(task, finding);
    let direct = finding
        .http_exchange
        .as_ref()
        .filter(|exchange| exchange.validate().is_ok());
    let observation = if include_legacy_evidence || !exchanges.is_empty() {
        esc(&finding.evidence)
    } else {
        "Free-form observation is represented by its digest in this report.".into()
    };
    let evidence = if exchanges.is_empty() {
        if direct.is_none() {
            "<p class=\"note\">No HTTP exchange is linked to this finding.</p>".into()
        } else {
            String::new()
        }
    } else {
        "<h5>Related HTTP records (origin and path)</h5>".to_owned()
            + &exchanges
                .iter()
                .enumerate()
                .map(|(index, exchange)| {
                    format!(
                        "<p><a href=\"#{}\">HTTP exchange {} · {} · status {}</a></p>",
                        exchange_anchor(exchange),
                        index + 1,
                        esc(&exchange.path),
                        exchange.status
                    )
                })
                .collect::<String>()
    };
    let references = finding
        .references
        .iter()
        .filter(|url| url.starts_with("https://") || url.starts_with("http://"))
        .map(|url| format!("<li><a href=\"{}\">{}</a></li>", esc(url), esc(url)))
        .collect::<String>();
    let cve_block = cve_description_block(finding);
    let structured_exchange = direct.map(finding_exchange_detail).unwrap_or_default();
    format!(
        "<article class=\"finding-detail\"><p class=\"finding-id\">Finding {id} · source scan {task}</p><h3><span class=\"severity {tone}\">{severity}</span> {title}</h3><table class=\"facts\"><tbody><tr><th>Affected location</th><td>{location}</td></tr><tr><th>Review status</th><td>{status}</td></tr><tr><th>Classification / rule</th><td>{kind} / {rule}</td></tr><tr><th>Confidence</th><td>{confidence}</td></tr><tr><th>CVE / CVSS</th><td>{cve} / {cvss}</td></tr></tbody></table>{cve_block}<h4>Observation and technical evidence</h4><pre>{observation}</pre><p class=\"evidence-hash\">Observation SHA-256: {hash}</p><h4>Impact and verification</h4><p>Recorded classification: {kind}. Confidence: {confidence}. Severity reflects the recorded assessment; business impact and exploitability require validation against the affected application's context.</p><h4>HTTP request and response evidence</h4>{structured_exchange}{evidence}<h4>Remediation</h4><p>{remediation}</p><h4>Retest and review history</h4><p>{recheck}</p><h4>References</h4><ul>{references}</ul></article>",
        id = esc(&finding.id),
        task = esc(&task.name),
        tone = severity_class(&finding.severity),
        severity = esc(&finding.severity),
        title = esc(&finding.title),
        location = esc(&finding_location(finding)),
        status = esc(&finding.status),
        kind = esc(&finding.finding_type),
        rule = esc(&finding.rule_id),
        confidence = esc(&finding.confidence),
        cve = esc(finding
            .vulnerability_id
            .as_deref()
            .unwrap_or("Not recorded")),
        cvss = finding
            .cvss_score
            .map_or_else(|| "Not recorded".into(), |score| score.to_string()),
        observation = observation,
        hash = crate::operations::hash(finding.evidence.as_bytes()),
        remediation = esc(&finding.recommendation),
        recheck = esc(finding.latest_recheck_summary().unwrap_or("Not rechecked")),
        cve_block = cve_block,
        structured_exchange = structured_exchange
    )
}
fn http_evidence_appendix(tasks: &[&Task]) -> String {
    let mut seen = BTreeSet::new();
    let mut body = String::new();
    let mut index = 0;
    for task in tasks {
        for asset in &task.assets {
            for service in &asset.services {
                for report in &service.fingerprint.web_scans {
                    for exchange in &report.exchanges {
                        if seen.insert((&exchange.request_sha256, &exchange.response_sha256)) {
                            index += 1;
                            body.push_str(&format!(
                                "<p class=\"finding-id\">Source scan: {} · {}:{} · {}</p>",
                                esc(&task.name),
                                esc(&asset.host),
                                service.port,
                                esc(&report.origin)
                            ));
                            body.push_str(&http_exchange(exchange, index));
                        }
                    }
                }
            }
        }
    }
    if body.is_empty() {
        return String::new();
    }
    format!(
        "<section class=\"chapter\"><h2>HTTP evidence appendix</h2><p>Each distinct retained request/response pair appears once. Finding references link to these records. Repeated bodies are not duplicated for each finding.</p>{body}</section>"
    )
}

fn web_finding_details(tasks: &[&Task]) -> String {
    let mut detail = String::new();
    let mut count = 0;
    let total: usize = tasks
        .iter()
        .map(|task| web_report_findings(task).len())
        .sum();
    for task in tasks {
        let mut rows = web_report_findings(task);
        rows.sort_by_key(|(finding, _)| severity_index(&finding.severity));
        for (finding, _) in rows {
            if count >= WEB_FINDING_LIMIT {
                break;
            }
            count += 1;
            detail.push_str(&pentest_finding(task, finding, false));
        }
    }
    if detail.is_empty() {
        detail.push_str("<p>No web findings were recorded in the selected scope.</p>");
    }
    // The register chapter already states its own limit; without this note the
    // details chapter silently dropped every finding after the limit.
    let note = if total > count {
        format!(
            "<p class=\"warn\">Finding details are limited to the first {count} of {total} findings. The register above lists the remaining findings.</p>"
        )
    } else {
        String::new()
    };
    format!(
        "<section class=\"chapter\"><h2>Finding details and HTTP evidence</h2>{note}{detail}</section>"
    )
}
fn report_contents(document: String) -> String {
    let mut indexed = String::new();
    let mut rest = document.as_str();
    let mut links = String::new();
    let mut index = 0;
    while let Some(at) = rest.find("<h2>") {
        indexed.push_str(&rest[..at]);
        rest = &rest[at + 4..];
        let Some(end) = rest.find("</h2>") else {
            break;
        };
        index += 1;
        let title = &rest[..end];
        links.push_str(&format!(
            "<li><a href=\"#chapter-{index}\">{title}</a></li>"
        ));
        indexed.push_str(&format!("<h2 id=\"chapter-{index}\">{title}</h2>"));
        rest = &rest[end + 5..];
    }
    indexed.push_str(rest);
    if let Some(at) = indexed.find("</section>") {
        indexed.insert_str(at+10,&format!("<nav class=\"report-contents\" aria-label=\"Report contents\"><h2>Contents</h2><ol>{links}</ol></nav>"));
    }
    indexed
}

fn report_template(path: &str) -> &'static str {
    let Some(query) = path.split_once('?').map(|(_, query)| query) else {
        return "technical";
    };
    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        if key == "template" {
            return match value {
                "executive" => "executive",
                "remediation" => "remediation",
                "technical" => "technical",
                "web" => "web",
                _ => "technical",
            };
        }
    }
    "technical"
}

#[cfg(test)]
fn render_html(db: &ReportSnapshot, path: &str) -> Result<String, String> {
    let ids = task_ids(path)?;
    let tasks = select_tasks(&db.workspace, &ids)?;
    Ok(render_selected_html(
        db,
        &tasks,
        report_template(path),
        !ids.is_empty(),
    ))
}

fn render_selected_html(
    db: &ReportSnapshot,
    tasks: &[&Task],
    template: &str,
    scoped: bool,
) -> String {
    if template == "web" {
        let mut document = String::from(STYLE);
        document.push_str(&web_cover(db, tasks));
        document.push_str(&assessment_summary(tasks, true));
        document.push_str(&recorded_coverage(db, tasks));
        document.push_str(&web_scope_and_engine(tasks));
        document.push_str(&web_discovery_coverage(tasks));
        document.push_str(&owasp_2025::chapter(tasks));
        document.push_str(&web_surfaces(tasks));
        document.push_str(&web_findings_table(tasks));
        document.push_str(&web_finding_details(tasks));
        document.push_str(&http_evidence_appendix(tasks));
        document.push_str(web_limitations());
        document.push_str("</body></html>");
        return report_contents(document);
    }
    let mut document = String::new();
    document.push_str(STYLE);
    document.push_str(&cover(db, tasks));
    document.push_str(&assessment_summary(tasks, false));
    document.push_str(&recorded_coverage(db, tasks));
    if template != "executive" {
        document.push_str(&method(tasks));
    }
    if template == "remediation" {
        document.push_str(&remediation_chapter(tasks));
    } else if template != "executive" {
        for task in tasks {
            document.push_str(&task_section(db, task));
        }
        if template == "technical" {
            document.push_str(&http_evidence_appendix(tasks));
            document.push_str(&activity(db, scoped.then_some(tasks)));
        }
    }
    document.push_str("<section class=\"chapter\"><h2>Limitations</h2><ul><li>UDP discovery is opt-in; silence means unknown, not open. ICMP silence does not establish a down host. OS/edge signatures are unverified service claims. Cumo FID v1 groups features rather than establishing product identity.</li><li>A conventional port name is not proof of the service.</li><li>Exposure findings are observations. They are not confirmed vulnerabilities or exploit results.</li><li>Credential results retain the username and password-list index only. Password values and dictionary rows are omitted.</li><li>Screenshots show the captured page at scan time. A missing image is reported with its capture error.</li></ul></section></body></html>");
    report_contents(document)
}

const WEB_ENDPOINT_LIMIT: usize = 200;
const WEB_FAMILY_LIMIT: usize = 400;
const WEB_FINDING_LIMIT: usize = 500;

/// Operator-declared comparison markers and fixture values are transient inputs.
/// They must never be rendered into a report, even inside the engine configuration
/// block, so only entry counts survive.
fn sanitize_web_scanner_value(value: &mut serde_json::Value) {
    let Some(object) = value.as_object_mut() else {
        return;
    };
    for key in [
        "authorization_expectations",
        "bfla_expectations",
        "stored_xss_fixtures",
        "xxe_fixtures",
    ] {
        if let Some(items) = object.remove(key) {
            object.insert(
                format!("{key}_entries"),
                serde_json::json!(items.as_array().map_or(0, Vec::len)),
            );
        }
    }
    if let Some(sessions) = object.remove("sessions") {
        object.insert(
            "session_references".into(),
            serde_json::json!(sessions.as_array().map_or(0, Vec::len)),
        );
    }
}

fn web_scanner_report_config(config: &crate::web_scanner::Config) -> String {
    let mut value = serde_json::to_value(config).unwrap_or_default();
    sanitize_web_scanner_value(&mut value);
    serde_json::to_string_pretty(&value).unwrap_or_default()
}

fn advanced_report_config(options: &crate::advanced::Options) -> String {
    let mut value = serde_json::to_value(options).unwrap_or_default();
    crate::advanced::redact_export_secrets(&mut value);
    if let Some(web_scanner) = value.get_mut("web_scanner") {
        sanitize_web_scanner_value(web_scanner);
    }
    serde_json::to_string_pretty(&value).unwrap_or_default()
}

/// Deterministic web scan cover. It never reads a clock, so the web template
/// renders byte-identically for an unchanged workspace.
fn web_cover(db: &ReportSnapshot, tasks: &[&Task]) -> String {
    let settings = &db.workspace.settings;
    let org = if settings.report_org_name.trim().is_empty() {
        String::new()
    } else {
        format!(
            "<p class=\"cover-org\">{}</p>",
            esc(settings.report_org_name.trim())
        )
    };
    let count = if tasks.len() == 1 {
        format!("1 web scan task · {}", esc(&tasks[0].name))
    } else {
        format!("{} web scan tasks", tasks.len())
    };
    format!(
        "<section class=\"cover\">{org}<p class=\"eyebrow\">Cumo · Web assessment</p><h1>Web scan report</h1><p class=\"lede\">{count}</p><p>First-party web-engine findings and optional Nuclei template observations. Service discovery always precedes the web engine.</p><p class=\"prepared\">Cumo 0.1.0 · Cuma KURT · AGPL-3.0-only</p></section>"
    )
}

fn web_scope_and_engine(tasks: &[&Task]) -> String {
    let mut rows = String::new();
    for task in tasks {
        let engine = &task.advanced.web_scanner;
        let config = bounded(&web_scanner_report_config(engine), 4000);
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td><pre>{}</pre></td><td><pre>{}</pre></td><td>{}</td><td>{}</td><td>{}</td><td><pre>{}</pre></td></tr>",
            esc(&task.name),
            esc(&task.status),
            esc(&task.targets),
            esc(if task.exclusions.is_empty() {
                "None"
            } else {
                &task.exclusions
            }),
            esc(if task.advanced.tcp {
                &task.ports
            } else {
                "TCP discovery disabled"
            }),
            on_off(task.assessments),
            if task.nuclei.is_some() { "Enabled" } else { "Disabled" },
            esc(&config),
        ));
    }
    if rows.is_empty() {
        rows.push_str("<tr><td>No tasks</td><td>—</td><td>—</td><td>—</td><td>—</td><td>—</td><td>—</td><td>—</td></tr>");
    }
    format!(
        "<section class=\"chapter\"><h2>Web scan report · target and engine configuration</h2><p>Each row shows the scan scope and the effective native web engine configuration stored on the task. Nuclei is optional; the Cumo web engine runs whether or not Nuclei is enabled.</p><table><thead><tr><th>Task</th><th>Status</th><th>Targets</th><th>Exclusions</th><th>Ports</th><th>Assessment</th><th>Nuclei</th><th>Native web engine</th></tr></thead><tbody>{rows}</tbody></table></section>"
    )
}

fn observed_web_service(service: &crate::model::Service) -> bool {
    !service.web_pages.is_empty()
        || service
            .fingerprint
            .web_scans
            .iter()
            .any(|report| !report.pages.is_empty())
}

/// One retained page from discovery or from any web-engine context. Engine pages
/// include role/session contexts, so the report must not read only `web_pages`.
struct WebReportPage {
    url: String,
    status: u16,
    content_type: String,
    title: String,
    authenticated: bool,
}

fn web_report_page_url(report: &crate::web_scanner::Report, path: &str) -> String {
    if path.starts_with("http://") || path.starts_with("https://") {
        path.to_string()
    } else if path.starts_with('/') {
        format!("{}{path}", report.origin)
    } else {
        format!("{}/{path}", report.origin)
    }
}

fn web_report_pages(service: &crate::model::Service) -> Vec<WebReportPage> {
    let mut rows = BTreeMap::new();
    for page in &service.web_pages {
        rows.insert(
            page.url.clone(),
            WebReportPage {
                url: page.url.clone(),
                status: page.status_code,
                content_type: page.content_type.clone(),
                title: page.title.clone(),
                authenticated: page.authenticated,
            },
        );
    }
    for report in &service.fingerprint.web_scans {
        for page in &report.pages {
            let url = web_report_page_url(report, &page.path);
            // A report-level session only says that *some* requests were
            // authenticated. The per-page generation is the evidence that this
            // particular response came from a logged-in context; the anonymous
            // baseline pages must keep reading "no".
            let authenticated = page.session_generation > 0;
            rows.entry(url.clone())
                .and_modify(|row: &mut WebReportPage| {
                    row.authenticated |= authenticated;
                })
                .or_insert(WebReportPage {
                    url,
                    status: page.status,
                    content_type: page.media_type.clone(),
                    title: String::new(),
                    authenticated,
                });
        }
    }
    rows.into_values().collect()
}

fn web_family_coverage(task: &Task, remaining_rows: &mut usize) -> (String, usize, usize) {
    let coverage = crate::web_coverage::summarize(task);
    if coverage.state == crate::web_coverage::State::NotRequested {
        return (String::new(), 0, 0);
    }
    let mut rows = String::new();
    let mut total = 0usize;
    let mut shown = 0usize;
    for service in task.assets.iter().flat_map(|asset| &asset.services) {
        for report in &service.fingerprint.web_scans {
            for family in crate::scan_runtime::web_progress::families(
                report,
                &task.advanced.web_scanner,
                None,
                true,
            ) {
                total += 1;
                // The row budget spans every selected task, so a large task set
                // cannot multiply the table into an unbounded document.
                if *remaining_rows == 0 {
                    continue;
                }
                *remaining_rows -= 1;
                shown += 1;
                let state = match family.state {
                    "disabled" => "Not selected",
                    "no_candidates" => "No eligible inputs",
                    "not_assessed" => "Not assessed",
                    "partial" => "Partial",
                    "evaluated" => "Executed",
                    _ => "Not assessed",
                };
                let number =
                    |value: Option<usize>| value.map_or_else(|| "—".into(), |n| n.to_string());
                rows.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    esc(&report.origin),
                    esc(report.session.as_ref().map(|session|session.reference.role.as_str()).unwrap_or("anonymous")),
                    esc(&report.status), esc(family.id), state,
                    number(family.evaluated), number(family.candidates), number(family.omitted),
                ));
            }
        }
    }
    let matrix = if rows.is_empty() && total > 0 {
        "<p class=\"warn\">Family rows for this task are omitted because the report-wide row limit is already exhausted.</p>".into()
    } else if rows.is_empty() {
        "<p>No family execution ledger is available. Coverage remains unassessed.</p>".into()
    } else {
        format!(
            "<table><thead><tr><th>Origin</th><th>Role</th><th>Engine outcome</th><th>Check family</th><th>Assessment state</th><th>Evaluated</th><th>Eligible inputs</th><th>Omitted</th></tr></thead><tbody>{rows}</tbody></table>"
        )
    };
    (
        format!(
            "<li><h3>Assessment coverage · {}</h3><p><strong>{}</strong> · {} recorded engine reports · {} recorded responses. Task lifecycle and assessment coverage are separate. This matrix summarizes recorded native family ledgers; browser, typed-input, sensitive-discovery and external-engine detail remains in individual reports. Executed checks and zero findings do not prove the absence of vulnerabilities. No eligible inputs means the family had no inputs to assess.</p>{matrix}</li>",
            esc(&task.name),
            coverage.state.label(),
            coverage.reports,
            coverage.responses,
        ),
        shown,
        total,
    )
}

fn web_discovery_coverage(tasks: &[&Task]) -> String {
    const MAX_FAMILY_ROWS: usize = 256;
    let mut items = String::new();
    let mut remaining_rows = MAX_FAMILY_ROWS;
    let mut family_rows_shown = 0usize;
    let mut family_rows_total = 0usize;
    for task in tasks {
        let mut endpoints = 0usize;
        let mut pages = 0usize;
        let mut authenticated = 0usize;
        for asset in &task.assets {
            for service in asset
                .services
                .iter()
                .filter(|service| service.is_endpoint())
            {
                if observed_web_service(service) {
                    endpoints += 1;
                    let retained = web_report_pages(service);
                    pages += retained.len();
                    authenticated += retained.iter().filter(|page| page.authenticated).count();
                }
            }
        }
        let web_findings = web_report_findings(task);
        let nuclei = web_findings
            .iter()
            .filter(|(_, source)| *source == "Nuclei")
            .count();
        let cumo = web_findings
            .iter()
            .filter(|(_, source)| *source == "Cumo")
            .count();
        items.push_str(&format!(
            "<li><strong>{name}</strong> · status {status} · {checked}/{total} discovery units · phase {phase}<br>Observed HTTP endpoints {endpoints}; retained responses {pages} ({authenticated} authenticated); Cumo findings {cumo}; Nuclei template observations {nuclei}.</li>",
            name = esc(&task.name),
            status = esc(&task.status),
            checked = task.checked,
            total = task.total,
            phase = esc(if task.phase.is_empty() {
                "discovery"
            } else {
                &task.phase
            }),
        ));
        let (family_coverage, shown, total) = web_family_coverage(task, &mut remaining_rows);
        family_rows_shown += shown;
        family_rows_total += total;
        items.push_str(&family_coverage);
        if !matches!(task.status.as_str(), "completed" | "imported") {
            items.push_str(&format!(
                "<li class=\"warn\">Task {} is {}; this report is partial and discovery coverage is incomplete.</li>",
                esc(&task.name),
                esc(&task.status)
            ));
        } else if task.checked < task.total {
            items.push_str(&format!(
                "<li class=\"warn\">Task {} recorded {} of {} discovery units; the report covers only the observed subset.</li>",
                esc(&task.name),
                task.checked,
                task.total
            ));
        }
        if let Some(error) = task.error.as_deref() {
            items.push_str(&format!(
                "<li class=\"warn\">Task {} recorded an error: {}.</li>",
                esc(&task.name),
                esc(error)
            ));
        }
    }
    if family_rows_total > family_rows_shown {
        items.push_str(&format!(
            "<li class=\"warn\">Family coverage table shows {family_rows_shown} of {family_rows_total} recorded family rows across selected tasks; {} rows are omitted.</li>",
            family_rows_total - family_rows_shown
        ));
    }
    if items.is_empty() {
        items.push_str("<li>No tasks were selected.</li>");
    }
    format!(
        "<section class=\"chapter\"><h2>Discovery coverage and limitations</h2><p>Endpoint identification and port discovery run before the web engine. The engine only assesses an HTTP(S) service that discovery observed, so an endpoint missing from this report is unobserved, not proven absent.</p><ul>{items}</ul></section>"
    )
}

/// Web-scoped findings from one task, with the report source label.
///
/// Only findings the web views classify as web-scoped are included. Mandatory
/// service discovery also records TLS/version observations on a web-scan task;
/// listing those as web-engine results would misstate what the scan checked.
fn web_report_findings(task: &Task) -> Vec<(&Finding, &'static str)> {
    let scope = crate::web_findings::web_scope(task);
    task.findings
        .iter()
        .filter_map(|finding| {
            scope.get(finding.id.as_str()).map(|source| {
                (
                    finding,
                    if *source == "nuclei" {
                        "Nuclei"
                    } else {
                        "Cumo"
                    },
                )
            })
        })
        .collect()
}

fn severity_label(index: usize) -> &'static str {
    match index {
        0 => "critical",
        1 => "high",
        2 => "medium",
        3 => "low",
        _ => "info",
    }
}

fn web_surfaces(tasks: &[&Task]) -> String {
    let mut page_rows = String::new();
    let mut family_rows = String::new();
    let mut endpoints_shown = 0usize;
    let mut endpoints_total = 0usize;
    let mut families_shown = 0usize;
    let mut families_truncated = false;
    for task in tasks {
        // A task can hold thousands of findings and hundreds of web endpoints.
        // Re-deriving the web scope (and its rule catalog index) for every
        // endpoint made this chapter quadratic, so group the findings once.
        let mut findings_by_endpoint: BTreeMap<(&str, u16), Vec<(&Finding, &'static str)>> =
            BTreeMap::new();
        for (finding, source) in web_report_findings(task) {
            findings_by_endpoint
                .entry((finding.host.as_str(), finding.port))
                .or_default()
                .push((finding, source));
        }
        for asset in &task.assets {
            for service in asset
                .services
                .iter()
                .filter(|service| service.is_endpoint())
            {
                if !observed_web_service(service) {
                    continue;
                }
                endpoints_total += 1;
                if endpoints_shown >= WEB_ENDPOINT_LIMIT {
                    continue;
                }
                endpoints_shown += 1;
                let endpoint = format!("{}:{}", asset.host, service.port);
                let retained = web_report_pages(service);
                if retained.is_empty() {
                    page_rows.push_str(&format!(
                        "<tr><td>{}</td><td class=\"mono\">{}</td><td>—</td><td>—</td><td>—</td><td>No retained page response</td></tr>",
                        esc(&task.name),
                        esc(&endpoint)
                    ));
                }
                for page in &retained {
                    page_rows.push_str(&format!(
                        "<tr><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                        esc(&task.name),
                        esc(&endpoint),
                        esc(&page.url),
                        page.status,
                        esc(&page.content_type),
                        esc(if page.title.is_empty() {
                            "—"
                        } else {
                            &page.title
                        }),
                        if page.authenticated { "yes" } else { "no" },
                    ));
                }
                let mut families: BTreeMap<(&str, &str), (usize, usize)> = BTreeMap::new();
                for (finding, source) in findings_by_endpoint
                    .get(&(asset.host.as_str(), service.port))
                    .into_iter()
                    .flatten()
                    .copied()
                {
                    let entry = families
                        .entry((finding_family(finding), source))
                        .or_insert((0, 4));
                    entry.0 += 1;
                    entry.1 = entry.1.min(severity_index(&finding.severity));
                }
                if families.is_empty() && families_shown < WEB_FAMILY_LIMIT {
                    families_shown += 1;
                    family_rows.push_str(&format!(
                        "<tr><td>{}</td><td class=\"mono\">{}</td><td>No web check finding recorded</td><td>—</td><td>0</td><td>—</td></tr>",
                        esc(&task.name),
                        esc(&endpoint)
                    ));
                }
                for ((family, source), (count, severity)) in families {
                    if families_shown >= WEB_FAMILY_LIMIT {
                        families_truncated = true;
                        break;
                    }
                    families_shown += 1;
                    family_rows.push_str(&format!(
                        "<tr><td>{}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                        esc(&task.name),
                        esc(&endpoint),
                        esc(family),
                        esc(source),
                        count,
                        esc(severity_label(severity)),
                    ));
                }
            }
        }
    }
    let page_note = if endpoints_total > endpoints_shown {
        format!(
            "<p class=\"warn\">This table is limited to the first {} of {} observed HTTP endpoints.</p>",
            endpoints_shown, endpoints_total
        )
    } else {
        String::new()
    };
    let family_note = if families_truncated {
        format!(
            "<p class=\"warn\">The per-family table is limited to the first {WEB_FAMILY_LIMIT} rows; additional rows were omitted.</p>"
        )
    } else {
        String::new()
    };
    if page_rows.is_empty() {
        page_rows.push_str("<tr><td>No observed HTTP endpoint</td><td>—</td><td>—</td><td>—</td><td>—</td><td>—</td><td>—</td></tr>");
    }
    if family_rows.is_empty() {
        family_rows
            .push_str("<tr><td>No observed HTTP endpoint</td><td>—</td><td>—</td><td>—</td><td>0</td><td>—</td></tr>");
    }
    format!(
        "<section class=\"chapter\"><h2>Discovered HTTP surfaces</h2><p>Pages retained by discovery and the web engine. Response bodies, cookies and request headers are not reproduced.</p>{page_note}<table><thead><tr><th>Task</th><th>Endpoint</th><th>URL</th><th>Status</th><th>Content type</th><th>Title</th><th>Authenticated</th></tr></thead><tbody>{page_rows}</tbody></table><h3>Checks by finding family</h3><p>Rows group recorded findings on each observed endpoint by finding family and source. A blank family row means the endpoint was observed but no check recorded a finding.</p>{family_note}<table><thead><tr><th>Task</th><th>Endpoint</th><th>Family</th><th>Source</th><th>Findings</th><th>Highest severity</th></tr></thead><tbody>{family_rows}</tbody></table></section>"
    )
}

fn web_findings_table(tasks: &[&Task]) -> String {
    let mut rows = String::new();
    let mut total = 0usize;
    for task in tasks {
        for (finding, source) in web_report_findings(task) {
            total += 1;
            if total > WEB_FINDING_LIMIT {
                continue;
            }
            rows.push_str(&format!(
                "<tr><td>{}</td><td><span class=\"severity {}\">{}</span></td><td class=\"mono\">{}:{}</td><td>{}</td><td>{} · {}</td></tr>",
                esc(source),
                severity_class(&finding.severity),
                esc(&finding.severity),
                esc(&finding.host),
                finding.port,
                esc(&finding.title),
                esc(&finding.confidence),
                if is_verified(finding) {
                    "verified evidence class"
                } else {
                    "observation, not independently confirmed"
                },
            ));
        }
    }
    let note = if total > WEB_FINDING_LIMIT {
        format!(
            "<p class=\"warn\">This table is limited to the first {WEB_FINDING_LIMIT} of {total} findings.</p>"
        )
    } else {
        String::new()
    };
    if rows.is_empty() {
        rows.push_str("<tr><td>—</td><td>—</td><td>—</td><td>No web finding was recorded. This does not establish the absence of vulnerabilities.</td><td>—</td></tr>");
    }
    format!(
        "<section class=\"chapter\"><h2>Findings</h2><p><strong>Source</strong> distinguishes first-party Cumo web findings from Nuclei template observations. The register summarizes findings. Detailed observations, remediation and retained HTTP request/response evidence follow in the next chapter.</p>{note}<table><thead><tr><th>Source</th><th>Severity</th><th>Endpoint</th><th>Title</th><th>Verification</th></tr></thead><tbody>{rows}</tbody></table></section>"
    )
}

fn web_limitations() -> &'static str {
    "<section class=\"chapter\"><h2>Limitations</h2><ul><li>Port discovery and endpoint identification run before the web engine. The engine only assesses an HTTP(S) service that discovery observed; an unobserved endpoint is not proof that no web service exists.</li><li>The native web engine reports bounded observations from its configured check families. A missing finding is not proof that a weakness is absent.</li><li>Nuclei rows are template matches against the installed templates. They are observations, not confirmed exploitability.</li><li>HTTP exchanges are included only when retained by the scan. Credential headers are redacted. Authenticated and binary bodies may be omitted; truncation and missing historical evidence are stated explicitly. These are recorded observations, not a claim of full penetration-test coverage.</li><li>Large workspaces are truncated to bounded endpoint and finding row counts; each truncation is stated in its chapter.</li></ul></section>"
}

fn bounded(text: &str, limit: usize) -> String {
    bounded_with_flag(text, limit).0
}

/// Bounded rendering that also reports whether anything was dropped.
///
/// Callers that must *state* a truncation cannot infer it from the lengths: the
/// appended marker can make the bounded string longer than the input when the
/// input only just exceeds the limit.
fn bounded_with_flag(text: &str, limit: usize) -> (String, bool) {
    // Compare on characters (the rendered unit) without scanning the whole string:
    // count at most `limit + 1` characters and stop. The previous version walked the
    // entire input twice for large inputs, which matters for multi-megabyte evidence.
    let fits = text.chars().take(limit + 1).count() <= limit;
    if fits {
        return (text.to_owned(), false);
    }
    let mut bounded: String = text.chars().take(limit).collect();
    bounded.push_str(" … (truncated)");
    (bounded, true)
}

const REMEDIATION_EVIDENCE_LIMIT: usize = 600;

fn remediation_chapter(tasks: &[&Task]) -> String {
    let mut open: Vec<&Finding> = tasks
        .iter()
        .flat_map(|task| &task.findings)
        .filter(|finding| finding_is_open(&finding.status))
        .collect();
    open.sort_by(|a, b| {
        severity_index(&a.severity)
            .cmp(&severity_index(&b.severity))
            .then_with(|| is_verified(b).cmp(&is_verified(a)))
            .then_with(|| a.host.cmp(&b.host))
            .then_with(|| a.port.cmp(&b.port))
    });
    let mut rows = String::new();
    for finding in open {
        let recheck = finding.latest_recheck_summary().unwrap_or("Not rechecked");
        rows.push_str(&format!(
                "<tr><td>{}</td><td class=\"mono\">{}:{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(&finding.severity),
                esc(&finding.host),
                finding.port,
                esc(&finding.title),
                esc(&finding.status),
                esc(&bounded(&finding.evidence, REMEDIATION_EVIDENCE_LIMIT)),
                esc(recheck),
                esc(&finding.recommendation)
            ));
    }
    if rows.is_empty() {
        rows.push_str("<tr><td colspan=\"7\">No open findings require remediation.</td></tr>");
    }
    format!(
        "<section class=\"chapter\"><h2>Remediation plan</h2><p>Open findings ordered by severity, then verified evidence first. Passwords are never included. Recheck rows carry hashes and counters only.</p><table><thead><tr><th>Severity</th><th>Endpoint</th><th>Finding</th><th>Status</th><th>Evidence</th><th>Recheck</th><th>Recommended action</th></tr></thead><tbody>{rows}</tbody></table></section>"
    )
}

fn select_tasks<'a>(workspace: &'a Workspace, ids: &[String]) -> Result<Vec<&'a Task>, String> {
    if ids.is_empty() {
        return Ok(workspace.tasks.iter().collect());
    }
    let mut tasks = Vec::new();
    for id in ids {
        let task = workspace
            .tasks
            .iter()
            .find(|task| task.id == *id)
            .ok_or_else(|| "Task not found".to_string())?;
        tasks.push(task);
    }
    Ok(tasks)
}

fn task_ids(path: &str) -> Result<Vec<String>, String> {
    let Some(query) = path.split_once('?').map(|(_, query)| query) else {
        return Ok(Vec::new());
    };
    let mut ids = Vec::new();
    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        if key != "tasks" {
            continue;
        }
        let value = percent_decode(value)?;
        if value.is_empty() {
            return Err("Select at least one task".into());
        }
        for id in value.split(',') {
            if id.is_empty()
                || id.len() > 80
                || !id.chars().all(|character| {
                    character.is_ascii_alphanumeric() || character == '-' || character == '_'
                })
            {
                return Err("Task selection is invalid".into());
            }
            if !ids.iter().any(|selected| selected == id) {
                if ids.len() == 200 {
                    return Err("Select at most 200 tasks".into());
                }
                ids.push(id.to_owned());
            }
        }
    }
    Ok(ids)
}

fn percent_decode(value: &str) -> Result<String, String> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 3 <= bytes.len() {
            if !bytes[index + 1..index + 3].iter().all(u8::is_ascii_hexdigit) {
                return Err("Task selection is invalid".to_string());
            }
            let hex = std::str::from_utf8(&bytes[index + 1..index + 3])
                .map_err(|_| "Task selection is invalid".to_string())?;
            decoded.push(
                u8::from_str_radix(hex, 16).map_err(|_| "Task selection is invalid".to_string())?,
            );
            index += 3;
        } else if bytes[index] == b'+' {
            decoded.push(b' ');
            index += 1;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).map_err(|_| "Task selection is invalid".into())
}

fn cover(db: &ReportSnapshot, tasks: &[&Task]) -> String {
    let settings = &db.workspace.settings;
    let heading = if settings.report_cover_title.trim().is_empty() {
        "Penetration testing assessment".to_owned()
    } else {
        esc(settings.report_cover_title.trim())
    };
    let title = if tasks.len() == 1 {
        esc(&tasks[0].name)
    } else {
        format!("{} assessment tasks", tasks.len())
    };
    let blurb = if settings.report_cover_blurb.trim().is_empty() {
        "This document records discovery scope, open services, identification evidence, exposure observations, credential-audit outcomes and captured web interfaces.".to_owned()
    } else {
        esc(settings.report_cover_blurb.trim())
    };
    let org = if settings.report_org_name.trim().is_empty() {
        String::new()
    } else {
        format!(
            "<p class=\"cover-org\">{}</p>",
            esc(settings.report_org_name.trim())
        )
    };
    let logo = if settings.report_logo_png_base64.trim().is_empty() {
        String::new()
    } else {
        let compact: String = settings
            .report_logo_png_base64
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        format!(
            "<img class=\"cover-logo\" alt=\"Organization logo\" src=\"data:image/png;base64,{compact}\">"
        )
    };
    format!(
        "<section class=\"cover\">{logo}{org}<p class=\"eyebrow\">Cumo · Attack Surface Mapping</p><h1>{heading}</h1><p class=\"lede\">{title}</p><p>{blurb}</p><p class=\"prepared\">Generated {now} UTC<br>Cumo 0.1.0 · Cuma KURT · AGPL-3.0-only</p></section>",
        now = format_unix(crate::store::now())
    )
}

fn recorded_coverage(db: &ReportSnapshot, tasks: &[&Task]) -> String {
    let mut rows = String::new();
    for task in tasks {
        if task.discovery_mode == "ad" {
            continue;
        }
        let network = db
            .network_coverage
            .get(&task.id)
            .map(String::as_str)
            .unwrap_or("Not recorded");
        let web = crate::web_coverage::summarize(task);
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&task.name),
            network,
            web.state.label()
        ));
    }
    if rows.is_empty() {
        return String::new();
    }
    format!(
        "<section class=\"chapter\"><h2>Recorded scan coverage</h2><table><thead><tr><th>Task</th><th>Network discovery</th><th>Web assessment</th></tr></thead><tbody>{rows}</tbody></table></section>"
    )
}

fn assessment_summary(tasks: &[&Task], web_only: bool) -> String {
    let hosts: usize = tasks
        .iter()
        .map(|task| {
            task.assets
                .iter()
                .filter(|a| !a.host.starts_with("local-link:"))
                .count()
        })
        .sum();
    let (services, matches) = tasks
        .iter()
        .flat_map(|task| &task.assets)
        .flat_map(|asset| &asset.services)
        .filter(|service| !web_only || (service.is_endpoint() && observed_web_service(service)))
        .fold((0, 0), |(services, matches), service| {
            (
                services + usize::from(service.is_endpoint()),
                matches + service.audit.matches.len(),
            )
        });
    let services_label = if web_only {
        "Observed web endpoints"
    } else {
        "Open services"
    };
    let mut findings: Vec<_> = tasks
        .iter()
        .flat_map(|task| {
            if web_only {
                web_report_findings(task)
                    .into_iter()
                    .map(|(finding, _)| finding)
                    .collect::<Vec<_>>()
            } else {
                task.findings.iter().collect::<Vec<_>>()
            }
        })
        .collect();
    let mut counts = [0usize; 5];
    for finding in &findings {
        counts[severity_index(&finding.severity)] += 1;
    }
    let mut highlights = String::new();
    findings.sort_by_key(|finding| severity_index(&finding.severity));
    for finding in findings.iter().take(8) {
        highlights.push_str(&format!(
            "<li><strong>{}</strong> · {}:{} · {}</li>",
            esc(&finding.severity),
            esc(&finding.host),
            finding.port,
            esc(&finding.title)
        ));
    }
    if highlights.is_empty() {
        highlights.push_str("<li>No exposure findings were recorded. This does not establish the absence of vulnerabilities.</li>");
    }
    let open = findings
        .iter()
        .filter(|finding| finding_is_open(&finding.status))
        .count();
    let urgent = findings
        .iter()
        .filter(|finding| finding_is_open(&finding.status) && severity_index(&finding.severity) <= 1)
        .count();
    let verified = findings
        .iter()
        .filter(|finding| is_verified(finding))
        .count();
    let incomplete = tasks
        .iter()
        .filter(|task| {
            !["completed", "imported"].contains(&task.status.as_str()) || task.error.is_some()
        })
        .count();
    let actions = findings
        .iter()
        .filter(|finding| finding_is_open(&finding.status))
        .take(3)
        .map(|finding| {
            format!(
                "<li><strong>{}</strong>: {}</li>",
                esc(&finding.title),
                esc(&finding.recommendation)
            )
        })
        .collect::<String>();
    format!(
        "<section class=\"chapter\"><h2>1. Executive summary</h2><p>The selected assessment records {open} open findings; {urgent} have high or critical severity. {verified} findings use verified evidence classes. Priorities below are derived from recorded observations and require review against the application’s business context.</p><div class=\"stats\"><div><b>{tasks}</b><span>Tasks</span></div><div><b>{hosts}</b><span>Target evidence records</span></div><div><b>{services}</b><span>{services_label}</span></div><div><b>{}</b><span>Findings</span></div><div><b>{matches}</b><span>Accepted credential sets</span></div></div><h3>Findings by severity</h3><table><thead><tr><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Info</th></tr></thead><tbody><tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr></tbody></table><h3>Priority observations</h3><ul>{highlights}</ul><h3>Recommended next actions</h3><ul>{actions}</ul><p class=\"note\">{incomplete} selected tasks are unfinished, interrupted or contain a scan error. Review coverage and limitations before treating this assessment as complete. Automated evidence does not establish full penetration-test coverage.</p></section>",
        findings.len(),
        counts[0],
        counts[1],
        counts[2],
        counts[3],
        counts[4],
        tasks = tasks.len(),
    )
}

fn method(tasks: &[&Task]) -> String {
    let names = tasks
        .iter()
        .map(|task| format!("<li>{} · {}</li>", esc(&task.name), esc(&task.status)))
        .collect::<String>();
    format!(
        "<section class=\"chapter\"><h2>2. Scope and method</h2><p>Cumo probes selected IPv4/IPv6 targets. URL TCP targets retain their scheme, port and path. Optional directed UDP, ICMP echo, mDNS and SSDP probes produce separate evidence. IPv6 discovery uses socket connections. Pcap mode sends rate-limited SYN probes and continues with socket connections when a raw socket is unavailable. Deep analysis reads a banner, records identification evidence, runs unauthenticated exposure checks and captures HTTP or HTTPS pages. Credential auditing, when enabled on a task, attempts only the selected bounded authentication checks. Nuclei, when selected, evaluates web templates and reports matcher observations rather than automatically confirmed exploitability. Its request counts, diagnostic counts and partial/failure status are included per task.</p><ul>{names}</ul></section>"
    )
}

fn task_section(db: &ReportSnapshot, task: &Task) -> String {
    let rules = match &task.rule_ids {
        Some(ids) if ids.is_empty() => "No exposure rules selected".to_owned(),
        Some(ids) => esc(&ids.join(", ")),
        None => "All executable exposure rules".to_owned(),
    };
    let audit = if task.audit.enabled {
        format!(
            "Enabled · {} profile · source {} · protocols {} · maximum {} attempts · delay {} ms · HTTP path {} · domain {}",
            esc(&task.audit.safety_profile),
            esc(&task.audit.dictionary_source),
            if task.audit.protocols.is_empty() {
                "detected services".to_owned()
            } else {
                esc(&task.audit.protocols.join(", "))
            },
            task.audit.max_attempts,
            task.audit.delay_ms,
            esc(&task.audit.http_path),
            if task.audit.domain.is_empty() {
                "not set".to_owned()
            } else {
                esc(&task.audit.domain)
            }
        )
    } else {
        "Disabled".to_owned()
    };
    let mut services = String::new();
    if !task
        .assets
        .iter()
        .any(|asset| asset.services.iter().any(|service| service.is_endpoint()))
    {
        services.push_str("<p>No open TCP services were recorded.</p>");
    } else {
        services.push_str("<table><thead><tr><th>Host</th><th>Port</th><th>Service</th><th>Basis</th><th>Product</th><th>Findings</th></tr></thead><tbody>");
        for asset in &task.assets {
            for service in asset.services.iter().filter(|s| s.is_endpoint()) {
                let product = [
                    service.fingerprint.vendor.as_deref().unwrap_or(""),
                    service.fingerprint.product.as_deref().unwrap_or(""),
                    service.fingerprint.version.as_deref().unwrap_or(""),
                ]
                .into_iter()
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
                let count = task
                    .findings
                    .iter()
                    .filter(|finding| finding.host == asset.host && finding.port == service.port)
                    .count();
                services.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    esc(&asset.host),
                    service.port,
                    esc(&service.name),
                    esc(&service.basis),
                    esc(if product.is_empty() {
                        "Unknown"
                    } else {
                        &product
                    }),
                    count
                ));
            }
        }
        services.push_str("</tbody></table>");
    }
    let mut findings = String::new();
    if task.findings.is_empty() {
        findings.push_str("<p>No exposure findings were recorded for this task.</p>");
    }
    let mut ordered: Vec<_> = task.findings.iter().collect();
    ordered.sort_by_key(|finding| severity_index(&finding.severity));
    for finding in ordered {
        findings.push_str(&pentest_finding(task, finding, true));
    }
    let mut hosts = String::new();
    for asset in &task.assets {
        hosts.push_str(&format!(
            "<article class=\"host\"><h3>{}</h3><p><strong>Tags:</strong> {}<br><strong>Notes:</strong> {}</p>",
            esc(&asset.host),
            esc(if asset.tags.is_empty() { "None" } else { &asset.tags }),
            esc(if asset.notes.is_empty() { "None" } else { &asset.notes })
        ));
        if asset.discovery.address.is_some()
            || !asset.discovery.host_checks.is_empty()
            || asset.host.starts_with("local-link:")
        {
            hosts.push_str(&format!(
                "<h4>Advanced discovery</h4><pre>{}</pre>",
                esc(&serde_json::to_string_pretty(&asset.discovery).unwrap_or_default())
            ));
        }
        for service in asset.services.iter().filter(|s| s.is_endpoint()) {
            hosts.push_str(&service_detail(db, service));
        }
        for legacy in asset.services.iter().filter(|s| s.port == 0) {
            hosts.push_str(&format!(
                "<h4>Legacy host/link observations</h4><pre>{}</pre>",
                esc(
                    &serde_json::to_string_pretty(&legacy.fingerprint.protocol_checks)
                        .unwrap_or_default()
                )
            ));
        }
        hosts.push_str("</article>");
    }
    format!(
        "<section class=\"chapter\"><h2>Task · {name}</h2><table class=\"facts\"><tbody><tr><th>Identifier</th><td>{id}</td></tr><tr><th>Status</th><td>{status}</td></tr><tr><th>Progress</th><td>{checked} / {total} · {phase}</td></tr><tr><th>Created</th><td>{created}</td></tr><tr><th>Scheduled</th><td>{scheduled}</td></tr><tr><th>Finished</th><td>{finished}</td></tr><tr><th>Targets</th><td><pre>{targets}</pre></td></tr><tr><th>Exclusions</th><td><pre>{exclusions}</pre></td></tr><tr><th>TCP ports</th><td><pre>{ports}</pre></td></tr><tr><th>Advanced discovery options</th><td><pre>{advanced}</pre></td></tr><tr><th>Discovery</th><td>{mode} · random scan IP {random} · deep analysis {deep}</td></tr><tr><th>Vulnerability analysis</th><td>{assessments}</td></tr><tr><th>Exposure rules</th><td>{rules}</td></tr><tr><th>Credential auditing</th><td>{audit}</td></tr><tr><th>Nuclei web assessment</th><td><pre>{nuclei}</pre></td></tr><tr><th>Scan error</th><td>{error}</td></tr></tbody></table><h3>Service inventory</h3>{services}<h3>Exposure findings</h3>{findings}<h3>Host and service evidence</h3>{hosts}</section>",
        name = esc(&task.name),
        id = esc(&task.id),
        status = esc(&task.status),
        checked = task.checked,
        total = task.total,
        phase = esc(if task.phase.is_empty() {
            "discovery"
        } else {
            &task.phase
        }),
        created = format_unix(task.created_at),
        scheduled = if task.scheduled_at == 0 {
            "Not scheduled".to_owned()
        } else {
            format_unix(task.scheduled_at)
        },
        finished = task
            .finished_at
            .map(format_unix)
            .unwrap_or_else(|| "Not finished".into()),
        targets = esc(&task.targets),
        exclusions = esc(if task.exclusions.is_empty() {
            "None"
        } else {
            &task.exclusions
        }),
        ports = esc(if task.advanced.tcp {
            &task.ports
        } else {
            "TCP discovery disabled"
        }),
        advanced = esc(&bounded(&advanced_report_config(&task.advanced), 4000)),
        mode = esc(if task.discovery_mode.is_empty() {
            "Not started"
        } else {
            &task.discovery_mode
        }),
        random = on_off(task.random_scan_ip),
        deep = on_off(task.deep_analysis),
        assessments = on_off(task.assessments),
        nuclei = esc(&serde_json::to_string_pretty(&task.nuclei_report).unwrap_or_default()),
        error = esc(task.error.as_deref().unwrap_or("None")),
    )
}

// The technical report is the evidence-of-record, so API catalog observations,
// browser state events and hash routes must stay readable. The raw dump is kept
// but bounded: a large workspace must not produce an unbounded document, and a
// truncated block says so explicitly instead of silently losing detail.
const WEB_SCAN_EVIDENCE_LIMIT: usize = 24_000;

fn web_scan_summary(reports: &[crate::web_scanner::Report]) -> String {
    if reports.is_empty() {
        return "<p>No native web scan report was retained for this service.</p>".to_owned();
    }
    let mut rows = String::new();
    for report in reports {
        let limitations = if report.limitations.is_empty() {
            "None recorded".to_owned()
        } else {
            report.limitations.join("; ")
        };
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&report.origin),
            esc(&report.status),
            report.requests,
            report.bytes,
            report.blocked,
            report.pages.len(),
            report.exchanges.len(),
            esc(&limitations),
        ));
    }
    // The body is the largest field and is rendered once, in the HTTP evidence
    // appendix (keyed by hash). Keeping it here too doubled the document size and
    // made "seen once" evidence auditing harder, so the block points at the
    // appendix instead of repeating the body.
    let has_bodies = reports
        .iter()
        .any(|report| report.exchanges.iter().any(|e| !e.response_body.is_empty()));
    let evidence = if has_bodies {
        // Clone only when a body actually has to be replaced; otherwise serialise
        // the borrowed reports and skip copying every page and exchange.
        let mut evidence_reports = reports.to_vec();
        for report in &mut evidence_reports {
            for exchange in &mut report.exchanges {
                if !exchange.response_body.is_empty() {
                    exchange.response_body =
                        "[body retained; see the HTTP evidence appendix]".to_owned();
                }
            }
        }
        serde_json::to_string_pretty(&evidence_reports).unwrap_or_default()
    } else {
        serde_json::to_string_pretty(reports).unwrap_or_default()
    };
    let (bounded_evidence, evidence_truncated) =
        bounded_with_flag(&evidence, WEB_SCAN_EVIDENCE_LIMIT);
    let note = if evidence_truncated {
        format!(
            "<p class=\"warn\">Recorded evidence for this service is bounded to {WEB_SCAN_EVIDENCE_LIMIT} characters; the remainder is omitted from this document. Request and response pairs remain in the HTTP evidence appendix.</p>"
        )
    } else {
        "<p class=\"note\">Recorded evidence. Request and response pairs also appear in the HTTP evidence appendix.</p>"
            .to_owned()
    };
    format!(
        "<table><thead><tr><th>Origin</th><th>Status</th><th>Requests</th><th>Bytes</th><th>Blocked</th><th>Pages</th><th>Exchanges</th><th>Limitations</th></tr></thead><tbody>{rows}</tbody></table>{note}<pre class=\"web-scan-evidence\">{}</pre>",
        esc(&bounded_evidence)
    )
}

fn service_detail(db: &ReportSnapshot, service: &crate::model::Service) -> String {
    let fingerprint = &service.fingerprint;
    let product = [
        fingerprint.vendor.as_deref().unwrap_or(""),
        fingerprint.product.as_deref().unwrap_or(""),
        fingerprint.version.as_deref().unwrap_or(""),
    ]
    .into_iter()
    .filter(|part| !part.is_empty())
    .collect::<Vec<_>>()
    .join(" ");
    let technologies = if fingerprint.technologies.is_empty() {
        "<p>No supported technology signature was observed.</p>".to_owned()
    } else {
        fingerprint
            .technologies
            .iter()
            .map(|technology| {
                format!(
                    "<p><strong>{} {}</strong></p><pre>{}</pre>",
                    esc(&technology.name),
                    esc(technology.version.as_deref().unwrap_or("")),
                    esc(&technology.evidence)
                )
            })
            .collect()
    };
    let identification = fingerprint
        .evidence
        .iter()
        .map(|item| format!("<pre>{}</pre>", esc(item)))
        .collect::<String>();
    let errors = fingerprint
        .errors
        .iter()
        .map(|item| format!("<p class=\"warn\">{}</p>", esc(item)))
        .collect::<String>();
    let observations = if service.exposure_observations.is_empty() {
        "<p>No exposure probe marker was recorded on this service.</p>".to_owned()
    } else {
        service
            .exposure_observations
            .iter()
            .map(|observation| {
                format!(
                    "<p><strong>{}</strong> · {} {} · HTTP {} · markers {}</p><p>Probe: {} · prefix {}</p>",
                    esc(&observation.kind),
                    esc(&observation.scheme),
                    esc(&observation.path),
                    observation.status_code,
                    esc(&observation.markers.join(", ")),
                    esc(&observation.probe),
                    esc(&observation.hex_prefix)
                )
            })
            .collect()
    };
    let matches = if service.audit.matches.is_empty() {
        "<p>No credential set was accepted.</p>".to_owned()
    } else {
        service
            .audit
            .matches
            .iter()
            .map(|matched| {
                let username = if matched.username.is_empty() {
                    "password entry"
                } else {
                    &matched.username
                };
                format!(
                    "<li>{} · {} · password-list index {} · profile {}</li>",
                    esc(&matched.protocol),
                    esc(username),
                    matched.password_index + 1,
                    esc(matched
                        .factory_profile
                        .as_deref()
                        .or(matched.dictionary_profile.as_deref())
                        .unwrap_or("custom list"))
                )
            })
            .collect::<String>()
    };
    let audit_errors = service
        .audit
        .errors
        .iter()
        .map(|error| format!("<p class=\"warn\">{}</p>", esc(error)))
        .collect::<String>();
    let mut pages = String::new();
    if service.web_pages.is_empty() {
        pages.push_str("<p>No HTTP or HTTPS response was recorded.</p>");
    }
    for page in &service.web_pages {
        let image = page
            .screenshot
            .as_deref()
            .and_then(|name| db.read_screenshot(name).ok())
            .map(|bytes| {
                format!(
                    "<img alt=\"Captured web interface\" src=\"data:image/png;base64,{}\">",
                    base64(&bytes)
                )
            })
            .unwrap_or_default();
        let capture_error = page
            .screenshot_error
            .as_deref()
            .map(|error| format!("<p class=\"warn\">Screenshot: {}</p>", esc(error)))
            .unwrap_or_default();
        pages.push_str(&format!(
            "<div class=\"page\"><p><strong>{}</strong><br>HTTP {} · {} · {}</p>{image}{capture_error}</div>",
            esc(&page.url),
            page.status_code,
            esc(&page.content_type),
            esc(if page.title.is_empty() { "Untitled" } else { &page.title })
        ));
    }
    let probe_error = service
        .web_probe_error
        .as_deref()
        .map(|error| format!("<p class=\"warn\">{}</p>", esc(error)))
        .unwrap_or_default();
    format!(
        "<section class=\"service\"><h4>TCP {port} · {name}</h4><p><strong>Identification basis:</strong> {basis}</p><pre>{evidence}</pre>{probe_error}<p><strong>Verified service:</strong> {verified}<br><strong>Software:</strong> {product}<br><strong>Operating system:</strong> {os}<br><strong>Hostname:</strong> {hostname}<br><strong>MAC / interface registrant:</strong> {mac}</p><h5>Advanced identity evidence</h5><pre>{advanced_identity}</pre><h5>Technologies</h5>{technologies}<h5>Identification evidence</h5>{identification}{errors}<h5>Exposure probe observations</h5>{observations}<h5>Credential audit</h5><p>{attempts} attempts · {accepted} accepted sets</p><ul>{matches}</ul>{audit_errors}<h5>Web scan summary</h5>{web_scans}<h5>Web interfaces</h5>{pages}</section>",
        port = service.port,
        name = esc(&service.name),
        basis = esc(&service.basis),
        evidence = esc(&service.evidence),
        advanced_identity=esc(&serde_json::json!({"service_detection":fingerprint.service_detection,"tcp_stack":fingerprint.tcp_stack,"protocol_checks":fingerprint.protocol_checks,"identity_evidence":fingerprint.identity_evidence,"os_hints":fingerprint.os_hints,"cdn_waf":fingerprint.edge_services,"web_feature_ids":fingerprint.web_fids,"safe_observation":fingerprint.safe_observation,"inventory_checks":fingerprint.inventory_checks}).to_string()),
        web_scans = web_scan_summary(&fingerprint.web_scans),
        verified = esc(fingerprint.service_name.as_deref().unwrap_or("Unknown")),
        product = esc(if product.is_empty() {
            "Unknown"
        } else {
            &product
        }),
        os = esc(fingerprint.operating_system.as_deref().unwrap_or("Unknown")),
        hostname = esc(fingerprint.hostname.as_deref().unwrap_or("Unknown")),
        mac = esc(
            &match (&fingerprint.mac_address, &fingerprint.hardware_vendor) {
                (Some(mac), Some(vendor)) => format!("{mac} · {vendor}"),
                (Some(mac), None) => mac.clone(),
                (None, Some(vendor)) => vendor.clone(),
                (None, None) => "Unknown".into(),
            }
        ),
        attempts = service.audit.attempts,
        accepted = service.audit.matches.len(),
    )
}

fn activity(db: &ReportSnapshot, tasks: Option<&[&Task]>) -> String {
    if db.workspace.events.is_empty() {
        return "<section class=\"chapter\"><h2>Activity appendix</h2><p>No workspace events were recorded.</p></section>".into();
    }
    const ACTIVITY_LIMIT: usize = 300;
    let matching: Vec<_> = db
        .workspace
        .events
        .iter()
        .rev()
        .filter(|event| {
            tasks.is_none_or(|tasks| {
                tasks
                    .iter()
                    .any(|task| crate::task_log::belongs(&event.message, &task.id))
            })
        })
        .collect();
    let rows = matching
        .iter()
        .take(ACTIVITY_LIMIT)
        .map(|event| {
            format!(
                "<tr><td>{}</td><td>{}</td></tr>",
                format_unix(event.timestamp),
                esc(&event.message)
            )
        })
        .collect::<String>();
    let note = if matching.len() > ACTIVITY_LIMIT {
        format!(
            "<p class=\"warn\">This appendix shows the latest {ACTIVITY_LIMIT} of {} events.</p>",
            matching.len()
        )
    } else {
        String::new()
    };
    format!(
        "<section class=\"chapter\"><h2>Activity appendix</h2><p>The latest events within the report scope, newest first. Dictionary row text is not written to this log.</p>{note}<table><thead><tr><th>Time (UTC)</th><th>Event</th></tr></thead><tbody>{rows}</tbody></table></section>"
    )
}

fn on_off(value: bool) -> &'static str {
    if value { "on" } else { "off" }
}

fn severity_class(value: &str) -> &'static str {
    match value.trim().to_ascii_lowercase().as_str() {
        "critical" => "critical",
        "high" => "high",
        "medium" => "medium",
        "low" => "low",
        "info" => "info",
        _ => "info",
    }
}

fn esc(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            // Whitespace controls are meaningful inside <pre> evidence blocks.
            '\n' | '\r' | '\t' => escaped.push(character),
            // Imported evidence must not smuggle control bytes into the document.
            control if control.is_control() => escaped.push(' '),
            other => escaped.push(other),
        }
    }
    escaped
}

fn format_unix(seconds: u64) -> String {
    crate::time_format::unix_utc(seconds)
}

fn base64(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let value = match chunk {
            [a, b, c] => ((*a as u32) << 16) | ((*b as u32) << 8) | (*c as u32),
            [a, b] => ((*a as u32) << 16) | ((*b as u32) << 8),
            [a] => (*a as u32) << 16,
            _ => 0,
        };
        out.push(TABLE[((value >> 18) & 63) as usize] as char);
        out.push(TABLE[((value >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((value >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(value & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

const STYLE: &str = r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:"><title>Cumo · Security assessment report</title><style>
body{margin:0;color:#1d2b26;font:12.5px/1.55 "Segoe UI",sans-serif;background:#fff}
h1,h2,h3,h4,h5,p{margin:0 0 10px}h1{font-size:34px;line-height:1.15;letter-spacing:-.4px}h2{font-size:20px;margin-top:4px;padding-bottom:6px;border-bottom:2px solid #167861}h3{font-size:16px;margin-top:18px}h4{font-size:14px;margin-top:14px}h5{font-size:12px;margin-top:12px;color:#31584b}
.cover{min-height:250mm;padding:18mm 8mm;background:#fff;color:#152d26;border-top:5px solid #167861;border-bottom:1px solid #c7d5ce;page-break-after:always}.cover-logo{display:block;max-height:28mm;max-width:70mm;margin:0 0 10mm;object-fit:contain}.cover-org{font-size:16px;font-weight:650;margin:0 0 8mm;color:#496258}
.cover .lede,.cover p:not(.eyebrow):not(.prepared){max-width:130mm;color:#496258}.eyebrow{letter-spacing:.16em;text-transform:uppercase;font-size:11px;color:#496258}
.prepared{margin-top:28mm;color:#23483c!important}.chapter{page-break-before:always}
table{width:100%;border-collapse:collapse;margin:8px 0 16px}th,td{border:1px solid #d5e2db;padding:6px 8px;vertical-align:top;text-align:left}th{background:#eef6f2;font-weight:650}
.facts th{width:28%;background:#f7faf8}.stats{display:flex;gap:8px;margin:12px 0}.stats div{flex:1;border:1px solid #d5e2db;border-top:3px solid #167861;padding:8px}.stats b{display:block;font-size:18px}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f4f7f5;border:1px solid #e1ebe6;padding:8px;font:10.5px/1.45 ui-monospace,monospace}
.note,.warn{background:#f3f8f5;border-left:3px solid #167861;padding:8px 10px}.warn{border-color:#a15c12;background:#fff8f0}
.card,.service,.host{break-inside:avoid;margin:10px 0 14px}.severity{display:inline-block;padding:1px 6px;border-radius:99px;color:#fff;font-size:10px;text-transform:uppercase}
.critical{background:#8d1d18}.high{background:#b45309}.medium{background:#a16207}.low{background:#3f6212}.info{background:#1d4e89}
img{display:block;width:100%;max-height:150mm;object-fit:contain;border:1px solid #d5e2db;margin:8px 0}
ul{margin-top:0} 

@page{size:A4;margin:18mm 14mm}
body{max-width:1080px;margin:auto;padding:36px 44px;font:14px/1.65 "Segoe UI",sans-serif}
.cover{min-height:235mm;box-sizing:border-box;display:flex;flex-direction:column;justify-content:center;position:relative;padding:28mm 8mm}
.cover:before{content:"CONFIDENTIAL / ASSESSMENT RECORD";position:absolute;top:12mm;left:8mm;font:10px ui-monospace,monospace;letter-spacing:.12em;color:#496258}
.cover h1{font-size:44px;max-width:145mm}.cover .lede{font-size:21px;color:#152d26}.prepared{font-size:12px}
.report-contents{padding:24px 0 32px;border-bottom:1px solid #c7d5ce}.report-contents ol{columns:2;column-gap:28px;padding-left:22px}.report-contents li{break-inside:avoid;padding:4px 0}.report-contents a{color:#155e48;text-decoration:none}
h2,h3,h4,h5{break-after:avoid}thead{display:table-header-group}tr{break-inside:avoid}td,th{overflow-wrap:anywhere}table{table-layout:fixed;font-size:12px}a{color:#155e48;overflow-wrap:anywhere}
.card,.host,.service{break-inside:auto}.finding-detail{border-top:2px solid #152d26;padding-top:18px;margin:24px 0;break-before:page}.finding-detail h3{font-size:21px}.finding-detail .facts{margin-top:18px}.finding-id{font:11px ui-monospace,monospace;color:#496258;overflow-wrap:anywhere}
.http-exchange{border-top:1px solid #c7d5ce;padding-top:14px;margin-top:18px;break-inside:auto}.http-exchange pre{font-size:11px;line-height:1.5;word-break:break-word;max-height:none;overflow:visible}.evidence-hash{font:10px ui-monospace,monospace;overflow-wrap:anywhere}.severity{border-radius:2px}.note,.warn{font-size:12px}.stats{flex-wrap:wrap}.stats div{min-width:90px}
@media(max-width:700px){body{padding:20px}.cover{min-height:80vh;padding:60px 12px}.cover h1{font-size:32px}.report-contents ol{columns:1}.stats{display:grid;grid-template-columns:1fr 1fr}}
@media print{body{max-width:none;margin:0;padding:0;font-size:10pt;line-height:1.5}.cover h1{font-size:34pt}.cover{min-height:235mm}.report-contents{page-break-after:always}pre{font-size:8pt}.report-contents a{color:inherit}.finding-detail{break-before:page}a{text-decoration:none}}
</style></head><body>"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::*;
    use std::fs;
    use std::sync::{Arc, Mutex};

    #[test]
    fn percent_decode_handles_trailing_and_rejects_signed_escapes() {
        assert_eq!(percent_decode("a%41").unwrap(), "aA");
        assert_eq!(percent_decode("a+b").unwrap(), "a b");
        assert_eq!(percent_decode("%4").unwrap(), "%4");
        assert!(percent_decode("%+1").is_err());
        assert!(percent_decode("%zz").is_err());
    }

    fn snapshot(db: &Store) -> ReportSnapshot {
        ReportSnapshot::from_store(db, &[], true).unwrap()
    }

    fn provider_key_export_fixture() -> (SharedStore, PathBuf, String) {
        let directory = std::env::temp_dir().join(crate::operations::id("provider-export-audit"));
        let store = Arc::new(Mutex::new(Store::open(&directory).unwrap()));
        let canary = "CANARY".repeat(4);
        let mut task = empty_task();
        task.advanced.external_service_queries = true;
        task.advanced.extended_checks = true;
        task.advanced.external_service_endpoint = "http://127.0.0.1/provider/{ip}".into();
        task.advanced.external_service_api_key = canary.clone();
        crate::advanced::validate(&task.advanced).unwrap();
        store.lock().unwrap().workspace.tasks.push(task);
        (store, directory, canary)
    }

    #[test]
    fn provider_key_is_omitted_from_html_configuration() {
        let (store, directory, canary) = provider_key_export_fixture();
        let html = html_report(&store, "/api/report.html?tasks=task-1").unwrap();
        assert!(
            html.contains("Example assessment"),
            "live task render positive control"
        );
        assert!(
            html.contains("http://127.0.0.1/provider/{ip}"),
            "ordinary configuration remains"
        );
        assert_eq!(
            store.lock().unwrap().workspace.tasks[0]
                .advanced
                .external_service_api_key,
            canary,
            "export must not change runtime credentials"
        );
        let leaked = html.contains(&canary);
        let _ = fs::remove_dir_all(directory);
        assert!(!leaked, "provider API key leaked into operator-facing HTML");
    }

    #[test]
    fn provider_key_is_omitted_from_json_export() {
        let (store, directory, canary) = provider_key_export_fixture();
        let export = crate::api::dispatch(&store, "GET", "/api/export", b"").unwrap();
        assert_eq!(
            export["tasks"][0]["name"], "Example assessment",
            "live task export positive control"
        );
        assert_eq!(
            export["tasks"][0]["advanced"]["external_service_endpoint"],
            "http://127.0.0.1/provider/{ip}"
        );
        assert_eq!(
            store.lock().unwrap().workspace.tasks[0]
                .advanced
                .external_service_api_key,
            canary,
            "export must not change runtime credentials"
        );
        let leaked = serde_json::to_string(&export).unwrap().contains(&canary);
        let _ = fs::remove_dir_all(directory);
        assert!(
            !leaked,
            "provider API key leaked into versioned JSON export"
        );
    }

    #[test]
    fn provider_export_preserves_schema_and_decodes_without_credentials() {
        let (store, directory, canary) = provider_key_export_fixture();
        let export = crate::api::dispatch(&store, "GET", "/api/export", b"").unwrap();
        let exported = &export["tasks"][0]["advanced"];
        assert_eq!(
            exported["external_service_api_key"], "",
            "preserve the existing field as an empty credential"
        );
        let mut expected =
            serde_json::to_value(&store.lock().unwrap().workspace.tasks[0].advanced).unwrap();
        expected["external_service_api_key"] = serde_json::json!("");
        assert_eq!(
            exported, &expected,
            "every ordinary option remains unchanged"
        );
        let decoded: Task = serde_json::from_value(export["tasks"][0].clone()).unwrap();
        crate::advanced::validate(&decoded.advanced).unwrap();
        assert!(decoded.advanced.external_service_api_key.is_empty());
        assert!(decoded.advanced.external_service_queries);
        assert_eq!(
            store.lock().unwrap().workspace.tasks[0]
                .advanced
                .external_service_api_key,
            canary
        );
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn completed_web_task_with_no_engine_evidence_stays_unassessed_in_html() {
        let mut task = empty_task();
        task.web_scan = true;
        task.advanced.web_scanner.enabled = true;
        let html = web_discovery_coverage(&[&task]);
        assert!(html.contains("Coverage unassessed"));
        assert!(html.contains("No family execution ledger"));
        assert!(!html.contains("Selected assessment completed"));
    }

    #[test]
    fn family_coverage_row_budget_is_global_across_tasks() {
        let mut first = web_task();
        first.status = "completed".into();
        let report = first.assets[0].services[0].fingerprint.web_scans[0].clone();
        first.assets[0].services[0].fingerprint.web_scans = vec![report; 20];
        let mut second = first.clone();
        second.name = "Second selected task".into();
        let html = web_discovery_coverage(&[&first, &second]);
        assert!(html.matches("<tr>").count() <= 257);
        assert_eq!(html.matches("Family coverage table shows").count(), 1);
        assert!(html.contains("Family coverage table shows 256 of "));
        assert!(html.contains("rows are omitted"));
        assert!(html.contains("report-wide row limit is already exhausted"));
    }

    #[test]
    fn bounded_reports_truncation_exactly_at_the_limit() {
        // The marker makes a truncated string longer than the input, so a caller that
        // compares lengths can claim truncation for an input that fits exactly.
        let exact = "ğ".repeat(32);
        let (text, truncated) = bounded_with_flag(&exact, 32);
        assert!(!truncated, "an input of exactly the limit is not truncated");
        assert_eq!(text, exact);

        let over = "ğ".repeat(33);
        let (text, truncated) = bounded_with_flag(&over, 32);
        assert!(truncated);
        assert!(text.ends_with(" … (truncated)"));
        // The marker must not smuggle a longer payload than the limit.
        assert_eq!(text.chars().take(32).count(), 32);
    }

    #[test]
    fn web_scan_evidence_states_truncation_only_when_it_truncates() {
        // The truncation marker is appended after the cut, so a document whose
        // serialised evidence lands in (limit, limit + marker] is *shorter* after
        // truncation than before it. A caller that infers truncation from lengths
        // therefore reports nothing for exactly that window. Size the fixture into
        // that window instead of relying on incidental JSON overhead.
        let directory = std::env::temp_dir().join(crate::operations::id("cumo-web-evidence-bound"));
        let mut db = Store::open(&directory).unwrap();
        let mut task = empty_task();
        let mut report_value = serde_json::json!({
            "version": 5,
            "assessed_at": 0,
            "origin": "https://203.0.113.10:443",
            "root": "/",
            "status": "complete",
            "requests": 2,
            "bytes": 128,
            "blocked": 0,
            "pages": [],
            "surfaces": [],
            "limitations": []
        });
        // Pretty-printing adds quotes, commas and indentation around the value, so
        // the serialised length is not `baseline + padding`. Measure the slope from
        // two samples and solve for the padding that lands just over the limit.
        let mut serialised_len = |padding: usize| {
            report_value["limitations"] = serde_json::json!(["x".repeat(padding)]);
            let report: crate::web_scanner::Report =
                serde_json::from_value(report_value.clone()).unwrap();
            serde_json::to_string_pretty(&[report]).unwrap().len()
        };
        let first = serialised_len(1);
        let slope = serialised_len(2) - first;
        assert!(slope > 0, "padding must affect the serialised length");
        // Truncation replaces the tail with a marker, so an input of up to
        // `limit + marker` characters ends up no longer than the limit and a
        // length comparison reports nothing. Aim 4 characters into that window.
        let target = WEB_SCAN_EVIDENCE_LIMIT + 4;
        let padding = 1 + target.saturating_sub(first) / slope;
        let excess = serialised_len(padding).saturating_sub(WEB_SCAN_EVIDENCE_LIMIT);
        assert!(
            (1..=14).contains(&excess),
            "fixture must sit inside the silent-truncation window, got {excess}"
        );
        let mut service: crate::model::Service = serde_json::from_value(serde_json::json!({
            "port": 443,
            "protocol": "tcp",
            "name": "HTTPS",
            "basis": "probe",
            "evidence": "tls banner"
        }))
        .unwrap();
        service
            .fingerprint
            .web_scans
            .push(serde_json::from_value(report_value).unwrap());
        task.assets.push(crate::model::Asset {
            host: "203.0.113.10".into(),
            services: vec![service],
            notes: String::new(),
            tags: String::new(),
            discovery: Default::default(),
        });
        db.workspace.tasks.push(task);
        let html = render_html(&snapshot(&db), "/api/report.html?template=technical").unwrap();
        assert!(
            html.contains("is bounded to"),
            "evidence that exceeds the limit must say it was truncated"
        );
        drop(db);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn small_web_scan_evidence_does_not_warn_about_truncation() {
        let directory = std::env::temp_dir().join(crate::operations::id("cumo-web-evidence-small"));
        let mut db = Store::open(&directory).unwrap();
        let mut task = empty_task();
        let mut service: crate::model::Service = serde_json::from_value(serde_json::json!({
            "port": 443,
            "protocol": "tcp",
            "name": "HTTPS",
            "basis": "probe",
            "evidence": "tls banner"
        }))
        .unwrap();
        service.fingerprint.web_scans.push(
            serde_json::from_value(serde_json::json!({
                "version": 5,
                "assessed_at": 0,
                "origin": "https://203.0.113.10:443",
                "root": "/",
                "status": "complete",
                "requests": 2,
                "bytes": 128,
                "blocked": 0,
                "pages": [],
                "surfaces": [],
                "limitations": []
            }))
            .unwrap(),
        );
        task.assets.push(crate::model::Asset {
            host: "203.0.113.10".into(),
            services: vec![service],
            notes: String::new(),
            tags: String::new(),
            discovery: Default::default(),
        });
        db.workspace.tasks.push(task);
        let html = render_html(&snapshot(&db), "/api/report.html?template=technical").unwrap();
        assert!(
            !html.contains("is bounded to"),
            "a small report must not warn about truncation"
        );
        assert!(html.contains("Recorded evidence."));
        drop(db);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn esc_escapes_markup_and_strips_control_bytes() {
        let escaped = esc("<script>alert('x') & \"y\"\u{7}</script>");
        assert_eq!(
            escaped,
            "&lt;script&gt;alert(&#39;x&#39;) &amp; &quot;y&quot; &lt;/script&gt;"
        );
        assert!(!escaped.contains('\u{7}'));
        assert_eq!(esc("line\nnext\tcell\r"), "line\nnext\tcell\r");
    }

    #[test]
    fn report_coverage_retains_engine_outcome_and_never_turns_omissions_into_a_pass() {
        let mut task = web_task();
        task.status = "completed".into();
        task.advanced.web_scanner.enabled = true;
        task.advanced.web_scanner.redirect_checks = true;
        task.assets[0].services[0].fingerprint.web_scans[0].status = "limited".into();
        let before = serde_json::to_value(&task).unwrap();
        let html = web_discovery_coverage(&[&task]);
        assert!(html.contains("Partial coverage"));
        assert!(html.contains("redirect"));
        assert!(html.contains("Not assessed"));
        assert!(html.contains("zero findings do not prove"));
        assert!(!html.contains("Selected assessment completed"));
        assert_eq!(serde_json::to_value(&task).unwrap(), before);
        let report = task.assets[0].services[0].fingerprint.web_scans[0].clone();
        task.assets[0].services[0].fingerprint.web_scans = vec![report; 20];
        let bounded = web_discovery_coverage(&[&task]);
        assert!(bounded.contains("Family coverage table shows 256"));
        assert!(bounded.matches("<tr>").count() <= 257);
    }

    #[test]
    fn report_includes_evidence_and_omits_passwords() {
        let directory =
            std::env::temp_dir().join(format!("cumo-report-html-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        let store = Arc::new(Mutex::new(Store::open(&directory).unwrap()));
        {
            let mut db = store.lock().unwrap();
            let mut task = empty_task();
            task.audit.passwords.push("secret-report-value".into());
            task.findings.push(Finding {
                id: "f1".into(),
                host: "203.0.113.10".into(),
                port: 80,
                title: "Example <exposure>".into(),
                severity: "high".into(),
                evidence: "marker-one".into(),
                recommendation: "Restrict access.".into(),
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
            });
            task.advanced.tcp = false;
            task.advanced.upnp = true;
            task.assets.push(Asset {
                host: "::1".into(),
                services: vec![],
                notes: String::new(),
                tags: String::new(),
                discovery: crate::advanced::Report {
                    host_checks: vec![],
                    identity_evidence: vec![],
                    address: Some("::1".into()),
                    ping: None,
                    liveness: None,
                    udp: vec![crate::advanced::UdpObservation {
                        port: 1900,
                        status: "responded".into(),
                        protocol: "SSDP / UPnP".into(),
                        evidence: "<script>untrusted-advertisement</script>".into(),
                        records: vec![],
                    }],
                    os_fingerprint: None,
                    network_path: None,
                    neighbor: None,
                },
            });
            db.workspace.tasks.push(task);
            db.workspace.events.push(Event {
                timestamp: 0,
                message: "Task task-1: Scan continued in socket mode".into(),
            });
        }
        let html = html_report(&store, "/api/report.html?tasks=task-1").unwrap();
        assert!(html.contains("Penetration testing assessment"));
        assert!(html.contains("Example &lt;exposure&gt;"));
        assert!(html.contains("marker-one"));
        assert!(html.contains("SSDP / UPnP"));
        assert!(html.contains("TCP discovery disabled"));
        assert!(html.contains("&lt;script&gt;untrusted-advertisement&lt;/script&gt;"));
        assert!(!html.contains("<script>untrusted-advertisement"));
        assert!(html.contains("Restrict access."));
        assert!(html.contains("Scan continued in socket mode"));
        assert!(html.contains("1970-01-01"));
        assert!(!html.contains("secret-report-value"));
        assert!(html_report(&store, "/api/report.html?tasks=missing").is_err());
        let executive =
            html_report(&store, "/api/report.html?tasks=task-1&template=executive").unwrap();
        assert!(executive.contains("Penetration testing assessment"));
        assert!(!executive.contains("Activity appendix"));
        let remediation =
            html_report(&store, "/api/report.html?tasks=task-1&template=remediation").unwrap();
        assert!(remediation.contains("Remediation plan"));
        assert!(remediation.contains("Example &lt;exposure&gt;"));
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn report_snapshot_renders_referenced_screenshots_without_the_store() {
        let directory = std::env::temp_dir().join(crate::operations::id("cumo-report-snapshot"));
        let _ = fs::remove_dir_all(&directory);
        let store = Arc::new(Mutex::new(Store::open(&directory).unwrap()));
        {
            let mut db = store.lock().unwrap();
            let mut task = web_task();
            task.assets[0].services[0].web_pages[0].screenshot = Some("shot.png".into());
            db.workspace.tasks.push(task);
        }
        fs::create_dir_all(directory.join("screenshots")).unwrap();
        // Minimal fixture bytes: only the PNG signature is validated.
        fs::write(
            directory.join("screenshots").join("shot.png"),
            b"\x89PNG\r\n\x1a\nfixture",
        )
        .unwrap();
        fs::write(
            directory.join("screenshots").join("unreferenced.png"),
            b"\x89PNG\r\n\x1a\nfixture",
        )
        .unwrap();
        // The technical template renders per-service details, including screenshots.
        let path = "/api/report.html?tasks=task-1";

        let frozen = {
            let db = store.lock().unwrap();
            snapshot(&db)
        };
        let rendered = render_html(&frozen, path).unwrap();
        // The public path now renders from a snapshot; both must stay byte-identical.
        assert_eq!(html_report(&store, path).unwrap(), rendered);
        assert!(rendered.contains("data:image/png;base64,"));
        assert!(frozen.read_screenshot("unreferenced.png").is_err());

        // The snapshot is independent of later workspace changes.
        {
            let mut db = store.lock().unwrap();
            db.workspace.tasks.clear();
        }
        assert_eq!(render_html(&frozen, path).unwrap(), rendered);

        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn selected_report_snapshot_preserves_requested_order_and_skips_unrelated_state() {
        let directory = std::env::temp_dir().join(crate::operations::id("cumo-report-scope-copy"));
        let mut db = Store::open(&directory).unwrap();
        for id in ["task-1", "task-2", "task-3"] {
            let mut task = empty_task();
            task.id = id.into();
            db.workspace.tasks.push(task);
        }
        db.workspace.events.push(Event {
            timestamp: 0,
            message: "Activity".into(),
        });
        db.workspace
            .dictionary_overrides
            .insert("unused".into(), "unused".into());
        for id in ["task-1", "task-2"] {
            crate::coverage::begin(&mut db.workspace, id);
            crate::coverage::record(
                &mut db.workspace,
                id,
                "localhost",
                "127.0.0.1",
                443,
                "no_response",
            );
        }
        let selected =
            ReportSnapshot::from_store(&db, &["task-3".into(), "task-1".into()], false).unwrap();
        assert_eq!(
            selected
                .workspace
                .tasks
                .iter()
                .map(|task| task.id.as_str())
                .collect::<Vec<_>>(),
            vec!["task-3", "task-1"]
        );
        assert!(selected.workspace.events.is_empty());
        assert!(selected.workspace.dictionary_overrides.is_empty());
        let coverage = recorded_coverage(
            &selected,
            &selected.workspace.tasks.iter().collect::<Vec<_>>(),
        );
        assert_eq!(selected.network_coverage.len(), 1);
        assert!(coverage.contains("1 TCP outcomes without a positive response"));
        assert!(coverage.contains("<td>Not recorded</td>"));
        drop(db);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn web_summary_counts_only_observed_web_endpoints() {
        let mut task = web_task();
        let mut other = task.assets[0].services[0].clone();
        other.port = 22;
        other.web_pages.clear();
        other.fingerprint.web_scans.clear();
        task.assets[0].services.push(other);
        let web = assessment_summary(&[&task], true);
        let network = assessment_summary(&[&task], false);
        assert!(web.contains("<b>1</b><span>Observed web endpoints</span>"));
        assert!(network.contains("<b>2</b><span>Open services</span>"));
    }

    #[test]
    fn remediation_report_escapes_recheck_summary_and_omits_secrets() {
        let directory =
            std::env::temp_dir().join(format!("cumo-report-recheck-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        let store = Arc::new(Mutex::new(Store::open(&directory).unwrap()));
        {
            let mut db = store.lock().unwrap();
            let mut task = empty_task();
            task.audit.passwords.push("secret-recheck-value".into());
            let mut finding = Finding {
                id: "f-recheck".into(),
                host: "203.0.113.10".into(),
                port: 80,
                title: "Recheck <row>".into(),
                severity: "medium".into(),
                evidence: "body <marker>".into(),
                recommendation: "Review.".into(),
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
            };
            finding.record_recheck(
                5,
                "recheck=confirmed rule_matches=1 evidence_sha256=abc \"quoted\" <tag>",
            );
            task.findings.push(finding);
            db.workspace.tasks.push(task);
        }
        let remediation =
            html_report(&store, "/api/report.html?tasks=task-1&template=remediation").unwrap();
        assert!(remediation.contains("Recheck &lt;row&gt;"));
        assert!(remediation.contains("body &lt;marker&gt;"));
        assert!(remediation.contains("evidence_sha256=abc &quot;quoted&quot; &lt;tag&gt;"));
        assert!(!remediation.contains("Not rechecked"));
        assert!(remediation.contains("<th>Recheck</th>"));
        assert!(!remediation.contains("secret-recheck-value"));
        assert!(!remediation.contains("<tag>"));
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn task_selection_is_unique_and_scopes_activity() {
        let directory = std::env::temp_dir().join(crate::operations::id("cumo-report-scope"));
        let mut db = Store::open(&directory).unwrap();
        db.workspace.tasks.push(empty_task());
        db.event("Task task-1: selected-task-event".into());
        db.event("Task task-10: unrelated-task-event".into());
        db.event("Unrelated workspace configuration event".into());
        let path = "/api/report.html?tasks=task-1,task-1&tasks=task-1";
        assert_eq!(
            select_tasks(&db.workspace, &task_ids(path).unwrap())
                .unwrap()
                .len(),
            1
        );
        let scoped = render_html(&snapshot(&db), path).unwrap();
        assert!(scoped.contains("selected-task-event"));
        assert!(!scoped.contains("unrelated-task-event"));
        assert!(!scoped.contains("Unrelated workspace configuration event"));
        let full = render_html(&snapshot(&db), "/api/report.html").unwrap();
        assert!(full.contains("unrelated-task-event"));
        assert!(full.contains("Unrelated workspace configuration event"));
        drop(db);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn pdf_report_is_a_valid_document() {
        let directory =
            std::env::temp_dir().join(format!("cumo-report-pdf-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        let store = Arc::new(Mutex::new(Store::open(&directory).unwrap()));
        store.lock().unwrap().workspace.tasks.push(empty_task());
        let pdf = pdf_report(&store, "/api/report.pdf").unwrap();
        assert!(pdf.starts_with(b"%PDF"));
        assert!(pdf.len() > 1000);
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    fn scope_fixture(prefix: &str) -> (std::path::PathBuf, Arc<Mutex<Store>>) {
        let directory = std::env::temp_dir().join(crate::operations::id(prefix));
        let _ = fs::remove_dir_all(&directory);
        let store = Arc::new(Mutex::new(Store::open(&directory).unwrap()));
        {
            let mut db = store.lock().unwrap();
            let mut task = empty_task();
            task.audit.passwords.push("secret-audit-password".into());
            let mut finding = Finding {
                id: "f-scope".into(),
                host: "203.0.113.10".into(),
                port: 443,
                title: "<img src=x onerror=alert(1)> hostile title".into(),
                severity: "high".into(),
                evidence:
                    "evidence body contains secret-password-marker and cookie session-token-marker"
                        .into(),
                recommendation: "Escape <script>hostile</script> recommendation.".into(),
                rule_id: "example".into(),
                status: "open".into(),
                history: Vec::new(),
                finding_type: "web_reflected_markup".into(),
                confidence: "verified_markup_reflection".into(),
                vulnerability_id: None,
                cvss_score: None,
                known_exploited: false,
                epss_score: None,
                epss_percentile: None,
                description: None,
                http_exchange: None,
                references: vec![
                    "https://cwe.mitre.org/data/definitions/79.html".into(),
                    "https://cwe.mitre.org/data/definitions/99999.html".into(),
                ],
            };
            finding.record_recheck(86_400, "evidence_sha256=abc <recheck> \"quoted\"");
            task.findings.push(finding);
            db.workspace.tasks.push(task);
        }
        (directory, store)
    }

    #[test]
    fn scoped_packs_render_escape_and_omit_secrets() {
        let (directory, store) = scope_fixture("cumo-report-packs");
        let db = store.lock().unwrap();
        let developer = render_scope(&db, ReportScope::Developer, None, None).unwrap();
        assert!(developer.contains("Developer pack"));
        assert!(developer.contains("Evidence SHA-256"));
        assert!(developer.contains("verified_markup_reflection"));
        assert!(developer.contains("CWE-79"));
        assert!(developer.contains("Unassessed and inconclusive"));
        assert!(developer.contains("&lt;img src=x onerror=alert(1)&gt; hostile title"));
        assert!(!developer.contains("<img src=x onerror=alert(1)>"));
        assert!(developer.contains("Escape &lt;script&gt;hostile&lt;/script&gt; recommendation."));
        assert!(developer.contains("evidence_sha256=abc &lt;recheck&gt; &quot;quoted&quot;"));
        assert!(!developer.contains("<recheck>"));
        assert!(!developer.contains("secret-password-marker"));
        assert!(!developer.contains("session-token-marker"));
        assert!(!developer.contains("secret-audit-password"));

        let executive = render_scope(&db, ReportScope::Executive, None, None).unwrap();
        assert!(executive.contains("Executive pack"));
        assert!(executive.contains("Verified evidence classes"));
        assert!(executive.contains("web_reflected_markup"));
        assert!(!executive.contains("hostile title"));
        assert!(!executive.contains("secret-password-marker"));

        let compliance = render_scope(&db, ReportScope::Compliance, None, None).unwrap();
        assert!(compliance.contains("Compliance mapping pack"));
        assert!(compliance.contains("Mapping aid, not a certification or audit result."));
        assert!(compliance.contains("A03:2021 Injection"));
        assert!(compliance.contains("WSTG-INPV"));
        assert!(compliance.contains("Not mapped by current rule metadata"));
        assert!(!compliance.contains("secret-password-marker"));
        drop(db);
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn scope_render_is_deterministic_and_default_report_is_unchanged() {
        let (directory, store) = scope_fixture("cumo-report-deterministic");
        let db = store.lock().unwrap();
        for scope in [
            ReportScope::Executive,
            ReportScope::Developer,
            ReportScope::Compliance,
        ] {
            let first = render_scope(&db, scope, None, None).unwrap();
            let second = render_scope(&db, scope, None, None).unwrap();
            assert_eq!(first, second);
            assert!(!first.contains("Generated "));
        }
        let default_first = render_html(&snapshot(&db), "/api/report.html").unwrap();
        let default_second = render_html(&snapshot(&db), "/api/report.html").unwrap();
        assert_eq!(default_first, default_second);
        assert!(default_first.contains("Penetration testing assessment"));
        assert!(!default_first.contains("Developer pack"));
        assert!(!default_first.contains("Compliance mapping pack"));
        drop(db);
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn scope_render_validates_task_and_baseline() {
        let (directory, store) = scope_fixture("cumo-report-scope-errors");
        let mut db = store.lock().unwrap();
        assert!(render_scope(&db, ReportScope::Developer, Some("missing"), None).is_err());
        assert!(
            render_scope(&db, ReportScope::Executive, Some("task-1"), Some("missing")).is_err()
        );
        let mut second = empty_task();
        second.id = "task-2".into();
        db.workspace.tasks.push(second);
        assert!(render_scope(&db, ReportScope::Executive, None, Some("task-1")).is_err());
        assert!(ReportScope::parse("technical").is_none());
        assert!(ReportScope::parse("unknown").is_none());
        drop(db);
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    fn web_finding(id: &str, kind: &str, rule: &str, title: &str, evidence: &str) -> Finding {
        Finding {
            id: id.into(),
            host: "203.0.113.10".into(),
            port: 443,
            title: title.into(),
            severity: "high".into(),
            evidence: evidence.into(),
            recommendation: "Replace <unsafe> output.".into(),
            rule_id: rule.into(),
            status: "open".into(),
            history: Vec::new(),
            finding_type: kind.into(),
            confidence: "verified_markup_reflection".into(),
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
    fn executive_pack_counts_only_open_findings_and_reports_info_per_task() {
        let mut task = empty_task();
        let open = web_finding("f1", "web_policy_indicator", "r1", "open", "e");
        let mut info = web_finding("f2", "web_policy_indicator", "r2", "info", "e");
        info.severity = "Unknown".into();
        let mut fixed = web_finding("f3", "web_policy_indicator", "r3", "fixed", "e");
        fixed.severity = "critical".into();
        fixed.status = "fixed".into();
        task.findings = vec![open, info, fixed];
        let html = executive_pack(&[&task], None);
        assert!(html.contains("<b>2</b><span>Open findings</span>"));
        assert!(html.contains("<b>1</b><span>Closed or accepted findings</span>"));
        assert!(html.contains("<tr><td>0</td><td>1</td><td>0</td><td>0</td><td>1</td></tr>"));
        assert!(html.contains("<th>Low</th><th>Info</th><th>Verified</th>"));
        assert!(html.contains(
            "<td>2</td><td>0</td><td>1</td><td>0</td><td>0</td><td>1</td><td>2</td><td>0</td></tr>"
        ));
    }

    #[test]
    fn remediation_plan_orders_open_findings_and_bounds_evidence() {
        let mut task = empty_task();
        let mut low = web_finding("f1", "k", "r", "low-finding", "e");
        low.severity = "low".into();
        let mut unverified = web_finding("f2", "k", "r", "unverified-high", "e");
        unverified.confidence = "observed".into();
        let verified = web_finding("f3", "k", "r", "verified-high", &"x".repeat(5000));
        let mut fixed = web_finding("f4", "k", "r", "fixed-critical", "e");
        fixed.severity = "critical".into();
        fixed.status = "fixed".into();
        task.findings = vec![low, unverified, verified, fixed];
        let html = remediation_chapter(&[&task]);
        assert!(!html.contains("fixed-critical"));
        let position = |needle: &str| html.find(needle).unwrap();
        assert!(position("verified-high") < position("unverified-high"));
        assert!(position("unverified-high") < position("low-finding"));
        assert!(html.contains("… (truncated)"));
        assert!(!html.contains(&"x".repeat(REMEDIATION_EVIDENCE_LIMIT + 1)));
        assert!(
            remediation_chapter(&[&empty_task()]).contains("No open findings require remediation.")
        );
    }

    #[test]
    fn report_document_declares_a_restrictive_content_security_policy() {
        assert!(
            STYLE.contains(
                "content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\""
            )
        );
        assert!(!STYLE.contains("<script"));
    }

    #[test]
    fn owasp_2025_counts_native_findings_once_per_category() {
        let mut task = empty_task();
        let mut native = web_finding("f1", "web_policy_indicator", "web-test", "test", "observed");
        native.references = [209, 215]
            .map(|id| format!("https://cwe.mitre.org/data/definitions/{id}.html"))
            .into();
        let mut external = native.clone();
        external.id = "f2".into();
        external.finding_type = "nuclei_template_match".into();
        let mut unknown = native.clone();
        unknown.id = "f3".into();
        unknown.references.clear();
        task.findings = vec![native, external, unknown];
        let html = owasp_2025::chapter(&[&task]);
        assert_eq!(html.matches(":2025 ").count(), 10);
        assert!(html.contains("Exceptional Conditions</td><td>1</td>"));
        assert!(html.contains("Injection</td><td>0</td>"));
        assert!(html.contains("without a mapped CWE: 1."));
    }

    #[test]
    fn cve_description_and_structured_exchange_render_escaped_and_absent_safely() {
        let task = empty_task();
        let mut finding = web_finding(
            "f-cve",
            "version_match_candidate",
            "intel-cve-2024-1234",
            "Example product 1.0",
            "Observed 1.0",
        );
        assert!(!pentest_finding(&task, &finding, false).contains("cve-detail"));

        finding.vulnerability_id = Some("CVE-2024-1234".into());
        finding.severity = "critical".into();
        finding.cvss_score = Some(9.8);
        finding.epss_score = Some(0.42);
        finding.epss_percentile = Some(0.9);
        finding.known_exploited = true;
        finding.description = Some("Summary <script>alert(1)</script>".into());
        finding.references = vec!["https://vendor.example/advisory".into()];
        finding.http_exchange = Some(crate::model::HttpExchange {
            method: "GET".into(),
            path: "/search?q=<redacted>".into(),
            request_headers: vec![("User-Agent".into(), "Cumo/0.1".into())],
            request_body_prefix: None,
            status: 500,
            response_headers: vec![("content-type".into(), "text/html".into())],
            response_body_prefix: Some("<b>body</b> password=<redacted>".into()),
            response_sha256: "a".repeat(64),
            response_length: 42,
            truncated: true,
        });
        let html = pentest_finding(&task, &finding, false);
        for needle in [
            "Vulnerability detail",
            "CVE-2024-1234",
            "9.8",
            "0.420",
            "known exploited",
            "Summary &lt;script&gt;alert(1)&lt;/script&gt;",
            "https://vendor.example/advisory",
            "Captured exchange",
            "GET /search?q=&lt;redacted&gt;",
            "&lt;b&gt;body&lt;/b&gt; password=&lt;redacted&gt;",
            "truncated",
        ] {
            assert!(html.contains(needle), "{needle}");
        }
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(!html.contains("<b>body</b>"));

        finding.http_exchange = None;
        let absent = pentest_finding(&task, &finding, false);
        assert!(!absent.contains("Captured exchange"));
        assert!(absent.contains("Summary &lt;script&gt;alert(1)&lt;/script&gt;"));
    }

    fn web_task() -> Task {
        let mut task = empty_task();
        task.audit.passwords.push("secret-audit-password".into());
        task.nuclei = Some(crate::nuclei::Config::default());
        task.advanced.web_scanner.enabled = true;
        task.advanced.web_scanner.max_pages = 4;
        task.advanced.web_scanner.max_requests = 16;
        task.advanced.web_scanner.max_bytes = 131072;
        let service: crate::model::Service = serde_json::from_value(serde_json::json!({
            "port": 443,
            "protocol": "tcp",
            "name": "HTTPS",
            "evidence": "tls banner",
            "basis": "probe",
            "web_pages": [{
                "url": "https://203.0.113.10/",
                "scheme": "https",
                "status_code": 200,
                "content_type": "text/html",
                "title": "<b>Hostile page</b>"
            }]
        }))
        .unwrap();
        let mut service = service;
        service.fingerprint.web_scans.push(
            serde_json::from_value(serde_json::json!({
                "version": 5,
                "assessed_at": 0,
                "origin": "https://203.0.113.10:443",
                "root": "/",
                "status": "complete",
                "requests": 2,
                "bytes": 128,
                "blocked": 0,
                "pages": [{
                    "path": "/role",
                    "status": 200,
                    "media_type": "text/html",
                    "depth": 1,
                    "bytes": 64,
                    "body_hash": "fixture-hash",
                    "body_complete": true,
                    "checks": [],
                    "session_generation": 1
                }],
                "surfaces": [],
                "limitations": []
            }))
            .unwrap(),
        );
        task.assets.push(Asset {
            host: "203.0.113.10".into(),
            services: vec![service],
            notes: String::new(),
            tags: String::new(),
            discovery: Default::default(),
        });
        task.findings.push(web_finding(
            "cumo-web",
            "web_reflected_markup",
            "native-http-reflected-markup",
            "<script>alert(1)</script>",
            "response body contains secret-response-body-marker and cookie session-token-marker",
        ));
        task.findings[0].record_recheck(5, "recheck=confirmed evidence_sha256=abc");
        task.findings.push(web_finding(
            "nuclei-web",
            "nuclei_template_match",
            "nuclei-example",
            "Template <match>",
            "matched body marker only",
        ));
        // Mandatory discovery also records non-web observations on a web-scan task.
        // The web report must not present them as web-engine findings.
        task.findings.push(web_finding(
            "service-web",
            "exposure_observation",
            "exposure-https",
            "Service banner observation",
            "tls banner",
        ));
        task
    }

    #[test]
    fn report_engine_configuration_redacts_markers_and_fixture_values() {
        let config = crate::web_scanner::Config {
            authorization_expectations: serde_json::from_value(serde_json::json!([{
                "path": "/app/object",
                "denied_roles": ["user"],
                "contains": "synthetic-contained-marker",
                "objects": [{
                    "object_id": "invoice-42",
                    "owner_role": "admin",
                    "markers": {"admin": "synthetic-owner-marker", "user": "synthetic-role-marker"}
                }]
            }]))
            .unwrap(),
            bfla_expectations: serde_json::from_value(serde_json::json!([{
                "path": "/app/admin",
                "allowed_roles": ["admin"],
                "denied_role": "user",
                "method": {"method": "get"},
                "markers": {"admin": "synthetic-bfla-owner", "user": "synthetic-bfla-role"}
            }]))
            .unwrap(),
            stored_xss_fixtures: serde_json::from_value(serde_json::json!([{
                "read_path": "/comments",
                "permit": {
                    "path": "/comments",
                    "encoding": "form",
                    "fields": {"body": null, "csrf": "synthetic-csrf-value"}
                },
                "payload_field": "body",
                "disposable": true
            }]))
            .unwrap(),
            ..Default::default()
        };

        let text = web_scanner_report_config(&config);
        for marker in [
            "synthetic-contained-marker",
            "synthetic-owner-marker",
            "synthetic-role-marker",
            "synthetic-bfla-owner",
            "synthetic-bfla-role",
            "synthetic-csrf-value",
        ] {
            assert!(!text.contains(marker), "{marker} leaked into the report");
        }
        assert!(text.contains("authorization_expectations_entries"));
        assert!(text.contains("bfla_expectations_entries"));
        assert!(text.contains("stored_xss_fixtures_entries"));
    }

    #[test]
    fn web_template_tags_sources_escapes_and_omits_body_and_secrets() {
        let directory =
            std::env::temp_dir().join(crate::operations::id("cumo-report-web-template"));
        let mut db = Store::open(&directory).unwrap();
        db.workspace.tasks.push(web_task());
        let html =
            render_html(&snapshot(&db), "/api/report.html?tasks=task-1&template=web").unwrap();

        assert!(html.starts_with("<!doctype html>"));
        assert!(html.contains("Web scan report"));
        assert!(html.contains("target and engine configuration"));
        assert!(html.contains("<th>Source</th>"));
        assert!(html.contains("<td>Cumo</td>"));
        assert!(html.contains("<td>Nuclei</td>"));
        assert!(html.contains("203.0.113.10:443"));
        assert!(html.contains("https://203.0.113.10:443/role"));
        assert!(html.contains("2 (1 authenticated)"));
        assert!(html.contains("web_reflected_markup"));
        assert!(html.contains("nuclei_template_match"));
        assert!(!html.contains("Service banner observation"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("Template &lt;match&gt;"));
        assert!(html.contains("&lt;b&gt;Hostile page&lt;/b&gt;"));
        assert!(html.contains("Replace &lt;unsafe&gt; output."));
        assert!(html.contains("verified evidence class"));
        let expected_hash = crate::operations::hash(
            b"response body contains secret-response-body-marker and cookie session-token-marker",
        );
        assert!(html.contains(&expected_hash));
        assert!(html.contains("recheck=confirmed evidence_sha256=abc"));

        assert!(!html.contains("<script>alert(1)"));
        assert!(!html.contains("secret-response-body-marker"));
        assert!(!html.contains("session-token-marker"));
        assert!(!html.contains("secret-audit-password"));
        assert!(!html.contains("matched body marker only"));
        assert!(!html.contains("tls banner"));

        // Deterministic: no clock, no unstable ordering.
        let second =
            render_html(&snapshot(&db), "/api/report.html?tasks=task-1&template=web").unwrap();
        assert_eq!(html, second);
        assert!(!html.contains("Generated "));

        // Existing templates keep their previous output.
        let technical = render_html(
            &snapshot(&db),
            "/api/report.html?tasks=task-1&template=technical",
        )
        .unwrap();
        let default_template =
            render_html(&snapshot(&db), "/api/report.html?tasks=task-1").unwrap();
        assert_eq!(technical, default_template);
        assert!(technical.contains("Penetration testing assessment"));
        assert!(!technical.contains("Web scan report ·"));
        let executive = render_html(
            &snapshot(&db),
            "/api/report.html?tasks=task-1&template=executive",
        )
        .unwrap();
        assert!(executive.contains("Executive summary"));
        assert!(!executive.contains("Web scan report ·"));
        drop(db);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn pentest_report_includes_separate_http_evidence_and_linked_contents() {
        let directory = std::env::temp_dir().join(crate::operations::id("cumo-pentest-report"));
        let mut db = Store::open(&directory).unwrap();
        let mut task = web_task();
        db.workspace.settings.report_org_name = "Example security team".into();
        task.name = "Example application assessment".into();
        task.findings[0].title = "Reflected HTML markup in a query input".into();
        task.findings[0].severity = "low".into();
        task.findings[1].title = "Template observation requires validation".into();
        task.assets[0].services[0].web_pages[0].title = "Example application".into();
        task.findings[0].evidence =
            "https://203.0.113.10:443/role: recorded response indicator".into();
        task.assets[0].services[0].fingerprint.web_scans[0]
            .exchanges
            .push(crate::web_scanner::http_evidence::Exchange {
                path: "/role".into(),
                status: 200,
                request: "GET /role HTTP/1.1\r\nHost: 203.0.113.10:443\r\n\r\n".into(),
                response_headers: "HTTP/1.1 200 OK\r\nContent-Type: text/html".into(),
                response_body: "<h1>Recorded response</h1><script>unsafe()</script>".into(),
                request_sha256: "a".repeat(64),
                response_sha256: "b".repeat(64),
                truncated: false,
                body_note: "Fixture HTTP response.".into(),
            });
        db.workspace.tasks.push(task);
        let html = render_html(&snapshot(&db), "/api/report.html?template=web").unwrap();
        assert!(html.contains("Report contents"));
        assert!(html.contains("Executive summary"));
        assert!(html.contains("Sent request"));
        assert!(html.contains("Received response body"));
        assert!(html.contains("GET /role HTTP/1.1"));
        let exchange = &db.workspace.tasks[0].assets[0].services[0]
            .fingerprint
            .web_scans[0]
            .exchanges[0];
        let anchor = exchange_anchor(exchange);
        assert!(anchor.len() < 127);
        assert!(html.contains(&format!("href=\"#{anchor}\"")));
        assert!(html.contains(&format!("id=\"{anchor}\"")));
        assert!(html.contains("&lt;script&gt;unsafe()&lt;/script&gt;"));
        assert!(!html.contains("<script>unsafe()"));
        let technical = render_html(&snapshot(&db), "/api/report.html?template=technical").unwrap();
        assert!(technical.contains("GET /role HTTP/1.1"));
        assert!(technical.contains("Web scan summary"));
        // Evidence stays available, but each request/response pair is rendered
        // once: the retained report evidence block and the appendix must not both
        // repeat the decoded body.
        assert_eq!(
            technical.matches("Recorded response&lt;/h1&gt;").count(),
            1,
            "retained response body must be rendered exactly once"
        );
        assert_eq!(html.matches("Recorded response&lt;/h1&gt;").count(), 1);
        let pdf = crate::chromium::render_pdf(&html).unwrap();
        assert!(pdf.starts_with(b"%PDF"));
        if let Some(output) = std::env::var_os("CUMO_REPORT_PREVIEW_DIR") {
            let output = std::path::PathBuf::from(output);
            std::fs::create_dir_all(&output).unwrap();
            std::fs::write(output.join("web-assessment.html"), html).unwrap();
            std::fs::write(output.join("web-assessment.pdf"), pdf).unwrap();
        }
        drop(db);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn web_template_bounds_finding_rows_and_states_the_limit() {
        let directory = std::env::temp_dir().join(crate::operations::id("cumo-report-web-bounded"));
        let mut db = Store::open(&directory).unwrap();
        let mut task = empty_task();
        for index in 0..=WEB_FINDING_LIMIT {
            task.findings.push(web_finding(
                &format!("f-{index}"),
                "web_reflected_markup",
                "native-http-reflected-markup",
                "Bounded row",
                "evidence body",
            ));
        }
        db.workspace.tasks.push(task);
        let html = render_html(&snapshot(&db), "/api/report.html?template=web").unwrap();
        assert!(html.contains(&format!(
            "limited to the first {WEB_FINDING_LIMIT} of {} findings",
            WEB_FINDING_LIMIT + 1
        )));
        assert_eq!(
            html.matches("class=\"finding-detail\"").count(),
            WEB_FINDING_LIMIT
        );
        assert!(
            html.contains(&format!(
                "Finding details are limited to the first {WEB_FINDING_LIMIT} of {} findings",
                WEB_FINDING_LIMIT + 1
            )),
            "detail chapter must disclose its own truncation"
        );
        drop(db);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn anonymous_pages_are_not_labelled_authenticated() {
        let mut task = web_task();
        task.assets[0].services[0].fingerprint.web_scans[0].pages[0].session_generation = 0;
        let pages = web_report_pages(&task.assets[0].services[0]);
        let role = pages
            .iter()
            .find(|page| page.url.ends_with("/role"))
            .expect("fixture page must be retained");
        assert!(
            !role.authenticated,
            "a page fetched before login must not inherit the report-level session"
        );
        let baseline = pages
            .iter()
            .find(|page| page.url == "https://203.0.113.10/")
            .expect("fixture baseline page must be retained");
        assert!(!baseline.authenticated);
    }

    #[test]
    fn imported_severity_spelling_is_normalised_like_sarif() {
        // Nuclei and imported JSON can spell the severity with different case.
        // HTML and PDF must bucket it exactly as the SARIF exporter does.
        assert_eq!(severity_index("High"), 1);
        assert_eq!(severity_index(" CRITICAL "), 0);
        assert_eq!(severity_class("Medium"), "medium");
        assert_eq!(severity_class("LOW"), "low");

        let directory = std::env::temp_dir().join(crate::operations::id("cumo-report-severity"));
        let db = Store::open(&directory).unwrap();
        let mut task = empty_task();
        let mut finding = web_finding(
            "f-mixed-case",
            "web_reflected_markup",
            "native-http-reflected-markup",
            "Mixed-case severity",
            "evidence body",
        );
        finding.severity = "High".into();
        task.findings.push(finding);
        task.status = "completed".into();
        let summary = assessment_summary(&[&task], false);
        assert!(
            summary.contains("<td>0</td><td>1</td><td>0</td><td>0</td><td>0</td>"),
            "mixed-case high severity must not fall into the info bucket"
        );
        assert!(summary.contains("1 have high or critical severity"));
        drop(db);
        std::fs::remove_dir_all(directory).unwrap();
    }

    fn empty_task() -> Task {
        Task {
            scan_tuning: None,
            web_scan: false,
            safe_discovery: None,
            nuclei: None,
            nuclei_report: Default::default(),
            id: "task-1".into(),
            name: "Example assessment".into(),
            targets: "203.0.113.10".into(),
            exclusions: String::new(),
            ports: "80".into(),
            status: "completed".into(),
            created_at: 0,
            scheduled_at: 0,
            finished_at: Some(86_400),
            checked: 1,
            total: 1,
            assets: vec![],
            findings: vec![],
            error: None,
            assessments: true,
            advanced: Default::default(),
            rule_ids: None,
            custom_rule_snapshot: Vec::new(),
            phase: "completed".into(),
            discovery_mode: "socket".into(),
            random_scan_ip: true,
            deep_analysis: true,
            audit: crate::auth::AuditConfig::default(),
            append_mode: false,
            network_interface: String::new(),
            http_proxy: String::new(),
        }
    }
}
