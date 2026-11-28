// SPDX-License-Identifier: AGPL-3.0-only
//! Self-contained SMB scan reports and cross-scan comparison.
//!
//! Rendering is read-only and derives everything from the stored scan record, so
//! two renders of one scan are byte-identical. Nothing here contacts a server or
//! reads evidence payloads: findings carry paths, severities, markers and file
//! digests, never file content.
use crate::smb_scan::{ScanSnapshot, ShareSnapshot};
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

pub const SARIF_VERSION: &str = "2.1.0";
pub const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const MAX_SARIF_RESULTS: usize = 10_000;
const MAX_FIELD_BYTES: usize = 8 * 1024;

/// Escape report text. Control bytes never reach the document.
fn esc(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            '\n' | '\r' | '\t' => escaped.push(character),
            control if control.is_control() => escaped.push(' '),
            other => escaped.push(other),
        }
    }
    escaped
}

fn severity_rank(severity: &str) -> u8 {
    match severity.trim().to_ascii_lowercase().as_str() {
        "critical" => 3,
        "high" => 2,
        "medium" => 1,
        _ => 0,
    }
}

/// Operator guidance for a share-permission finding, keyed by its rule identifier.
fn access_action(rule_id: &str) -> &'static str {
    match rule_id {
        "smb-acl-world-writable" | "smb-share-write-access" => {
            "Remove write access for Everyone, Guests and Authenticated Users; grant it only to the groups that need it."
        }
        "smb-acl-world-delete" | "smb-share-delete-access" => {
            "Remove delete rights for broad principals; grant them only to the groups that need them."
        }
        "smb-acl-permission-change" | "smb-share-permission-rights" => {
            "Restrict permission and ownership change rights to share administrators."
        }
        _ => "Review the share and NTFS ACLs and restrict access to the groups that need it.",
    }
}

/// Operator guidance for a sensitive-file finding, keyed by its category.
fn file_action(category: &str) -> &'static str {
    match category {
        "cloud_credentials"
        | "container_credentials"
        | "database_credentials"
        | "deployment_credentials"
        | "environment_secrets"
        | "git_credentials"
        | "kubernetes_config"
        | "netrc_credentials"
        | "package_registry_token"
        | "credential_store"
        | "password_database"
        | "unix_credentials" => {
            "Rotate the exposed credentials, then remove the file or restrict it to its owners."
        }
        "private_key"
        | "private_key_material"
        | "certificate_bundle"
        | "ssh_material"
        | "pgp_material"
        | "vpn_profile" => {
            "Revoke and reissue the key material, then remove the file or restrict it to its owners."
        }
        "sensitive_document" | "backup_archive" | "data_dump" | "database_export"
        | "registry_hive" | "directory_database" | "domain_policy" => {
            "Restrict the share and NTFS ACLs to the groups that need this data, or move it to a protected location."
        }
        _ => {
            "Confirm whether the file is sensitive and restrict the share and NTFS ACLs to the groups that need it."
        }
    }
}

fn bytes_label(bytes: u64) -> String {
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut size = bytes as f64 / 1024.0;
    let units = ["KiB", "MiB", "GiB", "TiB"];
    let mut index = 0;
    while size >= 1024.0 && index + 1 < units.len() {
        size /= 1024.0;
        index += 1;
    }
    format!("{size:.1} {}", units[index])
}

/// Build the standalone HTML report for one stored scan.
pub fn html(scan: &ScanSnapshot) -> String {
    let mut rows = Vec::new();
    let mut access_rows = Vec::new();
    for host in &scan.hosts {
        for share in &host.shares {
            for finding in &share.findings {
                rows.push(format!(
                    "<tr><td><span class=\"sev {}\">{}</span></td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td class=\"mono\">{}</td><td>{}</td></tr>",
                    esc(&finding.severity),
                    esc(&finding.severity),
                    esc(&host.host),
                    esc(&share.name),
                    esc(&finding.path),
                    bytes_label(finding.size),
                    esc(&finding.category),
                    if finding.downloaded {
                        esc(&finding.sha256)
                    } else {
                        "not stored".to_string()
                    },
                    esc(file_action(&finding.category)),
                ));
            }
            for finding in &share.access_findings {
                access_rows.push(format!(
                    "<tr><td><span class=\"sev {}\">{}</span></td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td><td>{}</td></tr>",
                    esc(&finding.severity),
                    esc(&finding.severity),
                    esc(&host.host),
                    esc(&share.name),
                    esc(&finding.title),
                    esc(&finding.evidence),
                    esc(access_action(&finding.id)),
                ));
            }
        }
    }

    let mut shares = Vec::new();
    for host in &scan.hosts {
        for share in &host.shares {
            shares.push(format!(
                "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(&host.host),
                esc(&share.name),
                esc(&share.status),
                if share.rights.is_empty() {
                    "—".to_string()
                } else {
                    esc(&share.rights.join(", "))
                },
                esc(&share.acl_status),
                share.files,
                share.findings.len() + share.access_findings.len(),
            ));
        }
    }

    let hosts = scan
        .hosts
        .iter()
        .map(|host| {
            format!(
                "<tr><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(&host.host),
                esc(&host.status),
                if host.dialect.is_empty() {
                    "—".to_string()
                } else {
                    esc(&host.dialect)
                },
                esc(host.error.as_deref().unwrap_or("—"))
            )
        })
        .collect::<Vec<_>>()
        .join("");

    let mut severity_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for share in scan.hosts.iter().flat_map(|host| &host.shares) {
        for severity in share
            .findings
            .iter()
            .map(|finding| finding.severity.as_str())
            .chain(
                share
                    .access_findings
                    .iter()
                    .map(|finding| finding.severity.as_str()),
            )
        {
            *severity_counts.entry(severity).or_default() += 1;
        }
    }
    // A host that was never reached is a coverage gap, not a clean result.
    let failed_hosts = scan
        .hosts
        .iter()
        .filter(|host| host.status == "failed")
        .count();
    let mut coverage_notice = String::new();
    if failed_hosts > 0 {
        coverage_notice.push_str(&format!(
            "<p class=\"notice\">{} of {} host(s) could not be reached; their shares are not covered by this report.</p>",
            failed_hosts,
            scan.hosts.len()
        ));
    }
    if scan.status != "completed" || scan.truncated {
        coverage_notice.push_str("<p class=\"notice\">This scan has partial coverage. The findings below reflect only the evidence collected so far.</p>");
    }
    let incomplete_shares = scan
        .hosts
        .iter()
        .flat_map(|host| &host.shares)
        .filter(|share| share.status != "completed" || share.truncated)
        .count();
    let recorded_shares: usize = scan.hosts.iter().map(|host| host.shares.len()).sum();
    let complete_shares = recorded_shares - incomplete_shares;
    coverage_notice.insert_str(0, &format!(
        "<h2>Recorded scan coverage</h2><p>Host results recorded: {} of {} targets. Completed share assessments: {complete_shares} of {recorded_shares} recorded shares.</p>",
        scan.hosts.len(), scan.targets
    ));
    if incomplete_shares > 0 {
        coverage_notice.push_str(&format!(
            "<p class=\"notice\">{incomplete_shares} share(s) were skipped, failed, or only partially assessed.</p>"
        ));
    }

    let severity_summary = ["critical", "high", "medium", "low", "info"]
        .iter()
        .map(|severity| {
            format!(
                "<span class=\"pill {}\">{} · {}</span>",
                severity,
                severity,
                severity_counts.get(severity).copied().unwrap_or(0)
            )
        })
        .collect::<Vec<_>>()
        .join(" ");

    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\
<title>SMB scan report</title><style>\
body{{margin:2rem auto;max-width:80rem;padding:0 1rem;font:15px/1.5 system-ui,sans-serif;color:#17312c}}\
h1{{font-size:1.6rem;margin-bottom:.25rem}}h2{{font-size:1.15rem;margin-top:2.5rem;border-bottom:1px solid #d0d9d5;padding-bottom:.35rem}}\
table{{border-collapse:collapse;width:100%;font-size:.86rem;margin-top:.75rem}}\
th,td{{text-align:left;padding:.4rem .5rem;border-bottom:1px solid #e3e9e6;vertical-align:top;overflow-wrap:anywhere}}\
th{{font-weight:600;background:#f4f7f6}}td.mono{{font-family:ui-monospace,monospace;font-size:.82rem}}\
.meta{{color:#5a6b66;font-size:.86rem}}.pill{{display:inline-block;padding:.1rem .5rem;border-radius:99px;font-size:.75rem;margin-right:.35rem}}\
.sev{{padding:.05rem .4rem;border-radius:4px;font-size:.75rem;text-transform:uppercase}}\
.sev.critical{{background:#7f1d1d;color:#fff}}.sev.high{{background:#b45309;color:#fff}}.sev.medium{{background:#a16207;color:#fff}}\
.notice{{background:#fdf0e3;border-left:4px solid #b45309;padding:.6rem .8rem;font-size:.88rem}}\
.pill.critical{{background:#fde8e8}}.pill.high{{background:#fdf0e3}}.pill.medium{{background:#fdf8e3}}\
footer{{margin-top:3rem;color:#5a6b66;font-size:.8rem}}\
@media screen and (max-width:42rem){{table{{display:block;overflow-x:auto}}}}\
@media print{{body{{margin:0;padding:0}}h2{{break-after:avoid}}tr{{break-inside:avoid}}}}</style></head><body>\
<h1>SMB scan report</h1>\
<p class=\"meta\">{} · authentication {} · account {}{} · {} target(s)</p>\
<p class=\"meta\">Created {} · {} · {} hosts · {} shares · {} files · {} file findings · {} access findings</p>\
<p>{severity_summary}</p>\
{coverage_notice}\
<h2>Hosts</h2><table><thead><tr><th>Host</th><th>Status</th><th>SMB dialect</th><th>Error</th></tr></thead><tbody>{hosts}</tbody></table>\
<h2>Shares</h2><table><thead><tr><th>Host</th><th>Share</th><th>Status</th><th>Session rights</th><th>DACL</th><th>Files</th><th>Findings</th></tr></thead><tbody>{}</tbody></table>\
<h2>Access findings</h2>{}\
<h2>Sensitive file findings</h2>{}\
<footer>Share access is reviewed from the session's granted rights and the share DACL. \
The DACL is share level; server configuration and NTFS permissions may restrict access further, \
so an access finding is an exposure to verify rather than proof of write access. \
Sensitive-file matching is content-based selection, not a data classification guarantee.</footer>\
</body></html>",
        esc(&scan.name),
        esc(&scan.auth),
        esc(&scan.username),
        scan.domain
            .as_deref()
            .map(|domain| format!(" · {}", esc(domain)))
            .unwrap_or_default(),
        scan.targets,
        crate::time_format::unix_utc(scan.created_at),
        esc(&scan.status),
        scan.totals_hosts,
        scan.totals_shares,
        scan.totals_files,
        scan.totals_findings,
        scan.totals_access_findings,
        if shares.is_empty() {
            "<tr><td colspan=\"7\">No shares were enumerated.</td></tr>".to_string()
        } else {
            shares.join("")
        },
        if access_rows.is_empty() {
            "<p class=\"meta\">No share-permission finding was observed. This is not proof that permissions are restrictive.</p>".to_string()
        } else {
            format!(
                "<table><thead><tr><th>Severity</th><th>Host</th><th>Share</th><th>Finding</th><th>Evidence</th><th>Recommended action</th></tr></thead><tbody>{}</tbody></table>",
                access_rows.join("")
            )
        },
        if rows.is_empty() {
            "<p class=\"meta\">No sensitive file matched the selected categories or custom terms.</p>".to_string()
        } else {
            format!(
                "<table><thead><tr><th>Severity</th><th>Host</th><th>Share</th><th>Path</th><th>Size</th><th>Category</th><th>SHA-256</th><th>Recommended action</th></tr></thead><tbody>{}</tbody></table>",
                rows.join("")
            )
        },
    )
}

/// Deterministic SARIF 2.1.0 export for one stored scan.
pub fn sarif(scan: &ScanSnapshot) -> Result<Value, String> {
    let total: usize = scan
        .hosts
        .iter()
        .flat_map(|host| &host.shares)
        .map(|share| share.findings.len() + share.access_findings.len())
        .sum();
    if total > MAX_SARIF_RESULTS {
        return Err(format!(
            "SARIF export exceeds the {MAX_SARIF_RESULTS} result limit"
        ));
    }
    let mut rules: BTreeMap<String, Value> = BTreeMap::new();
    let mut results = Vec::with_capacity(total);

    let mut shares: Vec<(&str, &ShareSnapshot)> = scan
        .hosts
        .iter()
        .flat_map(|host| {
            host.shares
                .iter()
                .map(move |share| (host.host.as_str(), share))
        })
        .collect();
    shares.sort_by(|(left_host, left), (right_host, right)| {
        left_host
            .cmp(right_host)
            .then_with(|| left.name.cmp(&right.name))
    });

    for (host, share) in shares {
        for finding in &share.access_findings {
            let rule_id = truncate(&finding.id);
            results.push(sarif_result(
                &rule_id,
                &finding.severity,
                &format!("{}: {}", finding.title, finding.evidence),
                host,
                share,
                &finding.id,
            ));
            rules.entry(rule_id.clone()).or_insert_with(|| {
                json!({
                    "id": rule_id,
                    "shortDescription": {"text": truncate(&finding.title)},
                    "properties": {"tags": ["security", "smb", "share-permission"]},
                })
            });
        }
        let mut findings = share.findings.iter().collect::<Vec<_>>();
        findings.sort_by(|left, right| {
            left.path
                .cmp(&right.path)
                .then_with(|| left.id.cmp(&right.id))
        });
        for finding in findings {
            let rule_id = truncate(&format!("smb-file-{}", finding.category));
            let message = format!(
                "{} in {}\\{} ({}; {})",
                finding.category,
                share.name,
                finding.path,
                bytes_label(finding.size),
                if finding.markers.is_empty() {
                    "no content marker".to_string()
                } else {
                    finding.markers.join(", ")
                }
            );
            results.push(sarif_result(
                &rule_id,
                &finding.severity,
                &message,
                host,
                share,
                &format!("{}-{}", finding.path, finding.id),
            ));
            rules.entry(rule_id.clone()).or_insert_with(|| {
                json!({
                    "id": rule_id,
                    "shortDescription": {"text": truncate(&format!("Sensitive file: {}", finding.category))},
                    "properties": {"tags": ["security", "smb", "sensitive-file"]},
                })
            });
        }
    }

    let rule_descriptors = rules.into_values().collect::<Vec<_>>();

    Ok(json!({
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Cumo SMB scan",
                    "informationUri": "https://github.com/cumakurt/cumo",
                    "rules": rule_descriptors,
                }
            },
            "automationDetails": {"id": format!("cumo/smb-scan/{}", scan.id)},
            "properties": {
                "scan_id": scan.id,
                "scan_name": scan.name,
                "authentication": scan.auth,
                "account": scan.username,
                "review_acl": scan.review_acl,
            },
            "results": results,
        }],
    }))
}

fn sarif_result(
    rule_id: &str,
    severity: &str,
    message: &str,
    host: &str,
    share: &ShareSnapshot,
    fingerprint: &str,
) -> Value {
    json!({
        "ruleId": rule_id,
        "level": match severity_rank(severity) {
            2.. => "error",
            1 => "warning",
            _ => "note",
        },
        "message": {"text": truncate(message)},
        "locations": [{
            "logicalLocations": [{
                "fullyQualifiedName": truncate(host),
                "kind": "host",
            }],
            "physicalLocation": {
                "artifactLocation": {"uri": truncate(&format!(
                    "smb://{}/{}",
                    crate::sarif::uri_host(host),
                    crate::sarif::percent_encode_segment(&share.name)
                ))}
            }
        }],
        "properties": {
            "host": truncate(host),
            "share": truncate(&share.name),
            "severity": severity,
        },
        "partialFingerprints": {"cumoSmbFindingId/v1": truncate(fingerprint)},
    })
}

fn truncate(value: &str) -> String {
    if value.len() <= MAX_FIELD_BYTES {
        return value.to_string();
    }
    let mut boundary = MAX_FIELD_BYTES;
    while boundary > 0 && !value.is_char_boundary(boundary) {
        boundary -= 1;
    }
    value[..boundary].to_string()
}

/// One finding identity that survives between scans: the same path on the same
/// host and share, regardless of inode, sequence id or severity change.
fn share_key(host: &str, share: &str) -> (String, String) {
    (host.to_ascii_lowercase(), share.to_ascii_lowercase())
}

fn file_key(host: &str, share: &str, path: &str) -> ((String, String), String) {
    (share_key(host, share), path.to_ascii_lowercase())
}

#[derive(Default, Serialize)]
pub struct Change {
    pub host: String,
    pub share: String,
    pub path: String,
    pub category: String,
    pub severity: String,
}

#[derive(Default, Serialize)]
pub struct Comparison {
    pub baseline_id: String,
    pub current_id: String,
    pub added: Vec<Change>,
    pub removed: Vec<Change>,
    pub changed: Vec<Change>,
    pub added_access: Vec<Change>,
    pub removed_access: Vec<Change>,
    /// True when scan coverage or settings limit the comparison.
    pub incomplete: bool,
    pub notes: Vec<String>,
}

/// Compare two stored scans by file identity and access-finding identity.
///
/// Report a missing finding only when the share was reassessed with comparable
/// settings. Rows indicate a change in observations.
pub fn compare(baseline: &ScanSnapshot, current: &ScanSnapshot) -> Comparison {
    let mut result = Comparison {
        baseline_id: baseline.id.clone(),
        current_id: current.id.clone(),
        ..Comparison::default()
    };
    if baseline.truncated || current.truncated {
        result.notes.push(
            "At least one scan reached an entry or finding limit, so missing files may be unvisited rather than deleted."
                .into(),
        );
    }
    let both_complete = baseline.status == "completed" && current.status == "completed";
    if !both_complete {
        result.notes.push("At least one scan ended before it completed. Missing findings could not be reassessed.".into());
    }
    let same_account = baseline.username.eq_ignore_ascii_case(&current.username)
        && baseline.auth == current.auth
        && baseline
            .domain
            .as_deref()
            .unwrap_or_default()
            .eq_ignore_ascii_case(current.domain.as_deref().unwrap_or_default());
    if !same_account {
        result.notes.push("The scans used different authentication modes, accounts, or domains, so visibility differs.".into());
    }
    if baseline.max_depth != current.max_depth {
        result.notes.push(format!(
            "Directory depth differs ({} vs {}), so deeper files are not comparable.",
            baseline.max_depth, current.max_depth
        ));
    }
    let same_filters = baseline.min_severity == current.min_severity
        && baseline.exclude_keywords == current.exclude_keywords
        && baseline.exclude_extensions == current.exclude_extensions
        && baseline.file_selection == current.file_selection;
    if !same_filters {
        result
            .notes
            .push("The scans used different file finding filters.".into());
    }
    let comparable = both_complete
        && same_account
        && !baseline.truncated
        && !current.truncated
        && baseline.max_depth == current.max_depth
        && same_filters;
    let mut current_shares = BTreeMap::new();
    for host in current
        .hosts
        .iter()
        .filter(|host| host.status == "completed")
    {
        for share in host
            .shares
            .iter()
            .filter(|share| share.status == "completed")
        {
            current_shares.insert(share_key(&host.host, &share.name), share);
        }
    }
    let mut missing_coverage = false;

    type Item = (String, String, String, String, String);
    type FindingKey = ((String, String), String);
    let collect =
        |scan: &ScanSnapshot| -> (BTreeMap<FindingKey, Item>, BTreeMap<FindingKey, Item>) {
            let mut files = BTreeMap::new();
            let mut access = BTreeMap::new();
            for host in &scan.hosts {
                for share in &host.shares {
                    for finding in &share.findings {
                        files.insert(
                            file_key(&host.host, &share.name, &finding.path),
                            (
                                host.host.clone(),
                                share.name.clone(),
                                finding.path.clone(),
                                finding.category.clone(),
                                finding.severity.clone(),
                            ),
                        );
                    }
                    for finding in &share.access_findings {
                        access.insert(
                            (share_key(&host.host, &share.name), finding.id.clone()),
                            (
                                host.host.clone(),
                                share.name.clone(),
                                finding.id.clone(),
                                finding.id.clone(),
                                finding.severity.clone(),
                            ),
                        );
                    }
                }
            }
            (files, access)
        };

    let (baseline_files, baseline_access) = collect(baseline);
    let (current_files, current_access) = collect(current);

    let change = |item: &Item| Change {
        host: item.0.clone(),
        share: item.1.clone(),
        path: item.2.clone(),
        category: item.3.clone(),
        severity: item.4.clone(),
    };

    for (key, item) in &current_files {
        match baseline_files.get(key) {
            None => result.added.push(change(item)),
            Some(previous) => {
                if previous.4 != item.4 || previous.3 != item.3 {
                    result.changed.push(change(item));
                }
            }
        }
    }
    for (key, item) in &baseline_files {
        if !current_files.contains_key(key) && comparable {
            if current_shares
                .get(&key.0)
                .is_some_and(|share| !share.truncated)
            {
                result.removed.push(change(item));
            } else {
                missing_coverage = true;
            }
        }
    }
    for (key, item) in &current_access {
        if !baseline_access.contains_key(key) {
            result.added_access.push(change(item));
        }
    }
    for (key, item) in &baseline_access {
        if !current_access.contains_key(key) && both_complete && same_account {
            if baseline.review_acl
                && current.review_acl
                && current_shares
                    .get(&key.0)
                    .is_some_and(|share| share.acl_status == "observed")
            {
                result.removed_access.push(change(item));
            } else {
                missing_coverage = true;
            }
        }
    }
    if missing_coverage {
        result.notes.push("At least one previous finding could not be reassessed because its share or DACL is outside the current coverage.".into());
    }
    result.incomplete = !comparable || missing_coverage;
    result
        .added
        .sort_by(|left, right| left.path.cmp(&right.path));
    result
        .removed
        .sort_by(|left, right| left.path.cmp(&right.path));
    result
        .changed
        .sort_by(|left, right| left.path.cmp(&right.path));
    result
        .added_access
        .sort_by(|left, right| left.path.cmp(&right.path));
    result
        .removed_access
        .sort_by(|left, right| left.path.cmp(&right.path));
    result
}

/// Resolve the two scan identifiers a comparison request names.
pub fn pair<'a>(
    scans: &'a [ScanSnapshot],
    baseline_id: &str,
    current_id: &str,
) -> Result<(&'a ScanSnapshot, &'a ScanSnapshot), String> {
    if baseline_id == current_id {
        return Err("Select two different SMB scans".into());
    }
    let baseline = scans
        .iter()
        .find(|scan| scan.id == baseline_id)
        .ok_or("Baseline SMB scan not found")?;
    let current = scans
        .iter()
        .find(|scan| scan.id == current_id)
        .ok_or("Current SMB scan not found")?;
    for scan in [baseline, current] {
        if ["queued", "running", "cancelling"].contains(&scan.status.as_str()) {
            return Err("Wait for both SMB scans to finish before comparing".into());
        }
    }
    Ok((baseline, current))
}

/// Build the comparison response body the UI consumes.
pub fn comparison_value(comparison: &Comparison) -> Value {
    let mut map = Map::new();
    map.insert("baseline_id".into(), json!(comparison.baseline_id));
    map.insert("current_id".into(), json!(comparison.current_id));
    map.insert("added".into(), json!(comparison.added));
    map.insert("removed".into(), json!(comparison.removed));
    map.insert("changed".into(), json!(comparison.changed));
    map.insert("added_access".into(), json!(comparison.added_access));
    map.insert("removed_access".into(), json!(comparison.removed_access));
    map.insert("incomplete".into(), json!(comparison.incomplete));
    map.insert("notes".into(), json!(comparison.notes));
    Value::Object(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smb_scan::{FindingSnapshot, HostSnapshot, ScanSnapshot, ShareSnapshot};

    fn finding(path: &str, severity: &str, category: &str, id: u64) -> FindingSnapshot {
        FindingSnapshot {
            id,
            path: path.into(),
            name: path.rsplit('\\').next().unwrap_or(path).into(),
            size: 128,
            severity: severity.into(),
            category: category.into(),
            markers: vec!["custom_keyword:payroll".into()],
            sha256: format!("{:064x}", id),
            downloaded: true,
        }
    }

    fn access(id: &str, severity: &str) -> crate::smb_scan::AccessFindingSnapshot {
        crate::smb_scan::AccessFindingSnapshot {
            id: id.into(),
            severity: severity.into(),
            title: format!("Finding {id}"),
            evidence: "DACL allows Everyone mask 0x00000002.".into(),
        }
    }

    fn share(
        name: &str,
        findings: Vec<FindingSnapshot>,
        access: Vec<crate::smb_scan::AccessFindingSnapshot>,
    ) -> ShareSnapshot {
        ShareSnapshot {
            name: name.into(),
            status: "completed".into(),
            rights: vec!["read".into()],
            acl_status: "observed".into(),
            maximal_access: 0x120089,
            files: 10,
            truncated: false,
            findings,
            access_findings: access,
        }
    }

    fn scan(id: &str, username: &str, shares: Vec<ShareSnapshot>, truncated: bool) -> ScanSnapshot {
        let totals_findings = shares.iter().map(|s| s.findings.len()).sum();
        let totals_access = shares.iter().map(|s| s.access_findings.len()).sum();
        ScanSnapshot {
            id: id.into(),
            name: format!("Scan {id}"),
            status: "completed".into(),
            created_at: 1_700_000_000,
            auth: "password".into(),
            username: username.into(),
            domain: Some("WORKGROUP".into()),
            targets: 1,
            max_depth: 3,
            review_acl: true,
            min_severity: String::new(),
            download_policy: "all".into(),
            exclude_keywords: Vec::new(),
            exclude_extensions: Vec::new(),
            truncated,
            totals_hosts: 1,
            totals_shares: shares.len(),
            totals_files: 10,
            totals_findings,
            totals_access_findings: totals_access,
            file_selection: Default::default(),
            hosts: vec![HostSnapshot {
                host: "192.0.2.10".into(),
                status: "completed".into(),
                error: None,
                dialect: "3.0.2".into(),
                shares,
            }],
        }
    }

    #[test]
    fn html_recommends_actions_for_access_and_file_findings() {
        let html = html(&scan(
            "s1",
            "user",
            vec![share(
                "Data",
                vec![
                    finding("dir\\aws.txt", "critical", "cloud_credentials", 1),
                    finding("dir\\other.bin", "low", "custom_match", 2),
                ],
                vec![access("smb-acl-world-writable", "critical")],
            )],
            false,
        ));
        assert_eq!(html.matches("<th>Recommended action</th>").count(), 2);
        assert!(html.contains("Remove write access for Everyone, Guests and Authenticated Users"));
        assert!(html.contains("Rotate the exposed credentials"));
        assert!(html.contains("Confirm whether the file is sensitive"));
    }

    #[test]
    fn sarif_levels_match_main_export_and_uris_are_encoded() {
        let mut ipv6 = scan(
            "s1",
            "user",
            vec![share(
                "Team Share#1",
                vec![finding("a", " HIGH ", "credential_store", 1)],
                vec![access("smb-share-write-access", "Medium")],
            )],
            false,
        );
        ipv6.hosts[0].host = "2001:db8::10".into();
        let document = sarif(&ipv6).unwrap();
        let results = document["runs"][0]["results"].as_array().unwrap();
        let mut levels: Vec<&str> = results
            .iter()
            .map(|r| r["level"].as_str().unwrap())
            .collect();
        levels.sort_unstable();
        assert_eq!(levels, vec!["error", "warning"]);
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "smb://[2001:db8::10]/Team%20Share%231"
        );
    }

    #[test]
    fn html_report_escapes_and_states_boundaries() {
        let html = html(&scan(
            "smb-1",
            "analyst",
            vec![share(
                "Public",
                vec![finding("dir\\<script>.key", "critical", "private_key", 1)],
                vec![access("smb-acl-world-writable", "critical")],
            )],
            false,
        ));
        assert!(html.contains("SMB scan report"));
        assert!(!html.contains("<script>"), "markup must be escaped");
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("smb-acl-world-writable"));
        assert!(html.contains("private_key"));
        assert!(html.contains("critical · 2"));
        assert!(html.contains("Completed share assessments: 1 of 1 recorded shares"));
        assert!(
            html.contains("not proof that permissions are restrictive")
                || html.contains("may restrict access further")
        );
    }

    #[test]
    fn failed_hosts_are_reported_as_coverage_gaps() {
        let mut snapshot = scan("smb-1", "analyst", Vec::new(), false);
        snapshot.hosts[0].status = "failed".into();
        snapshot.hosts[0].error = Some("SMB connection failed".into());
        let html = html(&snapshot);
        assert!(
            html.contains("could not be reached"),
            "an unreachable host must be visible in the report"
        );
        assert!(
            html.contains("SMB connection failed"),
            "the per-host failure reason must be shown"
        );
    }

    #[test]
    fn empty_scan_states_absence_without_claiming_safety() {
        let html = html(&scan("smb-1", "analyst", Vec::new(), false));
        assert!(html.contains("No shares were enumerated"));
        assert!(html.contains("not proof that permissions are restrictive"));
    }

    #[test]
    fn sarif_is_deterministic_and_classifies_levels() {
        let value = scan(
            "smb-1",
            "analyst",
            vec![share(
                "Public",
                vec![
                    finding("dir\\a.key", "critical", "private_key", 2),
                    finding("dir\\b.sql", "medium", "database_export", 1),
                ],
                vec![access("smb-acl-world-writable", "critical")],
            )],
            false,
        );
        let first = sarif(&value).unwrap();
        let second = sarif(&value).unwrap();
        assert_eq!(first, second, "SARIF must be byte-identical");
        assert_eq!(first["version"], SARIF_VERSION);
        let results = first["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 3);
        let levels = results
            .iter()
            .map(|result| result["level"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert!(levels.contains(&"error"));
        assert!(levels.contains(&"warning"));
        let rules = first["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap();
        // One rule per distinct file category plus the access rule.
        assert_eq!(rules.len(), 3);
        let ids = rules
            .iter()
            .map(|rule| rule["id"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            ids,
            vec![
                "smb-acl-world-writable",
                "smb-file-database_export",
                "smb-file-private_key"
            ]
        );
    }

    #[test]
    fn sarif_bounded_rule_id_matches_its_descriptor() {
        let oversized_category = "ç".repeat(MAX_FIELD_BYTES);
        let report = sarif(&scan(
            "smb-1",
            "analyst",
            vec![share(
                "Public",
                vec![finding("a.key", "high", &oversized_category, 1)],
                Vec::new(),
            )],
            false,
        ))
        .unwrap();
        let run = &report["runs"][0];
        let result_id = &run["results"][0]["ruleId"];
        assert_eq!(result_id, &run["tool"]["driver"]["rules"][0]["id"]);
        assert!(result_id.as_str().unwrap().len() <= MAX_FIELD_BYTES);
    }

    #[test]
    fn comparison_detects_added_removed_and_changed() {
        let baseline = scan(
            "smb-1",
            "analyst",
            vec![share(
                "Public",
                vec![
                    finding("keep.key", "critical", "private_key", 1),
                    finding("gone.key", "high", "private_key", 2),
                    finding("moved.sql", "medium", "database_export", 3),
                ],
                vec![access("smb-share-write-access", "medium")],
            )],
            false,
        );
        let current = scan(
            "smb-2",
            "analyst",
            vec![share(
                "Public",
                vec![
                    finding("keep.key", "critical", "private_key", 4),
                    finding("moved.sql", "high", "database_export", 5),
                    finding("new.key", "critical", "private_key", 6),
                ],
                Vec::new(),
            )],
            false,
        );
        let comparison = compare(&baseline, &current);
        assert_eq!(
            comparison
                .added
                .iter()
                .map(|c| c.path.as_str())
                .collect::<Vec<_>>(),
            vec!["new.key"]
        );
        assert_eq!(
            comparison
                .removed
                .iter()
                .map(|c| c.path.as_str())
                .collect::<Vec<_>>(),
            vec!["gone.key"]
        );
        assert_eq!(
            comparison
                .changed
                .iter()
                .map(|c| c.path.as_str())
                .collect::<Vec<_>>(),
            vec!["moved.sql"]
        );
        assert_eq!(comparison.added_access.len(), 0);
        assert_eq!(
            comparison.removed_access.first().map(|c| c.path.as_str()),
            Some("smb-share-write-access")
        );
        assert!(!comparison.incomplete);
        assert!(comparison.notes.is_empty());
    }

    #[test]
    fn comparison_refuses_to_call_missing_files_removed_when_not_comparable() {
        let baseline = scan(
            "smb-1",
            "analyst",
            vec![share(
                "Public",
                vec![finding("gone.key", "high", "private_key", 1)],
                Vec::new(),
            )],
            true,
        );
        let current = scan(
            "smb-2",
            "guest",
            vec![share("Public", Vec::new(), Vec::new())],
            false,
        );
        let comparison = compare(&baseline, &current);
        assert!(comparison.incomplete);
        assert!(
            comparison.removed.is_empty(),
            "a truncated or differently authenticated scan must not report deletions"
        );
        assert_eq!(comparison.notes.len(), 2);
    }

    #[test]
    fn comparison_requires_the_same_share_and_observed_permissions() {
        let baseline = scan(
            "smb-1",
            "analyst",
            vec![share(
                "Public",
                vec![finding("gone.key", "high", "private_key", 1)],
                vec![access("smb-acl-world-writable", "critical")],
            )],
            false,
        );
        let current = scan(
            "smb-2",
            "analyst",
            vec![share("Public", vec![], vec![])],
            false,
        );

        let mut denied = current.clone();
        denied.hosts[0].shares[0].acl_status = "denied".into();
        let comparison = compare(&baseline, &denied);
        assert_eq!(comparison.removed.len(), 1);
        assert!(comparison.removed_access.is_empty());
        assert!(comparison.incomplete);

        let mut failed = current.clone();
        failed.hosts[0].status = "failed".into();
        failed.hosts[0].shares.clear();
        let mut cancelled = current.clone();
        cancelled.status = "cancelled".into();
        let mut different_domain = current.clone();
        different_domain.domain = Some("EXAMPLE".into());
        for snapshot in [failed, cancelled, different_domain] {
            let comparison = compare(&baseline, &snapshot);
            assert!(comparison.removed.is_empty());
            assert!(comparison.removed_access.is_empty());
            assert!(comparison.incomplete);
            assert!(!comparison.notes.is_empty());
        }

        let mut different_filter = current;
        different_filter.file_selection.categories = vec!["database_export".into()];
        let comparison = compare(&baseline, &different_filter);
        assert!(comparison.removed.is_empty());
        assert_eq!(comparison.removed_access.len(), 1);
        assert!(comparison.incomplete);
    }

    #[test]
    fn comparison_requires_two_finished_distinct_scans() {
        let first = scan("smb-1", "analyst", Vec::new(), false);
        let mut running = scan("smb-2", "analyst", Vec::new(), false);
        running.status = "running".into();
        let scans = vec![first.clone(), running];
        assert!(pair(&scans, "smb-1", "smb-1").is_err());
        assert!(pair(&scans, "smb-1", "missing").is_err());
        assert!(pair(&scans, "smb-1", "smb-2").is_err());
        let finished = vec![first, scan("smb-3", "analyst", Vec::new(), false)];
        assert!(pair(&finished, "smb-1", "smb-3").is_ok());
    }
}
