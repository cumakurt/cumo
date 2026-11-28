// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded import and matching for public NVD/CISA vulnerability intelligence.
//! Version matches are candidates; this module never executes exploit payloads.
use crate::{fingerprint::Fingerprint, model::Finding};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    process::{Command, Stdio},
    thread,
};

pub const MAX_RECORDS: usize = 20_000;
pub const MAX_IMPORT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_KEV_IDS: usize = 100_000;

pub fn fetch_cisa_kev() -> Result<Vec<u8>, String> {
    fetch_json(
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        &[],
    )
}

pub fn fetch_nvd_keyword(keyword: &str) -> Result<Vec<u8>, String> {
    if keyword.trim().is_empty() || keyword.len() > 160 || keyword.chars().any(char::is_control) {
        return Err("NVD product search must contain 1–160 printable characters".into());
    }
    fetch_json(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        &[
            "--get",
            "--data-urlencode",
            &format!("keywordSearch={}", keyword.trim()),
            "--data-urlencode",
            "resultsPerPage=2000",
        ],
    )
}

fn fetch_json(url: &str, query: &[&str]) -> Result<Vec<u8>, String> {
    let mut command = Command::new("curl");
    command.args([
        "--disable",
        "--silent",
        "--show-error",
        "--fail",
        "--max-time",
        "30",
        "--connect-timeout",
        "5",
        "--max-filesize",
        "16777216",
        "--proto",
        "=https",
        "--tlsv1.2",
    ]);
    command
        .args(query)
        .arg(url)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|_| "Online vulnerability updates require curl".to_string())?;
    let stdout = child
        .stdout
        .take()
        .ok_or("Could not read vulnerability feed")?;
    let reader = thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stdout
            .take(MAX_IMPORT_BYTES as u64 + 1)
            .read_to_end(&mut bytes);
        bytes
    });
    let output = child
        .wait_with_output()
        .map_err(|_| "Vulnerability feed request did not complete")?;
    let bytes = reader
        .join()
        .map_err(|_| "Vulnerability feed reader failed")?;
    if bytes.len() > MAX_IMPORT_BYTES {
        return Err("Vulnerability feed exceeds 16 MiB".into());
    }
    if !output.status.success() {
        return Err(
            "Could not retrieve vulnerability feed; check network access and try later".into(),
        );
    }
    Ok(bytes)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct VulnerabilityRecord {
    pub applicability: Option<Value>,
    pub cve_id: String,
    pub vendor: String,
    pub product: String,
    pub platform: Option<TargetPlatform>,
    pub exact_version: Option<String>,
    pub version_start_including: Option<String>,
    pub version_start_excluding: Option<String>,
    pub version_end_including: Option<String>,
    pub version_end_excluding: Option<String>,
    pub summary: String,
    pub severity: String,
    pub cvss_score: Option<f32>,
    pub references: Vec<String>,
    pub known_exploited: bool,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum TargetPlatform {
    Windows,
    Linux,
    MacOs,
    Android,
    Ios,
    FreeBsd,
    Solaris,
}

impl TargetPlatform {
    pub(crate) fn from_cpe(value: &str) -> Option<Self> {
        match value {
            "windows" => Some(Self::Windows),
            "linux" => Some(Self::Linux),
            "mac_os_x" | "macos" | "mac_os" => Some(Self::MacOs),
            "android" => Some(Self::Android),
            "ios" | "iphone_os" => Some(Self::Ios),
            "freebsd" => Some(Self::FreeBsd),
            "solaris" => Some(Self::Solaris),
            _ => None,
        }
    }

    pub(crate) fn observed(fp: &Fingerprint) -> Option<Self> {
        fn family(name: &str) -> Option<TargetPlatform> {
            match name.to_ascii_lowercase().as_str() {
                "windows" => Some(TargetPlatform::Windows),
                "linux" => Some(TargetPlatform::Linux),
                "macos" | "mac os x" | "darwin" => Some(TargetPlatform::MacOs),
                "android" => Some(TargetPlatform::Android),
                "ios" => Some(TargetPlatform::Ios),
                "freebsd" => Some(TargetPlatform::FreeBsd),
                "solaris" | "sunos" => Some(TargetPlatform::Solaris),
                _ => None,
            }
        }
        let observed: BTreeSet<_> = fp
            .operating_system
            .iter()
            .map(String::as_str)
            .chain(fp.os_hints.iter().map(|hint| hint.family.as_str()))
            .filter_map(family)
            .collect();
        if observed.len() == 1 {
            observed.first().copied()
        } else {
            None
        }
    }
}

struct NvdMetadata<'a> {
    id: &'a str,
    summary: &'a str,
    severity: &'a str,
    score: Option<f32>,
    references: &'a [String],
    kev_ids: &'a BTreeSet<String>,
}

pub fn import_nvd(
    bytes: &[u8],
    kev_ids: &BTreeSet<String>,
) -> Result<Vec<VulnerabilityRecord>, String> {
    if bytes.len() > MAX_IMPORT_BYTES {
        return Err(
            "NVD import exceeds 16 MiB; import smaller product-specific API responses".into(),
        );
    }
    let root: Value =
        serde_json::from_slice(bytes).map_err(|e| format!("Invalid NVD JSON: {e}"))?;
    let items = root
        .get("vulnerabilities")
        .and_then(Value::as_array)
        .ok_or("Expected NVD CVE API 2.0 JSON with a vulnerabilities array")?;
    let mut out = Vec::new();
    for item in items {
        if let Some(cve) = item.get("cve") {
            out.extend(records_for_cve(cve, kev_ids));
        }
        if out.len() > MAX_RECORDS {
            return Err(format!(
                "NVD response expands beyond the {MAX_RECORDS} manual-import limit; use the automatic full-catalog mirror"
            ));
        }
    }
    validate(&out)?;
    Ok(out)
}

/// Parse a single CVE so the full mirror can stream annual files without a giant JSON tree.
pub(crate) fn records_for_cve(cve: &Value, kev_ids: &BTreeSet<String>) -> Vec<VulnerabilityRecord> {
    let id = cve.get("id").and_then(Value::as_str).unwrap_or("");
    if !valid_cve(id) {
        return Vec::new();
    }
    if cve.get("vulnStatus").and_then(Value::as_str) == Some("Rejected") {
        return Vec::new();
    }
    let summary = cve
        .get("descriptions")
        .and_then(Value::as_array)
        .and_then(|descs| {
            descs
                .iter()
                .find(|d| d.get("lang").and_then(Value::as_str) == Some("en"))
        })
        .and_then(|d| d.get("value"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let (severity, score) = cvss(cve);
    let references: Vec<String> = cve
        .get("references")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.get("url").and_then(Value::as_str))
                .filter(|url| url.starts_with("https://") || url.starts_with("http://"))
                .take(8)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let Some(configs) = cve.get("configurations").and_then(Value::as_array) else {
        return Vec::new();
    };
    let metadata = NvdMetadata {
        id,
        summary,
        severity: &severity,
        score,
        references: &references,
        kev_ids,
    };
    let mut matches = Vec::new();
    for configuration in configs {
        if crate::applicability::validate(configuration).is_ok() {
            collect_compound(configuration, configuration, false, &metadata, &mut matches);
        }
    }
    matches.retain(|record| validate_with_limit(std::slice::from_ref(record), 1).is_ok());
    matches
}

fn collect_compound(
    node: &Value,
    root: &Value,
    negated: bool,
    metadata: &NvdMetadata<'_>,
    out: &mut Vec<VulnerabilityRecord>,
) {
    let negated = negated ^ (node.get("negate").and_then(Value::as_bool) == Some(true));
    if !negated && let Some(rows) = node.get("cpeMatch").and_then(Value::as_array) {
        for row in rows
            .iter()
            .filter(|r| r.get("vulnerable").and_then(Value::as_bool) == Some(true))
        {
            let Some(criteria) = row.get("criteria").and_then(Value::as_str) else {
                continue;
            };
            let mut parts: Vec<_> = criteria.split(':').collect();
            if parts.len() != 13 || parts[2] != "a" {
                continue;
            }
            let constrained = [6, 7, 8, 9, 11, 12].iter().any(|i| parts[*i] != "*")
                || (!matches!(parts[10], "*" | "-")
                    && TargetPlatform::from_cpe(parts[10]).is_none());
            for i in [6, 7, 8, 9, 10, 11, 12] {
                parts[i] = "*";
            }
            let mut normalized = row.clone();
            normalized["criteria"] = Value::String(parts.join(":"));
            let before = out.len();
            collect_cpe(&normalized, metadata, out);
            if let Some(record) = out.get_mut(before) {
                // Ordinary simple OR records retain existing platform confidence behavior.
                if constrained || contains_compound(root) {
                    let Some(condition) = crate::applicability::bind(root, row)
                        .filter(|tree| crate::applicability::validate(tree).is_ok())
                    else {
                        out.pop();
                        continue;
                    };
                    record.applicability = Some(condition);
                } else {
                    record.platform = criteria
                        .split(':')
                        .nth(10)
                        .and_then(TargetPlatform::from_cpe);
                }
            }
        }
    }
    for key in ["nodes", "children"] {
        if let Some(children) = node.get(key).and_then(Value::as_array) {
            for child in children {
                collect_compound(child, root, negated, metadata, out);
            }
        }
    }
}
fn contains_compound(root: &Value) -> bool {
    root.get("operator").and_then(Value::as_str) == Some("AND")
        || root.get("negate").and_then(Value::as_bool) == Some(true)
        || ["nodes", "children"].iter().any(|k| {
            root.get(*k)
                .and_then(Value::as_array)
                .is_some_and(|nodes| nodes.iter().any(contains_compound))
        })
}

fn collect_cpe(m: &Value, metadata: &NvdMetadata<'_>, out: &mut Vec<VulnerabilityRecord>) {
    let Some(cpe) = parse_cpe(m.get("criteria").and_then(Value::as_str).unwrap_or("")) else {
        return;
    };
    for key in [
        "versionStartIncluding",
        "versionStartExcluding",
        "versionEndIncluding",
        "versionEndExcluding",
    ] {
        if m.get(key).is_some() && optional_version(m, key).is_none() {
            // Never discard a supplied bound and accidentally widen the range.
            return;
        }
    }
    let start_in = optional_version(m, "versionStartIncluding");
    let start_ex = optional_version(m, "versionStartExcluding");
    let end_in = optional_version(m, "versionEndIncluding");
    let end_ex = optional_version(m, "versionEndExcluding");
    // An unbounded wildcard CPE gives no version evidence and is not useful for
    // a network-side version detector.
    if cpe.version.is_none()
        && start_in.is_none()
        && start_ex.is_none()
        && end_in.is_none()
        && end_ex.is_none()
    {
        return;
    }
    out.push(VulnerabilityRecord {
        applicability: None,
        cve_id: metadata.id.into(),
        vendor: cpe.vendor,
        product: cpe.product,
        platform: cpe.platform,
        exact_version: cpe.version,
        version_start_including: start_in,
        version_start_excluding: start_ex,
        version_end_including: end_in,
        version_end_excluding: end_ex,
        summary: metadata
            .summary
            .chars()
            .scan(0, |bytes, c| {
                *bytes += c.len_utf8();
                (*bytes <= 1400).then_some(c)
            })
            .collect(),
        severity: metadata.severity.into(),
        cvss_score: metadata.score,
        references: metadata.references.iter().take(8).cloned().collect(),
        known_exploited: metadata.kev_ids.contains(metadata.id),
    });
}

pub fn import_kev(bytes: &[u8]) -> Result<BTreeSet<String>, String> {
    if bytes.len() > MAX_IMPORT_BYTES {
        return Err("CISA KEV import exceeds 16 MiB".into());
    }
    let root: Value =
        serde_json::from_slice(bytes).map_err(|e| format!("Invalid CISA KEV JSON: {e}"))?;
    let items = root
        .get("vulnerabilities")
        .and_then(Value::as_array)
        .ok_or("Expected CISA KEV JSON with a vulnerabilities array")?;
    let ids = items
        .iter()
        .filter_map(|item| item.get("cveID").and_then(Value::as_str))
        .filter(|id| valid_cve(id))
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
    if ids.len() > MAX_KEV_IDS {
        return Err(format!("CISA KEV import exceeds {MAX_KEV_IDS} identifiers"));
    }
    if ids.is_empty() {
        return Err("CISA KEV document contained no valid CVE identifiers".into());
    }
    Ok(ids)
}

pub fn apply_kev(records: &mut [VulnerabilityRecord], ids: &BTreeSet<String>) {
    for r in records {
        r.known_exploited = ids.contains(&r.cve_id);
    }
}

pub fn validate(records: &[VulnerabilityRecord]) -> Result<(), String> {
    validate_with_limit(records, MAX_RECORDS)
}

pub(crate) fn validate_with_limit(
    records: &[VulnerabilityRecord],
    limit: usize,
) -> Result<(), String> {
    if records.len() > limit {
        return Err(format!(
            "At most {limit} vulnerability records are supported"
        ));
    }
    for r in records {
        if let Some(condition) = &r.applicability {
            crate::applicability::validate(condition)?;
        }
        if !valid_cve(&r.cve_id)
            || r.vendor.trim().is_empty()
            || r.vendor.len() > 100
            || r.vendor.chars().any(char::is_control)
            || r.product.trim().is_empty()
            || r.product.len() > 160
            || r.product.chars().any(char::is_control)
            || r.summary.len() > 1400
            || !["critical", "high", "medium", "low", "info"].contains(&r.severity.as_str())
            || r.cvss_score
                .is_some_and(|n| !n.is_finite() || !(0.0..=10.0).contains(&n))
            || r.references.len() > 8
            || r.references
                .iter()
                .any(|u| !(u.starts_with("https://") || u.starts_with("http://")) || u.len() > 2048)
        {
            return Err(format!(
                "Invalid vulnerability intelligence record: {}",
                r.cve_id
            ));
        }
        for version in [
            &r.exact_version,
            &r.version_start_including,
            &r.version_start_excluding,
            &r.version_end_including,
            &r.version_end_excluding,
        ]
        .into_iter()
        .flatten()
        {
            if version.is_empty()
                || version.len() > 100
                || !version
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._+-~".contains(&b))
            {
                return Err(format!("Invalid version range in {}", r.cve_id));
            }
        }
    }
    Ok(())
}

pub fn validate_kev_ids(ids: &BTreeSet<String>) -> Result<(), String> {
    if ids.len() > MAX_KEV_IDS || ids.iter().any(|id| !valid_cve(id)) {
        return Err("Workspace contains invalid or excessive KEV identifiers".into());
    }
    Ok(())
}

#[cfg(test)]
pub fn analyze(
    host: &str,
    service: &crate::model::Service,
    records: &[VulnerabilityRecord],
) -> Vec<Finding> {
    analyze_records(
        host,
        service,
        records.iter(),
        &BTreeSet::new(),
        &BTreeMap::new(),
    )
}

fn confidence_rank(confidence: &str) -> u8 {
    match confidence {
        "product_and_version_and_platform_hint" => 4,
        "product_and_version_match" => 3,
        "version_match_distro_ambiguous" | "product_and_version_vendor_unverified" => 2,
        "product_version_platform_conflict" => 1,
        _ => 0,
    }
}

/// Prefer higher confidence; on a tie keep KEV and then the higher CVSS score.
fn should_replace_cve_candidate(
    existing: &Finding,
    confidence: &str,
    known_exploited: bool,
    cvss: Option<f32>,
) -> bool {
    let existing_rank = confidence_rank(&existing.confidence);
    let new_rank = confidence_rank(confidence);
    if new_rank > existing_rank {
        return true;
    }
    if new_rank < existing_rank {
        return false;
    }
    if known_exploited && !existing.known_exploited {
        return true;
    }
    if !known_exploited && existing.known_exploited {
        return false;
    }
    match (cvss, existing.cvss_score) {
        (Some(new), Some(old)) => new > old,
        (Some(_), None) => true,
        _ => false,
    }
}

fn analyze_records<'a>(
    host: &str,
    service: &crate::model::Service,
    records: impl Iterator<Item = &'a VulnerabilityRecord>,
    kev_ids: &BTreeSet<String>,
    epss_scores: &BTreeMap<String, crate::epss::EpssEntry>,
) -> Vec<Finding> {
    let mut best_by_cve = BTreeMap::<String, Finding>::new();
    let observations = observed_products(&service.fingerprint);
    let observed_platform = TargetPlatform::observed(&service.fingerprint);
    for record in records {
        if record.applicability.as_ref().is_some_and(|condition| {
            crate::applicability::evaluate(condition, &service.fingerprint) != Some(true)
        }) {
            continue;
        }
        let os_conflicting = service.fingerprint.os_confidence == "conflicting";
        let platform_conflict = record
            .platform
            .is_some_and(|required| observed_platform.is_some_and(|observed| observed != required))
            || (record.platform.is_some() && os_conflicting);
        // Skip when a platform CPE is required but no OS family was observed at all.
        // Conflicting OS hints demote instead of dropping (including KEV candidates).
        if record.platform.is_some() && observed_platform.is_none() && !os_conflicting {
            continue;
        }
        let Some(observation) = observations.iter().find(|observed| {
            observed
                .vendor
                .as_deref()
                .is_none_or(|vendor| vendor_matches(&record.vendor, vendor))
                && product_matches(&record.vendor, &record.product, &observed.name)
                && version_matches(&observed.version, record)
        }) else {
            continue;
        };
        let observed = &observation.name;
        let v = &observation.version;
        let known_exploited = record.known_exploited || kev_ids.contains(&record.cve_id);
        let version_display = range_summary(record);
        let distro_ambiguous = version_looks_distro_packaged(v);
        let vendor_unverified = observation.vendor_unconstrained;
        let confidence = if platform_conflict {
            "product_version_platform_conflict"
        } else if distro_ambiguous {
            "version_match_distro_ambiguous"
        } else if vendor_unverified {
            "product_and_version_vendor_unverified"
        } else if record.platform.is_some() {
            "product_and_version_and_platform_hint"
        } else {
            "product_and_version_match"
        };
        if best_by_cve.get(&record.cve_id).is_some_and(|existing| {
            !should_replace_cve_candidate(existing, confidence, known_exploited, record.cvss_score)
        }) {
            continue;
        }
        let platform_evidence = if platform_conflict && os_conflicting {
            format!(
                " Required CPE platform {:?} cannot be affirmed because OS hints conflict (os_confidence=conflicting); confidence is demoted.",
                record.platform
            )
        } else if platform_conflict {
            format!(
                " Required CPE platform {:?} conflicts with observed OS-family hint {:?}; confidence is demoted.",
                record.platform, observed_platform
            )
        } else {
            record.platform.map(|platform| format!(" Required CPE target platform {platform:?} matched an observed OS-family hint; this platform hint is unverified.")).unwrap_or_default()
        };
        let distro_note = if distro_ambiguous {
            " Observed version looks like a distribution package build; vendor backports may not match NVD ranges."
        } else {
            ""
        };
        let vendor_note = if vendor_unverified {
            " Observed product name had no vendor constraint, so this candidate is demoted."
        } else {
            ""
        };
        let evidence = format!(
            "Observed product/version: {observed} {v}. NVD CPE product matched {}:{} with affected range {version_display}.{platform_evidence}{distro_note}{vendor_note} NVD summary: {} This is a version-based CVE candidate; remote fingerprint evidence may be inaccurate and the vulnerability was not exploit-tested.{}",
            record.vendor,
            record.product,
            record.summary,
            if known_exploited {
                " CISA KEV lists this CVE as known exploited."
            } else {
                ""
            }
        );
        let rule_id = format!(
            "intel-{}-{}",
            record.cve_id.to_ascii_lowercase(),
            service.port
        );
        let mut finding = Finding {
            id: format!("{host}:{}:{rule_id}", service.port),
            host: host.into(),
            port: service.port,
            title: format!("{} · {}", record.cve_id, record.product),
            severity: record.severity.clone(),
            evidence: evidence.clone(),
            recommendation: format!(
                "Check the vendor advisory and upgrade to a fixed release. Verify the installed build and vendor backports before remediation. {}",
                record.references.first().cloned().unwrap_or_default()
            ),
            rule_id,
            status: "open".into(),
            history: vec![crate::model::FindingEvent {
                timestamp: crate::store::now(),
                action: "observed".into(),
                status: "open".into(),
                evidence,
            }],
            finding_type: "version_match_candidate".into(),
            confidence: confidence.into(),
            vulnerability_id: Some(record.cve_id.clone()),
            cvss_score: record.cvss_score,
            known_exploited,
            epss_score: None,
            epss_percentile: None,
            description: crate::model::normalize_description(&record.summary),
            http_exchange: None,
            references: record.references.clone(),
        };
        crate::epss::apply_epss(&mut finding, epss_scores);
        if let Some(score) = finding.epss_score {
            finding.evidence.push_str(&format!(
                " FIRST EPSS score {score:.5} (percentile {:.5}); triage signal only, not proof of exploitation.",
                finding.epss_percentile.unwrap_or(0.0)
            ));
        }
        best_by_cve.insert(record.cve_id.clone(), finding);
    }
    best_by_cve.into_values().collect()
}

pub(crate) fn version_looks_distro_packaged(version: &str) -> bool {
    let lower = version.to_ascii_lowercase();
    let el_release = lower.as_bytes().windows(4).any(|window| {
        window[0] == b'.' && window[1] == b'e' && window[2] == b'l' && window[3].is_ascii_digit()
    });
    lower.contains("+deb")
        || lower.contains("ubuntu")
        || el_release
        || lower.contains("rpm")
        || lower.contains("~dfsg")
        || lower.contains("+git")
}

struct ObservedProduct {
    name: String,
    version: String,
    vendor: Option<String>,
    /// Technology hints that are not the identified product have no vendor.
    /// Those matches stay visible but are demoted.
    vendor_unconstrained: bool,
}
fn observed_products(fp: &Fingerprint) -> Vec<ObservedProduct> {
    let mut out = Vec::new();
    for cpe in &fp.inventory_cpes {
        if crate::inventory::valid_cpe(cpe) {
            let p: Vec<_> = cpe.split(':').collect();
            if p[2] == "a" && !matches!(p[5], "*" | "-") {
                out.push(ObservedProduct {
                    name: p[4].into(),
                    version: p[5].into(),
                    vendor: Some(p[3].into()),
                    vendor_unconstrained: false,
                });
            }
        }
    }
    if let (Some(product), Some(version)) = (fp.product.as_deref(), fp.version.as_deref()) {
        for name in [
            format!("{} {product}", fp.vendor.as_deref().unwrap_or(""))
                .trim()
                .to_owned(),
            product.to_owned(),
        ] {
            out.push(ObservedProduct {
                name,
                version: version.to_owned(),
                vendor: fp.vendor.clone(),
                vendor_unconstrained: false,
            });
        }
    }
    for technology in &fp.technologies {
        if let Some(version) = &technology.version {
            // The primary product is also recorded as a technology. Preserve its
            // vendor constraint through that alternate observation path.
            let inherited = fp
                .product
                .as_ref()
                .is_some_and(|p| norm(p) == norm(&technology.name));
            let vendor = if inherited { fp.vendor.clone() } else { None };
            out.push(ObservedProduct {
                name: technology.name.clone(),
                version: version.clone(),
                vendor,
                vendor_unconstrained: !inherited,
            });
        }
    }
    out
}
fn vendor_matches(expected: &str, observed: &str) -> bool {
    fn canonical(vendor: &str) -> String {
        let normalized = norm(vendor);
        match normalized.as_str() {
            "apachesoftwarefoundation" => "apache".into(),
            "microsoftcorporation" => "microsoft".into(),
            "oraclecorporation" => "oracle".into(),
            "openbsdproject" => "openbsd".into(),
            _ => normalized,
        }
    }
    canonical(expected) == canonical(observed)
}

pub(crate) fn product_matches(vendor: &str, product: &str, observed: &str) -> bool {
    product_keys(vendor, product).contains(&norm(observed))
}

fn product_keys(vendor: &str, product: &str) -> BTreeSet<String> {
    let aliases: &[&str] = match product.to_ascii_lowercase().as_str() {
        "http_server" if vendor.eq_ignore_ascii_case("apache") => {
            &["apache", "apache httpd", "httpd", "apache http server"]
        }
        "apache_tomcat" | "tomcat" if vendor.eq_ignore_ascii_case("apache") => {
            &["tomcat", "apache tomcat"]
        }
        "internet_information_services" | "iis" if vendor.eq_ignore_ascii_case("microsoft") => {
            &["iis", "microsoft iis", "microsoft-iis"]
        }
        "openssh" => &["openssh"],
        "wordpress" => &["wordpress"],
        "nginx" => &["nginx"],
        "postgresql" => &["postgresql", "postgres"],
        "mysql"
            if vendor.eq_ignore_ascii_case("oracle") || vendor.eq_ignore_ascii_case("mysql") =>
        {
            &["mysql", "mysql server", "oracle mysql"]
        }
        "mariadb" => &["mariadb", "maria db"],
        "redis" => &["redis", "redis server"],
        "openssl" => &["openssl"],
        "php" => &["php"],
        "jquery" => &["jquery"],
        "bootstrap" => &["bootstrap"],
        "node.js" | "nodejs" => &["node.js", "nodejs", "node"],
        "caddy" => &["caddy"],
        "lighttpd" => &["lighttpd"],
        "traefik" => &["traefik"],
        "varnish" => &["varnish", "varnish cache"],
        "django" => &["django"],
        "flask" => &["flask"],
        "laravel" => &["laravel"],
        "rails" | "ruby_on_rails" => &["rails", "ruby on rails"],
        "spring_boot" | "spring-boot" => &["spring boot", "spring-boot"],
        "react" => &["react"],
        "vue" | "vue.js" => &["vue", "vue.js"],
        "angular" => &["angular"],
        "lodash" => &["lodash"],
        "magento" => &["magento"],
        "joomla" | "joomla!" => &["joomla"],
        "drupal" => &["drupal"],
        _ => &[],
    };
    let mut keys = BTreeSet::from([norm(product), norm(&format!("{vendor} {product}"))]);
    for alias in aliases {
        keys.insert(norm(alias));
        keys.insert(norm(&format!("{vendor} {alias}")));
    }
    keys
}

/// A product index avoids comparing every service with every record in the full mirror.
#[derive(Default)]
pub struct IndexedCatalog {
    records: Vec<VulnerabilityRecord>,
    products: BTreeMap<String, Vec<usize>>,
    pub cves: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct ApplicabilityReview {
    pub cve_id: String,
    pub product: String,
    pub status: &'static str,
    pub reason: &'static str,
    pub affected_range: String,
    pub evidence: Vec<String>,
    pub missing_criteria: Vec<String>,
}
impl ApplicabilityReview {
    pub(crate) fn rank(&self) -> u8 {
        match self.status {
            "affected" => 2,
            "unknown" => 1,
            _ => 0,
        }
    }
}

fn review_record(record: &VulnerabilityRecord, fp: &Fingerprint) -> Option<ApplicabilityReview> {
    let mut evidence = Vec::new();
    let mut versions = Vec::new();
    for cpe in &fp.inventory_cpes {
        if !crate::inventory::valid_cpe(cpe) {
            continue;
        }
        let parts: Vec<_> = cpe.split(':').collect();
        if parts[2] == "a" && parts[3] == record.vendor && parts[4] == record.product {
            evidence.push(cpe.clone());
            versions.push(match parts[5] {
                "*" | "-" => None,
                version if version_looks_distro_packaged(version) => None,
                version => version_match_state(version, record),
            });
        }
    }
    let candidate = fp.product.as_ref().is_some_and(|product| {
        fp.vendor
            .as_deref()
            .is_none_or(|vendor| vendor_matches(&record.vendor, vendor))
            && product_matches(&record.vendor, &record.product, product)
    }) || fp
        .technologies
        .iter()
        .any(|tech| product_matches(&record.vendor, &record.product, &tech.name));
    if versions.is_empty() && !candidate {
        return None;
    }
    let has_affected_version = versions.contains(&Some(true));
    let outside_range = !versions.is_empty() && versions.iter().all(|state| *state == Some(false));
    let mut missing_criteria = Vec::new();
    let (status, reason) = if outside_range {
        (
            "not_affected",
            "Recorded versions for this product fall outside the catalog range",
        )
    } else if !has_affected_version {
        (
            "unknown",
            "An exact comparable version from structured product inventory is required",
        )
    } else {
        let condition = record
            .applicability
            .as_ref()
            .map(|condition| {
                // Use declared inventory for an affirmative decision. Fingerprints and
                // banner hints continue to support the separate candidate engine.
                missing_criteria = crate::applicability::missing_criteria(condition, fp);
                crate::applicability::evaluate_inventory(condition, fp)
            })
            .unwrap_or_else(|| {
                record.platform.map_or(Some(true), |platform| {
                    let observed: BTreeSet<_> = fp
                        .inventory_cpes
                        .iter()
                        .filter_map(|cpe| {
                            if !crate::inventory::valid_cpe(cpe) {
                                return None;
                            }
                            let parts: Vec<_> = cpe.split(':').collect();
                            if parts[2] != "o" {
                                return None;
                            }
                            TargetPlatform::from_cpe(parts[4])
                        })
                        .collect();
                    (observed.len() == 1).then(|| observed.contains(&platform))
                })
            });
        match condition {
            Some(true) => (
                "affected",
                "Recorded product, version and applicable catalog prerequisites match",
            ),
            Some(false) => (
                "not_affected",
                "Recorded inventory contradicts a catalog prerequisite",
            ),
            None => (
                "unknown",
                "A platform or configuration prerequisite could not be verified",
            ),
        }
    };
    evidence.truncate(8);
    Some(ApplicabilityReview {
        cve_id: record.cve_id.clone(),
        product: format!("{}:{}", record.vendor, record.product),
        status,
        reason,
        affected_range: range_summary(record),
        evidence,
        missing_criteria,
    })
}
impl IndexedCatalog {
    pub fn new(mut records: Vec<VulnerabilityRecord>) -> Self {
        for record in &mut records {
            if let Some(repaired) = record
                .applicability
                .as_ref()
                .and_then(crate::applicability::repair_legacy_binding)
            {
                record.applicability = Some(repaired);
            }
        }
        let mut products: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        let mut cves = BTreeSet::new();
        for (i, record) in records.iter().enumerate() {
            cves.insert(record.cve_id.as_str());
            for key in product_keys(&record.vendor, &record.product) {
                products.entry(key).or_default().push(i);
            }
        }
        let cves = cves.len();
        Self {
            records,
            products,
            cves,
        }
    }
    pub fn applicability_gaps(&self, service: &crate::model::Service) -> usize {
        let mut indices = BTreeSet::new();
        let observations = observed_products(&service.fingerprint);
        let fp = &service.fingerprint;
        let mut unversioned = Vec::new();
        if let (Some(product), None) = (&fp.product, &fp.version) {
            unversioned.push((product.as_str(), fp.vendor.as_deref()));
        }
        for technology in &fp.technologies {
            if technology.version.is_none() {
                let vendor = fp
                    .product
                    .as_ref()
                    .filter(|product| norm(product) == norm(&technology.name))
                    .and(fp.vendor.as_deref());
                unversioned.push((technology.name.as_str(), vendor));
            }
        }
        for cpe in &fp.inventory_cpes {
            if crate::inventory::valid_cpe(cpe) {
                let parts: Vec<_> = cpe.split(':').collect();
                if parts[2] == "a" && matches!(parts[5], "*" | "-") {
                    unversioned.push((
                        parts[4],
                        (!matches!(parts[3], "*" | "-")).then_some(parts[3]),
                    ));
                }
            }
        }
        for observed in &observations {
            if let Some(matched) = self.products.get(&norm(&observed.name)) {
                indices.extend(matched.iter().copied());
            }
        }
        for (name, _) in &unversioned {
            if let Some(matched) = self.products.get(&norm(name)) {
                indices.extend(matched.iter().copied());
            }
        }
        indices
            .into_iter()
            .filter(|i| {
                let record = &self.records[*i];
                let versioned_relevant = observations.iter().any(|observed| {
                    observed
                        .vendor
                        .as_deref()
                        .is_none_or(|vendor| vendor_matches(&record.vendor, vendor))
                        && product_matches(&record.vendor, &record.product, &observed.name)
                });
                let unversioned_relevant = unversioned.iter().any(|(name, vendor)| {
                    vendor.is_none_or(|vendor| vendor_matches(&record.vendor, vendor))
                        && product_matches(&record.vendor, &record.product, name)
                });
                if !versioned_relevant && !unversioned_relevant {
                    return false;
                }
                if let Some(condition) = &record.applicability {
                    match crate::applicability::evaluate(condition, &service.fingerprint) {
                        None => return true,
                        Some(false) => return false,
                        Some(true) => {}
                    }
                }
                let bounded = record.exact_version.is_some()
                    || record.version_start_including.is_some()
                    || record.version_start_excluding.is_some()
                    || record.version_end_including.is_some()
                    || record.version_end_excluding.is_some();
                if !bounded {
                    return false;
                }
                let mut unknown = unversioned_relevant;
                for observed in &observations {
                    if observed
                        .vendor
                        .as_deref()
                        .is_some_and(|vendor| !vendor_matches(&record.vendor, vendor))
                        || !product_matches(&record.vendor, &record.product, &observed.name)
                    {
                        continue;
                    }
                    match version_match_state(&observed.version, record) {
                        Some(true) => return false,
                        None => unknown = true,
                        Some(false) => {}
                    }
                }
                unknown
            })
            .count()
    }
    pub fn applicability_review(
        &self,
        service: &crate::model::Service,
    ) -> Vec<ApplicabilityReview> {
        let fp = &service.fingerprint;
        let products = fp
            .product
            .iter()
            .map(String::as_str)
            .chain(fp.technologies.iter().map(|tech| tech.name.as_str()))
            .chain(fp.inventory_cpes.iter().filter_map(|cpe| {
                crate::inventory::valid_cpe(cpe)
                    .then(|| cpe.split(':').nth(4))
                    .flatten()
            }));
        let indices: BTreeSet<_> = products
            .filter_map(|name| self.products.get(&norm(name)))
            .flatten()
            .copied()
            .collect();
        let mut by_cve = BTreeMap::<String, ApplicabilityReview>::new();
        for review in indices
            .into_iter()
            .filter_map(|index| review_record(&self.records[index], fp))
        {
            if by_cve
                .get(&review.cve_id)
                .is_none_or(|current| review.rank() > current.rank())
            {
                by_cve.insert(review.cve_id.clone(), review);
            }
        }
        by_cve.into_values().collect()
    }
    pub fn len(&self) -> usize {
        self.records.len()
    }
    pub fn analyze(
        &self,
        host: &str,
        service: &crate::model::Service,
        kev_ids: &BTreeSet<String>,
        epss_scores: &BTreeMap<String, crate::epss::EpssEntry>,
    ) -> Vec<Finding> {
        let mut indices = BTreeSet::new();
        for observed in observed_products(&service.fingerprint) {
            if let Some(matched) = self.products.get(&norm(&observed.name)) {
                indices.extend(matched.iter().copied());
            }
        }
        analyze_records(
            host,
            service,
            indices.into_iter().map(|i| &self.records[i]),
            kev_ids,
            epss_scores,
        )
    }
}

fn norm(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

pub(crate) fn version_matches(version: &str, r: &VulnerabilityRecord) -> bool {
    version_match_state(version, r) == Some(true)
}

pub(crate) fn version_match_state(version: &str, r: &VulnerabilityRecord) -> Option<bool> {
    if let Some(bound) = &r.version_start_including
        && compare_versions(version, bound)?.is_lt()
    {
        return Some(false);
    }
    if let Some(bound) = &r.version_start_excluding
        && !compare_versions(version, bound)?.is_gt()
    {
        return Some(false);
    }
    if let Some(bound) = &r.version_end_including
        && compare_versions(version, bound)?.is_gt()
    {
        return Some(false);
    }
    if let Some(bound) = &r.version_end_excluding
        && !compare_versions(version, bound)?.is_lt()
    {
        return Some(false);
    }
    let has_range = r.version_start_including.is_some()
        || r.version_start_excluding.is_some()
        || r.version_end_including.is_some()
        || r.version_end_excluding.is_some();
    if let Some(exact) = r.exact_version.as_deref() {
        return Some(compare_versions(version, exact)?.is_eq());
    }
    if has_range { Some(true) } else { None }
}

fn compare_versions(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    fn tokens(s: &str) -> Option<Vec<(bool, String)>> {
        let s = s.split('+').next()?;
        if s.is_empty()
            || s.len() > 100
            || !s.bytes().any(|byte| byte.is_ascii_digit())
            || s.get(..7)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("unknown"))
            || s.get(..6)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("latest"))
            || !s
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-~".contains(&b))
        {
            return None;
        }
        let mut out = Vec::new();
        let mut cur = String::new();
        let mut numeric = None;
        for c in s.chars() {
            if !c.is_ascii_alphanumeric() {
                if !cur.is_empty() {
                    out.push((numeric.unwrap(), std::mem::take(&mut cur)));
                    numeric = None;
                }
                continue;
            }
            let n = c.is_ascii_digit();
            if numeric.is_some_and(|x| x != n) {
                out.push((numeric.unwrap(), std::mem::take(&mut cur)));
            }
            numeric = Some(n);
            cur.push(c);
        }
        if !cur.is_empty() {
            out.push((numeric.unwrap(), cur));
        }
        Some(out)
    }
    let a = tokens(a)?;
    let b = tokens(b)?;
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i);
        let y = b.get(i);
        let ord = match (x, y) {
            (None, None) => std::cmp::Ordering::Equal,
            // Bare letter suffixes (`a`, `b`) are OpenSSL-style post-releases, not
            // pre-releases. Only spelled-out markers demote relative to the bare version.
            (None, Some((false, s)))
                if ["alpha", "beta", "rc", "pre"]
                    .contains(&s.to_ascii_lowercase().as_str()) =>
            {
                std::cmp::Ordering::Greater
            }
            (None, Some(_)) => std::cmp::Ordering::Less,
            (Some((false, s)), None)
                if ["alpha", "beta", "rc", "pre"]
                    .contains(&s.to_ascii_lowercase().as_str()) =>
            {
                std::cmp::Ordering::Less
            }
            (Some(_), None) => std::cmp::Ordering::Greater,
            (Some((true, x)), Some((true, y))) => x
                .trim_start_matches('0')
                .len()
                .cmp(&y.trim_start_matches('0').len())
                .then_with(|| x.trim_start_matches('0').cmp(y.trim_start_matches('0'))),
            (Some((false, x)), Some((false, y))) => {
                x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase())
            }
            (Some((true, _)), Some((false, _))) => std::cmp::Ordering::Greater,
            (Some((false, _)), Some((true, _))) => std::cmp::Ordering::Less,
        };
        if ord != std::cmp::Ordering::Equal {
            return Some(ord);
        }
    }
    Some(std::cmp::Ordering::Equal)
}
fn range_summary(r: &VulnerabilityRecord) -> String {
    if let Some(v) = &r.exact_version {
        return format!("exact {v}");
    }
    format!(
        "{}{}{}{}",
        r.version_start_including
            .as_deref()
            .map(|x| format!("[{x}, "))
            .unwrap_or_default(),
        r.version_start_excluding
            .as_deref()
            .map(|x| format!("({x}, "))
            .unwrap_or_default(),
        r.version_end_including
            .as_deref()
            .map(|x| format!("{x}]"))
            .unwrap_or_default(),
        r.version_end_excluding
            .as_deref()
            .map(|x| format!("{x})"))
            .unwrap_or_default()
    )
}
fn optional_version(v: &Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && *s != "*" && *s != "-")
        .map(str::to_owned)
}
struct ParsedCpe {
    vendor: String,
    product: String,
    version: Option<String>,
    platform: Option<TargetPlatform>,
}
fn parse_cpe(cpe: &str) -> Option<ParsedCpe> {
    let p = cpe.split(':').collect::<Vec<_>>();
    if p.len() != 13 || p[0] != "cpe" || p[1] != "2.3" || p[2] != "a" {
        return None;
    }
    if [p[6], p[7], p[8], p[9], p[11], p[12]]
        .iter()
        .any(|part| !matches!(*part, "*" | "-"))
    {
        // Update/edition/language/platform/architecture constraints need inventory
        // evidence that a generic banner cannot establish.
        return None;
    }
    // Unknown target_sw must not drop the whole CPE row (false negatives).
    let platform = if matches!(p[10], "*" | "-") {
        None
    } else {
        TargetPlatform::from_cpe(p[10])
    };
    let vendor = unescape_cpe(p[3])?;
    let product = unescape_cpe(p[4])?;
    if vendor == "*" || product == "*" || vendor == "-" || product == "-" {
        return None;
    }
    let version = unescape_cpe(p[5])?;
    Some(ParsedCpe {
        vendor,
        product,
        platform,
        version: if version == "*" || version == "-" {
            None
        } else {
            Some(version)
        },
    })
}
fn unescape_cpe(s: &str) -> Option<String> {
    if s.is_empty() || s.len() > 160 || s.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    Some(s.replace("\\_", "_").replace('\\', ""))
}
fn cvss(cve: &Value) -> (String, Option<f32>) {
    for key in [
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2",
    ] {
        let Some(metrics) = cve
            .get("metrics")
            .and_then(|m| m.get(key))
            .and_then(Value::as_array)
        else {
            continue;
        };
        let metric = metrics
            .iter()
            .find(|m| m.get("type").and_then(Value::as_str) == Some("Primary"))
            .or_else(|| metrics.first())
            .and_then(|m| m.get("cvssData"));
        let Some(metric) = metric else {
            continue;
        };
        let score = metric
            .get("baseScore")
            .and_then(Value::as_f64)
            .map(|n| n as f32);
        let severity = metric
            .get("baseSeverity")
            .and_then(Value::as_str)
            .or_else(|| {
                score.map(|s| {
                    if s >= 9.0 {
                        "critical"
                    } else if s >= 7.0 {
                        "high"
                    } else if s >= 4.0 {
                        "medium"
                    } else {
                        "low"
                    }
                })
            })
            .unwrap_or("info")
            .to_ascii_lowercase();
        return (severity, score);
    }
    ("info".into(), None)
}
pub(crate) fn valid_cve(id: &str) -> bool {
    if id.len() > 40 {
        return false;
    }
    let Some((prefix, rest)) = id.split_once('-') else {
        return false;
    };
    prefix == "CVE"
        && rest.split_once('-').is_some_and(|(year, serial)| {
            year.len() == 4
                && year.bytes().all(|b| b.is_ascii_digit())
                && !serial.is_empty()
                && serial.bytes().all(|b| b.is_ascii_digit())
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn nvd() -> Vec<u8> {
        br#"{"vulnerabilities":[{"cve":{"id":"CVE-2024-12345","descriptions":[{"lang":"en","value":"Example flaw"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL"}}]},"references":[{"url":"https://vendor.example/advisory"}],"configurations":[{"nodes":[{"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*","versionStartIncluding":"2.4.0","versionEndExcluding":"2.4.60"}]}]}]}}]}"#.to_vec()
    }
    #[test]
    fn nvd_import_extracts_unambiguous_ranges_and_kev_join() {
        let ids = BTreeSet::from(["CVE-2024-12345".to_owned()]);
        let records = import_nvd(&nvd(), &ids).unwrap();
        assert_eq!(records.len(), 1);
        assert!(records[0].known_exploited);
        assert_eq!(records[0].cvss_score, Some(9.8));
        assert_eq!(records[0].version_end_excluding.as_deref(), Some("2.4.60"));
    }
    #[test]
    fn and_or_ambiguous_configurations_are_not_false_positive_rules() {
        let mut d: Value = serde_json::from_slice(&nvd()).unwrap();
        d["vulnerabilities"][0]["cve"]["configurations"][0]["nodes"][0]["operator"] =
            Value::String("AND".into());
        let records = import_nvd(&serde_json::to_vec(&d).unwrap(), &BTreeSet::new()).unwrap();
        assert_eq!(records.len(), 1);
        assert!(records[0].applicability.is_some());
        d["vulnerabilities"][0]["cve"]["configurations"][0]["nodes"][0]["operator"] = Value::Null;
        assert!(
            import_nvd(&serde_json::to_vec(&d).unwrap(), &BTreeSet::new())
                .unwrap()
                .is_empty()
        );
    }
    #[test]
    fn or_alternatives_are_independent_but_parent_and_and_platform_constraints_are_preserved() {
        let mut root: Value = serde_json::from_slice(&nvd()).unwrap();
        let mut alternative =
            root["vulnerabilities"][0]["cve"]["configurations"][0]["nodes"][0]["cpeMatch"][0]
                .clone();
        alternative["criteria"] = serde_json::json!("cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*");
        root["vulnerabilities"][0]["cve"]["configurations"][0]["nodes"][0]["cpeMatch"]
            .as_array_mut()
            .unwrap()
            .push(alternative);
        assert_eq!(
            import_nvd(&serde_json::to_vec(&root).unwrap(), &BTreeSet::new())
                .unwrap()
                .len(),
            2
        );
        root["vulnerabilities"][0]["cve"]["configurations"][0]["operator"] =
            serde_json::json!("AND");
        let records = import_nvd(&serde_json::to_vec(&root).unwrap(), &BTreeSet::new()).unwrap();
        assert_eq!(records.len(), 2);
        assert!(records.iter().all(|r| r.applicability.is_some()));
        root["vulnerabilities"][0]["cve"]["configurations"][0]
            .as_object_mut()
            .unwrap()
            .remove("operator");
        for m in root["vulnerabilities"][0]["cve"]["configurations"][0]["nodes"][0]["cpeMatch"]
            .as_array_mut()
            .unwrap()
        {
            m["criteria"] = serde_json::json!("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:x86_64:*");
        }
        let records = import_nvd(&serde_json::to_vec(&root).unwrap(), &BTreeSet::new()).unwrap();
        assert_eq!(records.len(), 2);
        assert!(records.iter().all(|r| r.applicability.is_some()));
    }
    #[test]
    fn exact_version_and_bounds_must_both_hold() {
        let mut r = import_nvd(&nvd(), &BTreeSet::new()).unwrap().remove(0);
        r.exact_version = Some("2.4.58".into());
        assert!(version_matches("2.4.58", &r));
        assert!(!version_matches("2.4.59", &r));
        assert!(!version_matches("2.4.60", &r));
    }
    #[test]
    fn nonnumeric_or_placeholder_versions_cannot_satisfy_version_ranges() {
        let mut r = import_nvd(&nvd(), &BTreeSet::new()).unwrap().remove(0);
        r.exact_version = None;
        r.version_start_including = None;
        r.version_start_excluding = None;
        r.version_end_including = None;
        r.version_end_excluding = Some("2.4.60".into());
        for unknown in [
            "unknown",
            "unknown-1",
            "latest",
            "latest-1",
            "...",
            "unknown+1",
            "",
        ] {
            assert!(!version_matches(unknown, &r), "{unknown:?}");
        }
        assert!(version_matches("2.4.59", &r));
        assert!(!version_matches("2.4.60", &r));
        let service: crate::model::Service = serde_json::from_value(serde_json::json!({
            "port":80, "protocol":"tcp", "name":"http", "basis":"fixture", "evidence":"",
            "fingerprint":{"product":"Apache", "version":"unknown-1"}
        }))
        .unwrap();
        assert!(
            IndexedCatalog::new(vec![r])
                .analyze("192.0.2.1", &service, &BTreeSet::new(), &BTreeMap::new())
                .is_empty()
        );
    }
    #[test]
    fn unresolved_versions_are_reported_as_applicability_gaps() {
        let mut record = import_nvd(&nvd(), &BTreeSet::new()).unwrap().remove(0);
        record.applicability = None;
        let catalog = IndexedCatalog::new(vec![record.clone()]);
        let mut service: crate::model::Service = serde_json::from_value(serde_json::json!({
            "port":80, "protocol":"tcp", "name":"http", "basis":"fixture", "evidence":"",
            "fingerprint":{"product":"Apache", "vendor":"Apache", "version":"unknown-1"}
        }))
        .unwrap();
        assert_eq!(catalog.applicability_gaps(&service), 1);
        service.fingerprint.version = None;
        assert_eq!(catalog.applicability_gaps(&service), 1);
        service.fingerprint.version = Some("2.4.59".into());
        assert_eq!(catalog.applicability_gaps(&service), 0);
        service
            .fingerprint
            .technologies
            .push(crate::fingerprint::Technology {
                name: "Apache".into(),
                version: Some("unknown-1".into()),
                evidence: "fixture".into(),
            });
        assert_eq!(catalog.applicability_gaps(&service), 0);
        service.fingerprint.technologies.clear();
        service.fingerprint.version = Some("2.4.60".into());
        assert_eq!(catalog.applicability_gaps(&service), 0);
        service.fingerprint.version = Some("unknown-1".into());
        service.fingerprint.vendor = Some("Other Vendor".into());
        assert_eq!(catalog.applicability_gaps(&service), 0);
        record.applicability = Some(
            serde_json::json!({"operator":"OR","cpeMatch":[{"criteria":"cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*","versionEndExcluding":"2.4.60","vulnerable":true}]}),
        );
        assert_eq!(
            IndexedCatalog::new(vec![record]).applicability_gaps(&service),
            0
        );
        service.fingerprint.product = None;
        service.fingerprint.version = None;
        service.fingerprint.inventory_cpes =
            vec!["cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*".into()];
        assert_eq!(catalog.applicability_gaps(&service), 1);
    }
    #[test]
    fn platform_conditions_require_a_consistent_observed_family() {
        let mut root: Value = serde_json::from_slice(&nvd()).unwrap();
        root["vulnerabilities"][0]["cve"]["configurations"][0]["nodes"][0]["cpeMatch"][0]["criteria"] =
            serde_json::json!("cpe:2.3:a:apache:http_server:*:*:*:*:*:windows:*:*");
        let records = import_nvd(&serde_json::to_vec(&root).unwrap(), &BTreeSet::new()).unwrap();
        assert_eq!(records[0].platform, Some(TargetPlatform::Windows));
        let mut service: crate::model::Service = serde_json::from_value(serde_json::json!({"port":80,"protocol":"tcp","name":"http","evidence":"","basis":"fixture","fingerprint":{"product":"Apache","version":"2.4.59"}})).unwrap();
        let indexed = IndexedCatalog::new(records);
        assert!(
            indexed
                .analyze("192.0.2.1", &service, &BTreeSet::new(), &BTreeMap::new())
                .is_empty()
        );
        service.fingerprint.operating_system = Some("Linux".into());
        let demoted = indexed.analyze("192.0.2.1", &service, &BTreeSet::new(), &BTreeMap::new());
        assert_eq!(demoted.len(), 1);
        assert_eq!(demoted[0].confidence, "product_version_platform_conflict");
        assert!(
            demoted[0]
                .evidence
                .contains("conflicts with observed OS-family")
        );
        service.fingerprint.operating_system = Some("Windows".into());
        let hits = indexed.analyze("192.0.2.1", &service, &BTreeSet::new(), &BTreeMap::new());
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].confidence, "product_and_version_and_platform_hint");
        assert!(hits[0].evidence.contains("platform hint is unverified"));
        service
            .fingerprint
            .os_hints
            .push(crate::identification::OsHint {
                family: "Linux".into(),
                evidence: "conflicting offline fixture".into(),
                confidence: "banner_hint_unverified".into(),
            });
        // Multiple families without an explicit conflicting confidence still skip.
        assert!(
            indexed
                .analyze("192.0.2.1", &service, &BTreeSet::new(), &BTreeMap::new())
                .is_empty()
        );
        service.fingerprint.os_confidence = "conflicting".into();
        service.fingerprint.operating_system = None;
        let conflicted = indexed.analyze("192.0.2.1", &service, &BTreeSet::new(), &BTreeMap::new());
        assert_eq!(conflicted.len(), 1);
        assert_eq!(
            conflicted[0].confidence,
            "product_version_platform_conflict"
        );
        assert!(conflicted[0].evidence.contains("os_confidence=conflicting"));
    }
    #[test]
    fn better_cpe_row_replaces_earlier_platform_conflict() {
        let mut conflict = import_nvd(&nvd(), &BTreeSet::new()).unwrap().remove(0);
        conflict.platform = Some(TargetPlatform::Windows);
        let mut plain = conflict.clone();
        plain.platform = None;
        let mut service: crate::model::Service = serde_json::from_value(serde_json::json!({
            "port":80,"protocol":"tcp","name":"http","evidence":"","basis":"fixture",
            "fingerprint":{"product":"Apache","version":"2.4.59","operating_system":"Linux"}
        }))
        .unwrap();
        service.fingerprint.vendor = Some("Apache".into());
        let demoted_first = analyze("192.0.2.1", &service, &[conflict.clone(), plain.clone()]);
        assert_eq!(demoted_first.len(), 1);
        assert_eq!(demoted_first[0].confidence, "product_and_version_match");
        let conflict_first = analyze("192.0.2.1", &service, &[plain, conflict]);
        assert_eq!(conflict_first.len(), 1);
        assert_eq!(conflict_first[0].confidence, "product_and_version_match");
    }
    #[test]
    fn equal_confidence_prefers_kev_and_higher_cvss() {
        let mut first = import_nvd(&nvd(), &BTreeSet::new()).unwrap().remove(0);
        first.known_exploited = false;
        first.cvss_score = Some(5.0);
        let mut kev = first.clone();
        kev.known_exploited = true;
        kev.cvss_score = Some(5.0);
        let mut service: crate::model::Service = serde_json::from_value(serde_json::json!({
            "port":80,"protocol":"tcp","name":"http","evidence":"","basis":"fixture",
            "fingerprint":{"product":"Apache","version":"2.4.59"}
        }))
        .unwrap();
        service.fingerprint.vendor = Some("Apache".into());
        let hits = analyze("192.0.2.1", &service, &[first.clone(), kev]);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].known_exploited);
        let mut higher = first.clone();
        higher.cvss_score = Some(9.0);
        let by_cvss = analyze("192.0.2.1", &service, &[first, higher]);
        assert_eq!(by_cvss.len(), 1);
        assert_eq!(by_cvss[0].cvss_score, Some(9.0));
    }
    #[test]
    fn distro_packaged_versions_are_demoted() {
        assert!(version_looks_distro_packaged("2.4.58+deb11u1"));
        assert!(version_looks_distro_packaged("1.2.3.el7"));
        assert!(!version_looks_distro_packaged("2.4.58"));
        assert!(!version_looks_distro_packaged("1.2.3.else"));
        assert!(!version_looks_distro_packaged("1.0.elastic"));
    }

    #[test]
    fn parse_cpe_keeps_unknown_target_software() {
        let parsed = parse_cpe("cpe:2.3:a:vendor:product:1.0:*:*:*:*:wordpress:*:*").unwrap();
        assert_eq!(parsed.product, "product");
        assert_eq!(parsed.version.as_deref(), Some("1.0"));
        assert!(parsed.platform.is_none());
    }

    #[test]
    fn cvss_prefers_primary_metric() {
        let cve = serde_json::json!({
            "metrics": {
                "cvssMetricV31": [
                    {
                        "type": "Secondary",
                        "cvssData": {"baseScore": 4.0, "baseSeverity": "MEDIUM"}
                    },
                    {
                        "type": "Primary",
                        "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}
                    }
                ]
            }
        });
        let (severity, score) = cvss(&cve);
        assert_eq!(severity, "critical");
        assert_eq!(score, Some(9.8));
    }
    #[test]
    fn bounded_version_match_produces_candidate_not_confirmed_finding() {
        let record = import_nvd(&nvd(), &BTreeSet::new()).unwrap().remove(0);
        let mut service = crate::model::Service {
            port: 80,
            protocol: "tcp".into(),
            name: "http".into(),
            evidence: String::new(),
            basis: "banner".into(),
            web_pages: vec![],
            web_probe_error: None,
            desktop_captures: Vec::new(),
            fingerprint: Fingerprint::default(),
            audit: Default::default(),
            exposure_observations: vec![],
        };
        service.fingerprint.vendor = Some("Apache".into());
        service.fingerprint.product = Some("HTTP Server".into());
        service.fingerprint.version = Some("2.4.59".into());
        let hits = analyze("192.0.2.1", &service, std::slice::from_ref(&record));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].finding_type, "version_match_candidate");
        assert_eq!(hits[0].vulnerability_id.as_deref(), Some("CVE-2024-12345"));
        assert!(
            analyze(
                "192.0.2.1",
                &service,
                &[VulnerabilityRecord {
                    version_end_excluding: Some("2.4.59".into()),
                    ..record
                }]
            )
            .is_empty()
        );
    }
    #[test]
    fn version_comparator_handles_numeric_and_prerelease_parts() {
        assert!(compare_versions("2.4.10", "2.4.9").unwrap().is_gt());
        assert!(compare_versions("1.2.0-rc1", "1.2.0").unwrap().is_lt());
        assert!(compare_versions("1.2.0", "1.2.0").unwrap().is_eq());
        // OpenSSL letter releases sort after the bare version.
        assert!(compare_versions("1.1.1a", "1.1.1").unwrap().is_gt());
        assert!(compare_versions("1.1.1", "1.1.1w").unwrap().is_lt());
    }

    #[test]
    fn common_fingerprint_names_match_cpe_products() {
        assert!(product_matches("apache", "http_server", "Apache"));
        assert!(product_matches(
            "apache",
            "http_server",
            "Apache HTTP Server"
        ));
        assert!(product_matches(
            "microsoft",
            "internet_information_services",
            "Microsoft-IIS"
        ));
        assert!(product_matches("oracle", "mysql", "MySQL"));
        assert!(product_matches("redis", "redis", "Redis"));
        assert!(product_matches("php", "php", "PHP"));
        assert!(product_matches("jquery", "jquery", "jQuery"));
        assert!(product_matches("nodejs", "node.js", "Node.js"));
        assert!(!product_matches("apache", "http_server", "nginx"));
    }
    #[test]
    fn explicit_vendor_mismatch_cannot_be_bypassed_by_the_technology_alias() {
        let records = import_nvd(&nvd(), &BTreeSet::new()).unwrap();
        let indexed = IndexedCatalog::new(records);
        let mut service: crate::model::Service = serde_json::from_value(serde_json::json!({"port":80,"protocol":"tcp","name":"http","evidence":"","basis":"fixture","fingerprint":{"vendor":"Other vendor","product":"Apache","version":"2.4.59","technologies":[{"name":"Apache","version":"2.4.59","evidence":"fixture"}]}})).unwrap();
        assert!(
            indexed
                .analyze("192.0.2.1", &service, &BTreeSet::new(), &BTreeMap::new())
                .is_empty()
        );
        service.fingerprint.vendor = Some("Apache Software Foundation".into());
        assert_eq!(
            indexed
                .analyze("192.0.2.1", &service, &BTreeSet::new(), &BTreeMap::new())
                .len(),
            1
        );
    }

    #[test]
    fn technology_hint_without_vendor_is_demoted() {
        let record = import_nvd(&nvd(), &BTreeSet::new()).unwrap().remove(0);
        let service: crate::model::Service = serde_json::from_value(serde_json::json!({
            "port": 80,
            "protocol": "tcp",
            "name": "http",
            "evidence": "",
            "basis": "fixture",
            "fingerprint": {
                "technologies": [{"name": "Apache", "version": "2.4.59", "evidence": "header"}]
            }
        }))
        .unwrap();
        let hits = analyze("192.0.2.1", &service, std::slice::from_ref(&record));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].confidence, "product_and_version_vendor_unverified");
        assert!(hits[0].evidence.contains("no vendor constraint"));
    }
}
