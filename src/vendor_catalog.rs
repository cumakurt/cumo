// SPDX-License-Identifier: AGPL-3.0-only
//! Vendor version catalog: application/version ranges plus optional path-hash evidence.
//!
//! The catalog is derived from an operator-supplied vendor database. Cumo keeps
//! only factual metadata (names, version ordinals, inclusive ranges, severity,
//! CWE, CVE identifiers, fixes) and never imports executable checks or payloads.
//! A match is a version-based candidate, not an executed test or proof.
pub mod import;
pub mod probe;
pub mod sqlite;

use crate::fingerprint::Fingerprint;
use crate::model::Finding;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

const CATALOG_JSON: &str = include_str!("../resources/vendor-vulnerability-catalog.json");
const FINGERPRINT_JSON: &str = include_str!("../resources/vendor-version-fingerprints.json");
const MAX_FINDINGS_PER_SERVICE: usize = 256;
const MAX_VERSIONS: usize = 4096;
const MAX_VULNERABILITIES: usize = 200_000;
const MAX_APPLICATIONS: usize = 20_000;

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Source {
    pub database: String,
    pub database_sha256: String,
    pub database_bytes: u64,
    pub applications: usize,
    pub versions: usize,
    pub vulnerabilities: usize,
    /// Path/hash pair count for a fingerprint document; zero for the catalog.
    #[serde(default)]
    pub paths: usize,
    pub notes: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Application {
    #[serde(rename = "i")]
    pub id: i64,
    #[serde(rename = "n")]
    pub name: String,
    #[serde(rename = "d")]
    pub display_name: String,
    #[serde(rename = "t")]
    pub kind: String,
    #[serde(rename = "s")]
    pub site: String,
    #[serde(default)]
    pub aliases: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct VersionList {
    pub app: i64,
    pub versions: Vec<(i64, String)>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct VendorVulnerability {
    #[serde(rename = "i")]
    pub id: i64,
    #[serde(rename = "a")]
    pub app: i64,
    #[serde(rename = "t")]
    pub title: String,
    #[serde(rename = "s")]
    pub severity: u8,
    #[serde(rename = "v")]
    pub vector: Option<usize>,
    #[serde(rename = "w")]
    pub cwe: Option<usize>,
    #[serde(rename = "c")]
    pub cves: Vec<String>,
    #[serde(rename = "x")]
    pub fix: Option<usize>,
    #[serde(rename = "f")]
    pub from_ordinal: i64,
    #[serde(rename = "u")]
    pub to_ordinal: i64,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct CatalogDocument {
    pub schema: u32,
    pub source: Source,
    pub applications: Vec<Application>,
    pub version_lists: Vec<VersionList>,
    pub vectors: Vec<String>,
    pub cwes: Vec<String>,
    pub fixes: Vec<String>,
    pub vulnerabilities: Vec<VendorVulnerability>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct FingerprintPair {
    pub path: String,
    pub hash: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct FingerprintNode {
    pub versions: Vec<String>,
    pub pairs: Vec<FingerprintPair>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct FingerprintApp {
    pub app: i64,
    pub name: String,
    pub aliases: Vec<String>,
    pub probe_paths: Vec<String>,
    pub fingerprints: Vec<FingerprintNode>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct FingerprintDocument {
    pub schema: u32,
    pub source: Source,
    pub apps: Vec<FingerprintApp>,
}

/// Process-wide immutable catalog. Missing or malformed bundled data yields an
/// empty catalog rather than an invalid finding.
pub fn catalog() -> Option<&'static Catalog> {
    static CATALOG: OnceLock<Option<Catalog>> = OnceLock::new();
    CATALOG
        .get_or_init(|| match Catalog::parse(CATALOG_JSON, FINGERPRINT_JSON) {
            Ok(catalog) => Some(catalog),
            Err(error) => {
                eprintln!("Bundled vendor catalog unavailable: {error}");
                None
            }
        })
        .as_ref()
}

pub struct Catalog {
    document: CatalogDocument,
    fingerprints: FingerprintDocument,
    applications: BTreeMap<i64, Application>,
    versions: BTreeMap<i64, VersionIndex>,
    vulnerabilities: BTreeMap<i64, Vec<usize>>,
    fingerprint_by_app: BTreeMap<i64, usize>,
    aliases: BTreeMap<String, BTreeSet<i64>>,
}

struct VersionIndex {
    name_to_ordinal: BTreeMap<String, i64>,
    ordinal_to_name: BTreeMap<i64, String>,
}

fn norm(value: &str) -> String {
    value
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

impl Catalog {
    fn parse(catalog_json: &str, fingerprint_json: &str) -> Result<Self, String> {
        let document: CatalogDocument = serde_json::from_str(catalog_json)
            .map_err(|error| format!("Invalid vendor catalog: {error}"))?;
        let fingerprints: FingerprintDocument = serde_json::from_str(fingerprint_json)
            .map_err(|error| format!("Invalid vendor fingerprint catalog: {error}"))?;
        if document.schema != 1 || fingerprints.schema != 1 {
            return Err("Unsupported vendor catalog schema".into());
        }
        if document.applications.len() > MAX_APPLICATIONS
            || document.vulnerabilities.len() > MAX_VULNERABILITIES
            || document.vector_len() > 100_000
        {
            return Err("Bundled vendor catalog exceeds its structural bounds".into());
        }
        let mut applications = BTreeMap::new();
        let mut aliases: BTreeMap<String, BTreeSet<i64>> = BTreeMap::new();
        for application in &document.applications {
            applications.insert(application.id, application.clone());
            // The importer already removed names shared by several applications,
            // so an ambiguous name can never pick an arbitrary catalog entry.
            for alias in &application.aliases {
                let key = norm(alias);
                if !key.is_empty() {
                    aliases.entry(key).or_default().insert(application.id);
                }
            }
        }
        let mut versions = BTreeMap::new();
        for list in &document.version_lists {
            if list.versions.len() > MAX_VERSIONS {
                return Err("Bundled vendor version list exceeds its bound".into());
            }
            let mut name_to_ordinal = BTreeMap::new();
            let mut ordinal_to_name = BTreeMap::new();
            for (ordinal, name) in &list.versions {
                if *ordinal <= 0 || name.is_empty() || name.len() > 120 {
                    continue;
                }
                name_to_ordinal.entry(norm(name)).or_insert(*ordinal);
                ordinal_to_name.insert(*ordinal, name.clone());
            }
            versions.insert(
                list.app,
                VersionIndex {
                    name_to_ordinal,
                    ordinal_to_name,
                },
            );
        }
        let mut vulnerabilities: BTreeMap<i64, Vec<usize>> = BTreeMap::new();
        for (index, vulnerability) in document.vulnerabilities.iter().enumerate() {
            if vulnerability.app <= 0
                || vulnerability.id <= 0
                || vulnerability.from_ordinal <= 0
                || vulnerability.to_ordinal < vulnerability.from_ordinal
                || vulnerability.title.is_empty()
            {
                continue;
            }
            vulnerabilities
                .entry(vulnerability.app)
                .or_default()
                .push(index);
        }
        let mut fingerprint_by_app = BTreeMap::new();
        for (index, app) in fingerprints.apps.iter().enumerate() {
            fingerprint_by_app.entry(app.app).or_insert(index);
        }
        Ok(Self {
            document,
            fingerprints,
            applications,
            versions,
            vulnerabilities,
            fingerprint_by_app,
            aliases,
        })
    }

    pub fn source(&self) -> &Source {
        &self.document.source
    }

    pub fn fingerprint_source(&self) -> &Source {
        &self.fingerprints.source
    }

    pub fn application_count(&self) -> usize {
        self.applications.len()
    }

    pub fn vulnerability_count(&self) -> usize {
        self.document.vulnerabilities.len()
    }

    pub fn fingerprint_application_count(&self) -> usize {
        self.fingerprints.apps.len()
    }

    /// Applications whose name or display name matches an observed technology.
    pub fn applications_for(&self, name: &str) -> Vec<&Application> {
        let key = norm(name);
        if key.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        if let Some(ids) = self.aliases.get(&key) {
            for id in ids {
                if let Some(application) = self.applications.get(id) {
                    out.push(application);
                }
            }
        }
        out
    }

    /// Exact normalized version lookup. An unknown banner version stays unknown;
    /// guessing the nearest ordinal would invent applicability.
    pub fn ordinal_of(&self, application: i64, version: &str) -> Option<i64> {
        let index = self.versions.get(&application)?;
        index.name_to_ordinal.get(&norm(version)).copied()
    }

    pub fn version_name(&self, application: i64, ordinal: i64) -> Option<&str> {
        self.versions
            .get(&application)?
            .ordinal_to_name
            .get(&ordinal)
            .map(String::as_str)
    }

    fn vector(&self, index: Option<usize>) -> Option<&str> {
        index
            .and_then(|index| self.document.vectors.get(index))
            .map(String::as_str)
    }

    fn cwe(&self, index: Option<usize>) -> Option<&str> {
        index
            .and_then(|index| self.document.cwes.get(index))
            .map(String::as_str)
    }

    fn fix(&self, index: Option<usize>) -> Option<&str> {
        index
            .and_then(|index| self.document.fixes.get(index))
            .map(String::as_str)
    }

    pub fn vulnerabilities_for(&self, application: i64, ordinal: i64) -> Vec<&VendorVulnerability> {
        let Some(indices) = self.vulnerabilities.get(&application) else {
            return Vec::new();
        };
        indices
            .iter()
            .filter_map(|index| self.document.vulnerabilities.get(*index))
            .filter(|vulnerability| {
                vulnerability.from_ordinal <= ordinal && ordinal <= vulnerability.to_ordinal
            })
            .collect()
    }

    pub fn fingerprint_app(&self, application: i64) -> Option<&FingerprintApp> {
        self.fingerprint_by_app
            .get(&application)
            .and_then(|index| self.fingerprints.apps.get(*index))
    }

    /// Constrain candidate versions using retained response digests.
    ///
    /// `observed` maps a fingerprint path to the SHA-256 of a complete bounded
    /// response body. A node whose pairs all match stays a candidate; a node
    /// with a contradicting pair is excluded. Absent evidence stays unknown.
    pub fn versions_for_hashes(
        &self,
        application: i64,
        observed: &BTreeMap<String, String>,
    ) -> (BTreeSet<String>, bool) {
        let Some(app) = self.fingerprint_app(application) else {
            return (BTreeSet::new(), false);
        };
        let mut versions = BTreeSet::new();
        let mut any_matched = false;
        for node in &app.fingerprints {
            let mut comparable = 0;
            let mut mismatched = false;
            for pair in &node.pairs {
                let Some(digest) = observed.get(&pair.path) else {
                    continue;
                };
                comparable += 1;
                if !digest.eq_ignore_ascii_case(&pair.hash) {
                    mismatched = true;
                    break;
                }
            }
            if comparable > 0 && !mismatched {
                any_matched = true;
                versions.extend(node.versions.iter().cloned());
            }
        }
        (versions, any_matched)
    }
}

impl CatalogDocument {
    fn vector_len(&self) -> usize {
        self.vectors.len() + self.cwes.len() + self.fixes.len()
    }
}

fn severity_name(value: u8) -> &'static str {
    match value {
        0 => "info",
        1 => "info",
        2 => "low",
        3 => "medium",
        4 => "high",
        _ => "critical",
    }
}

/// CVSS base score from a v3.x or v2 vector. Unknown components keep the score
/// unavailable instead of assuming a value.
fn cvss_base_score(vector: &str) -> Option<f32> {
    let mut metrics = BTreeMap::new();
    for part in vector.split('/') {
        let Some((key, value)) = part.split_once(':') else {
            continue;
        };
        metrics.insert(key.to_ascii_uppercase(), value.to_ascii_uppercase());
    }
    if vector.to_ascii_uppercase().contains("CVSS:3") {
        let av = match metrics.get("AV")?.as_str() {
            "N" => 0.85,
            "A" => 0.62,
            "L" => 0.55,
            "P" => 0.2,
            _ => return None,
        };
        let ac = match metrics.get("AC")?.as_str() {
            "L" => 0.77,
            "H" => 0.44,
            _ => return None,
        };
        let scope_changed = match metrics.get("S")?.as_str() {
            "U" => false,
            "C" => true,
            _ => return None,
        };
        let pr = match (metrics.get("PR")?.as_str(), scope_changed) {
            ("N", _) => 0.85,
            ("L", false) => 0.62,
            ("L", true) => 0.68,
            ("H", false) => 0.27,
            ("H", true) => 0.5,
            _ => return None,
        };
        let ui = match metrics.get("UI")?.as_str() {
            "N" => 0.85,
            "R" => 0.62,
            _ => return None,
        };
        let impact = |value: &str| match value {
            "H" => Some(0.56),
            "L" => Some(0.22),
            "N" => Some(0.0),
            _ => None,
        };
        let confidentiality = impact(metrics.get("C")?.as_str())?;
        let integrity = impact(metrics.get("I")?.as_str())?;
        let availability = impact(metrics.get("A")?.as_str())?;
        let iss: f32 = 1.0 - (1.0 - confidentiality) * (1.0 - integrity) * (1.0 - availability);
        let impact_score: f32 = if scope_changed {
            7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
        } else {
            6.42 * iss
        };
        if impact_score <= 0.0 {
            return Some(0.0);
        }
        let exploitability = 8.22 * av * ac * pr * ui;
        let raw: f32 = if scope_changed {
            1.08 * (impact_score + exploitability)
        } else {
            impact_score + exploitability
        };
        return Some((raw.min(10.0) * 10.0).ceil() / 10.0);
    }
    // CVSS v2 fallback.
    let av = match metrics.get("AV")?.as_str() {
        "L" => 0.395,
        "A" => 0.646,
        "N" => 1.0,
        _ => return None,
    };
    let ac = match metrics.get("AC")?.as_str() {
        "H" => 0.35,
        "M" => 0.61,
        "L" => 0.71,
        _ => return None,
    };
    let au = match metrics.get("AU")?.as_str() {
        "M" => 0.45,
        "S" => 0.56,
        "N" => 0.704,
        _ => return None,
    };
    let metric = |value: &str| match value {
        "N" => Some(0.0),
        "P" => Some(0.275),
        "C" => Some(0.660),
        _ => None,
    };
    let confidentiality = metric(metrics.get("C")?.as_str())?;
    let integrity = metric(metrics.get("I")?.as_str())?;
    let availability = metric(metrics.get("A")?.as_str())?;
    let impact = 10.41 * (1.0 - (1.0 - confidentiality) * (1.0 - integrity) * (1.0 - availability));
    let exploitability = 20.0 * av * ac * au;
    let f_impact = if impact == 0.0 { 0.0 } else { 1.176 };
    let raw: f32 = (0.6 * impact + 0.4 * exploitability - 1.5) * f_impact;
    Some((raw * 10.0).round() / 10.0)
}

fn evidence_for(
    catalog: &Catalog,
    application: &Application,
    observed_version: &str,
    ordinal: i64,
    vulnerability: &VendorVulnerability,
    confirmed_versions: &BTreeSet<String>,
) -> String {
    let from = catalog
        .version_name(application.id, vulnerability.from_ordinal)
        .unwrap_or("?");
    let to = catalog
        .version_name(application.id, vulnerability.to_ordinal)
        .unwrap_or("?");
    let range = if vulnerability.from_ordinal == vulnerability.to_ordinal {
        format!("version {from}")
    } else {
        format!("versions {from} through {to}")
    };
    let hash_note = if confirmed_versions.is_empty() {
        " No retained response digest corroborated the observed version."
    } else if confirmed_versions.contains(observed_version) {
        " A retained response digest matched a catalog fingerprint node for this version."
    } else {
        " Retained response digests matched a different catalog fingerprint node, so this candidate is demoted."
    };
    format!(
        "Observed application version: {} {observed_version}. The vendor catalog lists this release as ordinal {ordinal} of application {} ({}), and vulnerability {} affects {range}. Severity {} maps from the vendor scale. Source database {} (SHA-256 {}). This is a version-based candidate from a vendor catalog; it was not exploit-tested, the banner may be inaccurate, and vendor backports are not considered.{hash_note}",
        application.display_name,
        application.name,
        application.kind,
        vulnerability.id,
        severity_name(vulnerability.severity),
        if catalog.source().database.is_empty() {
            "supplied vendor catalog"
        } else {
            catalog.source().database.as_str()
        },
        if catalog.source().database_sha256.is_empty() {
            "unrecorded"
        } else {
            catalog.source().database_sha256.as_str()
        },
    )
}

/// Build candidate findings for one endpoint. Observed technologies and the
/// primary product are both considered, and duplicates are collapsed by rule id.
pub fn analyze(host: &str, service: &crate::model::Service) -> Vec<Finding> {
    analyze_observed(host, service, &BTreeMap::new())
}

/// Same as [`analyze`] with retained response digests for version corroboration.
pub fn analyze_observed(
    host: &str,
    service: &crate::model::Service,
    observed_hashes: &BTreeMap<String, String>,
) -> Vec<Finding> {
    let Some(catalog) = catalog() else {
        return Vec::new();
    };
    analyze_with(catalog, host, service, observed_hashes)
}

pub fn analyze_with(
    catalog: &Catalog,
    host: &str,
    service: &crate::model::Service,
    observed_hashes: &BTreeMap<String, String>,
) -> Vec<Finding> {
    let fingerprint = &service.fingerprint;
    let mut observations: Vec<(&str, &str)> = Vec::new();
    if let (Some(product), Some(version)) = (
        fingerprint.product.as_deref(),
        fingerprint.version.as_deref(),
    ) {
        observations.push((product, version));
    }
    for technology in &fingerprint.technologies {
        if let Some(version) = technology.version.as_deref() {
            observations.push((technology.name.as_str(), version));
        }
    }
    let mut by_rule: BTreeMap<String, Finding> = BTreeMap::new();
    for (name, version) in observations {
        for application in catalog.applications_for(name) {
            let Some(ordinal) = catalog.ordinal_of(application.id, version) else {
                continue;
            };
            let (confirmed_versions, hashed) =
                catalog.versions_for_hashes(application.id, observed_hashes);
            let confirmed = confirmed_versions.contains(version);
            // A digest that matched a different node still means the application
            // is present, but the version claim is demoted rather than dropped.
            let confidence = if confirmed {
                "vendor_version_hash_confirmed"
            } else if hashed {
                "vendor_version_hash_conflict"
            } else {
                "vendor_version_match"
            };
            let mut findings = Vec::new();
            for vulnerability in catalog.vulnerabilities_for(application.id, ordinal) {
                let rule_id = format!(
                    "vendor-{}-{}-{}",
                    norm(&application.name),
                    vulnerability.id,
                    service.port
                );
                if by_rule.contains_key(&rule_id) {
                    continue;
                }
                let vector = catalog.vector(vulnerability.vector);
                let evidence = evidence_for(
                    catalog,
                    application,
                    version,
                    ordinal,
                    vulnerability,
                    &confirmed_versions,
                );
                let fix = catalog.fix(vulnerability.fix);
                let recommendation = if let Some(fix) = fix {
                    format!(
                        "Vendor fix guidance: {fix}. Verify the installed build before remediation."
                    )
                } else {
                    "Check the vendor advisory and upgrade to a fixed release. Verify the installed build and vendor backports before remediation.".to_string()
                };
                let mut references = Vec::new();
                if !application.site.is_empty() {
                    references.push(application.site.clone());
                }
                let mut finding = Finding {
                    id: format!("{host}:{}:{rule_id}", service.port),
                    host: host.into(),
                    port: service.port,
                    title: if vulnerability.cves.is_empty() {
                        format!("{} · {}", application.display_name, vulnerability.title)
                    } else {
                        format!(
                            "{} · {}",
                            vulnerability.cves.join(", "),
                            vulnerability.title
                        )
                    },
                    severity: severity_name(vulnerability.severity).into(),
                    evidence,
                    recommendation,
                    rule_id,
                    status: "open".into(),
                    history: Vec::new(),
                    finding_type: "vendor_version_candidate".into(),
                    confidence: confidence.into(),
                    vulnerability_id: vulnerability.cves.first().cloned(),
                    cvss_score: vector.and_then(cvss_base_score),
                    known_exploited: false,
                    epss_score: None,
                    epss_percentile: None,
                    description: crate::model::normalize_description(&vulnerability.title),
                    http_exchange: None,
                    references,
                };
                if let Some(cwe) = catalog.cwe(vulnerability.cwe) {
                    finding.evidence.push_str(&format!(" Catalog CWE: {cwe}."));
                }
                if let Some(vector) = vector {
                    finding
                        .evidence
                        .push_str(&format!(" Vendor CVSS vector: {vector}."));
                }
                finding.history.push(crate::model::FindingEvent {
                    timestamp: crate::store::now(),
                    action: "observed".into(),
                    status: "open".into(),
                    evidence: finding.evidence.clone(),
                });
                findings.push(finding);
            }
            // Highest severity first keeps a bounded result meaningful.
            findings.sort_by(|left, right| {
                severity_rank(&right.severity)
                    .cmp(&severity_rank(&left.severity))
                    .then_with(|| left.rule_id.cmp(&right.rule_id))
            });
            for finding in findings {
                by_rule.entry(finding.rule_id.clone()).or_insert(finding);
            }
        }
    }
    let mut findings = by_rule.into_values().collect::<Vec<_>>();
    findings.sort_by(|left, right| {
        severity_rank(&right.severity)
            .cmp(&severity_rank(&left.severity))
            .then_with(|| left.rule_id.cmp(&right.rule_id))
    });
    findings.truncate(MAX_FINDINGS_PER_SERVICE);
    findings
}

fn severity_rank(value: &str) -> u8 {
    match value {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        _ => 1,
    }
}

/// Applications with catalog fingerprints that match an observed technology
/// name, used to decide whether corroborating path probes are worthwhile.
pub fn fingerprint_candidates(fingerprint: &Fingerprint) -> Vec<(i64, String, Vec<String>)> {
    let Some(catalog) = catalog() else {
        return Vec::new();
    };
    let mut names = fingerprint
        .technologies
        .iter()
        .map(|technology| technology.name.as_str())
        .collect::<Vec<_>>();
    if let Some(product) = fingerprint.product.as_deref() {
        names.push(product);
    }
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for name in names {
        for application in catalog.applications_for(name) {
            if !seen.insert(application.id) {
                continue;
            }
            let Some(app) = catalog.fingerprint_app(application.id) else {
                continue;
            };
            if app.probe_paths.is_empty() || app.fingerprints.is_empty() {
                continue;
            }
            out.push((
                application.id,
                application.display_name.clone(),
                app.probe_paths.clone(),
            ));
        }
    }
    out
}

/// Bounded operator search over the embedded catalog. No target is contacted.
pub fn search(query: &str, limit: usize) -> serde_json::Value {
    let Some(catalog) = catalog() else {
        return serde_json::json!({"applications": [], "reason": "catalog unavailable"});
    };
    let key = norm(query);
    if key.len() < 2 {
        return serde_json::json!({"applications": [], "reason": "query is too short"});
    }
    let limit = limit.clamp(1, 50);
    let mut matches = Vec::new();
    for application in catalog.applications.values() {
        let haystack = format!(
            "{} {} {}",
            application.name, application.display_name, application.kind
        );
        if !norm(&haystack).contains(&key) {
            continue;
        }
        let versions = catalog
            .versions
            .get(&application.id)
            .map(|index| index.ordinal_to_name.len())
            .unwrap_or(0);
        let vulnerabilities = catalog
            .vulnerabilities
            .get(&application.id)
            .map(Vec::len)
            .unwrap_or(0);
        matches.push(serde_json::json!({
            "id": application.id,
            "name": application.name,
            "display_name": application.display_name,
            "type": application.kind,
            "versions": versions,
            "vulnerabilities": vulnerabilities,
            "fingerprinted": catalog.fingerprint_app(application.id).is_some(),
        }));
        if matches.len() >= limit {
            break;
        }
    }
    serde_json::json!({"applications": matches, "limit": limit})
}

/// Version lookup for one application id. Ordinal bounds stay inclusive.
pub fn lookup(application_id: i64, version: Option<&str>) -> serde_json::Value {
    let Some(catalog) = catalog() else {
        return serde_json::json!({"reason": "catalog unavailable"});
    };
    let Some(application) = catalog.applications.get(&application_id) else {
        return serde_json::json!({"reason": "unknown application"});
    };
    let ordinal = version.and_then(|version| catalog.ordinal_of(application_id, version));
    let mut rows = Vec::new();
    if let Some(ordinal) = ordinal {
        for vulnerability in catalog.vulnerabilities_for(application_id, ordinal) {
            rows.push(serde_json::json!({
                "id": vulnerability.id,
                "title": vulnerability.title,
                "severity": severity_name(vulnerability.severity),
                "cves": vulnerability.cves,
                "from": catalog.version_name(application_id, vulnerability.from_ordinal),
                "to": catalog.version_name(application_id, vulnerability.to_ordinal),
                "fix": catalog.fix(vulnerability.fix),
            }));
            if rows.len() >= 200 {
                break;
            }
        }
    }
    serde_json::json!({
        "application": {
            "id": application.id,
            "name": application.name,
            "display_name": application.display_name,
            "type": application.kind,
        },
        "version": version,
        "ordinal": ordinal,
        "known_version": ordinal.is_some(),
        "vulnerabilities": rows,
    })
}

pub fn status() -> serde_json::Value {
    match catalog() {
        Some(catalog) => serde_json::json!({
            "available": true,
            "applications": catalog.application_count(),
            "vulnerabilities": catalog.vulnerability_count(),
            "fingerprint_applications": catalog.fingerprint_application_count(),
            "source": catalog.source(),
            "fingerprint_source": catalog.fingerprint_source(),
        }),
        None => serde_json::json!({
            "available": false,
            "reason": "Bundled vendor catalog is missing or invalid; no vendor version candidates are produced",
        }),
    }
}

#[cfg(test)]
#[path = "vendor_catalog_tests.rs"]
mod tests;
