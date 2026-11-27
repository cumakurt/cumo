// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded OSV queries for observed package evidence (not a full SBOM importer).
use crate::{
    fingerprint::{Fingerprint, PackageEvidence},
    model::{Finding, FindingEvent, Service},
    store::now,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs,
    io::Read,
    path::PathBuf,
    process::{Command, Stdio},
    thread,
};

pub const MAX_PACKAGES_PER_SERVICE: usize = 8;
pub const MAX_VULNS_PER_PACKAGE: usize = 20;
pub const MAX_CACHE_BYTES: usize = 256 * 1024;

#[derive(Clone, Debug)]
pub struct QueryBudget {
    pub remaining: usize,
    pub cache_dir: PathBuf,
}

impl QueryBudget {
    pub fn new(cache_dir: PathBuf, max_queries: usize) -> Self {
        Self {
            remaining: max_queries,
            cache_dir,
        }
    }
}

/// Map versioned technologies to OSV ecosystem packages when the mapping is unambiguous.
pub fn packages_from_fingerprint(fp: &Fingerprint) -> Vec<PackageEvidence> {
    let mut out = fp.packages.clone();
    let mut seen = out
        .iter()
        .map(|p| {
            (
                p.ecosystem.to_ascii_lowercase(),
                p.name.to_ascii_lowercase(),
                p.version.clone(),
            )
        })
        .collect::<BTreeSet<_>>();
    let mut techs: Vec<(&str, Option<&str>, &str)> = fp
        .technologies
        .iter()
        .map(|t| (t.name.as_str(), t.version.as_deref(), t.evidence.as_str()))
        .collect();
    if let Some(product) = fp.product.as_deref() {
        techs.push((product, fp.version.as_deref(), "primary product"));
    }
    for (tech_name, version, proof) in techs {
        let Some(version) = version.filter(|v| !v.is_empty()) else {
            continue;
        };
        let Some((ecosystem, name)) = ecosystem_package(tech_name) else {
            continue;
        };
        let key = (
            ecosystem.to_ascii_lowercase(),
            name.to_ascii_lowercase(),
            version.to_owned(),
        );
        if !seen.insert(key) {
            continue;
        }
        out.push(PackageEvidence {
            ecosystem: ecosystem.into(),
            name: name.into(),
            version: version.into(),
            evidence: proof.chars().take(1000).collect(),
            purl: None,
            debian_source: None,
        });
        if out.len() >= MAX_PACKAGES_PER_SERVICE {
            break;
        }
    }
    out.truncate(MAX_PACKAGES_PER_SERVICE);
    out
}

fn ecosystem_package(tech: &str) -> Option<(&'static str, &'static str)> {
    match tech.to_ascii_lowercase().as_str() {
        "jquery" => Some(("npm", "jquery")),
        "bootstrap" => Some(("npm", "bootstrap")),
        "next.js" | "nextjs" => Some(("npm", "next")),
        "lodash" => Some(("npm", "lodash")),
        "react" => Some(("npm", "react")),
        "vue" | "vue.js" => Some(("npm", "vue")),
        "angular" => Some(("npm", "@angular/core")),
        "express" => Some(("npm", "express")),
        "wordpress" => Some(("WordPress", "wordpress")),
        "drupal" => Some(("Packagist", "drupal/core")),
        "django" => Some(("PyPI", "Django")),
        "flask" => Some(("PyPI", "Flask")),
        "rails" | "ruby on rails" => Some(("RubyGems", "rails")),
        "laravel" => Some(("Packagist", "laravel/framework")),
        "spring boot" | "spring-boot" => Some(("Maven", "org.springframework.boot:spring-boot")),
        _ => None,
    }
}

pub fn supported_ecosystem(name: &str) -> bool {
    [
        "npm",
        "PyPI",
        "Maven",
        "Go",
        "crates.io",
        "RubyGems",
        "Packagist",
        "NuGet",
        "WordPress",
    ]
    .contains(&name)
        || name.starts_with("Debian:")
}
pub fn analyze(
    host: &str,
    service: &Service,
    budget: &mut QueryBudget,
) -> Result<Vec<Finding>, String> {
    let packages = packages_from_fingerprint(&service.fingerprint);
    if packages.is_empty() {
        return Ok(Vec::new());
    }
    let mut findings = Vec::new();
    let mut seen = BTreeSet::new();
    for package in packages {
        if budget.remaining == 0 {
            break;
        }
        let mut lookup = package.clone();
        if let Some((name, version)) = &package.debian_source {
            lookup.name.clone_from(name);
            lookup.version.clone_from(version);
        }
        let vulns = query_package(&lookup, budget)?;
        for vuln in vulns {
            let id = vuln
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .chars()
                .take(128)
                .collect::<String>();
            if vuln.get("withdrawn").is_some_and(|v| !v.is_null())
                || id.is_empty()
                || seen.contains(&id)
            {
                continue;
            }
            let aliases = vuln
                .get("aliases")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .filter(|alias| crate::vuln_intel::valid_cve(alias))
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let cve = aliases
                .first()
                .cloned()
                .or_else(|| crate::vuln_intel::valid_cve(&id).then(|| id.clone()));
            let summary = vuln
                .get("summary")
                .and_then(Value::as_str)
                .or_else(|| vuln.pointer("/details").and_then(Value::as_str))
                .unwrap_or("OSV advisory matched an observed package version.")
                .chars()
                .take(2000)
                .collect::<String>();
            let severity = osv_severity(&vuln);
            let references = vuln
                .get("references")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|item| item.get("url").and_then(Value::as_str))
                        .take(8)
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let revision = package
                .debian_source
                .as_ref()
                .and_then(|_| debian_revision(&lookup, &vuln));
            if revision == Some(Revision::Outside) {
                continue;
            }
            seen.insert(id.clone());
            let exact_source = revision == Some(Revision::Affected);
            let evidence = if let Some((source, revision)) = &package.debian_source {
                format!(
                    "Installed binary {} {}. Debian source package {source}, revision {revision}, ecosystem {}. OSV returned {id} for this exact source revision. Affected revision established from the advisory: {exact_source}.",
                    package.name, package.version, package.ecosystem
                )
            } else {
                format!(
                    "Observed package {} / {} {} from {}. OSV advisory {id} matched this version. Summary: {summary} This is a package-version candidate; remote fingerprint evidence may be incomplete and the vulnerability was not exploit-tested.",
                    package.ecosystem, package.name, package.version, package.evidence
                )
            };
            let rule_id = format!(
                "osv-{}-{}",
                id.to_ascii_lowercase().replace([':', '/'], "-"),
                service.port
            );
            let title = match &cve {
                Some(cve) => format!("{cve} · {} {}", package.name, package.version),
                None => format!("{id} · {} {}", package.name, package.version),
            };
            findings.push(Finding {
                id: format!("{host}:{}:{rule_id}", service.port),
                host: host.into(),
                port: service.port,
                title,
                severity,
                evidence: evidence.clone(),
                recommendation: format!(
                    "Review the OSV advisory and upgrade the package to a fixed release. {}",
                    references.first().cloned().unwrap_or_default()
                ),
                rule_id,
                status: "open".into(),
                history: vec![FindingEvent {
                    timestamp: now(),
                    action: "observed".into(),
                    status: "open".into(),
                    evidence,
                }],
                finding_type: "osv_package_candidate".into(),
                confidence: if exact_source {
                    "affected_source_revision"
                } else {
                    "package_and_version_match"
                }
                .into(),
                vulnerability_id: cve,
                cvss_score: None,
                known_exploited: false,
                epss_score: None,
                epss_percentile: None,
                description: crate::model::normalize_description(&summary),
                http_exchange: None,
                references,
            });
            if findings.len() >= 100 {
                return Ok(findings);
            }
        }
    }
    Ok(findings)
}

#[derive(PartialEq, Eq, Debug)]
enum Revision {
    Affected,
    Outside,
}

/// Evaluate explicit version lists and simple Debian introduced/fixed intervals.
/// Other OSV range shapes retain the query's candidate confidence.
fn debian_revision(package: &PackageEvidence, advisory: &Value) -> Option<Revision> {
    let mut matched = false;
    let mut all_decided = true;
    let entries = advisory["affected"].as_array()?;
    if entries.len() > 64 {
        return None;
    }
    let mut ranges_left = 8usize;
    for affected in entries.iter().filter(|a| {
        a["package"]["ecosystem"].as_str() == Some(&package.ecosystem)
            && a["package"]["name"].as_str() == Some(&package.name)
    }) {
        matched = true;
        let versions = affected["versions"].as_array();
        if versions.is_some_and(|v| v.iter().any(|s| s.as_str() == Some(&package.version))) {
            return Some(Revision::Affected);
        }
        let mut decided = versions.is_some_and(|v| !v.is_empty());
        if let Some(ranges) = affected["ranges"].as_array().filter(|v| !v.is_empty()) {
            decided = true;
            ranges_left = ranges_left.checked_sub(ranges.len())?;
            for range in ranges {
                let Some(events) = range["events"]
                    .as_array()
                    .filter(|e| matches!(e.len(), 1 | 2))
                else {
                    decided = false;
                    continue;
                };
                let Some(start) = events[0]["introduced"].as_str() else {
                    decided = false;
                    continue;
                };
                if range["type"] != "ECOSYSTEM"
                    || events
                        .iter()
                        .any(|e| !e.as_object().is_some_and(|o| o.len() == 1))
                {
                    decided = false;
                    continue;
                }
                let after_start = if start == "0" {
                    Some(true)
                } else {
                    debian_compare(&package.version, "ge", start)
                };
                let before_end = match events.get(1) {
                    Some(event) => event["fixed"]
                        .as_str()
                        .and_then(|fixed| debian_compare(&package.version, "lt", fixed)),
                    None => Some(true),
                };
                match (after_start, before_end) {
                    (Some(true), Some(true)) => return Some(Revision::Affected),
                    (Some(_), Some(_)) => {}
                    _ => decided = false,
                }
            }
        }
        all_decided &= decided;
    }
    (matched && all_decided).then_some(Revision::Outside)
}

fn debian_compare(version: &str, op: &str, bound: &str) -> Option<bool> {
    let valid = |v: &str| {
        v.len() <= 160
            && v.as_bytes().first().is_some_and(u8::is_ascii_digit)
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b':' | b'-' | b'~'))
    };
    if !valid(version) || !valid(bound) {
        return None;
    }
    let status = Command::new("/usr/bin/dpkg")
        .args(["--compare-versions", version, op, bound])
        .stderr(Stdio::null())
        .status()
        .ok()?;
    match status.code() {
        Some(0) => Some(true),
        Some(1) => Some(false),
        _ => None,
    }
}

fn osv_severity(vuln: &Value) -> String {
    let Some(items) = vuln.get("severity").and_then(Value::as_array) else {
        return "medium".into();
    };
    let mut best = "info";
    for item in items {
        let score = item
            .get("score")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_uppercase();
        let label = if score.contains("CRITICAL") {
            "critical"
        } else if score.contains("HIGH") {
            "high"
        } else if score.contains("MEDIUM") {
            "medium"
        } else if score.contains("LOW") {
            "low"
        } else {
            continue;
        };
        if rank(label) > rank(best) {
            best = label;
        }
    }
    best.into()
}

fn rank(severity: &str) -> u8 {
    match severity {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

fn query_package(
    package: &PackageEvidence,
    budget: &mut QueryBudget,
) -> Result<Vec<Value>, String> {
    let identity = serde_json::to_vec(&(
        package.ecosystem.as_str(),
        package.name.as_str(),
        package.version.as_str(),
    ))
    .map_err(|e| e.to_string())?;
    let cache_key = crate::operations::hash(&identity);
    let cache_path = budget.cache_dir.join(format!("{cache_key}.json"));
    if fs::metadata(&cache_path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|age| age.as_secs() < 86400)
        && let Ok(bytes) = fs::read(&cache_path)
        && bytes.len() <= MAX_CACHE_BYTES
        && let Ok(value) = serde_json::from_slice::<Value>(&bytes)
    {
        return Ok(extract_vulns(&value));
    }
    if budget.remaining == 0 {
        return Ok(Vec::new());
    }
    budget.remaining -= 1;
    let body = json!({
        "version": package.version,
        "package": {
            "name": package.name,
            "ecosystem": package.ecosystem,
        }
    });
    let response = fetch_osv_query(&body)?;
    let _ = fs::create_dir_all(&budget.cache_dir);
    if response.len() <= MAX_CACHE_BYTES {
        let _ = fs::write(&cache_path, &response);
    }
    let value: Value =
        serde_json::from_slice(&response).map_err(|_| "OSV response was not valid JSON")?;
    Ok(extract_vulns(&value))
}

fn extract_vulns(value: &Value) -> Vec<Value> {
    value
        .get("vulns")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .take(MAX_VULNS_PER_PACKAGE)
                .cloned()
                .collect::<Vec<_>>()
        })
        .unwrap_or_default()
}

fn fetch_osv_query(body: &Value) -> Result<Vec<u8>, String> {
    let payload = serde_json::to_vec(body).map_err(|e| e.to_string())?;
    let mut command = Command::new("curl");
    command.args([
        "--disable",
        "--silent",
        "--show-error",
        "--fail",
        "--max-time",
        "15",
        "--connect-timeout",
        "5",
        "--max-filesize",
        "262144",
        "--proto",
        "=https",
        "--tlsv1.2",
        "-H",
        "Content-Type: application/json",
        "--data-binary",
        "@-",
        "https://api.osv.dev/v1/query",
    ]);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|_| "OSV queries require curl".to_string())?;
    let mut stdin = child.stdin.take().ok_or("Could not write OSV query")?;
    let writer = thread::spawn(move || {
        use std::io::Write;
        stdin.write_all(&payload)
    });
    let stdout = child.stdout.take().ok_or("Could not read OSV response")?;
    let reader = thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stdout
            .take(MAX_CACHE_BYTES as u64 + 1)
            .read_to_end(&mut bytes);
        bytes
    });
    let output = child
        .wait_with_output()
        .map_err(|_| "OSV query did not complete")?;
    writer
        .join()
        .map_err(|_| "OSV query writer failed")?
        .map_err(|e| format!("Write OSV query: {e}"))?;
    let bytes = reader.join().map_err(|_| "OSV response reader failed")?;
    if bytes.len() > MAX_CACHE_BYTES {
        return Err("OSV response exceeds size limit".into());
    }
    if !output.status.success() {
        return Err("OSV query failed; check network access and try later".into());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backports_use_debian_order_and_exact_release() {
        let mut p = PackageEvidence {
            ecosystem: "Debian:12".into(),
            name: "foo".into(),
            version: "1:1.2-2+deb12u10".into(),
            ..Default::default()
        };
        let advisory = json!({"affected":[{"package":{"ecosystem":"Debian:12","name":"foo"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:1.2-2+deb12u10"}]}]}]});
        if std::path::Path::new("/usr/bin/dpkg").exists() {
            assert_eq!(debian_revision(&p, &advisory), Some(Revision::Outside));
            p.version = "1:1.2-2+deb12u9".into();
            assert_eq!(debian_revision(&p, &advisory), Some(Revision::Affected));
        }
        p.ecosystem = "Debian:11".into();
        assert_eq!(debian_revision(&p, &advisory), None);
    }
    #[test]
    fn maps_versioned_jquery_to_npm() {
        let fp = Fingerprint {
            technologies: vec![crate::fingerprint::Technology {
                name: "jQuery".into(),
                version: Some("3.5.0".into()),
                evidence: "script".into(),
            }],
            ..Fingerprint::default()
        };
        let packages = packages_from_fingerprint(&fp);
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].ecosystem, "npm");
        assert_eq!(packages[0].name, "jquery");
        assert_eq!(packages[0].version, "3.5.0");
    }

    #[test]
    fn skips_technologies_without_version() {
        let fp = Fingerprint {
            technologies: vec![crate::fingerprint::Technology {
                name: "jQuery".into(),
                version: None,
                evidence: "script".into(),
            }],
            ..Fingerprint::default()
        };
        assert!(packages_from_fingerprint(&fp).is_empty());
    }

    #[test]
    fn cache_path_uses_workspace_dir() {
        let dir = PathBuf::from("/tmp/cumo-osv-test");
        let budget = QueryBudget::new(dir.clone(), 3);
        assert_eq!(budget.remaining, 3);
        assert_eq!(budget.cache_dir, dir);
    }
}
