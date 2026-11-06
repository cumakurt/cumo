// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded corroboration of an observed application version through catalog digests.
//!
//! Probes run only for applications already named by fingerprint evidence. Each
//! response body is hashed and discarded; only a fixed-size digest is retained.
use super::{FingerprintApp, catalog, fingerprint_candidates};
use crate::native_wire::Endpoint;
use crate::protocol_checks::ResultRow;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

/// Total budget for all corroboration probes of one endpoint.
const BUDGET: Duration = Duration::from_secs(4);
const MAX_PATHS: usize = 8;
const MAX_BODY: usize = 1024 * 1024;
pub const ROW_ID: &str = "vendor-version-fingerprint";

pub struct Observation {
    /// Probe path to SHA-256 of the complete bounded response body.
    pub hashes: BTreeMap<String, String>,
    pub row: ResultRow,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Whether the observed service plausibly speaks HTTP. Probing anything else
/// would send HTTP bytes to an unrelated protocol.
pub fn eligible(service: &crate::model::Service) -> bool {
    service
        .web_pages
        .iter()
        .any(|page| page.scheme == "http" || page.scheme == "https")
        || service.name.to_ascii_uppercase().contains("HTTP")
}

pub fn run(
    endpoint: Endpoint<'_>,
    service: &crate::model::Service,
    timeout_ms: u64,
    active: &mut dyn FnMut() -> bool,
) -> Option<Observation> {
    let catalog = catalog()?;
    let candidates = fingerprint_candidates(&service.fingerprint);
    if candidates.is_empty() {
        return None;
    }
    let mut paths = BTreeSet::new();
    for (_, _, probe_paths) in &candidates {
        for path in probe_paths {
            if paths.len() >= MAX_PATHS {
                break;
            }
            paths.insert(path.clone());
        }
    }
    let timeout = Duration::from_millis(timeout_ms.clamp(200, 4000));
    let deadline = Instant::now() + timeout.min(BUDGET);
    let mut hashes = BTreeMap::new();
    let mut outcomes = Vec::new();
    for path in &paths {
        if !active() || Instant::now() >= deadline {
            outcomes.push(format!("{path}: not assessed: budget exhausted"));
            continue;
        }
        match crate::native_http::selected_resource(endpoint, path, true, deadline, active) {
            Ok(response) => {
                if response.status != 200 {
                    outcomes.push(format!(
                        "{path}: HTTP {} (not a matching response)",
                        response.status
                    ));
                    continue;
                }
                if response.body.is_empty() || response.body.len() > MAX_BODY {
                    outcomes.push(format!(
                        "{path}: {} response bytes (outside the corroboration bound)",
                        response.body.len()
                    ));
                    continue;
                }
                let digest = hex(&crate::digest::sha256(&response.body));
                outcomes.push(format!(
                    "{path}: HTTP 200, {} bytes, SHA-256 {digest}",
                    response.body.len()
                ));
                hashes.insert(path.clone(), digest);
            }
            Err(error) => outcomes.push(format!("{path}: not assessed: {}", error.reason())),
        }
    }
    let mut details: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut confirmed = Vec::new();
    let mut any_match = false;
    for (application_id, name, _) in &candidates {
        let (versions, matched) = catalog.versions_for_hashes(*application_id, &hashes);
        any_match |= matched;
        let app: Option<&FingerprintApp> = catalog.fingerprint_app(*application_id);
        let probe_count = app.map(|app| app.probe_paths.len()).unwrap_or(0);
        let summary = if matched {
            let mut versions = versions.into_iter().collect::<Vec<_>>();
            versions.truncate(16);
            confirmed.push(name.clone());
            format!(
                "{name}: retained digests matched a catalog fingerprint node; candidate versions: {}",
                versions.join(", ")
            )
        } else if hashes.is_empty() {
            format!(
                "{name}: no complete catalog response was retained ({probe_count} catalog paths)"
            )
        } else {
            format!("{name}: retained digests did not match a catalog fingerprint node")
        };
        details
            .entry("Catalog applications".into())
            .or_default()
            .push(summary);
    }
    details.insert("Probe outcomes".into(), outcomes);
    let row = ResultRow {
        id: ROW_ID.into(),
        title: "Vendor version corroboration".into(),
        status: if any_match { "observed" } else { "not_assessed" }.into(),
        severity: "info".into(),
        evidence: "At most eight catalog-selected relative paths received one bounded GET on the pinned endpoint. Only a SHA-256 digest of each complete 200 response is retained; response bodies, headers, cookies and returned locations are discarded. A matching digest corroborates the catalog's version table for an application that was already named by independent fingerprint evidence; it does not prove the installed release is unique, and a mismatch demotes rather than clears a version claim".into(),
        recommendation: "Verify the installed release through the vendor's own inventory before remediation".into(),
        details,
    };
    Some(Observation { hashes, row })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ineligible_services_are_not_probed() {
        let service: crate::model::Service = serde_json::from_value(serde_json::json!({
            "port": 22, "protocol": "TCP", "name": "SSH",
            "evidence": "fixture", "basis": "fixture"
        }))
        .unwrap();
        assert!(!eligible(&service));
    }

    #[test]
    fn http_services_are_eligible() {
        let service: crate::model::Service = serde_json::from_value(serde_json::json!({
            "port": 443, "protocol": "TCP", "name": "HTTPS",
            "evidence": "fixture", "basis": "fixture"
        }))
        .unwrap();
        assert!(eligible(&service));
    }
}
