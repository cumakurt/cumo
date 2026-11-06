// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

const CATALOG: &str = r#"{
  "schema": 1,
  "source": {"database": "fixture.db", "database_sha256": "00", "applications": 1, "versions": 4, "vulnerabilities": 3},
  "applications": [{"i": 9, "n": "Wordpress", "d": "WordPress", "t": "CMS", "s": "https://wordpress.org", "aliases": ["wordpress"]}],
  "version_lists": [{"app": 9, "versions": [[1, "6.0"], [2, "6.0.1"], [3, "6.1"], [4, "6.2"]]}],
  "vectors": ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "AV:N/AC:L/Au:N/C:P/I:P/A:P"],
  "cwes": ["CWE-79"],
  "fixes": ["Update to 6.2 or latest"],
  "vulnerabilities": [
    {"i": 101, "a": 9, "t": "Cross-site scripting", "s": 3, "v": 1, "w": 0, "c": ["CVE-2024-0001"], "x": 0, "f": 1, "u": 2},
    {"i": 102, "a": 9, "t": "Authentication bypass", "s": 4, "v": 0, "w": 0, "c": ["CVE-2024-0002"], "x": null, "f": 2, "u": 3},
    {"i": 103, "a": 9, "t": "Information disclosure", "s": 2, "v": null, "w": null, "c": [], "x": null, "f": 4, "u": 4}
  ]
}"#;

const FINGERPRINTS: &str = r#"{
  "schema": 1,
  "source": {"applications": 1, "vulnerabilities": 2},
  "apps": [{
    "app": 9,
    "name": "WordPress",
    "aliases": ["wordpress"],
    "probe_paths": ["/readme.html"],
    "fingerprints": [
      {"versions": ["6.0", "6.0.1"], "pairs": [{"path": "/readme.html", "hash": "aa"}]},
      {"versions": ["6.2"], "pairs": [{"path": "/readme.html", "hash": "bb"}]}
    ]
  }]
}"#;

fn catalog() -> Catalog {
    Catalog::parse(CATALOG, FINGERPRINTS).expect("fixture catalog parses")
}

fn service(product: &str, version: &str) -> crate::model::Service {
    let mut service: crate::model::Service = serde_json::from_value(serde_json::json!({
        "port": 443, "protocol": "TCP", "name": "HTTPS",
        "evidence": "fixture", "basis": "fixture"
    }))
    .expect("fixture service");
    service.fingerprint.product = Some(product.into());
    service.fingerprint.version = Some(version.into());
    service
}

#[test]
fn inclusive_ordinal_ranges_match_observed_versions() {
    let catalog = catalog();
    let findings = analyze_with(
        &catalog,
        "192.0.2.10",
        &service("WordPress", "6.0.1"),
        &BTreeMap::new(),
    );
    let ids = findings
        .iter()
        .map(|finding| finding.vulnerability_id.clone().unwrap_or_default())
        .collect::<Vec<_>>();
    assert_eq!(ids, vec!["CVE-2024-0002", "CVE-2024-0001"]);
    assert!(
        findings
            .iter()
            .all(|finding| finding.confidence == "vendor_version_match")
    );
}

#[test]
fn unknown_banner_version_is_not_mapped_to_a_nearby_ordinal() {
    let catalog = catalog();
    let findings = analyze_with(
        &catalog,
        "192.0.2.10",
        &service("WordPress", "6.0.2-beta"),
        &BTreeMap::new(),
    );
    assert!(findings.is_empty());
}

#[test]
fn a_matching_digest_confirms_and_a_conflicting_digest_demotes() {
    let catalog = catalog();
    let confirmed = BTreeMap::from([("/readme.html".to_string(), "aa".to_string())]);
    let findings = analyze_with(&catalog, "host", &service("WordPress", "6.0"), &confirmed);
    assert!(
        findings
            .iter()
            .all(|finding| finding.confidence == "vendor_version_hash_confirmed")
    );

    let conflicting = BTreeMap::from([("/readme.html".to_string(), "bb".to_string())]);
    let findings = analyze_with(&catalog, "host", &service("WordPress", "6.0"), &conflicting);
    assert!(
        findings
            .iter()
            .all(|finding| finding.confidence == "vendor_version_hash_conflict")
    );
}

#[test]
fn severity_and_fix_metadata_are_mapped_without_exaggeration() {
    let catalog = catalog();
    let findings = analyze_with(
        &catalog,
        "host",
        &service("WordPress", "6.0.1"),
        &BTreeMap::new(),
    );
    let auth = findings
        .iter()
        .find(|finding| finding.rule_id.contains("-102-"))
        .unwrap();
    assert_eq!(auth.severity, "high");
    assert!((auth.cvss_score.unwrap() - 9.8).abs() < 0.05);
    let xss = findings
        .iter()
        .find(|finding| finding.rule_id.contains("-101-"))
        .unwrap();
    assert!(xss.recommendation.contains("Update to 6.2"));
    assert!(xss.evidence.contains("not exploit-tested"));
}

#[test]
fn cvss_vectors_of_both_generations_are_scored() {
    assert!(
        (cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").unwrap() - 9.8).abs()
            < 0.05
    );
    assert!(
        (cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N").unwrap() - 6.1).abs()
            < 0.05
    );
    assert!((cvss_base_score("AV:N/AC:L/Au:N/C:P/I:P/A:P").unwrap() - 7.5).abs() < 0.05);
    assert_eq!(cvss_base_score("CVSS:3.1/AV:Z"), None);
    assert_eq!(cvss_base_score("not-a-vector"), None);
}

#[test]
fn invalid_documents_are_rejected_instead_of_producing_partial_rules() {
    assert!(Catalog::parse("{", FINGERPRINTS).is_err());
    let wrong_schema = CATALOG.replace("\"schema\": 1", "\"schema\": 2");
    assert!(Catalog::parse(&wrong_schema, FINGERPRINTS).is_err());
}

#[test]
fn cve_identifiers_are_extracted_only_in_canonical_form() {
    let cves = super::import::cves_from_for_test(
        "CVE-2019-11358, cve-2024-1234 and CVE-2024-12345678 and XCVE-2021-1",
    );
    assert_eq!(cves, vec!["CVE-2019-11358", "CVE-2024-1234"]);
}

#[test]
fn bundled_catalog_is_available_and_resolves_a_known_release() {
    let catalog = super::catalog().expect("bundled vendor catalog parses");
    assert!(catalog.application_count() > 4000);
    assert!(catalog.vulnerability_count() > 90_000);
    let applications = catalog.applications_for("WordPress");
    assert!(
        applications
            .iter()
            .any(|application| application.display_name == "WordPress"),
        "expected a WordPress catalog entry"
    );
    let ordinal = catalog
        .ordinal_of(9, "6.1")
        .expect("WordPress 6.1 is a catalog version");
    let findings = analyze_with(
        catalog,
        "192.0.2.20",
        &service("WordPress", "6.1"),
        &BTreeMap::new(),
    );
    assert!(
        !findings.is_empty(),
        "WordPress 6.1 should resolve candidates"
    );
    assert!(findings.iter().all(|finding| {
        finding.finding_type == "vendor_version_candidate"
            && finding.evidence.contains(&format!("ordinal {ordinal}"))
    }));
}

#[test]
fn probe_retains_digests_only_and_never_confirms_a_mismatch() {
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicBool, Ordering};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let server_stop = stop.clone();
    let served = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let served_list = served.clone();
    let server = std::thread::spawn(move || {
        while !server_stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream
                        .set_read_timeout(Some(std::time::Duration::from_millis(500)))
                        .unwrap();
                    let mut buffer = [0u8; 2048];
                    let size = stream.read(&mut buffer).unwrap_or(0);
                    let request = String::from_utf8_lossy(&buffer[..size]).to_string();
                    if let Ok(mut values) = served_list.lock() {
                        values.push(request.lines().next().unwrap_or_default().to_owned());
                    }
                    stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 7\r\nConnection: close\r\n\r\nfixture")
                        .unwrap();
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });
    let mut service = service("WordPress", "6.0");
    service.name = "HTTPS".into();
    service
        .fingerprint
        .technologies
        .push(crate::fingerprint::Technology {
            name: "WordPress".into(),
            version: Some("6.0".into()),
            evidence: "fixture".into(),
        });
    let observation = super::probe::run(
        crate::native_wire::Endpoint {
            address,
            host: "127.0.0.1",
            interface: "",
            tls: false,
        },
        &service,
        3000,
        &mut || true,
    )
    .expect("catalog candidates exist for WordPress");
    stop.store(true, Ordering::SeqCst);
    server.join().unwrap();
    let expected = crate::digest::sha256(b"fixture")
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert_eq!(observation.hashes.get("/license.txt"), Some(&expected));
    assert_eq!(observation.hashes.get("/readme.html"), Some(&expected));
    assert!(observation.hashes.len() <= 8);
    assert!(
        served
            .lock()
            .unwrap()
            .iter()
            .all(|line| line.starts_with("GET /"))
    );
    assert_eq!(observation.row.status, "not_assessed");
    assert!(
        observation
            .row
            .evidence
            .contains("bodies, headers, cookies")
    );
    // A mismatching digest demotes but never confirms the version claim.
    let findings = analyze_observed("127.0.0.1", &service, &observation.hashes);
    assert!(
        findings.is_empty()
            || findings
                .iter()
                .all(|finding| { finding.confidence != "vendor_version_hash_confirmed" })
    );
}

#[test]
fn read_only_search_and_lookup_answer_from_the_embedded_catalog() {
    let status = status();
    assert_eq!(status["available"], true);
    let found = search("wordpress", 5);
    assert_eq!(found["applications"].as_array().unwrap().len(), 5);
    assert!(
        search("w", 5)["applications"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let known = lookup(9, Some("6.1"));
    assert_eq!(known["known_version"], true);
    assert!(!known["vulnerabilities"].as_array().unwrap().is_empty());
    let unknown = lookup(9, Some("9999.0-not-a-release"));
    assert_eq!(unknown["known_version"], false);
    assert!(unknown["vulnerabilities"].as_array().unwrap().is_empty());
    assert_eq!(lookup(9, None)["known_version"], false);
    assert!(lookup(-1, Some("1.0"))["reason"].is_string());
}

#[test]
fn fingerprint_candidates_are_limited_to_observed_technologies() {
    let mut service = service("WordPress", "6.0");
    service
        .fingerprint
        .technologies
        .push(crate::fingerprint::Technology {
            name: "WordPress".into(),
            version: Some("6.0".into()),
            evidence: "fixture".into(),
        });
    let catalog = catalog();
    let application = catalog.applications_for("wordpress");
    assert_eq!(application.len(), 1);
    let hashes = catalog.versions_for_hashes(
        9,
        &BTreeMap::from([("/readme.html".to_string(), "aa".to_string())]),
    );
    assert!(hashes.1);
    assert!(hashes.0.contains("6.0"));
    assert!(!hashes.0.contains("6.2"));
}
