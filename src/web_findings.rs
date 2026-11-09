// SPDX-License-Identifier: AGPL-3.0-only
//! Read-only web finding provenance. Review records and evidence strength stay unchanged.
use crate::{
    model::{Finding, Service, Task},
    vulnerability::Matcher,
};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Serialize)]
pub struct Context<'a> {
    finding_id: &'a str,
    host: &'a str,
    port: u16,
    source: &'static str,
    category: &'static str,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum RuleKind {
    Policy,
    WebCheck,
    Exposure,
    Tls,
    Other,
}
fn matcher_kind(matcher: &Matcher) -> RuleKind {
    if matches!(
        matcher,
        Matcher::LegacyTls
            | Matcher::TlsCertificateExpired
            | Matcher::TlsCertificateExpiring { .. }
            | Matcher::TlsHostnameMismatch
    ) {
        return RuleKind::Tls;
    }
    if matches!(matcher,Matcher::VerifiedService{service} if service.eq_ignore_ascii_case("http")||service.eq_ignore_ascii_case("https"))
    {
        return RuleKind::Exposure;
    }
    if matches!(
        matcher,
        Matcher::HeaderPresent { .. }
            | Matcher::HeaderEquals { .. }
            | Matcher::HeaderTokens { .. }
            | Matcher::HeaderMissing { .. }
            | Matcher::CookieMissing { .. }
            | Matcher::VersionHeader
            | Matcher::FramingMissing
            | Matcher::CookieNoneInsecure
    ) {
        RuleKind::Policy
    } else if matches!(
        matcher,
        Matcher::HttpStatus { .. } | Matcher::HttpExposure { .. }
    ) {
        RuleKind::WebCheck
    } else if matches!(matcher, Matcher::BasicCleartext | Matcher::CleartextWeb) {
        RuleKind::Exposure
    } else {
        RuleKind::Other
    }
}
fn tls_rule(id: &str) -> bool {
    id.starts_with("tls-")
        || id.starts_with("native-tls-")
        || id.starts_with("native-sslv")
        || matches!(id, "native-rsa-roca" | "legacy-tls")
        || crate::check_catalog::tls_check_ids().contains(id)
}
fn observed_web(service: &Service) -> bool {
    service.web_pages.iter().any(|page| {
        matches!(page.scheme.as_str(), "http" | "https") && (200..=599).contains(&page.status_code)
    }) || !service.exposure_observations.is_empty()
        || service
            .fingerprint
            .web_scans
            .iter()
            .any(|report| !report.pages.is_empty())
}
fn classification(
    finding: &Finding,
    service: Option<&Service>,
    rules: &BTreeMap<&str, RuleKind>,
) -> Option<(&'static str, &'static str)> {
    let id = finding.rule_id.as_str();
    if finding.finding_type == "nuclei_template_match" || id.starts_with("nuclei-") {
        return Some(("nuclei", "template"));
    }
    if finding.finding_type == "web_policy_indicator" {
        return Some(("cumo", "policy"));
    }
    if finding.finding_type == "web_reflected_markup"
        || finding.finding_type == "web_sql_error_signature"
        || finding.finding_type == "web_sql_differential"
        || finding.finding_type == "web_bfla_expectation"
        || finding.finding_type == "web_traversal_signature"
        || finding.finding_type == "web_template_evaluated"
        || finding.finding_type == "web_nosql_error_signature"
        || finding.finding_type == "web_ssrf_fingerprint"
        || finding.finding_type == "web_xss_execution"
        || finding.finding_type == "web_authorization_expectation"
        || finding.finding_type == "web_stored_xss"
        || finding.finding_type == "web_command_signature"
        || finding.finding_type == "web_ldap_signature"
        || finding.finding_type == "web_xpath_signature"
        || finding.finding_type == "web_xxe_expansion"
        || finding.finding_type == "web_crlf_injection"
        || finding.finding_type == "web_open_redirect"
    {
        return Some(("cumo", "web_check"));
    }
    if matches!(
        id,
        "native-http-cookie-policy" | "native-http-security-policy"
    ) {
        return Some(("cumo", "policy"));
    }
    if id.starts_with("native-http-")
        || id.starts_with("native-https-")
        || crate::check_catalog::web_check_ids().contains(id)
    {
        return Some(("cumo", "web_check"));
    }
    match rules.get(id) {
        Some(RuleKind::Policy) => return Some(("cumo", "policy")),
        Some(RuleKind::WebCheck) => return Some(("cumo", "web_check")),
        Some(RuleKind::Exposure) => return Some(("cumo", "exposure")),
        _ => {}
    }
    if service.is_some_and(observed_web) {
        if tls_rule(id) || rules.get(id) == Some(&RuleKind::Tls) {
            return Some(("cumo", "tls"));
        }
        if matches!(
            finding.finding_type.as_str(),
            "version_match_candidate" | "osv_package_candidate"
        ) {
            return Some(("cumo", "advisory"));
        }
    }
    None
}
/// Derived alongside /api/state so imports and old workspaces need no migration.
pub fn contexts(task: &Task) -> Vec<Context<'_>> {
    contexts_for(task, &task.findings)
}

/// Same derivation as [`contexts`], restricted to `findings`.
///
/// The service index is built only for the endpoints those findings reference so a
/// paged caller does not pay for every service in the task.
pub fn contexts_for<'a>(task: &Task, findings: &'a [Finding]) -> Vec<Context<'a>> {
    let endpoints: std::collections::BTreeSet<_> = findings
        .iter()
        .map(|finding| (finding.host.as_str(), finding.port))
        .collect();
    let services: BTreeMap<_, _> = task
        .assets
        .iter()
        .flat_map(|asset| {
            asset
                .services
                .iter()
                .map(move |service| ((asset.host.as_str(), service.port), service))
        })
        .filter(|(key, _)| endpoints.contains(key))
        .collect();
    let rules: BTreeMap<_, _> = crate::vulnerability::catalog()
        .iter()
        .chain(task.custom_rule_snapshot.iter())
        .map(|rule| (rule.id.as_str(), matcher_kind(&rule.matcher)))
        .collect();
    findings
        .iter()
        .filter_map(|finding| {
            classification(
                finding,
                services
                    .get(&(finding.host.as_str(), finding.port))
                    .copied(),
                &rules,
            )
            .map(|(source, category)| Context {
                finding_id: &finding.id,
                host: &finding.host,
                port: finding.port,
                source,
                category,
            })
        })
        .collect()
}

/// Finding identifiers the web views own, with their provenance source.
///
/// Reports use this to include only web-scoped findings instead of every finding a
/// web-scan task recorded (mandatory service discovery also produces TLS/service
/// observations that are not web-engine results).
pub fn web_scope(task: &Task) -> BTreeMap<&str, &'static str> {
    contexts(task)
        .into_iter()
        .map(|context| (context.finding_id, context.source))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn task() -> Task {
        serde_json::from_str::<serde_json::Value>(include_str!("../examples/sample-tasks.json"))
            .and_then(|value| serde_json::from_value(value["tasks"][0].clone()))
            .unwrap()
    }
    fn finding(id: &str, kind: &str, port: u16) -> Finding {
        Finding {
            id: id.into(),
            host: "fixture.test".into(),
            port,
            title: "Web keyword is not evidence".into(),
            severity: "medium".into(),
            evidence: "Fixture".into(),
            recommendation: "Review".into(),
            rule_id: id.into(),
            status: "open".into(),
            history: vec![],
            finding_type: kind.into(),
            confidence: "observed".into(),
            vulnerability_id: None,
            cvss_score: None,
            known_exploited: false,
            epss_score: None,
            epss_percentile: None,
            description: None,
            http_exchange: None,
            references: vec![],
        }
    }
    #[test]
    fn includes_each_engine_and_web_native_ids_without_port_or_title_inference() {
        let mut task = task();
        task.assets.clear();
        task.findings = vec![
            finding("nuclei-example", "nuclei_template_match", 9443),
            finding("native-http-example", "risk_indicator", 8088),
            finding("native-docker-version", "risk_indicator", 2375),
            finding("scoped-policy", "web_policy_indicator", 8443),
            finding("native-ssh-example", "risk_indicator", 443),
            finding("port-only", "exposure_observation", 80),
        ];
        let contexts = contexts(&task);
        assert_eq!(contexts.len(), 4);
        assert_eq!(contexts[0].source, "nuclei");
        assert_eq!(contexts[1].source, "cumo");
        assert_eq!(contexts[3].category, "policy");
    }
    #[test]
    fn advisory_and_tls_candidates_need_an_observed_web_endpoint_on_that_task() {
        let mut task = task();
        let mut service = task.assets[0].services[0].clone();
        service.port = 8443;
        service.web_pages.clear();
        service.exposure_observations.clear();
        service.fingerprint = Default::default();
        task.assets = vec![crate::model::Asset {
            host: "fixture.test".into(),
            services: vec![service],
            notes: String::new(),
            tags: String::new(),
            discovery: Default::default(),
        }];
        task.findings = vec![
            finding("tls-certificate-expired", "exposure_observation", 8443),
            finding("nvd-example", "version_match_candidate", 8443),
            finding("osv-example", "osv_package_candidate", 8443),
            finding("native-ccs-injection", "risk_indicator", 8443),
            finding(
                "native-certificate-internal-addresses",
                "risk_indicator",
                8443,
            ),
        ];
        assert!(contexts(&task).is_empty());
        task.assets[0].services[0]
            .web_pages
            .push(crate::model::WebPage {
                url: "https://fixture.test:8443/".into(),
                scheme: "https".into(),
                status_code: 403,
                content_type: "text/html".into(),
                title: String::new(),
                screenshot: None,
                screenshot_error: None,
                authenticated: false,
            });
        assert_eq!(contexts(&task).len(), 5);
        task.findings[0].port = 636;
        assert_eq!(contexts(&task).len(), 4);
    }
    #[test]
    fn classification_does_not_mutate_records_or_promote_template_matches() {
        let mut task = task();
        task.findings = vec![finding("nuclei-example", "nuclei_template_match", 443)];
        let before = serde_json::to_value(&task).unwrap();
        let contexts = serde_json::to_value(contexts(&task)).unwrap();
        assert_eq!(contexts[0]["finding_id"], "nuclei-example");
        assert_eq!(serde_json::to_value(&task).unwrap(), before);
        assert_eq!(task.findings[0].confidence, "observed");
    }
    #[test]
    fn web_and_tls_rule_snapshots_keep_custom_http_semantics_without_keyword_matching() {
        let mut task = task();
        let mut service = task.assets[0].services[0].clone();
        task.assets.clear();
        let mut rule = crate::vulnerability::catalog()
            .iter()
            .find(|rule| rule.id == "web-hsts-missing")
            .unwrap()
            .clone();
        rule.id = "custom-web-response".into();
        task.custom_rule_snapshot = vec![rule];
        task.findings = vec![
            finding("custom-web-response", "exposure_observation", 8888),
            finding("web-hsts-missing", "exposure_observation", 8888),
            finding("custom-unrelated", "exposure_observation", 80),
        ];
        assert_eq!(contexts(&task).len(), 2);
        task.custom_rule_snapshot[0].matcher = Matcher::Port { ports: vec![8888] };
        assert_eq!(contexts(&task).len(), 1);
        let mut tls_rule = crate::vulnerability::catalog()
            .iter()
            .find(|rule| rule.id == "tls-cert-expired")
            .unwrap()
            .clone();
        tls_rule.id = "custom-certificate".into();
        task.custom_rule_snapshot.push(tls_rule);
        task.findings
            .push(finding("custom-certificate", "exposure_observation", 8888));
        assert_eq!(contexts(&task).len(), 1);
        service.port = 8888;
        service.fingerprint = Default::default();
        service.exposure_observations.clear();
        service.web_pages=vec![serde_json::from_value(serde_json::json!({"url":"https://fixture.test:8888/","scheme":"https","status_code":403,"content_type":"text/html"})).unwrap()];
        task.assets.push(crate::model::Asset {
            host: "fixture.test".into(),
            services: vec![service],
            notes: String::new(),
            tags: String::new(),
            discovery: Default::default(),
        });
        let classified = contexts(&task);
        assert_eq!(classified.len(), 2);
        assert_eq!(classified[1].category, "tls");
    }
    #[test]
    fn state_projection_and_review_reuse_original_records_and_leave_exports_unchanged() {
        let directory = std::env::temp_dir().join(crate::operations::id("cumo-web-findings-state"));
        let store = std::sync::Arc::new(std::sync::Mutex::new(
            crate::store::Store::open(&directory).unwrap(),
        ));
        let mut task = task();
        task.findings = vec![
            finding("nuclei-web", "nuclei_template_match", 443),
            finding("unrelated-network", "risk_indicator", 443),
        ];
        task.findings[0].confidence = "template_match".into();
        let id = task.id.clone();
        store.lock().unwrap().workspace.tasks = vec![task];
        let before = serde_json::to_value(&store.lock().unwrap().workspace).unwrap();
        let state = crate::api::dispatch(&store, "GET", "/api/state", b"").unwrap();
        assert_eq!(
            state["tasks"][0]["web_finding_contexts"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            state["tasks"][0]["web_finding_contexts"][0]["source"],
            "nuclei"
        );
        assert_eq!(
            serde_json::to_value(&store.lock().unwrap().workspace).unwrap(),
            before
        );
        crate::api::dispatch(
            &store,
            "POST",
            "/api/finding",
            &serde_json::to_vec(
                &serde_json::json!({"task_id":id,"id":"nuclei-web","status":"reviewed"}),
            )
            .unwrap(),
        )
        .unwrap();
        let after = crate::api::dispatch(&store, "GET", "/api/state", b"").unwrap();
        assert_eq!(after["tasks"][0]["findings"][0]["status"], "reviewed");
        assert_eq!(
            after["tasks"][0]["findings"][0]["confidence"],
            "template_match"
        );
        assert_eq!(
            after["tasks"][0]["web_finding_contexts"],
            state["tasks"][0]["web_finding_contexts"]
        );
        let exported = crate::api::dispatch(&store, "GET", "/api/export", b"").unwrap();
        assert!(!exported.to_string().contains("web_finding_contexts"));
        assert!(
            !std::fs::read_to_string(directory.join("workspace.json"))
                .unwrap()
                .contains("web_finding_contexts")
        );
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
