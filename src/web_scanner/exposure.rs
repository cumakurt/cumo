// SPDX-License-Identifier: AGPL-3.0-only
//! Apply catalog HTTP exposure matchers to crawler responses without additional traffic.
use crate::{native_http::WorkflowResponse, protocol_checks::ResultRow, vulnerability::Matcher};

pub(super) fn evaluate(
    path: &str,
    response: &WorkflowResponse,
    complete: bool,
    anonymous: bool,
) -> Vec<ResultRow> {
    let path = path.split('?').next().unwrap_or(path);
    crate::vulnerability::catalog()
        .iter()
        .filter_map(|rule| {
            let Matcher::HttpExposure { alternatives } = &rule.matcher else {
                return None;
            };
            let checks = alternatives
                .iter()
                .filter(|check| check.path == path)
                .collect::<Vec<_>>();
            if checks.is_empty() {
                return None;
            }
            let assessed = anonymous && complete && response.ambiguous.is_empty();
            let matched = assessed
                && checks.iter().any(|check| {
                    crate::web::observe_http_exposure(
                        check,
                        "http", // HTTP(S) marker matching is scheme-independent; no observation is persisted.
                        response.status,
                        &response.body,
                    )
                    .is_some()
                });
            Some(ResultRow {
                id: format!("cumo-rule-{}", rule.id),
                title: rule.name.clone(),
                severity: rule.severity.clone(),
                status: if !assessed {
                    "not_assessed"
                } else if matched {
                    "risk_indicator"
                } else {
                    "observed"
                }
                .into(),
                evidence: format!(
                    "HTTP {}; {}. Response body is not retained.",
                    response.status,
                    if !anonymous {
                        "Authenticated response cannot establish public exposure"
                    } else if !assessed {
                        "Incomplete or ambiguous response"
                    } else if matched {
                        "Catalog status and content markers matched"
                    } else {
                        "Response evaluated; catalog markers did not match (not proof of safety)"
                    }
                ),
                recommendation: rule.recommendation.clone(),
                ..Default::default()
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn catalog_exposures_require_path_status_markers_and_complete_response() {
        let mut response = WorkflowResponse {
            request_wire: Vec::new(),
            response_wire: Vec::new(),
            collected_bytes: 0,
            status: 200,
            headers: Default::default(),
            ambiguous: Default::default(),
            cookies: vec![],
            body: b"[core]\nrepositoryformatversion = 0".to_vec(),
        };
        let rows = evaluate("/.git/config", &response, true, true);
        assert!(rows.iter().any(|row| row.status == "risk_indicator"));
        assert!(crate::protocol_checks::validate(&rows));
        assert!(
            !evaluate("/unrelated", &response, true, true)
                .iter()
                .any(|row| row.status == "risk_indicator")
        );
        assert!(
            evaluate("/.git/config", &response, false, true)
                .iter()
                .all(|row| row.status == "not_assessed")
        );
        assert!(
            evaluate("/.git/config", &response, true, false)
                .iter()
                .all(|row| row.status == "not_assessed")
        );
        response.status = 404;
        assert!(
            evaluate("/.git/config", &response, true, true)
                .iter()
                .all(|row| row.status == "observed")
        );
        response.status = 200;
        response.body = b"Sign in".to_vec();
        assert!(
            evaluate("/.git/config", &response, true, true)
                .iter()
                .all(|row| row.status == "observed")
        );
    }
    #[test]
    fn crawler_rule_evidence_reaches_normalized_findings_without_network() {
        let config = crate::web_scanner::Config::default();
        assert!(!config.enabled);
        let endpoint = crate::native_wire::Endpoint {
            address: "127.0.0.1:80".parse().unwrap(),
            host: "example.test",
            interface: "",
            tls: false,
        };
        let mut report = crate::web_scanner::run(endpoint, "/", false, "", &config, &mut || false);
        let response = WorkflowResponse {
            request_wire: b"GET /.git/config HTTP/1.1\r\nUser-Agent: Cumo/0.1\r\n\r\n".to_vec(),
            response_wire: Vec::new(),
            collected_bytes: 0,
            status: 200,
            headers: [("content-type".into(), "text/plain".into())]
                .into_iter()
                .collect(),
            ambiguous: Default::default(),
            cookies: vec![],
            body: b"[core] repositoryformatversion = 0".to_vec(),
        };
        report.requests = 1;
        report.pages.push(serde_json::from_value(serde_json::json!({"path":"/.git/config","status":200,"media_type":"text/plain","depth":1,"bytes":0,"body_hash":crate::operations::hash(&response.body),"body_complete":true,"checks":evaluate("/.git/config", &response, true, true),"http_exchange":crate::web_scanner::evidence::policy_page("/.git/config", &response)})).unwrap());
        report.surfaces.push(serde_json::from_value(serde_json::json!({"path":"/.git/config","source":"cumo-rule","method":"GET","inputs":[],"insertions":[],"password":false})).unwrap());
        assert!(report.validate().is_ok(), "{:?}", report.validate());
        let mut service = crate::model::Service {
            port: 80,
            protocol: "TCP".into(),
            name: "http".into(),
            evidence: String::new(),
            basis: String::new(),
            web_pages: vec![],
            web_probe_error: None,
            desktop_captures: vec![],
            fingerprint: Default::default(),
            audit: Default::default(),
            exposure_observations: vec![],
        };
        service.fingerprint.web_scans.push(report);
        let findings = crate::web_scanner::findings("example.test", &service);
        assert!(
            findings
                .iter()
                .any(|finding| finding.finding_type == "web_exposure_indicator"
                    && finding.evidence.contains("/.git/config"))
        );
        assert!(
            findings
                .iter()
                .all(|finding| !finding.evidence.contains("repositoryformatversion"))
        );
    }
    #[test]
    fn catalog_rows_fit_persisted_check_contract() {
        let response = WorkflowResponse {
            request_wire: Vec::new(),
            response_wire: Vec::new(),
            collected_bytes: 0,
            status: 200,
            headers: Default::default(),
            ambiguous: Default::default(),
            cookies: vec![],
            body: vec![],
        };
        for check in crate::vulnerability::exposure_probe_plan(None).0 {
            assert!(
                crate::protocol_checks::validate(&evaluate(&check.path, &response, true, true)),
                "{}",
                check.path
            );
        }
    }
}
