// SPDX-License-Identifier: AGPL-3.0-only
//! Deterministic loopback fixtures for the authorization-expectation ledger.
use super::*;
use crate::web_sessions::{Budget, Registry, model::Create, tests::Fixture};
use serde_json::json;

fn session(site: &Fixture, registry: &Registry, role: &str) -> SessionReference {
    let input: Create = serde_json::from_value(json!({
        "task_id": "fixture",
        "host": "127.0.0.1",
        "port": site.address.port(),
        "scheme": "http",
        "root": "/app",
        "role": {"name": role, "authorization": format!("Bearer {role}_TOKEN")},
        "assertion": {"path": "/app/me", "status": 200, "contains": format!("identity:{role}")}
    }))
    .unwrap();
    let meta = registry
        .create(
            site.binding(),
            input,
            &mut Budget::new(16, 524288, 10),
            &mut || true,
        )
        .unwrap();
    assert_eq!(meta.state, "ready");
    SessionReference {
        id: meta.id,
        role: role.into(),
    }
}

fn config_with(sessions: Vec<SessionReference>) -> Config {
    let mut config = Config {
        enabled: true,
        max_pages: 15,
        max_requests: 30,
        max_depth: 1,
        max_bytes: 1048576,
        max_seconds: 10,
        ..Default::default()
    };
    config.sessions = sessions;
    config
}

fn execute(site: &Fixture, registry: &Registry, config: &Config) -> Vec<Report> {
    let binding = site.binding();
    run_contexts(
        RunRequest {
            endpoint: binding.endpoint(),
            seed: "/app/",
            restricted: true,
            proxy: "",
            config,
        },
        registry,
        &|_| true,
        &mut || true,
    )
}

fn role_report<'a>(reports: &'a [Report], role: &str) -> &'a Report {
    reports
        .iter()
        .find(|report| {
            report
                .session
                .as_ref()
                .is_some_and(|session| session.reference.role == role)
        })
        .unwrap()
}

/// A denied role that receives a login page is `denied_observed`.
#[test]
fn denied_role_with_login_page_is_denied_observed() {
    let site = Fixture::new(|request| {
        let role = request
            .headers
            .get("authorization")
            .map(|v| {
                if v.contains("admin_") {
                    "admin"
                } else {
                    "user"
                }
            })
            .unwrap_or("anonymous");
        let body = match request.path.as_str() {
            "/app/me" => format!("identity:{role}"),
            "/app/" => "<a href='/app/object'>object</a>".into(),
            "/app/object" => {
                if role == "anonymous" || role == "user" {
                    "<form><input type='password' name='pass'></form>".into()
                } else {
                    "object-success".into()
                }
            }
            _ => "not-found".into(),
        };
        (200, vec![("Content-Type".into(), "text/html".into())], body)
    });
    let registry = Registry::default();
    let sessions = vec![
        session(&site, &registry, "admin"),
        session(&site, &registry, "user"),
    ];
    let mut config = config_with(sessions);
    config.authorization_checks = true;
    config.max_authorization_checks = 4;
    config.authorization_expectations = vec![authorization::Expectation {
        path: "/app/object".into(),
        allowed_roles: vec![],
        denied_roles: vec!["user".into()],
        contains: Some("object-success".into()),
        objects: vec![],
    }];
    config.validate().unwrap();
    let reports = execute(&site, &registry, &config);
    assert!(
        reports
            .iter()
            .any(|r| r.pages.iter().any(|p| p.path == "/app/object")),
        "discovery did not retain /app/object; pages: {:?}",
        reports
            .iter()
            .map(|r| r.pages.iter().map(|p| p.path.clone()).collect::<Vec<_>>())
            .collect::<Vec<_>>()
    );
    let report = role_report(&reports, "user");
    let authorization = report.authorization.as_ref().unwrap();
    assert_eq!(authorization.rows.len(), 1);
    assert_eq!(
        authorization.rows[0].outcome,
        authorization::Outcome::DeniedObserved
    );
    assert_eq!(
        authorization.rows[0].confidence,
        authorization::Confidence::Unconfirmed
    );
    assert_eq!(authorization.violations, 0);
    report.validate().unwrap();
}

/// A denied role whose complete 200 body matches the anonymous baseline stays `inconclusive`.
#[test]
fn denied_role_matching_anonymous_baseline_is_inconclusive() {
    let site = Fixture::new(|request| {
        let role = request
            .headers
            .get("authorization")
            .map(|v| {
                if v.contains("admin_") {
                    "admin"
                } else {
                    "user"
                }
            })
            .unwrap_or("anonymous");
        let body = match request.path.as_str() {
            "/app/me" => format!("identity:{role}"),
            "/app/" => "<a href='/app/object'>object</a>".into(),
            // Same body for anonymous and the denied role: response similarity alone.
            "/app/object" => "shared-public-page".into(),
            _ => "not-found".into(),
        };
        (200, vec![("Content-Type".into(), "text/html".into())], body)
    });
    let registry = Registry::default();
    let sessions = vec![
        session(&site, &registry, "admin"),
        session(&site, &registry, "user"),
    ];
    let mut config = config_with(sessions);
    config.authorization_checks = true;
    config.max_authorization_checks = 4;
    config.authorization_expectations = vec![authorization::Expectation {
        path: "/app/object".into(),
        allowed_roles: vec![],
        denied_roles: vec!["user".into()],
        contains: Some("object-success".into()),
        objects: vec![],
    }];
    config.validate().unwrap();
    let reports = execute(&site, &registry, &config);
    let report = role_report(&reports, "user");
    let authorization = report.authorization.as_ref().unwrap();
    assert_eq!(authorization.rows.len(), 1);
    assert_eq!(
        authorization.rows[0].outcome,
        authorization::Outcome::Inconclusive
    );
    assert_ne!(
        authorization.rows[0].outcome,
        authorization::Outcome::UnexpectedlyAllowed
    );
    assert_eq!(authorization.violations, 0);
    report.validate().unwrap();
}

/// A declared success marker plus a distinct body produces `unexpectedly_allowed` and one finding.
#[test]
fn denied_role_with_marker_and_distinct_body_produces_finding() {
    let site = Fixture::new(|request| {
        let role = request
            .headers
            .get("authorization")
            .map(|v| {
                if v.contains("admin_") {
                    "admin"
                } else {
                    "user"
                }
            })
            .unwrap_or("anonymous");
        let body = match request.path.as_str() {
            "/app/me" => format!("identity:{role}"),
            "/app/" => "<a href='/app/object'>object</a>".into(),
            "/app/object" => {
                if role == "user" {
                    "secret-object-success-marker".into()
                } else {
                    "<form><input type='password' name='pass'></form>".into()
                }
            }
            _ => "not-found".into(),
        };
        (200, vec![("Content-Type".into(), "text/html".into())], body)
    });
    let registry = Registry::default();
    let sessions = vec![
        session(&site, &registry, "admin"),
        session(&site, &registry, "user"),
    ];
    let mut config = config_with(sessions);
    config.authorization_checks = true;
    config.max_authorization_checks = 4;
    config.authorization_expectations = vec![authorization::Expectation {
        path: "/app/object".into(),
        allowed_roles: vec![],
        denied_roles: vec!["user".into()],
        contains: Some("success-marker".into()),
        objects: vec![],
    }];
    config.validate().unwrap();
    let reports = execute(&site, &registry, &config);
    let report = role_report(&reports, "user");
    let authorization = report.authorization.as_ref().unwrap();
    assert_eq!(authorization.rows.len(), 1);
    assert_eq!(
        authorization.rows[0].outcome,
        authorization::Outcome::UnexpectedlyAllowed
    );
    assert_eq!(
        authorization.rows[0].confidence,
        authorization::Confidence::Confirmed
    );
    assert_eq!(authorization.violations, 1);
    report.validate().unwrap();
    // One finding from the confirmed violation.
    let mut service: crate::model::Service = serde_json::from_value(json!({
        "port": 80, "protocol": "tcp", "name": "http", "evidence": "", "basis": ""
    }))
    .unwrap();
    service.fingerprint.web_scans = reports.clone();
    let findings = findings("127.0.0.1", &service);
    let authz_findings: Vec<_> = findings
        .iter()
        .filter(|finding| finding.finding_type == "web_authorization_expectation")
        .collect();
    assert_eq!(authz_findings.len(), 1);
    assert_eq!(authz_findings[0].severity, "medium");
    assert!(authz_findings[0].evidence.contains("expectation violation"));
    assert!(
        authz_findings[0]
            .evidence
            .contains("does not prove data access")
    );
    assert!(!authz_findings[0].evidence.contains("secret-object"));
    assert!(authz_findings[0].references[0].contains("285"));
}

/// A missing declared success marker stays `unassessed`, not a violation.
#[test]
fn missing_marker_stays_unassessed() {
    let site = Fixture::new(|request| {
        let role = request
            .headers
            .get("authorization")
            .map(|v| {
                if v.contains("admin_") {
                    "admin"
                } else {
                    "user"
                }
            })
            .unwrap_or("anonymous");
        let body = match request.path.as_str() {
            "/app/me" => format!("identity:{role}"),
            "/app/" => "<a href='/app/object'>object</a>".into(),
            "/app/object" => {
                if role == "user" {
                    "distinct-but-no-marker".into()
                } else {
                    "<form><input type='password' name='pass'></form>".into()
                }
            }
            _ => "not-found".into(),
        };
        (200, vec![("Content-Type".into(), "text/html".into())], body)
    });
    let registry = Registry::default();
    let sessions = vec![
        session(&site, &registry, "admin"),
        session(&site, &registry, "user"),
    ];
    let mut config = config_with(sessions);
    config.authorization_checks = true;
    config.max_authorization_checks = 4;
    config.authorization_expectations = vec![authorization::Expectation {
        path: "/app/object".into(),
        allowed_roles: vec![],
        denied_roles: vec!["user".into()],
        contains: Some("success-marker".into()),
        objects: vec![],
    }];
    config.validate().unwrap();
    let reports = execute(&site, &registry, &config);
    let report = role_report(&reports, "user");
    let authorization = report.authorization.as_ref().unwrap();
    assert_eq!(authorization.rows.len(), 1);
    assert_eq!(
        authorization.rows[0].outcome,
        authorization::Outcome::Unassessed
    );
    assert_eq!(authorization.violations, 0);
    report.validate().unwrap();
}

/// Disabled runs serialize and behave exactly as before: no authorization section.
#[test]
fn disabled_run_wire_parity() {
    let site = Fixture::new(|request| {
        let role = request
            .headers
            .get("authorization")
            .map(|v| {
                if v.contains("admin_") {
                    "admin"
                } else {
                    "user"
                }
            })
            .unwrap_or("anonymous");
        let body = match request.path.as_str() {
            "/app/me" => format!("identity:{role}"),
            "/app/" => "<a href='/app/object'>object</a>".into(),
            "/app/object" => "shared".into(),
            _ => "not-found".into(),
        };
        (200, vec![("Content-Type".into(), "text/html".into())], body)
    });
    let registry = Registry::default();
    let sessions = vec![
        session(&site, &registry, "admin"),
        session(&site, &registry, "user"),
    ];
    let mut config = config_with(sessions);
    config.authorization_checks = false;
    config.max_authorization_checks = 2;
    config.authorization_expectations = vec![authorization::Expectation {
        path: "/app/object".into(),
        allowed_roles: vec![],
        denied_roles: vec!["user".into()],
        contains: Some("x".into()),
        objects: vec![],
    }];
    config.validate().unwrap();
    let reports = execute(&site, &registry, &config);
    for report in &reports {
        assert!(report.authorization.is_none());
        report.validate().unwrap();
    }
}

/// Budget/cancellation omissions are counted and never become violations.
#[test]
fn budget_omission_never_becomes_violation() {
    let site = Fixture::new(|request| {
        let role = request
            .headers
            .get("authorization")
            .map(|v| {
                if v.contains("admin_") {
                    "admin"
                } else {
                    "user"
                }
            })
            .unwrap_or("anonymous");
        let body = match request.path.as_str() {
            "/app/me" => format!("identity:{role}"),
            "/app/" => "<a href='/app/object'>object</a>".into(),
            "/app/object" => "shared".into(),
            _ => "not-found".into(),
        };
        (200, vec![("Content-Type".into(), "text/html".into())], body)
    });
    let registry = Registry::default();
    let sessions = vec![
        session(&site, &registry, "admin"),
        session(&site, &registry, "user"),
    ];
    let mut config = config_with(sessions);
    config.authorization_checks = true;
    // Budget only covers one pair; two are declared so one is omitted.
    config.max_authorization_checks = 1;
    config.authorization_expectations = vec![authorization::Expectation {
        path: "/app/object".into(),
        allowed_roles: vec![],
        denied_roles: vec!["user".into(), "admin".into()],
        contains: Some("x".into()),
        objects: vec![],
    }];
    config.validate().unwrap();
    let reports = execute(&site, &registry, &config);
    let total_violations: usize = reports
        .iter()
        .filter_map(|report| report.authorization.as_ref())
        .map(|authorization| authorization.violations)
        .sum();
    assert_eq!(total_violations, 0);
    for report in &reports {
        if let Some(authorization) = &report.authorization {
            report.validate().unwrap();
            assert!(authorization.rows.len() + authorization.omitted == authorization.candidates);
        }
    }
}

/// Forged-violation import is rejected by report validation.
#[test]
fn forged_violation_import_is_rejected() {
    let baseline = crate::operations::hash(b"anonymous");
    let observation = authorization::Observation {
        status: 200,
        body_hash: Some(crate::operations::hash(b"distinct")),
        length: 8,
        complete: true,
        login_form: false,
        success_marker_present: true,
    };
    let mut row = authorization::Row::assess(
        "/app/object",
        "user",
        authorization::Declaration::Denied,
        &observation,
        Some(&baseline),
        true,
    );
    // Publication only releases a finding that retained its own bounded
    // exchange, so the fixture carries the exchange the scanner would attach.
    row.http_exchange = Some(crate::model::HttpExchange {
        method: "GET".into(),
        path: "/app/object".into(),
        request_headers: vec![("user-agent".into(), "Cumo/0.1".into())],
        status: 200,
        response_headers: vec![("content-type".into(), "text/html".into())],
        response_sha256: crate::operations::hash(b"distinct"),
        response_length: 8,
        truncated: false,
        ..Default::default()
    });
    assert_eq!(row.outcome, authorization::Outcome::UnexpectedlyAllowed);
    let mut report = Report {
        exchanges: vec![],
        suggestions: vec![],
        full_site: false,
        version: 5,
        assessed_at: 0,
        origin: "http://127.0.0.1".into(),
        root: "/app".into(),
        status: "complete".into(),
        requests: 2,
        bytes: 0,
        blocked: 0,
        pages: vec![],
        surfaces: vec![],
        limitations: vec![],
        coverage: Default::default(),
        templates: Default::default(),
        checkpoint: None,
        api: Default::default(),
        browser: None,
        session: Some(SessionEvidence {
            reference: SessionReference {
                id: "ref".into(),
                role: "user".into(),
            },
            initial_generation: 1,
            final_generation: 1,
            asserted_at: Some(0),
            state: "observed".into(),
            reason: "test".into(),
        }),
        verification: None,
        markup: None,
        sql: None,
        sql_diff: None,
        traversal: None,
        template: None,
        nosql: None,
        ssrf: None,
        xss: None,
        authorization: None,
        bfla: None,
        stored_xss: None,
        command: None,
        ldap: None,
        xpath: None,
        xxe: None,
        crlf: None,
        redirect: None,
        sensitive: None,
        dom_hints: vec![],
        dom_analysis_truncated: false,
        input_probes: vec![],
        sql_union: vec![],
        nosql_mongo: vec![],
        oob: vec![],
    };
    // A forged row whose observations do not support the violation is rejected.
    let mut forged = row.clone();
    forged.outcome = authorization::Outcome::UnexpectedlyAllowed;
    forged.confidence = authorization::Confidence::Confirmed;
    forged.observation.success_marker_present = false;
    report.authorization = Some(authorization::Authorization {
        candidates: 1,
        evaluated: 1,
        omitted: 0,
        violations: 1,
        rows: vec![forged],
    });
    assert!(report.validate().is_err());
    // A correct row is accepted.
    report.authorization = Some(authorization::Authorization {
        candidates: 1,
        evaluated: 1,
        omitted: 0,
        violations: 1,
        rows: vec![row],
    });
    report.validate().unwrap();
}

/// Finding identity is stable and triage metadata is conservative.
#[test]
fn finding_identity_and_triage_are_stable() {
    let baseline = crate::operations::hash(b"anonymous");
    let observation = authorization::Observation {
        status: 200,
        body_hash: Some(crate::operations::hash(b"distinct")),
        length: 8,
        complete: true,
        login_form: false,
        success_marker_present: true,
    };
    let mut row = authorization::Row::assess(
        "/app/object",
        "user",
        authorization::Declaration::Denied,
        &observation,
        Some(&baseline),
        true,
    );
    // Publication only releases a finding that retained its own bounded
    // exchange, so the fixture carries the exchange the scanner would attach.
    row.http_exchange = Some(crate::model::HttpExchange {
        method: "GET".into(),
        path: "/app/object".into(),
        request_headers: vec![("user-agent".into(), "Cumo/0.1".into())],
        status: 200,
        response_headers: vec![("content-type".into(), "text/html".into())],
        response_sha256: crate::operations::hash(b"distinct"),
        response_length: 8,
        truncated: false,
        ..Default::default()
    });
    let report = Report {
        exchanges: vec![],
        suggestions: vec![],
        full_site: false,
        version: 5,
        assessed_at: 0,
        origin: "http://127.0.0.1".into(),
        root: "/app".into(),
        status: "complete".into(),
        requests: 2,
        bytes: 0,
        blocked: 0,
        pages: vec![],
        surfaces: vec![],
        limitations: vec![],
        coverage: Default::default(),
        templates: Default::default(),
        checkpoint: None,
        api: Default::default(),
        browser: None,
        session: Some(SessionEvidence {
            reference: SessionReference {
                id: "ref".into(),
                role: "user".into(),
            },
            initial_generation: 1,
            final_generation: 1,
            asserted_at: Some(0),
            state: "observed".into(),
            reason: "test".into(),
        }),
        verification: None,
        markup: None,
        sql: None,
        sql_diff: None,
        traversal: None,
        template: None,
        nosql: None,
        ssrf: None,
        xss: None,
        authorization: Some(authorization::Authorization {
            candidates: 1,
            evaluated: 1,
            omitted: 0,
            violations: 1,
            rows: vec![row.clone()],
        }),
        stored_xss: None,
        command: None,
        ldap: None,
        xpath: None,
        xxe: None,
        crlf: None,
        redirect: None,
        sensitive: None,
        bfla: None,
        dom_hints: vec![],
        dom_analysis_truncated: false,
        input_probes: vec![],
        sql_union: vec![],
        nosql_mongo: vec![],
        oob: vec![],
    };
    report.validate().unwrap();
    let mut service: crate::model::Service = serde_json::from_value(json!({
        "port": 80, "protocol": "tcp", "name": "http", "evidence": "", "basis": ""
    }))
    .unwrap();
    service.fingerprint.web_scans = vec![report];
    let first = findings("127.0.0.1", &service);
    let second = findings("127.0.0.1", &service);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].id, second[0].id);
    assert_eq!(first[0].rule_id, second[0].rule_id);
    assert_eq!(first[0].severity, "medium");
    assert_eq!(first[0].status, "open");
    assert_eq!(first[0].finding_type, "web_authorization_expectation");
    assert!(first[0].references[0].contains("cwe.mitre.org"));
}

fn invoice_fixture() -> authorization::ObjectFixture {
    authorization::ObjectFixture {
        object_id: "invoice-42".into(),
        owner_role: "admin".into(),
        markers: std::collections::BTreeMap::from([
            ("admin".to_string(), "invoice-42-owner".to_string()),
            ("user".to_string(), "invoice-42-user".to_string()),
        ]),
    }
}

fn bola_expectation() -> authorization::Expectation {
    authorization::Expectation {
        path: "/app/object".into(),
        allowed_roles: vec![],
        denied_roles: vec!["user".into()],
        contains: None,
        objects: vec![invoice_fixture()],
    }
}

fn role_of(request: &crate::web_sessions::tests::Request) -> &'static str {
    request
        .headers
        .get("authorization")
        .map(|value| {
            if value.contains("admin_") {
                "admin"
            } else {
                "user"
            }
        })
        .unwrap_or("anonymous")
}

/// Owner marker proven plus a non-owner role-specific marker is one violation finding.
#[test]
fn bola_owner_proven_and_non_owner_marker_produces_finding() {
    let site = Fixture::new(|request| {
        let role = role_of(request);
        let body = match request.path.as_str() {
            "/app/me" => format!("identity:{role}"),
            "/app/" => "<a href='/app/object'>object</a>".into(),
            "/app/object" => match role {
                "admin" => "invoice-42-owner".into(),
                "user" => "invoice-42-user".into(),
                _ => "anonymous-public-page".into(),
            },
            _ => "not-found".into(),
        };
        (200, vec![("Content-Type".into(), "text/html".into())], body)
    });
    let registry = Registry::default();
    let sessions = vec![
        session(&site, &registry, "admin"),
        session(&site, &registry, "user"),
    ];
    let mut config = config_with(sessions);
    config.authorization_checks = true;
    config.max_authorization_checks = 4;
    config.authorization_expectations = vec![bola_expectation()];
    config.validate().unwrap();
    let reports = execute(&site, &registry, &config);
    let report = role_report(&reports, "user");
    let authorization = report.authorization.as_ref().unwrap();
    assert_eq!(authorization.rows.len(), 1);
    assert_eq!(
        authorization.rows[0].outcome,
        authorization::Outcome::UnexpectedlyAllowed
    );
    assert_eq!(
        authorization.rows[0].confidence,
        authorization::Confidence::Confirmed
    );
    assert_eq!(
        authorization.rows[0].object_id.as_deref(),
        Some("invoice-42")
    );
    assert!(authorization.rows[0].owner_proven);
    assert_eq!(authorization.violations, 1);
    report.validate().unwrap();
    for report in &reports {
        report.validate().unwrap();
    }

    let mut service: crate::model::Service = serde_json::from_value(json!({
        "port": 80, "protocol": "tcp", "name": "http", "evidence": "", "basis": ""
    }))
    .unwrap();
    service.fingerprint.web_scans = reports.clone();
    let first = findings("127.0.0.1", &service);
    let second = findings("127.0.0.1", &service);
    let authz: Vec<_> = first
        .iter()
        .filter(|finding| finding.finding_type == "web_authorization_expectation")
        .collect();
    assert_eq!(authz.len(), 1);
    assert_eq!(authz[0].severity, "medium");
    assert!(authz[0].evidence.contains("[object: invoice-42]"));
    assert!(authz[0].evidence.contains("expectation violation"));
    assert!(authz[0].evidence.contains("does not prove data access"));
    assert!(!authz[0].evidence.contains("invoice-42-user"));
    assert!(!authz[0].evidence.contains("invoice-42-owner"));
    assert!(!authz[0].evidence.contains("anonymous-public-page"));
    let exchange = authz[0]
        .http_exchange
        .as_ref()
        .expect("authorization finding carries a bounded exchange");
    assert_eq!(exchange.method, "GET");
    assert_eq!(exchange.path, "/app/object");
    assert_eq!(exchange.status, 200);
    assert_eq!(exchange.response_sha256.len(), 64);
    assert!(
        exchange
            .response_sha256
            .bytes()
            .all(|b| b.is_ascii_hexdigit()),
        "exchange digest must be hex"
    );
    assert!(
        exchange.response_body_prefix.is_none(),
        "authorization exchanges never retain response bodies"
    );
    assert!(
        exchange
            .request_headers
            .iter()
            .all(|(_, value)| { !value.contains("Bearer") && !value.contains("_TOKEN") }),
        "session credential leaked into the exchange"
    );
    assert!(authz[0].references.iter().any(|item| item.contains("285")));
    assert!(authz[0].references.iter().any(|item| item.contains("639")));
    assert_eq!(authz[0].id, second[0].id);
    assert_eq!(authz[0].rule_id, second[0].rule_id);
}

/// A denied role reaching an endpoint with its own marker while an allowed role proved it
/// confirms a BFLA expectation and carries the probe exchange.
#[test]
fn bfla_denied_role_marker_produces_finding_with_exchange() {
    let site = Fixture::new(|request| {
        let role = role_of(request);
        let body = match request.path.as_str() {
            "/app/me" => format!("identity:{role}"),
            "/app/" => "<a href='/app/admin'>admin</a>".into(),
            "/app/admin" => match role {
                "admin" => "admin-endpoint-ok".into(),
                "user" => "user-endpoint-marker".into(),
                _ => "anonymous-public-page".into(),
            },
            _ => "not-found".into(),
        };
        (200, vec![("Content-Type".into(), "text/html".into())], body)
    });
    let registry = Registry::default();
    let sessions = vec![
        session(&site, &registry, "admin"),
        session(&site, &registry, "user"),
    ];
    let mut config = config_with(sessions);
    config.bfla_expectations = vec![authorization_depth::BflaExpectation {
        path: "/app/admin".into(),
        allowed_roles: vec!["admin".into()],
        denied_role: "user".into(),
        method: authorization_depth::BflaMethod::Get,
        markers: std::collections::BTreeMap::from([
            ("admin".to_string(), "admin-endpoint-ok".to_string()),
            ("user".to_string(), "user-endpoint-marker".to_string()),
        ]),
    }];
    config.validate().unwrap();
    // Discovery runs with BFLA disabled: the per-phase context has no sessions, which BFLA
    // configuration validation would reject even though discovery itself needs none.
    let mut reports = execute(&site, &registry, &config);
    let mut apply_config = config.clone();
    apply_config.bfla_checks = true;
    apply_config.validate().unwrap();
    let binding = site.binding();
    let context = authorization::Context {
        config: &apply_config,
        endpoint: binding.endpoint(),
        seed: "/app/",
        restricted: true,
        registry: &registry,
        observer: &|_| true,
    };
    authorization::apply_bfla(&mut reports, &context, &mut || true);
    let report = role_report(&reports, "user");
    let bfla = report.bfla.as_ref().expect("user BFLA ledger");
    assert_eq!(bfla.rows.len(), 1);
    assert_eq!(bfla.violations, 1);
    assert_eq!(
        bfla.rows[0].confidence,
        authorization_depth::Confidence::Confirmed
    );
    let exchange = bfla.rows[0]
        .http_exchange
        .as_ref()
        .expect("BFLA row carries a bounded exchange");
    assert_eq!(exchange.method, "GET");
    assert_eq!(exchange.path, "/app/admin");
    assert_eq!(exchange.status, 200);
    assert_eq!(exchange.response_sha256.len(), 64);
    assert!(
        exchange
            .response_sha256
            .bytes()
            .all(|b| b.is_ascii_hexdigit()),
        "exchange digest must be hex"
    );
    assert!(
        exchange.response_body_prefix.is_none(),
        "BFLA exchanges never retain response bodies"
    );
    assert!(
        exchange
            .request_headers
            .iter()
            .all(|(_, value)| !value.contains("Bearer") && !value.contains("_TOKEN")),
        "session credential leaked into the exchange"
    );

    let mut service: crate::model::Service = serde_json::from_value(json!({
        "port": 80, "protocol": "tcp", "name": "http", "evidence": "", "basis": ""
    }))
    .unwrap();
    service.fingerprint.web_scans = reports;
    let first = findings("127.0.0.1", &service);
    let bfla_finding = first
        .iter()
        .find(|finding| finding.finding_type == "web_bfla_expectation")
        .expect("BFLA finding");
    let finding_exchange = bfla_finding
        .http_exchange
        .as_ref()
        .expect("BFLA finding exchange");
    assert_eq!(finding_exchange.path, "/app/admin");
}

/// If the owner never proves the object exists, the non-owner result is unassessed.
#[test]
fn bola_owner_without_marker_stays_unassessed() {
    let site = Fixture::new(|request| {
        let role = role_of(request);
        let body = match request.path.as_str() {
            "/app/me" => format!("identity:{role}"),
            "/app/" => "<a href='/app/object'>object</a>".into(),
            "/app/object" => match role {
                "admin" => "admin-page-without-the-marker".into(),
                "user" => "invoice-42-user".into(),
                _ => "anonymous-public-page".into(),
            },
            _ => "not-found".into(),
        };
        (200, vec![("Content-Type".into(), "text/html".into())], body)
    });
    let registry = Registry::default();
    let sessions = vec![
        session(&site, &registry, "admin"),
        session(&site, &registry, "user"),
    ];
    let mut config = config_with(sessions);
    config.authorization_checks = true;
    config.max_authorization_checks = 4;
    config.authorization_expectations = vec![bola_expectation()];
    config.validate().unwrap();
    let reports = execute(&site, &registry, &config);
    let report = role_report(&reports, "user");
    let authorization = report.authorization.as_ref().unwrap();
    assert_eq!(authorization.rows.len(), 1);
    assert_eq!(
        authorization.rows[0].outcome,
        authorization::Outcome::Unassessed
    );
    assert!(!authorization.rows[0].owner_proven);
    assert_eq!(authorization.violations, 0);
    report.validate().unwrap();
}

/// A non-owner role that receives a login page is denied_observed, never a violation.
#[test]
fn bola_non_owner_login_page_is_denied_observed() {
    let site = Fixture::new(|request| {
        let role = role_of(request);
        let body = match request.path.as_str() {
            "/app/me" => format!("identity:{role}"),
            "/app/" => "<a href='/app/object'>object</a>".into(),
            "/app/object" => match role {
                "admin" => "invoice-42-owner".into(),
                "user" => "<form><input type='password' name='pass'></form>".into(),
                _ => "anonymous-public-page".into(),
            },
            _ => "not-found".into(),
        };
        (200, vec![("Content-Type".into(), "text/html".into())], body)
    });
    let registry = Registry::default();
    let sessions = vec![
        session(&site, &registry, "admin"),
        session(&site, &registry, "user"),
    ];
    let mut config = config_with(sessions);
    config.authorization_checks = true;
    config.max_authorization_checks = 4;
    config.authorization_expectations = vec![bola_expectation()];
    config.validate().unwrap();
    let reports = execute(&site, &registry, &config);
    let report = role_report(&reports, "user");
    let authorization = report.authorization.as_ref().unwrap();
    assert_eq!(authorization.rows.len(), 1);
    assert_eq!(
        authorization.rows[0].outcome,
        authorization::Outcome::DeniedObserved
    );
    assert_eq!(authorization.violations, 0);
    report.validate().unwrap();
}

/// A non-owner complete 200 without the object marker is unassessed, not a violation.
#[test]
fn bola_non_owner_without_marker_is_unassessed() {
    let site = Fixture::new(|request| {
        let role = role_of(request);
        let body = match request.path.as_str() {
            "/app/me" => format!("identity:{role}"),
            "/app/" => "<a href='/app/object'>object</a>".into(),
            "/app/object" => match role {
                "admin" => "invoice-42-owner".into(),
                "user" => "different-but-no-object-marker".into(),
                _ => "anonymous-public-page".into(),
            },
            _ => "not-found".into(),
        };
        (200, vec![("Content-Type".into(), "text/html".into())], body)
    });
    let registry = Registry::default();
    let sessions = vec![
        session(&site, &registry, "admin"),
        session(&site, &registry, "user"),
    ];
    let mut config = config_with(sessions);
    config.authorization_checks = true;
    config.max_authorization_checks = 4;
    config.authorization_expectations = vec![bola_expectation()];
    config.validate().unwrap();
    let reports = execute(&site, &registry, &config);
    let report = role_report(&reports, "user");
    let authorization = report.authorization.as_ref().unwrap();
    assert_eq!(
        authorization.rows[0].outcome,
        authorization::Outcome::Unassessed
    );
    assert_eq!(authorization.violations, 0);
    report.validate().unwrap();
}

/// An identical anonymous page carrying the marker is similarity only: inconclusive.
#[test]
fn bola_identical_anonymous_page_is_inconclusive() {
    let site = Fixture::new(|request| {
        let role = role_of(request);
        let body = match request.path.as_str() {
            "/app/me" => format!("identity:{role}"),
            "/app/" => "<a href='/app/object'>object</a>".into(),
            // The anonymous baseline itself carries the user marker.
            "/app/object" => match role {
                "admin" => "invoice-42-owner".into(),
                _ => "invoice-42-user".into(),
            },
            _ => "not-found".into(),
        };
        (200, vec![("Content-Type".into(), "text/html".into())], body)
    });
    let registry = Registry::default();
    let sessions = vec![
        session(&site, &registry, "admin"),
        session(&site, &registry, "user"),
    ];
    let mut config = config_with(sessions);
    config.authorization_checks = true;
    config.max_authorization_checks = 4;
    config.authorization_expectations = vec![bola_expectation()];
    config.validate().unwrap();
    let reports = execute(&site, &registry, &config);
    let report = role_report(&reports, "user");
    let authorization = report.authorization.as_ref().unwrap();
    assert_eq!(
        authorization.rows[0].outcome,
        authorization::Outcome::Inconclusive
    );
    assert_ne!(
        authorization.rows[0].outcome,
        authorization::Outcome::UnexpectedlyAllowed
    );
    assert_eq!(authorization.violations, 0);
    report.validate().unwrap();
}

/// Budget exhaustion omits probes and never produces a violation.
#[test]
fn bola_budget_omission_never_becomes_violation() {
    let site = Fixture::new(|request| {
        let role = role_of(request);
        let body = match request.path.as_str() {
            "/app/me" => format!("identity:{role}"),
            "/app/" => "<a href='/app/object'>object</a>".into(),
            "/app/object" => match role {
                "admin" => "invoice-42-owner".into(),
                "user" => "invoice-42-user".into(),
                _ => "anonymous-public-page".into(),
            },
            _ => "not-found".into(),
        };
        (200, vec![("Content-Type".into(), "text/html".into())], body)
    });
    let registry = Registry::default();
    let sessions = vec![
        session(&site, &registry, "admin"),
        session(&site, &registry, "user"),
    ];
    let mut config = config_with(sessions);
    config.authorization_checks = true;
    // The owner probe consumes the only allowed check; the user probe is omitted.
    config.max_authorization_checks = 1;
    config.authorization_expectations = vec![bola_expectation()];
    config.validate().unwrap();
    let reports = execute(&site, &registry, &config);
    let report = role_report(&reports, "user");
    let authorization = report.authorization.as_ref().unwrap();
    assert_eq!(authorization.rows.len(), 0);
    assert_eq!(authorization.omitted, 1);
    assert_eq!(authorization.violations, 0);
    assert_eq!(
        authorization.rows.len() + authorization.omitted,
        authorization.candidates
    );
    report.validate().unwrap();
}

/// Cancellation omits object probes and never produces a violation.
#[test]
fn bola_cancellation_omits_probes() {
    let site = Fixture::new(|request| {
        let role = role_of(request);
        let body = match request.path.as_str() {
            "/app/me" => format!("identity:{role}"),
            "/app/" => "<a href='/app/object'>object</a>".into(),
            "/app/object" => match role {
                "admin" => "invoice-42-owner".into(),
                "user" => "invoice-42-user".into(),
                _ => "anonymous-public-page".into(),
            },
            _ => "not-found".into(),
        };
        (200, vec![("Content-Type".into(), "text/html".into())], body)
    });
    let registry = Registry::default();
    let sessions = vec![
        session(&site, &registry, "admin"),
        session(&site, &registry, "user"),
    ];
    let mut config = config_with(sessions);
    config.authorization_checks = false;
    config.authorization_expectations = vec![bola_expectation()];
    config.validate().unwrap();
    let mut reports = execute(&site, &registry, &config);
    let mut apply_config = config.clone();
    apply_config.authorization_checks = true;
    apply_config.validate().unwrap();
    let binding = site.binding();
    let context = authorization::Context {
        config: &apply_config,
        endpoint: binding.endpoint(),
        seed: "/app/",
        restricted: true,
        registry: &registry,
        observer: &|_| true,
    };
    authorization::apply(&mut reports, &context, &mut || false);
    for report in &reports {
        if let Some(authorization) = &report.authorization {
            assert_eq!(authorization.violations, 0);
            assert_eq!(authorization.rows.len(), 0);
            assert_eq!(
                authorization.rows.len() + authorization.omitted,
                authorization.candidates
            );
            report.validate().unwrap();
        }
    }
}

/// A disabled run stays wire-identical even when object fixtures are configured.
#[test]
fn bola_disabled_run_wire_parity() {
    let site = Fixture::new(|request| {
        let role = role_of(request);
        let body = match request.path.as_str() {
            "/app/me" => format!("identity:{role}"),
            "/app/" => "<a href='/app/object'>object</a>".into(),
            "/app/object" => "shared".into(),
            _ => "not-found".into(),
        };
        (200, vec![("Content-Type".into(), "text/html".into())], body)
    });
    let registry = Registry::default();
    let sessions = vec![
        session(&site, &registry, "admin"),
        session(&site, &registry, "user"),
    ];
    let mut config = config_with(sessions);
    config.authorization_checks = false;
    config.max_authorization_checks = 2;
    config.authorization_expectations = vec![bola_expectation()];
    config.validate().unwrap();
    let reports = execute(&site, &registry, &config);
    for report in &reports {
        assert!(report.authorization.is_none());
        report.validate().unwrap();
    }
}

/// Imported object rows are validated: missing owner proof or an invented label is rejected.
#[test]
fn bola_forged_violation_import_is_rejected() {
    let anonymous = crate::operations::hash(b"anonymous-page");
    let observation = authorization::Observation {
        status: 200,
        body_hash: Some(crate::operations::hash(b"invoice-42-user")),
        length: 14,
        complete: true,
        login_form: false,
        success_marker_present: true,
    };
    let row = authorization::Row::assess_object(
        "/app/object",
        "user",
        authorization::Declaration::Denied,
        &observation,
        Some(&anonymous),
        None,
        true,
        "invoice-42",
        true,
    );
    assert_eq!(row.outcome, authorization::Outcome::UnexpectedlyAllowed);
    let report = Report {
        exchanges: vec![],
        suggestions: vec![],
        full_site: false,
        version: 5,
        assessed_at: 0,
        origin: "http://127.0.0.1".into(),
        root: "/app".into(),
        status: "complete".into(),
        requests: 2,
        bytes: 0,
        blocked: 0,
        pages: vec![],
        surfaces: vec![],
        limitations: vec![],
        coverage: Default::default(),
        templates: Default::default(),
        checkpoint: None,
        api: Default::default(),
        browser: None,
        session: Some(SessionEvidence {
            reference: SessionReference {
                id: "ref".into(),
                role: "user".into(),
            },
            initial_generation: 1,
            final_generation: 1,
            asserted_at: Some(0),
            state: "observed".into(),
            reason: "test".into(),
        }),
        verification: None,
        markup: None,
        sql: None,
        sql_diff: None,
        traversal: None,
        template: None,
        nosql: None,
        ssrf: None,
        xss: None,
        authorization: Some(authorization::Authorization {
            candidates: 1,
            evaluated: 1,
            omitted: 0,
            violations: 1,
            rows: vec![row.clone()],
        }),
        stored_xss: None,
        command: None,
        ldap: None,
        xpath: None,
        xxe: None,
        crlf: None,
        redirect: None,
        sensitive: None,
        bfla: None,
        dom_hints: vec![],
        dom_analysis_truncated: false,
        input_probes: vec![],
        sql_union: vec![],
        nosql_mongo: vec![],
        oob: vec![],
    };
    report.validate().unwrap();

    let mut forged_proof = report.clone();
    forged_proof.authorization.as_mut().unwrap().rows[0].owner_proven = false;
    assert!(forged_proof.validate().is_err());

    let mut invented_label = report;
    invented_label.authorization.as_mut().unwrap().rows[0].object_id = Some("guessed".into());
    assert!(invented_label.validate().is_err());
}
