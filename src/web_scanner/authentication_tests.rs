// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::web_sessions::{Binding, Budget, Registry, model::Create, tests::Fixture};
use serde_json::json;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

pub(super) fn session(site: &Fixture, registry: &Registry, role: &str) -> SessionReference {
    let input:Create=serde_json::from_value(json!({"task_id":"fixture","host":"127.0.0.1","port":site.address.port(),"scheme":"http","root":"/app","role":{"name":role,"authorization":format!("Bearer {role}_PRIVATE_SAMPLE")},"assertion":{"path":"/app/me","status":200,"contains":format!("identity:{role}")}})).unwrap();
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
pub(super) fn execute(
    site: &Fixture,
    registry: &Registry,
    config: &Config,
    observer: &dyn Fn(&Binding) -> bool,
) -> Vec<Report> {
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
        observer,
        &mut || true,
    )
}
pub(super) fn config() -> Config {
    Config {
        enabled: true,
        max_pages: 15,
        max_requests: 30,
        max_depth: 1,
        max_bytes: 1048576,
        max_seconds: 10,
        max_query_variants: 2,
        api_get_discovery: true,
        ..Default::default()
    }
}
pub(super) fn check(reports: &[Report], config: &Config) {
    for report in reports {
        report.validate().unwrap();
    }
    assert!(reports.iter().map(|r| r.requests).sum::<usize>() <= config.max_requests);
    assert!(
        reports
            .iter()
            .map(|r| r.bytes + r.coverage.unknown_body_reserve)
            .sum::<usize>()
            <= config.max_bytes
    );
    assert!(reports.iter().map(|r| r.pages.len()).sum::<usize>() <= config.max_pages);
}
#[test]
fn reference_configuration_is_scoped_before_resolution_and_reserves_each_browser_context() {
    let mut config = config();
    config.sessions = vec![SessionReference {
        id: "public-reference".into(),
        role: "admin".into(),
    }];
    config.validate().unwrap();
    for targets in [
        vec!["example.test".into()],
        vec!["http://example.test/app/".into()],
        vec![
            "https://example.test/app/".into(),
            "https://other.test/app/".into(),
        ],
    ] {
        assert!(validate_resume_targets(&config, &targets, &[443]).is_err());
    }
    validate_resume_targets(&config, &["https://example.test/app/".into()], &[443]).unwrap();
    assert!(
        validate_resume_targets(&config, &["https://example.test/app/".into()], &[8443]).is_err()
    );
    config.browser.enabled = true;
    config.validate().unwrap();
    config.browser.max_states = 1;
    assert!(config.validate().is_err());
    config.browser.max_states = 4;
    config.browser.enabled = false;
    config.discover_robots = true;
    config.soft404_checks = true;
    config.max_pages = 7;
    assert!(config.validate().is_err());
    config.max_pages = 8;
    config.max_requests = 10;
    assert!(config.validate().is_err());
    config.max_requests = 11;
    config.validate().unwrap();
    let options = crate::advanced::Options {
        web_scanner: config,
        udp: true,
        ..Default::default()
    };
    assert!(crate::advanced::validate(&options).is_err());
}
#[test]
fn roles_keep_pages_api_observations_findings_and_shared_counters_separate() {
    let site = Fixture::new(|request| {
        let role = request
            .headers
            .get("authorization")
            .map(|v| {
                if v.contains("admin_") {
                    "admin"
                } else {
                    "viewer"
                }
            })
            .unwrap_or("anonymous");
        let body=match request.path.as_str(){
            "/app/me"=>format!("identity:{role}"),
            "/app/"=>"<a href='/app/data'>data</a><a href='/app/child'>child</a><a href='/app/spec'>spec</a><a href='/app/query?view=blue'>query</a>".into(),
            "/app/data"=>json!({"id":"58319426","role":role}).to_string(),
            "/app/spec"=>json!({"openapi":"3.1.0","paths":{"/app/data":{"get":{}}}}).to_string(),
            _=>format!("PRIVATE_RESPONSE_{role}"),
        };
        let media = if request.path == "/app/" {
            "text/html"
        } else {
            "application/json"
        };
        (
            200,
            vec![
                ("Cache-Control".into(), "public".into()),
                ("Content-Type".into(), media.into()),
                (
                    "Set-Cookie".into(),
                    format!("session={role}_COOKIE_SAMPLE; Path=/app; SameSite=None"),
                ),
            ],
            body,
        )
    });
    let registry = Registry::default();
    let mut config = config();
    config.sessions = vec![
        session(&site, &registry, "admin"),
        session(&site, &registry, "viewer"),
    ];
    config.field_policies = serde_json::from_value(
        json!([{"path":"/app/data","pointer":"/id","digits":8,"allowed_roles":["admin"]}]),
    )
    .unwrap();
    let reports = execute(&site, &registry, &config, &|_| true);
    check(&reports, &config);
    assert_eq!(reports.len(), 3);
    assert!(reports[0].session.is_none());
    let mut identities = std::collections::BTreeSet::new();
    let mut hashes = std::collections::BTreeSet::new();
    for report in &reports {
        let page = report.pages.iter().find(|p| p.path == "/app/data").unwrap();
        identities.insert(page.identity_hash.clone());
        hashes.insert(page.body_hash.clone());
        if let Some(session) = &report.session {
            assert!(
                page.checks
                    .iter()
                    .all(|check| !check.evidence.contains("unauthenticated response")
                        && !check.recommendation.contains("no credential"))
            );
            assert_eq!(session.state, "observed");
            assert!(report.pages.iter().all(|p| p.session_generation > 0));
            assert!(report.checkpoint.is_none());
            assert_eq!(report.coverage.maintenance_requests, report.pages.len());
            assert!(
                report
                    .api
                    .operations
                    .iter()
                    .flat_map(|r| &r.bindings)
                    .any(|b| b.status_code == Some(200)
                        && b.session_generation == page.session_generation)
            );
        }
    }
    assert_eq!(identities.len(), 3);
    assert_eq!(hashes.len(), 3);
    let mut wrong = reports[2].clone();
    wrong.pages[0] = reports[1].pages[0].clone();
    assert!(wrong.validate().is_err());
    let mut wrong = reports[1].clone();
    wrong.session.as_mut().unwrap().final_generation = u64::MAX;
    assert!(wrong.validate().is_err());
    let mut wrong = reports[1].clone();
    wrong.coverage.maintenance_requests = usize::MAX;
    assert!(wrong.validate().is_err());
    let example: serde_json::Value =
        serde_json::from_str(include_str!("../../examples/sample-tasks.json")).unwrap();
    let mut service: crate::model::Service =
        serde_json::from_value(example["tasks"][0]["assets"][0]["services"][0].clone()).unwrap();
    service.port = site.address.port();
    service.fingerprint = Default::default();
    service.fingerprint.web_scans = reports.clone();
    crate::identification::validate_fingerprint(&service.fingerprint).unwrap();
    let found = findings("127.0.0.1", &service);
    assert!(!found.is_empty());
    assert_eq!(
        found
            .iter()
            .map(|f| &f.id)
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        found.len()
    );
    let restricted: Vec<_> = found
        .iter()
        .filter(|f| f.rule_id.starts_with("web-native-web-role-field-"))
        .collect();
    assert_eq!(restricted.len(), 1);
    assert!(restricted[0].evidence.contains("Role viewer"));
    assert_eq!(
        found
            .iter()
            .filter(|f| f
                .rule_id
                .starts_with("web-native-web-personal-shared-cache-"))
            .count(),
        2
    );
    assert!(!serde_json::to_string(&found).unwrap().contains("58319426"));
    assert!(found.iter().any(|f| f.evidence.contains("Role admin")));
    assert!(found.iter().any(|f| f.evidence.contains("Role viewer")));
    let json = serde_json::to_string(&reports).unwrap();
    for marker in [
        "PRIVATE_SAMPLE",
        "COOKIE_SAMPLE",
        "PRIVATE_RESPONSE",
        "?view=blue",
    ] {
        assert!(!json.contains(marker));
    }
    let records = site.finish();
    assert_eq!(
        records.len() - 2,
        reports.iter().map(|r| r.requests).sum::<usize>()
    );
    assert!(records.iter().any(|r| r.path == "/app/query?view=blue"));
}
#[test]
fn minimum_joint_budget_preserves_each_selected_role_and_missing_references_do_not_fallback() {
    let site = Fixture::new(|request| {
        let body = if request.path == "/app/me" {
            "identity:admin"
        } else {
            "<a href='/app/child'>child</a>"
        };
        (
            200,
            vec![(
                "Content-Type".into(),
                if request.path == "/app/me" {
                    "application/json"
                } else {
                    "text/html"
                }
                .into(),
            )],
            body.into(),
        )
    });
    let registry = Registry::default();
    let reference = session(&site, &registry, "admin");
    let mut config = config();
    config.max_pages = 2;
    config.max_requests = 3;
    config.sessions = vec![reference.clone()];
    let reports = execute(&site, &registry, &config, &|_| true);
    check(&reports, &config);
    assert_eq!(reports.iter().map(|r| r.requests).sum::<usize>(), 3);
    assert_eq!(reports[1].pages.len(), 1);
    assert_eq!(reports[1].session.as_ref().unwrap().state, "observed");
    assert!(reports[1].coverage.pending > 0);
    registry.revoke(&reference.id).unwrap();
    let mut missing = execute(&site, &registry, &config, &|_| true);
    check(&missing, &config);
    assert_eq!(missing[1].requests, 0);
    assert!(missing[1].pages.is_empty());
    assert_eq!(missing[1].session.as_ref().unwrap().state, "unavailable");
    let mut previous = reports.clone();
    previous[1].assessed_at = 1234;
    missing[1].session.as_mut().unwrap().reason = "é".repeat(150);
    missing[1].validate().unwrap();
    retain_previous(&mut missing, &previous);
    assert_eq!(missing[1].assessed_at, 1234);
    assert_eq!(missing[1].pages.len(), previous[1].pages.len());
    assert_eq!(missing[1].status, "unassessed");
    assert_eq!(missing[1].session.as_ref().unwrap().state, "unassessed");
    missing[1].validate().unwrap();
    assert_eq!(site.finish().len(), 5); // create + three shared attempts + separate anonymous baseline
}
#[test]
fn encoded_baseline_bytes_and_unreadable_role_reserves_share_the_allowance() {
    let site = Fixture::new(|request| {
        if request.path == "/app/me" {
            (200, vec![], "identity:admin".into())
        } else {
            (
                200,
                vec![("Content-Encoding".into(), "gzip".into())],
                "x".repeat(30000),
            )
        }
    });
    let registry = Registry::default();
    let mut config = config();
    config.max_pages = 2;
    config.max_requests = 3;
    config.max_bytes = 98304;
    config.sessions = vec![session(&site, &registry, "admin")];
    let reports = execute(&site, &registry, &config, &|_| true);
    check(&reports, &config);
    assert_eq!(reports[0].pages.len(), 1);
    assert_eq!(reports[0].pages[0].bytes, 30000);
    assert!(!reports[0].pages[0].body_complete);
    assert!(reports[0].pages[0].body_hash.is_none());
    assert_eq!(reports[0].coverage.unknown_body_reserve, 0);
    assert_eq!(reports[0].bytes, 30000);
    // Credential transport conservatively rejects encoded responses. Their allowance
    // remains charged as unknown bytes rather than claiming authenticated coverage.
    assert!(reports[1].pages.is_empty());
    assert_eq!(reports[1].coverage.unknown_body_reserve, 32768);
    assert_eq!(reports[1].bytes, reports[1].coverage.maintenance_bytes);
    assert_eq!(reports[1].requests, 2);
    assert_eq!(reports[1].session.as_ref().unwrap().state, "unavailable");
    assert_eq!(site.finish().len(), 4);
}
#[test]
fn role_metadata_is_anonymous_and_robots_policy_applies_before_private_collection() {
    let site = Fixture::new(|request| {
        let body = if request.path == "/robots.txt" {
            "User-agent: Cumo\nDisallow: /app/private\n"
        } else if request.path == "/app/me" {
            "identity:admin"
        } else if request.path == "/app/" {
            "<a href='/app/private'>private</a><a href='/app/open'>open</a>"
        } else {
            "not found"
        };
        let status = if request.path.contains(".cumo-absent-") {
            404
        } else {
            200
        };
        let media = if request.path == "/app/" {
            "text/html"
        } else if request.path == "/robots.txt" {
            "text/plain"
        } else {
            "application/json"
        };
        (
            status,
            vec![("Content-Type".into(), media.into())],
            body.into(),
        )
    });
    let registry = Registry::default();
    let mut config = config();
    config.sessions = vec![session(&site, &registry, "admin")];
    config.discover_robots = true;
    config.soft404_checks = true;
    config.max_pages = 12;
    config.max_requests = 24;
    let reports = execute(&site, &registry, &config, &|_| true);
    check(&reports, &config);
    assert_eq!(
        reports[1]
            .pages
            .iter()
            .find(|p| p.kind == Kind::Robots)
            .unwrap()
            .session_generation,
        0
    );
    assert!(reports[1].pages.iter().any(|p| p.path == "/app/open"));
    let records = site.finish();
    assert!(
        records
            .iter()
            .filter(|r| r.path == "/robots.txt")
            .all(|r| !r.headers.contains_key("authorization"))
    );
    assert!(!records.iter().any(|r| r.path == "/app/private"));
}
#[test]
fn refresh_between_pages_keeps_exact_generation_and_maintenance_evidence() {
    let stale = Arc::new(AtomicBool::new(false));
    let expired = stale.clone();
    let site = Fixture::new(move |request| {
        let cookie = request.headers.get("cookie").cloned().unwrap_or_default();
        match request.path.as_str() {
            "/app/me" => {
                if expired.load(Ordering::Acquire) && !cookie.contains("SECOND_SAMPLE") {
                    (401, vec![], "signed out".into())
                } else {
                    (200, vec![], "identity:admin".into())
                }
            }
            "/app/refresh" => {
                assert_eq!(request.method, "POST");
                (
                    200,
                    vec![(
                        "Set-Cookie".into(),
                        "sid=SECOND_SAMPLE; Path=/app; HttpOnly".into(),
                    )],
                    "refreshed".into(),
                )
            }
            "/app/" => {
                if cookie.contains("FIRST_SAMPLE") {
                    expired.store(true, Ordering::Release);
                }
                (
                    200,
                    vec![("Content-Type".into(), "text/html".into())],
                    "<a href='/app/child'>child</a>".into(),
                )
            }
            _ => (200, vec![], "private child".into()),
        }
    });
    let registry = Registry::default();
    let input:Create=serde_json::from_value(json!({"task_id":"fixture","host":"127.0.0.1","port":site.address.port(),"scheme":"http","root":"/app","role":{"name":"admin","cookie":"sid=FIRST_SAMPLE"},"assertion":{"path":"/app/me","status":200,"contains":"identity:admin"},"refresh":[{"path":"/app/refresh","method":"POST","encoding":"json","fields":{"refresh":{"source":"literal","value":"REFRESH_SAMPLE"}},"status":200}]})).unwrap();
    let meta = registry
        .create(
            site.binding(),
            input,
            &mut Budget::new(16, 524288, 10),
            &mut || true,
        )
        .unwrap();
    assert_eq!(meta.state, "ready");
    let mut config = config();
    config.max_pages = 6;
    config.max_requests = 14;
    config.sessions = vec![SessionReference {
        id: meta.id,
        role: "admin".into(),
    }];
    let reports = execute(&site, &registry, &config, &|_| true);
    check(&reports, &config);
    let role = &reports[1];
    assert_eq!(role.session.as_ref().unwrap().initial_generation, 1);
    assert_eq!(role.session.as_ref().unwrap().final_generation, 2);
    assert_eq!(
        role.pages
            .iter()
            .map(|p| p.session_generation)
            .collect::<std::collections::BTreeSet<_>>(),
        std::collections::BTreeSet::from([1, 2])
    );
    assert_eq!(role.coverage.maintenance_requests, 4);
    assert_eq!(role.requests, 6);
    let records = site.finish();
    assert_eq!(
        records.len() - 1,
        reports.iter().map(|r| r.requests).sum::<usize>()
    );
    let saved = serde_json::to_string(&reports).unwrap();
    for token in ["FIRST_SAMPLE", "SECOND_SAMPLE", "REFRESH_SAMPLE"] {
        assert!(!saved.contains(token));
    }
}

#[test]
fn discovery_asset_allowance_keeps_query_cookie_paths_and_legacy_route_bounds_distinct() {
    let site = Fixture::new(|request| {
        if request.path == "/app/me" {
            (
                200,
                vec![(
                    "Set-Cookie".into(),
                    "asset_cookie=ASSET_SAMPLE; Path=/app/asset.js; HttpOnly".into(),
                )],
                "identity:admin".into(),
            )
        } else {
            assert!(request.path == "/app/asset.js?v=green");
            assert!(request.headers["cookie"].contains("asset_cookie=ASSET_SAMPLE"));
            (
                200,
                vec![("Content-Type".into(), "application/javascript".into())],
                "X".repeat(100000),
            )
        }
    });
    let registry = Registry::default();
    let reference = session(&site, &registry, "admin");
    let binding = site.binding();
    let mut access = registry
        .crawl_access(&reference, binding.endpoint(), "/app", &|_| true)
        .unwrap();
    let mut budget = Budget::crawl(
        8,
        524288,
        std::time::Instant::now() + std::time::Duration::from_secs(5),
    );
    let response = access
        .fetch("/app/asset.js?v=green", 131072, &mut budget, &mut || true)
        .unwrap();
    assert_eq!(response.body.len(), 100000);
    assert_eq!(budget.requests, 2);
    assert_eq!(budget.maintenance_requests, 1);
    assert!(
        registry
            .fetch(
                crate::web_sessions::SessionRequest {
                    id: &reference.id,
                    role: &reference.role,
                    binding: &binding,
                    path: "/app/asset.js?v=green"
                },
                &mut Budget::new(8, 524288, 5),
                &mut || true
            )
            .is_err()
    );
    assert_eq!(site.finish().len(), 3);
}
#[test]
fn origin_backoff_carries_across_anonymous_collection_role_assertion_and_role_collection() {
    for mode in 0..3 {
        let armed = Arc::new(AtomicBool::new(false));
        let peer_armed = armed.clone();
        let site = Fixture::new(move |request| {
            let role = request
                .headers
                .get("authorization")
                .map(|value| {
                    if value.contains("admin_") {
                        "admin"
                    } else {
                        "viewer"
                    }
                })
                .unwrap_or("anonymous");
            let throttled = peer_armed.load(Ordering::Acquire)
                && match mode {
                    0 => role == "anonymous",
                    1 => role == "admin" && request.path == "/app/me",
                    _ => role == "admin" && request.path == "/app/",
                };
            (
                if throttled {
                    if mode == 2 { 503 } else { 429 }
                } else {
                    200
                },
                vec![],
                if request.path == "/app/me" {
                    format!("identity:{role}")
                } else {
                    "page".into()
                },
            )
        });
        let registry = Registry::default();
        let mut config = config();
        config.sessions = vec![
            session(&site, &registry, "admin"),
            session(&site, &registry, "viewer"),
        ];
        armed.store(true, Ordering::Release);
        let reports = execute(&site, &registry, &config, &|_| true);
        check(&reports, &config);
        assert_eq!(reports[2].requests, 0);
        assert!(reports[2].pages.is_empty());
        assert_eq!(reports[2].session.as_ref().unwrap().state, "limited");
        assert!(
            reports[2]
                .session
                .as_ref()
                .unwrap()
                .reason
                .contains("Origin throttled")
        );
        if mode == 0 {
            assert_eq!(reports[1].requests, 0);
        }
        let records = site.finish();
        assert_eq!(
            records
                .iter()
                .filter(|request| request
                    .headers
                    .get("authorization")
                    .is_some_and(|value| value.contains("viewer_")))
                .count(),
            1
        );
        assert_eq!(
            registry
                .list()
                .unwrap()
                .iter()
                .find(|session| session.role == "viewer")
                .unwrap()
                .state,
            "ready"
        );
    }
}
#[test]
fn a_failed_role_does_not_consume_or_replace_another_roles_identity() {
    let failed = Arc::new(AtomicBool::new(false));
    let expired = failed.clone();
    let site = Fixture::new(move |request| {
        let admin = request
            .headers
            .get("authorization")
            .is_some_and(|v| v.contains("admin_"));
        if request.path == "/app/me" {
            if admin && expired.load(Ordering::Acquire) {
                (401, vec![], "expired".into())
            } else {
                (
                    200,
                    vec![],
                    if admin {
                        "identity:admin"
                    } else {
                        "identity:viewer"
                    }
                    .into(),
                )
            }
        } else {
            (
                200,
                vec![("Content-Type".into(), "text/html".into())],
                "<a href='/app/child'>child</a>".into(),
            )
        }
    });
    let registry = Registry::default();
    let mut config = config();
    config.max_pages = 6;
    config.max_requests = 12;
    config.sessions = vec![
        session(&site, &registry, "admin"),
        session(&site, &registry, "viewer"),
    ];
    failed.store(true, Ordering::Release);
    let reports = execute(&site, &registry, &config, &|_| true);
    check(&reports, &config);
    assert_eq!(reports[1].session.as_ref().unwrap().state, "unavailable");
    assert!(reports[1].pages.is_empty());
    assert_eq!(reports[2].session.as_ref().unwrap().state, "observed");
    assert!(!reports[2].pages.is_empty());
    let records = site.finish();
    assert_eq!(
        records.len() - 2,
        reports.iter().map(|r| r.requests).sum::<usize>()
    );
    assert!(!records.iter().any(|r| {
        r.path != "/app/me"
            && r.headers
                .get("authorization")
                .is_some_and(|v| v.contains("admin_"))
    }));
}
#[test]
fn source_observation_and_exact_origin_subtree_are_checked_for_fresh_scan_access() {
    let site = Fixture::new(|request| {
        (
            200,
            vec![],
            if request.path == "/app/me" {
                "identity:admin"
            } else {
                "public"
            }
            .into(),
        )
    });
    let registry = Registry::default();
    let mut config = config();
    config.max_pages = 2;
    config.max_requests = 3;
    config.sessions = vec![session(&site, &registry, "admin")];
    let blocked = execute(&site, &registry, &config, &|_| false);
    check(&blocked, &config);
    assert_eq!(blocked[1].requests, 0);
    assert!(blocked[1].pages.is_empty());
    let mut denied = config.clone();
    denied.deny_paths = vec!["/app/me".into()];
    let policy_blocked = execute(&site, &registry, &denied, &|_| true);
    check(&policy_blocked, &denied);
    assert_eq!(policy_blocked[1].requests, 0);
    assert!(
        policy_blocked[1]
            .session
            .as_ref()
            .unwrap()
            .reason
            .contains("path rules")
    );
    assert_eq!(registry.list().unwrap()[0].state, "ready");
    let binding = site.binding();
    for (host, path) in [("other.invalid", "/app/"), ("127.0.0.1", "/outside/")] {
        let reports = run_contexts(
            RunRequest {
                endpoint: Endpoint {
                    host,
                    ..binding.endpoint()
                },
                seed: path,
                restricted: true,
                proxy: "",
                config: &config,
            },
            &registry,
            &|_| true,
            &mut || true,
        );
        check(&reports, &config);
        assert_eq!(reports[1].requests, 0);
        assert_eq!(reports[1].session.as_ref().unwrap().state, "unavailable");
    }
    let records = site.finish();
    assert_eq!(
        records
            .iter()
            .filter(|r| r.headers.contains_key("authorization"))
            .count(),
        1
    );
}
#[test]
fn fresh_task_references_survive_export_import_while_runtime_credentials_do_not() {
    let site = Fixture::new(|request| {
        (
            200,
            vec![],
            if request.path == "/app/me" {
                "identity:admin"
            } else {
                "private response"
            }
            .into(),
        )
    });
    let (store, directory) = crate::web_sessions::tests::workspace(site.address);
    let registry = store.lock().unwrap().web_sessions.clone();
    let mut config = config();
    config.sessions = vec![session(&site, &registry, "admin")];
    let body = json!({"name":"Authenticated native fixture","targets":format!("http://{}/app/",site.address),"ports":site.address.port().to_string(),"assessments":true,"nuclei":false,"advanced":{"web_scanner":config}});
    let created = crate::api::dispatch(
        &store,
        "POST",
        "/api/tasks",
        &serde_json::to_vec(&body).unwrap(),
    )
    .unwrap();
    let id = created["id"].as_str().unwrap();
    assert_ne!(id, "fixture");
    let fresh = store
        .lock()
        .unwrap()
        .workspace
        .tasks
        .iter()
        .find(|task| task.id == id)
        .unwrap()
        .clone();
    let reports = execute(&site, &registry, &fresh.advanced.web_scanner, &|binding| {
        crate::web_sessions::binding_live(&store, binding)
    });
    check(&reports, &config);
    assert_eq!(reports[1].session.as_ref().unwrap().state, "observed");
    {
        let mut db = store.lock().unwrap();
        let mut source = db
            .workspace
            .tasks
            .iter()
            .find(|task| task.id == "fixture")
            .unwrap()
            .assets[0]
            .clone();
        source.services[0].fingerprint.web_scans = reports.clone();
        let task = db
            .workspace
            .tasks
            .iter_mut()
            .find(|task| task.id == id)
            .unwrap();
        task.assets = vec![source];
        task.status = "completed".into();
        task.checked = 1;
        db.save().unwrap();
    }
    let exported = crate::api::dispatch(&store, "GET", "/api/export", b"").unwrap();
    let json = exported.to_string();
    assert!(json.contains(&config.sessions[0].id));
    assert!(!json.contains("admin_PRIVATE_SAMPLE"));
    assert!(!json.contains("private response"));
    let second_directory =
        std::env::temp_dir().join(crate::operations::id("cumo-session-context-import"));
    let second = Arc::new(std::sync::Mutex::new(
        crate::store::Store::open(&second_directory).unwrap(),
    ));
    crate::api::dispatch(
        &second,
        "POST",
        "/api/import",
        &serde_json::to_vec(&exported).unwrap(),
    )
    .unwrap();
    assert!(
        second
            .lock()
            .unwrap()
            .web_sessions
            .list()
            .unwrap()
            .is_empty()
    );
    let second_registry = second.lock().unwrap().web_sessions.clone();
    let restored = execute(&site, &second_registry, &config, &|_| true);
    check(&restored, &config);
    assert!(restored[1].pages.is_empty());
    assert_eq!(restored[1].requests, 0);
    drop(second);
    std::fs::remove_dir_all(second_directory).unwrap();
    drop(registry);
    drop(store);
    std::fs::remove_dir_all(directory).unwrap();
    site.finish();
}
#[test]
fn paused_work_never_receives_a_new_deadline_for_each_role() {
    let site = Fixture::new(|_| (200, vec![], "identity:admin".into()));
    let registry = Registry::default();
    let mut config = config();
    config.max_pages = 2;
    config.max_requests = 3;
    config.max_seconds = 1;
    config.sessions = vec![session(&site, &registry, "admin")];
    let binding = site.binding();
    let mut paused = false;
    let reports = run_contexts(
        RunRequest {
            endpoint: binding.endpoint(),
            seed: "/app/",
            restricted: true,
            proxy: "",
            config: &config,
        },
        &registry,
        &|_| true,
        &mut || {
            if !paused {
                paused = true;
                std::thread::sleep(std::time::Duration::from_millis(1100));
            }
            true
        },
    );
    check(&reports, &config);
    assert!(reports.iter().all(|r| r.requests == 0));
    assert!(reports.iter().all(|r| r.status == "unassessed"));
    assert_eq!(site.finish().len(), 1);
}
#[test]
fn protected_gets_denials_and_valid_password_forms_keep_identity_continuity() {
    let site = Fixture::new(|request| {
        let role = request
            .headers
            .get("authorization")
            .map(|v| {
                if v.contains("admin_") {
                    "admin"
                } else {
                    "viewer"
                }
            })
            .unwrap_or("anonymous");
        let (status,media,body)=match request.path.as_str(){
            "/app/me"=>(200,"application/json",format!("identity:{role}")),
            "/app/"=>(200,"text/html","<a href='/app/spec'>spec</a><a href='/app/account'>account</a>".into()),
            "/app/spec"=>(200,"application/json",json!({"openapi":"3.1.0","security":[{"bearer":[]}],"paths":{"/app/protected":{"get":{}}}}).to_string()),
            "/app/account"=>(200,"text/html","<form method='post' action='/app/change-password'><input type='password' name='current'><input type='password' name='new_password'></form>".into()),
            "/app/protected"=>(if role=="viewer"{401}else{200},"application/json","scoped response".into()),
            _=>(404,"text/plain","missing".into()),
        };
        (status, vec![("Content-Type".into(), media.into())], body)
    });
    let registry = Registry::default();
    let mut config = config();
    config.max_pages = 15;
    config.max_requests = 40;
    config.max_depth = 2;
    config.sessions = vec![
        session(&site, &registry, "admin"),
        session(&site, &registry, "viewer"),
    ];
    let reports = execute(&site, &registry, &config, &|_| true);
    check(&reports, &config);
    assert!(!reports[0].pages.iter().any(|p| p.path == "/app/protected"));
    for report in &reports[1..] {
        assert!(
            report
                .surfaces
                .iter()
                .any(|surface| surface.password && surface.path == "/app/change-password")
        );
        assert_eq!(report.session.as_ref().unwrap().state, "observed");
    }
    let denied = reports[2]
        .pages
        .iter()
        .find(|page| page.path == "/app/protected")
        .unwrap();
    assert_eq!(denied.status, 401);
    assert!(
        reports[2]
            .api
            .operations
            .iter()
            .any(|row| row.status_code == Some(401))
    );
    assert_eq!(
        registry
            .list()
            .unwrap()
            .iter()
            .filter(|s| s.state == "ready")
            .count(),
        2
    );
    let records = site.finish();
    assert_eq!(
        records.len() - 2,
        reports.iter().map(|r| r.requests).sum::<usize>()
    );
    assert!(records.iter().all(|r| r.method == "GET"));
}
#[test]
fn a_login_form_after_server_expiry_never_becomes_authenticated_page_coverage() {
    let expired = Arc::new(AtomicBool::new(false));
    let stale = expired.clone();
    let site = Fixture::new(move |request| {
        let authenticated = request.headers.contains_key("authorization");
        if request.path == "/app/me" {
            (
                if stale.load(Ordering::Acquire) {
                    401
                } else {
                    200
                },
                vec![],
                "identity:admin".into(),
            )
        } else if request.path == "/app/" {
            (
                200,
                vec![("Content-Type".into(), "text/html".into())],
                "<a href='/app/account'>account</a>".into(),
            )
        } else {
            if authenticated {
                stale.store(true, Ordering::Release);
            }
            (
                200,
                vec![("Content-Type".into(), "text/html".into())],
                "<form><input type=password name=password></form>".into(),
            )
        }
    });
    let registry = Registry::default();
    let mut config = config();
    config.max_pages = 6;
    config.max_requests = 16;
    config.sessions = vec![session(&site, &registry, "admin")];
    let reports = execute(&site, &registry, &config, &|_| true);
    check(&reports, &config);
    assert_eq!(reports[1].session.as_ref().unwrap().state, "unavailable");
    assert!(
        !reports[1]
            .pages
            .iter()
            .any(|page| page.path == "/app/account")
    );
    assert!(reports[1].coverage.discarded_bytes > 0);
    assert!(!reports[1].surfaces.iter().any(|surface| surface.password));
    assert_eq!(
        site.finish().len() - 1,
        reports.iter().map(|r| r.requests).sum::<usize>()
    );
}
