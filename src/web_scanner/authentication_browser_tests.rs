// SPDX-License-Identifier: AGPL-3.0-only
use super::{
    authentication_tests::{check, execute, session},
    *,
};
use crate::web_sessions::{
    Budget, Registry,
    model::Create,
    tests::{Fixture, Request},
};
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
mod journeys;
mod refresh_frameworks;
mod refresh_lifecycle;
mod workflow;

fn config() -> Config {
    let mut config = authentication_tests::config();
    config.max_pages = 24;
    config.max_requests = 64;
    config.max_depth = 3;
    config.max_seconds = 30;
    config.max_bytes = 2097152;
    config.browser.enabled = true;
    config.browser.max_states = 6;
    config.browser.max_interactions = 3;
    config.browser.max_events = 192;
    config.browser.max_cpu_seconds = 15;
    config
}
fn role(request: &Request) -> &str {
    request
        .headers
        .get("authorization")
        .map(|value| {
            if value.contains("admin_") {
                "admin"
            } else {
                "viewer"
            }
        })
        .unwrap_or("anonymous")
}
fn input(port: u16, role: &str) -> Value {
    json!({"task_id":"fixture","host":"127.0.0.1","port":port,"scheme":"http","root":"/app","role":{"name":role,"authorization":format!("Bearer {role}_PRIVATE_SAMPLE")},"assertion":{"path":"/app/me","status":200,"contains":format!("identity:{role}")}})
}
fn create(site: &Fixture, registry: &Registry, value: Value) -> SessionReference {
    let value: Create = serde_json::from_value(value).unwrap();
    let role = value.role.name.clone();
    let metadata = registry
        .create(
            site.binding(),
            value,
            &mut Budget::new(16, 524288, 10),
            &mut || true,
        )
        .unwrap();
    SessionReference {
        id: metadata.id,
        role,
    }
}
#[test]
fn explicit_browser_storage_inputs_are_bounded_private_and_use_declared_variables() {
    let _serial = crate::chromium::serial_test_guard();
    let mut value = input(443, "admin");
    value["browser_storage"] = json!([{"area":"local","key":"oidc.user:https://issuer.invalid:client","value":{"source":"literal","value":"STORAGE_PRIVATE_SAMPLE"}}]);
    serde_json::from_value::<Create>(value.clone())
        .unwrap()
        .validate()
        .unwrap();
    for invalid in [
        json!([{"area":"cookies","key":"token","value":{"source":"literal","value":"x"}}]),
        json!([{"area":"local","key":"token","value":{"source":"variable","name":"missing"}}]),
        json!([{"area":"local","key":"token","value":{"source":"literal","value":"x"}},{"area":"local","key":"token","value":{"source":"literal","value":"y"}}]),
        json!([{"area":"local","key":"token","value":{"source":"literal","value":"x".repeat(8193)}}]),
    ] {
        value["browser_storage"] = invalid;
        assert!(
            !serde_json::from_value::<Create>(value.clone()).is_ok_and(|v| v.validate().is_ok())
        );
    }
}
#[test]
fn role_renderers_storage_assets_cache_and_evidence_are_separate_with_shared_limits() {
    let _serial = crate::chromium::serial_test_guard();
    let mut issued = 0usize;
    let site = Fixture::with_timeout(Duration::from_secs(45), move |request| {
        let role = role(request);
        if request.path == "/app/me" {
            issued += 1;
        }
        let received_cookie = request
            .headers
            .get("cookie")
            .and_then(|cookies| {
                cookies
                    .split(';')
                    .find(|pair| pair.trim().starts_with("readable="))
            })
            .map(str::trim)
            .unwrap_or("");
        let (media, body) = match request.path.as_str() {
            "/app/me" => ("application/json", format!("identity:{role}")),
            "/app/" => (
                "text/html",
                format!(
                    r#"<!doctype html><script>
              const expected={expected};const seeded=localStorage.getItem('seed');
              const cookies={cookies};const valid=cookies&&seeded===expected&&sessionStorage.getItem('seed')===expected&&!localStorage.getItem('previous_role');
              localStorage.setItem('previous_role',{label});sessionStorage.setItem('previous_role',{label});
              fetch(valid?'/app/storage-ok':'/app/storage-failed');fetch('/app/data');
              </script><script src='/app/app.js'></script><button type='button' onclick="fetch('/app/data');document.body.append('inspected')">Inspect</button>"#,
                    expected = if role == "anonymous" {
                        "null".into()
                    } else {
                        serde_json::to_string(&format!("{role}_STORAGE_PRIVATE")).unwrap()
                    },
                    label = serde_json::to_string(role).unwrap(),
                    cookies = if role == "anonymous" {
                        "document.cookie===\"\"".into()
                    } else {
                        format!(
                            "document.cookie.includes({})&&!document.cookie.includes(\"hidden=\")&&!document.cookie.includes(\"operator_cookie=\")",
                            serde_json::to_string(received_cookie).unwrap()
                        )
                    }
                ),
            ),
            "/app/app.js" => (
                "text/javascript",
                format!("/*{}*/window.fixtureBundle=true;", "x".repeat(100000)),
            ),
            _ => ("application/json", format!("RESPONSE_PRIVATE_{role}")),
        };
        (
            200,
            if request.path == "/app/me" {
                vec![
                    ("Content-Type".into(), media.into()),
                    (
                        "Set-Cookie".into(),
                        format!("readable={role}_{issued}_COOKIE_VISIBLE; Path=/app; SameSite=Lax"),
                    ),
                    (
                        "Set-Cookie".into(),
                        format!("hidden={role}_COOKIE_PRIVATE; Path=/app; HttpOnly; SameSite=Lax"),
                    ),
                ]
            } else {
                vec![("Content-Type".into(), media.into())]
            },
            body,
        )
    });
    let registry = Registry::default();
    let mut config = config();
    for role in ["admin", "viewer"] {
        let mut value = input(site.address.port(), role);
        value["role"]["cookie"] = json!(format!("operator_cookie={role}_RAW_PRIVATE"));
        value["browser_storage"] = json!([{"area":"local","key":"seed","value":{"source":"literal","value":format!("{role}_STORAGE_PRIVATE")}},{"area":"session","key":"seed","value":{"source":"literal","value":format!("{role}_STORAGE_PRIVATE")}}]);
        config.sessions.push(create(&site, &registry, value));
    }
    let reports = execute(&site, &registry, &config, &|_| true);
    check(&reports, &config);
    assert_eq!(reports.len(), 3);
    assert!(
        reports.iter().all(|report| report.browser.is_some()),
        "{reports:?}"
    );
    assert!(
        reports
            .iter()
            .map(|r| r.browser.as_ref().unwrap().states.len())
            .sum::<usize>()
            <= config.browser.max_states
    );
    assert!(
        reports
            .iter()
            .map(|r| r.browser.as_ref().unwrap().events.len())
            .sum::<usize>()
            <= config.browser.max_events
    );
    assert!(
        reports
            .iter()
            .map(|r| r.browser.as_ref().unwrap().interactions)
            .sum::<usize>()
            <= config.browser.max_interactions
    );
    assert!(
        reports
            .iter()
            .map(|report| report.browser.as_ref().unwrap().cpu_ms)
            .sum::<u64>()
            <= config.browser.max_cpu_seconds * 1000
    );
    let mut identities = std::collections::BTreeSet::new();
    for report in &reports {
        let browser = report.browser.as_ref().unwrap();
        assert!(
            browser.states.iter().any(|state| state.dom_hash.is_some()),
            "{report:?}"
        );
        assert!(
            browser
                .events
                .iter()
                .any(|event| event.outcome == "cache_replay"),
            "{report:?}"
        );
        let page = report
            .pages
            .iter()
            .find(|page| page.path == "/app/app.js")
            .unwrap();
        assert!(page.bytes > 32768);
        assert_eq!(page.kind, Kind::Asset);
        identities.insert(browser.states[0].id.clone());
        if report.session.is_some() {
            assert!(
                browser
                    .states
                    .iter()
                    .all(|state| state.session_generation == 1)
            );
            assert!(
                browser
                    .events
                    .iter()
                    .all(|event| event.session_generation == 1)
            );
            assert!(report.coverage.maintenance_requests > report.pages.len());
        }
    }
    assert_eq!(identities.len(), 3);
    let mut cross = reports[2].clone();
    cross.browser.as_mut().unwrap().states[0] =
        reports[1].browser.as_ref().unwrap().states[0].clone();
    assert!(cross.validate().is_err());
    let saved = serde_json::to_string(&reports).unwrap();
    for private in [
        "STORAGE_PRIVATE",
        "PRIVATE_SAMPLE",
        "RESPONSE_PRIVATE",
        "previous_role",
        "COOKIE_PRIVATE",
        "RAW_PRIVATE",
    ] {
        assert!(!saved.contains(private));
    }
    let records = site.finish();
    assert!(
        !records
            .iter()
            .any(|request| request.path == "/app/storage-failed")
    );
    for role_name in ["anonymous", "admin", "viewer"] {
        assert_eq!(
            records
                .iter()
                .filter(|request| role(request) == role_name && request.path == "/app/data")
                .count(),
            1
        );
        assert_eq!(
            records
                .iter()
                .filter(|request| role(request) == role_name && request.path == "/app/storage-ok")
                .count(),
            1
        );
    }
}
#[test]
fn server_expiry_between_browser_requests_cannot_replay_a_private_cache_entry() {
    let _serial = crate::chromium::serial_test_guard();
    let valid = Arc::new(AtomicBool::new(true));
    let peer = valid.clone();
    let site = Fixture::with_timeout(Duration::from_secs(45), move |request| {
        let private = role(request) == "admin";
        let path = request.path.as_str();
        if path == "/app/me" {
            return (
                if peer.load(Ordering::Acquire) {
                    200
                } else {
                    401
                },
                vec![],
                "identity:admin".into(),
            );
        }
        let body = if path == "/app/" {
            "<script>fetch('/app/data').then(()=>fetch('/app/data'))</script>".into()
        } else {
            if private && path == "/app/data" {
                peer.store(false, Ordering::Release);
            }
            "PRIVATE_CACHE_BODY".into()
        };
        (
            200,
            vec![(
                "Content-Type".into(),
                if path == "/app/" {
                    "text/html"
                } else {
                    "application/json"
                }
                .into(),
            )],
            body,
        )
    });
    let registry = Registry::default();
    let mut config = config();
    config.sessions = vec![session(&site, &registry, "admin")];
    let reports = execute(&site, &registry, &config, &|_| true);
    check(&reports, &config);
    let private = &reports[1];
    assert_eq!(private.session.as_ref().unwrap().state, "unavailable");
    let browser = private.browser.as_ref().unwrap();
    assert!(
        !browser
            .events
            .iter()
            .any(|event| event.path.as_deref() == Some("/app/data")
                && event.outcome == "cache_replay")
    );
    assert!(browser.states.iter().all(|state| state.dom_hash.is_none()));
    assert_eq!(
        site.finish()
            .iter()
            .filter(|request| role(request) == "admin" && request.path == "/app/data")
            .count(),
        1
    );
}
#[test]
fn refresh_restarts_fresh_storage_and_cache_only_with_remaining_shared_allowances() {
    let _serial = crate::chromium::serial_test_guard();
    for cached in [false, true] {
        for restart in [false, true] {
            let valid = Arc::new(AtomicBool::new(true));
            let peer = valid.clone();
            let mut refreshed = false;
            let site = Fixture::with_timeout(Duration::from_secs(45), move |request| {
                let private = role(request) == "admin";
                let path = request.path.as_str();
                if path == "/app/me" {
                    return (
                        if peer.load(Ordering::Acquire) {
                            200
                        } else {
                            401
                        },
                        vec![],
                        "identity:admin".into(),
                    );
                }
                if path == "/app/token" || path == "/app/refresh" {
                    let mut headers = vec![("Content-Type".into(), "application/json".into())];
                    if path == "/app/refresh" {
                        assert_eq!(request.method, "POST");
                        refreshed = true;
                        peer.store(true, Ordering::Release);
                        headers.push((
                            "Set-Cookie".into(),
                            "client_epoch=NEW_COOKIE_PRIVATE; Path=/app; SameSite=Lax".into(),
                        ));
                    }
                    return (
                        200,
                        headers,
                        json!({"seed":if refreshed {"TOKEN_V2_PRIVATE"}else{"TOKEN_V1_PRIVATE"}})
                            .to_string(),
                    );
                }
                if private && path == "/app/expire" && !refreshed {
                    peer.store(false, Ordering::Release);
                }
                let body = if path == "/app/" {
                    format!(
                        "<script>const valid=localStorage.getItem('seed')==={}&&!localStorage.getItem('prior_context')&&!sessionStorage.getItem('prior_context')&&{};localStorage.setItem('prior_context','old');sessionStorage.setItem('prior_context','old');fetch(valid?'/app/seed-ok':'/app/seed-failed').then(()=>fetch('/app/expire')).then(()=>fetch('{}'));</script>",
                        if private {
                            if refreshed {
                                "'TOKEN_V2_PRIVATE'"
                            } else {
                                "'TOKEN_V1_PRIVATE'"
                            }
                        } else {
                            "null"
                        },
                        if private && refreshed {
                            "document.cookie.includes('client_epoch=NEW_COOKIE_PRIVATE')"
                        } else {
                            "true"
                        },
                        if cached { "/app/expire" } else { "/app/next" }
                    )
                } else {
                    "PRIVATE_REFRESH_BODY".into()
                };
                (
                    200,
                    vec![(
                        "Content-Type".into(),
                        if path == "/app/" {
                            "text/html"
                        } else {
                            "application/json"
                        }
                        .into(),
                    )],
                    body,
                )
            });
            let registry = Registry::default();
            let mut config = config();
            if !restart {
                config.browser.max_states = 2;
            }
            let mut value = input(site.address.port(), "admin");
            value["login"] = json!([{"path":"/app/token","method":"GET","status":200,"extract":[{"variable":"seed","from":{"source":"json","pointer":"/seed"}}]}]);
            value["refresh"] = json!([{"path":"/app/refresh","method":"POST","encoding":"json","fields":{"refresh":{"source":"literal","value":"REFRESH_PRIVATE_SAMPLE"}},"status":200,"extract":[{"variable":"seed","from":{"source":"json","pointer":"/seed"}}]}]);
            value["browser_storage"] =
                json!([{"area":"local","key":"seed","value":{"source":"variable","name":"seed"}}]);
            config.sessions = vec![create(&site, &registry, value)];
            let reports = execute(&site, &registry, &config, &|_| true);
            check(&reports, &config);
            let private = &reports[1];
            let evidence = private.session.as_ref().unwrap();
            let browser = private.browser.as_ref().unwrap();
            assert_eq!(evidence.initial_generation, 1);
            assert_eq!(evidence.final_generation, 2);
            assert_eq!(
                evidence.state,
                if restart { "observed" } else { "unassessed" }
            );
            assert!(
                browser
                    .events
                    .iter()
                    .any(|event| event.reason == "session_generation_changed"
                        && event.session_generation == 2
                        && !event.requested)
            );
            assert!(
                browser
                    .states
                    .iter()
                    .filter(|state| state.session_generation == 1)
                    .all(|state| state.dom_hash.is_none())
            );
            assert_eq!(browser.contexts.len(), if restart { 2 } else { 1 });
            assert_eq!(browser.contexts[0].outcome, "refreshed");
            if restart {
                assert!(
                    private
                        .pages
                        .iter()
                        .any(|page| page.session_generation == 2)
                );
                assert!(
                    browser
                        .states
                        .iter()
                        .any(|state| state.session_generation == 2 && state.dom_hash.is_some())
                );
                assert_eq!(browser.contexts[1].generation, 2);
                assert_eq!(
                    browser.contexts[1].first_state,
                    browser.contexts[0].state_count + 1
                );
                assert_eq!(private.templates["/app/"], 1);
                let mut wrong = private.clone();
                wrong.browser.as_mut().unwrap().contexts[1].generation = 1;
                assert!(wrong.validate().is_err());
                let mut wrong = private.clone();
                wrong.browser.as_mut().unwrap().contexts[1].first_state = 1;
                assert!(wrong.validate().is_err());
                let mut wrong = private.clone();
                wrong.browser.as_mut().unwrap().contexts[0].cpu_ms += 1;
                assert!(wrong.validate().is_err());
            } else {
                assert!(
                    private
                        .pages
                        .iter()
                        .all(|page| page.session_generation == 1)
                );
                assert!(
                    browser
                        .limitations
                        .iter()
                        .any(|reason| reason.contains("prevented a fresh"))
                );
            }
            let live = registry.list().unwrap();
            assert_eq!(live[0].state, "ready");
            assert_eq!(live[0].generation, 2);
            let saved = serde_json::to_string(&reports).unwrap();
            for secret in ["TOKEN_V", "REFRESH_PRIVATE_SAMPLE", "NEW_COOKIE_PRIVATE"] {
                assert!(!saved.contains(secret));
            }
            let requests = site.finish();
            assert!(
                !requests
                    .iter()
                    .any(|request| request.path == "/app/seed-failed")
            );
            assert_eq!(
                requests
                    .iter()
                    .filter(|request| role(request) == "admin" && request.path == "/app/expire")
                    .count(),
                if restart { 2 } else { 1 }
            );
            assert_eq!(
                requests
                    .iter()
                    .filter(|request| role(request) == "admin" && request.path == "/app/next")
                    .count(),
                usize::from(restart && !cached)
            );
            assert_eq!(
                requests
                    .iter()
                    .filter(|request| request.path == "/app/refresh")
                    .count(),
                1
            );
        }
    }
}
#[test]
fn revocation_and_changed_source_observations_stop_busy_role_renderers_without_waiting_for_dom() {
    let _serial = crate::chromium::serial_test_guard();
    for revoke in [false, true] {
        let busy = Arc::new(AtomicBool::new(false));
        let peer_busy = busy.clone();
        let site = Fixture::with_timeout(Duration::from_secs(45), move |request| {
            let private = role(request) == "admin";
            if private && request.path == "/app/busy-start" {
                peer_busy.store(true, Ordering::Release);
            }
            (
                200,
                vec![(
                    "Content-Type".into(),
                    if request.path == "/app/" {
                        "text/html"
                    } else {
                        "application/json"
                    }
                    .into(),
                )],
                if request.path == "/app/me" {
                    "identity:admin".into()
                } else if private {
                    "<script>fetch('/app/busy-start').then(()=>{while(true){}})</script>".into()
                } else {
                    "public".into()
                },
            )
        });
        let registry = Arc::new(Registry::default());
        let mut config = config();
        config.sessions = vec![session(&site, &registry, "admin")];
        let source = Arc::new(AtomicBool::new(true));
        let peer_source = source.clone();
        let peer_registry = registry.clone();
        let reference = config.sessions[0].id.clone();
        let change = std::thread::spawn(move || {
            let until = Instant::now() + Duration::from_secs(15);
            while !busy.load(Ordering::Acquire) && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(2));
            }
            assert!(busy.load(Ordering::Acquire));
            std::thread::sleep(Duration::from_millis(30));
            if revoke {
                peer_registry.revoke(&reference).unwrap();
            } else {
                peer_source.store(false, Ordering::Release);
            }
        });
        let started = Instant::now();
        let reports = execute(&site, &registry, &config, &|_| {
            source.load(Ordering::Acquire)
        });
        change.join().unwrap();
        check(&reports, &config);
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(reports[1].session.as_ref().unwrap().state, "unavailable");
        assert!(
            reports[1]
                .browser
                .as_ref()
                .unwrap()
                .states
                .iter()
                .all(|state| state.dom_hash.is_none())
        );
        site.finish();
    }
}
#[test]
fn role_browser_reports_survive_export_import_and_reload_without_runtime_storage_or_cookies() {
    let _serial = crate::chromium::serial_test_guard();
    let site = Fixture::with_timeout(Duration::from_secs(45), |request| {
        (
            200,
            vec![(
                "Content-Type".into(),
                if request.path == "/app/" {
                    "text/html"
                } else {
                    "application/json"
                }
                .into(),
            )],
            if request.path == "/app/me" {
                "identity:admin".into()
            } else if request.path == "/app/" {
                "<script>fetch('/app/data')</script>".into()
            } else {
                "EXPORT_RESPONSE_PRIVATE".into()
            },
        )
    });
    let (store, directory) = crate::web_sessions::tests::workspace(site.address);
    let registry = store.lock().unwrap().web_sessions.clone();
    let mut config = config();
    let mut value = input(site.address.port(), "admin");
    value["role"]["cookie"] = json!("operator=EXPORT_COOKIE_PRIVATE");
    value["browser_storage"] = json!([{"area":"local","key":"token","value":{"source":"literal","value":"EXPORT_STORAGE_PRIVATE"}}]);
    config.sessions = vec![create(&site, &registry, value)];
    let reports = execute(&site, &registry, &config, &|binding| {
        crate::web_sessions::binding_live(&store, binding)
    });
    check(&reports, &config);
    assert!(
        reports[1]
            .browser
            .as_ref()
            .unwrap()
            .states
            .iter()
            .any(|state| state.dom_hash.is_some())
    );
    {
        let mut db = store.lock().unwrap();
        let task = &mut db.workspace.tasks[0];
        task.targets = format!("http://{}/app/", site.address);
        task.ports = site.address.port().to_string();
        task.advanced.web_scanner = config;
        task.assets[0].services[0].fingerprint.web_scans = reports;
        db.save().unwrap();
    }
    let exported = crate::api::dispatch(&store, "GET", "/api/export", b"").unwrap();
    let html = crate::report::html_report(&store, "/api/report?template=technical").unwrap();
    assert!(html.contains("session_generation"));
    assert!(html.contains("context_hash"));
    let imported_directory =
        std::env::temp_dir().join(crate::operations::id("cumo-auth-browser-import"));
    let imported = Arc::new(std::sync::Mutex::new(
        crate::store::Store::open(&imported_directory).unwrap(),
    ));
    crate::api::dispatch(
        &imported,
        "POST",
        "/api/import",
        &serde_json::to_vec(&exported).unwrap(),
    )
    .unwrap();
    assert!(
        imported
            .lock()
            .unwrap()
            .web_sessions
            .list()
            .unwrap()
            .is_empty()
    );
    for content in [
        exported.to_string(),
        html,
        std::fs::read_to_string(directory.join("workspace.json")).unwrap(),
    ] {
        for private in [
            "EXPORT_STORAGE_PRIVATE",
            "EXPORT_COOKIE_PRIVATE",
            "EXPORT_RESPONSE_PRIVATE",
            "PRIVATE_SAMPLE",
        ] {
            assert!(!content.contains(private));
        }
    }
    drop(registry);
    drop(store);
    let restored = crate::store::Store::open(&directory).unwrap();
    assert!(restored.web_sessions.list().unwrap().is_empty());
    let report = &restored.workspace.tasks[0].assets[0].services[0]
        .fingerprint
        .web_scans[1];
    report.validate().unwrap();
    assert_eq!(report.browser.as_ref().unwrap().version, 3);
    assert_eq!(
        report.browser.as_ref().unwrap().states[0].session_generation,
        1
    );
    drop(restored);
    drop(imported);
    std::fs::remove_dir_all(directory).unwrap();
    std::fs::remove_dir_all(imported_directory).unwrap();
    site.finish();
}
#[test]
fn required_client_storage_failure_keeps_the_browser_document_unassessed() {
    let _serial = crate::chromium::serial_test_guard();
    let site = Fixture::with_timeout(Duration::from_secs(45), |request| {
        (
            200,
            vec![
                (
                    "Content-Type".into(),
                    if request.path == "/app/" {
                        "text/html"
                    } else {
                        "application/json"
                    }
                    .into(),
                ),
                (
                    "Content-Security-Policy".into(),
                    "sandbox allow-scripts".into(),
                ),
            ],
            if request.path == "/app/me" {
                "identity:admin".into()
            } else {
                "<h1>Sandboxed application</h1>".into()
            },
        )
    });
    let registry = Registry::default();
    let mut config = config();
    let mut value = input(site.address.port(), "admin");
    value["browser_storage"] = json!([{"area":"local","key":"token","value":{"source":"literal","value":"SANDBOX_STORAGE_PRIVATE"}}]);
    config.sessions = vec![create(&site, &registry, value)];
    let reports = execute(&site, &registry, &config, &|_| true);
    check(&reports, &config);
    let browser = reports[1].browser.as_ref().unwrap();
    assert!(browser.states.iter().all(|state| state.dom_hash.is_none()));
    assert!(
        browser
            .limitations
            .iter()
            .any(|reason| reason.contains("initialization failed"))
    );
    assert!(
        !serde_json::to_string(&reports)
            .unwrap()
            .contains("SANDBOX_STORAGE_PRIVATE")
    );
    site.finish();
}
#[test]
fn repeated_refreshes_consume_state_allowances_and_never_loop_or_reuse_old_renderers() {
    let _serial = crate::chromium::serial_test_guard();
    let valid = Arc::new(AtomicBool::new(true));
    let peer = valid.clone();
    let site = Fixture::with_timeout(Duration::from_secs(45), move |request| {
        let private = role(request) == "admin";
        let path = request.path.as_str();
        if path == "/app/me" {
            return (
                if peer.load(Ordering::Acquire) {
                    200
                } else {
                    401
                },
                vec![],
                "identity:admin".into(),
            );
        }
        if path == "/app/refresh" {
            assert_eq!(request.method, "POST");
            peer.store(true, Ordering::Release);
            return (200, vec![], "{}".into());
        }
        if private && path == "/app/data" {
            peer.store(false, Ordering::Release);
        }
        (
            200,
            vec![(
                "Content-Type".into(),
                if path == "/app/" {
                    "text/html"
                } else {
                    "application/json"
                }
                .into(),
            )],
            if path == "/app/" {
                "<script>fetch('/app/data').then(()=>fetch('/app/data'))</script>".into()
            } else {
                "REPEATED_BODY_PRIVATE".into()
            },
        )
    });
    let registry = Registry::default();
    let mut config = config();
    config.browser.max_states = 4;
    // This case exercises state exhaustion, not variable Chromium startup CPU cost.
    config.browser.max_cpu_seconds = 20;
    let mut value = input(site.address.port(), "admin");
    value["refresh"] =
        json!([{"path":"/app/refresh","method":"POST","encoding":"json","status":200}]);
    config.sessions = vec![create(&site, &registry, value)];
    let reports = execute(&site, &registry, &config, &|_| true);
    check(&reports, &config);
    let private = &reports[1];
    let browser = private.browser.as_ref().unwrap();
    assert_eq!(browser.contexts.len(), 3, "{private:?}");
    assert_eq!(browser.states.len(), 3);
    assert_eq!(
        private.session.as_ref().unwrap().final_generation,
        4,
        "{private:?}"
    );
    assert!(browser.states.iter().all(|state| state.dom_hash.is_none()));
    assert!(
        browser
            .contexts
            .iter()
            .all(|context| context.outcome == "refreshed")
    );
    assert_eq!(
        browser
            .contexts
            .iter()
            .map(|context| context.generation)
            .collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    assert!(
        browser
            .limitations
            .iter()
            .any(|reason| reason.contains("prevented a fresh"))
    );
    assert_eq!(
        reports
            .iter()
            .map(|report| report.browser.as_ref().unwrap().states.len())
            .sum::<usize>(),
        config.browser.max_states
    );
    let requests = site.finish();
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.path == "/app/refresh")
            .count(),
        3
    );
    assert_eq!(
        requests
            .iter()
            .filter(|request| role(request) == "admin" && request.path == "/app/")
            .count(),
        3
    );
}
#[test]
fn refreshed_contexts_resample_catch_all_controls_in_the_same_generation() {
    let _serial = crate::chromium::serial_test_guard();
    let valid = Arc::new(AtomicBool::new(true));
    let peer = valid.clone();
    let mut refreshed = false;
    let site = Fixture::with_timeout(Duration::from_secs(45), move |request| {
        let private = role(request) == "admin";
        let path = request.path.as_str();
        if path == "/app/me" {
            return (
                if peer.load(Ordering::Acquire) {
                    200
                } else {
                    401
                },
                vec![],
                "identity:admin".into(),
            );
        }
        if path == "/app/refresh" {
            refreshed = true;
            peer.store(true, Ordering::Release);
            return (200, vec![], "{}".into());
        }
        if private && path == "/app/expire" {
            peer.store(false, Ordering::Release);
        }
        let body = if path.contains("/.cumo-absent-") || path == "/app/fresh-missing" {
            if private && refreshed {
                "<h1>Missing after refresh</h1>"
            } else {
                "<h1>Missing before refresh</h1>"
            }
        } else if path == "/app/" {
            if private {
                if refreshed {
                    "<a href='/app/fresh-missing'>Inspect next</a>"
                } else {
                    "<script>fetch('/app/expire').then(()=>fetch('/app/next'))</script>"
                }
            } else {
                "<h1>Public</h1>"
            }
        } else {
            "<h1>Data</h1>"
        };
        (
            200,
            vec![("Content-Type".into(), "text/html".into())],
            body.into(),
        )
    });
    let registry = Registry::default();
    let mut config = config();
    config.soft404_checks = true;
    let mut value = input(site.address.port(), "admin");
    value["refresh"] =
        json!([{"path":"/app/refresh","method":"POST","encoding":"json","status":200}]);
    config.sessions = vec![create(&site, &registry, value)];
    let reports = execute(&site, &registry, &config, &|_| true);
    check(&reports, &config);
    let private = &reports[1];
    assert_eq!(private.browser.as_ref().unwrap().contexts.len(), 2);
    for generation in [1, 2] {
        assert_eq!(
            private
                .pages
                .iter()
                .filter(|page| page.kind == Kind::Control && page.session_generation == generation)
                .count(),
            2
        );
    }
    let missing = private
        .pages
        .iter()
        .find(|page| page.path == "/app/fresh-missing")
        .unwrap();
    assert_eq!(missing.session_generation, 2);
    assert!(missing.catch_all);
    assert!(missing.checks.is_empty());
    site.finish();
}
#[test]
fn refresh_during_snapshot_does_not_schedule_actions_from_the_expired_dom() {
    let _serial = crate::chromium::serial_test_guard();
    let mut assertions = 0;
    let mut refreshed = false;
    let site = Fixture::with_timeout(Duration::from_secs(45), move |request| {
        let private = role(request) == "admin";
        let path = request.path.as_str();
        if path == "/app/me" {
            assertions += 1;
            return (
                if assertions == 4 && !refreshed {
                    401
                } else {
                    200
                },
                vec![],
                "identity:admin".into(),
            );
        }
        if path == "/app/refresh" {
            refreshed = true;
            return (200, vec![], "{}".into());
        }
        let body = if path == "/app/" && private {
            if refreshed {
                "<h1>Fresh context</h1>"
            } else {
                "<button type='button' onclick=\"fetch('/app/old-action')\">Inspect</button>"
            }
        } else {
            "<h1>Public</h1>"
        };
        (
            200,
            vec![("Content-Type".into(), "text/html".into())],
            body.into(),
        )
    });
    let registry = Registry::default();
    let mut config = config();
    config.browser.max_states = 3;
    let mut value = input(site.address.port(), "admin");
    value["refresh"] =
        json!([{"path":"/app/refresh","method":"POST","encoding":"json","status":200}]);
    config.sessions = vec![create(&site, &registry, value)];
    let reports = execute(&site, &registry, &config, &|_| true);
    check(&reports, &config);
    let browser = reports[1].browser.as_ref().unwrap();
    assert_eq!(browser.contexts.len(), 2);
    assert_eq!(browser.states.len(), 2);
    assert_eq!(browser.interactions, 0);
    assert!(browser.states[0].dom_hash.is_none());
    assert_eq!(browser.states[0].session_generation, 1);
    assert!(browser.states[1].dom_hash.is_some());
    assert_eq!(browser.states[1].session_generation, 2);
    assert!(
        !site
            .finish()
            .iter()
            .any(|request| request.path == "/app/old-action")
    );
}
