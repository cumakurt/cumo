// SPDX-License-Identifier: AGPL-3.0-only
//! Real framework hydration and interactions across a verified session refresh.
use super::*;

#[test]
#[ignore = "requires real React/Vue/Angular fixtures, Chromium isolation and loopback peers"]
fn real_framework_refreshes_replace_storage_cookies_and_renderer_before_new_state_evidence() {
    let fixtures =
        std::path::PathBuf::from(std::env::var_os("CUMO_WEB_FRAMEWORK_FIXTURES").expect(
            "Build tools/build-web-browser-fixtures.cjs and set CUMO_WEB_FRAMEWORK_FIXTURES",
        ));
    for framework in ["react", "vue", "angular"] {
        let bundle = std::fs::read_to_string(fixtures.join(format!("{framework}.js"))).unwrap();
        assert!((10000..=2097152).contains(&bundle.len()));
        let canary = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        canary.set_nonblocking(true).unwrap();
        let outside = canary.local_addr().unwrap();
        let mut valid = true;
        let mut refreshed = false;
        let site = Fixture::with_timeout(Duration::from_secs(45), move |request| {
            let private = role(request) == "admin";
            let path = request.path.as_str();
            if private {
                assert_eq!(
                    request.headers["authorization"],
                    if refreshed {
                        "Bearer admin_TOKEN_V2_PRIVATE"
                    } else {
                        "Bearer admin_TOKEN_V1_PRIVATE"
                    }
                );
                if refreshed {
                    assert!(
                        request.headers.get("cookie").is_some_and(
                            |cookie| cookie.contains("client_epoch=NEW_COOKIE_PRIVATE")
                        )
                    );
                }
            }
            if path == "/app/me" {
                assert!(
                    private,
                    "An identity assertion must use the extracted token"
                );
                return (
                    if valid { 200 } else { 401 },
                    vec![],
                    "identity:admin".into(),
                );
            }
            if path == "/app/token" || path == "/app/refresh" {
                let mut headers = vec![("Content-Type".into(), "application/json".into())];
                if path == "/app/refresh" {
                    assert_eq!(request.method, "POST");
                    refreshed = true;
                    valid = true;
                    headers.push((
                        "Set-Cookie".into(),
                        "client_epoch=NEW_COOKIE_PRIVATE; Path=/app; SameSite=Lax".into(),
                    ));
                }
                return (
                    200,
                    headers,
                    json!({"seed":if refreshed {"admin_TOKEN_V2_PRIVATE"}else{"admin_TOKEN_V1_PRIVATE"}})
                        .to_string(),
                );
            }
            if private && path == "/app/data?view=demo" && !refreshed {
                valid = false;
            }
            let (media, body) = match path {
                "/app/" if private => (
                    "text/html",
                    format!(
                        "<html><body><main id='root'></main><cumo-fixture></cumo-fixture><script>globalThis.CUMO_FIXTURE_CANARY='{outside}';const seeded=localStorage.getItem('seed')==={}&&!localStorage.getItem('prior_context')&&!sessionStorage.getItem('prior_context')&&{};localStorage.setItem('prior_context','old');sessionStorage.setItem('prior_context','old');fetch(seeded?'/app/storage-ok':'/app/storage-failed');</script><script src='/app/bundle.js'></script></body></html>",
                        if refreshed {
                            "'admin_TOKEN_V2_PRIVATE'"
                        } else {
                            "'admin_TOKEN_V1_PRIVATE'"
                        },
                        if refreshed {
                            "document.cookie.includes('client_epoch=NEW_COOKIE_PRIVATE')"
                        } else {
                            "true"
                        }
                    ),
                ),
                "/app/" => ("text/html", "<h1>Public baseline</h1>".into()),
                "/app/bundle.js" => ("text/javascript", bundle.clone()),
                "/app/worker.js" => (
                    "text/javascript",
                    "fetch('/app/worker-data').then(()=>postMessage('done')).catch(()=>{});".into(),
                ),
                "/app/sw.js" => (
                    "text/javascript",
                    "self.addEventListener('install',()=>{});".into(),
                ),
                _ => ("application/json", "{}".into()),
            };
            (200, vec![("Content-Type".into(), media.into())], body)
        });
        let registry = Registry::default();
        let mut config = config();
        config.max_bytes = 8388608;
        config.browser.max_resource_bytes = 2097152;
        config.browser.max_states = 8;
        config.browser.max_interactions = 4;
        config.browser.settle_ms = 500;
        let mut value = input(site.address.port(), "admin");
        value["role"] = json!({"name":"admin"});
        value["authorization_variable"] = json!("seed");
        value["login"] = json!([{"path":"/app/token","method":"GET","status":200,"extract":[{"variable":"seed","from":{"source":"json","pointer":"/seed"}}]}]);
        value["refresh"] = json!([{"path":"/app/refresh","method":"POST","encoding":"json","status":200,"extract":[{"variable":"seed","from":{"source":"json","pointer":"/seed"}}]}]);
        value["browser_storage"] =
            json!([{"area":"local","key":"seed","value":{"source":"variable","name":"seed"}}]);
        config.sessions = vec![create(&site, &registry, value)];
        let reports = execute(&site, &registry, &config, &|_| true);
        check(&reports, &config);
        let private = &reports[1];
        let browser = private.browser.as_ref().expect(framework);
        assert_eq!(browser.contexts.len(), 2, "{framework}: {browser:?}");
        assert_eq!(private.session.as_ref().unwrap().final_generation, 2);
        assert!(
            browser
                .states
                .iter()
                .any(|state| state.session_generation == 2
                    && state.dom_hash.is_some()
                    && state.path.as_deref() == Some("/app/client/{id}")),
            "{framework}: {browser:?}"
        );
        assert!(
            browser
                .events
                .iter()
                .any(|event| event.reason == "session_generation_changed")
        );
        assert_eq!(browser.contexts[0].outcome, "refreshed");
        assert_eq!(browser.contexts[1].generation, 2);
        let saved = serde_json::to_string(&reports).unwrap();
        for secret in ["TOKEN_V", "NEW_COOKIE_PRIVATE", "PRIVATE_SAMPLE"] {
            assert!(!saved.contains(secret), "{framework}: {secret}");
        }
        assert!(
            canary.accept().is_err(),
            "{framework}: cross-origin network escaped"
        );
        let requests = site.finish();
        assert!(
            !requests
                .iter()
                .any(|request| request.path == "/app/storage-failed"),
            "{framework}: stale client storage"
        );
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.path == "/app/storage-ok")
                .count(),
            2,
            "{framework}"
        );
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.path == "/app/refresh")
                .count(),
            1,
            "{framework}"
        );
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.path == "/app/bundle.js")
                .count(),
            2,
            "{framework}"
        );
        assert!(
            requests
                .iter()
                .filter(|request| request.method != "GET")
                .all(|request| request.path == "/app/refresh"),
            "{framework}: undeclared mutation"
        );
    }
}
