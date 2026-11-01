// SPDX-License-Identifier: AGPL-3.0-only
//! A refreshed renderer inherits the original monotonic session lifetime.
use super::*;

#[test]
#[ignore = "requires Chromium isolation, loopback peers and a bounded expiry pause"]
fn pause_after_refresh_does_not_renew_the_session_or_accept_a_new_generation_dom() {
    let pause = Arc::new(AtomicBool::new(false));
    let peer = pause.clone();
    let mut valid = true;
    let mut refreshed = false;
    let site = Fixture::with_timeout(Duration::from_secs(30), move |request| {
        let private = role(request) == "admin";
        let path = request.path.as_str();
        if path == "/app/me" {
            return (
                if valid { 200 } else { 401 },
                vec![],
                "identity:admin".into(),
            );
        }
        if path == "/app/refresh" {
            refreshed = true;
            valid = true;
            return (200, vec![], "{}".into());
        }
        if private && path == "/app/expire" {
            valid = false;
        }
        let body = if path == "/app/" {
            if private {
                if refreshed {
                    peer.store(true, Ordering::Release);
                    "<h1>Fresh private document</h1><script>for(;;){}</script>"
                } else {
                    "<script>fetch('/app/expire').then(()=>fetch('/app/next'));</script>"
                }
            } else {
                "<h1>Public</h1>"
            }
        } else {
            "{}"
        };
        (
            200,
            vec![("Content-Type".into(), "text/html".into())],
            body.into(),
        )
    });
    let registry = Registry::default();
    let mut config = config();
    let mut value = input(site.address.port(), "admin");
    value["ttl_seconds"] = json!(15);
    value["refresh"] =
        json!([{"path":"/app/refresh","method":"POST","encoding":"json","status":200}]);
    config.sessions = vec![create(&site, &registry, value)];
    // Starting after creation makes this pause cross the entry's original 15-second TTL.
    let started = Instant::now();
    let before = registry.list().unwrap().remove(0);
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
            if !paused && pause.load(Ordering::Acquire) {
                paused = true;
                std::thread::sleep(Duration::from_secs(16).saturating_sub(started.elapsed()));
            }
            true
        },
    );
    check(&reports, &config);
    assert!(
        paused,
        "The fresh renderer never reached its paused collection"
    );
    assert!(started.elapsed() < Duration::from_secs(25));
    let private = &reports[1];
    let browser = private.browser.as_ref().unwrap();
    assert_eq!(browser.contexts.len(), 2);
    assert_eq!(browser.contexts[0].outcome, "refreshed");
    assert_eq!(browser.contexts[1].generation, 2);
    assert!(browser.states.iter().all(|state| state.dom_hash.is_none()));
    assert_eq!(private.session.as_ref().unwrap().final_generation, 2);
    assert_ne!(private.session.as_ref().unwrap().state, "observed");
    let after = registry.list().unwrap().remove(0);
    assert_eq!(before.expires_at, after.expires_at);
    assert_eq!(after.state, "expired");
    assert_eq!(
        site.finish()
            .iter()
            .filter(|request| request.path == "/app/refresh")
            .count(),
        1
    );
}
