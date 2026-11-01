// SPDX-License-Identifier: AGPL-3.0-only
//! Typed workflows exercise real DOM actions with private runtime inputs and checkpoints.
use super::*;

fn condition(selector: &str, text: &str) -> Value {
    json!({"path":"/app/","element":{"selector":selector},"contains":{"source":"literal","value":text}})
}
fn plan() -> Value {
    json!({"initial":condition("#ready", "Ready"),"steps":[{"action":{"type":"click","element":{"selector":"#next"}},"expect":condition("#ready", "Done")} ]})
}
#[test]
fn private_journey_inputs_reject_unbounded_ambiguous_grammars_and_unbound_values() {
    let mut value = input(443, "admin");
    value["browser_journey"] = plan();
    serde_json::from_value::<Create>(value.clone())
        .unwrap()
        .validate()
        .unwrap();
    let mut invalid = Vec::new();
    for path in [
        "https://other.invalid/app",
        "/outside",
        "/app/?token=private",
        "/app/../outside",
    ] {
        let mut plan = plan();
        plan["steps"][0]["action"] = json!({"type":"navigate","path":path});
        invalid.push(plan);
    }
    for selector in ["", "#a\n#b", &"x".repeat(257)] {
        let mut plan = plan();
        plan["initial"]["element"]["selector"] = json!(selector);
        invalid.push(plan);
    }
    for action in [
        json!({"type":"javascript","script":"alert(1)"}),
        json!({"type":"fill","element":{"selector":"input"},"value":{"source":"variable","name":"unknown"}}),
    ] {
        let mut plan = plan();
        plan["steps"][0]["action"] = action;
        invalid.push(plan);
    }
    let mut empty = plan();
    empty["initial"]["contains"]["value"] = json!("");
    invalid.push(empty);
    let mut frames = plan();
    frames["initial"]["element"]["frames"] = json!(["a", "b", "c"]);
    invalid.push(frames);
    let mut shadows = plan();
    shadows["initial"]["element"]["shadow"] = json!(["a", "b", "c", "d", "e"]);
    invalid.push(shadows);
    let mut steps = plan();
    steps["steps"] = json!(vec![steps["steps"][0].clone(); 7]);
    invalid.push(steps);
    let mut marker = plan();
    marker["initial"]["fragment"] = json!("#/../bad");
    invalid.push(marker);
    for plan in invalid {
        value["browser_journey"] = plan;
        assert!(
            !serde_json::from_value::<Create>(value.clone())
                .is_ok_and(|input| input.validate().is_ok())
        );
    }
}
#[test]
#[ignore = "requires isolated Chromium, loopback peers and isolated workspace files"]
fn explicit_shadow_frame_fill_click_navigation_and_public_evidence_survive_import() {
    let site = Fixture::with_timeout(Duration::from_secs(45), |request| {
        let (media, body) = match request.path.as_str() {
            "/app/me" => ("application/json", "identity:admin"),
            "/app/" if role(request) == "admin" => (
                "text/html",
                "<button type='button' onclick=\"fetch('/app/unplanned')\">Inspect</button><iframe id='frame' src='/app/frame'></iframe>",
            ),
            "/app/frame" => (
                "text/html",
                "<section id='host'></section><script>const root=document.querySelector('#host').attachShadow({mode:'open'});root.innerHTML=`<h1 id='ready'>Ready</h1><textarea id='query'></textarea><button type='button' id='next'>Next</button>`;root.querySelector('#query').addEventListener('input',e=>root.querySelector('#ready').textContent=e.target.value);root.querySelector('#next').onclick=()=>root.querySelector('#ready').textContent='Done';</script>",
            ),
            "/app/details" => ("text/html", "<h1 id='details'>Details</h1>"),
            _ => ("text/html", "<h1>Public</h1>"),
        };
        (
            200,
            vec![("Content-Type".into(), media.into())],
            body.into(),
        )
    });
    let (store, directory) = crate::web_sessions::tests::workspace(site.address);
    let registry = store.lock().unwrap().web_sessions.clone();
    let locator =
        |selector: &str| json!({"frames":["#frame"],"shadow":["#host"],"selector":selector});
    let private_value = "JOURNEY_PRIVATE_INPUT'\"</script>${literal}\nsecond line";
    let expect = |text: &str| json!({"path":"/app/","element":locator("#ready"),"contains":{"source":"literal","value":text}});
    let mut value = input(site.address.port(), "admin");
    value["browser_journey"] = json!({"initial":expect("Ready"),"steps":[
        {"action":{"type":"fill","element":locator("#query"),"value":{"source":"literal","value":private_value}},"expect":expect(private_value)},
        {"action":{"type":"click","element":locator("#next")},"expect":expect("Done")},
        {"action":{"type":"navigate","path":"/app/details"},"expect":{"path":"/app/details","element":{"selector":"#details"},"contains":{"source":"literal","value":"Details"}}}
    ]});
    let mut config = config();
    config.browser.max_states = 8;
    config.max_depth = 4;
    config.sessions = vec![create(&site, &registry, value)];
    assert_eq!(registry.list().unwrap()[0].browser_journey_steps, 3);
    let reports = execute(&site, &registry, &config, &|binding| {
        crate::web_sessions::binding_live(&store, binding)
    });
    check(&reports, &config);
    let browser = reports[1].browser.as_ref().unwrap();
    let journey = browser.journey.as_ref().unwrap();
    assert_eq!(journey.runs[0].outcome, "complete", "{browser:?}");
    assert_eq!(journey.runs[0].checkpoints.len(), 4);
    assert!(
        journey.runs[0]
            .checkpoints
            .iter()
            .all(|point| point.outcome == "matched")
    );
    assert_eq!(browser.interactions, 2);
    let mut tampered = reports[1].clone();
    tampered
        .browser
        .as_mut()
        .unwrap()
        .journey
        .as_mut()
        .unwrap()
        .runs[0]
        .checkpoints[1]
        .state = None;
    assert!(tampered.validate().is_err());
    let mut reused = reports[1].clone();
    let points = &mut reused
        .browser
        .as_mut()
        .unwrap()
        .journey
        .as_mut()
        .unwrap()
        .runs[0]
        .checkpoints;
    points[1].state = points[0].state;
    assert!(reused.validate().is_err());
    let mut inconsistent = reports[1].clone();
    inconsistent
        .browser
        .as_mut()
        .unwrap()
        .journey
        .as_mut()
        .unwrap()
        .runs[0]
        .checkpoints[0]
        .reason = "budget".into();
    assert!(inconsistent.validate().is_err());
    {
        let mut db = store.lock().unwrap();
        db.workspace.tasks[0].assets[0].services[0]
            .fingerprint
            .web_scans = reports;
        db.save().unwrap();
    }
    let exported = crate::api::dispatch(&store, "GET", "/api/export", b"").unwrap();
    let html = crate::report::html_report(&store, "/api/report?template=technical").unwrap();
    for content in [
        exported.to_string(),
        html,
        std::fs::read_to_string(directory.join("workspace.json")).unwrap(),
    ] {
        assert!(!content.contains("JOURNEY_PRIVATE_INPUT"));
        assert!(!content.contains("#query"));
        assert!(!content.contains("PRIVATE_SAMPLE"));
    }
    let other_directory = std::env::temp_dir().join(crate::operations::id("cumo-journey-import"));
    let imported = Arc::new(std::sync::Mutex::new(
        crate::store::Store::open(&other_directory).unwrap(),
    ));
    let mut bad = exported.clone();
    bad["tasks"][0]["assets"][0]["services"][0]["fingerprint"]["web_scans"][1]["browser"]["journey"]
        ["runs"][0]["generation"] = json!(99);
    assert!(
        crate::api::dispatch(
            &imported,
            "POST",
            "/api/import",
            &serde_json::to_vec(&bad).unwrap()
        )
        .is_err()
    );
    crate::api::dispatch(
        &imported,
        "POST",
        "/api/import",
        &serde_json::to_vec(&exported).unwrap(),
    )
    .unwrap();
    let saved = crate::api::dispatch(&imported, "GET", "/api/state", b"").unwrap();
    assert_eq!(
        saved["tasks"][0]["assets"][0]["services"][0]["fingerprint"]["web_scans"][1]["browser"]["journey"]
            ["runs"][0]["outcome"],
        "complete"
    );
    drop(imported);
    drop(registry);
    drop(store);
    let restored = crate::store::Store::open(&directory).unwrap();
    assert!(restored.web_sessions.list().unwrap().is_empty());
    assert!(
        restored.workspace.tasks[0].assets[0].services[0]
            .fingerprint
            .web_scans[1]
            .validate()
            .is_ok()
    );
    drop(restored);
    std::fs::remove_dir_all(directory).unwrap();
    std::fs::remove_dir_all(other_directory).unwrap();
    assert!(
        site.finish()
            .iter()
            .all(|request| request.method == "GET" && request.path != "/app/unplanned")
    );
}

#[test]
fn journey_runtime_variable_resolution_and_aggregate_limits_fail_without_public_values() {
    let mut program = plan();
    program["steps"][0]["action"] = json!({"type":"fill","element":{"selector":"#query"},"value":{"source":"variable","name":"seed"}});
    program["steps"] = json!(vec![program["steps"][0].clone(); 6]);
    let program: crate::web_sessions::journey::Program = serde_json::from_value(program).unwrap();
    let key = "seed".to_owned();
    program
        .validate("/app", &std::collections::BTreeSet::from([&key]))
        .unwrap();
    assert!(program.resolve(&Default::default()).is_err());
    assert!(
        program
            .resolve(&std::collections::BTreeMap::from([(
                key.clone(),
                "x".repeat(8192)
            )]))
            .is_err()
    );
    let resolved = program
        .resolve(&std::collections::BTreeMap::from([(
            key,
            "PRIVATE_JOURNEY_VALUE".into(),
        )]))
        .unwrap();
    assert_eq!(resolved.steps.len(), 6);
}

#[test]
#[ignore = "requires Chromium isolation and controlled loopback HTTP peers"]
fn typed_journey_checkpoints_stop_ambiguous_failed_and_over_budget_actions() {
    for failure in [
        "ambiguous",
        "marker",
        "submit",
        "budget",
        "policy",
        "hidden",
    ] {
        let site = Fixture::with_timeout(Duration::from_secs(45), move |request| {
            let body = if request.path == "/app/me" {
                "identity:admin".into()
            } else if request.path == "/app/" && role(request) == "admin" {
                format!(
                    "<h1 id='ready' style='{}'>Ready</h1>{}<form action='/app/mutate' method='post'><button id='submit'>Submit</button></form><button type='button' id='next' onclick=\"document.querySelector('#ready').textContent='Done';fetch('/app/action')\">Next</button>",
                    if failure == "hidden" { "opacity:0" } else { "" },
                    if failure == "ambiguous" {
                        "<h1 id='ready'>Ready</h1>"
                    } else {
                        ""
                    }
                )
            } else {
                "<h1>Public</h1>".into()
            };
            (200, vec![("Content-Type".into(), "text/html".into())], body)
        });
        let registry = Registry::default();
        let mut config = config();
        if failure == "budget" {
            config.browser.max_states = 2;
        }
        if failure == "policy" {
            config.deny_paths = vec!["/app/blocked".into()];
        }
        let mut value = input(site.address.port(), "admin");
        let mut program = plan();
        if failure == "marker" {
            program["initial"]["contains"]["value"] = json!("Missing");
        }
        if failure == "submit" {
            program["steps"][0]["action"]["element"]["selector"] = json!("#submit");
        }
        if failure == "policy" {
            program["steps"][0]["expect"]["path"] = json!("/app/blocked");
        }
        value["browser_journey"] = program;
        config.sessions = vec![create(&site, &registry, value)];
        let reports = execute(&site, &registry, &config, &|_| true);
        check(&reports, &config);
        let browser = reports[1].browser.as_ref().unwrap();
        if failure == "policy" {
            assert!(browser.journey.is_none());
            assert!(browser.states.iter().all(|state| state.dom_hash.is_none()));
        } else {
            let run = &browser.journey.as_ref().unwrap().runs[0];
            assert_eq!(
                run.outcome,
                if failure == "budget" {
                    "unassessed"
                } else {
                    "failed"
                },
                "{failure}: {browser:?}"
            );
        }
        assert!(site.finish().iter().all(|request| request.method == "GET"
            && !["/app/action", "/app/mutate", "/app/blocked"].contains(&request.path.as_str())));
    }
}

#[test]
#[ignore = "requires Chromium isolation and controlled loopback HTTP peers"]
fn refresh_replays_private_journeys_from_the_initial_checkpoint_with_current_variables() {
    let mut valid = true;
    let mut refreshed = false;
    let site = Fixture::with_timeout(Duration::from_secs(45), move |request| {
        let private = role(request) == "admin";
        let seed = if refreshed {
            "admin_JOURNEY_V2_PRIVATE"
        } else {
            "admin_JOURNEY_V1_PRIVATE"
        };
        if private {
            assert_eq!(request.headers["authorization"], format!("Bearer {seed}"));
        }
        match request.path.as_str() {
            "/app/me" => (
                if valid { 200 } else { 401 },
                vec![],
                "identity:admin".into(),
            ),
            "/app/token" => (200, vec![], json!({"seed":seed}).to_string()),
            "/app/refresh" => {
                valid = true;
                refreshed = true;
                (
                    200,
                    vec![],
                    json!({"seed":"admin_JOURNEY_V2_PRIVATE"}).to_string(),
                )
            }
            "/app/expire" => {
                valid = false;
                (200, vec![], "{}".into())
            }
            "/app/" if private => (
                200,
                vec![("Content-Type".into(), "text/html".into())],
                format!(
                    "<h1 id='ready'>{seed}</h1><input id='query'><button type='button' id='next' onclick=\"document.querySelector('#ready').textContent='Done'\">Next</button><script>if(localStorage.getItem('seed')!=={expected}||localStorage.getItem('prior_context'))document.querySelector('#ready').textContent='Bad seed';localStorage.setItem('prior_context','old');document.querySelector('#query').oninput=e=>{{document.querySelector('#ready').textContent=e.target.value;if(e.target.value.includes('_V1_'))fetch('/app/expire').then(()=>fetch('/app/after-expiry'));}};</script>",
                    expected = serde_json::to_string(seed).unwrap()
                ),
            ),
            _ => (
                200,
                vec![("Content-Type".into(), "text/html".into())],
                "<h1>Public</h1>".into(),
            ),
        }
    });
    let registry = Registry::default();
    let mut value = input(site.address.port(), "admin");
    value["role"] = json!({"name":"admin"});
    value["authorization_variable"] = json!("seed");
    value["login"] = json!([{"path":"/app/token","method":"GET","status":200,"extract":[{"variable":"seed","from":{"source":"json","pointer":"/seed"}}]}]);
    value["refresh"] = json!([{"path":"/app/refresh","method":"POST","encoding":"json","status":200,"extract":[{"variable":"seed","from":{"source":"json","pointer":"/seed"}}]}]);
    value["browser_storage"] =
        json!([{"area":"local","key":"seed","value":{"source":"variable","name":"seed"}}]);
    let variable = json!({"path":"/app/","element":{"selector":"#ready"},"contains":{"source":"variable","name":"seed"}});
    value["browser_journey"] = json!({"initial":variable,"steps":[{"action":{"type":"fill","element":{"selector":"#query"},"value":{"source":"variable","name":"seed"}},"expect":variable},{"action":{"type":"click","element":{"selector":"#next"}},"expect":condition("#ready","Done")}]});
    let mut config = config();
    config.browser.max_states = 8;
    config.sessions = vec![create(&site, &registry, value)];
    let reports = execute(&site, &registry, &config, &|_| true);
    check(&reports, &config);
    let private = &reports[1];
    let browser = private.browser.as_ref().unwrap();
    let journey = browser.journey.as_ref().unwrap();
    assert_eq!(journey.runs.len(), 2, "{browser:?}");
    assert_eq!(journey.runs[0].generation, 1);
    assert_eq!(journey.runs[0].outcome, "refreshed");
    assert_eq!(
        journey.runs[0].checkpoints.last().unwrap().outcome,
        "not_assessed"
    );
    assert_eq!(journey.runs[1].generation, 2);
    assert_eq!(journey.runs[1].outcome, "complete", "{browser:?}");
    assert_eq!(journey.runs[1].checkpoints.len(), 3);
    assert!(
        journey.runs[1]
            .checkpoints
            .iter()
            .all(|point| point.outcome == "matched")
    );
    assert!(
        !serde_json::to_string(&reports)
            .unwrap()
            .contains("JOURNEY_V")
    );
    let requests = site.finish();
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.path == "/app/refresh")
            .count(),
        1
    );
    assert_eq!(
        requests
            .iter()
            .filter(|request| role(request) == "admin" && request.path == "/app/")
            .count(),
        2
    );
}

#[test]
#[ignore = "requires real React/Vue/Angular fixtures, Chromium isolation and loopback peers"]
fn real_framework_journeys_verify_explicit_clicks_and_client_route_checkpoints() {
    let fixtures =
        std::path::PathBuf::from(std::env::var_os("CUMO_WEB_FRAMEWORK_FIXTURES").expect(
            "Build tools/build-web-browser-fixtures.cjs and set CUMO_WEB_FRAMEWORK_FIXTURES",
        ));
    for framework in ["react", "vue", "angular"] {
        let bundle = std::fs::read_to_string(fixtures.join(format!("{framework}.js"))).unwrap();
        let canary = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        canary.set_nonblocking(true).unwrap();
        let outside = canary.local_addr().unwrap();
        let site = Fixture::with_timeout(Duration::from_secs(45), move |request| {
            let (media, body) = match request.path.as_str() {
                "/app/me" => ("application/json", "identity:admin".into()),
                "/app/" if role(request) == "admin" => (
                    "text/html",
                    format!(
                        "<main id='root'></main><cumo-fixture></cumo-fixture><script>globalThis.CUMO_FIXTURE_CANARY='{outside}';</script><script src='/app/bundle.js'></script>"
                    ),
                ),
                "/app/bundle.js" => ("text/javascript", bundle.clone()),
                "/app/worker.js" => (
                    "text/javascript",
                    "fetch('/app/worker-data').then(()=>postMessage('done')).catch(()=>{});".into(),
                ),
                "/app/sw.js" => (
                    "text/javascript",
                    "self.addEventListener('install',()=>{});".into(),
                ),
                _ => ("text/html", "<h1>Public</h1>".into()),
            };
            (200, vec![("Content-Type".into(), media.into())], body)
        });
        let registry = Registry::default();
        let mut config = config();
        config.max_bytes = 8388608;
        config.browser.max_resource_bytes = 2097152;
        config.browser.settle_ms = 500;
        let mut value = input(site.address.port(), "admin");
        value["browser_journey"] = json!({"initial":condition("h1","fixture 0"),"steps":[{"action":{"type":"click","element":{"selector":"button"}},"expect":{"path":"/app/client/42","element":{"selector":"h1"},"contains":{"source":"literal","value":"fixture 1"}}}]});
        config.sessions = vec![create(&site, &registry, value)];
        let reports = execute(&site, &registry, &config, &|_| true);
        check(&reports, &config);
        let browser = reports[1].browser.as_ref().unwrap();
        assert_eq!(
            browser.journey.as_ref().unwrap().runs[0].outcome,
            "complete",
            "{framework}: {browser:?}"
        );
        assert_eq!(browser.interactions, 1);
        assert!(canary.accept().is_err());
        assert!(site.finish().iter().all(|request| request.method == "GET"));
        assert!(
            !serde_json::to_string(&reports)
                .unwrap()
                .contains("PRIVATE_SAMPLE")
        );
    }
}
