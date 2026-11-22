// SPDX-License-Identifier: AGPL-3.0-only
//! Declared long programs share explicit resource caps without starving later roles.
use super::*;
use crate::web_scanner::browser::Profile;

fn workflow() -> Config {
    let mut config = config();
    config.browser.profile = Profile::Workflow;
    config.max_requests = 256;
    config.max_pages = 32;
    config.max_depth = 0;
    config.browser.max_states = 32;
    config.browser.max_interactions = 32;
    config.browser.max_events = 256;
    config.browser.max_cpu_seconds = 20;
    config.browser.settle_ms = 100;
    config
}
fn condition(path: &str, text: &str) -> Value {
    json!({"path":path,"element":{"selector":"#ready"},"contains":{"source":"literal","value":text}})
}
fn private_role(request: &Request) -> &str {
    request
        .headers
        .get("authorization")
        .and_then(|value| value.strip_prefix("Bearer "))
        .and_then(|value| value.strip_suffix("_PRIVATE_SAMPLE"))
        .unwrap_or("anonymous")
}
#[test]
fn explicit_workflow_caps_require_browser_mode_and_preserve_legacy_bounded_serialization() {
    let _serial = crate::chromium::serial_test_guard();
    let mut config = workflow();
    config.validate().unwrap();
    let serialized = serde_json::to_value(&config).unwrap();
    assert_eq!(serialized["browser"]["profile"], "workflow");
    let legacy = serde_json::to_value(super::config()).unwrap();
    assert!(legacy["browser"].get("profile").is_none());
    for key in ["max_states", "max_interactions"] {
        let mut invalid = serialized.clone();
        invalid["browser"][key] = json!(33);
        assert!(
            serde_json::from_value::<Config>(invalid)
                .unwrap()
                .validate()
                .is_err()
        );
    }
    config.max_requests = crate::web_scanner::MAX_REQUESTS_CEILING + 1;
    assert!(config.validate().is_err());
    config.max_requests = crate::web_scanner::MAX_REQUESTS_CEILING;
    config.browser.enabled = false;
    assert!(config.validate().is_err());
    config.browser.enabled = true;
    config.browser.profile = Profile::Bounded;
    assert!(config.validate().is_err());
    assert!(serde_json::from_str::<Profile>("\"unbounded\"").is_err());
}

#[test]
fn unequal_multi_role_workflows_reserve_known_requests_states_and_interactions_without_coercion() {
    let _serial = crate::chromium::serial_test_guard();
    for short in [false, true] {
        let site = Fixture::with_timeout(Duration::from_secs(45), |request| {
            let role = private_role(request);
            let (media, body) = if request.path == "/app/me" {
                ("application/json", format!("identity:{role}"))
            } else if request.path == "/app/" && role != "anonymous" {
                (
                    "text/html",
                    format!(
                        "<h1 id='ready'>{role}_0</h1><input id='field'><script>document.querySelector('#field').oninput=e=>document.querySelector('#ready').textContent=e.target.value;</script>"
                    ),
                )
            } else {
                ("text/html", "<h1>Public</h1>".into())
            };
            (200, vec![("Content-Type".into(), media.into())], body)
        });
        let registry = Registry::default();
        let mut config = workflow();
        config.browser.max_states = if short { 10 } else { 16 };
        config.browser.max_interactions = 12;
        config.max_requests = 91;
        for (role, count) in [("admin", 6), ("viewer", 1), ("editor", 5)] {
            let mut value = input(site.address.port(), role);
            let steps:Vec<_> = (1..=count).map(|index| {
                let private = format!("{role}_{index}_WF_PRIVATE");
                json!({"action":{"type":"fill","element":{"selector":"#field"},"value":{"source":"literal","value":private}},"expect":condition("/app/", &private)})
            }).collect();
            value["browser_journey"] =
                json!({"initial":condition("/app/",&format!("{role}_0")),"steps":steps});
            config.sessions.push(create(&site, &registry, value));
        }
        config.validate().unwrap();
        let before = serde_json::to_value(&config).unwrap();
        let metadata = registry.list().unwrap();
        for session in &metadata {
            assert_eq!(
                session.browser_journey_min_requests,
                6 + session.browser_journey_steps * 6
            );
        }
        let reports = execute(&site, &registry, &config, &|_| true);
        check(&reports, &config);
        assert_eq!(reports.len(), 4);
        assert_eq!(serde_json::to_value(&config).unwrap(), before);
        let runs: Vec<_> = reports[1..]
            .iter()
            .map(|report| {
                &report
                    .browser
                    .as_ref()
                    .unwrap()
                    .journey
                    .as_ref()
                    .unwrap()
                    .runs[0]
            })
            .collect();
        if short {
            assert_eq!(runs[0].outcome, "unassessed", "{reports:?}");
            assert_eq!(runs[1].outcome, "complete", "{reports:?}");
            assert_eq!(runs[2].outcome, "unassessed", "{reports:?}");
        } else {
            assert!(
                runs.iter().all(|run| run.outcome == "complete"),
                "{reports:?}"
            );
            assert_eq!(
                reports.iter().map(|report| report.requests).sum::<usize>(),
                91
            );
            assert_eq!(
                reports
                    .iter()
                    .map(|report| report.browser.as_ref().unwrap().states.len())
                    .sum::<usize>(),
                16
            );
            assert_eq!(
                reports
                    .iter()
                    .map(|report| report.browser.as_ref().unwrap().interactions)
                    .sum::<usize>(),
                12
            );
        }
        for report in &reports {
            assert_eq!(report.browser.as_ref().unwrap().profile, Profile::Workflow);
        }
        assert!(
            !serde_json::to_string(&reports)
                .unwrap()
                .contains("WF_PRIVATE")
        );
        assert!(site.finish().iter().all(|request| request.method == "GET"));
    }
}

#[test]
fn workflow_refresh_replay_keeps_more_than_eight_states_and_profile_evidence_within_one_budget() {
    let _serial = crate::chromium::serial_test_guard();
    let mut valid = true;
    let mut refreshed = false;
    let site = Fixture::with_timeout(Duration::from_secs(45), move |request| {
        let seed = if refreshed {
            "admin_WF_V2_PRIVATE"
        } else {
            "admin_WF_V1_PRIVATE"
        };
        match request.path.as_str() {
            "/app/me" => (
                if valid { 200 } else { 401 },
                vec![],
                "identity:admin".into(),
            ),
            "/app/token" => (200, vec![], json!({"seed":seed}).to_string()),
            "/app/refresh" => {
                assert_eq!(request.method, "POST");
                valid = true;
                refreshed = true;
                (
                    200,
                    vec![],
                    json!({"seed":"admin_WF_V2_PRIVATE"}).to_string(),
                )
            }
            "/app/" if role(request) == "admin" => (
                200,
                vec![("Content-Type".into(), "text/html".into())],
                format!(
                    "<h1 id='ready'>{seed}</h1><input id='field'><script>document.querySelector('#field').oninput=e=>document.querySelector('#ready').textContent=e.target.value;</script>"
                ),
            ),
            "/app/finish" => {
                if !refreshed {
                    valid = false;
                }
                (
                    200,
                    vec![("Content-Type".into(), "text/html".into())],
                    format!("<h1 id='ready'>{seed}</h1>"),
                )
            }
            _ => (
                200,
                vec![("Content-Type".into(), "text/html".into())],
                "<h1>Public</h1>".into(),
            ),
        }
    });
    let registry = Registry::default();
    let mut config = workflow();
    let mut value = input(site.address.port(), "admin");
    value["role"] = json!({"name":"admin"});
    value["authorization_variable"] = json!("seed");
    value["login"] = json!([{"path":"/app/token","method":"GET","status":200,"extract":[{"variable":"seed","from":{"source":"json","pointer":"/seed"}}]}]);
    value["refresh"] = json!([{"path":"/app/refresh","method":"POST","encoding":"json","status":200,"extract":[{"variable":"seed","from":{"source":"json","pointer":"/seed"}}]}]);
    let variable = |path: &str| json!({"path":path,"element":{"selector":"#ready"},"contains":{"source":"variable","name":"seed"}});
    let mut steps:Vec<_>=(0..5).map(|_|json!({"action":{"type":"fill","element":{"selector":"#field"},"value":{"source":"variable","name":"seed"}},"expect":variable("/app/")})).collect();
    steps.push(
        json!({"action":{"type":"navigate","path":"/app/finish"},"expect":variable("/app/finish")}),
    );
    value["browser_journey"] = json!({"initial":variable("/app/"),"steps":steps});
    config.sessions = vec![create(&site, &registry, value)];
    let reports = execute(&site, &registry, &config, &|_| true);
    check(&reports, &config);
    let private = &reports[1];
    let browser = private.browser.as_ref().unwrap();
    assert!(private.requests > 64);
    assert_eq!(browser.states.len(), 14, "{private:?}");
    assert_eq!(
        browser.journey.as_ref().unwrap().runs[0].outcome,
        "refreshed"
    );
    assert_eq!(
        browser.journey.as_ref().unwrap().runs[1].outcome,
        "complete"
    );
    assert_eq!(browser.states.last().unwrap().sequence, 14);
    assert_eq!(browser.contexts[1].first_state, 8);
    let mut wrong = private.clone();
    wrong.browser.as_mut().unwrap().profile = Profile::Bounded;
    assert!(wrong.validate().is_err());
    let restored: Report = serde_json::from_value(serde_json::to_value(private).unwrap()).unwrap();
    restored.validate().unwrap();
    assert!(!serde_json::to_string(&reports).unwrap().contains("WF_V"));
    assert_eq!(
        site.finish()
            .iter()
            .filter(|request| request.path == "/app/refresh")
            .count(),
        1
    );
}
