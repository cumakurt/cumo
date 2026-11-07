// SPDX-License-Identifier: AGPL-3.0-only
use crate::smoke::App;
use serde_json::{Value, json};
use std::{fs, path::Path};
pub fn run(root: &Path, binary: &Path) -> Result<(), String> {
    let directory = crate::util::Temporary::new("cumo-web-config")?;
    let mut app = App::start(binary, &directory.0)?;
    let mut config: Value = serde_json::from_slice(
        &fs::read(root.join("tests/contracts/web-config.json")).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let document = json!({"openapi":"3.1.0","paths":{"/app/users/{id}":{"get":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"integer","example":712345}}]},"post":{}}}});
    let contract = app.request(
        "POST",
        "/api/native/web-api/preview",
        json!({"format":"openapi","path":"/app/openapi.json","document":document.to_string()}),
        true,
    )?;
    assert_eq!(contract["network_requests"], 0);
    assert_eq!(contract["task_created"], false);
    assert_eq!(
        contract["catalog"]["operations"].as_array().unwrap().len(),
        2
    );
    assert!(!contract.to_string().contains("712345"));
    assert!(
        app.request("GET", "/api/state", Value::Null, true)?["tasks"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    config["browser"]["enabled"] = json!(true);
    config["browser"]["max_states"] = json!(3);
    config["browser"]["max_interactions"] = json!(1);
    config["browser"]["max_resource_bytes"] = json!(1048576);
    config["browser"]["max_cpu_seconds"] = json!(8);
    config["max_bytes"] = json!(4194304);
    config["api_catalogs"] = json!([contract["catalog"]]);
    config["api_get_discovery"] = json!(true);
    config["api_get_paths"] = json!(["/app/users/42"]);
    config["max_api_operations"] = json!(32);
    let body = json!({"name":"First-party web engine","targets":"https://127.0.0.1/app/","ports":"443","assessments":true,"nuclei":false,"advanced":{"web_scanner":config}});
    let preview = app.request("POST", "/api/scan/preview", body.clone(), true)?;
    assert_eq!(preview["queued"], false);
    assert_eq!(preview["resolved"], false);
    let task = app.request("POST", "/api/tasks", body.clone(), true)?;
    let saved = app.request("GET", "/api/state", Value::Null, true)?["tasks"][0].clone();
    assert_eq!(saved["id"], task["id"]);
    assert_eq!(saved["advanced"]["web_scanner"], config);
    assert!(saved["nuclei"].is_null());
    // A task created through the generic API inherits the normal-scan defaults,
    // which now include read-only extended protocol checks. The dedicated Web Scan
    // launcher still pins this to false because it runs its own bounded engine.
    assert_eq!(saved["advanced"]["extended_checks"], true);
    let mut invalid = body.clone();
    invalid["assessments"] = json!(false);
    assert!(
        app.request("POST", "/api/tasks", invalid, false)?
            .as_str()
            .unwrap()
            .contains("vulnerability assessment")
    );
    let mut invalid = body.clone();
    invalid["advanced"]["tcp"] = json!(false);
    assert!(
        app.request("POST", "/api/tasks", invalid, false)?
            .as_str()
            .unwrap()
            .contains("TCP")
    );
    for (key, value) in [
        ("max_pages", json!(10001)),
        ("max_requests", json!(1)),
        ("max_requests", json!(200001)),
        ("max_query_variants", json!(9)),
        ("max_retries", json!(3)),
        ("max_api_operations", json!(129)),
        ("javascript", json!(true)),
    ] {
        let mut invalid = body.clone();
        invalid["advanced"]["web_scanner"][key] = value;
        app.request("POST", "/api/scan/preview", invalid, false)?;
    }
    let mut invalid = body.clone();
    invalid["advanced"]["web_scanner"]["browser"]["max_states"] = json!(9);
    assert!(
        app.request("POST", "/api/scan/preview", invalid, false)?
            .as_str()
            .unwrap()
            .contains("Browser limits")
    );
    let mut invalid = body.clone();
    invalid["advanced"]["web_scanner"]["allow_paths"] = json!(["/app"]);
    assert!(
        app.request("POST", "/api/scan/preview", invalid, false)?
            .as_str()
            .unwrap()
            .contains("robots.txt")
    );
    let mut workflow = config.clone();
    workflow["browser"]["profile"] = json!("workflow");
    workflow["browser"]["max_states"] = json!(32);
    workflow["browser"]["max_interactions"] = json!(32);
    workflow["max_requests"] = json!(256);
    let mut workflow_body = body.clone();
    workflow_body["name"] = json!("Workflow profile");
    workflow_body["advanced"]["web_scanner"] = workflow.clone();
    assert_eq!(
        app.request("POST", "/api/scan/preview", workflow_body.clone(), true)?["resolved"],
        false
    );
    let workflow_task = app.request("POST", "/api/tasks", workflow_body.clone(), true)?;
    for (key, value) in [
        ("profile", json!("bounded")),
        ("enabled", json!(false)),
        ("max_states", json!(33)),
    ] {
        let mut invalid = workflow_body.clone();
        invalid["advanced"]["web_scanner"]["browser"][key] = value;
        app.request("POST", "/api/scan/preview", invalid, false)?;
    }
    // The current bounded request ceiling is 200000; the old 256-only assertion was stale.
    let mut expanded = workflow_body.clone();
    expanded["advanced"]["web_scanner"]["max_requests"] = json!(257);
    assert_eq!(
        app.request("POST", "/api/scan/preview", expanded, true)?["queued"],
        false
    );
    app.close()?;
    let mut app = App::start(binary, &directory.0)?;
    let state = app.request("GET", "/api/state", Value::Null, true)?;
    for (id, expected) in [(&task["id"], &config), (&workflow_task["id"], &workflow)] {
        let saved = state["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["id"] == *id)
            .unwrap();
        assert_eq!(saved["advanced"]["web_scanner"], *expected);
        assert!(saved["nuclei"].is_null());
    }
    app.close()?;
    println!(
        "Passed web scanner CLI: offline contract preview, bounded/workflow configuration, current limits, invalid scope rejection and restart"
    );
    Ok(())
}
