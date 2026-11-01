// SPDX-License-Identifier: AGPL-3.0-only
use super::m2_tests::{Reply, Site, config, text};
use super::*;
use serde_json::{Value, json};
fn preview(format: &str, path: &str, document: &str) -> contracts::Catalog {
    contracts::preview(contracts::Preview {
        format: format.into(),
        path: path.into(),
        document: document.into(),
    })
    .unwrap()
}
fn openapi(paths: Value) -> contracts::Catalog {
    preview(
        "openapi",
        "/openapi.json",
        &json!({"openapi":"3.1.0","paths":paths}).to_string(),
    )
}
fn row<'a>(report: &'a Report, path: &str) -> &'a inventory::Observation {
    report
        .api
        .operations
        .iter()
        .find(|row| row.declaration.path == path && row.declaration.method == "GET")
        .unwrap()
}
#[test]
fn openapi_inventories_all_methods_schema_summaries_and_discards_values() {
    let catalog = openapi(
        json!({"/users/{id}":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"$ref":"#/components/schemas/Id"}}],"get":{}},"/create":{"post":{"requestBody":{"required":true,"content":{"application/json":{"schema":{"type":"object","properties":{"code":{"type":"string","minLength":2,"maxLength":12,"enum":["PRIVATE_SAMPLE"],"example":"PRIVATE_SAMPLE","pattern":"PRIVATE_SAMPLE"}}}}}}}}}),
    );
    assert_eq!(catalog.operations.len(), 2);
    let create = catalog
        .operations
        .iter()
        .find(|op| op.method == "POST")
        .unwrap();
    assert!(create.requires_body);
    assert_eq!(create.content_types, vec!["application/json"]);
    assert_eq!(create.inputs[0].schema.enum_count, 1);
    assert!(create.inputs[0].schema.pattern_present);
    assert_eq!(create.inputs[0].schema.min_length, Some(2));
    assert!(
        !serde_json::to_string(&catalog)
            .unwrap()
            .contains("PRIVATE_SAMPLE")
    );
    assert_eq!(catalog.blocked_refs, 1);
    catalog.validate().unwrap();
}
#[test]
fn swagger_base_path_local_refs_and_security_overrides_share_existing_importer() {
    let spec = json!({"swagger":"2.0","basePath":"/api","security":[{"bearer":[]}],"parameters":{"q":{"name":"q","in":"query","type":"integer","default":42}},"paths":{"/private":{"get":{}},"/public":{"get":{"security":[],"parameters":[{"$ref":"#/parameters/q"}]}},"/needs":{"get":{"parameters":[{"name":"q","in":"query","type":"integer","required":true}]}},"/write":{"post":{}}}});
    let catalog = contracts::openapi(&spec, "/schema").unwrap();
    assert_eq!(catalog.operations.len(), 4);
    let routes = crate::web_assessment::import_routes(&spec).unwrap();
    assert_eq!(routes.len(), 2);
    assert_eq!(routes[0].path, "/api/private");
    assert_eq!(routes[0].denied_roles, vec!["anonymous"]);
    assert_eq!(routes[1].path, "/api/public");
    assert!(routes[1].denied_roles.is_empty());
}
#[test]
fn ambiguous_cyclic_and_remote_references_never_establish_eligible_definitions() {
    let catalog=preview("openapi","/schema",&json!({"openapi":"3.1.0","components":{"parameters":{"cycle":{"$ref":"#/components/parameters/cycle"}}},"paths":{"/cycle":{"get":{"parameters":[{"$ref":"#/components/parameters/cycle"}]}},"/remote":{"$ref":"https://external.invalid/spec"},"/invalid":{"get":{"$ref":"https://external.invalid/op"}},"/bad-required":{"get":{"parameters":[{"name":"q","in":"query","required":"false","schema":{"type":"string"}}]}}}}).to_string());
    assert_eq!(catalog.blocked_refs, 3);
    assert!(catalog.operations.iter().all(|op| !op.complete));
    assert!(
        !serde_json::to_string(&catalog)
            .unwrap()
            .contains("external.invalid")
    );
    assert!(
        contracts::preview(contracts::Preview {
            format: "openapi".into(),
            path: "/schema".into(),
            document: r#"{"openapi":"3.1.0","paths":{},"paths":{}}"#.into()
        })
        .is_err()
    );
}
#[test]
fn graphql_introspection_inventory_keeps_wrappers_but_discards_default_literals() {
    let catalog=preview("graphql_introspection","/graphql",&json!({"data":{"__schema":{"queryType":{"name":"Query"},"mutationType":{"name":"Mutation"},"types":[{"name":"Query","kind":"OBJECT","fields":[{"name":"user","args":[{"name":"id","defaultValue":"\"PRIVATE_SAMPLE\"","type":{"kind":"NON_NULL","ofType":{"kind":"SCALAR","name":"ID"}}}]}]},{"name":"Mutation","kind":"OBJECT","fields":[{"name":"create","args":[]}]}]}}}).to_string());
    assert_eq!(catalog.operations.len(), 2);
    let user = catalog
        .operations
        .iter()
        .find(|op| op.name == "user")
        .unwrap();
    assert_eq!(user.inputs[0].schema.format, "ID!");
    assert!(!user.inputs[0].required);
    assert!(
        !serde_json::to_string(&catalog)
            .unwrap()
            .contains("PRIVATE_SAMPLE")
    );
}
#[test]
fn graphql_sdl_unicode_descriptions_types_and_unsupported_extensions_are_bounded() {
    let catalog = preview(
        "graphql_sdl",
        "/graphql",
        "\"\"\"Açıklama 日本語\"\"\" type Query { user(id: ID!, tags: [String!] = [\"PRIVATE_SAMPLE\"]): User } type User { id: ID! } type Mutation { create(name: String!): User }",
    );
    assert_eq!(catalog.operations.len(), 2);
    let user = catalog
        .operations
        .iter()
        .find(|op| op.name == "user")
        .unwrap();
    assert!(user.inputs[0].required);
    assert_eq!(user.inputs[1].schema.kind, "array");
    assert!(
        !serde_json::to_string(&catalog)
            .unwrap()
            .contains("PRIVATE_SAMPLE")
    );
    for document in [
        "extend type Query { x: String }",
        "schema { query: Query } input Query { x: String }",
        "schema { query: Query } schema { query: Query } type Query { x: String }",
        "type Query { x: String x: String }",
    ] {
        assert!(
            contracts::preview(contracts::Preview {
                format: "graphql_sdl".into(),
                path: "/graphql".into(),
                document: document.into()
            })
            .is_err(),
            "{document}"
        );
    }
}
#[test]
fn wsdl_namespace_interfaces_and_imports_do_not_create_network_bindings() {
    let document = r#"<w:definitions xmlns:w="http://schemas.xmlsoap.org/wsdl/" xmlns:t="urn:test" xmlns:x="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:test"><w:import location="https://external.invalid/remote.wsdl"/><w:message name="Request"><w:part name="id" type="x:int"/></w:message><w:portType name="Service"><w:operation name="lookup"><w:input message="t:Request"/></w:operation></w:portType><w:service name="Service"><w:port name="port"><address location="https://external.invalid/soap"/></w:port></w:service></w:definitions>"#;
    let catalog = preview("wsdl", "/service.wsdl", document);
    assert_eq!(catalog.operations.len(), 1);
    assert_eq!(catalog.blocked_refs, 1);
    assert_eq!(catalog.operations[0].server_kind, "unresolved");
    assert_eq!(catalog.operations[0].inputs[0].schema.kind, "integer");
    assert!(
        !serde_json::to_string(&catalog)
            .unwrap()
            .contains("external.invalid")
    );
    let v2 = preview(
        "wsdl",
        "/service.wsdl",
        r#"<description xmlns="http://www.w3.org/ns/wsdl" targetNamespace="urn:test"><interface name="Service"><operation name="lookup"><input element="data"/></operation></interface></description>"#,
    );
    assert_eq!(v2.dialect, "wsdl-2");
    assert!(!v2.operations[0].complete);
    for bad in [
        "<!DOCTYPE x SYSTEM 'file:///etc/passwd'><definitions/>",
        "<definitions><portType/></definitions>",
    ] {
        assert!(
            contracts::preview(contracts::Preview {
                format: "wsdl".into(),
                path: "/soap".into(),
                document: bad.into()
            })
            .is_err()
        );
    }
}
#[test]
fn openrpc_is_declarative_and_jsonrpc_responses_are_not_method_catalogs() {
    let catalog = preview(
        "openrpc",
        "/rpc",
        r#"{"openrpc":"1.3.2","methods":[{"name":"lookup","params":[{"name":"id","required":true,"schema":{"type":"integer","minimum":1,"default":712345}}]}]}"#,
    );
    assert_eq!(catalog.operations[0].protocol, "jsonrpc");
    assert!(catalog.operations[0].inputs[0].required);
    assert!(!serde_json::to_string(&catalog).unwrap().contains("712345"));
    assert!(
        contracts::detect(
            br#"{"jsonrpc":"2.0","result":{},"id":1}"#,
            "/rpc",
            "application/json"
        )
        .is_none()
    );
}
#[test]
fn imported_contracts_are_passive_until_get_discovery_is_selected() {
    let catalog = openapi(json!({"/users":{"get":{},"post":{}}}));
    let site = Site::new(|_, _| text("response"));
    let mut config = config();
    config.api_catalogs = vec![catalog];
    let report = site.run("/", &config);
    report.validate().unwrap();
    assert_eq!(report.requests, 1);
    assert_eq!(report.api.operations.len(), 2);
    assert!(
        report
            .api
            .operations
            .iter()
            .all(|row| row.state == "not_assessed")
    );
    assert_eq!(site.finish(), vec!["/"]);
}
#[test]
fn explicit_get_discovery_binds_only_operator_paths_and_blocks_other_surfaces() {
    let catalog = openapi(
        json!({"/api/public":{"get":{}},"/api/users/{id}":{"get":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"integer","example":555}}]}},"/api/protected":{"get":{"security":[{"bearer":[]}]}},"/api/query":{"get":{"parameters":[{"name":"id","in":"query","required":true,"schema":{"type":"integer","default":555}}]}},"/api/write":{"post":{}},"/outside":{"get":{}},"/api/logout":{"get":{}},"/api/external":{"get":{"servers":[{"url":"https://external.invalid"}]}}}),
    );
    let site = Site::new(|_, _| text("response"));
    let mut config = config();
    config.api_catalogs = vec![catalog];
    config.api_get_discovery = true;
    config.api_get_paths = vec!["/api/users/42".into()];
    let report = site.run("/api", &config);
    report.validate().unwrap();
    assert_eq!(row(&report, "/api/public").state, "response_observed");
    assert_eq!(row(&report, "/api/users/{id}").status_code, Some(200));
    assert_eq!(
        row(&report, "/api/protected").reason,
        "protected_or_unknown_security"
    );
    assert_eq!(row(&report, "/api/query").reason, "required_input_unbound");
    assert_eq!(row(&report, "/outside").reason, "scope_or_path_policy");
    assert_eq!(row(&report, "/api/external").reason, "server_out_of_scope");
    let paths = site.finish();
    assert_eq!(paths.len(), 3);
    assert!(paths.contains(&"/api/users/42".into()));
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("/api/users/42")
    );
    let mut service: crate::model::Service = serde_json::from_value(
        json!({"port":80,"protocol":"TCP","name":"HTTP","basis":"observed","evidence":"fixture"}),
    )
    .unwrap();
    service.fingerprint.web_scans.push(report);
    assert!(
        findings("localhost", &service)
            .iter()
            .all(|finding| finding.finding_type == "web_policy_indicator")
    );
}
#[test]
fn fetched_contract_inventory_and_scoped_get_observations_round_trip() {
    let site = Site::new(|path, _| {
        if path == "/schema" {
            Reply {
                status: 200,
                headers: "Content-Type: application/json\r\n".into(),
                body: r#"{"openapi":"3.1.0","paths":{"/users":{"get":{},"delete":{}}}}"#.into(),
            }
        } else {
            text("response")
        }
    });
    let mut config = config();
    config.api_get_discovery = true;
    // Unrestricted origin traversal for this fixture only; restricted /schema must exclude /users.
    let report = run(
        Endpoint {
            address: site.address(),
            host: "localhost",
            tls: false,
            interface: "",
        },
        "/schema",
        false,
        "",
        &config,
        &mut || true,
    );
    report.validate().unwrap();
    assert_eq!(row(&report, "/users").state, "response_observed");
    assert!(
        report
            .api
            .operations
            .iter()
            .any(|row| row.declaration.method == "DELETE" && row.state == "not_assessed")
    );
    let restored: Report = serde_json::from_value(serde_json::to_value(&report).unwrap()).unwrap();
    restored.validate().unwrap();
    assert_eq!(site.finish(), vec!["/schema", "/users"]);
}
#[test]
fn conflicting_contracts_block_queued_api_gets_and_api_frontiers_do_not_resume_blindly() {
    let first = openapi(json!({"/users":{"get":{}}}));
    let second = openapi(json!({"/users":{"get":{"security":[{"bearer":[]}]}}}));
    let site = Site::new(|_, _| text("response"));
    let mut config = config();
    config.api_get_discovery = true;
    config.api_catalogs = vec![first.clone(), second];
    let report = site.run("/", &config);
    report.validate().unwrap();
    assert_eq!(row(&report, "/users").reason, "conflicting_declarations");
    assert_eq!(site.finish(), vec!["/"]);
    let site = Site::new(|_, _| text("response"));
    config.api_catalogs = vec![first];
    config.max_pages = 1;
    let report = site.run("/", &config);
    report.validate().unwrap();
    assert_eq!(row(&report, "/users").reason, "frontier_or_budget");
    assert_eq!(report.coverage.checkpoint_omitted, 1);
    assert!(report.checkpoint.is_none());
    assert_eq!(site.finish(), vec!["/"]);
}
#[test]
fn robots_and_run_limits_apply_to_api_discovery() {
    let site = Site::new(|path, _| {
        if path == "/robots.txt" {
            text("User-agent: Cumo\nDisallow: /private\n")
        } else {
            text("response")
        }
    });
    let mut config = config();
    config.discover_robots = true;
    config.api_get_discovery = true;
    config.api_catalogs = vec![openapi(json!({"/private":{"get":{}},"/public":{"get":{}}}))];
    let report = site.run("/", &config);
    report.validate().unwrap();
    assert_eq!(row(&report, "/private").reason, "robots_excluded");
    assert_eq!(row(&report, "/public").status_code, Some(200));
    let paths = site.finish();
    assert!(!paths.contains(&"/private".into()));
    assert_eq!(paths[0], "/robots.txt");
}
#[test]
fn offline_preview_endpoint_does_not_lock_mutate_or_queue_workspace() {
    use std::sync::{Arc, Mutex};
    let directory = std::env::temp_dir().join(crate::operations::id("api-contract-preview"));
    let store = Arc::new(Mutex::new(crate::store::Store::open(&directory).unwrap()));
    let before = serde_json::to_value(&store.lock().unwrap().workspace).unwrap();
    // Holding the store lock proves preview is a pure parser path.
    let _guard = store.lock().unwrap();
    let result=crate::api::dispatch(&store,"POST","/api/native/web-api/preview",&serde_json::to_vec(&json!({"format":"openapi","path":"/schema","document":"{\"openapi\":\"3.1.0\",\"paths\":{\"/users\":{\"get\":{}}}}"})).unwrap()).unwrap();
    assert_eq!(result["network_requests"], 0);
    assert_eq!(result["task_created"], false);
    drop(_guard);
    assert_eq!(
        serde_json::to_value(&store.lock().unwrap().workspace).unwrap(),
        before
    );
    std::fs::remove_dir_all(directory).unwrap();
}
#[test]
fn catalog_and_inventory_limits_fail_closed_and_legacy_config_defaults_remain_valid() {
    let config: Config = serde_json::from_value(json!({"enabled":true})).unwrap();
    config.validate().unwrap();
    assert!(!config.api_get_discovery);
    assert_eq!(config.max_api_operations, 64);
    let mut paths = serde_json::Map::new();
    for index in 0..70 {
        paths.insert(format!("/v{index}"), json!({"get":{}}));
    }
    let catalog = openapi(Value::Object(paths));
    assert_eq!(catalog.operations.len(), 64);
    assert_eq!(catalog.omitted, 6);
    let mut bad = catalog.clone();
    bad.operations[0].inputs.push(contracts::Input {
        name: "name".into(),
        location: "query".into(),
        required: false,
        schema: contracts::Schema {
            kind: "unknown".into(),
            enum_count: usize::MAX,
            ..Default::default()
        },
    });
    assert!(bad.validate().is_err());
    assert!(
        contracts::preview(contracts::Preview {
            format: "openapi".into(),
            path: "/schema".into(),
            document: " ".repeat(32769)
        })
        .is_err()
    );
}

#[test]
fn multiple_template_bindings_preserve_partial_coverage_without_overwriting_observations() {
    let catalog = openapi(
        json!({"/users/{id}":{"get":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"integer"}}]}}}),
    );
    let site = Site::new(|_, _| text("response"));
    let mut config = config();
    config.api_catalogs = vec![catalog];
    config.api_get_discovery = true;
    config.api_get_paths = vec!["/users/41".into(), "/users/42".into()];
    config.max_pages = 2;
    let report = site.run("/", &config);
    report.validate().unwrap();
    let item = row(&report, "/users/{id}");
    assert_eq!(item.bindings.len(), 2);
    assert_eq!(item.state, "response_observed");
    assert_eq!(item.reason, "partial_response");
    assert_eq!(
        item.bindings
            .iter()
            .filter(|binding| binding.status_code == Some(200))
            .count(),
        1
    );
    assert_eq!(
        item.bindings
            .iter()
            .filter(|binding| binding.reason == "frontier_or_budget")
            .count(),
        1
    );
    let mut invalid = report.clone();
    invalid.api.operations[0].bindings[0].status_code = Some(201);
    assert!(invalid.validate().is_err());
    assert_eq!(site.finish(), vec!["/", "/users/41"]);
}
#[test]
fn imported_catalog_and_api_observations_survive_export_import_and_reload() {
    use std::sync::{Arc, Mutex};
    let site = Site::new(|_, _| text("response"));
    let mut config = config();
    config.api_get_discovery = true;
    config.api_catalogs = vec![openapi(json!({"/users":{"get":{},"post":{}}}))];
    let report = site.run("/", &config);
    report.validate().unwrap();
    site.finish();
    let directory = std::env::temp_dir().join(crate::operations::id("cumo-api-inventory"));
    let imported_directory = std::env::temp_dir().join(crate::operations::id("cumo-api-import"));
    let store = Arc::new(Mutex::new(crate::store::Store::open(&directory).unwrap()));
    let imported = Arc::new(Mutex::new(
        crate::store::Store::open(&imported_directory).unwrap(),
    ));
    let task=crate::api::dispatch(&store,"POST","/api/tasks",&serde_json::to_vec(&json!({"name":"API inventory","targets":"localhost","ports":"80","assessments":true,"nuclei":false,"advanced":{"web_scanner":config}})).unwrap()).unwrap();
    {
        let mut db = store.lock().unwrap();
        let task = db
            .workspace
            .tasks
            .iter_mut()
            .find(|old| old.id == task["id"].as_str().unwrap())
            .unwrap();
        task.status = "completed".into();
        let mut service:crate::model::Service=serde_json::from_value(json!({"port":80,"protocol":"TCP","name":"HTTP","basis":"observed","evidence":"fixture"})).unwrap();
        service.fingerprint.web_scans.push(report);
        task.assets.push(crate::model::Asset {
            host: "localhost".into(),
            services: vec![service],
            notes: String::new(),
            tags: String::new(),
            discovery: Default::default(),
        });
        db.save().unwrap();
    }
    let exported = crate::api::dispatch(&store, "GET", "/api/export", b"").unwrap();
    crate::api::dispatch(
        &imported,
        "POST",
        "/api/import",
        &serde_json::to_vec(&exported).unwrap(),
    )
    .unwrap();
    let html = crate::report::html_report(&store, "/api/report?template=technical").unwrap();
    assert!(html.contains("response_observed"));
    assert!(html.contains("method_not_get"));
    drop(store);
    let restored = crate::store::Store::open(&directory).unwrap();
    let task = &restored.workspace.tasks[0];
    assert_eq!(
        task.advanced.web_scanner.api_catalogs[0].operations.len(),
        2
    );
    let report = &task.assets[0].services[0].fingerprint.web_scans[0];
    report.validate().unwrap();
    assert_eq!(row(report, "/users").status_code, Some(200));
    drop(restored);
    drop(imported);
    std::fs::remove_dir_all(directory).unwrap();
    std::fs::remove_dir_all(imported_directory).unwrap();
}

#[test]
fn contract_collection_limits_support_full_declared_inventory_without_changing_wire_metadata_limits()
 {
    let mut paths = serde_json::Map::new();
    for index in 0..150 {
        paths.insert(format!("/route{index}"), json!({"get":{}}));
    }
    let source = json!({"openapi":"3.1.0","paths":paths}).to_string();
    let catalog = preview("openapi", "/schema", &source);
    assert_eq!(catalog.operations.len(), 64);
    assert_eq!(catalog.omitted, 86);
    assert!(crate::native_metadata::json(source.as_bytes()).is_err());
    let mut large = json!({"openapi":"3.1.0","paths":{"/users":{"get":{}}}});
    large["description"] = json!("x".repeat(33000));
    let directory = std::env::temp_dir().join(crate::operations::id("cumo-role-contract"));
    let store = std::sync::Arc::new(std::sync::Mutex::new(
        crate::store::Store::open(&directory).unwrap(),
    ));
    let result = crate::api::dispatch(
        &store,
        "POST",
        "/api/detection/openapi/preview",
        &serde_json::to_vec(&large).unwrap(),
    )
    .unwrap();
    assert_eq!(result["routes"][0]["path"], "/users");
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn openapi_32_query_and_extension_methods_are_inventoried_but_never_executed() {
    let catalog=preview("openapi","/schema",&json!({"openapi":"3.2.0","paths":{"/search":{"query":{"requestBody":{"content":{"application/json":{"schema":{"type":"object"}}}}},"additionalOperations":{"COPY":{},"REPORT":{}},"get":{"parameters":[{"name":"filters","in":"querystring","required":true,"content":{"application/json":{"schema":{"type":"object"}}}}]}}}}).to_string());
    assert_eq!(catalog.operations.len(), 4);
    assert!(catalog.operations.iter().any(|op| op.method == "QUERY"));
    assert!(catalog.operations.iter().any(|op| op.method == "COPY"));
    let site = Site::new(|_, _| text("response"));
    let mut config = config();
    config.api_get_discovery = true;
    config.api_catalogs = vec![catalog];
    let report = site.run("/", &config);
    report.validate().unwrap();
    assert!(
        report
            .api
            .operations
            .iter()
            .all(|row| row.state == "not_assessed")
    );
    assert_eq!(site.finish(), vec!["/"]);
}
