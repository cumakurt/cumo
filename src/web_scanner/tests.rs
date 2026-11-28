// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};
struct Server {
    address: std::net::SocketAddr,
    done: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<Vec<String>>>,
}
impl Server {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let stop = done.clone();
        let worker = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut paths = Vec::new();
            while !stop.load(Ordering::Acquire) && Instant::now() < deadline {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                let mut bytes = Vec::new();
                while bytes.len() < 4096 && !bytes.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    if stream.read(&mut byte).unwrap_or(0) == 0 {
                        break;
                    }
                    bytes.extend(byte);
                }
                let request = String::from_utf8(bytes).unwrap();
                let path = request
                    .lines()
                    .next()
                    .unwrap()
                    .split_whitespace()
                    .nth(1)
                    .unwrap()
                    .to_owned();
                paths.push(path.clone());
                let (status, headers, body) = match path.as_str() {
                    "/app/" => (
                        200,
                        "Content-Type: text/html\r\nSet-Cookie: session=TOP_SECRET; SameSite=None\r\n",
                        "<a href='child'>child</a><a href='child#top'>duplicate</a><a href='/outside'>out</a><a href='https://external.invalid/'>external</a><a href='query?token=TOP_SECRET&amp;id=7'>query</a><a href='logout'>logout</a><form method='post' action='login'><input name='password' type='password' value='TOP_SECRET'></form><script>const x=\"<a href='/script-fake'>\";new WebSocket('wss://external.invalid')</script>",
                    ),
                    "/app/child" => (
                        200,
                        "Content-Type: text/html\r\n",
                        "<a href='./'>loop</a><a href='next'>next</a>",
                    ),
                    "/app/next" => (302, "Location: /app/child\r\n", ""),
                    "/app/admin" => (
                        200,
                        "Content-Type: text/html\r\n",
                        "<h1>Admin console</h1><a href='users?role=admin'>users</a>",
                    ),
                    "/encoded" => (
                        200,
                        "Content-Type: text/html\r\nContent-Encoding: gzip\r\n",
                        "not-a-decoded-document",
                    ),
                    "/malformed" => (200, "Content-Type: text/html\r\n", "<script>unterminated"),
                    "/json" => (
                        200,
                        "Content-Type: application/json\r\n",
                        r#"{"openapi":"3.1.0","paths":{"/users":{"get":{}}}}"#,
                    ),
                    _ => (404, "Content-Type: text/plain\r\n", "not found"),
                };
                let response = format!(
                    "HTTP/1.1 {status} Fixture\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
            }
            paths
        });
        Self {
            address,
            done,
            worker: Some(worker),
        }
    }
    fn endpoint(&self) -> Endpoint<'static> {
        Endpoint {
            address: self.address,
            host: "localhost",
            interface: "",
            tls: false,
        }
    }
    fn finish(mut self) -> Vec<String> {
        self.done.store(true, Ordering::Release);
        self.worker.take().unwrap().join().unwrap()
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
#[test]
fn verified_detector_severities_follow_impact_ordering() {
    assert_eq!(web_finding_severity("web_command_signature"), "critical");
    for family in [
        "web_sql_error_signature",
        "web_template_evaluated",
        "web_ssrf_fingerprint",
        "web_xxe_expansion",
        "web_stored_xss",
    ] {
        assert_eq!(web_finding_severity(family), "high", "{family}");
    }
    let rank = |family| severity_rank(web_finding_severity(family));
    assert!(rank("web_stored_xss") >= rank("web_xss_execution"));
    assert!(rank("web_sql_differential") >= rank("web_sql_error_signature"));
    assert_eq!(web_finding_severity("web_reflected_markup"), "low");
}
#[test]
fn scope_resolution_blocks_authority_tricks_and_preserves_exact_origin_subtree() {
    let scope = scope::Scope::new("example.test", 8443, true, "/app/", true).unwrap();
    assert_eq!(
        scope.resolve("/app/index", "child#x"),
        Some("/app/child".into())
    );
    assert_eq!(
        scope.resolve("/app/index", "../app/child"),
        Some("/app/child".into())
    );
    // Absolute paths and query values may contain a colon (for example a nested URL);
    // only a scheme-shaped relative reference is rejected.
    assert_eq!(scope.resolve("/app/", "/app/a:b"), Some("/app/a:b".into()));
    assert_eq!(
        scope.resolve("/app/", "/app/next?url=http://example.test/x"),
        Some("/app/next?url=http://example.test/x".into())
    );
    assert_eq!(
        scope.resolve("/app/", "?next=http://example.test/x"),
        Some("/app/?next=http://example.test/x".into())
    );
    // A file-like seed widens the restricted subtree to its directory so the page's
    // own sibling links stay in scope; the file itself is still in scope.
    let page = scope::Scope::new("example.test", 8443, true, "/app/index.php", true).unwrap();
    assert_eq!(page.root, "/app");
    assert_eq!(
        page.resolve("/app/index.php", "other.php"),
        Some("/app/other.php".into())
    );
    assert_eq!(
        page.resolve("/app/index.php", "/app/index.php"),
        Some("/app/index.php".into())
    );
    for path in [
        "//evil.test/app/",
        "https://evil.test:8443/app/",
        "http://example.test:8443/app/",
        "https://example.test/app/",
        "/application/",
        "/app/../../secret",
        "/app/%2e%2e/secret",
        "/app/%2fsecret",
        "/app/\\evil",
        "javascript:alert(1)",
        "/app/x\r\nHost:x",
    ] {
        assert!(scope.resolve("/app/", path).is_none(), "{path}");
    }
}
#[test]
fn html_surface_does_not_execute_scripts_submit_forms_or_retain_values() {
    let body=b"<!-- <a href='fake'> --><form action='/login' method='POST'><input name='user' value='secret'><textarea name='note'> <a href='inert'> </textarea><input type='password' name='pass'></form><script>let x=\"<a href='/fake'>\"</script><a href='real?x=secret&amp;y=2'>ok</a>";
    let document = surface::parse(body).unwrap();
    assert_eq!(document.links, ["real?x=secret&y=2"]);
    assert_eq!(document.forms[0].fields, ["user", "note", "pass"]);
    assert!(document.forms[0].password);
    assert_eq!(document.scripts, 1);
    let based = surface::parse(b"<base href='https://external.test'><a href='x'>x</a>").unwrap();
    assert_eq!(based.base.as_deref(), Some("https://external.test"));
    assert_eq!(
        surface::parse(b"<template><a href='/fake'></template><a href='/real'>r</a>")
            .unwrap()
            .links,
        ["/real"]
    );
    for body in [b"<form><form></form>".as_slice(), b"<script>unclosed"] {
        assert!(surface::parse(body).is_none());
    }
}
#[test]
fn loopback_crawl_is_bounded_redacted_and_reuses_passive_controls() {
    let server = Server::new();
    let report = run(
        server.endpoint(),
        "/app/",
        true,
        "",
        &Config {
            enabled: true,
            ..Default::default()
        },
        &mut || true,
    );
    report.validate().unwrap();
    assert_eq!(report.requests, 3);
    assert_eq!(report.pages.len(), 3);
    assert_eq!(report.status, "limited");
    assert!(report.blocked >= 4);
    let form = report.surfaces.iter().find(|s| s.source == "form").unwrap();
    assert_eq!(form.path, "/app/login");
    assert!(form.password);
    assert_eq!(form.method, "POST");
    assert!(report.surfaces.iter().any(|s| s.inputs == ["id", "token"]));
    assert!(
        report.pages[0].checks.iter().any(
            |check| check.id == "native-http-cookie-policy" && check.status == "risk_indicator"
        )
    );
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("TOP_SECRET")
    );
    assert_eq!(server.finish(), ["/app/", "/app/child", "/app/next"]);
}
#[test]
fn budgets_and_cancellation_are_visible_and_never_look_like_clean_coverage() {
    let server = Server::new();
    let report = run(
        server.endpoint(),
        "/app/",
        true,
        "",
        &Config {
            enabled: true,
            max_pages: 1,
            max_requests: 1,
            ..Default::default()
        },
        &mut || true,
    );
    assert_eq!(report.requests, 1);
    assert_eq!(report.status, "limited");
    assert_eq!(server.finish(), ["/app/"]);
    let server = Server::new();
    let report = run(
        server.endpoint(),
        "/app/",
        true,
        "",
        &Config {
            enabled: true,
            ..Default::default()
        },
        &mut || false,
    );
    assert_eq!(report.status, "cancelled");
    assert_eq!(report.requests, 0);
    assert!(server.finish().is_empty());
    let server = Server::new();
    let report = run(
        server.endpoint(),
        "/app/",
        true,
        "http://proxy.test",
        &Config {
            enabled: true,
            ..Default::default()
        },
        &mut || true,
    );
    assert_eq!(report.status, "unassessed");
    assert_eq!(report.requests, 0);
    assert!(server.finish().is_empty());
}
#[test]
fn malformed_html_and_api_hints_are_explicitly_incomplete() {
    for path in ["/malformed", "/json"] {
        let server = Server::new();
        let report = run(
            server.endpoint(),
            path,
            true,
            "",
            &Config {
                enabled: true,
                ..Default::default()
            },
            &mut || true,
        );
        assert_eq!(report.status, "limited");
        report.validate().unwrap();
        if path == "/json" {
            assert_eq!(report.surfaces[0].source, "openapi");
        }
        server.finish();
    }
}
#[test]
fn surface_inputs_carry_typed_placements_and_tampering_is_rejected() {
    let server = Server::new();
    let report = run(
        server.endpoint(),
        "/app/",
        true,
        "",
        &Config {
            enabled: true,
            ..Default::default()
        },
        &mut || true,
    );
    report.validate().unwrap();
    let form = report
        .surfaces
        .iter()
        .find(|surface| surface.source == "form")
        .unwrap();
    assert!(form.insertions.contains(&Insertion {
        name: "password".into(),
        placement: Placement::Form,
    }));
    let query = report
        .surfaces
        .iter()
        .find(|surface| surface.inputs == ["id", "token"])
        .unwrap();
    assert!(!query.insertions.is_empty());
    assert!(
        query
            .insertions
            .iter()
            .all(|insertion| insertion.placement == Placement::Query)
    );

    let mut tampered = report.clone();
    tampered.surfaces[0].insertions = vec![Insertion {
        name: "absent".into(),
        placement: Placement::Query,
    }];
    assert!(tampered.validate().is_err());

    let mut repeated = report.clone();
    let duplicated = repeated.surfaces[0].insertions.first().cloned();
    if let Some(insertion) = duplicated {
        repeated.surfaces[0].insertions = vec![insertion.clone(), insertion];
        assert!(repeated.validate().is_err());
    }
    server.finish();
}

#[test]
fn directory_discovery_is_part_of_the_crawl_phase_before_detection() {
    let server = Server::new();
    let report = run(
        server.endpoint(),
        "/app/",
        true,
        "",
        &Config {
            enabled: true,
            discover_paths: true,
            max_path_probes: 40,
            markup_checks: true,
            max_markup_checks: 1,
            max_pages: 60,
            max_requests: 200,
            max_bytes: 1048576,
            max_seconds: 10,
            ..Default::default()
        },
        &mut || true,
    );
    report.validate().unwrap();
    assert!(
        report.pages.iter().any(|page| page.path == "/app/admin"),
        "the unlinked /app/admin path must be discovered by the crawl"
    );
    let requests = server.finish();
    let admin = requests
        .iter()
        .position(|path| path == "/app/admin")
        .expect("directory probe must reach the fixture");
    let first_detection = requests
        .iter()
        .position(|path| path.contains("cumo-"))
        .expect("markup detection probes must run after the crawl");
    assert!(
        admin < first_detection,
        "directory discovery must complete before any detection probe"
    );
}

#[test]
fn directory_discovery_is_skipped_for_a_file_like_seed_path() {
    let server = Server::new();
    let report = run(
        server.endpoint(),
        "/app/index.php",
        true,
        "",
        &Config {
            enabled: true,
            discover_paths: true,
            max_path_probes: 10,
            max_pages: 20,
            max_requests: 60,
            max_bytes: 1048576,
            max_seconds: 10,
            ..Default::default()
        },
        &mut || true,
    );
    report.validate().unwrap();
    assert!(
        report
            .limitations
            .iter()
            .any(|text| text.contains("Directory discovery skipped")),
        "{:?}",
        report.limitations
    );
    let requests = server.finish();
    assert!(
        !requests
            .iter()
            .any(|path| path.starts_with("/app/index.php/")),
        "{requests:?}"
    );
}

#[test]
fn configuration_and_report_validation_reject_malformed_imports() {
    assert!(
        Config {
            max_pages: MAX_PAGES_CEILING,
            max_requests: MAX_REQUESTS_CEILING,
            max_depth: MAX_DEPTH_CEILING,
            max_bytes: MAX_BYTES_CEILING,
            max_seconds: MAX_SECONDS_CEILING,
            ..Default::default()
        }
        .validate()
        .is_ok()
    );
    for oversized in [
        Config {
            max_pages: MAX_PAGES_CEILING + 1,
            ..Default::default()
        },
        Config {
            max_pages: 8,
            max_requests: MAX_REQUESTS_CEILING + 1,
            ..Default::default()
        },
        Config {
            max_depth: MAX_DEPTH_CEILING + 1,
            ..Default::default()
        },
        Config {
            max_bytes: MAX_BYTES_CEILING + 1,
            ..Default::default()
        },
        Config {
            max_seconds: MAX_SECONDS_CEILING + 1,
            ..Default::default()
        },
    ] {
        assert!(oversized.validate().is_err(), "{oversized:?}");
    }
    assert!(
        Config {
            max_pages: 8,
            max_requests: 7,
            ..Default::default()
        }
        .validate()
        .is_err()
    );
    let server = Server::new();
    let mut report = run(
        server.endpoint(),
        "/app/",
        true,
        "",
        &Config {
            enabled: true,
            ..Default::default()
        },
        &mut || true,
    );
    report.validate().unwrap();
    report.pages[0].path = "/app/?token=secret".into();
    assert!(report.validate().is_err());
    server.finish();
}
#[test]
fn findings_keep_origin_path_identity_and_reports_round_trip() {
    let server = Server::new();
    let report = run(
        server.endpoint(),
        "/app/",
        true,
        "",
        &Config {
            enabled: true,
            ..Default::default()
        },
        &mut || true,
    );
    let mut service:crate::model::Service=serde_json::from_value(serde_json::json!({"port":server.address.port(),"protocol":"TCP","name":"HTTP","basis":"observed","evidence":"fixture"})).unwrap();
    service.fingerprint.web_scans.push(report);
    let findings = findings("localhost", &service);
    assert!(!findings.is_empty());
    assert!(findings[0].evidence.contains("/app/"));
    assert!(findings.iter().all(|row| row.http_exchange.is_some()));
    assert_eq!(findings[0].confidence, "observed_response_policy");
    let restored: crate::model::Service =
        serde_json::from_slice(&serde_json::to_vec(&service).unwrap()).unwrap();
    crate::identification::validate_fingerprint(&restored.fingerprint).unwrap();
    assert_eq!(restored.fingerprint.web_scans[0].requests, 3);
    server.finish();
}

#[test]
fn disabled_and_unsupported_encoded_scopes_send_nothing_and_remain_valid_reports() {
    let server = Server::new();
    let disabled = run(
        server.endpoint(),
        "/",
        false,
        "",
        &Config::default(),
        &mut || true,
    );
    assert_eq!(disabled.status, "unassessed");
    disabled.validate().unwrap();
    let encoded = run(
        server.endpoint(),
        "/app/%2fhidden",
        true,
        "",
        &Config {
            enabled: true,
            ..Default::default()
        },
        &mut || true,
    );
    assert_eq!(encoded.status, "unassessed");
    encoded.validate().unwrap();
    assert!(server.finish().is_empty());
}

#[test]
fn task_api_configuration_reports_export_import_and_reload_are_consistent() {
    use crate::{api::dispatch, store::Store};
    use std::sync::Mutex;
    let server = Server::new();
    let config = Config {
        enabled: true,
        ..Default::default()
    };
    let report = run(server.endpoint(), "/app/", true, "", &config, &mut || true);
    let directory = std::env::temp_dir().join(crate::operations::id("cumo-web-engine"));
    let imported_directory =
        std::env::temp_dir().join(crate::operations::id("cumo-web-engine-import"));
    let store = Arc::new(Mutex::new(Store::open(&directory).unwrap()));
    let imported = Arc::new(Mutex::new(Store::open(&imported_directory).unwrap()));
    let body = serde_json::json!({"name":"Native web API fixture","targets":"localhost","ports":server.address.port().to_string(),"assessments":true,"nuclei":false,"advanced":{"web_scanner":config}});
    let response = dispatch(
        &store,
        "POST",
        "/api/tasks",
        &serde_json::to_vec(&body).unwrap(),
    )
    .unwrap();
    {
        let mut db = store.lock().unwrap();
        let task = db
            .workspace
            .tasks
            .iter_mut()
            .find(|task| task.id == response["id"].as_str().unwrap())
            .unwrap();
        assert!(task.advanced.web_scanner.enabled);
        assert!(task.nuclei.is_none());
        task.status = "completed".into();
        let mut service:crate::model::Service=serde_json::from_value(serde_json::json!({"port":server.address.port(),"protocol":"TCP","name":"HTTP","basis":"observed","evidence":"fixture"})).unwrap();
        service.fingerprint.web_scans.push(report);
        task.findings = findings("localhost", &service);
        task.assets.push(crate::model::Asset {
            host: "localhost".into(),
            services: vec![service],
            notes: String::new(),
            tags: String::new(),
            discovery: Default::default(),
        });
        db.save().unwrap();
    }
    let exported = dispatch(&store, "GET", "/api/export", b"").unwrap();
    assert!(!exported.to_string().contains("TOP_SECRET"));
    dispatch(
        &imported,
        "POST",
        "/api/import",
        &serde_json::to_vec(&exported).unwrap(),
    )
    .unwrap();
    assert_eq!(
        imported.lock().unwrap().workspace.tasks[0].assets[0].services[0]
            .fingerprint
            .web_scans[0]
            .requests,
        3
    );
    let html = crate::report::html_report(&store, "/api/report?template=technical").unwrap();
    // The retained web-scan evidence must reach the technical report. Quotes are
    // HTML-escaped in the evidence block, so match the escaped key.
    assert!(html.contains("Web scan summary"));
    assert!(html.contains("&quot;origin&quot;"));
    assert!(html.contains("&quot;status&quot;"));
    assert!(!html.contains("TOP_SECRET"));
    let mut malformed = exported.clone();
    malformed["tasks"][0]["assets"][0]["services"][0]["fingerprint"]["web_scans"][0]["version"] =
        serde_json::json!(99);
    assert!(
        dispatch(
            &imported,
            "POST",
            "/api/import",
            &serde_json::to_vec(&malformed).unwrap()
        )
        .is_err()
    );
    drop(store);
    let restored = Store::open(&directory).unwrap();
    assert_eq!(
        restored.workspace.tasks[0].assets[0].services[0]
            .fingerprint
            .web_scans
            .len(),
        1
    );
    drop(restored);
    drop(imported);
    std::fs::remove_dir_all(directory).unwrap();
    std::fs::remove_dir_all(imported_directory).unwrap();
    server.finish();
}

#[test]
fn compressed_content_is_not_mistaken_for_an_empty_analyzed_document() {
    let server = Server::new();
    let report = run(
        server.endpoint(),
        "/encoded",
        false,
        "",
        &Config {
            enabled: true,
            ..Default::default()
        },
        &mut || true,
    );
    assert_eq!(report.status, "limited");
    assert!(!report.pages[0].body_complete);
    assert!(report.pages[0].body_hash.is_none());
    assert!(report.surfaces.is_empty());
    report.validate().unwrap();
    server.finish();
}

#[test]
fn distinct_locations_have_distinct_rule_identity_and_missing_reports_are_historical() {
    let server = Server::new();
    let mut report = run(
        server.endpoint(),
        "/app/",
        true,
        "",
        &Config {
            enabled: true,
            ..Default::default()
        },
        &mut || true,
    );
    let mut second = report.pages[0].clone();
    second.path = "/app/second".into();
    second.http_exchange.as_mut().unwrap().path = second.path.clone();
    report.pages.push(second);
    let mut incomplete = report.pages[0].clone();
    incomplete.path = "/app/incomplete".into();
    incomplete.http_exchange = None;
    report.pages.push(incomplete);
    let mut mismatched = report.pages[0].clone();
    mismatched.path = "/app/mismatched".into();
    report.pages.push(mismatched);
    let mut service:crate::model::Service=serde_json::from_value(serde_json::json!({"port":server.address.port(),"protocol":"TCP","name":"HTTP","basis":"observed","evidence":"fixture"})).unwrap();
    service.fingerprint.web_scans.push(report);
    let findings = findings("localhost", &service);
    assert_eq!(findings.len(), 2);
    assert_ne!(findings[0].rule_id, findings[1].rule_id);
    assert_ne!(findings[0].id, findings[1].id);
    assert!(findings.iter().all(|row| row.http_exchange.is_some()));
    let mut weaker = findings[0].clone();
    let mut stronger = findings[1].clone();
    weaker.rule_id = format!("web-native-web-cors-wildcard-{}", "a".repeat(16));
    stronger.rule_id = format!("web-native-web-cors-wildcard-{}", "b".repeat(16));
    weaker.severity = "low".into();
    stronger.severity = "high".into();
    let grouped = deduplicate_findings(vec![weaker, stronger.clone()]);
    assert_eq!(grouped.len(), 1);
    assert_eq!(grouped[0].id, stronger.id);
    assert_eq!(grouped[0].http_exchange, stronger.http_exchange);
    let mut retained = Vec::new();
    retain_previous(&mut retained, &service.fingerprint.web_scans);
    assert_eq!(retained[0].status, "unassessed");
    assert_eq!(
        retained[0].assessed_at,
        service.fingerprint.web_scans[0].assessed_at
    );
    retain_previous(&mut retained, &service.fingerprint.web_scans);
    assert_eq!(retained.len(), 1);
    server.finish();
}

#[test]
fn native_engine_crawls_pinned_https_without_plaintext_fallback() {
    use std::{
        io::{BufRead, BufReader},
        process::{Command, Stdio},
    };
    struct Fixture {
        directory: std::path::PathBuf,
        child: Option<std::process::Child>,
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            if let Some(child) = self.child.as_mut() {
                let _ = child.kill();
                let _ = child.wait();
            }
            let _ = std::fs::remove_dir_all(&self.directory);
        }
    }
    let mut fixture = Fixture {
        directory: std::env::temp_dir().join(crate::operations::id("cumo-web-tls")),
        child: None,
    };
    std::fs::create_dir(&fixture.directory).unwrap();
    let generated = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-keyout",
            "key.pem",
            "-out",
            "cert.pem",
        ])
        .current_dir(&fixture.directory)
        .output()
        .unwrap();
    assert!(generated.status.success());
    let cumo_fixture_mode = "web";
    let mut child = crate::test_peer::command(cumo_fixture_mode)
        .current_dir(&fixture.directory)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut port = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut port)
        .unwrap();
    fixture.child = Some(child);
    let address = format!("127.0.0.1:{}", port.trim()).parse().unwrap();
    let endpoint = Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: true,
    };
    let report = run(
        endpoint,
        "/app/",
        true,
        "",
        &Config {
            enabled: true,
            ..Default::default()
        },
        &mut || true,
    );
    report.validate().unwrap();
    assert_eq!(report.status, "limited");
    assert!(report.coverage.rejected_scope > 0);
    assert_eq!(report.pages.len(), 2);
    assert!(report.origin.starts_with("https://localhost:"));
    assert_eq!(report.pages[1].path, "/app/child");
    assert!(
        report.pages[0]
            .checks
            .iter()
            .any(|row| row.id == "native-web-mixed-content-script")
    );
    assert!(
        report.pages[0]
            .checks
            .iter()
            .any(|row| row.id == "native-web-mixed-content-stylesheet")
    );
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("outside.invalid")
    );
    assert!(fixture.child.as_mut().unwrap().wait().unwrap().success());
}

#[test]
fn opted_in_wire_evidence_round_trips_with_separate_request_and_response() {
    let server = Server::new();
    let config = Config {
        enabled: true,
        retain_http_evidence: true,
        max_pages: 1,
        max_requests: 1,
        discover_robots: false,
        discover_sitemap: false,
        soft404_checks: false,
        ..Default::default()
    };
    let report = run(server.endpoint(), "/json", true, "", &config, &mut || true);
    assert_eq!(report.exchanges.len(), 1);
    let exchange = &report.exchanges[0];
    assert!(exchange.request.starts_with("GET /json HTTP/1.1\r\n"));
    assert!(
        exchange
            .response_headers
            .starts_with("HTTP/1.1 200 Fixture")
    );
    assert!(exchange.response_body.contains("openapi"));
    assert_eq!(exchange.request_sha256.len(), 64);
    report.validate().unwrap();
    let restored: Report = serde_json::from_slice(&serde_json::to_vec(&report).unwrap()).unwrap();
    assert_eq!(restored.exchanges[0].response_body, exchange.response_body);
    assert_eq!(server.finish(), ["/json"]);
}

#[test]
fn whole_site_mode_keeps_mandatory_resource_bounds() {
    let config = Config {
        full_site: true,
        ..Default::default()
    };
    assert!(config.validate().is_ok());
    let remaining = config.deadline().saturating_duration_since(Instant::now());
    assert!(
        remaining <= Duration::from_secs(HARD_MAX_SECONDS),
        "whole-site mode must still have an execution-lifetime bound"
    );
    assert!(remaining > Duration::from_secs(MAX_SECONDS_CEILING));
    // The injectable envelope must stay inside the compile-time hard bounds.
    for budget in [
        ResourceBudget {
            max_pages: 0,
            ..Default::default()
        },
        ResourceBudget {
            max_requests: 0,
            ..Default::default()
        },
        ResourceBudget {
            max_pages: HARD_MAX_PAGES + 1,
            ..Default::default()
        },
        ResourceBudget {
            max_requests: HARD_MAX_REQUESTS + 1,
            ..Default::default()
        },
        ResourceBudget {
            max_frontier: HARD_MAX_FRONTIER + 1,
            ..Default::default()
        },
        ResourceBudget {
            max_seconds: 0,
            ..Default::default()
        },
    ] {
        let config = Config {
            full_site: true,
            budget,
            ..Default::default()
        };
        assert!(config.validate().is_err(), "{budget:?}");
    }
    let config = Config {
        full_site: true,
        budget: ResourceBudget {
            max_seconds: 2,
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(config.validate().is_ok());
    let remaining = config.deadline().saturating_duration_since(Instant::now());
    assert!(remaining <= Duration::from_secs(2));
}

/// Fixture origin whose every page advertises a fresh, unbounded set of
/// same-origin links, so an unconstrained whole-site crawl never drains.
struct PlateauServer {
    address: std::net::SocketAddr,
    done: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}
impl PlateauServer {
    fn new(links_per_page: usize) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let stop = done.clone();
        let worker = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(60);
            let mut page = 0usize;
            while !stop.load(Ordering::Acquire) && Instant::now() < deadline {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(1));
                    continue;
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                let mut bytes = Vec::new();
                while bytes.len() < 8192 && !bytes.ends_with(b"\r\n\r\n") {
                    let mut chunk = [0u8; 1024];
                    let read = stream.read(&mut chunk).unwrap_or(0);
                    if read == 0 {
                        break;
                    }
                    bytes.extend_from_slice(&chunk[..read]);
                }
                let links = (0..links_per_page)
                    .map(|index| format!("<a href='/p{page}-{index}'>n</a>"))
                    .collect::<String>();
                let body = format!("<html><body>{links}</body></html>");
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
                page += 1;
            }
        });
        Self {
            address,
            done,
            worker: Some(worker),
        }
    }
    fn endpoint(&self) -> Endpoint<'static> {
        Endpoint {
            address: self.address,
            host: "localhost",
            interface: "",
            tls: false,
        }
    }
    fn finish(mut self) {
        self.done.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            worker.join().unwrap();
        }
    }
}
impl Drop for PlateauServer {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[test]
fn whole_site_budget_plateau_terminates_limited_and_retains_pages() {
    let server = PlateauServer::new(40);
    let budget = ResourceBudget {
        max_pages: 50,
        max_requests: 200,
        max_bytes: 32 * 1024 * 1024,
        max_surfaces: 100,
        max_frontier: 100,
        max_seconds: 2,
    };
    let config = Config {
        enabled: true,
        full_site: true,
        budget,
        ..Default::default()
    };
    config.validate().unwrap();
    let started = Instant::now();
    let report = run(server.endpoint(), "/", true, "", &config, &mut || true);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(30),
        "budget plateau did not terminate promptly: {elapsed:?}"
    );
    assert_eq!(report.status, "limited");
    assert!(!report.pages.is_empty(), "collected pages were discarded");
    assert!(report.requests <= budget.max_requests);
    assert!(report.pages.len() <= budget.max_pages);
    assert!(report.surfaces.len() <= budget.max_surfaces);
    assert!(
        report.coverage.frontier_limited > 0,
        "the frontier cap was never engaged: {:?}",
        report.coverage
    );
    let exhausted = report
        .limitations
        .iter()
        .find(|text| {
            let text = text.to_ascii_lowercase();
            ["page", "request", "byte", "surface", "frontier", "lifetime"]
                .iter()
                .any(|class| text.contains(class))
        })
        .unwrap_or_else(|| panic!("no exhausted resource named: {:?}", report.limitations));
    assert!(
        exhausted.contains("budget") || exhausted.contains("limit"),
        "unexpected limitation text: {exhausted}"
    );
    // The effective envelope travels with the report so validation accepts it.
    report.validate().unwrap();
    server.finish();
}
