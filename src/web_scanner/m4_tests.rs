// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
#[derive(Clone, Debug)]
struct Received {
    method: String,
    path: String,
    headers: String,
}
struct Reply {
    status: u16,
    headers: String,
    body: Vec<u8>,
}
fn reply(media: &str, body: impl AsRef<[u8]>) -> Reply {
    Reply {
        status: 200,
        headers: format!("Content-Type: {media}\r\n"),
        body: body.as_ref().to_vec(),
    }
}
struct Site {
    address: SocketAddr,
    done: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<Vec<Received>>>,
}
impl Site {
    fn new(mut handler: impl FnMut(&str) -> Reply + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let stop = done.clone();
        let worker = thread::spawn(move || {
            let mut requests = Vec::new();
            let deadline = Instant::now() + Duration::from_secs(90);
            while !stop.load(Ordering::Acquire) && Instant::now() < deadline {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                let mut bytes = Vec::new();
                while bytes.len() < 8192 && !bytes.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    if stream.read(&mut byte).unwrap_or(0) == 0 {
                        break;
                    }
                    bytes.extend(byte);
                }
                let headers = String::from_utf8(bytes).unwrap();
                let mut line = headers.lines().next().unwrap_or("").split_whitespace();
                let method = line.next().unwrap_or("").to_owned();
                let path = line.next().unwrap_or("/").to_owned();
                let response = handler(&path);
                requests.push(Received {
                    method,
                    path,
                    headers,
                });
                let header = format!(
                    "HTTP/1.1 {} Fixture\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n",
                    response.status,
                    response.headers,
                    response.body.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&response.body);
            }
            requests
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
    fn run(&self, config: &Config) -> Report {
        run(self.endpoint(), "/app", true, "", config, &mut || true)
    }
    fn finish(mut self) -> Vec<Received> {
        self.done.store(true, Ordering::Release);
        self.worker.take().unwrap().join().unwrap()
    }
}
impl Drop for Site {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            worker.join().unwrap();
        }
    }
}
fn config() -> Config {
    Config {
        enabled: true,
        max_pages: 32,
        max_requests: 64,
        max_depth: 4,
        max_bytes: 8388608,
        max_seconds: 30,
        max_query_variants: 2,
        browser: browser::Config {
            enabled: true,
            max_states: 4,
            max_interactions: 2,
            settle_ms: 250,
            max_resource_bytes: 2097152,
            max_memory_mib: 1536,
            ..Default::default()
        },
        ..Default::default()
    }
}
#[test]
fn browser_configuration_is_explicit_bounded_and_cannot_resume_a_static_snapshot() {
    let _serial = crate::chromium::serial_test_guard();
    let mut config = Config::default();
    assert!(!config.browser.enabled);
    config.browser.enabled = true;
    assert!(config.validate().unwrap_err().contains("requires"));
    config.enabled = true;
    config.validate().unwrap();
    config.browser.max_states = 9;
    assert!(config.validate().unwrap_err().contains("Browser limits"));
}
#[test]
fn browser_asset_budget_does_not_broaden_existing_protocol_workflows() {
    let _serial = crate::chromium::serial_test_guard();
    let body = format!("/*{}*/", "asset".repeat(20000));
    let expected = body.len();
    let site = Site::new(move |_| reply("text/javascript", &body));
    assert!(
        crate::native_http::workflow_resource(
            site.endpoint(),
            "/app/script.js",
            "GET",
            Instant::now() + Duration::from_secs(2),
            &mut || true
        )
        .is_err()
    );
    let response = crate::native_http::browser_resource(
        site.endpoint(),
        "/app/script.js",
        262144,
        Instant::now() + Duration::from_secs(2),
        &mut || true,
    )
    .unwrap();
    assert_eq!(response.body.len(), expected);
    assert_eq!(response.collected_bytes, expected);
    assert_eq!(site.finish().len(), 2);
}
#[test]
fn browser_graph_reuses_native_collection_redacts_state_and_never_submits_or_leaves_scope() {
    let _serial = crate::chromium::serial_test_guard();
    let canary = TcpListener::bind("127.0.0.1:0").unwrap();
    canary.set_nonblocking(true).unwrap();
    let outside = canary.local_addr().unwrap();
    let site = Site::new(move |path| match path {
        "/app" => reply(
            "text/html",
            format!(
                "<html><head><script src='/app/large.js'></script></head><body><h1>initial</h1><button type='button' onclick=\"history.pushState(null,'','/app/client/42?filter=demo');document.querySelector('h1').textContent='client';fetch('/app/data?view=demo')\">Navigate</button><script>fetch('http://{outside}/outside').catch(()=>{{}});new WebSocket('ws://{outside}/socket');fetch('/app/mutate',{{method:'POST',body:'PRIVATE_SAMPLE'}}).catch(()=>{{}});fetch('/app/private?token=PRIVATE_SAMPLE').catch(()=>{{}});const host=document.createElement('section');document.body.append(host);host.attachShadow({{mode:'open'}}).innerHTML='<a href=\"/app/shadow\">Shadow</a><form method=\"post\" action=\"/app/login\"><input name=\"password\" type=\"password\" value=\"PRIVATE_SAMPLE\"></form>';</script></body></html>"
            ),
        ),
        "/app/large.js" => reply(
            "text/javascript",
            format!("/*{}*/globalThis.fixtureReady=true;", "x".repeat(70000)),
        ),
        "/app/data?view=demo" => reply("application/json", "{\"marker\":\"PRIVATE_SAMPLE\"}"),
        _ => reply("text/html", "<h1>another</h1>"),
    });
    let report = site.run(&config());
    report.validate().unwrap();
    let browser = report.browser.as_ref().unwrap();
    assert!(
        browser
            .states
            .iter()
            .any(|state| state.path.as_deref() == Some("/app/client/{id}")
                && state.query_names == vec!["filter"])
    );
    assert!(
        browser
            .events
            .iter()
            .any(|event| event.source == "shadow_form")
    );
    assert!(
        browser
            .events
            .iter()
            .any(|event| event.reason == "method_excluded")
    );
    assert!(
        browser
            .events
            .iter()
            .any(|event| event.reason == "scope_excluded")
    );
    assert!(
        report
            .pages
            .iter()
            .any(|page| page.kind == Kind::Asset && page.bytes > 32768)
    );
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("PRIVATE_SAMPLE")
    );
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("/client/42")
    );
    assert!(report.checkpoint.is_none());
    assert!(canary.accept().is_err());
    let requests = site.finish();
    assert!(requests.iter().all(|request| request.method == "GET"
        && !request.path.contains("mutate")
        && !request.path.contains("private")));
    assert!(requests.iter().all(|request| {
        !request
            .headers
            .to_ascii_lowercase()
            .contains("authorization:")
            && !request.headers.to_ascii_lowercase().contains("cookie:")
    }));
}
#[test]
fn real_framework_fixtures_expose_client_routes_fetch_xhr_workers_and_service_worker_attempts() {
    let _serial = crate::chromium::serial_test_guard();
    let fixtures = crate::web_scanner::test_support::framework_fixtures();
    for framework in ["react", "vue", "angular"] {
        let bundle = std::fs::read(fixtures.join(format!("{framework}.js"))).unwrap();
        assert!(
            bundle.len() > 10000 && bundle.len() <= 2097152,
            "{framework}: {} bytes",
            bundle.len()
        );
        let canary = TcpListener::bind("127.0.0.1:0").unwrap();
        canary.set_nonblocking(true).unwrap();
        let outside = canary.local_addr().unwrap();
        let site = Site::new(move |path| match path {
            "/app" => {
                let mut response = reply(
                    "text/html",
                    format!(
                        "<html><body><main id='root'></main><cumo-fixture></cumo-fixture><iframe src='/app/frame'></iframe><script>globalThis.CUMO_FIXTURE_CANARY='{outside}';</script><script src='/app/bundle.js'></script></body></html>"
                    ),
                );
                response
                    .headers
                    .push_str("Set-Cookie: fixture=PRIVATE_SAMPLE; HttpOnly\r\n");
                response
            }
            "/app/bundle.js" => reply("text/javascript", &bundle),
            "/app/frame" => reply(
                "text/html",
                "<h2>Frame fixture</h2><a href='/app/frame-link'>Frame link</a>",
            ),
            "/app/worker.js" => reply(
                "text/javascript",
                "fetch('/app/worker-data').then(()=>postMessage('done')).catch(()=>{});",
            ),
            "/app/sw.js" => reply(
                "text/javascript",
                "self.addEventListener('install',()=>{});",
            ),
            "/app/data?view=demo" | "/app/xhr" | "/app/worker-data" => {
                reply("application/json", "{\"marker\":\"PRIVATE_SAMPLE\"}")
            }
            _ => reply("text/html", "<h1>another</h1>"),
        });
        let report = site.run(&config());
        report.validate().unwrap_or_else(|error| {
            panic!(
                "{framework}: {error}: {}",
                serde_json::to_string(&report).unwrap()
            )
        });
        let browser = report.browser.as_ref().unwrap();
        assert!(
            browser
                .states
                .iter()
                .any(|state| state.path.as_deref() == Some("/app/client/{id}")),
            "{framework}: {browser:?}"
        );
        for source in [
            "fetch",
            "xhr",
            "worker",
            "service_worker",
            "websocket_advertised",
            "shadow_form",
            "frame",
        ] {
            assert!(
                browser.events.iter().any(|event| event.source == source),
                "{framework} missing {source}: {browser:?}"
            );
        }
        assert!(
            !serde_json::to_string(&report)
                .unwrap()
                .contains("PRIVATE_SAMPLE")
        );
        assert!(canary.accept().is_err());
        let requests = site.finish();
        assert!(
            requests
                .iter()
                .any(|request| request.path == "/app/worker-data"),
            "{framework}: worker fetch was not collected: {requests:?}"
        );
        assert!(
            requests.iter().all(|request| request.method == "GET"
                && !request.path.contains("mutate")
                && !request.path.contains("private")
                && !request
                    .headers
                    .to_ascii_lowercase()
                    .contains("authorization:")
                && !request.headers.to_ascii_lowercase().contains("cookie:")),
            "{framework}: {requests:?}"
        );
    }
}

#[test]
fn browser_robots_and_path_rules_precede_network_collection() {
    let _serial = crate::chromium::serial_test_guard();
    let site = Site::new(|path| match path {
        "/robots.txt" => reply("text/plain", "User-agent: Cumo\nDisallow: /app/blocked\n"),
        "/app" => reply(
            "text/html",
            "<html><script>fetch('/app/blocked').catch(()=>{});fetch('/app/excluded').catch(()=>{});fetch('/app/allowed').catch(()=>{});</script><body>policy</body></html>",
        ),
        _ => reply("application/json", "{}"),
    });
    let mut config = config();
    config.discover_robots = true;
    config.deny_paths = vec!["/app/excluded".into()];
    config.browser.max_states = 1;
    let report = site.run(&config);
    report.validate().unwrap();
    let browser = report.browser.as_ref().unwrap();
    assert!(
        browser
            .events
            .iter()
            .any(|event| event.reason == "robots_excluded")
    );
    assert!(
        browser
            .events
            .iter()
            .any(|event| event.reason == "policy_excluded")
    );
    let requests = site.finish();
    assert_eq!(requests[0].path, "/robots.txt");
    assert!(
        requests
            .iter()
            .any(|request| request.path == "/app/allowed")
    );
    assert!(
        !requests
            .iter()
            .any(|request| ["/app/blocked", "/app/excluded"].contains(&request.path.as_str()))
    );
}
#[test]
fn browser_event_and_request_budgets_stop_floods_without_unrecorded_http() {
    let _serial = crate::chromium::serial_test_guard();
    let site = Site::new(|path| {
        if path == "/app" {
            reply(
                "text/html",
                "<html><body>budget<script>for(let i=0;i<60;i++)fetch('/app/item-'+i).catch(()=>{});</script></body></html>",
            )
        } else {
            reply("application/json", "{}")
        }
    });
    let mut config = config();
    config.browser.max_events = 16;
    config.max_requests = 32;
    config.max_pages = 32;
    let report = site.run(&config);
    report.validate().unwrap();
    let browser = report.browser.as_ref().unwrap();
    assert_eq!(browser.requests, report.requests);
    assert!(browser.events.len() <= 16);
    assert!(browser.omitted_events > 0 || browser.requests == 32);
    assert_ne!(browser.status, "complete");
    assert_eq!(site.finish().len(), report.requests);
}
#[test]
fn browser_honors_csp_and_does_not_execute_encoded_or_ambiguous_bodies() {
    let _serial = crate::chromium::serial_test_guard();
    for kind in ["csp", "encoded", "ambiguous"] {
        let site = Site::new(move |_| {
            let mut response = reply(
                "text/html",
                "<html><script>fetch('/app/should-not-run')</script><body>policy</body></html>",
            );
            match kind{"csp"=>response.headers.push_str("Content-Security-Policy: default-src 'none'; script-src 'none'\r\n"),"encoded"=>response.headers.push_str("Content-Encoding: gzip\r\n"),_=>response.headers.push_str("Content-Security-Policy: script-src 'none'\r\nContent-Security-Policy: script-src 'self'\r\n")};
            response
        });
        let mut config = config();
        config.browser.max_states = 1;
        let report = site.run(&config);
        report.validate().unwrap();
        let browser = report.browser.as_ref().unwrap();
        if kind != "csp" {
            assert!(browser.events.iter().any(|event| event.reason
                == if kind == "encoded" {
                    "encoded_body"
                } else {
                    "ambiguous_headers"
                }));
        }
        let requests = site.finish();
        assert_eq!(requests.len(), 1, "{kind}: {requests:?}");
    }
}
#[test]
fn browser_follows_only_independently_scoped_redirects() {
    let _serial = crate::chromium::serial_test_guard();
    let canary = TcpListener::bind("127.0.0.1:0").unwrap();
    canary.set_nonblocking(true).unwrap();
    let outside = canary.local_addr().unwrap();
    let site = Site::new(move |_| Reply {
        status: 302,
        headers: format!("Location: http://{outside}/outside?token=PRIVATE_SAMPLE\r\n"),
        body: vec![],
    });
    let report = site.run(&config());
    report.validate().unwrap();
    assert!(canary.accept().is_err());
    assert_eq!(site.finish().len(), 1);
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("PRIVATE_SAMPLE")
    );
    assert!(
        report
            .browser
            .as_ref()
            .unwrap()
            .events
            .iter()
            .any(|event| event.reason == "scope_excluded")
    );
}
#[test]
fn browser_cancellation_is_prompt_and_removes_its_private_profile() {
    let _serial = crate::chromium::serial_test_guard();
    let prefix = format!("cumo-browser-{}-", std::process::id());
    let profiles = || {
        std::fs::read_dir(std::env::temp_dir())
            .unwrap()
            .flatten()
            .filter_map(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .filter(|name| name.starts_with(&prefix))
                    .map(str::to_owned)
            })
            .collect::<std::collections::BTreeSet<_>>()
    };
    let before = profiles();
    let site = Site::new(|_| reply("text/html", "<script>for(;;){}</script>"));
    let started = Instant::now();
    let report = run(site.endpoint(), "/app", true, "", &config(), &mut || {
        started.elapsed() < Duration::from_millis(800)
    });
    assert!(started.elapsed() < Duration::from_secs(4));
    assert_eq!(report.status, "cancelled");
    report.validate().unwrap();
    assert_eq!(before, profiles());
    site.finish();
}
#[test]
fn browser_watchdog_stops_a_busy_renderer_and_enforces_aggregate_memory_threshold() {
    let _serial = crate::chromium::serial_test_guard();
    let site = Site::new(|_| {
        reply(
            "text/html",
            "<html><script>for(;;){Math.sqrt(Math.random())}</script></html>",
        )
    });
    let mut config = config();
    config.browser.max_cpu_seconds = 3;
    let started = Instant::now();
    let report = site.run(&config);
    report.validate().unwrap();
    assert!(started.elapsed() < Duration::from_secs(12));
    assert!(
        report
            .browser
            .as_ref()
            .unwrap()
            .limitations
            .iter()
            .any(|reason| reason.contains("CPU budget exceeded"))
    );
    site.finish();
    let site = Site::new(|_| reply("text/html", "<h1>memory threshold</h1>"));
    config.browser.max_memory_mib = 256;
    let report = site.run(&config);
    report.validate().unwrap();
    assert!(
        report
            .browser
            .as_ref()
            .unwrap()
            .limitations
            .iter()
            .any(|reason| reason.contains("RSS threshold exceeded"))
    );
    site.finish();
}

#[test]
fn browser_state_events_and_hash_routes_survive_import_reload_and_html_without_dom_values() {
    let _serial = crate::chromium::serial_test_guard();
    use std::sync::Mutex;
    let site = Site::new(|_| {
        reply(
            "text/html",
            "<html><body><button type='button' onclick=\"history.pushState(null,'','#/route/42?token=PRIVATE_SAMPLE');document.querySelector('h1').textContent='client'\">Navigate</button><h1>state</h1></body></html>",
        )
    });
    let mut config = config();
    config.browser.max_states = 2;
    config.browser.max_interactions = 1;
    let report = site.run(&config);
    report.validate().unwrap();
    let browser = report.browser.as_ref().unwrap();
    assert!(
        browser
            .states
            .iter()
            .any(|state| state.client_route.as_deref() == Some("/route/{id}")
                && state.client_query_names == vec!["token"])
    );
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("PRIVATE_SAMPLE")
    );
    let mut invalid = report.clone();
    invalid.browser.as_mut().unwrap().events[0].bytes = usize::MAX;
    assert!(invalid.validate().is_err());
    let mut invalid = report.clone();
    invalid.browser.as_mut().unwrap().states[0].sequence = 8;
    assert!(invalid.validate().is_err());
    let directory = std::env::temp_dir().join(crate::operations::id("cumo-browser-state"));
    let imported_directory =
        std::env::temp_dir().join(crate::operations::id("cumo-browser-import"));
    let store = Arc::new(Mutex::new(crate::store::Store::open(&directory).unwrap()));
    let imported = Arc::new(Mutex::new(
        crate::store::Store::open(&imported_directory).unwrap(),
    ));
    let task=crate::api::dispatch(&store,"POST","/api/tasks",&serde_json::to_vec(&serde_json::json!({"name":"Browser graph","targets":"localhost","ports":site.address.port().to_string(),"assessments":true,"nuclei":false,"advanced":{"web_scanner":config}})).unwrap()).unwrap();
    {
        let mut db = store.lock().unwrap();
        let task = db
            .workspace
            .tasks
            .iter_mut()
            .find(|old| old.id == task["id"].as_str().unwrap())
            .unwrap();
        task.status = "completed".into();
        let mut service:crate::model::Service=serde_json::from_value(serde_json::json!({"port":site.address.port(),"protocol":"TCP","name":"HTTP","basis":"observed","evidence":"fixture"})).unwrap();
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
    assert!(!exported.to_string().contains("PRIVATE_SAMPLE"));
    crate::api::dispatch(
        &imported,
        "POST",
        "/api/import",
        &serde_json::to_vec(&exported).unwrap(),
    )
    .unwrap();
    let html = crate::report::html_report(&store, "/api/report?template=technical").unwrap();
    assert!(html.contains("client_query_names"));
    assert!(html.contains("unix-ipc-only"));
    assert!(!html.contains("PRIVATE_SAMPLE"));
    drop(store);
    let restored = crate::store::Store::open(&directory).unwrap();
    let task = &restored.workspace.tasks[0];
    assert!(task.advanced.web_scanner.browser.enabled);
    let report = &task.assets[0].services[0].fingerprint.web_scans[0];
    report.validate().unwrap();
    assert_eq!(report.browser.as_ref().unwrap().states.len(), 2);
    drop(restored);
    drop(imported);
    std::fs::remove_dir_all(directory).unwrap();
    std::fs::remove_dir_all(imported_directory).unwrap();
    site.finish();
}

#[test]
fn browser_transient_retries_share_budgets_and_retain_the_final_response() {
    let _serial = crate::chromium::serial_test_guard();
    let mut calls = 0;
    let site = Site::new(move |_| {
        calls += 1;
        let mut response = reply(
            "text/html",
            if calls == 1 {
                "retry"
            } else {
                "<h1>ready</h1>"
            },
        );
        if calls == 1 {
            response.status = 429;
            response.headers.push_str("Retry-After: 0\r\n");
        }
        response
    });
    let mut config = config();
    config.max_retries = 1;
    config.browser.max_states = 1;
    let report = site.run(&config);
    report.validate().unwrap();
    assert_eq!(report.requests, 2);
    assert_eq!(report.coverage.retries, 1);
    assert_eq!(report.coverage.discarded_bytes, 5);
    assert_eq!(report.pages.len(), 1);
    assert_eq!(report.pages[0].status, 200);
    assert_eq!(report.browser.as_ref().unwrap().requests, 2);
    assert_eq!(site.finish().len(), 2);
    let site = Site::new(|_| Reply {
        status: 429,
        headers: "Content-Type: text/html\r\nRetry-After: 0\r\n".into(),
        body: b"retry".to_vec(),
    });
    config.max_pages = 1;
    config.max_requests = 1;
    let report = site.run(&config);
    report.validate().unwrap();
    assert_eq!(report.requests, 1);
    assert_eq!(report.coverage.retries, 0);
    assert_eq!(report.pages[0].status, 429);
    assert!(
        !report
            .browser
            .as_ref()
            .unwrap()
            .events
            .iter()
            .any(|event| event.reason == "retry_scheduled")
    );
    assert_eq!(site.finish().len(), 1);
}

#[test]
fn large_api_documents_remain_observed_http_with_explicit_parser_coverage_limits() {
    let _serial = crate::chromium::serial_test_guard();
    let document=serde_json::json!({"openapi":"3.1.0","description":"x".repeat(40000),"paths":{"/app/users":{"get":{}}}}).to_string();
    let site = Site::new(move |_| reply("application/json", &document));
    let mut config = config();
    config.browser.max_states = 1;
    let report = site.run(&config);
    report.validate().unwrap();
    assert_eq!(report.api.operations.len(), 0);
    assert_eq!(report.coverage.unsupported_documents, 1);
    assert!(
        report
            .limitations
            .iter()
            .any(|reason| reason.contains("32 KiB API contract parser budget"))
    );
    assert!(report.pages[0].body_complete);
    assert!(report.pages[0].bytes > 32768);
    assert_eq!(site.finish().len(), 1);
}

#[test]
fn native_crawl_discovers_links_after_a_large_html_document() {
    let _serial = crate::chromium::serial_test_guard();
    let html = format!(
        "<main>{}</main><a href='/app/child'>child</a>",
        "x".repeat(164720)
    );
    let site = Site::new(move |path| {
        if path == "/app" {
            reply("text/html", &html)
        } else {
            reply("text/html", "<h1>Child</h1>")
        }
    });
    let config = Config {
        full_site: true,
        enabled: true,
        max_pages: 4,
        max_requests: 8,
        max_depth: 2,
        max_bytes: 1048576,
        max_seconds: 10,
        discover_robots: false,
        discover_sitemap: false,
        soft404_checks: false,
        ..Default::default()
    };
    let report = site.run(&config);
    assert!(
        report.pages.iter().any(|page| page.path == "/app"),
        "Large seed was not collected: {:?}",
        report.limitations
    );
    assert!(report.pages.iter().any(|page| page.path == "/app/child"));
    assert!(report.bytes > 164720);
    report.validate().unwrap();
    assert_eq!(site.finish().len(), report.requests);
}

#[test]
fn whole_site_browser_ignores_legacy_run_quotas_and_renders_the_complete_frontier() {
    let _serial = crate::chromium::serial_test_guard();
    let site = Site::new(|path| {
        if path == "/app" {
            let links = (b'a'..=b'l')
                .map(|letter| format!("<a href='/app/{}'>Page</a>", char::from(letter)))
                .collect::<String>();
            reply(
                "text/html",
                format!(
                    "<!doctype html><html><head><title>Full site</title></head><body>{links}<script>const a=document.createElement('a');a.href='/app/rendered';a.textContent='Rendered';document.body.append(a);</script></body></html>"
                ),
            )
        } else {
            reply(
                "text/html",
                "<!doctype html><html><head><title>Page</title></head><body>Leaf<a href='/app'>Home</a><form action='/search' method='GET'><input name='q'></form></body></html>",
            )
        }
    });
    let mut settings = config();
    settings.full_site = true;
    settings.max_pages = 1;
    settings.max_requests = 1;
    settings.max_depth = 0;
    settings.max_seconds = 1;
    settings.max_bytes = 32768;
    settings.browser.max_states = 1;
    settings.browser.max_interactions = 0;
    settings.browser.max_events = 16;
    settings.discover_robots = false;
    settings.discover_sitemap = false;
    settings.soft404_checks = false;
    let report = site.run(&settings);
    assert!(
        report.pages.iter().any(|page| page.path == "/"),
        "Whole-site mode must include the origin root"
    );
    assert!(
        report.pages.iter().any(|page| page.path == "/app/rendered"),
        "Rendered links must be discovered: {:?}",
        report.limitations
    );
    for letter in b'a'..=b'l' {
        assert!(
            report
                .pages
                .iter()
                .any(|page| page.path == format!("/app/{}", char::from(letter)))
        );
    }
    assert!(
        report
            .browser
            .as_ref()
            .is_some_and(|browser| browser.states.len() > settings.browser.max_states)
    );
    let browser = report.browser.as_ref().unwrap();
    assert_eq!(
        browser
            .events
            .iter()
            .filter(|event| event.source == "dom_link" && event.path.as_deref() == Some("/app"))
            .count(),
        1,
        "Repeated navigation advertisements must not grow the event ledger"
    );
    assert!(
        report
            .surfaces
            .iter()
            .filter(|surface| surface.path == "/search"
                && surface.inputs.iter().any(|name| name == "q"))
            .count()
            <= 2,
        "The same static/browser form must be retained once per source"
    );
    report.validate().unwrap();
    assert_eq!(site.finish().len(), report.requests);
}

#[test]
fn full_site_static_script_browser_handoff_wire_count() {
    let _serial = crate::chromium::serial_test_guard();
    let site = Site::new(|path| {
        if path == "/app/script.js" {
            let mut response = reply(
                "application/javascript",
                "globalThis.staticHandoffFixture=true;",
            );
            response
                .headers
                .push_str("Cache-Control: public, max-age=300, immutable\r\n");
            response
        } else {
            reply(
                "text/html",
                "<html><head><script src='/app/script.js'></script></head><body>handoff fixture</body></html>",
            )
        }
    });
    let mut settings = config();
    settings.full_site = true;
    settings.discover_robots = false;
    settings.discover_sitemap = false;
    settings.discover_paths = false;
    settings.soft404_checks = false;
    let report = site.run(&settings);
    report.validate().unwrap();
    let browser = report.browser.as_ref().unwrap();
    assert!(!browser.states.is_empty());
    let requests = site.finish();
    let script_requests = requests
        .iter()
        .filter(|request| request.path == "/app/script.js")
        .count();
    eprintln!(
        "static_script_handoff script_wire_requests={script_requests} all_wire_requests={} report_requests={}",
        requests.len(),
        report.requests
    );
    assert_eq!(script_requests, 1);
    assert!(
        browser
            .events
            .iter()
            .any(|event| event.path.as_deref() == Some("/app/script.js")
                && event.reason == "cache_replay"
                && !event.requested
                && event.bytes == 0)
    );
    assert_eq!(report.requests, requests.len());
}

#[test]
fn full_site_private_scripts_are_recollected_for_the_anonymous_renderer() {
    let _serial = crate::chromium::serial_test_guard();
    let site = Site::new(|path| {
        if path == "/app/script.js" {
            let mut response = reply(
                "application/javascript",
                "globalThis.privateHandoffFixture=true;",
            );
            response.headers.push_str("Cache-Control: private, max-age=300, immutable\r\nSet-Cookie: fixture=private-value; HttpOnly\r\n");
            response
        } else {
            reply(
                "text/html",
                "<html><head><script src='/app/script.js'></script></head><body>private handoff fixture</body></html>",
            )
        }
    });
    let mut settings = config();
    settings.full_site = true;
    settings.discover_robots = false;
    settings.discover_sitemap = false;
    settings.discover_paths = false;
    settings.soft404_checks = false;
    let report = site.run(&settings);
    report.validate().unwrap();
    let requests = site.finish();
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.path == "/app/script.js")
            .count(),
        2
    );
    assert_eq!(report.requests, requests.len());
    assert!(
        requests
            .iter()
            .all(|request| !request.headers.to_ascii_lowercase().contains("cookie:"))
    );
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("private-value")
    );
}
