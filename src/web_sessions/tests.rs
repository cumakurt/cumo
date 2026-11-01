// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::TcpListener,
    thread,
};
#[derive(Clone)]
pub(crate) struct Request {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: String,
}
pub(crate) struct Fixture {
    pub address: SocketAddr,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<Vec<Request>>>,
}
impl Fixture {
    pub(crate) fn new(
        handler: impl FnMut(&Request) -> (u16, Vec<(String, String)>, String) + Send + 'static,
    ) -> Self {
        Self::with_timeout(Duration::from_secs(20), handler)
    }
    pub(crate) fn with_timeout(
        timeout: Duration,
        mut handler: impl FnMut(&Request) -> (u16, Vec<(String, String)>, String) + Send + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let done = stop.clone();
        let worker = thread::spawn(move || {
            let mut records = Vec::new();
            let until = Instant::now() + timeout;
            while !done.load(Ordering::Acquire) && Instant::now() < until {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                let mut bytes = Vec::new();
                let mut byte = [0];
                while bytes.len() < 16384 && !bytes.ends_with(b"\r\n\r\n") {
                    if stream.read(&mut byte).unwrap_or(0) == 0 {
                        break;
                    }
                    bytes.push(byte[0]);
                }
                if !bytes.ends_with(b"\r\n\r\n") {
                    continue;
                }
                let head = String::from_utf8(bytes).unwrap();
                let mut lines = head.lines();
                let line = lines.next().unwrap().split_whitespace().collect::<Vec<_>>();
                let headers = lines
                    .filter_map(|line| line.split_once(':'))
                    .map(|(k, v)| (k.to_ascii_lowercase(), v.trim().into()))
                    .collect::<BTreeMap<String, String>>();
                let length = headers
                    .get("content-length")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(0);
                assert!(length <= 8192);
                let mut body = vec![0; length];
                if stream.read_exact(&mut body).is_err() {
                    continue;
                }
                let request = Request {
                    method: line[0].into(),
                    path: line[1].into(),
                    headers,
                    body: String::from_utf8(body).unwrap(),
                };
                let (status, mut headers, body) = handler(&request);
                records.push(request);
                if !headers
                    .iter()
                    .any(|h| h.0.eq_ignore_ascii_case("Content-Type"))
                {
                    headers.push(("Content-Type".into(), "application/json".into()));
                }
                let mut response = format!(
                    "HTTP/1.1 {status} Fixture\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
                for (k, v) in headers {
                    response.push_str(&format!("{k}: {v}\r\n"));
                }
                response.push_str("\r\n");
                response.push_str(&body);
                let _ = stream.write_all(response.as_bytes());
            }
            records
        });
        Self {
            address,
            stop,
            worker: Some(worker),
        }
    }
    pub(crate) fn binding(&self) -> Binding {
        Binding {
            task_id: "fixture".into(),
            asset_host: "127.0.0.1".into(),
            host: "127.0.0.1".into(),
            address: self.address,
            interface: String::new(),
            tls: false,
            root: "/app".into(),
        }
    }
    pub(crate) fn finish(mut self) -> Vec<Request> {
        self.stop.store(true, Ordering::Release);
        self.worker.take().unwrap().join().unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            worker.join().unwrap();
        }
    }
}
fn create_value(address: SocketAddr) -> Value {
    json!({"task_id":"fixture","host":"127.0.0.1","port":address.port(),"scheme":"http","root":"/app","role":{"name":"admin","authorization":"Bearer PRIVATE_SAMPLE"},"assertion":{"path":"/app/me","status":200,"contains":"identity:admin","absent":["signed-out"]}})
}
fn create_input(address: SocketAddr) -> Create {
    serde_json::from_value(create_value(address)).unwrap()
}
fn budget() -> Budget {
    Budget::new(16, 524288, 10)
}
#[test]
fn session_program_validation_rejects_implicit_mutations_and_undefined_tokens() {
    let base = create_value("127.0.0.1:12345".parse().unwrap());
    serde_json::from_value::<Create>(base.clone())
        .unwrap()
        .validate()
        .unwrap();
    for (key, value) in [
        ("root", json!("/app/../other")),
        ("ttl_seconds", json!(1801)),
        (
            "assertion",
            json!({"path":"/app/me","status":200,"contains":""}),
        ),
        (
            "assertion",
            json!({"path":"/outside","status":200,"contains":"ok"}),
        ),
        ("authorization_variable", json!("unknown")),
        ("ca_pem", json!("-----BEGIN PRIVATE KEY-----")),
        (
            "login",
            json!([{"path":"/app/login","method":"DELETE","status":200}]),
        ),
        (
            "login",
            json!([{"path":"/app/login","method":"POST","encoding":"json","fields":{"csrf":{"source":"variable","name":"not-extracted"}},"status":200}]),
        ),
    ] {
        let mut invalid = base.clone();
        invalid[key] = value;
        assert!(
            serde_json::from_value::<Create>(invalid)
                .unwrap()
                .validate()
                .is_err(),
            "{key}"
        );
    }
    let mut unknown = base;
    unknown["login"] = json!([{"path":"/app/login","method":"POST","encoding":"json","status":200,"follow_redirects":true}]);
    assert!(serde_json::from_value::<Create>(unknown).is_err());
}
#[test]
fn explicit_step_headers_accept_bounded_names_and_reject_reserved_or_malformed_ones() {
    let base = create_value("127.0.0.1:12345".parse().unwrap());
    let with_login_headers = |headers: Value| {
        let mut input = base.clone();
        input["login"] = json!([{"path":"/app/login","method":"POST","encoding":"json","fields":{},"headers":headers,"status":200}]);
        serde_json::from_value::<Create>(input).unwrap()
    };
    with_login_headers(json!({
        "authorization":{"source":"literal","value":"Bearer CUSTOM_SAMPLE"},
        "x-requested-with":{"source":"literal","value":"XMLHttpRequest"},
        "referer":{"source":"literal","value":"http://127.0.0.1/app/login"}
    }))
    .validate()
    .unwrap();
    for name in [
        "host",
        "content-length",
        "cookie",
        "connection",
        "transfer-encoding",
        "content-type",
        "origin",
        "X-Requested-With",
        "x requested",
        "x@y",
        "",
    ] {
        let mut headers = serde_json::Map::new();
        headers.insert(name.into(), json!({"source":"literal","value":"v"}));
        assert!(
            with_login_headers(Value::Object(headers))
                .validate()
                .is_err(),
            "{name}"
        );
    }
    let oversized_name = "x".repeat(65);
    let oversized_value = "a".repeat(8193);
    let mut named = serde_json::Map::new();
    named.insert(oversized_name, json!({"source":"literal","value":"v"}));
    for headers in [
        Value::Object(named),
        json!({"x-requested-with":{"source":"literal","value":oversized_value}}),
        json!({"x-requested-with":{"source":"literal","value":"line\r\nbreak"}}),
        json!({"x-requested-with":{"source":"literal","value":"tab\tvalue"}}),
    ] {
        assert!(with_login_headers(headers).validate().is_err());
    }
}
#[test]
fn declared_login_headers_reach_only_the_declared_step() {
    let fixture = Fixture::new(|request| match request.path.as_str() {
        "/app/login" => {
            assert_eq!(request.method, "POST");
            assert_eq!(
                request.headers.get("x-requested-with").map(String::as_str),
                Some("XMLHttpRequest")
            );
            assert_eq!(
                request.headers.get("referer").map(String::as_str),
                Some("http://127.0.0.1/app/login")
            );
            (200, vec![], "{\"access\":\"TOKEN_SAMPLE\"}".into())
        }
        "/app/me" | "/app/data" => {
            assert!(!request.headers.contains_key("x-requested-with"));
            assert!(!request.headers.contains_key("referer"));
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
        }
        _ => (200, vec![], "private response".into()),
    });
    let mut value = create_value(fixture.address);
    value["role"] = json!({"name":"admin"});
    value["login"] = json!([{"path":"/app/login","method":"POST","encoding":"json","fields":{"password":{"source":"literal","value":"PRIVATE_SAMPLE"}},"headers":{"x-requested-with":{"source":"literal","value":"XMLHttpRequest"},"referer":{"source":"literal","value":"http://127.0.0.1/app/login"}},"status":200}]);
    let input: Create = serde_json::from_value(value).unwrap();
    input.validate().unwrap();
    let binding = fixture.binding();
    let registry = Registry::default();
    let mut limits = budget();
    let session = registry
        .create(binding.clone(), input, &mut limits, &mut || true)
        .unwrap();
    assert_eq!(session.state, "ready");
    assert_eq!(
        registry
            .fetch(
                SessionRequest {
                    id: &session.id,
                    role: "admin",
                    binding: &binding,
                    path: "/app/data"
                },
                &mut limits,
                &mut || true
            )
            .unwrap()
            .body,
        b"private response"
    );
    let records = fixture.finish();
    assert_eq!(records.len(), 4);
    assert_eq!(
        records
            .iter()
            .filter(|request| request.path == "/app/login")
            .count(),
        1
    );
}
#[test]
fn invalid_private_request_types_never_echo_their_values() {
    let directory = std::env::temp_dir().join(crate::operations::id("cumo-session-private-input"));
    let store = Arc::new(Mutex::new(crate::store::Store::open(&directory).unwrap()));
    for (path, body) in [
        (
            "/api/detection/web/assess",
            json!({"task_id":"x","host":"127.0.0.1","port":"PRIVATE_SAMPLE","scheme":"http","roles":[],"routes":[]}),
        ),
        (
            "/api/native/web-sessions/create",
            json!({"role":"PRIVATE_SAMPLE"}),
        ),
    ] {
        let error = crate::api::dispatch(&store, "POST", path, &serde_json::to_vec(&body).unwrap())
            .unwrap_err();
        assert!(!error.contains("PRIVATE_SAMPLE"));
    }
    assert!(
        store
            .lock()
            .unwrap()
            .web_sessions
            .list()
            .unwrap()
            .is_empty()
    );
    drop(store);
    std::fs::remove_dir_all(directory).unwrap();
}
#[test]
fn jar_honors_paths_exact_domain_secure_expiry_and_import_rotation() {
    let until = Instant::now() + Duration::from_secs(300);
    let mut jar = cookies::Jar::default();
    jar.import("session=PRIVATE_SAMPLE", "/app", false, until)
        .unwrap();
    jar.update(
        &["session=ROTATED_SAMPLE; Path=/; HttpOnly; Max-Age=300".into()],
        "example.test",
        "/app/login",
        true,
        until,
    )
    .unwrap();
    assert_eq!(jar.header("/app/data", true), "session=ROTATED_SAMPLE");
    jar.update(
        &["narrow=value; Path=/app/narrow; Secure".into()],
        "example.test",
        "/app/login",
        true,
        until,
    )
    .unwrap();
    assert!(!jar.header("/app/narrowed", true).contains("narrow"));
    assert!(!jar.header("/app/narrow", false).contains("narrow"));
    assert!(
        jar.header("/app/narrow/child", true)
            .starts_with("narrow=value")
    );
    jar.update(
        &["session=; Path=/; Max-Age=0".into()],
        "example.test",
        "/app/login",
        true,
        until,
    )
    .unwrap();
    assert!(!jar.header("/app/data", true).contains("session"));
    for cookie in [
        "s=x; Domain=test",
        "s=x; Domain=other.test",
        "s=x; Path=/app; Path=/",
        "s=x; Expires=invalid",
        "__Host-s=x; Secure; Path=/app",
        "__Secure-s=x",
    ] {
        assert!(
            jar.update(&[cookie.into()], "example.test", "/app/login", true, until)
                .is_err()
        );
    }
    jar.update(
        &["expired=x; Expires=Sun, 06 Nov 1994 08:49:37 GMT".into()],
        "example.test",
        "/app/login",
        true,
        until,
    )
    .unwrap();
    assert!(!jar.header("/app", true).contains("expired"));
    jar.update(
        &["d=x; Domain=.example.test".into()],
        "example.test",
        "/app/login",
        true,
        until,
    )
    .unwrap();
    assert!(jar.header("/app", true).contains("d=x"));
}
#[test]
#[ignore = "requires controlled loopback HTTP peers"]
fn imported_sessions_are_asserted_scoped_revocable_and_never_anonymous_fallback() {
    let fixture = Fixture::new(|request| {
        (
            200,
            vec![],
            if request.path == "/app/me" {
                "identity:admin".into()
            } else {
                "private response".into()
            },
        )
    });
    let registry = Registry::default();
    let binding = fixture.binding();
    let mut limits = budget();
    let session = registry
        .create(
            binding.clone(),
            create_input(fixture.address),
            &mut limits,
            &mut || true,
        )
        .unwrap();
    assert_eq!(session.state, "ready");
    assert_eq!(session.generation, 1);
    assert_eq!(limits.requests, 1);
    let response = registry
        .fetch(
            SessionRequest {
                id: &session.id,
                role: "admin",
                binding: &binding,
                path: "/app/data",
            },
            &mut limits,
            &mut || true,
        )
        .unwrap();
    assert_eq!(response.body, b"private response");
    assert_eq!(limits.requests, 3);
    for (role, path) in [
        ("viewer", "/app/data"),
        ("admin", "/outside"),
        ("admin", "/application"),
    ] {
        assert!(
            registry
                .fetch(
                    SessionRequest {
                        id: &session.id,
                        role,
                        binding: &binding,
                        path
                    },
                    &mut limits,
                    &mut || true
                )
                .is_err()
        );
    }
    let mut different = binding.clone();
    different.address.set_port(binding.address.port() + 1);
    assert!(
        registry
            .fetch(
                SessionRequest {
                    id: &session.id,
                    role: "admin",
                    binding: &different,
                    path: "/app/data"
                },
                &mut limits,
                &mut || true
            )
            .is_err()
    );
    let other = Registry::default();
    assert!(
        other
            .fetch(
                SessionRequest {
                    id: &session.id,
                    role: "admin",
                    binding: &binding,
                    path: "/app/data"
                },
                &mut limits,
                &mut || true
            )
            .is_err()
    );
    assert!(
        registry
            .refresh(&session.id, &mut limits, &mut || true)
            .is_err()
    );
    assert_eq!(registry.list().unwrap()[0].state, "ready");
    assert_eq!(registry.revoke(&session.id).unwrap().state, "revoked");
    assert!(
        registry
            .fetch(
                SessionRequest {
                    id: &session.id,
                    role: "admin",
                    binding: &binding,
                    path: "/app/data"
                },
                &mut limits,
                &mut || true
            )
            .is_err()
    );
    let saved = serde_json::to_string(&registry.list().unwrap()).unwrap();
    assert!(!saved.contains("PRIVATE_SAMPLE"));
    assert!(!saved.contains("identity:admin"));
    let requests = fixture.finish();
    assert_eq!(requests.len(), 3);
    assert!(requests.iter().all(
        |r| r.headers.get("authorization").map(String::as_str) == Some("Bearer PRIVATE_SAMPLE")
    ));
}
#[test]
#[ignore = "requires controlled loopback HTTP peers"]
fn status_200_login_forms_or_wrong_markers_do_not_establish_a_session() {
    for (body, media) in [
        ("signed-out", "text/html"),
        (
            "identity:admin <form><input type='password'></form>",
            "TEXT/HTML; charset=utf-8",
        ),
        (
            "<html>identity:admin <form><input type='password'></form></html>",
            "text/plain",
        ),
    ] {
        let fixture = Fixture::new(move |_| {
            (
                200,
                vec![("Content-Type".into(), media.into())],
                body.into(),
            )
        });
        let registry = Registry::default();
        let session = registry
            .create(
                fixture.binding(),
                create_input(fixture.address),
                &mut budget(),
                &mut || true,
            )
            .unwrap();
        assert_eq!(session.state, "failed");
        assert!(
            registry
                .entry(&session.id)
                .unwrap()
                .runtime
                .lock()
                .unwrap()
                .is_none()
        );
        assert_eq!(fixture.finish().len(), 1);
    }
}
#[test]
#[ignore = "requires controlled loopback HTTP peers"]
fn form_login_uses_extracted_csrf_cookie_and_rotates_tokens_on_explicit_refresh() {
    let stale = Arc::new(AtomicBool::new(false));
    let expired = stale.clone();
    let fixture = Fixture::new(move |request| {
        match request.path.as_str(){
        "/app/start"=>(200,vec![("Content-Type".into(),"text/html".into()),("Set-Cookie".into(),"preflight=COOKIE_SAMPLE; Path=/app".into())],"<script>const fake=\"<input name=csrf type=hidden value=WRONG>\";</script><form><input type=hidden name=csrf value='CSRF&amp;SAMPLE'></form>".into()),
        "/app/login"=>{assert_eq!(request.method,"POST");assert!(request.body.contains("csrf=CSRF%26SAMPLE"));assert!(request.body.contains("password=PRIVATE_SAMPLE"));assert!(request.headers["cookie"].contains("preflight=COOKIE_SAMPLE"));(200,vec![("Set-Cookie".into(),"session=FIRST_SAMPLE; Path=/app; HttpOnly".into())],"{\"csrf\":\"REFRESH_SAMPLE\"}".into())},
        "/app/refresh"=>{assert_eq!(request.method,"POST");assert_eq!(request.headers["x-csrf-token"],"REFRESH_SAMPLE");assert!(request.body.contains("REFRESH_SAMPLE"));expired.store(false,Ordering::Release);(200,vec![("Set-Cookie".into(),"session=SECOND_SAMPLE; Path=/app; HttpOnly".into())],"{\"csrf\":\"NEXT_SAMPLE\"}".into())},
        "/app/me"=>{if expired.load(Ordering::Acquire){(401,vec![],"signed-out".into())}else{assert!(request.headers["cookie"].contains("session="));(200,vec![],"identity:admin".into())}},
        _=>(200,vec![],"private response".into())
    }
    });
    let mut value = create_value(fixture.address);
    value["role"] = json!({"name":"admin"});
    value["login"] = json!([{"path":"/app/start","method":"GET","status":200,"extract":[{"variable":"csrf","from":{"source":"hidden","name":"csrf"}}]},{"path":"/app/login","method":"POST","encoding":"form","fields":{"csrf":{"source":"variable","name":"csrf"},"password":{"source":"literal","value":"PRIVATE_SAMPLE"}},"status":200,"extract":[{"variable":"refresh","from":{"source":"json","pointer":"/csrf"}}]}]);
    value["refresh"] = json!([{"path":"/app/refresh","method":"POST","encoding":"json","fields":{"csrf":{"source":"variable","name":"refresh"}},"headers":{"x-csrf-token":{"source":"variable","name":"refresh"}},"status":200,"extract":[{"variable":"refresh","from":{"source":"json","pointer":"/csrf"}}]}]);
    let input: Create = serde_json::from_value(value).unwrap();
    input.validate().unwrap();
    let binding = fixture.binding();
    let registry = Registry::default();
    let mut limits = budget();
    let session = registry
        .create(binding.clone(), input, &mut limits, &mut || true)
        .unwrap();
    assert_eq!(session.state, "ready");
    assert_eq!(limits.requests, 3);
    stale.store(true, Ordering::Release);
    let response = registry
        .fetch(
            SessionRequest {
                id: &session.id,
                role: "admin",
                binding: &binding,
                path: "/app/data",
            },
            &mut limits,
            &mut || true,
        )
        .unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(limits.requests, 7);
    assert_eq!(registry.list().unwrap()[0].generation, 2);
    let records = fixture.finish();
    assert!(records.last().unwrap().headers["cookie"].contains("session=SECOND_SAMPLE"));
    assert!(records.iter().all(|r| r.path.starts_with("/app/")));
    let saved = serde_json::to_string(&registry.list().unwrap()).unwrap();
    for secret in [
        "PRIVATE_SAMPLE",
        "CSRF",
        "COOKIE_SAMPLE",
        "REFRESH_SAMPLE",
        "SECOND_SAMPLE",
        "NEXT_SAMPLE",
    ] {
        assert!(!saved.contains(secret));
    }
}

pub(crate) fn workspace(address: SocketAddr) -> (crate::scanner::SharedStore, std::path::PathBuf) {
    let directory = std::env::temp_dir().join(crate::operations::id("cumo-web-session-test"));
    let mut db = crate::store::Store::open(&directory).unwrap();
    let example: Value =
        serde_json::from_str(include_str!("../../examples/sample-tasks.json")).unwrap();
    let mut task: crate::model::Task = serde_json::from_value(example["tasks"][0].clone()).unwrap();
    task.id = "fixture".into();
    task.targets = "127.0.0.1".into();
    task.ports = address.port().to_string();
    task.status = "imported".into();
    task.checked = 0;
    task.total = 1;
    task.findings.clear();
    task.assets.truncate(1);
    task.assets[0].host = "127.0.0.1".into();
    task.assets[0].services.truncate(1);
    task.http_proxy.clear();
    task.network_interface.clear();
    let service = &mut task.assets[0].services[0];
    service.port = address.port();
    service.fingerprint = Default::default();
    service.web_pages = vec![crate::model::WebPage {
        url: format!("http://{address}/"),
        scheme: "http".into(),
        status_code: 200,
        content_type: "application/json".into(),
        title: String::new(),
        screenshot: None,
        screenshot_error: None,
        authenticated: false,
    }];
    db.workspace.tasks = vec![task];
    db.save().unwrap();
    (Arc::new(Mutex::new(db)), directory)
}
fn request(store: &crate::scanner::SharedStore, path: &str, body: Value) -> Value {
    crate::api::dispatch(store, "POST", path, &serde_json::to_vec(&body).unwrap()).unwrap()
}
#[test]
#[ignore = "requires controlled loopback HTTP peers and an isolated workspace"]
fn native_role_api_reuses_session_identity_and_exports_no_runtime_secrets() {
    let fixture = Fixture::new(|request| {
        let authorized = request
            .headers
            .get("authorization")
            .is_some_and(|v| v == "Bearer PRIVATE_SAMPLE");
        match request.path.as_str() {
            "/app/me" if authorized => (200, vec![], "identity:admin".into()),
            "/app/data" if authorized => (200, vec![], "admin data".into()),
            _ => (401, vec![], "not authorized".into()),
        }
    });
    let (store, directory) = workspace(fixture.address);
    let prepared = request(
        &store,
        "/api/native/web-sessions/create",
        create_value(fixture.address),
    );
    assert_eq!(prepared["session"]["state"], "ready");
    let id = prepared["session"]["id"].as_str().unwrap();
    let role_request = json!({"task_id":"fixture","host":"127.0.0.1","port":fixture.address.port(),"scheme":"http","roles":[{"name":"admin","session_id":id},{"name":"viewer","authorization":"Bearer OTHER_SAMPLE"}],"routes":[{"path":"/app/data","denied_roles":["anonymous","viewer"]}]});
    let report = request(&store, "/api/detection/web/assess", role_request.clone());
    assert_eq!(report["transport"], "native-pinned-verified-v1");
    assert_eq!(report["requests"], 4);
    let checks = report["checks"].as_array().unwrap();
    assert_eq!(checks[0]["outcome"], "checked");
    assert_eq!(checks[1]["outcome"], "observed");
    assert_eq!(checks[1]["session_id"], id);
    assert_eq!(checks[2]["outcome"], "checked");
    let saved = std::fs::read_to_string(directory.join("workspace.json")).unwrap();
    let exported = crate::api::dispatch(&store, "GET", "/api/export", b"")
        .unwrap()
        .to_string();
    for text in [&saved, &exported, &report.to_string()] {
        for marker in [
            "PRIVATE_SAMPLE",
            "OTHER_SAMPLE",
            "identity:admin",
            "admin data",
        ] {
            assert!(!text.contains(marker));
        }
    }
    assert!(!exported.contains("web_sessions"));
    crate::detection::validate(&store.lock().unwrap().workspace.detection).unwrap();
    let registry = store.lock().unwrap().web_sessions.clone();
    registry.revoke(id).unwrap();
    let previous = fixture.finish();
    assert_eq!(previous.len(), 5);
    assert_eq!(
        previous
            .iter()
            .filter(|r| r
                .headers
                .get("authorization")
                .is_some_and(|v| v == "Bearer PRIVATE_SAMPLE"))
            .count(),
        3
    );
    drop(store);
    assert_eq!(registry.list().unwrap()[0].state, "revoked");
    drop(registry);
    let reopened = Arc::new(Mutex::new(crate::store::Store::open(&directory).unwrap()));
    assert!(
        reopened
            .lock()
            .unwrap()
            .web_sessions
            .list()
            .unwrap()
            .is_empty()
    );
    let mut restored = role_request;
    restored["roles"] = json!([{"name":"admin","session_id":id}]);
    restored["routes"][0]["denied_roles"] = json!(["anonymous"]);
    // The literal peer has stopped. The missing reference itself performs no fallback
    // collection; only the separately configured anonymous control may attempt I/O.
    let report = request(&reopened, "/api/detection/web/assess", restored);
    assert_eq!(report["checks"][1]["outcome"], "not_tested");
    assert_eq!(report["checks"][1]["status_code"], Value::Null);
    assert_eq!(report["requests"], 1);
    drop(reopened);
    std::fs::remove_dir_all(directory).unwrap();
}
#[test]
#[ignore = "requires controlled loopback HTTP peers"]
fn json_login_token_extraction_and_per_role_collection_are_separate() {
    let fixture = Fixture::new(|request| match request.path.as_str() {
        "/app/login" => {
            let fields: Value = serde_json::from_str(&request.body).unwrap();
            assert_eq!(request.method, "POST");
            assert_eq!(fields["password"], "PRIVATE_SAMPLE");
            (200, vec![], "{\"access\":\"TOKEN_SAMPLE\"}".into())
        }
        "/app/me" => {
            assert_eq!(request.headers["authorization"], "Bearer TOKEN_SAMPLE");
            (200, vec![], "identity:admin".into())
        }
        _ => (
            200,
            vec![],
            request
                .headers
                .get("authorization")
                .cloned()
                .unwrap_or_default(),
        ),
    });
    let mut value = create_value(fixture.address);
    value["role"] = json!({"name":"admin"});
    value["authorization_variable"] = json!("access");
    value["login"] = json!([{"path":"/app/login","method":"POST","encoding":"json","fields":{"password":{"source":"literal","value":"PRIVATE_SAMPLE"}},"status":200,"extract":[{"variable":"access","from":{"source":"json","pointer":"/access"}}]}]);
    let registry = Registry::default();
    let binding = fixture.binding();
    let mut limits = budget();
    let session = registry
        .create(
            binding.clone(),
            serde_json::from_value(value).unwrap(),
            &mut limits,
            &mut || true,
        )
        .unwrap();
    assert_eq!(session.state, "ready");
    assert_eq!(
        registry
            .fetch(
                SessionRequest {
                    id: &session.id,
                    role: "admin",
                    binding: &binding,
                    path: "/app/data"
                },
                &mut limits,
                &mut || true
            )
            .unwrap()
            .body,
        b"Bearer TOKEN_SAMPLE"
    );
    assert!(
        registry
            .fetch(
                SessionRequest {
                    id: &session.id,
                    role: "viewer",
                    binding: &binding,
                    path: "/app/data"
                },
                &mut limits,
                &mut || true
            )
            .is_err()
    );
    registry.revoke_all();
    assert_eq!(registry.list().unwrap()[0].state, "revoked");
    assert!(
        registry
            .entry(&session.id)
            .unwrap()
            .runtime
            .lock()
            .unwrap()
            .is_none()
    );
    assert_eq!(fixture.finish().len(), 4);
}
#[test]
#[ignore = "requires controlled loopback HTTP peers"]
fn origin_throttling_stops_refresh_and_limits_include_login_and_assertions() {
    let fixture = Fixture::new(|_| (429, vec![], "try later".into()));
    let mut input = create_input(fixture.address);
    input.refresh = serde_json::from_value(
        json!([{"path":"/app/refresh","method":"POST","encoding":"json","fields":{},"status":200}]),
    )
    .unwrap();
    let registry = Registry::default();
    let mut limits = budget();
    let session = registry
        .create(fixture.binding(), input, &mut limits, &mut || true)
        .unwrap();
    assert_eq!(session.state, "failed");
    assert_eq!(limits.requests, 1);
    assert!(
        registry
            .refresh(&session.id, &mut limits, &mut || true)
            .is_ok_and(|s| s.state == "failed")
    );
    assert_eq!(fixture.finish().len(), 1);
    let fixture = Fixture::new(|_| (200, vec![], "identity:admin".into()));
    let mut limits = Budget::new(1, 32768, 5);
    let binding = fixture.binding();
    let session = registry
        .create(
            binding.clone(),
            create_input(fixture.address),
            &mut limits,
            &mut || true,
        )
        .unwrap();
    assert_eq!(session.state, "ready");
    assert!(
        registry
            .fetch(
                SessionRequest {
                    id: &session.id,
                    role: "admin",
                    binding: &binding,
                    path: "/app/data"
                },
                &mut limits,
                &mut || true
            )
            .is_err()
    );
    assert_eq!(limits.requests, 1);
    assert_eq!(fixture.finish().len(), 1);
}
#[test]
#[ignore = "requires controlled loopback HTTP peers"]
fn session_expiry_and_cancellation_prevent_later_credential_requests() {
    let fixture = Fixture::new(|_| (200, vec![], "identity:admin".into()));
    let registry = Registry::default();
    let binding = fixture.binding();
    let mut input = create_input(fixture.address);
    input.ttl_seconds = 1;
    let mut limits = budget();
    let session = registry
        .create(binding.clone(), input, &mut limits, &mut || true)
        .unwrap();
    thread::sleep(Duration::from_millis(1050));
    assert!(
        registry
            .fetch(
                SessionRequest {
                    id: &session.id,
                    role: "admin",
                    binding: &binding,
                    path: "/app/data"
                },
                &mut limits,
                &mut || true
            )
            .is_err()
    );
    assert_eq!(registry.list().unwrap()[0].state, "expired");
    assert!(
        registry
            .entry(&session.id)
            .unwrap()
            .runtime
            .lock()
            .unwrap()
            .is_none()
    );
    assert_eq!(fixture.finish().len(), 1);
    let fixture = Fixture::new(|_| (200, vec![], "identity:admin".into()));
    let session = registry
        .create(
            fixture.binding(),
            create_input(fixture.address),
            &mut budget(),
            &mut || false,
        )
        .unwrap();
    assert_eq!(session.state, "failed");
    assert!(fixture.finish().is_empty());
}

#[test]
#[ignore = "requires controlled loopback HTTP peers"]
fn revocation_interrupts_an_in_flight_assertion_without_waiting_for_its_runtime_lock() {
    let (send, receive) = std::sync::mpsc::channel();
    let mut count = 0;
    let fixture = Fixture::new(move |_| {
        count += 1;
        if count == 2 {
            send.send(()).unwrap();
            thread::sleep(Duration::from_millis(500));
        }
        (200, vec![], "identity:admin".into())
    });
    let binding = fixture.binding();
    let registry = Arc::new(Registry::default());
    let session = registry
        .create(
            binding.clone(),
            create_input(fixture.address),
            &mut budget(),
            &mut || true,
        )
        .unwrap();
    let runtime = registry.clone();
    let id = session.id.clone();
    let collector = thread::spawn(move || {
        runtime
            .fetch(
                SessionRequest {
                    id: &id,
                    role: "admin",
                    binding: &binding,
                    path: "/app/data",
                },
                &mut budget(),
                &mut || true,
            )
            .is_err()
    });
    receive.recv_timeout(Duration::from_secs(2)).unwrap();
    let start = Instant::now();
    assert_eq!(registry.revoke(&session.id).unwrap().state, "revoked");
    assert!(start.elapsed() < Duration::from_millis(250));
    assert!(collector.join().unwrap());
    assert!(start.elapsed() < Duration::from_millis(400));
    assert!(
        registry
            .entry(&session.id)
            .unwrap()
            .runtime
            .lock()
            .unwrap()
            .is_none()
    );
    assert_eq!(fixture.finish().len(), 2);
}
#[test]
#[ignore = "requires controlled loopback HTTP peers"]
fn redirect_and_ambiguous_token_responses_never_trigger_unconfigured_followups() {
    let canary = TcpListener::bind("127.0.0.1:0").unwrap();
    canary.set_nonblocking(true).unwrap();
    let outside = canary.local_addr().unwrap();
    let fixture = Fixture::new(move |_| {
        (
            302,
            vec![(
                "Location".into(),
                format!("http://{outside}/elsewhere?token=PRIVATE_SAMPLE"),
            )],
            String::new(),
        )
    });
    let registry = Registry::default();
    let session = registry
        .create(
            fixture.binding(),
            create_input(fixture.address),
            &mut budget(),
            &mut || true,
        )
        .unwrap();
    assert_eq!(session.state, "failed");
    assert!(canary.accept().is_err());
    assert_eq!(fixture.finish().len(), 1);
    assert!(
        !serde_json::to_string(&session)
            .unwrap()
            .contains("PRIVATE_SAMPLE")
    );
    let fixture = Fixture::new(|_| {
        (
            200,
            vec![],
            "{\"token\":\"FIRST_SAMPLE\",\"token\":\"SECOND_SAMPLE\"}".into(),
        )
    });
    let mut value = create_value(fixture.address);
    value["role"] = json!({"name":"admin"});
    value["authorization_variable"] = json!("token");
    value["login"] = json!([{"path":"/app/login","method":"POST","encoding":"json","fields":{"password":{"source":"literal","value":"PRIVATE_SAMPLE"}},"status":200,"extract":[{"variable":"token","from":{"source":"json","pointer":"/token"}}]}]);
    let session = registry
        .create(
            fixture.binding(),
            serde_json::from_value(value).unwrap(),
            &mut budget(),
            &mut || true,
        )
        .unwrap();
    assert_eq!(session.state, "failed");
    assert_eq!(fixture.finish().len(), 1);
}
#[test]
#[ignore = "requires openssl, python3 and controlled loopback TLS peers"]
fn credential_transport_verifies_chain_and_hostname_before_sending_session_values() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    let directory = std::env::temp_dir().join(crate::operations::id("cumo-session-tls"));
    std::fs::create_dir(&directory).unwrap();
    let output = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "key.pem",
            "-out",
            "cert.pem",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
        ])
        .current_dir(&directory)
        .output()
        .unwrap();
    assert!(output.status.success());
    let script = r#"import socket, ssl, sys, json, time
context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); context.load_cert_chain('cert.pem','key.pem')
listener=socket.socket(); listener.bind(('127.0.0.1',0)); listener.listen(); listener.settimeout(.2)
print(listener.getsockname()[1],flush=True)
end=time.monotonic()+30
while time.monotonic()<end:
    try: raw,_=listener.accept()
    except socket.timeout: continue
    raw.settimeout(2)
    try:
        with context.wrap_socket(raw,server_side=True) as peer:
            data=b''
            while b'\r\n\r\n' not in data and len(data)<16384:
                block=peer.recv(1024)
                if not block: break
                data+=block
            if data:
                with open('requests.jsonl','a') as records: records.write(json.dumps(data.decode('ascii'))+'\n')
                asset=data.startswith(b'GET /app/asset.js?')
                body=b'X'*100000 if asset else b'identity:admin'
                media=b'application/javascript' if asset else b'application/json'
                peer.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: '+media+b'\r\nConnection: close\r\nContent-Length: '+str(len(body)).encode()+b'\r\n\r\n'+body)
    except (ssl.SSLError,OSError): raw.close()
"#;
    let mut child = Command::new("python3")
        .args(["-u", "-c", script])
        .current_dir(&directory)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    struct Cleanup(std::process::Child, std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
            let _ = std::fs::remove_dir_all(&self.1);
        }
    }
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let port = line.trim().parse::<u16>().unwrap();
    let _cleanup = Cleanup(child, directory.clone());
    let ca = std::fs::read_to_string(directory.join("cert.pem")).unwrap();
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    let registry = Registry::default();
    for (host, trust, ready) in [
        ("localhost", ca.as_str(), true),
        ("localhost", "", false),
        ("wrong.invalid", ca.as_str(), false),
        ("127.0.0.1", ca.as_str(), false),
    ] {
        let binding = Binding {
            task_id: "fixture".into(),
            asset_host: host.into(),
            host: host.into(),
            address,
            interface: String::new(),
            tls: true,
            root: "/app".into(),
        };
        let mut input = create_input(address);
        input.host = host.into();
        input.scheme = "https".into();
        input.ca_pem = trust.into();
        let session = registry
            .create(binding.clone(), input, &mut budget(), &mut || true)
            .unwrap();
        assert_eq!(
            session.state,
            if ready { "ready" } else { "failed" },
            "{host}"
        );
        if ready {
            let reference = model::Reference {
                id: session.id,
                role: "admin".into(),
            };
            let mut access = registry
                .crawl_access(&reference, binding.endpoint(), "/app", &|_| true)
                .unwrap();
            let mut limits = Budget::crawl(8, 524288, Instant::now() + Duration::from_secs(5));
            let response = access
                .fetch("/app/asset.js?v=green", 131072, &mut limits, &mut || true)
                .unwrap();
            assert_eq!(response.body.len(), 100000);
        }
    }
    let requests = std::fs::read_to_string(directory.join("requests.jsonl")).unwrap();
    assert_eq!(requests.lines().count(), 3);
    assert!(requests.contains("authorization: Bearer PRIVATE_SAMPLE"));
    assert!(requests.contains("Host: localhost:"));
}
#[test]
#[ignore = "requires controlled loopback HTTP peers and isolated workspace files"]
fn session_api_requires_observations_and_invalidates_deleted_task_references() {
    let fixture = Fixture::new(|_| (200, vec![], "identity:admin".into()));
    let (store, directory) = workspace(fixture.address);
    let base = create_value(fixture.address);
    for (field, value) in [
        ("task_id", json!("missing")),
        ("port", json!(1)),
        ("scheme", json!("https")),
        ("root", json!("/app/../escape")),
    ] {
        let mut invalid = base.clone();
        invalid[field] = value;
        assert!(
            crate::api::dispatch(
                &store,
                "POST",
                "/api/native/web-sessions/create",
                &serde_json::to_vec(&invalid).unwrap()
            )
            .is_err()
        );
    }
    let prepared = request(&store, "/api/native/web-sessions/create", base);
    let id = prepared["session"]["id"].as_str().unwrap();
    assert_eq!(prepared["session"]["state"], "ready");
    store.lock().unwrap().detection_busy = true;
    assert_eq!(
        request(&store, "/api/native/web-sessions/revoke", json!({"id":id}))["session"]["state"],
        "revoked"
    );
    store.lock().unwrap().detection_busy = false;
    let second = request(
        &store,
        "/api/native/web-sessions/create",
        create_value(fixture.address),
    );
    let next = second["session"]["id"].as_str().unwrap();
    request(&store, "/api/tasks/fixture/delete", json!({}));
    assert_eq!(
        store
            .lock()
            .unwrap()
            .web_sessions
            .entry(next)
            .unwrap()
            .snapshot()
            .unwrap()
            .state,
        "revoked"
    );
    assert_eq!(fixture.finish().len(), 2);
    drop(store);
    std::fs::remove_dir_all(directory).unwrap();
}
#[test]
#[ignore = "requires controlled loopback HTTP peers"]
fn registry_capacity_is_bounded_and_reclaimed_without_overwriting_live_sessions() {
    let fixture = Fixture::new(|_| (200, vec![], "identity:admin".into()));
    let registry = Registry::default();
    let mut ids = Vec::new();
    for _ in 0..12 {
        ids.push(
            registry
                .create(
                    fixture.binding(),
                    create_input(fixture.address),
                    &mut budget(),
                    &mut || true,
                )
                .unwrap()
                .id,
        );
    }
    assert!(
        registry
            .create(
                fixture.binding(),
                create_input(fixture.address),
                &mut budget(),
                &mut || true
            )
            .is_err()
    );
    assert_eq!(registry.list().unwrap().len(), 12);
    registry.revoke(&ids[0]).unwrap();
    let next = registry
        .create(
            fixture.binding(),
            create_input(fixture.address),
            &mut budget(),
            &mut || true,
        )
        .unwrap();
    assert_eq!(next.state, "ready");
    assert_eq!(registry.list().unwrap().len(), 12);
    assert!(registry.entry(&ids[1]).is_ok());
    assert!(registry.entry(&ids[0]).is_err());
    assert_eq!(fixture.finish().len(), 13);
}

#[test]
fn browser_login_is_explicit_bounded_and_requires_a_final_protected_assertion() {
    let mut input = create_value("127.0.0.1:12345".parse().unwrap());
    input["role"] = json!({"name":"admin"});
    assert!(
        serde_json::from_value::<Create>(input.clone())
            .unwrap()
            .validate()
            .is_err()
    );
    let program = json!({"start":"/app/login","steps":[
        {"type":"fill","element":{"selector":"#identity"},"value":{"source":"literal","value":"OPERATOR_INPUT_PLACEHOLDER"}},
        {"type":"submit","element":{"selector":"#login"},"permit":{"path":"/app/login","encoding":"form","fields":{"identity":null,"csrf":null}}}
    ]});
    input["browser_login"] = program.clone();
    serde_json::from_value::<Create>(input.clone())
        .unwrap()
        .validate()
        .unwrap();
    for invalid in [
        json!({"start":"/outside","steps":program["steps"]}),
        json!({"start":"/app/login","steps":[]}),
        json!({"start":"/app/login","steps":vec![program["steps"][0].clone();9]}),
        json!({"start":"/app/login","steps":[{"type":"submit","element":{"selector":"#login"},"permit":{"path":"/outside","encoding":"form","fields":{"identity":null}}}]}),
        json!({"start":"/app/login","steps":[{"type":"fill","element":{"selector":"#identity"},"value":{"source":"variable","name":"missing"}}]}),
    ] {
        input["browser_login"] = invalid;
        assert!(
            serde_json::from_value::<Create>(input.clone())
                .unwrap()
                .validate()
                .is_err()
        );
    }
    input["browser_login"] = program;
    input["assertion"]["contains"] = json!("");
    assert!(
        serde_json::from_value::<Create>(input.clone())
            .unwrap()
            .validate()
            .is_err()
    );
    input["assertion"]["contains"] = json!("identity:admin");
    input["login"] = json!([{"path":"/app/token","method":"GET","status":200,"extract":[{"variable":"identity","from":{"source":"json","pointer":"/identity"}}]}]);
    input["browser_login"]["steps"][0]["value"] = json!({"source":"variable","name":"identity"});
    serde_json::from_value::<Create>(input)
        .unwrap()
        .validate()
        .unwrap();
}

#[test]
fn browser_login_native_transport_derives_origin_and_rejects_a_forged_origin_before_io() {
    let fixture = Fixture::new(|request| {
        if request.method == "POST" {
            assert_eq!(
                request.headers.get("origin"),
                request
                    .headers
                    .get("host")
                    .map(|host| format!("http://{host}"))
                    .as_ref()
            );
            assert_eq!(request.body, "identity=PLACEHOLDER");
        }
        (200, vec![], "identity:admin".into())
    });
    let registry = Registry::default();
    let mut limits = Budget::new(16, 2621440, 10);
    let session = registry
        .create(
            fixture.binding(),
            create_input(fixture.address),
            &mut limits,
            &mut || true,
        )
        .unwrap();
    let entry = registry.entry(&session.id).unwrap();
    let mut guard = entry.runtime.lock().unwrap();
    flow::browser_request(
        &entry,
        guard.as_mut().unwrap(),
        flow::BrowserRequest {
            path: "/app/login",
            method: "POST",
            body: Some("identity=PLACEHOLDER"),
            content_type: Some("application/x-www-form-urlencoded"),
        },
        &mut limits,
        &mut || true,
    )
    .unwrap();
    for (method, origin) in [
        ("POST", "https://unrelated.invalid"),
        ("GET", "http://127.0.0.1"),
    ] {
        assert!(
            limits
                .fetch(
                    &fixture.binding(),
                    CredentialRequest {
                        path: "/app/login",
                        method,
                        headers: &[("origin".into(), origin.into())],
                        body: if method == "POST" {
                            b"identity=PLACEHOLDER"
                        } else {
                            b""
                        },
                        content_type: if method == "POST" {
                            "application/x-www-form-urlencoded"
                        } else {
                            ""
                        },
                    },
                    "",
                    &mut || true
                )
                .is_err()
        );
    }
    drop(guard);
    let records = fixture.finish();
    assert_eq!(records.len(), 2);
    assert_eq!(
        records
            .iter()
            .filter(|request| request.method == "POST")
            .count(),
        1
    );
}
