// SPDX-License-Identifier: AGPL-3.0-only
use super::super::Replay;
use super::*;
use crate::web_sessions::{
    Registry,
    model::{Create, Snapshot as SessionSnapshot},
    tests::Fixture,
};
use serde_json::json;
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

fn input(port: u16) -> Create {
    serde_json::from_value(json!({
        "task_id":"fixture", "host":"127.0.0.1", "port":port,
        "scheme":"http", "root":"/app", "role":{"name":"admin"},
        "assertion":{"path":"/app/me", "status":200, "contains":"identity:admin"}
    }))
    .unwrap()
}

fn recording(site: &Fixture) -> (Entry, Runtime) {
    let expires = Instant::now() + Duration::from_secs(60);
    let runtime = Runtime::new(input(site.address.port()), expires).unwrap();
    let entry = Entry {
        binding: site.binding(),
        expires,
        epoch: 0,
        registry_epoch: Arc::new(AtomicU64::new(0)),
        revoked: AtomicBool::new(false),
        runtime: Mutex::new(None),
        metadata: Mutex::new(SessionSnapshot {
            id: "recording-fixture".into(),
            task_id: "fixture".into(),
            role: "admin".into(),
            host: "127.0.0.1".into(),
            origin: site.binding().origin(),
            root: "/app".into(),
            created_at: 0,
            expires_at: 0,
            asserted_at: None,
            generation: 0,
            can_refresh: false,
            browser_login_steps: 0,
            browser_journey_steps: 0,
            browser_journey_interactions: 0,
            browser_journey_min_requests: 0,
            state: "recording".into(),
            reason: String::new(),
            requests: 0,
            bytes: 0,
        }),
    };
    (entry, runtime)
}

fn budget() -> Budget {
    Budget::new(64, 2621440, 30)
}

fn html(body: String) -> (u16, Vec<(String, String)>, String) {
    (200, vec![("Content-Type".into(), "text/html".into())], body)
}

struct Operator {
    controls: Vec<crate::chromium::Control>,
    index: usize,
    previews: usize,
    live: Arc<AtomicBool>,
    cancel_after_preview: Option<usize>,
    accounted: Vec<(usize, usize)>,
}
impl Operator {
    fn new() -> Self {
        Self {
            controls: Vec::new(),
            index: 0,
            previews: 0,
            live: Arc::new(AtomicBool::new(true)),
            cancel_after_preview: None,
            accounted: Vec::new(),
        }
    }
}
impl RecordingStream for Operator {
    fn next(&mut self) -> Result<Option<Step>, String> {
        let (selector, value) = match self.index {
            0 => ("#user", Some("USER_RECORDING_PRIVATE_SAMPLE")),
            1 => ("#password", Some("PASSWORD_RECORDING_PRIVATE_SAMPLE")),
            2 => ("#login", None),
            _ => return Ok(None),
        };
        let element = self
            .controls
            .iter()
            .find(|control| control.element.selector == selector)
            .expect("the settled recorder preview must expose the chosen control")
            .element
            .clone();
        self.index += 1;
        Ok(Some(if let Some(value) = value {
            Step::Fill {
                element,
                value: crate::web_sessions::model::Input::Literal {
                    value: value.into(),
                },
                replay: Replay::Undeclared,
                restore: None,
            }
        } else {
            Step::Submit {
                element,
                permit: serde_json::from_value(json!({
                    "path":"/app/commit", "encoding":"form",
                    "fields":{"user":null, "password":null, "csrf":null}
                }))
                .unwrap(),
                extract: Vec::new(),
                replay: Replay::Undeclared,
                restore: None,
            }
        }))
    }
    fn settled(&mut self, preview: crate::chromium::Preview) -> Result<(), String> {
        assert!(preview.png.starts_with("iVBORw0KGgo"));
        self.previews += 1;
        self.controls = preview.controls;
        if self.cancel_after_preview == Some(self.previews) {
            self.live.store(false, Ordering::Release);
        }
        Ok(())
    }
    fn active(&self) -> bool {
        self.live.load(Ordering::Acquire)
    }
    fn accounted(&mut self, requests: usize, bytes: usize) {
        self.accounted.push((requests, bytes));
    }
}

#[test]
#[ignore = "requires isolated Chromium and a controlled recording/replay loopback peer"]
fn live_recording_replays_in_a_fresh_browser_with_rotated_csrf_and_native_identity() {
    let generations = Arc::new(AtomicUsize::new(0));
    let current = generations.clone();
    let site = Fixture::with_timeout(Duration::from_secs(60), move |request| {
        match (request.method.as_str(), request.path.as_str()) {
            ("GET", "/app/login") => {
                let generation = current.fetch_add(1, Ordering::SeqCst) + 1;
                let token = format!("CSRF_RECORDING_{generation}_PRIVATE_SAMPLE");
                let mut response = html(format!(
                    "<form id='login' method='post' action='/app/commit'><input id='user' name='user'><input id='password' name='password' type='password'><input name='csrf' type='hidden' value='{token}'><button type='submit'>Sign in</button></form>"
                ));
                response.1.push((
                    "Set-Cookie".into(),
                    format!("csrf={token}; Path=/app; SameSite=Strict"),
                ));
                response
            }
            ("POST", "/app/commit") => {
                let generation = current.load(Ordering::SeqCst);
                let token = format!("CSRF_RECORDING_{generation}_PRIVATE_SAMPLE");
                assert!(request.body.contains(&format!("csrf={token}")));
                assert!(request.body.contains("user=USER_RECORDING_PRIVATE_SAMPLE"));
                assert!(
                    request
                        .body
                        .contains("password=PASSWORD_RECORDING_PRIVATE_SAMPLE")
                );
                assert_eq!(
                    request.headers.get("cookie"),
                    Some(&format!("csrf={token}"))
                );
                (
                    302,
                    vec![
                        ("Location".into(), "/app/home".into()),
                        (
                            "Set-Cookie".into(),
                            format!(
                                "session=SESSION_RECORDING_{generation}_PRIVATE_SAMPLE; Path=/app; HttpOnly"
                            ),
                        ),
                    ],
                    String::new(),
                )
            }
            ("GET", "/app/me") => {
                assert!(request.headers.get("cookie").is_some_and(|cookie| {
                    cookie.contains("session=SESSION_RECORDING_2_PRIVATE_SAMPLE")
                }));
                (200, vec![], "identity:admin".into())
            }
            _ => html("<h1>Ready</h1>".into()),
        }
    });
    let (entry, mut runtime) = recording(&site);
    let mut operator = Operator::new();
    let program = record(
        &entry,
        &mut runtime,
        "/app/login",
        &mut operator,
        &mut budget(),
        &mut || true,
    )
    .unwrap();
    assert_eq!(program.count(), 3);
    assert_eq!(operator.previews, 4);
    assert_eq!(operator.accounted.len(), 3);
    assert_eq!(operator.accounted.last().unwrap().0, 3);
    assert_eq!(runtime.generation, 0, "recording never asserts identity");
    drop(runtime);
    let mut replay = input(site.address.port());
    replay.browser_login = Some(program);
    let registry = Registry::default();
    let result = registry
        .create(site.binding(), replay, &mut budget(), &mut || true)
        .unwrap();
    assert_eq!(result.state, "ready", "{}", result.reason);
    assert_eq!(result.generation, 1);
    assert_eq!(result.browser_login_steps, 3);
    let public = serde_json::to_string(&registry.list().unwrap()).unwrap();
    for private in [
        "PRIVATE_SAMPLE",
        "#password",
        "/app/commit",
        "CSRF_RECORDING_",
    ] {
        assert!(!public.contains(private));
    }
    let requests = site.finish();
    assert_eq!(generations.load(Ordering::SeqCst), 2);
    assert_eq!(requests.iter().filter(|r| r.method == "POST").count(), 2);
    assert_eq!(requests.iter().filter(|r| r.path == "/app/me").count(), 1);
    assert_eq!(requests.last().unwrap().path, "/app/me");
}

#[test]
#[ignore = "requires isolated Chromium and controlled recording mutation gates"]
fn live_recording_rejects_undeclared_and_mismatched_posts_before_native_transport() {
    for mode in ["undeclared", "mismatched"] {
        let site = Fixture::new(move |request| {
            if request.path == "/app/login" {
                return html(format!(
                    "<form id='login' method='post' action='/app/commit'><input id='user' name='user'><input id='password' name='password' type='password'><input name='csrf' type='hidden' value='CSRF_RECORDING_PRIVATE_SAMPLE'>{}<button type='submit'>Sign in</button></form><script>{}</script>",
                    if mode == "mismatched" {
                        "<input name='extra' type='hidden' value='unapproved'>"
                    } else {
                        ""
                    },
                    if mode == "undeclared" {
                        "document.querySelector('#user').oninput=()=>fetch('/app/commit',{method:'POST',body:'user=x'}).catch(()=>{});"
                    } else {
                        ""
                    }
                ));
            }
            panic!("unapproved recording request reached native transport");
        });
        let (entry, mut runtime) = recording(&site);
        let mut operator = Operator::new();
        let result = record(
            &entry,
            &mut runtime,
            "/app/login",
            &mut operator,
            &mut budget(),
            &mut || true,
        );
        assert!(result.is_err(), "invalid recording succeeded: {mode}");
        assert_eq!(runtime.generation, 0);
        let requests = site.finish();
        assert!(requests.iter().all(|request| request.method == "GET"));
        assert!(requests.iter().all(|request| request.path != "/app/me"));
    }
}

#[test]
#[ignore = "requires isolated Chromium and controlled recording cancellation"]
fn live_recording_stops_on_preview_cancellation_or_pending_native_request_cancellation() {
    for during_request in [false, true] {
        let mut operator = Operator::new();
        operator.cancel_after_preview = (!during_request).then_some(1);
        let live = operator.live.clone();
        let site = Fixture::new(move |request| {
            assert_eq!(request.path, "/app/login");
            if during_request {
                live.store(false, Ordering::Release);
            }
            html("<form id='login' method='post' action='/app/commit'><input id='user' name='user'><input id='password' name='password' type='password'></form>".into())
        });
        let (entry, mut runtime) = recording(&site);
        let result = record(
            &entry,
            &mut runtime,
            "/app/login",
            &mut operator,
            &mut budget(),
            &mut || true,
        );
        assert!(result.is_err());
        assert_eq!(operator.index, 0);
        assert_eq!(operator.previews, usize::from(!during_request));
        assert_eq!(operator.accounted.len(), 1);
        assert_eq!(operator.accounted[0].0, 1);
        assert_eq!(runtime.generation, 0);
        let requests = site.finish();
        assert!(requests.iter().all(|request| request.method == "GET"));
        assert!(requests.iter().all(|request| request.path != "/app/me"));
    }
}
