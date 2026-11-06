// SPDX-License-Identifier: AGPL-3.0-only
//! One isolated renderer, native pinned transport, explicit single-use POST permissions.
use super::{Program, RecordingStream, Revert, Step, permit::Permit};
use crate::{
    chromium::{
        Driver, Fulfillment, Handler, Limits, RequestData, ScriptedCommand, Snapshot, Stop,
        interaction,
    },
    web_sessions::{
        Budget, Entry, Runtime, flow,
        model::{Extraction, StorageArea},
    },
};
use std::{collections::BTreeSet, time::Instant};

struct Login<'a> {
    entry: &'a Entry,
    runtime: &'a mut Runtime,
    program: Program,
    stream: Option<&'a mut dyn RecordingStream>,
    finished: bool,
    budget: &'a mut Budget,
    active: &'a mut dyn FnMut() -> bool,
    origin: String,
    started: bool,
    index: usize,
    inflight: bool,
    permission: Option<Permit>,
    permission_expected: bool,
    permission_used: bool,
    extract: Vec<Extraction>,
    /// Native-login variables present before this program ran; recorded steps are
    /// revalidated against them so a program does not collide with its own extractions.
    native_variables: BTreeSet<String>,
    failure: Option<String>,
    resolved_bytes: usize,
}
impl Login<'_> {
    fn fail(&mut self, reason: &str) {
        self.failure.get_or_insert_with(|| reason.into());
    }
    fn path<'a>(&self, url: &'a str) -> Option<&'a str> {
        let path = url.strip_prefix(&self.origin)?.split('#').next()?;
        (crate::web_scanner::valid_session_request(path)
            && crate::web_sessions::within(&self.entry.binding.root, path.split('?').next()?))
        .then_some(path)
    }
    fn collect(
        &mut self,
        path: &str,
        method: &str,
        body: Option<&str>,
        content_type: Option<&str>,
        extract: &[Extraction],
    ) -> Option<Fulfillment> {
        let stream = &self.stream;
        let active = &mut self.active;
        let mut allowed = || stream.as_ref().is_none_or(|stream| stream.active()) && active();
        let response = flow::browser_request(
            self.entry,
            self.runtime,
            flow::BrowserRequest {
                path,
                method,
                body,
                content_type,
            },
            self.budget,
            &mut allowed,
        );
        if let Some(stream) = &mut self.stream {
            stream.accounted(self.budget.requests, self.budget.bytes);
        }
        let response = match response {
            Ok(response) => response,
            Err(reason) => {
                self.failure = Some(reason);
                return None;
            }
        };
        if !response.ambiguous.is_empty()
            || response
                .headers
                .get("content-encoding")
                .is_some_and(|value| !value.eq_ignore_ascii_case("identity"))
        {
            self.fail(
                "Browser login response has ambiguous headers or unsupported content encoding",
            );
            return None;
        }
        if matches!(response.status, 429 | 503) {
            self.fail(
                "Browser login stopped at origin throttling; no automatic retry was attempted",
            );
            return None;
        }
        // Only the declared POST response is a source; GET responses and browser-added
        // headers are never inspected. Values stay in private runtime memory.
        if !extract.is_empty()
            && let Err(reason) = flow::extract(&response, extract, &mut self.runtime.variables)
        {
            self.fail(&reason);
            return None;
        }
        let mut headers = response
            .headers
            .into_iter()
            .filter(|(name, _)| {
                ![
                    "connection",
                    "transfer-encoding",
                    "content-length",
                    "keep-alive",
                    "proxy-authenticate",
                    "proxy-authorization",
                    "upgrade",
                    "trailer",
                    "te",
                    "set-cookie",
                ]
                .contains(&name.as_str())
            })
            .collect::<Vec<_>>();
        // The native jar is authoritative and is projected by Driver before fulfillment.
        headers.push(("Content-Length".into(), response.body.len().to_string()));
        Some(Fulfillment {
            status: response.status,
            headers,
            body: response.body,
        })
    }
}

impl Handler for Login<'_> {
    fn active(&mut self) -> bool {
        self.failure.is_none()
            && self.entry.live()
            && Instant::now() < self.budget.deadline
            && self.stream.as_ref().is_none_or(|stream| stream.active())
            && (self.active)()
            && self.entry.live()
    }
    fn scripted(&self) -> bool {
        true
    }
    fn wants_preview(&self) -> bool {
        self.stream.is_some()
    }
    fn preview(&mut self, preview: crate::chromium::Preview) -> Result<(), Stop> {
        if !self.active() {
            return Err(Stop::Cancelled);
        }
        if let Some(stream) = &mut self.stream
            && let Err(reason) = stream.settled(preview)
        {
            self.failure = Some(reason);
            return Err(Stop::Cancelled);
        }
        Ok(())
    }
    fn next_navigation(&mut self) -> Option<String> {
        if self.started || !self.active() {
            return None;
        }
        self.started = true;
        Some(format!("{}{}", self.origin, self.program.start))
    }
    fn begin_state(&mut self, _: usize, _: &str) {}
    fn request(
        &mut self,
        url: &str,
        method: &str,
        resource: &str,
        context: &str,
    ) -> Option<Fulfillment> {
        self.request_data(RequestData {
            url,
            method,
            resource,
            context,
            body: None,
            content_type: None,
        })
    }
    fn request_data(&mut self, request: RequestData<'_>) -> Option<Fulfillment> {
        if !self.active() {
            return None;
        }
        // Spend the window before validation/transport: a rejected or uncertain mutation
        // cannot be silently replayed by another browser request or by retry logic.
        let permission = if request.method == "POST" {
            self.permission.take()
        } else {
            None
        };
        let Some(path) = self.path(request.url).map(str::to_owned) else {
            if request.method != "GET" {
                self.fail("Browser login blocked a mutation outside its exact origin or subtree");
            }
            return None;
        };
        match request.method {
            "GET" if request.body.is_none_or(str::is_empty) => {
                self.collect(&path, "GET", None, None, &[])
            }
            "POST" => {
                let Some(permission) = permission else {
                    self.fail("Browser login blocked a POST without an unused explicit permission");
                    return None;
                };
                if !["page", "frame"].contains(&request.context) {
                    self.fail("Browser login POST permissions exclude workers");
                    return None;
                }
                let authorized =
                    match permission.authorized(&path, request.content_type, request.body) {
                        Ok(authorized) => authorized,
                        Err(reason) => {
                            self.failure = Some(reason);
                            return None;
                        }
                    };
                self.permission_used = true;
                let extract = std::mem::take(&mut self.extract);
                self.collect(
                    &path,
                    "POST",
                    Some(&authorized.body),
                    Some(&authorized.content_type),
                    &extract,
                )
            }
            _ => {
                self.fail(
                    "Browser login permits only scoped GET and explicitly declared POST requests",
                );
                None
            }
        }
    }
    fn scripted_command(&mut self) -> Option<ScriptedCommand> {
        if !self.active() || self.inflight {
            return None;
        }
        if self.permission_expected && !self.permission_used {
            self.fail(
                "Browser login declared POST was not observed; later steps were not executed",
            );
            return None;
        }
        self.permission = None;
        self.permission_expected = false;
        self.permission_used = false;
        self.extract.clear();
        let step = if let Some(stream) = &mut self.stream {
            let step = match stream.next() {
                Ok(Some(step)) => step,
                Ok(None) => {
                    self.finished = true;
                    return None;
                }
                Err(reason) => {
                    self.failure = Some(reason);
                    return None;
                }
            };
            // Recheck after the operator's bounded wait before accepting private input.
            if !self.active() {
                return None;
            }
            let mut candidate = self.program.clone();
            candidate.steps.push(step.clone());
            if let Err(reason) = candidate.validate(
                &self.entry.binding.root,
                &self.native_variables.iter().collect(),
            ) {
                self.failure = Some(reason);
                return None;
            }
            self.program.steps.push(step.clone());
            step
        } else {
            self.program.steps.get(self.index)?.clone()
        };
        let command = match &step {
            Step::Navigate { path, .. } => {
                ScriptedCommand::Navigate(format!("{}{path}", self.origin))
            }
            Step::Fill { element, value, .. } => {
                let value = match flow::input(value, &self.runtime.variables) {
                    Ok(value) => value,
                    Err(reason) => {
                        self.failure = Some(reason);
                        return None;
                    }
                };
                self.resolved_bytes += value.len();
                if value.len() > 8192
                    || self.resolved_bytes > 32768
                    || value.chars().any(char::is_control)
                {
                    self.fail("Resolved browser login values exceed their private runtime bounds");
                    return None;
                }
                ScriptedCommand::Interact(interaction::action(element, Some(&value), &self.origin))
            }
            Step::Click {
                element, permit, ..
            } => {
                self.permission = permit.clone();
                self.permission_expected = permit.is_some();
                ScriptedCommand::Interact(interaction::action(element, None, &self.origin))
            }
            Step::Submit {
                element,
                permit,
                extract,
                ..
            } => {
                self.permission = Some(permit.clone());
                self.permission_expected = true;
                self.extract = extract.clone();
                ScriptedCommand::Interact(interaction::submit(element, &self.origin, &permit.path))
            }
        };
        self.index += 1;
        self.inflight = true;
        Some(command)
    }
    fn scripted_result(&mut self, success: bool) {
        self.inflight = false;
        if !success {
            self.fail(
                "A declared browser login action was rejected; later steps were not executed",
            );
        }
    }
    fn scripted_limit(&mut self) {
        self.fail("Browser login reached its explicit action limit");
    }
    fn browser_cookies(&mut self) -> Result<Vec<serde_json::Value>, Stop> {
        if !self.active() {
            return Err(Stop::Cancelled);
        }
        Ok(self
            .runtime
            .jar
            .browser_cookies(&self.origin, self.entry.binding.tls))
    }
    fn initialization(&mut self, marker: &str) -> Result<Option<String>, Stop> {
        if self.runtime.input.browser_storage.is_empty() {
            return Ok(None);
        }
        let mut rows = Vec::new();
        let mut bytes = 0;
        for storage in &self.runtime.input.browser_storage {
            let value = flow::input(&storage.value, &self.runtime.variables)
                .map_err(|_| Stop::Initialization)?;
            bytes += value.len();
            if bytes > 32768 {
                return Err(Stop::Initialization);
            }
            rows.push((
                if matches!(storage.area, StorageArea::Local) {
                    "localStorage"
                } else {
                    "sessionStorage"
                },
                &storage.key,
                value,
            ));
        }
        let origin = serde_json::to_string(&self.origin).map_err(|_| Stop::Initialization)?;
        let marker = serde_json::to_string(marker).map_err(|_| Stop::Initialization)?;
        let rows = serde_json::to_string(&rows).map_err(|_| Stop::Initialization)?;
        Ok(Some(format!(
            "(()=>{{let ready=false;try{{if(location.origin==={origin}){{for(const [area,key,value] of {rows})globalThis[area].setItem(key,value);ready=true;}}}}catch(_){{}}Object.defineProperty(globalThis,{marker},{{value:ready}});}})()"
        )))
    }
    fn event(&mut self, _: &str, _: &str) {}
    fn snapshot(&mut self, _: usize, url: &str, snapshot: &Snapshot) {
        if !snapshot.complete || self.path(url).is_none() {
            self.fail("Browser login did not reach a complete scoped DOM state");
        }
    }
    fn interaction_allowed(&mut self, _: &str, _: &str) -> bool {
        false
    }
}

pub(in crate::web_sessions) fn run(
    entry: &Entry,
    runtime: &mut Runtime,
    program: &Program,
    budget: &mut Budget,
    active: &mut dyn FnMut() -> bool,
) -> Result<(), String> {
    let limits = Limits {
        states: 1 + program.count(),
        interactions: program.count(),
        settle_ms: 300,
        memory_mib: 1536,
        cpu_seconds: 10,
    };
    let deadline = budget.deadline.min(entry.expires);
    let native_variables = runtime.variables.keys().cloned().collect();
    let mut login = Login {
        entry,
        runtime,
        program: program.clone(),
        stream: None,
        finished: false,
        budget,
        active,
        origin: entry.binding.origin(),
        started: false,
        index: 0,
        inflight: false,
        permission: None,
        permission_expected: false,
        permission_used: false,
        extract: Vec::new(),
        native_variables,
        failure: None,
        resolved_bytes: 0,
    };
    let outcome = Driver::run(&mut login, limits, deadline);
    if let Some(reason) = login.failure {
        return Err(reason);
    }
    if outcome.stop != Stop::Complete
        || login.index != program.count()
        || login.inflight
        || (login.permission_expected && !login.permission_used)
        || !entry.live()
        || !(login.active)()
    {
        return Err("Browser login was incomplete or cancelled; no mutation was retried and identity remains unverified".into());
    }
    Ok(())
}

/// Execute a declared revert program in a fresh isolated renderer after a replayed
/// mutation. POST steps reuse the same one-use permit gates as the main run.
pub(in crate::web_sessions) fn restore(
    entry: &Entry,
    runtime: &mut Runtime,
    revert: &Revert,
    budget: &mut Budget,
    active: &mut dyn FnMut() -> bool,
) -> Result<(), String> {
    run(entry, runtime, &revert.program(), budget, active)
}

/// Record only commands accepted by the same native transport and action gates as replay.
/// Driver owns the browser/profile and is dropped before this returns a private program.
pub(in crate::web_sessions) fn record(
    entry: &Entry,
    runtime: &mut Runtime,
    start: &str,
    stream: &mut dyn RecordingStream,
    budget: &mut Budget,
    active: &mut dyn FnMut() -> bool,
) -> Result<Program, String> {
    if !crate::web_sessions::valid_path(start)
        || !crate::web_sessions::within(&entry.binding.root, start)
    {
        return Err("Browser recording requires a scoped start path".into());
    }
    let limits = Limits {
        states: 9,
        interactions: 8,
        settle_ms: 300,
        memory_mib: 1536,
        cpu_seconds: 10,
    };
    let deadline = budget.deadline.min(entry.expires);
    let native_variables = runtime.variables.keys().cloned().collect();
    let mut login = Login {
        entry,
        runtime,
        program: Program {
            start: start.into(),
            steps: Vec::new(),
        },
        stream: Some(stream),
        finished: false,
        budget,
        active,
        origin: entry.binding.origin(),
        started: false,
        index: 0,
        inflight: false,
        permission: None,
        permission_expected: false,
        permission_used: false,
        extract: Vec::new(),
        native_variables,
        failure: None,
        resolved_bytes: 0,
    };
    let outcome = Driver::run(&mut login, limits, deadline);
    if let Some(reason) = login.failure {
        return Err(reason);
    }
    if outcome.stop != Stop::Complete
        || !login.finished
        || login.inflight
        || login.index != login.program.count()
        || (login.permission_expected && !login.permission_used)
        || !entry.live()
        || Instant::now() >= login.budget.deadline
        || !(login.active)()
        || login.stream.as_ref().is_none_or(|stream| !stream.active())
    {
        return Err("Browser recording was incomplete or cancelled; no mutation was retried and identity remains unverified".into());
    }
    login.program.validate(
        &entry.binding.root,
        &login.native_variables.iter().collect(),
    )?;
    Ok(login.program)
}

#[cfg(test)]
#[path = "recorder_tests.rs"]
mod recorder_tests;

#[cfg(test)]
mod tests {
    use super::super::Replay;
    use super::{Program, Step};
    use crate::web_sessions::{Budget, Registry, flow, model::Create, tests::Fixture};
    use serde_json::{Value, json};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    fn input(port: u16, steps: Value) -> Create {
        serde_json::from_value(json!({
            "task_id":"fixture", "host":"127.0.0.1", "port":port, "scheme":"http", "root":"/app",
            "role":{"name":"admin"},
            "assertion":{"path":"/app/me", "status":200, "contains":"identity:admin"},
            "browser_login":{"start":"/app/login", "steps":steps}
        }))
        .unwrap()
    }
    fn bearer_input(port: u16, steps: Value) -> Create {
        serde_json::from_value(json!({
            "task_id":"fixture", "host":"127.0.0.1", "port":port, "scheme":"http", "root":"/app",
            "role":{"name":"admin"},
            "assertion":{"path":"/app/me", "status":200, "contains":"identity:admin"},
            "authorization_variable":"access",
            "browser_login":{"start":"/app/login", "steps":steps}
        }))
        .unwrap()
    }
    fn fields() -> Value {
        json!({"user":null, "password":null, "csrf":null})
    }
    fn form_steps() -> Value {
        json!([
            {"type":"fill", "element":{"selector":"#user"}, "value":{"source":"literal", "value":"USER_PRIVATE_SAMPLE"}},
            {"type":"fill", "element":{"selector":"#password"}, "value":{"source":"literal", "value":"PASSWORD_PRIVATE_SAMPLE"}},
            {"type":"submit", "element":{"selector":"#login"}, "permit":{"path":"/app/commit", "encoding":"form", "fields":fields()}}
        ])
    }
    fn budget() -> Budget {
        Budget::new(64, 2621440, 30)
    }
    fn html(body: String) -> (u16, Vec<(String, String)>, String) {
        (200, vec![("Content-Type".into(), "text/html".into())], body)
    }

    #[test]
    #[ignore = "requires isolated Chromium and a controlled loopback multipart login peer"]
    fn browser_multipart_login_accepts_only_declared_plain_fields() {
        let site = Fixture::with_timeout(std::time::Duration::from_secs(45), |request| {
            match (request.method.as_str(), request.path.as_str()) {
                ("GET", "/app/login") => html(
                    "<form id='login' method='post' action='/app/commit' enctype='multipart/form-data'><input id='user' name='user'><button type='submit'>Sign in</button></form>".into(),
                ),
                ("POST", "/app/commit") => {
                    assert!(request
                        .headers
                        .get("content-type")
                        .is_some_and(|value| value.starts_with("multipart/form-data; boundary=")));
                    assert!(request.body.contains("name=\"user\""));
                    assert!(request.body.contains("USER_PRIVATE_SAMPLE"));
                    (302, vec![
                        ("Location".into(), "/app/home".into()),
                        ("Set-Cookie".into(), "session=MULTIPART_SESSION_PRIVATE_SAMPLE; Path=/app; HttpOnly".into()),
                    ], String::new())
                }
                ("GET", "/app/home") => html("<h1>Ready</h1>".into()),
                ("GET", "/app/me")
                    if request.headers.get("cookie").is_some_and(|value| {
                        value.contains("session=MULTIPART_SESSION_PRIVATE_SAMPLE")
                    }) =>
                {
                    (200, vec![], "identity:admin".into())
                }
                _ => html("<form><input type='password'></form>".into()),
            }
        });
        let steps = json!([
            {"type":"fill","element":{"selector":"#user"},"value":{"source":"literal","value":"USER_PRIVATE_SAMPLE"}},
            {"type":"submit","element":{"selector":"#login"},
             "permit":{"path":"/app/commit","encoding":"multipart","fields":{"user":null}}}
        ]);
        let registry = Registry::default();
        let result = registry
            .create(
                site.binding(),
                input(site.address.port(), steps),
                &mut budget(),
                &mut || true,
            )
            .unwrap();
        assert_eq!(result.state, "ready", "{}", result.reason);
        assert_eq!(result.browser_login_steps, 2);
        let public = serde_json::to_string(&registry.list().unwrap()).unwrap();
        for private in [
            "USER_PRIVATE_SAMPLE",
            "MULTIPART_SESSION_PRIVATE_SAMPLE",
            "#user",
            "/app/commit",
        ] {
            assert!(!public.contains(private));
        }
        let requests = site.finish();
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.method == "POST")
                .count(),
            1
        );
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.path == "/app/me")
                .count(),
            1
        );
    }

    #[test]
    #[ignore = "requires isolated Chromium and a controlled loopback login peer"]
    fn browser_form_login_uses_current_csrf_native_cookie_rotation_and_private_metadata() {
        let sequence = Arc::new(AtomicUsize::new(0));
        let current = sequence.clone();
        let site = Fixture::with_timeout(std::time::Duration::from_secs(45), move |request| {
            match (request.method.as_str(), request.path.as_str()) {
                ("GET", "/app/login") => {
                    let generation = current.fetch_add(1, Ordering::SeqCst) + 1;
                    let token = format!("CSRF_{generation}_PRIVATE_SAMPLE");
                    let mut response = html(format!("<form id='login' method='post' action='/app/commit'><input id='user' name='user'><input id='password' name='password' type='password'><input name='csrf' type='hidden' value='{token}'><button type='submit'>Sign in</button></form>"));
                    response.1.push(("Set-Cookie".into(), format!("csrf={token}; Path=/app; SameSite=Strict")));
                    response
                },
                ("POST", "/app/commit") => {
                    let generation = current.load(Ordering::SeqCst);
                    let token = format!("CSRF_{generation}_PRIVATE_SAMPLE");
                    assert!(request.body.contains(&format!("csrf={token}")));
                    assert!(request.headers.get("cookie").is_some_and(|value| value == &format!("csrf={token}")));
                    (302, vec![("Location".into(), "/app/home".into()), ("Set-Cookie".into(), "session=SESSION_PRIVATE_SAMPLE; Path=/app; HttpOnly; SameSite=Strict".into())], String::new())
                },
                ("GET", "/app/home") => html("<h1>Ready</h1><script>document.cookie='session=BROWSER_FORGED_PRIVATE_SAMPLE; path=/app'</script>".into()),
                ("GET", "/app/me") if request.headers.get("cookie").is_some_and(|value| value.contains("session=SESSION_PRIVATE_SAMPLE")) => (200, vec![], "identity:admin".into()),
                _ => html("<form><input type='password'></form>".into()),
            }
        });
        let registry = Registry::default();
        for _ in 0..2 {
            let result = registry
                .create(
                    site.binding(),
                    input(site.address.port(), form_steps()),
                    &mut budget(),
                    &mut || true,
                )
                .unwrap();
            assert_eq!(
                result.state,
                "ready",
                "{}",
                serde_json::to_string(&result).unwrap()
            );
            assert_eq!(result.browser_login_steps, 3);
            let public = serde_json::to_string(&registry.list().unwrap()).unwrap();
            for private in [
                "USER_PRIVATE_SAMPLE",
                "PASSWORD_PRIVATE_SAMPLE",
                "CSRF_",
                "SESSION_PRIVATE_SAMPLE",
                "BROWSER_FORGED_PRIVATE_SAMPLE",
                "#password",
                "/app/commit",
            ] {
                assert!(
                    !public.contains(private),
                    "private browser material escaped public metadata"
                );
            }
        }
        let origin = site.binding().origin();
        let requests = site.finish();
        let posts = requests
            .iter()
            .filter(|request| request.method == "POST")
            .collect::<Vec<_>>();
        assert_eq!(posts.len(), 2);
        assert!(
            posts
                .iter()
                .all(|request| request.headers.get("origin") == Some(&origin))
        );
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.path == "/app/me")
                .count(),
            2
        );
    }

    #[test]
    #[ignore = "requires isolated Chromium and a controlled loopback SPA login peer"]
    fn browser_json_login_keeps_dynamic_values_and_canonicalizes_mime_without_header_forwarding() {
        let site = Fixture::new(
            |request| match (request.method.as_str(), request.path.as_str()) {
                ("GET", "/app/login") => {
                    let mut response = html("<input id='user'><input id='password' type='password'><button id='send' type='button'>Sign in</button><script>document.querySelector('#send').onclick=async()=>{await fetch('/app/commit',{method:'POST',headers:{'Content-Type':'application/json; charset=utf-8','Authorization':'Bearer BROWSER_FORGED_PRIVATE_SAMPLE'},body:JSON.stringify({user:document.querySelector('#user').value,password:document.querySelector('#password').value,csrf:document.cookie.split('=')[1]})});document.body.textContent='Ready';};</script>".into());
                    response.1.push((
                        "Set-Cookie".into(),
                        "csrf=CSRF_PRIVATE_SAMPLE; Path=/app".into(),
                    ));
                    response
                }
                ("POST", "/app/commit") => {
                    assert_eq!(
                        request.headers.get("content-type").map(String::as_str),
                        Some("application/json")
                    );
                    assert!(!request.headers.contains_key("authorization"));
                    let body: Value = serde_json::from_str(&request.body).unwrap();
                    assert_eq!(body["user"], "USER_PRIVATE_SAMPLE");
                    assert_eq!(body["password"], "PASSWORD_PRIVATE_SAMPLE");
                    assert_eq!(body["csrf"], "CSRF_PRIVATE_SAMPLE");
                    (
                        200,
                        vec![(
                            "Set-Cookie".into(),
                            "session=SESSION_PRIVATE_SAMPLE; Path=/app; HttpOnly".into(),
                        )],
                        "{}".into(),
                    )
                }
                ("GET", "/app/me")
                    if request
                        .headers
                        .get("cookie")
                        .is_some_and(|value| value.contains("session=SESSION_PRIVATE_SAMPLE")) =>
                {
                    (200, vec![], "identity:admin".into())
                }
                _ => html("<form><input type='password'></form>".into()),
            },
        );
        let mut steps = form_steps();
        steps[2] = json!({"type":"click", "element":{"selector":"#send"}, "permit":{"path":"/app/commit", "encoding":"json", "fields":fields()}});
        let registry = Registry::default();
        let result = registry
            .create(
                site.binding(),
                input(site.address.port(), steps),
                &mut budget(),
                &mut || true,
            )
            .unwrap();
        assert_eq!(
            result.state,
            "ready",
            "{}",
            serde_json::to_string(&result).unwrap()
        );
        assert_eq!(
            site.finish()
                .iter()
                .filter(|request| request.method == "POST")
                .count(),
            1
        );
    }

    #[test]
    #[ignore = "requires isolated Chromium and controlled negative loopback login peers"]
    fn browser_login_rejects_undeclared_or_mismatched_posts_and_never_retries_ambiguous_commits() {
        for mode in ["undeclared", "mismatched", "throttled", "twice"] {
            let site = Fixture::new(move |request| {
                if request.path == "/app/login" {
                    let script = match mode {
                        "undeclared" => {
                            "document.querySelector('#user').oninput=()=>fetch('/app/commit',{method:'POST',body:'user=x'}).catch(()=>{});"
                        }
                        "twice" => {
                            "document.querySelector('#send').onclick=()=>{const options={method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({user:'USER_PRIVATE_SAMPLE',password:'PASSWORD_PRIVATE_SAMPLE',csrf:'CSRF_PRIVATE_SAMPLE'})};fetch('/app/commit',options).then(()=>fetch('/app/commit',options)).catch(()=>{});};"
                        }
                        _ => "",
                    };
                    return html(format!(
                        "<form id='login' method='post' action='/app/commit'><input id='user' name='user'><input id='password' name='password' type='password'><input name='csrf' type='hidden' value='CSRF_PRIVATE_SAMPLE'>{}<button type='submit'>Sign in</button></form><button id='send' type='button'>Sign in</button><script>{script}</script>",
                        if mode == "mismatched" {
                            "<input name='extra' type='hidden' value='unapproved'>"
                        } else {
                            ""
                        }
                    ));
                }
                if request.method == "POST" {
                    return (
                        if mode == "throttled" { 503 } else { 200 },
                        vec![],
                        "{}".into(),
                    );
                }
                (200, vec![], "identity:admin".into())
            });
            let mut steps = form_steps();
            if mode == "twice" {
                steps[2] = json!({"type":"click", "element":{"selector":"#send"}, "permit":{"path":"/app/commit", "encoding":"json", "fields":fields()}});
            }
            let registry = Registry::default();
            let result = registry
                .create(
                    site.binding(),
                    input(site.address.port(), steps),
                    &mut budget(),
                    &mut || true,
                )
                .unwrap();
            assert_eq!(
                result.state,
                "failed",
                "negative login unexpectedly succeeded: {mode}; {}",
                serde_json::to_string(&result).unwrap()
            );
            assert_eq!(result.generation, 0);
            assert!(result.asserted_at.is_none());
            let public = serde_json::to_string(&registry.list().unwrap()).unwrap();
            assert!(!public.contains("PASSWORD_PRIVATE_SAMPLE"));
            let requests = site.finish();
            assert_eq!(
                requests
                    .iter()
                    .filter(|request| request.method == "POST")
                    .count(),
                usize::from(["throttled", "twice"].contains(&mode)),
                "mutation count for {mode}"
            );
            assert!(requests.iter().all(|request| request.path != "/app/me"));
        }
    }

    #[test]
    #[ignore = "requires isolated Chromium and a controlled protected-identity loopback peer"]
    fn browser_login_requires_the_protected_native_marker_and_rejects_password_forms() {
        for identity in ["wrong-marker", "password-form"] {
            let site = Fixture::new(move |request| {
                match (request.method.as_str(), request.path.as_str()) {
                ("GET", "/app/login") => html("<form id='login' method='post' action='/app/commit'><input id='user' name='user'><input id='password' name='password' type='password'><input name='csrf' type='hidden' value='CSRF_PRIVATE_SAMPLE'><button type='submit'>Sign in</button></form>".into()),
                ("POST", "/app/commit") => (200, vec![("Set-Cookie".into(), "session=SESSION_PRIVATE_SAMPLE; Path=/app; HttpOnly".into())], "Signed in".into()),
                ("GET", "/app/me") => {
                    assert!(request.headers.get("cookie").is_some_and(|value| value.contains("session=SESSION_PRIVATE_SAMPLE")));
                    html(if identity == "wrong-marker" { "identity:viewer" } else { "identity:admin<form><input type='password'></form>" }.into())
                },
                _ => html("<h1>Public</h1>".into()),
            }
            });
            let registry = Registry::default();
            let result = registry
                .create(
                    site.binding(),
                    input(site.address.port(), form_steps()),
                    &mut budget(),
                    &mut || true,
                )
                .unwrap();
            assert_eq!(
                result.state,
                "failed",
                "{identity}: {}",
                serde_json::to_string(&result).unwrap()
            );
            assert_eq!(result.generation, 0);
            assert!(result.asserted_at.is_none());
            let public = serde_json::to_string(&registry.list().unwrap()).unwrap();
            for private in [
                "USER_PRIVATE_SAMPLE",
                "PASSWORD_PRIVATE_SAMPLE",
                "CSRF_PRIVATE_SAMPLE",
                "SESSION_PRIVATE_SAMPLE",
                "#password",
            ] {
                assert!(!public.contains(private));
            }
            let requests = site.finish();
            assert_eq!(
                requests
                    .iter()
                    .filter(|request| request.method == "POST")
                    .count(),
                1
            );
            assert_eq!(
                requests
                    .iter()
                    .filter(|request| request.path == "/app/me")
                    .count(),
                1
            );
        }
    }

    #[test]
    #[ignore = "requires isolated Chromium and a controlled cancellable loopback login peer"]
    fn preparing_browser_login_stops_on_concurrent_revocation_or_source_invalidation() {
        use std::sync::{Condvar, Mutex, atomic::AtomicBool, mpsc};
        use std::time::Duration;
        for revoke in [true, false] {
            let (observed, pending) = mpsc::sync_channel(1);
            let release = Arc::new((Mutex::new(false), Condvar::new()));
            let gate = release.clone();
            let site = Fixture::new(move |request| {
                if request.path == "/app/login" {
                    observed.send(()).unwrap();
                    let (mutex, changed) = &*gate;
                    let (_guard, deadline) = changed
                        .wait_timeout_while(
                            mutex.lock().unwrap(),
                            Duration::from_secs(10),
                            |released| !*released,
                        )
                        .unwrap();
                    assert!(
                        !deadline.timed_out(),
                        "test did not release the initial login response"
                    );
                    return html("<form id='login' method='post' action='/app/commit'><input id='user' name='user'><input id='password' name='password' type='password'><input name='csrf' type='hidden' value='CSRF_PRIVATE_SAMPLE'><button type='submit'>Sign in</button></form>".into());
                }
                (200, vec![], "identity:admin".into())
            });
            let registry = Arc::new(Registry::default());
            let worker_registry = registry.clone();
            let live = Arc::new(AtomicBool::new(true));
            let source_live = live.clone();
            let binding = site.binding();
            let program = input(site.address.port(), form_steps());
            let worker = std::thread::spawn(move || {
                worker_registry.create(binding, program, &mut budget(), &mut || {
                    source_live.load(Ordering::Acquire)
                })
            });
            pending
                .recv_timeout(Duration::from_secs(10))
                .expect("browser did not reach initial pinned login request");
            let sessions = registry.list().unwrap();
            assert_eq!(sessions.len(), 1);
            assert_eq!(sessions[0].state, "preparing");
            if revoke {
                assert_eq!(registry.revoke(&sessions[0].id).unwrap().state, "revoked");
            } else {
                live.store(false, Ordering::Release);
            }
            let (mutex, changed) = &*release;
            *mutex.lock().unwrap() = true;
            changed.notify_one();
            let result = worker.join().unwrap().unwrap();
            assert_eq!(
                result.state,
                if revoke { "revoked" } else { "failed" },
                "{}",
                serde_json::to_string(&result).unwrap()
            );
            assert_eq!(result.generation, 0);
            assert!(result.asserted_at.is_none());
            let requests = site.finish();
            assert_eq!(
                requests
                    .iter()
                    .filter(|request| request.method == "POST")
                    .count(),
                0
            );
            assert!(requests.iter().all(|request| request.path != "/app/me"));
        }
    }

    fn workflow_response(
        headers: &[(&str, &str)],
        body: &str,
    ) -> crate::native_http::WorkflowResponse {
        crate::native_http::WorkflowResponse {
            request_wire: Vec::new(),
            response_wire: Vec::new(),
            collected_bytes: body.len(),
            status: 200,
            headers: headers
                .iter()
                .map(|(name, value)| ((*name).to_ascii_lowercase(), (*value).into()))
                .collect(),
            ambiguous: Default::default(),
            cookies: Vec::new(),
            body: body.as_bytes().to_vec(),
        }
    }
    fn extractions(value: Value) -> Vec<crate::web_sessions::model::Extraction> {
        serde_json::from_value(value).unwrap()
    }
    fn program(steps: Value) -> Program {
        serde_json::from_value(json!({"start":"/app/login","steps":steps})).unwrap()
    }
    fn permit(path: &str) -> Value {
        json!({"path":path, "encoding":"form", "fields":{"identity":null}})
    }

    fn restore_safe() -> Value {
        json!("replay_safe")
    }
    fn restore_revert(steps: Value) -> Value {
        json!({"revert_with": {"start": "/app/settings", "steps": steps}})
    }

    #[test]
    fn replay_is_gated_on_idempotent_and_explicit_restore_for_every_mutation() {
        use std::collections::BTreeSet;
        let submit = |replay: Value, restore: Value| {
            let mut step = json!({
                "type":"submit", "element":{"selector":"#login"}, "permit":permit("/app/commit")
            });
            if !replay.is_null() {
                step["replay"] = replay;
            }
            if !restore.is_null() {
                step["restore"] = restore;
            }
            step
        };
        // Default journey replay is refused: no mutation declaration is present.
        let undeclared = program(json!([submit(Value::Null, Value::Null)]));
        undeclared
            .validate("/app", &BTreeSet::new())
            .expect("an undeclared declaration must remain valid for creation");
        assert!(!undeclared.replayable());
        assert!(!program(json!([submit(json!("undeclared"), Value::Null)])).replayable());
        // Replay without restore, and restore without replay, are both incomplete.
        assert!(!program(json!([submit(json!("idempotent"), Value::Null)])).replayable());
        assert!(!program(json!([submit(Value::Null, restore_safe())])).replayable());
        // Fully declared replay_safe journey is replayable.
        assert!(
            program(json!([submit(json!("idempotent"), restore_safe())])).replayable(),
            "replay_safe with idempotent must be replayable"
        );
        // A permit-carrying click is a mutation and needs both declarations.
        assert!(
            program(json!([
                {"type":"click", "element":{"selector":"#send"},
                 "permit":permit("/app/commit"), "replay":"idempotent", "restore":"replay_safe"}
            ]))
            .replayable()
        );
        assert!(
            !program(json!([
                {"type":"click", "element":{"selector":"#send"},
                 "permit":permit("/app/commit"), "replay":"idempotent"}
            ]))
            .replayable()
        );
        // Declaring one mutation is not enough while another remains undeclared.
        assert!(
            !program(json!([
                submit(json!("idempotent"), restore_safe()),
                {"type":"click", "element":{"selector":"#send"}, "permit":permit("/app/commit")}
            ]))
            .replayable()
        );
        // A revert_with declaration also satisfies the restore half.
        assert!(
            program(json!([submit(
                json!("idempotent"),
                restore_revert(json!([{
                    "type":"navigate", "path":"/app/settings"
                }]))
            )]))
            .replayable()
        );
        // Non-mutating steps cannot carry replay or restore declarations.
        for step in [
            json!({"type":"navigate", "path":"/app/step", "replay":"idempotent"}),
            json!({"type":"navigate", "path":"/app/step", "restore":"replay_safe"}),
            json!({"type":"fill", "element":{"selector":"#user"},
                   "value":{"source":"literal", "value":"USER_PRIVATE_SAMPLE"},
                   "replay":"idempotent"}),
            json!({"type":"fill", "element":{"selector":"#user"},
                   "value":{"source":"literal", "value":"USER_PRIVATE_SAMPLE"},
                   "restore":"replay_safe"}),
            json!({"type":"click", "element":{"selector":"#send"}, "replay":"idempotent"}),
            json!({"type":"click", "element":{"selector":"#send"}, "restore":"replay_safe"}),
        ] {
            assert_eq!(
                program(json!([step]))
                    .validate("/app", &BTreeSet::new())
                    .unwrap_err(),
                "Replay declarations are only valid for mutating browser login steps"
            );
        }
        assert_eq!(Replay::default(), Replay::Undeclared);
    }

    #[test]
    fn restore_declarations_are_validated_bounded_and_scoped() {
        use std::collections::BTreeSet;
        let submit = |restore: Value| {
            json!({
                "type":"submit", "element":{"selector":"#login"},
                "permit":permit("/app/commit"), "replay":"idempotent", "restore":restore
            })
        };
        // A revert longer than four steps is rejected.
        let long = restore_revert(json!([
            {"type":"navigate", "path":"/app/settings"},
            {"type":"navigate", "path":"/app/settings"},
            {"type":"navigate", "path":"/app/settings"},
            {"type":"navigate", "path":"/app/settings"},
            {"type":"navigate", "path":"/app/settings"}
        ]));
        assert_eq!(
            program(json!([submit(long)]))
                .validate("/app", &BTreeSet::new())
                .unwrap_err(),
            "Declared revert programs require one to four explicit steps"
        );
        // An empty revert is also rejected.
        assert_eq!(
            program(json!([submit(restore_revert(json!([])))]))
                .validate("/app", &BTreeSet::new())
                .unwrap_err(),
            "Declared revert programs require one to four explicit steps"
        );
        // A revert that leaves the session root/origin is rejected.
        for revert in [
            restore_revert(json!([{"type":"navigate", "path":"/outside"}])),
            restore_revert(json!([{
                "type":"submit", "element":{"selector":"#undo"},
                "permit":{"path":"/outside", "encoding":"form", "fields":{"id":null}}
            }])),
            json!({"revert_with": {"start": "/outside", "steps": [
                {"type":"navigate", "path":"/app/settings"}
            ]}}),
            json!({"revert_with": {"start": "/app/../settings", "steps": [
                {"type":"navigate", "path":"/app/settings"}
            ]}}),
        ] {
            assert_eq!(
                program(json!([submit(revert)]))
                    .validate("/app", &BTreeSet::new())
                    .unwrap_err(),
                "Declared revert programs must stay within the session subtree"
            );
        }
        // A well-scoped revert with a POST permit validates and is replayable.
        let ok = submit(restore_revert(json!([
            {"type":"navigate", "path":"/app/settings"},
            {"type":"click", "element":{"selector":"#undo"}, "permit":permit("/app/undo")}
        ])));
        let declared = program(json!([ok]));
        declared.validate("/app", &BTreeSet::new()).unwrap();
        assert!(declared.replayable());
        assert_eq!(declared.reverts().len(), 1);
        // replay_safe carries no revert program.
        assert!(
            program(json!([submit(restore_safe())]))
                .reverts()
                .is_empty()
        );
    }

    #[test]
    fn malformed_restore_declarations_are_rejected_at_deserialization() {
        for restore in [
            json!("always"),
            json!("replay_safe "),
            json!(true),
            json!(1),
            json!({"replay_safe":true}),
            json!({"unknown": {}}),
            json!({"revert_with": {"steps": []}}),
            json!({"revert_with": {"start": "/app/x", "steps": [], "extra": 1}}),
        ] {
            let step = json!({
                "type":"submit", "element":{"selector":"#login"},
                "permit":permit("/app/commit"), "replay":"idempotent", "restore":restore
            });
            assert!(
                serde_json::from_value::<Step>(step).is_err(),
                "accepted {restore}"
            );
        }
        for replay in [
            json!("always"),
            json!("idempotent "),
            json!(true),
            json!(1),
            json!({"idempotent":true}),
        ] {
            let step = json!({
                "type":"submit", "element":{"selector":"#login"},
                "permit":permit("/app/commit"), "replay":replay
            });
            assert!(
                serde_json::from_value::<Step>(step).is_err(),
                "accepted {replay}"
            );
        }
        // Unknown fields stay rejected.
        assert!(
            serde_json::from_value::<Step>(json!({
                "type":"submit", "element":{"selector":"#login"},
                "permit":permit("/app/commit"), "replay_safe":true
            }))
            .is_err()
        );
    }

    #[test]
    fn undeclared_mutations_keep_creation_valid_while_declared_programs_stay_private() {
        let undeclared = input(
            12345,
            json!([
                {"type":"fill", "element":{"selector":"#user"},
                 "value":{"source":"literal", "value":"USER_PRIVATE_SAMPLE"}},
                {"type":"submit", "element":{"selector":"#login"}, "permit":permit("/app/commit")}
            ]),
        );
        undeclared
            .validate()
            .expect("creation must accept a program without replay declarations");
        assert!(!undeclared.browser_login.as_ref().unwrap().replayable());
        let declared = input(
            12345,
            json!([
                {"type":"submit", "element":{"selector":"#login"},
                 "permit":permit("/app/commit"), "replay":"idempotent", "restore":"replay_safe"}
            ]),
        );
        declared.validate().unwrap();
        assert!(declared.browser_login.as_ref().unwrap().replayable());
        // Public metadata never carries the declaration or the private program.
        let public = serde_json::to_string(&crate::web_sessions::model::Snapshot {
            id: "fixture".into(),
            task_id: "fixture".into(),
            role: "admin".into(),
            host: "127.0.0.1".into(),
            origin: "http://127.0.0.1:12345".into(),
            root: "/app".into(),
            created_at: 0,
            expires_at: 0,
            asserted_at: None,
            generation: 0,
            can_refresh: false,
            browser_login_steps: 1,
            browser_journey_steps: 0,
            browser_journey_interactions: 0,
            browser_journey_min_requests: 0,
            state: "ready".into(),
            reason: String::new(),
            requests: 0,
            bytes: 0,
        })
        .unwrap();
        for private in [
            "idempotent",
            "replay",
            "restore",
            "replay_safe",
            "revert_with",
            "#login",
            "/app/commit",
        ] {
            assert!(!public.contains(private), "{private}");
        }
    }

    #[test]
    fn declared_browser_response_extractions_are_private_bounded_and_optional() {
        use crate::web_sessions::model::Input;
        use std::collections::BTreeMap;
        let mut variables = BTreeMap::new();
        flow::extract(
            &workflow_response(&[("x-access-token", "HEADER_PRIVATE_SAMPLE")], ""),
            &extractions(json!([
                {"variable":"access","from":{"source":"header","name":"X-Access-Token"}}
            ])),
            &mut variables,
        )
        .unwrap();
        assert_eq!(
            variables.get("access").map(String::as_str),
            Some("HEADER_PRIVATE_SAMPLE")
        );
        flow::extract(
            &workflow_response(&[], r#"{"token":"JSON_PRIVATE_SAMPLE"}"#),
            &extractions(json!([
                {"variable":"token","from":{"source":"json","pointer":"/token"}}
            ])),
            &mut variables,
        )
        .unwrap();
        assert_eq!(
            variables.get("token").map(String::as_str),
            Some("JSON_PRIVATE_SAMPLE")
        );
        flow::extract(
            &workflow_response(
                &[],
                "<input type='hidden' name='csrf' value='HIDDEN_PRIVATE_SAMPLE'>",
            ),
            &extractions(json!([
                {"variable":"csrf","from":{"source":"hidden","name":"csrf"}}
            ])),
            &mut variables,
        )
        .unwrap();
        assert_eq!(
            variables.get("csrf").map(String::as_str),
            Some("HIDDEN_PRIVATE_SAMPLE")
        );
        // Extracted values resolve exactly like a native-login variable in a later fill.
        let resolved = flow::input(
            &Input::Variable {
                name: "access".into(),
            },
            &variables,
        )
        .unwrap();
        assert_eq!(resolved, "HEADER_PRIVATE_SAMPLE");
        // No declaration means no extraction, even when the response carries the header.
        let unchanged = variables.clone();
        flow::extract(
            &workflow_response(&[("x-access-token", "IGNORED_PRIVATE_SAMPLE")], ""),
            &[],
            &mut variables,
        )
        .unwrap();
        assert_eq!(variables, unchanged);
        let step: Step = serde_json::from_value(json!({
            "type":"submit", "element":{"selector":"#login"}, "permit":permit("/app/commit")
        }))
        .unwrap();
        assert!(matches!(step, Step::Submit { extract, .. } if extract.is_empty()));
    }

    #[test]
    fn missing_ambiguous_or_oversized_browser_extractions_fail_with_a_fixed_message() {
        use std::collections::BTreeMap;
        const FAILED: &str = "Explicit token extraction failed or was ambiguous";
        let header = extractions(json!([
            {"variable":"access","from":{"source":"header","name":"X-Access-Token"}}
        ]));
        assert_eq!(
            flow::extract(&workflow_response(&[], ""), &header, &mut BTreeMap::new()).unwrap_err(),
            FAILED
        );
        assert_eq!(
            flow::extract(
                &workflow_response(&[], r#"{"token":42}"#),
                &extractions(json!([
                    {"variable":"token","from":{"source":"json","pointer":"/token"}}
                ])),
                &mut BTreeMap::new(),
            )
            .unwrap_err(),
            FAILED
        );
        assert_eq!(
            flow::extract(
                &workflow_response(
                    &[],
                    "<input type='hidden' name='csrf' value='one'><input type='hidden' name='csrf' value='two'>",
                ),
                &extractions(json!([
                    {"variable":"csrf","from":{"source":"hidden","name":"csrf"}}
                ])),
                &mut BTreeMap::new(),
            )
            .unwrap_err(),
            FAILED
        );
        let oversized = "a".repeat(8193);
        assert_eq!(
            flow::extract(
                &workflow_response(&[("x-access-token", &oversized)], ""),
                &header,
                &mut BTreeMap::new(),
            )
            .unwrap_err(),
            FAILED
        );
    }

    #[test]
    fn browser_login_extraction_is_declared_ordered_unique_and_feeds_authorization_variable() {
        use std::collections::BTreeSet;
        let extract = json!([
            {"variable":"access","from":{"source":"header","name":"X-Access-Token"}}
        ]);
        let declared = program(json!([
            {"type":"submit", "element":{"selector":"#login"}, "permit":permit("/app/commit"), "extract":extract},
            {"type":"fill", "element":{"selector":"#confirm"}, "value":{"source":"variable","name":"access"}}
        ]));
        declared
            .validate("/app", &BTreeSet::new())
            .expect("a declared extraction must feed a later fill");
        assert_eq!(
            declared.extracted().map(String::as_str).collect::<Vec<_>>(),
            vec!["access"]
        );
        // A variable cannot be used before an earlier step declares it.
        assert!(
            program(json!([
                {"type":"fill", "element":{"selector":"#confirm"}, "value":{"source":"variable","name":"access"}},
                {"type":"submit", "element":{"selector":"#login"}, "permit":permit("/app/commit"), "extract":extract}
            ]))
            .validate("/app", &BTreeSet::new())
            .is_err()
        );
        // Declaring the same variable twice is rejected instead of overwriting it.
        assert!(
            program(json!([
                {"type":"submit", "element":{"selector":"#login"}, "permit":permit("/app/commit"), "extract":extract},
                {"type":"submit", "element":{"selector":"#login"}, "permit":permit("/app/commit"), "extract":extract}
            ]))
            .validate("/app", &BTreeSet::new())
            .is_err()
        );
        // Invalid sources and duplicate names with native-login extractions are rejected.
        for invalid in [
            json!([{"variable":"access","from":{"source":"json","pointer":"token"}}]),
            json!([{"variable":"access","from":{"source":"header","name":"bad name"}}]),
            json!([{"variable":"access","from":{"source":"hidden","name":""}}]),
            json!(Value::Array(vec![
                json!({"variable":"access","from":{"source":"header","name":"x-a"}});
                9
            ])),
        ] {
            assert!(
                program(json!([
                    {"type":"submit", "element":{"selector":"#login"}, "permit":permit("/app/commit"), "extract":invalid}
                ]))
                .validate("/app", &BTreeSet::new())
                .is_err()
            );
        }
        let native = "access".to_string();
        assert!(
            declared
                .validate("/app", &BTreeSet::from([&native]))
                .is_err()
        );

        let mut input: Value = json!({
            "task_id":"fixture", "host":"127.0.0.1", "port":12345, "scheme":"http", "root":"/app",
            "role":{"name":"admin"},
            "assertion":{"path":"/app/me", "status":200, "contains":"identity:admin"},
            "authorization_variable":"access",
            "browser_login":{"start":"/app/login","steps":[
                {"type":"submit", "element":{"selector":"#login"}, "permit":permit("/app/commit"), "extract":extract}
            ]}
        });
        serde_json::from_value::<Create>(input.clone())
            .unwrap()
            .validate()
            .expect("authorization_variable may reference a browser-login extraction");
        input["authorization_variable"] = json!("undeclared");
        assert!(
            serde_json::from_value::<Create>(input)
                .unwrap()
                .validate()
                .is_err()
        );
    }

    #[test]
    #[ignore = "requires isolated Chromium and a controlled loopback bearer-login peer"]
    fn browser_submit_extracts_a_declared_bearer_into_later_fill_and_authorization_variable() {
        let site = Fixture::new(|request| {
            match (request.method.as_str(), request.path.as_str()) {
            ("GET", "/app/login") => html("<form id='login' method='post' action='/app/commit'><input id='user' name='user'><input id='password' name='password' type='password'><button type='submit'>Sign in</button></form>".into()),
            ("POST", "/app/commit") => {
                assert_eq!(request.body, "password=PASSWORD_PRIVATE_SAMPLE&user=USER_PRIVATE_SAMPLE");
                (
                    200,
                    vec![
                        ("Content-Type".into(), "text/html".into()),
                        ("X-Access-Token".into(), "ACCESS_PRIVATE_SAMPLE".into()),
                    ],
                    "<form method='post' action='/app/echo'><input id='confirm' name='identity'><button id='done' type='submit'>Continue</button></form>".into(),
                )
            }
            ("POST", "/app/echo") => {
                // A fixed permit field proves the fill consumed the extracted value.
                assert_eq!(request.body, "identity=ACCESS_PRIVATE_SAMPLE");
                assert_eq!(
                    request.headers.get("authorization").map(String::as_str),
                    Some("Bearer ACCESS_PRIVATE_SAMPLE")
                );
                html("<p>continued</p>".into())
            }
            ("GET", "/app/me")
                if request.headers.get("authorization").map(String::as_str)
                    == Some("Bearer ACCESS_PRIVATE_SAMPLE") =>
            {
                (200, vec![], "identity:admin".into())
            }
            _ => html("<form><input type='password'></form>".into()),
        }
        });
        let steps = json!([
            {"type":"fill", "element":{"selector":"#user"}, "value":{"source":"literal", "value":"USER_PRIVATE_SAMPLE"}},
            {"type":"fill", "element":{"selector":"#password"}, "value":{"source":"literal", "value":"PASSWORD_PRIVATE_SAMPLE"}},
            {"type":"submit", "element":{"selector":"#login"}, "permit":{"path":"/app/commit", "encoding":"form", "fields":{"user":null, "password":null}},
             "extract":[{"variable":"access","from":{"source":"header","name":"X-Access-Token"}}]},
            {"type":"fill", "element":{"selector":"#confirm"}, "value":{"source":"variable", "name":"access"}},
            {"type":"submit", "element":{"selector":"#done"}, "permit":{"path":"/app/echo", "encoding":"form", "fields":{"identity":"ACCESS_PRIVATE_SAMPLE"}}}
        ]);
        let registry = Registry::default();
        let result = registry
            .create(
                site.binding(),
                bearer_input(site.address.port(), steps),
                &mut budget(),
                &mut || true,
            )
            .unwrap();
        assert_eq!(
            result.state,
            "ready",
            "{}",
            serde_json::to_string(&result).unwrap()
        );
        assert_eq!(result.browser_login_steps, 5);
        let public = serde_json::to_string(&registry.list().unwrap()).unwrap();
        for private in [
            "ACCESS_PRIVATE_SAMPLE",
            "USER_PRIVATE_SAMPLE",
            "PASSWORD_PRIVATE_SAMPLE",
            "X-Access-Token",
            "#confirm",
        ] {
            assert!(
                !public.contains(private),
                "private browser material escaped public metadata"
            );
        }
        let requests = site.finish();
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.path == "/app/me")
                .count(),
            1
        );
    }
}
