// SPDX-License-Identifier: AGPL-3.0-only
//! Workspace-owned live recording queue. Preview pixels, typed commands and the recorded
//! program are runtime-only; only public counters and state leave this module.
use super::{
    Budget, Entry, browser_login, browser_login::RecordingStream, browser_login::Step, flow,
};
use crate::chromium::Preview;
use serde_json::{Value, json};
use std::{
    sync::{Arc, Condvar, Mutex, MutexGuard},
    time::{Duration, Instant},
};

const MAX_STEPS: usize = 8;
const ACTIVE_REASON: &str = "";
const READY_REASON: &str = "Recorded login and protected GET assertion succeeded";

pub(super) struct Handle {
    pub(super) id: String,
    pub(super) task_id: String,
    expires: Instant,
    inner: Mutex<Inner>,
    wake: Condvar,
}

struct Inner {
    state: &'static str,
    reason: String,
    steps: usize,
    sequence: u64,
    preview: Option<Preview>,
    command: Option<Step>,
    finished: bool,
    cancelled: bool,
    requests: usize,
    bytes: usize,
    program: Option<browser_login::Program>,
}

impl Handle {
    pub(super) fn new(id: String, task_id: String, expires: Instant) -> Self {
        Self {
            id,
            task_id,
            expires,
            inner: Mutex::new(Inner {
                state: "preparing",
                reason: "Isolated renderer is starting".into(),
                steps: 0,
                sequence: 0,
                preview: None,
                command: None,
                finished: false,
                cancelled: false,
                requests: 0,
                bytes: 0,
                program: None,
            }),
            wake: Condvar::new(),
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, Inner>, String> {
        self.inner
            .lock()
            .map_err(|_| "Recording queue lock failed".to_string())
    }

    fn active_state(state: &str) -> bool {
        matches!(state, "preparing" | "waiting" | "executing" | "verifying")
    }

    pub(super) fn active(&self) -> bool {
        let Ok(inner) = self.lock() else {
            return false;
        };
        !inner.cancelled && Instant::now() < self.expires && Self::active_state(inner.state)
    }

    /// Terminal recordings that failed, were revoked or expired are never replayed and can
    /// be pruned; ready recordings retain their private program until the entry is revoked.
    pub(super) fn settled_terminal(&self) -> bool {
        self.lock()
            .is_ok_and(|inner| matches!(inner.state, "failed" | "revoked" | "expired"))
    }

    pub(super) fn public(&self) -> Result<Value, String> {
        let inner = self.lock()?;
        Ok(public_json(&self.id, &inner))
    }

    pub(super) fn view(&self) -> Result<Value, String> {
        let inner = self.lock()?;
        let preview = if Self::active_state(inner.state) && !inner.cancelled {
            inner.preview.as_ref().map(preview_json)
        } else {
            None
        };
        Ok(json!({"recording":public_json(&self.id, &inner),"preview":preview}))
    }

    /// Accept exactly one command for the sequence the operator observed. Stale or repeated
    /// commands are rejected instead of being applied twice.
    pub(super) fn command(&self, sequence: u64, command: Value) -> Result<Value, String> {
        let step: Step =
            serde_json::from_value(command).map_err(|_| "Invalid recording command")?;
        let mut inner = self.lock()?;
        if inner.state != "waiting" || inner.command.is_some() {
            return Err("Recording is not waiting for an operator command".into());
        }
        if sequence != inner.sequence {
            return Err("Recording command sequence is stale".into());
        }
        if inner.steps >= MAX_STEPS {
            return Err("Recording reached its eight-step limit".into());
        }
        inner.sequence = inner.sequence.saturating_add(1);
        inner.command = Some(step);
        inner.state = "executing";
        inner.preview = None;
        let public = public_json(&self.id, &inner);
        drop(inner);
        self.wake.notify_all();
        Ok(public)
    }

    pub(super) fn finish(&self, sequence: u64) -> Result<Value, String> {
        let mut inner = self.lock()?;
        if inner.state != "waiting" || inner.command.is_some() || inner.steps == 0 {
            return Err("Finish requires a settled, non-empty recording".into());
        }
        if sequence != inner.sequence {
            return Err("Recording finish sequence is stale".into());
        }
        inner.finished = true;
        inner.state = "verifying";
        inner.reason = "Verifying the protected GET assertion".into();
        inner.preview = None;
        let public = public_json(&self.id, &inner);
        drop(inner);
        self.wake.notify_all();
        Ok(public)
    }

    /// Cancellation is idempotent and never waits for an in-flight runtime lock.
    pub(super) fn cancel(&self, reason: &str) {
        if let Ok(mut inner) = self.lock() {
            inner.cancelled = true;
            inner.program = None;
            inner.preview = None;
            inner.command = None;
            inner.state = "revoked";
            inner.reason = reason.into();
            drop(inner);
            self.wake.notify_all();
        }
    }

    /// Returns the private program only when every mutation explicitly declared replay
    /// idempotency. This is the single gate for all explicit replay paths and runs before
    /// the runtime is locked or any request is sent.
    pub(super) fn program(&self) -> Result<browser_login::Program, String> {
        let inner = self.lock()?;
        if inner.state != "ready" {
            return Err("Recording is not ready to replay".into());
        }
        let program = inner
            .program
            .clone()
            .ok_or_else(|| "Recording has no verified program".to_string())?;
        if !program.replayable() {
            return Err(browser_login::NOT_REPLAYABLE.into());
        }
        Ok(program)
    }

    pub(super) fn mark(&self, state: &'static str, reason: &str) {
        if let Ok(mut inner) = self.lock()
            && !inner.cancelled
        {
            inner.state = state;
            inner.reason = reason.into();
        }
    }

    fn complete(&self, program: browser_login::Program) {
        if let Ok(mut inner) = self.lock()
            && !inner.cancelled
        {
            inner.state = "ready";
            inner.reason = READY_REASON.into();
            inner.preview = None;
            inner.program = Some(program);
        }
    }

    fn fail(&self, reason: &str) {
        if let Ok(mut inner) = self.lock()
            && !inner.cancelled
        {
            inner.state = "failed";
            inner.reason = reason.into();
            inner.preview = None;
            inner.command = None;
            inner.program = None;
            drop(inner);
            self.wake.notify_all();
        }
    }

    fn next_command(&self) -> Result<Option<Step>, String> {
        let mut inner = self.lock()?;
        loop {
            if inner.cancelled {
                return Err("Browser recording was cancelled".into());
            }
            if Instant::now() >= self.expires {
                inner.state = "expired";
                inner.reason = "Recording lifetime expired; start a new recording".into();
                return Err("Browser recording lifetime expired".into());
            }
            if inner.finished {
                inner.state = "verifying";
                inner.preview = None;
                return Ok(None);
            }
            if let Some(step) = inner.command.take() {
                inner.steps += 1;
                inner.state = "executing";
                inner.reason = ACTIVE_REASON.into();
                inner.preview = None;
                return Ok(Some(step));
            }
            let wait = self
                .expires
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(500));
            let (guard, _) = self
                .wake
                .wait_timeout(inner, wait)
                .map_err(|_| "Recording queue lock failed".to_string())?;
            inner = guard;
        }
    }

    fn settled(&self, preview: Preview) -> Result<(), String> {
        let mut inner = self.lock()?;
        if inner.cancelled {
            return Err("Browser recording was cancelled".into());
        }
        if matches!(inner.state, "preparing" | "executing") {
            inner.state = "waiting";
            inner.reason = ACTIVE_REASON.into();
            inner.preview = Some(preview);
        }
        drop(inner);
        self.wake.notify_all();
        Ok(())
    }

    fn accounted(&self, requests: usize, bytes: usize) {
        if let Ok(mut inner) = self.lock() {
            inner.requests = requests;
            inner.bytes = bytes;
        }
    }
}

/// The engine receives a shared handle; every method is interior-mutable so the HTTP
/// endpoints never need to borrow the renderer thread.
struct Stream(Arc<Handle>);
impl RecordingStream for Stream {
    fn next(&mut self) -> Result<Option<Step>, String> {
        self.0.next_command()
    }
    fn settled(&mut self, preview: Preview) -> Result<(), String> {
        self.0.settled(preview)
    }
    fn active(&self) -> bool {
        self.0.active()
    }
    fn accounted(&mut self, requests: usize, bytes: usize) {
        self.0.accounted(requests, bytes);
    }
}

fn public_json(id: &str, inner: &Inner) -> Value {
    json!({
        "id": id,
        "state": inner.state,
        "reason": inner.reason,
        "steps": inner.steps,
        "sequence": inner.sequence,
        "requests": inner.requests,
        "bytes": inner.bytes,
    })
}

fn preview_json(preview: &Preview) -> Value {
    let controls = preview
        .controls
        .iter()
        .map(|control| {
            json!({
                "element": {
                    "frames": control.element.frames,
                    "shadow": control.element.shadow,
                    "selector": control.element.selector,
                },
                "tag": control.tag,
                "kind": control.kind,
                "label": control.label,
            })
        })
        .collect::<Vec<_>>();
    json!({"png": preview.png, "controls": controls})
}

pub(super) fn spawn(entry: Arc<Entry>, handle: Arc<Handle>, start: String) {
    let thread_handle = handle.clone();
    let spawned = std::thread::Builder::new()
        .name("cumo-web-recorder".into())
        .spawn(move || run(&entry, &thread_handle, &start));
    if spawned.is_err() {
        // A thread that never started must not leave an entry that looks like it is
        // recording in the operator UI.
        handle.fail("Isolated renderer could not be started for recording");
    }
}

fn run(entry: &Arc<Entry>, handle: &Arc<Handle>, start: &str) {
    let mut budget = Budget::new(80, 2621440, 90);
    let before = (budget.requests, budget.bytes);
    match establish(entry, handle, start, &mut budget) {
        Ok((program, generation, can_refresh)) => {
            if !entry.live() {
                // A revoke or expiry racing the final assertion must not leave a session
                // that looks ready after its credentials became unusable.
                if let Ok(mut runtime) = entry.runtime.lock() {
                    *runtime = None;
                }
                handle.fail("Recording was revoked or expired before completion");
                return;
            }
            let steps = program.count();
            if let Err(reason) =
                entry.update("ready", READY_REASON, &budget, before, Some(generation))
            {
                handle.fail(&reason);
                return;
            }
            if let Ok(mut meta) = entry.metadata.lock() {
                meta.browser_login_steps = steps;
                meta.can_refresh = can_refresh;
            }
            handle.complete(program);
        }
        Err(reason) => {
            // The renderer and its runtime are gone; no partially recorded program is
            // retained and the entry cannot be reused as an authenticated session.
            if let Ok(mut runtime) = entry.runtime.lock() {
                *runtime = None;
            }
            if let Err(update) = entry.update("failed", &reason, &budget, before, None) {
                handle.fail(&update);
            } else {
                handle.fail(&reason);
            }
        }
    }
}

fn establish(
    entry: &Arc<Entry>,
    handle: &Arc<Handle>,
    start: &str,
    budget: &mut Budget,
) -> Result<(browser_login::Program, u64, bool), String> {
    let mut guard = entry
        .runtime
        .lock()
        .map_err(|_| "Session runtime lock failed")?;
    let runtime = guard
        .as_mut()
        .ok_or_else(|| "Recording session was revoked before it started".to_string())?;
    flow::recording_prefix(entry, runtime, budget, &mut || {
        handle.active() && entry.live()
    })?;
    let mut stream = Stream(handle.clone());
    let program = browser_login::record(entry, runtime, start, &mut stream, budget, &mut || {
        entry.live()
    })?;
    // The renderer is dropped by `record` before this native identity proof runs.
    flow::recording_assertion(entry, runtime, budget, &mut || {
        handle.active() && entry.live()
    })?;
    Ok((
        program,
        runtime.generation,
        !runtime.input.refresh.is_empty(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handle() -> Arc<Handle> {
        Arc::new(Handle::new(
            "record-fixture".into(),
            "task-fixture".into(),
            Instant::now() + Duration::from_secs(60),
        ))
    }
    fn settle(handle: &Handle) {
        handle
            .settled(Preview {
                png: "iVBORw0KGgo=".into(),
                controls: Vec::new(),
            })
            .unwrap();
    }
    fn navigate(path: &str) -> Value {
        json!({"type":"navigate","path":path})
    }

    #[test]
    fn recording_commands_require_the_observed_sequence_and_settled_state() {
        let handle = handle();
        assert_eq!(handle.public().unwrap()["state"], "preparing");
        assert!(handle.command(0, navigate("/app/step")).is_err());
        settle(&handle);
        assert_eq!(handle.public().unwrap()["state"], "waiting");
        assert!(handle.command(1, navigate("/app/step")).is_err());
        let accepted = handle.command(0, navigate("/app/step")).unwrap();
        assert_eq!(accepted["sequence"], 1);
        assert_eq!(accepted["state"], "executing");
        assert!(handle.finish(0).is_err(), "a pending command cannot finish");
        let step = handle.next_command().unwrap().unwrap();
        assert!(matches!(step, Step::Navigate { .. }));
        assert_eq!(handle.public().unwrap()["steps"], 1);
        settle(&handle);
        assert!(
            handle.finish(0).is_err(),
            "stale finish sequence is rejected"
        );
        assert_eq!(handle.finish(1).unwrap()["state"], "verifying");
        assert!(handle.next_command().unwrap().is_none());
    }

    #[test]
    fn recording_cancellation_expiry_and_terminal_states_clear_private_material() {
        let handle = handle();
        settle(&handle);
        assert!(handle.view().unwrap()["preview"].is_object());
        handle.cancel("operator cancelled");
        assert_eq!(handle.public().unwrap()["state"], "revoked");
        assert!(handle.view().unwrap()["preview"].is_null());
        assert!(!handle.active());
        assert!(handle.next_command().is_err());
        assert!(
            handle
                .settled(Preview {
                    png: String::new(),
                    controls: Vec::new()
                })
                .is_err()
        );
        assert!(handle.program().is_err());
        assert!(handle.settled_terminal());

        let expired = Arc::new(Handle::new(
            "record-expired".into(),
            "task-fixture".into(),
            Instant::now() - Duration::from_secs(1),
        ));
        assert!(!expired.active());
        assert!(expired.view().unwrap()["preview"].is_null());
        assert!(expired.next_command().is_err());
        assert_eq!(expired.public().unwrap()["state"], "expired");
    }

    #[test]
    fn recording_limits_and_stale_terminal_commands_are_explicit() {
        let handle = handle();
        settle(&handle);
        for index in 0..MAX_STEPS {
            assert!(handle.command(index as u64, navigate("/app/step")).is_ok());
            let _ = handle.next_command().unwrap().unwrap();
            settle(&handle);
        }
        assert!(
            handle
                .command(MAX_STEPS as u64, navigate("/app/step"))
                .is_err()
        );
        let sequence = handle.public().unwrap()["sequence"].as_u64().unwrap();
        assert_eq!(sequence, MAX_STEPS as u64);
        assert!(handle.finish(sequence).is_ok());
        assert!(handle.command(sequence, navigate("/app/step")).is_err());
        assert!(
            handle.program().is_err(),
            "an unfinished recording has no program"
        );
    }

    use crate::web_sessions::{
        Binding, Registry, Runtime,
        model::{Create, Snapshot},
    };
    use std::{
        net::SocketAddr,
        sync::atomic::{AtomicBool, Ordering},
    };

    fn replay_input() -> Create {
        serde_json::from_value(json!({
            "task_id":"fixture", "host":"127.0.0.1", "port":9, "scheme":"http", "root":"/app",
            "role":{"name":"admin"},
            "assertion":{"path":"/app/me", "status":200, "contains":"identity:admin"}
        }))
        .unwrap()
    }
    fn replay_binding() -> Binding {
        Binding {
            task_id: "fixture".into(),
            asset_host: "127.0.0.1".into(),
            host: "127.0.0.1".into(),
            address: SocketAddr::from(([127, 0, 0, 1], 9)),
            interface: String::new(),
            tls: false,
            root: "/app".into(),
        }
    }
    fn replay_program(declared: bool) -> browser_login::Program {
        let mut step = json!({
            "type":"submit", "element":{"selector":"#login"},
            "permit":{"path":"/app/commit", "encoding":"form", "fields":{"user":null}}
        });
        if declared {
            step["replay"] = json!("idempotent");
            step["restore"] = json!("replay_safe");
        }
        serde_json::from_value(json!({"start":"/app/login", "steps":[step]})).unwrap()
    }
    fn revert_program(revert: serde_json::Value) -> browser_login::Program {
        serde_json::from_value(json!({
            "start": "/app/login",
            "steps": [{
                "type":"submit", "element":{"selector":"#login"},
                "permit":{"path":"/app/commit", "encoding":"form", "fields":{"user":null}},
                "replay":"idempotent", "restore":revert
            }]
        }))
        .unwrap()
    }
    /// Registers a ready recording handle and its live entry so the explicit replay API can
    /// be exercised without a renderer.
    fn register(
        registry: &Registry,
        id: &str,
        program: browser_login::Program,
        binding: Binding,
    ) -> Arc<Handle> {
        let expires = Instant::now() + Duration::from_secs(60);
        let entry = Arc::new(Entry {
            binding,
            expires,
            epoch: registry.epoch.load(Ordering::Acquire),
            registry_epoch: registry.epoch.clone(),
            revoked: AtomicBool::new(false),
            metadata: Mutex::new(Snapshot {
                id: id.into(),
                task_id: "fixture".into(),
                role: "admin".into(),
                host: "127.0.0.1".into(),
                origin: "http://127.0.0.1:9".into(),
                root: "/app".into(),
                created_at: 0,
                expires_at: 0,
                asserted_at: None,
                generation: 0,
                can_refresh: false,
                browser_login_steps: program.count(),
                browser_journey_steps: 0,
                browser_journey_interactions: 0,
                browser_journey_min_requests: 0,
                state: "ready".into(),
                reason: String::new(),
                requests: 0,
                bytes: 0,
            }),
            runtime: Mutex::new(Some(Runtime::new(replay_input(), expires).unwrap())),
        });
        let handle = Arc::new(Handle::new(id.into(), "fixture".into(), expires));
        handle.complete(program);
        registry.entries.lock().unwrap().insert(id.into(), entry);
        registry
            .recordings
            .lock()
            .unwrap()
            .insert(id.into(), handle.clone());
        handle
    }

    #[test]
    fn explicit_replay_refuses_undeclared_mutations_before_the_runtime_is_used() {
        let registry = Registry::default();
        let refused = register(
            &registry,
            "gate-refused",
            replay_program(false),
            replay_binding(),
        );
        assert_eq!(
            registry.recording_replay("gate-refused").unwrap_err(),
            browser_login::NOT_REPLAYABLE
        );
        // The refusal must not mark the recording failed, drop the runtime or leak the
        // private program through public metadata.
        assert_eq!(refused.public().unwrap()["state"], "ready");
        assert!(
            registry
                .entry("gate-refused")
                .unwrap()
                .runtime
                .lock()
                .unwrap()
                .is_some()
        );
        let public = refused.view().unwrap().to_string();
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
        // A fully declared replay_safe program passes the same gate.
        let declared = register(
            &registry,
            "gate-declared",
            replay_program(true),
            replay_binding(),
        );
        assert!(declared.program().is_ok());
    }

    #[test]
    fn explicit_replay_requires_restore_alongside_idempotent_and_refuses_partial_declarations() {
        use std::collections::BTreeSet;
        let registry = Registry::default();
        // Replay idempotent without restore is refused.
        let mut only_replay = json!({
            "type":"submit", "element":{"selector":"#login"},
            "permit":{"path":"/app/commit", "encoding":"form", "fields":{"user":null}},
            "replay":"idempotent"
        });
        let steps = json!([only_replay.clone()]);
        let program: browser_login::Program =
            serde_json::from_value(json!({"start":"/app/login", "steps":steps})).unwrap();
        program.validate("/app", &BTreeSet::new()).unwrap();
        assert!(!program.replayable());
        let partial = register(&registry, "gate-partial", program, replay_binding());
        assert_eq!(
            registry.recording_replay("gate-partial").unwrap_err(),
            browser_login::NOT_REPLAYABLE
        );
        assert_eq!(partial.public().unwrap()["state"], "ready");
        // Restore without idempotent is also refused.
        only_replay["replay"] = json!("undeclared");
        only_replay["restore"] = json!("replay_safe");
        let program: browser_login::Program =
            serde_json::from_value(json!({"start":"/app/login", "steps":[only_replay.clone()]}))
                .unwrap();
        assert!(!program.replayable());
        // A fully declared revert_with program is accepted by the gate and exposes
        // exactly one bounded revert for the mutated step.
        only_replay["replay"] = json!("idempotent");
        only_replay["restore"] = json!({
            "revert_with": {
                "start": "/app/settings",
                "steps": [
                    {"type":"navigate", "path":"/app/settings"},
                    {"type":"submit", "element":{"selector":"#undo"},
                     "permit":{"path":"/app/undo", "encoding":"form", "fields":{"id":null}}}
                ]
            }
        });
        let program: browser_login::Program =
            serde_json::from_value(json!({"start":"/app/login", "steps":[only_replay]})).unwrap();
        program.validate("/app", &BTreeSet::new()).unwrap();
        assert!(program.replayable());
        assert_eq!(program.reverts().len(), 1);
        let revert = program.reverts()[0];
        assert_eq!(revert.start, "/app/settings");
        assert_eq!(revert.steps.len(), 2);
    }

    #[test]
    #[ignore = "requires isolated Chromium and a controlled loopback login peer"]
    fn declared_idempotent_replay_is_verified_in_a_fresh_renderer() {
        use crate::web_sessions::tests::Fixture;
        let site = Fixture::new(|request| {
            match (request.method.as_str(), request.path.as_str()) {
                ("GET", "/app/login") => (
                    200,
                    vec![("Content-Type".into(), "text/html".into())],
                    "<form id='login' method='post' action='/app/commit'><input id='user' name='user'><button type='submit'>Sign in</button></form>".into(),
                ),
                ("POST", "/app/commit") => (
                    302,
                    vec![
                        ("Location".into(), "/app/home".into()),
                        ("Set-Cookie".into(), "session=SESSION_REPLAY_PRIVATE_SAMPLE; Path=/app; HttpOnly".into()),
                    ],
                    String::new(),
                ),
                ("GET", "/app/home") => (
                    200,
                    vec![("Content-Type".into(), "text/html".into())],
                    "<h1>Ready</h1>".into(),
                ),
                ("GET", "/app/me")
                    if request.headers.get("cookie").is_some_and(|value| {
                        value.contains("session=SESSION_REPLAY_PRIVATE_SAMPLE")
                    }) =>
                {
                    (200, vec![], "identity:admin".into())
                }
                _ => (
                    200,
                    vec![("Content-Type".into(), "text/html".into())],
                    "<form><input type='password'></form>".into(),
                ),
            }
        });
        let registry = Registry::default();
        // Creation-time execution stays independent of the replay declaration.
        let mut created = replay_input();
        created.port = site.address.port();
        created.browser_login = Some(replay_program(false));
        let result = registry
            .create(
                site.binding(),
                created,
                &mut Budget::new(64, 2621440, 30),
                &mut || true,
            )
            .unwrap();
        assert_eq!(result.state, "ready", "{}", result.reason);
        // The same undeclared program is still refused for explicit replay.
        let refused = register(
            &registry,
            "gate-refused",
            replay_program(false),
            site.binding(),
        );
        assert_eq!(
            registry.recording_replay("gate-refused").unwrap_err(),
            browser_login::NOT_REPLAYABLE
        );
        assert!(refused.program().is_err());
        // A declared program replays in a fresh renderer and re-proves identity.
        let declared = register(
            &registry,
            "gate-declared",
            replay_program(true),
            site.binding(),
        );
        let replayed = registry.recording_replay("gate-declared").unwrap();
        assert_eq!(replayed["state"], "ready");
        assert_eq!(declared.public().unwrap()["state"], "ready");
        let public = serde_json::to_string(&registry.list().unwrap()).unwrap();
        // The public success reason may contain the word "replay"; private program
        // declarations and selectors must never appear.
        for private in [
            "idempotent",
            "restore",
            "replay_safe",
            "revert_with",
            "#login",
            "/app/commit",
            "SESSION_REPLAY_PRIVATE_SAMPLE",
        ] {
            assert!(!public.contains(private), "{private}");
        }
        let requests = site.finish();
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.method == "POST")
                .count(),
            2,
            "creation and declared replay each submit once; the refused replay submits nothing"
        );
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.path == "/app/me")
                .count(),
            2
        );
    }

    fn revert_fixture_program() -> browser_login::Program {
        revert_program(json!({
            "revert_with": {
                "start": "/app/settings",
                "steps": [{
                    "type":"submit", "element":{"selector":"#undo"},
                    "permit":{"path":"/app/undo", "encoding":"form", "fields":{"id":null}}
                }]
            }
        }))
    }

    #[test]
    #[ignore = "requires isolated Chromium and a controlled loopback login/revert peer"]
    fn revert_with_journey_whose_revert_succeeds_then_verifies() {
        use crate::web_sessions::tests::Fixture;
        let site = Fixture::new(|request| {
            match (request.method.as_str(), request.path.as_str()) {
                ("GET", "/app/login") => (
                    200,
                    vec![("Content-Type".into(), "text/html".into())],
                    "<form id='login' method='post' action='/app/commit'><input id='user' name='user'><button type='submit'>Sign in</button></form>".into(),
                ),
                ("POST", "/app/commit") => (
                    302,
                    vec![
                        ("Location".into(), "/app/home".into()),
                        ("Set-Cookie".into(), "session=SESSION_REVERT_PRIVATE_SAMPLE; Path=/app; HttpOnly".into()),
                    ],
                    String::new(),
                ),
                ("GET", "/app/home") => (
                    200,
                    vec![("Content-Type".into(), "text/html".into())],
                    "<h1>Ready</h1>".into(),
                ),
                ("GET", "/app/settings") => (
                    200,
                    vec![("Content-Type".into(), "text/html".into())],
                    "<form id='undo' method='post' action='/app/undo'><input name='id' value='1'><button type='submit'>Undo</button></form>".into(),
                ),
                ("POST", "/app/undo") => {
                    assert!(
                        request
                            .headers
                            .get("cookie")
                            .is_some_and(|value| value.contains("session=SESSION_REVERT_PRIVATE_SAMPLE")),
                        "revert must run with the replayed session"
                    );
                    (200, vec![], "restored".into())
                }
                ("GET", "/app/me")
                    if request.headers.get("cookie").is_some_and(|value| {
                        value.contains("session=SESSION_REVERT_PRIVATE_SAMPLE")
                    }) =>
                {
                    (200, vec![], "identity:admin".into())
                }
                _ => (
                    200,
                    vec![("Content-Type".into(), "text/html".into())],
                    "<form><input type='password'></form>".into(),
                ),
            }
        });
        let registry = Registry::default();
        let declared = register(
            &registry,
            "revert-ok",
            revert_fixture_program(),
            site.binding(),
        );
        let replayed = registry.recording_replay("revert-ok").unwrap();
        assert_eq!(replayed["state"], "ready", "{replayed}");
        assert_eq!(declared.public().unwrap()["state"], "ready");
        let public = serde_json::to_string(&registry.list().unwrap()).unwrap();
        for private in [
            "restore",
            "revert_with",
            "replay_safe",
            "#undo",
            "/app/undo",
            "SESSION_REVERT_PRIVATE_SAMPLE",
        ] {
            assert!(!public.contains(private), "{private}");
        }
        let requests = site.finish();
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.path == "/app/undo" && request.method == "POST")
                .count(),
            1,
            "the declared revert must run exactly once after the replay"
        );
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.path == "/app/me")
                .count(),
            1,
            "identity is asserted only after the revert completes"
        );
    }

    #[test]
    #[ignore = "requires isolated Chromium and a controlled failing-revert loopback peer"]
    fn revert_with_journey_whose_revert_fails_yields_restoration_required() {
        use crate::web_sessions::tests::Fixture;
        let site = Fixture::new(|request| {
            match (request.method.as_str(), request.path.as_str()) {
                ("GET", "/app/login") => (
                    200,
                    vec![("Content-Type".into(), "text/html".into())],
                    "<form id='login' method='post' action='/app/commit'><input id='user' name='user'><button type='submit'>Sign in</button></form>".into(),
                ),
                ("POST", "/app/commit") => (
                    302,
                    vec![
                        ("Location".into(), "/app/home".into()),
                        ("Set-Cookie".into(), "session=SESSION_REVERT_FAIL_PRIVATE_SAMPLE; Path=/app; HttpOnly".into()),
                    ],
                    String::new(),
                ),
                ("GET", "/app/home") => (
                    200,
                    vec![("Content-Type".into(), "text/html".into())],
                    "<h1>Ready</h1>".into(),
                ),
                ("GET", "/app/settings") => (
                    200,
                    vec![("Content-Type".into(), "text/html".into())],
                    "<form id='undo' method='post' action='/app/undo'><input name='id' value='1'><button type='submit'>Undo</button></form>".into(),
                ),
                // The declared revert cannot complete; no automatic retry is attempted.
                ("POST", "/app/undo") => (503, vec![], String::new()),
                ("GET", "/app/me") => (200, vec![], "identity:admin".into()),
                _ => (
                    200,
                    vec![("Content-Type".into(), "text/html".into())],
                    "<form><input type='password'></form>".into(),
                ),
            }
        });
        let registry = Registry::default();
        let declared = register(
            &registry,
            "revert-fail",
            revert_fixture_program(),
            site.binding(),
        );
        assert_eq!(
            registry.recording_replay("revert-fail").unwrap_err(),
            browser_login::RESTORATION_REQUIRED
        );
        let state = declared.public().unwrap()["state"]
            .as_str()
            .unwrap()
            .to_string();
        assert_ne!(state, "ready", "session must not be marked ready");
        assert_eq!(state, "failed");
        assert!(
            registry
                .entry("revert-fail")
                .unwrap()
                .runtime
                .lock()
                .unwrap()
                .is_none(),
            "a failed restore drops the runtime like any other replay failure"
        );
        let public = serde_json::to_string(&registry.list().unwrap()).unwrap();
        for private in ["restore", "revert_with", "#undo", "/app/undo"] {
            assert!(!public.contains(private), "{private}");
        }
        let requests = site.finish();
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.path == "/app/undo" && request.method == "POST")
                .count(),
            1
        );
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.path == "/app/me")
                .count(),
            0,
            "identity is never asserted once restoration is required"
        );
    }
}
