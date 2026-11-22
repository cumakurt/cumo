// SPDX-License-Identifier: AGPL-3.0-only
//! Cancellable CDP discovery; network decisions and durable projection belong to the caller.
use super::*;
use crate::web_scanner::browser::{PostMessage, Storage};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
mod monitor;

#[derive(Clone, Copy)]
pub(crate) struct Limits {
    pub states: usize,
    pub interactions: usize,
    pub settle_ms: u64,
    pub memory_mib: usize,
    pub cpu_seconds: u64,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Link {
    pub url: String,
    pub shadow: bool,
    pub frame: bool,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Input {
    pub name: String,
    pub kind: String,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Form {
    pub action: String,
    pub method: String,
    pub inputs: Vec<Input>,
    pub shadow: bool,
    pub frame: bool,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Action {
    index: usize,
    tag: String,
    href: String,
    label: String,
    signature: String,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Snapshot {
    pub html: String,
    pub complete: bool,
    pub links: Vec<Link>,
    pub forms: Vec<Form>,
    actions: Vec<Action>,
}
/// Private recorder material, retained only by an explicitly opted-in runtime handler.
pub(crate) struct Preview {
    pub png: String,
    pub controls: Vec<Control>,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Control {
    pub element: interaction::Locator,
    pub tag: String,
    pub kind: String,
    pub label: String,
}
pub(crate) struct Fulfillment {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}
pub(crate) enum ScriptedCommand {
    Check(String),
    Navigate(String),
    Interact(String),
}
/// Parsed `message` shapes. Only origin/data shapes and origin-check access
/// are retained; message values are never requested.
#[derive(Clone, Debug)]
pub(crate) struct MessageNotice {
    pub origin_shape: String,
    pub data_shape: String,
    pub origin_checked: bool,
}
/// Parsed storage key names. Values are never enumerated.
#[derive(Clone, Debug, Default)]
pub(crate) struct StorageNotice {
    pub local_supported: bool,
    pub local: Vec<String>,
    pub local_omitted: usize,
    pub session_supported: bool,
    pub session: Vec<String>,
    pub session_omitted: usize,
}
/// Borrowed request material is private runtime input. Missing/oversized bodies are never
/// recovered by continuing Chromium's network request or by issuing a second target fetch.
pub(crate) struct RequestData<'a> {
    pub url: &'a str,
    pub method: &'a str,
    pub resource: &'a str,
    pub context: &'a str,
    pub body: Option<&'a str>,
    pub content_type: Option<&'a str>,
}
pub(crate) trait Handler {
    fn wants_preview(&self) -> bool {
        false
    }
    fn preview(&mut self, _preview: Preview) -> Result<(), Stop> {
        Ok(())
    }
    fn request_data(&mut self, request: RequestData<'_>) -> Option<Fulfillment> {
        self.request(
            request.url,
            request.method,
            request.resource,
            request.context,
        )
    }
    fn scripted(&self) -> bool {
        false
    }
    fn scripted_command(&mut self) -> Option<ScriptedCommand> {
        None
    }
    fn scripted_result(&mut self, _success: bool) {}
    fn scripted_limit(&mut self) {}
    fn browser_cookies(&mut self) -> Result<Vec<Value>, Stop> {
        Ok(Vec::new())
    }
    fn initialization(&mut self, _marker: &str) -> Result<Option<String>, Stop> {
        Ok(None)
    }
    /// Opt-in inert execution oracle. When set, the driver registers this binding and the
    /// matching bootstrap in every page/iframe target; the bootstrap never reads page data.
    fn oracle_binding(&self) -> Option<&'static str> {
        None
    }
    /// Deliver one bounded oracle observation. `marker` is empty for a CSP violation.
    fn oracle(&mut self, _marker: &str, _csp: bool) {}
    /// Whether additional top-level popup targets may attach. Execution probes deny them.
    fn allow_popups(&self) -> bool {
        true
    }
    /// Whether worker targets may attach. Execution probes deny them.
    fn allow_workers(&self) -> bool {
        true
    }
    fn full_site(&self) -> bool {
        false
    }
    fn active(&mut self) -> bool;
    fn next_navigation(&mut self) -> Option<String>;
    fn begin_state(&mut self, sequence: usize, source: &str);
    fn request(
        &mut self,
        url: &str,
        method: &str,
        resource: &str,
        context: &str,
    ) -> Option<Fulfillment>;
    fn event(&mut self, source: &str, url: &str);
    fn snapshot(&mut self, sequence: usize, url: &str, snapshot: &Snapshot);
    fn interaction_allowed(&mut self, href: &str, label: &str) -> bool;
    /// Deliver a bounded postMessage row for the current state.
    fn message(&mut self, _row: PostMessage) {}
    /// Deliver a bounded storage key-name row. Values are never included.
    fn storage(&mut self, _row: Storage) {}
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stop {
    Complete,
    Cancelled,
    Deadline,
    Protocol,
    Unsupported(&'static str),
    Unavailable,
    Memory,
    Cpu,
    Profile,
    ProcessLimit,
    EventLimit,
    Initialization,
}
#[derive(Debug)]
pub(crate) struct Outcome {
    pub stop: Stop,
    pub states: usize,
    pub interactions: usize,
    pub peak_memory_mib: usize,
    pub cpu_ms: u64,
}
enum Pending {
    Background,
    Setup(String),
    Call,
}
static RENDERER: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct SessionInfo {
    target: String,
    kind: String,
    ready: bool,
    remaining: usize,
}
struct RequestInfo {
    resource: String,
    context: String,
    session: String,
    frame: Option<String>,
}
pub(crate) struct Driver<'a> {
    browser: Browser,
    handler: &'a mut dyn Handler,
    deadline: Instant,
    limits: Limits,
    pending: BTreeMap<u64, (Pending, &'static str)>,
    completed: BTreeMap<u64, Value>,
    sessions: BTreeMap<String, SessionInfo>,
    messages: usize,
    context: String,
    monitor: monitor::Monitor,
    binding: String,
    root_session: String,
    root_frame: String,
    last_activity: Instant,
    dom_ready: bool,
    network_types: BTreeMap<String, RequestInfo>,
    cookie_keys: Vec<Value>,
    state_sequence: usize,
    message_rows: usize,
    message_rows_state: usize,
    oracle: Option<String>,
    oracle_calls: usize,
    oracle_calls_state: usize,
}
impl<'a> Driver<'a> {
    pub fn run(handler: &'a mut dyn Handler, limits: Limits, mut deadline: Instant) -> Outcome {
        if Instant::now() >= deadline {
            return Outcome {
                stop: Stop::Deadline,
                states: 0,
                interactions: 0,
                peak_memory_mib: 0,
                cpu_ms: 0,
            };
        }
        if !handler.active() {
            return Outcome {
                stop: Stop::Cancelled,
                states: 0,
                interactions: 0,
                peak_memory_mib: 0,
                cpu_ms: 0,
            };
        }
        // Only one renderer runs at a time, so a run can be queued behind
        // another. The queue wait is not spent from this run's own budget; it
        // is bounded by the same duration again and cancellation is still
        // honoured while waiting.
        let queued_at = Instant::now();
        let queue_budget = deadline.saturating_duration_since(queued_at);
        let queue_deadline = queued_at + queue_budget + queue_budget;
        let _slot = loop {
            match RENDERER.try_lock() {
                Ok(guard) => break guard,
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Outcome {
                        stop: Stop::Unavailable,
                        states: 0,
                        interactions: 0,
                        peak_memory_mib: 0,
                        cpu_ms: 0,
                    };
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    if !handler.active() {
                        return Outcome {
                            stop: Stop::Cancelled,
                            states: 0,
                            interactions: 0,
                            peak_memory_mib: 0,
                            cpu_ms: 0,
                        };
                    }
                    if Instant::now() >= queue_deadline {
                        return Outcome {
                            stop: Stop::Deadline,
                            states: 0,
                            interactions: 0,
                            peak_memory_mib: 0,
                            cpu_ms: 0,
                        };
                    }
                    thread::sleep(Duration::from_millis(10));
                }
            }
        };
        // Restart the run budget now that the renderer slot is ours.
        deadline = Instant::now() + queue_budget;
        let browser = match Browser::launch_discovery() {
            Ok(browser) => browser,
            Err(_) => {
                return Outcome {
                    stop: Stop::Unavailable,
                    states: 0,
                    interactions: 0,
                    peak_memory_mib: 0,
                    cpu_ms: 0,
                };
            }
        };
        let monitor = match monitor::Monitor::start(
            browser.child.id(),
            browser.profile.clone(),
            limits.memory_mib,
            limits.cpu_seconds,
            deadline,
        ) {
            Ok(monitor) => monitor,
            Err(stop) => {
                return Outcome {
                    stop,
                    states: 0,
                    interactions: 0,
                    peak_memory_mib: 0,
                    cpu_ms: 0,
                };
            }
        };
        let binding = format!("__cumoDiscovery{}", crate::store::now());
        let oracle = handler.oracle_binding().map(str::to_owned);
        let mut driver = Self {
            browser,
            handler,
            deadline,
            limits,
            pending: BTreeMap::new(),
            completed: BTreeMap::new(),
            sessions: BTreeMap::new(),
            messages: 0,
            context: String::new(),
            monitor,
            binding,
            root_session: String::new(),
            root_frame: String::new(),
            last_activity: Instant::now(),
            dom_ready: false,
            network_types: BTreeMap::new(),
            cookie_keys: Vec::new(),
            state_sequence: 0,
            message_rows: 0,
            message_rows_state: 0,
            oracle,
            oracle_calls: 0,
            oracle_calls_state: 0,
        };
        let mut states = 0;
        let mut interactions = 0;
        let stop = driver
            .explore(&mut states, &mut interactions)
            .err()
            .unwrap_or(Stop::Complete);
        Outcome {
            stop,
            states,
            interactions,
            peak_memory_mib: driver.monitor.peak_mib(),
            cpu_ms: driver.monitor.cpu_ms(),
        }
    }
    fn guard(&mut self) -> Result<(), Stop> {
        if let Some(reason) = self.monitor.reason() {
            return Err(reason);
        }
        if !self.handler.active() {
            return Err(Stop::Cancelled);
        }
        if Instant::now() >= self.deadline {
            return Err(Stop::Deadline);
        }
        if self.messages >= 8192 {
            return Err(Stop::EventLimit);
        }
        Ok(())
    }
    fn send(
        &mut self,
        session: Option<&str>,
        method: &'static str,
        params: Value,
        pending: Pending,
    ) -> Result<u64, Stop> {
        self.guard()?;
        if self.pending.len() + self.completed.len() >= 128 {
            return Err(Stop::EventLimit);
        }
        let id = self.browser.next_id;
        self.browser.next_id += 1;
        let mut message = json!({"id":id,"method":method,"params":params});
        if let Some(session) = session {
            message["sessionId"] = json!(session);
        }
        let mut bytes = serde_json::to_vec(&message).map_err(|_| Stop::Protocol)?;
        if bytes.len() > 4 * 1024 * 1024 {
            return Err(Stop::EventLimit);
        }
        bytes.push(0);
        let mut sent = 0;
        while sent < bytes.len() {
            self.guard()?;
            match self.browser.writer.write(&bytes[sent..]) {
                Ok(0) => return Err(Stop::Protocol),
                Ok(count) => sent += count,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    thread::sleep(Duration::from_millis(2))
                }
                Err(_) => return Err(Stop::Protocol),
            }
        }
        self.pending.insert(id, (pending, method));
        Ok(id)
    }
    fn fire(
        &mut self,
        session: Option<&str>,
        method: &'static str,
        params: Value,
    ) -> Result<(), Stop> {
        self.send(session, method, params, Pending::Background)
            .map(|_| ())
    }
    fn call(
        &mut self,
        session: Option<&str>,
        method: &'static str,
        params: Value,
    ) -> Result<Value, Stop> {
        let id = self.send(session, method, params, Pending::Call)?;
        loop {
            self.guard()?;
            if let Some(value) = self.completed.remove(&id) {
                return Ok(value);
            }
            if let Some((received, value)) = self.pump()? {
                if received == id {
                    return Ok(value);
                }
                // Cookie synchronization can pump an outer call's reply. Preserve it
                // for that caller instead of losing a completed navigation/evaluation.
                if self.completed.len() >= 128 {
                    return Err(Stop::EventLimit);
                }
                self.completed.insert(received, value);
            }
            thread::sleep(Duration::from_millis(2));
        }
    }
    fn read(&mut self) -> Result<Option<Value>, Stop> {
        if !self.browser.buffer.contains(&0) {
            let mut chunk = [0; 16384];
            match self.browser.reader.read(&mut chunk) {
                Ok(0) => return Err(Stop::Protocol),
                Ok(count) => self.browser.buffer.extend_from_slice(&chunk[..count]),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => return Err(Stop::Protocol),
            }
        }
        if self.browser.buffer.len() > 2 * 1024 * 1024 {
            return Err(Stop::EventLimit);
        }
        let Some(end) = self.browser.buffer.iter().position(|byte| *byte == 0) else {
            return Ok(None);
        };
        let message =
            serde_json::from_slice(&self.browser.buffer[..end]).map_err(|_| Stop::Protocol)?;
        self.browser.buffer.drain(..=end);
        self.messages += 1;
        Ok(Some(message))
    }
    fn pump(&mut self) -> Result<Option<(u64, Value)>, Stop> {
        self.guard()?;
        let Some(message) = self.read()? else {
            return Ok(None);
        };
        if let Some(id) = message.get("id").and_then(Value::as_u64) {
            let Some((pending, method)) = self.pending.remove(&id) else {
                return Err(Stop::Protocol);
            };
            if message.get("error").is_some() {
                return Err(Stop::Unsupported(method));
            }
            match pending {
                Pending::Call => {
                    return Ok(Some((
                        id,
                        message.get("result").cloned().unwrap_or(Value::Null),
                    )));
                }
                Pending::Setup(session) => {
                    let info = self.sessions.get_mut(&session).ok_or(Stop::Protocol)?;
                    info.remaining = info.remaining.checked_sub(1).ok_or(Stop::Protocol)?;
                    if info.remaining == 0 {
                        self.fire(Some(&session), "Runtime.runIfWaitingForDebugger", json!({}))?;
                        self.sessions.get_mut(&session).unwrap().ready = true;
                    }
                }
                Pending::Background => {}
            }
        } else {
            self.event(&message)?;
        }
        Ok(None)
    }
    fn event(&mut self, message: &Value) -> Result<(), Stop> {
        let method = message.get("method").and_then(Value::as_str).unwrap_or("");
        let params = &message["params"];
        let session = message
            .get("sessionId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        match method {
            "Target.attachedToTarget" => {
                if self.sessions.len() >= 16 {
                    return Err(Stop::ProcessLimit);
                }
                let attached = params
                    .get("sessionId")
                    .and_then(Value::as_str)
                    .ok_or(Stop::Protocol)?
                    .to_owned();
                let info = &params["targetInfo"];
                let kind = info["type"].as_str().unwrap_or("").to_owned();
                let target = info["targetId"].as_str().ok_or(Stop::Protocol)?.to_owned();
                let page = matches!(kind.as_str(), "page" | "iframe");
                if !page && !matches!(kind.as_str(), "worker" | "shared_worker" | "service_worker")
                {
                    self.fire(
                        Some(&attached),
                        "Runtime.runIfWaitingForDebugger",
                        json!({}),
                    )?;
                    return Ok(());
                }
                // Execution probes have exactly one scoped document. Refuse popup pages,
                // workers and shared/service workers before they can load anything.
                if !self.handler.allow_popups() && kind == "page" && !self.root_session.is_empty() {
                    self.handler
                        .event("popup", info["url"].as_str().unwrap_or(""));
                    self.fire(None, "Target.closeTarget", json!({"targetId":target}))?;
                    return Ok(());
                }
                if !self.handler.allow_workers()
                    && matches!(kind.as_str(), "worker" | "shared_worker" | "service_worker")
                {
                    self.fire(None, "Target.closeTarget", json!({"targetId":target}))?;
                    return Ok(());
                }
                let mut commands = vec![
                    ("Runtime.enable", json!({})),
                    (
                        "Network.enable",
                        json!({"maxTotalBufferSize":8388608,"maxResourceBufferSize":2097152}),
                    ),
                    ("Network.setCacheDisabled", json!({"cacheDisabled":true})),
                ];
                if page {
                    commands.extend([
                        ("Page.enable", json!({})),
                        ("Network.setBypassServiceWorker", json!({"bypass":true})),
                        (
                            "Target.setAutoAttach",
                            json!({"autoAttach":true,"waitForDebuggerOnStart":true,"flatten":true}),
                        ),
                        ("Runtime.addBinding", json!({"name":self.binding})),
                        (
                            "Page.addScriptToEvaluateOnNewDocument",
                            json!({"source":instrumentation(&self.binding)}),
                        ),
                    ]);
                    if let Some(oracle) = self.oracle.clone() {
                        commands.extend([
                            ("Runtime.addBinding", json!({"name":oracle})),
                            (
                                "Page.addScriptToEvaluateOnNewDocument",
                                json!({"source":oracle_bootstrap(&oracle)}),
                            ),
                        ]);
                    }
                } else if matches!(kind.as_str(), "worker" | "shared_worker" | "service_worker") {
                    // Workers have no Page domain; install the same inert
                    // instrumentation while the target is still paused.
                    commands.extend([
                        ("Runtime.addBinding", json!({"name":self.binding})),
                        (
                            "Runtime.evaluate",
                            json!({"expression":instrumentation(&self.binding),"awaitPromise":false}),
                        ),
                    ]);
                }
                self.sessions.insert(
                    attached.clone(),
                    SessionInfo {
                        target,
                        kind: kind.clone(),
                        ready: false,
                        remaining: commands.len(),
                    },
                );
                for (command, value) in commands {
                    self.send(
                        Some(&attached),
                        command,
                        value,
                        Pending::Setup(attached.clone()),
                    )?;
                }
                if kind != "page" {
                    self.handler.event(
                        if kind == "iframe" { "frame" } else { "worker" },
                        info["url"].as_str().unwrap_or(""),
                    );
                }
            }
            "Target.detachedFromTarget" => {
                if let Some(id) = params["sessionId"].as_str() {
                    self.sessions.remove(id);
                }
            }
            "Network.requestWillBeSent" => {
                if self.network_types.len() >= 256 {
                    self.network_types.clear();
                }
                if let (Some(id), Some(kind)) =
                    (params["requestId"].as_str(), params["type"].as_str())
                {
                    let context = if self
                        .sessions
                        .get(&session)
                        .is_some_and(|info| info.kind.contains("worker"))
                    {
                        "worker"
                    } else if session != self.root_session
                        || params["frameId"]
                            .as_str()
                            .is_some_and(|frame| frame != self.root_frame)
                    {
                        "frame"
                    } else {
                        "page"
                    };
                    self.network_types.insert(
                        id.into(),
                        RequestInfo {
                            resource: kind.into(),
                            context: context.into(),
                            session: session.clone(),
                            frame: params["frameId"].as_str().map(str::to_owned),
                        },
                    );
                }
            }
            "Fetch.requestPaused" => {
                let request = &params["request"];
                let url = request["url"].as_str().unwrap_or("");
                let method = request["method"].as_str().unwrap_or("");
                let resource = params["networkId"]
                    .as_str()
                    .and_then(|id| self.network_types.get(id))
                    .map(|value| value.resource.as_str())
                    .unwrap_or_else(|| match params["resourceType"].as_str().unwrap_or("") {
                        "XHR" => "FetchOrXHR",
                        other => other,
                    })
                    .to_owned();
                let id = params["requestId"].as_str().ok_or(Stop::Protocol)?;
                if url.len() > 8192 || method.len() > 32 || resource.len() > 32 {
                    return Err(Stop::EventLimit);
                }
                let cached = params["networkId"]
                    .as_str()
                    .and_then(|id| self.network_types.get(id));
                let target_kind = self
                    .sessions
                    .get(&session)
                    .filter(|info| info.ready)
                    .map(|info| info.kind.as_str());
                let cached_context = cached.map(|value| value.context.as_str());
                let cached_page_live = cached.is_some_and(|value| {
                    self.sessions.get(&value.session).is_some_and(|info| {
                        info.ready && matches!(info.kind.as_str(), "page" | "iframe")
                    })
                });
                let context = request_context(
                    method,
                    target_kind,
                    cached_context,
                    cached_page_live,
                    cached.and_then(|value| value.frame.as_deref()),
                    params["frameId"].as_str(),
                    &self.root_frame,
                );
                let response = self.handler.request_data(RequestData {
                    url,
                    method,
                    resource: &resource,
                    context,
                    body: request_body(request),
                    content_type: request_header(request, "content-type"),
                });
                if response.is_some() && !self.root_session.is_empty() {
                    self.synchronize_cookies(&self.root_session.clone())?;
                }
                self.last_activity = Instant::now();
                if let Some(response) = response {
                    let headers = response
                        .headers
                        .into_iter()
                        .map(|(name, value)| json!({"name":name,"value":value}))
                        .collect::<Vec<_>>();
                    self.fire(if session.is_empty(){None}else{Some(&session)},"Fetch.fulfillRequest",json!({"requestId":id,"responseCode":response.status,"responseHeaders":headers,"body":crate::digest::base64_encode(&response.body)}))?;
                } else {
                    self.fire(
                        if session.is_empty() {
                            None
                        } else {
                            Some(&session)
                        },
                        "Fetch.failRequest",
                        json!({"requestId":id,"errorReason":"BlockedByClient"}),
                    )?;
                }
            }
            "Page.javascriptDialogOpening" => self.fire(
                Some(&session),
                "Page.handleJavaScriptDialog",
                json!({"accept":false}),
            )?,
            "Page.domContentEventFired" | "Page.loadEventFired" if session == self.root_session => {
                self.dom_ready = true;
                self.last_activity = Instant::now();
            }
            "Page.navigatedWithinDocument" => {
                self.last_activity = Instant::now();
                self.handler
                    .event("history", params["url"].as_str().unwrap_or(""));
            }
            "Network.webSocketCreated" => self
                .handler
                .event("websocket", params["url"].as_str().unwrap_or("")),
            "Runtime.bindingCalled" => {
                let name = params["name"].as_str().unwrap_or("");
                if self.oracle.as_deref() == Some(name) {
                    self.oracle_event(params["payload"].as_str().unwrap_or(""));
                } else if name == self.binding {
                    let payload = params["payload"].as_str().unwrap_or("");
                    if payload.len() > 4096 {
                        return Err(Stop::EventLimit);
                    }
                    if let Ok(value) = serde_json::from_str::<Value>(payload) {
                        if let (Some(kind), Some(url)) =
                            (value["kind"].as_str(), value["url"].as_str())
                            && ["service_worker", "websocket_advertised"].contains(&kind)
                            && url.len() <= 2048
                        {
                            self.handler.event(kind, url);
                        } else if value["kind"].as_str() == Some("postmessage") {
                            self.record_message(&session, &value);
                        }
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
    fn settle(&mut self) -> Result<(), Stop> {
        let start = Instant::now();
        self.last_activity = start;
        loop {
            self.pump()?;
            if Instant::now().saturating_duration_since(self.last_activity)
                >= Duration::from_millis(self.limits.settle_ms)
                && (self.dom_ready
                    || start.elapsed() >= Duration::from_millis(self.limits.settle_ms * 2))
            {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        Ok(())
    }
    fn start_state(&mut self, sequence: usize, source: &str) {
        self.state_sequence = sequence;
        self.message_rows_state = 0;
        self.oracle_calls_state = 0;
        self.handler.begin_state(sequence, source);
    }
    /// Deliver one inert oracle observation. Malformed, oversized or excess calls are
    /// ignored; the run-wide and per-state caps bound a misbehaving page.
    fn oracle_event(&mut self, payload: &str) {
        if self.oracle_calls >= 32 || self.oracle_calls_state >= 8 || payload.len() > 256 {
            return;
        }
        let Ok(value) = serde_json::from_str::<Value>(payload) else {
            return;
        };
        if value.get("csp").and_then(Value::as_bool) == Some(true) {
            self.oracle_calls += 1;
            self.oracle_calls_state += 1;
            self.handler.oracle("", true);
            return;
        }
        let Some(marker) = value.get("marker").and_then(Value::as_str) else {
            return;
        };
        if marker.is_empty()
            || marker.len() > 64
            || !marker.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return;
        }
        self.oracle_calls += 1;
        self.oracle_calls_state += 1;
        self.handler.oracle(marker, false);
    }
    fn record_message(&mut self, session: &str, value: &Value) {
        if self.message_rows >= 32 || self.message_rows_state >= 8 {
            return;
        }
        let context = self
            .sessions
            .get(session)
            .map(|info| match info.kind.as_str() {
                "iframe" => "frame",
                kind if kind.contains("worker") => "worker",
                _ => "page",
            })
            .unwrap_or("page");
        self.message_rows += 1;
        self.message_rows_state += 1;
        let row = match parse_message_notice(value) {
            Some(notice) => PostMessage::observe(
                self.state_sequence,
                context,
                &notice.origin_shape,
                &notice.data_shape,
                notice.origin_checked,
            ),
            None => PostMessage::not_observed(self.state_sequence, context, "unsupported"),
        };
        self.handler.message(row);
    }
    fn collect_storage(&mut self, state: usize, session: &str) -> Result<(), Stop> {
        let notice = match self.call(
            Some(session),
            "Runtime.evaluate",
            json!({"expression":STORAGE_KEYS_SCRIPT,"returnByValue":true,"timeout":1000}),
        ) {
            Ok(value) if value.get("exceptionDetails").is_none() => value
                .pointer("/result/value")
                .cloned()
                .and_then(|result| parse_storage_notice(&result))
                .unwrap_or_default(),
            Ok(_)
            | Err(Stop::Protocol)
            | Err(Stop::Unsupported(_))
            | Err(Stop::Initialization)
            | Err(Stop::Unavailable) => {
                self.push_storage_outcomes(state, None);
                return Ok(());
            }
            Err(stop) => return Err(stop),
        };
        self.push_storage_outcomes(state, Some(notice));
        Ok(())
    }
    fn push_storage_outcomes(&mut self, state: usize, notice: Option<StorageNotice>) {
        let areas = [
            (
                "local_storage",
                notice.as_ref().map(|n| n.local_supported).unwrap_or(false),
                notice.as_ref().map(|n| n.local.clone()).unwrap_or_default(),
                notice.as_ref().map(|n| n.local_omitted).unwrap_or_default(),
            ),
            (
                "session_storage",
                notice
                    .as_ref()
                    .map(|n| n.session_supported)
                    .unwrap_or(false),
                notice
                    .as_ref()
                    .map(|n| n.session.clone())
                    .unwrap_or_default(),
                notice
                    .as_ref()
                    .map(|n| n.session_omitted)
                    .unwrap_or_default(),
            ),
        ];
        for (area, supported, keys, omitted) in areas {
            let row = if notice.is_some() && supported {
                if keys.is_empty() {
                    continue;
                }
                Storage::observe(state, area, keys, omitted)
            } else if notice.is_some() {
                Storage::not_observed(state, area, "unsupported")
            } else {
                Storage::not_observed(state, area, "unassessed")
            };
            self.handler.storage(row);
        }
    }
    fn synchronize_cookies(&mut self, session: &str) -> Result<(), Stop> {
        let cookies = self.handler.browser_cookies()?;
        if cookies.len() > 16 {
            return Err(Stop::Initialization);
        }
        let keys: Vec<Value> = cookies
            .iter()
            .map(|cookie| json!({"name":cookie["name"],"url":cookie["url"],"path":cookie["path"]}))
            .collect();
        for old in std::mem::take(&mut self.cookie_keys) {
            if !keys.contains(&old) {
                self.call(Some(session), "Network.deleteCookies", old)?;
            }
        }
        if !cookies.is_empty() {
            self.call(
                Some(session),
                "Network.setCookies",
                json!({"cookies":cookies}),
            )?;
        }
        self.cookie_keys = keys;
        Ok(())
    }
    fn explore(&mut self, states: &mut usize, interactions: &mut usize) -> Result<(), Stop> {
        let Some(mut navigation) = self.handler.next_navigation() else {
            return Ok(());
        };
        *states = 1;
        self.start_state(1, "navigation");
        self.context = self.call(
            None,
            "Target.createBrowserContext",
            json!({"disposeOnDetach":true}),
        )?["browserContextId"]
            .as_str()
            .ok_or(Stop::Protocol)?
            .to_owned();
        self.call(
            None,
            "Browser.setDownloadBehavior",
            json!({"behavior":"deny","browserContextId":self.context}),
        )?;
        self.call(
            None,
            "Browser.grantPermissions",
            json!({"permissions":[],"browserContextId":self.context}),
        )?;
        // Browser-wide interception covers worker loaders which have no per-target Fetch domain.
        self.call(
            None,
            "Fetch.enable",
            json!({"patterns":[{"urlPattern":"*","requestStage":"Request"}]}),
        )?;
        self.call(
            None,
            "Target.setAutoAttach",
            json!({"autoAttach":true,"waitForDebuggerOnStart":true,"flatten":true}),
        )?;
        let target = self.call(
            None,
            "Target.createTarget",
            json!({"url":"about:blank","browserContextId":self.context}),
        )?["targetId"]
            .as_str()
            .ok_or(Stop::Protocol)?
            .to_owned();
        let session = loop {
            self.guard()?;
            if let Some((id, _)) = self
                .sessions
                .iter()
                .find(|(_, info)| info.target == target && info.ready)
            {
                break id.clone();
            }
            self.pump()?;
            thread::sleep(Duration::from_millis(2));
        };
        self.root_session = session.clone();
        self.synchronize_cookies(&session)?;
        self.root_frame = self
            .call(Some(&session), "Page.getFrameTree", json!({}))?
            .pointer("/frameTree/frame/id")
            .and_then(Value::as_str)
            .ok_or(Stop::Protocol)?
            .to_owned();
        let marker = crate::operations::id("__cumoStorage");
        let initialization = self.handler.initialization(&marker)?;
        if let Some(script) = &initialization {
            self.call(
                Some(&session),
                "Page.addScriptToEvaluateOnNewDocument",
                json!({"source":script}),
            )?;
        }
        let mut clicked = BTreeSet::new();
        let mut navigate = true;
        loop {
            if navigate {
                self.dom_ready = false;
                self.call(Some(&session), "Page.navigate", json!({"url":navigation}))?;
            }
            self.settle()?;
            if initialization.is_some() {
                let expression = format!(
                    "globalThis[{}]===true",
                    serde_json::to_string(&marker).map_err(|_| Stop::Protocol)?
                );
                let result = self.call(
                    Some(&session),
                    "Runtime.evaluate",
                    json!({"expression":expression,"returnByValue":true,"timeout":1000}),
                )?;
                if result.pointer("/result/value").and_then(Value::as_bool) != Some(true) {
                    return Err(Stop::Initialization);
                }
            }
            let full_site = self.handler.full_site();
            let expression = include_str!("discovery.js").replace(
                "})(false)",
                if full_site { "})(true)" } else { "})(false)" },
            );
            let value=self.call(Some(&session),"Runtime.evaluate",json!({"expression":expression,"returnByValue":true,"awaitPromise":false,"timeout":1000}))?;
            if value.get("exceptionDetails").is_some() {
                return Err(Stop::Protocol);
            }
            let snapshot: Snapshot = serde_json::from_value(
                value
                    .pointer("/result/value")
                    .cloned()
                    .ok_or(Stop::Protocol)?,
            )
            .map_err(|_| Stop::Protocol)?;
            if snapshot.html.len() > if full_site { 4194304 } else { 262144 }
                || (!full_site && snapshot.links.len() > 64)
                || (!full_site && snapshot.forms.len() > 16)
                || (!full_site && snapshot.actions.len() > 32)
                || (!full_site && snapshot.forms.iter().any(|form| form.inputs.len() > 64))
                || snapshot.actions.iter().any(|action| {
                    (!full_site && action.index > 2048)
                        || action.signature.len() > 4096
                        || action.label.len() > 320
                        || action.href.len() > 4096
                        || !["A", "BUTTON"].contains(&action.tag.as_str()) && action.tag.len() > 32
                })
            {
                return Err(Stop::EventLimit);
            }
            let tree = self.call(Some(&session), "Page.getFrameTree", json!({}))?;
            let frame = tree.pointer("/frameTree/frame").ok_or(Stop::Protocol)?;
            let mut url = frame["url"].as_str().ok_or(Stop::Protocol)?.to_owned();
            // CDP separates the fragment from Frame.url; hash routers are client states.
            if !url.contains('#')
                && let Some(fragment) = frame["urlFragment"].as_str()
            {
                url.push_str(fragment);
            }
            self.handler.snapshot(*states, &url, &snapshot);
            self.collect_storage(*states, &session)?;
            if self.handler.wants_preview() {
                let preview = self.capture_preview(&session)?;
                self.handler.preview(preview)?;
            }
            if self.handler.scripted() {
                loop {
                    self.guard()?;
                    let Some(command) = self.handler.scripted_command() else {
                        return Ok(());
                    };
                    if let ScriptedCommand::Check(expression) = command {
                        let success = self.evaluate_boolean(&session, &expression)?;
                        self.handler.scripted_result(success);
                        continue;
                    }
                    let interaction = matches!(command, ScriptedCommand::Interact(_));
                    if *states >= self.limits.states
                        || (interaction && *interactions >= self.limits.interactions)
                    {
                        self.handler.scripted_limit();
                        return Ok(());
                    }
                    *states += 1;
                    *interactions += usize::from(interaction);
                    self.start_state(
                        *states,
                        if interaction {
                            "interaction"
                        } else {
                            "navigation"
                        },
                    );
                    self.guard()?;
                    self.synchronize_cookies(&session)?;
                    let success = match command {
                        ScriptedCommand::Navigate(url) => {
                            self.dom_ready = false;
                            self.call(Some(&session), "Page.navigate", json!({"url":url}))?
                                .get("errorText")
                                .is_none()
                        }
                        ScriptedCommand::Interact(expression) => {
                            self.evaluate_boolean(&session, &expression)?
                        }
                        ScriptedCommand::Check(_) => unreachable!(),
                    };
                    self.handler.scripted_result(success);
                    navigate = false;
                    break;
                }
                continue;
            }
            if *states >= self.limits.states {
                break;
            }
            let action = if *interactions < self.limits.interactions {
                snapshot.actions.iter().find(|action| {
                    !clicked.contains(&format!("{url}|{}", action.signature))
                        && self
                            .handler
                            .interaction_allowed(&action.href, &action.label)
                })
            } else {
                None
            };
            if let Some(action) = action {
                clicked.insert(format!("{url}|{}", action.signature));
                *states += 1;
                *interactions += 1;
                self.start_state(*states, "interaction");
                self.synchronize_cookies(&session)?;
                let args = json!({"index":action.index,"signature":action.signature,"fullSite":self.handler.full_site()});
                let expression = format!("({})({args})", CLICK);
                self.call(
                    Some(&session),
                    "Runtime.evaluate",
                    json!({"expression":expression,"returnByValue":true,"timeout":1000}),
                )?;
                navigate = false;
            } else if let Some(next) = self.handler.next_navigation() {
                navigation = next;
                *states += 1;
                self.start_state(*states, "navigation");
                self.synchronize_cookies(&session)?;
                navigate = true;
            } else {
                break;
            }
        }
        Ok(())
    }
    fn evaluate_boolean(&mut self, session: &str, expression: &str) -> Result<bool, Stop> {
        let value = self.call(
            Some(session),
            "Runtime.evaluate",
            json!({"expression":expression,"returnByValue":true,"timeout":1000}),
        )?;
        Ok(value.get("exceptionDetails").is_none()
            && value.pointer("/result/value").and_then(Value::as_bool) == Some(true))
    }
    fn capture_preview(&mut self, session: &str) -> Result<Preview, Stop> {
        let value = self.call(
            Some(session),
            "Runtime.evaluate",
            json!({"expression":include_str!("recorder.js"),"returnByValue":true,"awaitPromise":false,"timeout":1000}),
        )?;
        if value.get("exceptionDetails").is_some() {
            return Err(Stop::Protocol);
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Controls {
            controls: Vec<Control>,
            complete: bool,
        }
        let controls: Controls = serde_json::from_value(
            value
                .pointer("/result/value")
                .cloned()
                .ok_or(Stop::Protocol)?,
        )
        .map_err(|_| Stop::Protocol)?;
        validate_controls(&controls.controls, controls.complete)?;
        let metrics = self.call(Some(session), "Page.getLayoutMetrics", json!({}))?;
        let viewport = metrics.get("cssVisualViewport").ok_or(Stop::Protocol)?;
        let dimension = |name: &str, maximum: f64| {
            viewport[name]
                .as_f64()
                .filter(|value| value.is_finite() && *value > 0.0)
                .map(|value| value.min(maximum))
                .ok_or(Stop::Protocol)
        };
        let width = dimension("clientWidth", 1280.0)?;
        let height = dimension("clientHeight", 900.0)?;
        let offset = |name: &str| {
            viewport[name]
                .as_f64()
                .filter(|value| value.is_finite() && *value >= 0.0)
                .ok_or(Stop::Protocol)
        };
        let x = offset("pageX")?;
        let y = offset("pageY")?;
        // A clipped viewport keeps capture bounded even for extremely long pages.
        // call() continues processing only the existing guarded fulfillment policy.
        let capture = self.call(
            Some(session),
            "Page.captureScreenshot",
            json!({"format":"png","fromSurface":true,"captureBeyondViewport":false,
                "clip":{"x":x,"y":y,"width":width,"height":height,"scale":1}}),
        )?;
        let png = capture["data"].as_str().ok_or(Stop::Protocol)?;
        validate_preview_png(png)?;
        Ok(Preview {
            png: png.to_owned(),
            controls: controls.controls,
        })
    }
}
fn validate_controls(controls: &[Control], complete: bool) -> Result<(), Stop> {
    if !complete
        || controls.len() > 64
        || controls.iter().any(|control| {
            control.element.validate().is_err()
                || !["INPUT", "TEXTAREA", "BUTTON", "A", "FORM"].contains(&control.tag.as_str())
                || control.kind.len() > 32
                || control.kind.chars().any(char::is_control)
                || control.label.chars().count() > 80
                || control.label.chars().any(char::is_control)
        })
    {
        return Err(Stop::EventLimit);
    }
    Ok(())
}
fn validate_preview_png(png: &str) -> Result<(), Stop> {
    if png.len() > 2 * 1024 * 1024 {
        return Err(Stop::EventLimit);
    }
    // Validate the alphabet and canonical padding before decoding untrusted CDP data.
    let content = png.trim_end_matches('=');
    if png.is_empty()
        || !png.len().is_multiple_of(4)
        || png.len() - content.len() > 2
        || !content
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
    {
        return Err(Stop::Protocol);
    }
    let decoded = crate::digest::base64_decode(png).ok_or(Stop::Protocol)?;
    if !decoded.starts_with(PNG_SIGNATURE) || crate::digest::base64_encode(&decoded) != png {
        return Err(Stop::Protocol);
    }
    Ok(())
}
fn request_context(
    method: &str,
    target_kind: Option<&str>,
    cached: Option<&str>,
    cached_page_live: bool,
    cached_frame: Option<&str>,
    frame: Option<&str>,
    root_frame: &str,
) -> &'static str {
    if target_kind.is_some_and(|kind| kind.contains("worker")) || cached == Some("worker") {
        return "worker";
    }
    // Browser-wide pauses can omit networkId, and the bounded correlation cache can
    // be evicted. Missing provenance must never turn a worker POST into a page POST.
    if method == "POST"
        && (frame.is_none_or(str::is_empty)
            || !(matches!(target_kind, Some("page" | "iframe"))
                || (cached_page_live && cached_frame == frame)))
    {
        return "unknown";
    }
    match cached {
        Some("page") => "page",
        Some("frame") => "frame",
        _ if target_kind == Some("iframe") || frame.is_some_and(|frame| frame != root_frame) => {
            "frame"
        }
        _ => "page",
    }
}
/// CDP material is borrowed only for the policy callback. Never request omitted upload
/// bytes separately: files and partial bodies cannot authorize a native POST.
fn request_body(request: &Value) -> Option<&str> {
    let body = request["postData"]
        .as_str()
        .filter(|body| body.len() <= 8192)?;
    if request["hasPostData"].as_bool() == Some(false) {
        return None;
    }
    if let Some(headers) = request["headers"].as_object()
        && headers
            .keys()
            .any(|name| name.eq_ignore_ascii_case("content-length"))
    {
        let length = request_header(request, "content-length")?;
        if length.is_empty()
            || !length.bytes().all(|byte| byte.is_ascii_digit())
            || length.parse::<usize>().ok()? != body.len()
        {
            return None;
        }
    }
    Some(body)
}
fn request_header<'a>(request: &'a Value, name: &str) -> Option<&'a str> {
    let mut headers = request["headers"]
        .as_object()?
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(name));
    let value = headers.next()?.1.as_str()?;
    if headers.next().is_some() || value.len() > 256 || value.chars().any(char::is_control) {
        return None;
    }
    Some(value)
}
const CLICK: &str = r#"function(args){const roots=[document],items=[];for(let i=0;i<roots.length&&(args.fullSite||i<16);i++){for(const element of roots[i].querySelectorAll('*')){if(!args.fullSite&&items.length>=2048)break;if(element.shadowRoot&&(args.fullSite||roots.length<16))roots.push(element.shadowRoot);if(element.tagName==='IFRAME'){try{if(element.contentDocument&&(args.fullSite||roots.length<16))roots.push(element.contentDocument);}catch(_){}}items.push(element);}}const actions=items.filter(element=>(element.tagName==='A'&&element.hasAttribute('href'))||(element.tagName==='BUTTON'&&!element.form)||(element.getAttribute('role')==='link'&&!element.form));const element=actions[args.index];if(!element)return false;const descriptor={tag:element.tagName,href:element.tagName==='A'?element.href:'',label:String(element.textContent||'').trim().slice(0,80)};if(JSON.stringify(descriptor)!==args.signature)return false;element.click();return true;}"#;
/// Inert page/worker instrumentation. Never evaluates application code; only
/// wraps constructors/listeners the document itself installs. postMessage
/// payloads carry shapes and origin-check access, never message values.
const INSTRUMENTATION: &str = r#"
(()=>{
  const binding = globalThis[@@BINDING@@];
  if (typeof binding !== 'function') return;
  const emitUrl = (kind, url) => {
    try { binding(JSON.stringify({kind, url: String(url).slice(0, 2048)})); } catch (_) {}
  };
  try {
    const prototype = ServiceWorkerContainer.prototype;
    const original = prototype.register;
    prototype.register = function (url, ...rest) {
      emitUrl('service_worker', new URL(url, location.href).href);
      return Reflect.apply(original, this, [url, ...rest]);
    };
  } catch (_) {}
  try {
    const Original = WebSocket;
    globalThis.WebSocket = new Proxy(Original, {
      construct(Target, args, derived) {
        emitUrl('websocket_advertised', args[0]);
        return Reflect.construct(Target, args, derived);
      }
    });
  } catch (_) {}
  const seen = new WeakMap();
  const shapeOf = (data) => {
    if (data === null) return 'null';
    const t = typeof data;
    if (t !== 'object') return t;
    if (Array.isArray(data)) return 'array[' + String(Math.min(data.length | 0, 32)) + ']';
    const keys = [];
    try {
      for (const key of Object.keys(data)) {
        if (keys.length >= 8) break;
        const name = String(key).slice(0, 64);
        if (/^[A-Za-z0-9_\-.]{1,64}$/.test(name)) keys.push(name);
      }
    } catch (_) {}
    return 'object{' + keys.join(',') + '}';
  };
  const wrap = (listener) => {
    if (typeof listener !== 'function') return listener;
    if (listener.__cumo) return listener;
    const wrapped = function (event) {
      let isMessage = false;
      try {
        isMessage = typeof MessageEvent === 'function' && event instanceof MessageEvent;
      } catch (_) {}
      if (!isMessage) {
        return Reflect.apply(listener, this, arguments);
      }
      let record = seen.get(event);
      if (!record) {
        record = {checked: false, emitted: false, origin: '', document: '', data: 'unobserved'};
        try { record.origin = String(event.origin); } catch (_) {}
        try { record.document = String(location.origin); } catch (_) {}
        try { record.data = shapeOf(event.data); } catch (_) {}
        seen.set(event, record);
      }
      const proxy = new Proxy(event, {
        get(target, prop, receiver) {
          if (prop === 'origin') record.checked = true;
          return Reflect.get(target, prop, receiver);
        }
      });
      try {
        return Reflect.apply(listener, this, [proxy]);
      } finally {
        const rec = record;
        Promise.resolve().then(() => {
          if (rec.emitted) return;
          rec.emitted = true;
          try {
            binding(JSON.stringify({
              kind: 'postmessage',
              origin: rec.origin.slice(0, 256),
              document: rec.document.slice(0, 256),
              data: rec.data.slice(0, 256),
              checked: !!rec.checked
            }));
          } catch (_) {}
        });
      }
    };
    wrapped.__cumo = true;
    return wrapped;
  };
  try {
    const proto = EventTarget.prototype;
    const original = proto.addEventListener;
    proto.addEventListener = function (type, listener, options) {
      if (type === 'message') {
        return Reflect.apply(original, this, [type, wrap(listener), options]);
      }
      return Reflect.apply(original, this, [type, listener, options]);
    };
  } catch (_) {}
  for (const proto of [
    typeof Window === 'function' ? Window.prototype : null,
    typeof WorkerGlobalScope === 'function' ? WorkerGlobalScope.prototype : null
  ]) {
    if (!proto) continue;
    try {
      const desc = Object.getOwnPropertyDescriptor(proto, 'onmessage');
      if (!desc || !desc.set) continue;
      Object.defineProperty(proto, 'onmessage', {
        configurable: true,
        enumerable: desc.enumerable,
        get() { return desc.get ? desc.get.call(this) : undefined; },
        set(value) { return desc.set.call(this, wrap(value)); }
      });
    } catch (_) {}
  }
})()
"#;
/// Enumerate storage key names only. Never reads values.
const STORAGE_KEYS_SCRIPT: &str = r#"
(()=>{
  const enumerate = (storage) => {
    try {
      const total = storage.length;
      const keys = [];
      for (let i = 0; i < total && keys.length < 16; i++) {
        const key = storage.key(i);
        if (key != null) keys.push(String(key).slice(0, 64));
      }
      return {ok: true, keys, omitted: Math.max(0, total - keys.length)};
    } catch (_) {
      return {ok: false, keys: [], omitted: 0};
    }
  };
  let local, session;
  try { local = enumerate(localStorage); } catch (_) { local = {ok: false, keys: [], omitted: 0}; }
  try { session = enumerate(sessionStorage); } catch (_) { session = {ok: false, keys: [], omitted: 0}; }
  return {local, session};
})()
"#;
fn instrumentation(binding: &str) -> String {
    let name = serde_json::to_string(binding).unwrap();
    INSTRUMENTATION.replace("@@BINDING@@", &name)
}
/// Inert execution oracle installed before any page script runs. It exposes `cumoXss`,
/// accepts only a bounded lowercase hex marker and reports CSP violations. It never reads
/// DOM text, cookies or storage values and performs no network I/O.
pub(crate) fn oracle_bootstrap(binding: &str) -> String {
    let name = serde_json::to_string(binding).unwrap_or_else(|_| "\"cumoXss\"".into());
    ORACLE_BOOTSTRAP.replace("@@BINDING@@", &name)
}
const ORACLE_BOOTSTRAP: &str = r#"(() => {
  'use strict';
  const binding = globalThis[@@BINDING@@];
  if (typeof binding !== 'function') return;
  let calls = 0;
  const emit = value => {
    if (calls >= 32) return;
    calls += 1;
    try { binding(JSON.stringify(value)); } catch (_) {}
  };
  const oracle = marker => {
    if (typeof marker === 'string' && /^[0-9a-f]{1,64}$/.test(marker)) emit({marker});
  };
  try {
    Object.defineProperty(globalThis, 'cumoXss', {
      value: oracle, writable: false, configurable: false, enumerable: false,
    });
  } catch (_) {}
  try {
    document.addEventListener('securitypolicyviolation', () => emit({csp: true}), true);
  } catch (_) {}
})();"#;
/// Classify an observed `event.origin` against the receiving document origin.
/// Only the shape is retained: `same-origin`, `opaque`, or `cross-origin-<host>`.
fn origin_shape(origin: &str, document: &str) -> String {
    let origin = origin.trim();
    if origin.is_empty() || origin == "null" {
        return "opaque".into();
    }
    let document = document.trim();
    if !document.is_empty() && origin == document {
        return "same-origin".into();
    }
    if !document.is_empty() {
        let (oscheme, ohost) = origin_authority(origin);
        let (dscheme, dhost) = origin_authority(document);
        if !oscheme.is_empty() && oscheme == dscheme && ohost == dhost {
            return "same-origin".into();
        }
    }
    let host = origin_host(origin);
    if host.is_empty() {
        "cross-origin-unknown".into()
    } else {
        format!("cross-origin-{host}")
    }
}
fn origin_authority(origin: &str) -> (String, String) {
    let Some((scheme, rest)) = origin.split_once("://") else {
        return (String::new(), String::new());
    };
    let scheme = scheme.to_ascii_lowercase();
    let mut authority = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    // `https://host:443` and `http://host:80` are the same origin as the
    // default-port spellings the browser reports.
    let default_port = match scheme.as_str() {
        "https" => Some("443"),
        "http" => Some("80"),
        _ => None,
    };
    if let Some(port) = default_port
        && authority.ends_with(&format!(":{port}"))
    {
        authority.truncate(authority.len() - port.len() - 1);
    }
    (scheme, authority)
}
fn origin_host(origin: &str) -> String {
    let Some((_, rest)) = origin.split_once("://") else {
        return String::new();
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(host) = authority.strip_prefix('[') {
        host.split(']').next().unwrap_or("").to_owned()
    } else {
        authority.split(':').next().unwrap_or("").to_owned()
    };
    let host = host
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '.' || *c == '-')
        .take(63)
        .collect::<String>()
        .trim_matches(|c: char| c == '.' || c == '-')
        .to_owned();
    if host.is_empty() {
        "unknown".into()
    } else {
        host
    }
}
fn parse_message_notice(value: &Value) -> Option<MessageNotice> {
    let origin = value["origin"].as_str()?;
    let document = value["document"].as_str().unwrap_or("");
    let data = value["data"].as_str().unwrap_or("unobserved");
    let checked = value["checked"].as_bool().unwrap_or(false);
    if origin.len() > 256 || document.len() > 256 || data.len() > 256 {
        return None;
    }
    if !data.is_empty()
        && !matches!(
            data,
            "null"
                | "undefined"
                | "boolean"
                | "number"
                | "bigint"
                | "string"
                | "function"
                | "symbol"
                | "unobserved"
        )
        && !data.starts_with("array[")
        && !data.starts_with("object{")
    {
        return None;
    }
    Some(MessageNotice {
        origin_shape: origin_shape(origin, document),
        data_shape: data.to_owned(),
        origin_checked: checked,
    })
}
fn parse_storage_notice(value: &Value) -> Option<StorageNotice> {
    let area = |name: &str| -> Option<(bool, Vec<String>, usize)> {
        let object = value.get(name)?;
        let supported = object["ok"].as_bool().unwrap_or(false);
        let mut keys = Vec::new();
        for key in object["keys"].as_array()?.iter().take(16) {
            let name = key.as_str()?;
            if name.len() > 64 || name.chars().any(char::is_control) {
                return None;
            }
            keys.push(name.to_owned());
        }
        let omitted = object["omitted"].as_u64().unwrap_or(0).min(4096) as usize;
        Some((supported, keys, omitted))
    };
    let (local_supported, local, local_omitted) = area("local")?;
    let (session_supported, session, session_omitted) = area("session")?;
    Some(StorageNotice {
        local_supported,
        local,
        local_omitted,
        session_supported,
        session,
        session_omitted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recorder_preview_rejects_noncanonical_pngs_and_unbounded_controls() {
        let png = crate::digest::base64_encode(PNG_SIGNATURE);
        assert_eq!(validate_preview_png(&png), Ok(()));
        for invalid in ["", "AAAA", "iVBORw0KGgo=\n", "iVBORw0KGgo_", "iVBORw0KGgp="] {
            assert_eq!(validate_preview_png(invalid), Err(Stop::Protocol));
        }
        assert_eq!(
            validate_preview_png(&"A".repeat(2 * 1024 * 1024 + 4)),
            Err(Stop::EventLimit)
        );
        let mut control = Control {
            element: interaction::Locator {
                frames: vec![],
                shadow: vec![],
                selector: "#field".into(),
            },
            tag: "INPUT".into(),
            kind: "text".into(),
            label: "Field".into(),
        };
        assert_eq!(validate_controls(&[control.clone()], true), Ok(()));
        assert_eq!(validate_controls(&[], false), Err(Stop::EventLimit));
        assert_eq!(
            validate_controls(&vec![control.clone(); 65], true),
            Err(Stop::EventLimit)
        );
        control.label = "x".repeat(81);
        assert_eq!(
            validate_controls(&[control.clone()], true),
            Err(Stop::EventLimit)
        );
        control.label = "Field".into();
        control.element.frames = vec!["iframe".into(); 3];
        assert_eq!(
            validate_controls(&[control.clone()], true),
            Err(Stop::EventLimit)
        );
        control.element.frames.clear();
        control.element.shadow = vec!["div".into(); 5];
        assert_eq!(validate_controls(&[control], true), Err(Stop::EventLimit));
        assert!(serde_json::from_value::<Control>(json!({
            "element":{"selector":"#field"},"tag":"INPUT","kind":"text","label":"Field","value":"placeholder"
        })).is_err());
    }

    struct PreviewFixture {
        navigation: bool,
        enabled: bool,
        snapshots: usize,
        previews: usize,
        commands: std::collections::VecDeque<ScriptedCommand>,
        checks: Vec<bool>,
        labels: Vec<String>,
    }
    impl PreviewFixture {
        fn new(enabled: bool) -> Self {
            Self {
                navigation: true,
                enabled,
                snapshots: 0,
                previews: 0,
                commands: std::collections::VecDeque::new(),
                checks: vec![],
                labels: vec![],
            }
        }
    }
    impl Handler for PreviewFixture {
        fn active(&mut self) -> bool {
            true
        }
        fn next_navigation(&mut self) -> Option<String> {
            self.navigation.then(|| {
                self.navigation = false;
                "http://preview.test/".into()
            })
        }
        fn begin_state(&mut self, _: usize, _: &str) {}
        fn request(&mut self, url: &str, method: &str, _: &str, _: &str) -> Option<Fulfillment> {
            if method != "GET" {
                return None;
            }
            let body: &[u8] = match url {
                "http://preview.test/" => br##"<!doctype html><html><body>
                    <form id='form' aria-label='Form'><input id='field' name='field' aria-label='Field'>
                    <textarea name='notes'></textarea><button id='submit'>Page text is omitted</button></form>
                    <a href='/target' aria-label='Link'>Another omitted label</a>
                    <input type='hidden' name='hidden'><button style='display:none' id='hidden-button'>Hidden</button>
                    <button class='duplicate' type='button'></button><button class='duplicate' type='button'></button>
                    <div id='host'></div><iframe id='frame' src='/frame'></iframe>
                    <script>
                    document.querySelector('#field').value='fixture-private-value';
                    document.querySelector('textarea').value='fixture-private-notes';
                    for(const field of document.querySelectorAll('input,textarea')) {
                      Object.defineProperty(field,'value',{get(){throw new Error('Private field values must not be inspected');}});
                    }
                    const shadow=document.querySelector('#host').attachShadow({mode:'open'});
                    shadow.innerHTML="<button id='shadow-button' aria-label='Shadow' type='button'>Hidden text</button><div id='nested'></div>";
                    shadow.querySelector('#nested').attachShadow({mode:'open'}).innerHTML="<input id='nested-field' aria-label='Nested shadow'>";
                    </script></body></html>"##,
                "http://preview.test/frame" => br##"<!doctype html><html><body style='margin:0'>
                    <input id='frame-field' aria-label='Frame'><div id='frame-host'></div>
                    <script>document.querySelector('#frame-host').attachShadow({mode:'open'}).innerHTML="<button aria-label='Frame shadow' type='button'>Omitted text</button>";</script>
                    </body></html>"##,
                _ => return None,
            };
            Some(Fulfillment {
                status: 200,
                headers: vec![("Content-Type".into(), "text/html".into())],
                body: body.to_vec(),
            })
        }
        fn event(&mut self, _: &str, _: &str) {}
        fn snapshot(&mut self, _: usize, _: &str, _: &Snapshot) {
            self.snapshots += 1;
        }
        fn interaction_allowed(&mut self, _: &str, _: &str) -> bool {
            panic!("Scripted recorder must not discover automatic interactions")
        }
        fn scripted(&self) -> bool {
            true
        }
        fn scripted_command(&mut self) -> Option<ScriptedCommand> {
            self.commands.pop_front()
        }
        fn scripted_result(&mut self, success: bool) {
            self.checks.push(success);
        }
        fn wants_preview(&self) -> bool {
            self.enabled
        }
        fn preview(&mut self, preview: Preview) -> Result<(), Stop> {
            self.previews += 1;
            assert_eq!(self.snapshots, self.previews);
            assert_eq!(validate_preview_png(&preview.png), Ok(()));
            assert!(!preview.controls.is_empty());
            let mut locators = BTreeSet::new();
            for control in &preview.controls {
                assert!(locators.insert((
                    control.element.frames.clone(),
                    control.element.shadow.clone(),
                    control.element.selector.clone(),
                )));
                for metadata in [&control.label, &control.kind, &control.element.selector] {
                    assert!(!metadata.contains("fixture-private"));
                    assert!(!metadata.contains("another-placeholder"));
                }
                assert!(!control.label.contains("omitted"));
                assert!(!control.label.contains("hidden"));
                assert!(control.element.validate().is_ok());
                self.commands
                    .push_back(ScriptedCommand::Check(interaction::check(
                        &control.element,
                        "http://preview.test",
                        "/",
                        None,
                        None,
                    )));
                self.labels.push(control.label.clone());
            }
            let shadow = preview
                .controls
                .iter()
                .find(|control| control.label == "Nested shadow")
                .unwrap();
            assert_eq!(shadow.element.shadow.len(), 2);
            assert!(shadow.element.frames.is_empty());
            let frame = preview
                .controls
                .iter()
                .find(|control| control.label == "Frame shadow")
                .unwrap();
            assert_eq!(frame.element.frames.len(), 1);
            assert_eq!(frame.element.shadow.len(), 1);
            if self.previews == 1 {
                let field = preview
                    .controls
                    .iter()
                    .find(|control| control.label == "Field")
                    .unwrap();
                self.commands
                    .push_back(ScriptedCommand::Interact(interaction::action(
                        &field.element,
                        Some("another-placeholder"),
                        "http://preview.test",
                    )));
            }
            Ok(())
        }
    }
    fn preview_limits() -> Limits {
        Limits {
            states: 3,
            interactions: 1,
            settle_ms: 150,
            memory_mib: 1536,
            cpu_seconds: 10,
        }
    }
    // Deliberately inherits Handler::wants_preview so the compatibility test
    // exercises the default contract rather than an explicit false override.
    struct DefaultPreviewFixture(PreviewFixture);
    impl Handler for DefaultPreviewFixture {
        fn active(&mut self) -> bool {
            self.0.active()
        }
        fn next_navigation(&mut self) -> Option<String> {
            self.0.next_navigation()
        }
        fn begin_state(&mut self, sequence: usize, source: &str) {
            self.0.begin_state(sequence, source);
        }
        fn request(
            &mut self,
            url: &str,
            method: &str,
            resource: &str,
            context: &str,
        ) -> Option<Fulfillment> {
            self.0.request(url, method, resource, context)
        }
        fn event(&mut self, source: &str, url: &str) {
            self.0.event(source, url);
        }
        fn snapshot(&mut self, sequence: usize, url: &str, snapshot: &Snapshot) {
            self.0.snapshot(sequence, url, snapshot);
        }
        fn interaction_allowed(&mut self, href: &str, label: &str) -> bool {
            self.0.interaction_allowed(href, label)
        }
        fn scripted(&self) -> bool {
            true
        }
        fn preview(&mut self, _: Preview) -> Result<(), Stop> {
            panic!("Default handlers must never receive recorder material")
        }
        fn initialization(&mut self, marker: &str) -> Result<Option<String>, Stop> {
            let marker = serde_json::to_string(marker).map_err(|_| Stop::Protocol)?;
            // Discovery does not use TreeWalker. An accidental recorder
            // evaluation would throw and fail the otherwise successful run.
            Ok(Some(format!(
                "(()=>{{Document.prototype.createTreeWalker=()=>{{throw new Error('Recorder metadata must remain opt-in');}};globalThis[{marker}]=true;}})()"
            )))
        }
    }
    #[test]
    #[ignore = "requires isolated Chromium"]
    fn opt_in_recorder_previews_resolve_frame_and_shadow_controls_without_field_values() {
        let mut fixture = PreviewFixture::new(true);
        let outcome = Driver::run(
            &mut fixture,
            preview_limits(),
            Instant::now() + Duration::from_secs(20),
        );
        assert_eq!(outcome.stop, Stop::Complete, "{outcome:?}");
        assert_eq!(fixture.snapshots, 2);
        assert_eq!(fixture.previews, 2);
        assert!(!fixture.checks.is_empty());
        assert!(fixture.checks.iter().all(|success| *success));
        for expected in ["Field", "notes", "submit", "Link", "Shadow", "Frame"] {
            assert!(
                fixture.labels.iter().any(|label| label == expected),
                "Missing {expected}"
            );
        }
    }
    #[test]
    #[ignore = "requires isolated Chromium"]
    fn discovery_does_not_deliver_recorder_material_without_opt_in() {
        let mut fixture = DefaultPreviewFixture(PreviewFixture::new(false));
        assert!(!fixture.wants_preview());
        let outcome = Driver::run(
            &mut fixture,
            preview_limits(),
            Instant::now() + Duration::from_secs(20),
        );
        assert_eq!(outcome.stop, Stop::Complete, "{outcome:?}");
        assert_eq!(fixture.0.snapshots, 1);
        assert_eq!(fixture.0.previews, 0);
        assert!(fixture.0.labels.is_empty());
    }

    #[test]
    fn upload_context_requires_live_page_provenance_after_missing_or_evicted_correlation() {
        assert_eq!(
            request_context(
                "POST",
                Some("worker"),
                None,
                false,
                None,
                Some("root"),
                "root"
            ),
            "worker"
        );
        assert_eq!(
            request_context(
                "POST",
                Some("service_worker"),
                Some("page"),
                true,
                Some("root"),
                Some("root"),
                "root"
            ),
            "worker"
        );
        assert_eq!(
            request_context(
                "POST",
                Some("page"),
                Some("worker"),
                false,
                None,
                Some("root"),
                "root"
            ),
            "worker"
        );
        assert_eq!(
            request_context("POST", None, None, false, None, Some("root"), "root"),
            "unknown"
        );
        assert_eq!(
            request_context(
                "POST",
                None,
                Some("page"),
                false,
                Some("root"),
                Some("root"),
                "root"
            ),
            "unknown"
        );
        assert_eq!(
            request_context("POST", Some("page"), None, false, None, None, "root"),
            "unknown"
        );
        assert_eq!(
            request_context(
                "POST",
                None,
                Some("page"),
                true,
                Some("root"),
                Some("root"),
                "root"
            ),
            "page"
        );
        assert_eq!(
            request_context(
                "POST",
                Some("iframe"),
                None,
                false,
                None,
                Some("child"),
                "root"
            ),
            "frame"
        );
        assert_eq!(
            request_context("GET", None, None, false, None, Some("root"), "root"),
            "page"
        );
        assert_eq!(
            request_context("GET", None, None, false, None, Some("child"), "root"),
            "frame"
        );
    }
    #[test]
    fn colliding_request_ids_cannot_borrow_another_frames_post_provenance() {
        // A browser-wide pause must match the frame on the correlated page event,
        // even if another attached target reused the same Network.requestId.
        assert_eq!(
            request_context(
                "POST",
                None,
                Some("page"),
                true,
                Some("root"),
                Some("other"),
                "root"
            ),
            "unknown"
        );
        assert_eq!(
            request_context(
                "POST",
                None,
                Some("frame"),
                true,
                Some("child-a"),
                Some("child-b"),
                "root"
            ),
            "unknown"
        );
        assert_eq!(
            request_context("POST", None, Some("page"), true, None, Some("root"), "root"),
            "unknown"
        );
        assert_eq!(
            request_context(
                "POST",
                None,
                Some("frame"),
                true,
                Some("child"),
                Some("child"),
                "root"
            ),
            "frame"
        );
        assert_eq!(
            request_context(
                "POST",
                Some("worker"),
                Some("page"),
                true,
                Some("root"),
                Some("root"),
                "root"
            ),
            "worker"
        );
    }
    #[test]
    fn paused_request_upload_material_rejects_missing_oversized_or_truncated_bodies() {
        assert_eq!(request_body(&json!({"postData":"a=1"})), Some("a=1"));
        assert_eq!(request_body(&json!({"hasPostData":true})), None);
        assert_eq!(
            request_body(&json!({"postData":"a=1","hasPostData":false})),
            None
        );
        assert_eq!(request_body(&json!({"postData":"x".repeat(8193)})), None);
        assert_eq!(
            request_body(&json!({"postData":"a=1","headers":{"Content-Length":"4"}})),
            None
        );
        assert_eq!(
            request_body(&json!({"postData":"a=1","headers":{"Content-Length":"3"}})),
            Some("a=1")
        );
        assert_eq!(
            request_body(&json!({"postData":"ü","headers":{"Content-Length":"2"}})),
            Some("ü")
        );
        for headers in [
            json!({"Content-Length":"3","content-length":"3"}),
            json!({"Content-Length":3}),
            json!({"Content-Length":"+3"}),
            json!({"Content-Length":"3\n"}),
            json!({"Content-Length":"3,3"}),
        ] {
            assert!(request_body(&json!({"postData":"a=1","headers":headers})).is_none());
        }
    }
    #[test]
    fn paused_request_content_type_is_unique_bounded_and_never_coerced() {
        assert_eq!(
            request_header(
                &json!({"headers":{"CONTENT-TYPE":"application/json"}}),
                "content-type"
            ),
            Some("application/json")
        );
        for headers in [
            json!({"Content-Type":"application/json","content-type":"application/json"}),
            json!({"Content-Type":"application/json","content-type":42}),
            json!({"Content-Type":["application/json"]}),
            json!({"Content-Type":"application/json\n"}),
            json!({"Content-Type":"x".repeat(257)}),
        ] {
            assert!(request_header(&json!({"headers":headers}), "content-type").is_none());
        }
    }
    #[test]
    fn postmessage_origin_shapes_distinguish_same_origin_opaque_and_cross_origin() {
        assert_eq!(
            origin_shape("https://app.test", "https://app.test"),
            "same-origin"
        );
        assert_eq!(
            origin_shape("https://app.test:443", "https://app.test"),
            "same-origin"
        );
        assert_eq!(origin_shape("", "https://app.test"), "opaque");
        assert_eq!(origin_shape("null", "https://app.test"), "opaque");
        assert_eq!(
            origin_shape("https://evil.test", "https://app.test"),
            "cross-origin-evil.test"
        );
        assert_eq!(
            origin_shape("https://sub.evil.test:8443", "https://app.test"),
            "cross-origin-sub.evil.test"
        );
        assert_eq!(
            origin_shape("not-a-url", "https://app.test"),
            "cross-origin-unknown"
        );
    }
    #[test]
    fn postmessage_notices_keep_shapes_and_origin_check_without_values() {
        let notice = parse_message_notice(
            &json!({"kind":"postmessage","origin":"https://evil.test","document":"https://app.test","data":"object{type,id}","checked":false}),
        )
        .unwrap();
        assert_eq!(notice.origin_shape, "cross-origin-evil.test");
        assert_eq!(notice.data_shape, "object{type,id}");
        assert!(!notice.origin_checked);
        let checked = parse_message_notice(
            &json!({"kind":"postmessage","origin":"https://app.test","document":"https://app.test","data":"string","checked":true}),
        )
        .unwrap();
        assert_eq!(checked.origin_shape, "same-origin");
        assert!(checked.origin_checked);
        assert!(
            parse_message_notice(
                &json!({"kind":"postmessage","origin":"https://app.test","document":"https://app.test","data":"object{type}","checked":false,"value":"TOP_SECRET"}),
            )
            .is_some_and(|notice| notice.data_shape == "object{type}")
        );
        assert!(
            parse_message_notice(
                &json!({"kind":"postmessage","origin":"https://app.test","document":"https://app.test","data":"raw-value","checked":false}),
            )
            .is_none()
        );
    }
    #[test]
    fn storage_notices_are_key_names_only_and_bounded() {
        let notice = parse_storage_notice(&json!({
            "local":{"ok":true,"keys":["theme","token"],"omitted":1},
            "session":{"ok":false,"keys":[],"omitted":0}
        }))
        .unwrap();
        assert!(notice.local_supported);
        assert!(!notice.session_supported);
        assert_eq!(notice.local, ["theme", "token"]);
        assert_eq!(notice.local_omitted, 1);
        assert!(notice.session.is_empty());
        assert!(
            parse_storage_notice(&json!({
                "local":{"ok":true,"keys":["value-is-not-here"],"omitted":0,"value":"TOP_SECRET"},
                "session":{"ok":true,"keys":[],"omitted":0}
            }))
            .is_some_and(|notice| notice.local == ["value-is-not-here"])
        );
        assert!(
            parse_storage_notice(&json!({
                "local":{"ok":true,"keys":["x".repeat(65)],"omitted":0},
                "session":{"ok":true,"keys":[],"omitted":0}
            }))
            .is_none()
        );
    }
    #[test]
    fn instrumentation_installs_message_hooks_without_evaluating_application_code() {
        let script = instrumentation("__cumoBinding");
        assert!(script.contains("__cumoBinding"));
        assert!(script.contains("postmessage"));
        assert!(script.contains("addEventListener"));
        assert!(script.contains("shapeOf"));
        assert!(!script.contains("@@BINDING@@"));
        assert!(STORAGE_KEYS_SCRIPT.contains("localStorage"));
        assert!(STORAGE_KEYS_SCRIPT.contains("sessionStorage"));
        assert!(!STORAGE_KEYS_SCRIPT.contains("getItem"));
    }
    #[test]
    fn legacy_request_handler_keeps_read_only_policy_when_upload_data_is_available() {
        let mut fixture = Fixture {
            url: String::new(),
            canary: String::new(),
            states: 0,
            events: vec![],
        };
        assert!(
            fixture
                .request_data(RequestData {
                    url: "http://fixture.test/",
                    method: "POST",
                    resource: "Document",
                    context: "page",
                    body: Some("a=1"),
                    content_type: Some("application/x-www-form-urlencoded"),
                })
                .is_none()
        );
        assert!(
            fixture
                .request_data(RequestData {
                    url: "http://fixture.test/",
                    method: "GET",
                    resource: "Document",
                    context: "page",
                    body: None,
                    content_type: None,
                })
                .is_some()
        );
    }
    struct Fixture {
        url: String,
        canary: String,
        states: usize,
        events: Vec<String>,
    }
    impl Handler for Fixture {
        fn active(&mut self) -> bool {
            true
        }
        fn next_navigation(&mut self) -> Option<String> {
            if self.url.is_empty() {
                None
            } else {
                Some(std::mem::take(&mut self.url))
            }
        }
        fn begin_state(&mut self, _: usize, _: &str) {}
        fn request(&mut self, url: &str, method: &str, _: &str, _: &str) -> Option<Fulfillment> {
            if url != "http://fixture.test/" || method != "GET" {
                return None;
            }
            let body = format!(
                "<html><body><h1>CDP fixture</h1><button type='button' onclick=\"history.pushState(null,'','/client');document.querySelector('h1').textContent='client'\">Navigate</button><script>new WebSocket('ws://{}/outside');fetch('http://{}/outside').catch(()=>{{}})</script></body></html>",
                self.canary, self.canary
            );
            Some(Fulfillment {
                status: 200,
                headers: vec![("Content-Type".into(), "text/html".into())],
                body: body.into_bytes(),
            })
        }
        fn event(&mut self, source: &str, _: &str) {
            self.events.push(source.into());
        }
        fn snapshot(&mut self, _: usize, url: &str, snapshot: &Snapshot) {
            assert!(url.starts_with("http://fixture.test/"));
            assert!(snapshot.html.contains("CDP fixture") || snapshot.html.contains("client"));
            self.states += 1;
        }
        fn interaction_allowed(&mut self, _: &str, _: &str) -> bool {
            true
        }
    }
    #[test]
    #[ignore = "requires isolated Chromium and loopback canary sockets"]
    fn isolated_cdp_runs_real_javascript_without_direct_websocket_or_fetch_egress() {
        let canary = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        canary.set_nonblocking(true).unwrap();
        let mut fixture = Fixture {
            url: "http://fixture.test/".into(),
            canary: canary.local_addr().unwrap().to_string(),
            states: 0,
            events: vec![],
        };
        let outcome = Driver::run(
            &mut fixture,
            Limits {
                states: 3,
                interactions: 1,
                settle_ms: 300,
                memory_mib: 1536,
                cpu_seconds: 10,
            },
            Instant::now() + Duration::from_secs(15),
        );
        assert_eq!(outcome.stop, Stop::Complete, "{outcome:?}");
        assert_eq!(fixture.states, 2);
        assert!(fixture.events.contains(&"history".into()));
        assert!(
            fixture
                .events
                .iter()
                .any(|source| source.starts_with("websocket"))
        );
        assert!(canary.accept().is_err());
    }

    struct ClientFixture {
        messages: Vec<PostMessage>,
        storage: Vec<Storage>,
        states: usize,
    }
    impl Handler for ClientFixture {
        fn active(&mut self) -> bool {
            true
        }
        fn next_navigation(&mut self) -> Option<String> {
            if self.states == 0 {
                Some("http://client.test/".into())
            } else {
                None
            }
        }
        fn begin_state(&mut self, _: usize, _: &str) {}
        fn request(&mut self, url: &str, method: &str, _: &str, _: &str) -> Option<Fulfillment> {
            if method != "GET" || url != "http://client.test/" {
                return None;
            }
            Some(Fulfillment {
                status: 200,
                headers: vec![("Content-Type".into(), "text/html".into())],
                body: br#"<!doctype html><html><body><script>
                localStorage.setItem('theme','dark');
                localStorage.setItem('accessToken','TOP_SECRET');
                sessionStorage.setItem('view','grid');
                window.addEventListener('message', (event) => {
                  if (event.origin === location.origin) {
                    window.__accepted = event.data;
                  }
                });
                window.postMessage({type:'ping',id:1}, '*');
                </script></body></html>"#
                    .to_vec(),
            })
        }
        fn event(&mut self, _: &str, _: &str) {}
        fn snapshot(&mut self, _: usize, _: &str, _: &Snapshot) {
            self.states += 1;
        }
        fn interaction_allowed(&mut self, _: &str, _: &str) -> bool {
            false
        }
        fn message(&mut self, row: PostMessage) {
            self.messages.push(row);
        }
        fn storage(&mut self, row: Storage) {
            self.storage.push(row);
        }
    }
    #[test]
    #[ignore = "requires isolated Chromium"]
    fn isolated_cdp_records_postmessage_shapes_and_storage_key_names_without_values() {
        let mut fixture = ClientFixture {
            messages: vec![],
            storage: vec![],
            states: 0,
        };
        let outcome = Driver::run(
            &mut fixture,
            Limits {
                states: 1,
                interactions: 0,
                settle_ms: 300,
                memory_mib: 1536,
                cpu_seconds: 10,
            },
            Instant::now() + Duration::from_secs(15),
        );
        assert_eq!(outcome.stop, Stop::Complete, "{outcome:?}");
        assert_eq!(fixture.states, 1);
        assert!(!fixture.messages.is_empty(), "{:?}", fixture.messages);
        let message = &fixture.messages[0];
        assert_eq!(message.outcome, "observed");
        assert_eq!(message.origin_shape, "same-origin");
        assert_eq!(message.data_shape, "object{type,id}");
        assert!(message.origin_checked, "handler read event.origin");
        assert_eq!(message.confidence, "inconclusive");
        assert!(!fixture.storage.is_empty());
        let local = fixture
            .storage
            .iter()
            .find(|row| row.area == "local_storage")
            .unwrap();
        assert_eq!(local.outcome, "observed");
        assert!(local.key_names.contains(&"key-3cb8201e7ff1".to_string()));
        assert!(
            local.key_names.contains(&"[credential]".to_string()),
            "{:?}",
            local.key_names
        );
        let session = fixture
            .storage
            .iter()
            .find(|row| row.area == "session_storage")
            .unwrap();
        assert!(session.key_names.contains(&"key-2bcb43cbc8f6".to_string()));
        let storage_dump = format!("{local:?} {session:?}");
        assert!(!storage_dump.contains("TOP_SECRET"), "{storage_dump}");
        assert!(!storage_dump.contains("dark"), "{storage_dump}");
        assert!(!storage_dump.contains("theme"), "{storage_dump}");
        assert!(!storage_dump.contains("view"), "{storage_dump}");
    }
}
