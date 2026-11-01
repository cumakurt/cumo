// SPDX-License-Identifier: AGPL-3.0-only
//! Workspace-owned ephemeral sessions. No credential/program implements serialization.
mod api;
mod browser_login;
mod cookies;
mod crawl;
pub(crate) use crawl::Access as CrawlAccess;
mod flow;
pub(crate) mod journey;
pub mod model;
mod recording;
use crate::{
    native_http::{CredentialRequest, WorkflowResponse},
    native_wire::Endpoint,
};
pub use api::dispatch;
pub use api::{binding_live, observed_binding};
use model::{Create, Snapshot};
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

pub fn valid_path(path: &str) -> bool {
    crate::web_assessment::valid_path(path) && !path.contains("//")
}
pub fn valid_root(root: &str) -> bool {
    valid_path(root) && (root == "/" || !root.ends_with('/'))
}
pub fn within(root: &str, path: &str) -> bool {
    root == "/" || path == root || path.starts_with(&format!("{root}/"))
}
pub fn login_response(response: &WorkflowResponse) -> bool {
    flow::login_page(response).unwrap_or(true)
}
pub struct SessionRequest<'a> {
    pub id: &'a str,
    pub role: &'a str,
    pub binding: &'a Binding,
    pub path: &'a str,
}

/// An observed address and the task's transport policy; never independently resolved.
#[derive(Clone)]
pub struct Binding {
    pub task_id: String,
    pub asset_host: String,
    pub host: String,
    pub address: SocketAddr,
    pub interface: String,
    pub tls: bool,
    pub root: String,
}
impl Binding {
    pub fn endpoint(&self) -> Endpoint<'_> {
        Endpoint {
            address: self.address,
            host: &self.host,
            interface: &self.interface,
            tls: self.tls,
        }
    }
    pub fn origin(&self) -> String {
        crate::targets::http_origin(
            if self.tls { "https" } else { "http" },
            &self.host,
            self.address.port(),
        )
    }
    fn same_endpoint(&self, other: &Self) -> bool {
        self.task_id == other.task_id
            && self.asset_host == other.asset_host
            && self.host == other.host
            && self.address == other.address
            && self.interface == other.interface
            && self.tls == other.tls
    }
    fn validate(&self) -> Result<(), String> {
        crate::net_policy::validate_interface_name(&self.interface)?;
        if !self.endpoint().is_unicast()
            || !valid_root(&self.root)
            || crate::targets::Target::parse(&self.host).is_err()
            || self.address.port() == 0
            || (!self.tls
                && (!self.address.ip().is_loopback()
                    || !self.host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())))
        {
            return Err("Sessions require an observed exact origin, pinned unicast address and HTTPS (literal loopback HTTP only)".into());
        }
        Ok(())
    }
}

/// One operation budget, shared by assertions, refreshes and collection.
pub struct Budget {
    pub requests: usize,
    pub bytes: usize,
    pub unknown_bytes: usize,
    pub maintenance_requests: usize,
    pub maintenance_bytes: usize,
    max_requests: usize,
    max_bytes: usize,
    pub deadline: Instant,
    throttled: bool,
}
impl Budget {
    pub(crate) fn is_throttled(&self) -> bool {
        self.throttled
    }
    pub(crate) fn can_maintain(&self) -> bool {
        !self.throttled
            && self.requests < self.max_requests
            && self.bytes + self.unknown_bytes + 32768 <= self.max_bytes
            && Instant::now() < self.deadline
    }
    pub fn new(max_requests: usize, max_bytes: usize, seconds: u64) -> Self {
        Self {
            requests: 0,
            bytes: 0,
            unknown_bytes: 0,
            maintenance_requests: 0,
            maintenance_bytes: 0,
            max_requests: max_requests.min(80),
            max_bytes: max_bytes.min(2621440),
            deadline: Instant::now() + Duration::from_secs(seconds.min(90)),
            throttled: false,
        }
    }
    pub(crate) fn crawl(max_requests: usize, max_bytes: usize, deadline: Instant) -> Self {
        let mut budget = Self::new(max_requests, max_bytes, 30);
        budget.max_requests = max_requests.min(256);
        budget.max_bytes = max_bytes.min(8388608);
        budget.deadline = deadline;
        budget
    }
    pub(crate) fn can_collect(&self, bound: usize) -> bool {
        !self.throttled
            && self.max_requests.saturating_sub(self.requests) >= 2
            && self.bytes + self.unknown_bytes + 32768 + bound <= self.max_bytes
            && Instant::now() < self.deadline
    }
    pub(crate) fn public_metadata(
        &mut self,
        binding: &Binding,
        path: &str,
        active: &mut dyn FnMut() -> bool,
    ) -> Result<WorkflowResponse, String> {
        if self.throttled
            || self.requests >= self.max_requests
            || self.bytes + self.unknown_bytes + 32768 > self.max_bytes
            || Instant::now() >= self.deadline
            || !active()
            || !crate::web_scanner::valid_session_request(path)
        {
            return Err("Shared metadata request budget or scope was unavailable".into());
        }
        self.requests += 1;
        match crate::native_http::workflow_resource(
            binding.endpoint(),
            path,
            "GET",
            self.deadline,
            active,
        ) {
            Ok(response) => {
                self.bytes += response.collected_bytes;
                if matches!(response.status, 429 | 503) {
                    self.throttled = true;
                }
                Ok(response)
            }
            Err(_) => {
                self.unknown_bytes += 32768;
                Err("Anonymous metadata collection failed; no session headers were sent".into())
            }
        }
    }
    pub fn fetch(
        &mut self,
        binding: &Binding,
        request: CredentialRequest<'_>,
        ca: &str,
        active: &mut dyn FnMut() -> bool,
    ) -> Result<WorkflowResponse, String> {
        self.fetch_with(
            binding,
            request,
            ca,
            Allowance {
                body_limit: 32768,
                discovery: false,
                maintenance: false,
            },
            active,
        )
    }
    fn maintenance(
        &mut self,
        binding: &Binding,
        request: CredentialRequest<'_>,
        ca: &str,
        active: &mut dyn FnMut() -> bool,
    ) -> Result<WorkflowResponse, String> {
        self.fetch_with(
            binding,
            request,
            ca,
            Allowance {
                body_limit: 32768,
                discovery: false,
                maintenance: true,
            },
            active,
        )
    }
    fn discovery(
        &mut self,
        binding: &Binding,
        request: CredentialRequest<'_>,
        bound: usize,
        ca: &str,
        active: &mut dyn FnMut() -> bool,
    ) -> Result<WorkflowResponse, String> {
        self.fetch_with(
            binding,
            request,
            ca,
            Allowance {
                body_limit: bound,
                discovery: true,
                maintenance: false,
            },
            active,
        )
    }
    fn fetch_with(
        &mut self,
        binding: &Binding,
        request: CredentialRequest<'_>,
        ca: &str,
        allowance: Allowance,
        active: &mut dyn FnMut() -> bool,
    ) -> Result<WorkflowResponse, String> {
        if self.throttled
            || self.requests >= self.max_requests
            || self.bytes + self.unknown_bytes + allowance.body_limit > self.max_bytes
            || Instant::now() >= self.deadline
            || !active()
        {
            return Err("Session request/byte/time budget exhausted or operation cancelled".into());
        }
        binding.validate()?;
        let valid = if allowance.discovery {
            crate::web_scanner::valid_session_request(request.path)
        } else {
            valid_path(request.path)
        };
        if !valid || !within(&binding.root, request.path.split('?').next().unwrap_or("")) {
            return Err("Session request leaves the selected path scope".into());
        }
        self.requests += 1;
        if allowance.maintenance {
            self.maintenance_requests += 1;
        }
        let response = if allowance.discovery {
            crate::native_http::credential_discovery_resource(
                binding.endpoint(),
                request,
                allowance.body_limit,
                ca,
                self.deadline,
                active,
            )
        } else {
            crate::native_http::credential_resource(
                binding.endpoint(),
                request,
                ca,
                self.deadline,
                active,
            )
        };
        match response {
            Ok(response) => {
                self.bytes += response.collected_bytes;
                if allowance.maintenance {
                    self.maintenance_bytes += response.collected_bytes;
                }
                if matches!(response.status, 429 | 503) {
                    self.throttled = true;
                }
                Ok(response)
            }
            Err(_) => {
                self.unknown_bytes += allowance.body_limit;
                Err(
                    "Pinned HTTP collection, verified TLS or complete response framing failed"
                        .into(),
                )
            }
        }
    }
}
struct Allowance {
    body_limit: usize,
    discovery: bool,
    maintenance: bool,
}

struct Runtime {
    input: Create,
    jar: cookies::Jar,
    variables: BTreeMap<String, String>,
    generation: u64,
}
impl Runtime {
    fn new(mut input: Create, expires: Instant) -> Result<Self, String> {
        let mut jar = cookies::Jar::default();
        jar.import(
            &input.role.cookie,
            &input.root,
            input.scheme == "https",
            expires,
        )?;
        input.role.cookie.clear();
        Ok(Self {
            input,
            jar,
            variables: BTreeMap::new(),
            generation: 0,
        })
    }
}
struct Entry {
    binding: Binding,
    expires: Instant,
    epoch: u64,
    registry_epoch: Arc<AtomicU64>,
    revoked: AtomicBool,
    metadata: Mutex<Snapshot>,
    runtime: Mutex<Option<Runtime>>,
}
impl Entry {
    fn live(&self) -> bool {
        !self.revoked.load(Ordering::Acquire)
            && self.epoch == self.registry_epoch.load(Ordering::Acquire)
            && Instant::now() < self.expires
    }
    fn snapshot(&self) -> Result<Snapshot, String> {
        let mut snapshot = self
            .metadata
            .lock()
            .map_err(|_| "Session metadata lock failed")?
            .clone();
        if self.revoked.load(Ordering::Acquire)
            || self.epoch != self.registry_epoch.load(Ordering::Acquire)
        {
            snapshot.state = "revoked".into();
            snapshot.reason = "Session revoked; recreate explicitly".into();
        } else if Instant::now() >= self.expires {
            snapshot.state = "expired".into();
            snapshot.reason = "Session lifetime expired; recreate explicitly".into();
        }
        if !self.live()
            && let Ok(mut runtime) = self.runtime.try_lock()
        {
            *runtime = None;
        }
        Ok(snapshot)
    }
    fn update(
        &self,
        state: &str,
        reason: &str,
        budget: &Budget,
        before: (usize, usize),
        generation: Option<u64>,
    ) -> Result<(), String> {
        let mut meta = self
            .metadata
            .lock()
            .map_err(|_| "Session metadata lock failed")?;
        meta.state = state.into();
        meta.reason = reason.into();
        meta.requests = meta.requests.saturating_add(budget.requests - before.0);
        meta.bytes = meta.bytes.saturating_add(budget.bytes - before.1);
        if let Some(generation) = generation {
            meta.asserted_at = Some(crate::store::now());
            meta.generation = generation;
        }
        Ok(())
    }
}
#[derive(Default)]
pub struct Registry {
    entries: Mutex<BTreeMap<String, Arc<Entry>>>,
    epoch: Arc<AtomicU64>,
    recordings: Mutex<BTreeMap<String, Arc<recording::Handle>>>,
}
impl Registry {
    pub fn list(&self) -> Result<Vec<Snapshot>, String> {
        let entries = self
            .entries
            .lock()
            .map_err(|_| "Session registry lock failed")?
            .values()
            .cloned()
            .collect::<Vec<_>>();
        entries.iter().map(|entry| entry.snapshot()).collect()
    }
    pub fn revoke_all(&self) {
        self.epoch.fetch_add(1, Ordering::AcqRel);
        self.invalidate_recordings(None, None);
        if let Ok(entries) = self.entries.lock() {
            for entry in entries.values() {
                if let Ok(mut runtime) = entry.runtime.try_lock() {
                    *runtime = None;
                }
            }
        }
    }
    pub fn revoke_task(&self, task_id: &str) {
        self.invalidate_recordings(Some(task_id), None);
        match self.entries.lock() {
            Ok(entries) => {
                for entry in entries
                    .values()
                    .filter(|entry| entry.binding.task_id == task_id)
                {
                    entry.revoked.store(true, Ordering::Release);
                    if let Ok(mut runtime) = entry.runtime.try_lock() {
                        *runtime = None;
                    }
                }
            }
            Err(_) => {
                self.epoch.fetch_add(1, Ordering::AcqRel);
            }
        }
    }
    pub fn revoke(&self, id: &str) -> Result<Snapshot, String> {
        let entry = self.entry(id)?;
        entry.revoked.store(true, Ordering::Release);
        self.invalidate_recordings(None, Some(id));
        if let Ok(mut runtime) = entry.runtime.try_lock() {
            *runtime = None;
        }
        entry.snapshot()
    }
    /// Cancel every live recording attached to a revoked task or session. Cancellation is
    /// best-effort and bounded: a recording thread observes the shared flag without waiting
    /// for the workspace lock.
    fn invalidate_recordings(&self, task_id: Option<&str>, id: Option<&str>) {
        if let Ok(mut recordings) = self.recordings.lock() {
            recordings.retain(|key, handle| {
                let matches = task_id.is_some_and(|task_id| handle.task_id == task_id)
                    || id.is_some_and(|id| key == id);
                if matches {
                    handle.cancel("Recording revoked by its task/session lifecycle");
                }
                !matches
            });
        }
    }
    /// Start an operator-driven recording of one isolated renderer. The returned metadata is
    /// public; commands, previews and the recorded program stay in the runtime-only handle.
    pub fn start_recording(
        &self,
        binding: Binding,
        input: Create,
        start: String,
    ) -> Result<serde_json::Value, String> {
        if !valid_path(&start) || !within(&input.root, &start) {
            return Err("Browser recording requires a scoped start path".into());
        }
        if self
            .recordings
            .lock()
            .map_err(|_| "Recording registry lock failed")?
            .values()
            .any(|handle| handle.active())
        {
            return Err(
                "This workspace already has a live recording; finish or cancel it first".into(),
            );
        }
        let entry = self.prepare(binding, input, true)?;
        let id = entry
            .metadata
            .lock()
            .map_err(|_| "Session metadata lock failed")?
            .id
            .clone();
        let handle = Arc::new(recording::Handle::new(
            id.clone(),
            entry.binding.task_id.clone(),
            entry.expires,
        ));
        {
            let mut recordings = self
                .recordings
                .lock()
                .map_err(|_| "Recording registry lock failed")?;
            recordings.retain(|_, handle| !handle.settled_terminal());
            recordings.insert(id, handle.clone());
        }
        recording::spawn(entry, handle.clone(), start);
        handle.public()
    }
    fn recording(&self, id: &str) -> Result<Arc<recording::Handle>, String> {
        self.recordings
            .lock()
            .map_err(|_| "Recording registry lock failed")?
            .get(id)
            .cloned()
            .ok_or_else(|| {
                "Browser recording is missing in this workspace; start a new recording".into()
            })
    }
    pub fn snapshot(&self, id: &str) -> Result<Snapshot, String> {
        self.entry(id)?.snapshot()
    }
    pub fn recording_view(&self, id: &str) -> Result<serde_json::Value, String> {
        self.recording(id)?.view()
    }
    pub fn recording_command(
        &self,
        id: &str,
        sequence: u64,
        command: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        self.recording(id)?.command(sequence, command)
    }
    pub fn recording_finish(&self, id: &str, sequence: u64) -> Result<serde_json::Value, String> {
        self.recording(id)?.finish(sequence)
    }
    pub fn recording_cancel(&self, id: &str) -> Result<serde_json::Value, String> {
        let handle = self.recording(id)?;
        handle.cancel("Recording cancelled by the operator");
        handle.public()
    }
    /// Replay the verified program in a fresh renderer and re-prove identity with the native
    /// protected GET. Only programs whose mutations declared both replay idempotency and an
    /// explicit restore instruction are returned by the handle, so an undeclared mutation is
    /// refused before the runtime or transport is touched. After the replay run, any declared
    /// revert program must complete before the protected assertion; a failed revert reports
    /// the fixed `restoration_required` outcome and the session is never marked ready.
    /// A failed replay removes the runtime; it never falls back to anonymous.
    pub fn recording_replay(&self, id: &str) -> Result<serde_json::Value, String> {
        let handle = self.recording(id)?;
        let entry = self.entry(id)?;
        let program = handle.program()?;
        handle.mark("verifying", "Replaying the recorded login");
        let mut budget = Budget::new(64, 2621440, 30);
        let before = (budget.requests, budget.bytes);
        let result = (|| -> Result<u64, String> {
            let mut guard = entry
                .runtime
                .lock()
                .map_err(|_| "Session runtime lock failed")?;
            let runtime = guard
                .as_mut()
                .ok_or_else(|| "Session is not ready; recreate it explicitly".to_string())?;
            browser_login::run(&entry, runtime, &program, &mut budget, &mut || entry.live())?;
            for revert in program.reverts() {
                if browser_login::restore(&entry, runtime, revert, &mut budget, &mut || {
                    entry.live()
                })
                .is_err()
                {
                    return Err(browser_login::RESTORATION_REQUIRED.into());
                }
            }
            flow::recording_assertion(&entry, runtime, &mut budget, &mut || entry.live())?;
            Ok(runtime.generation)
        })();
        match result {
            Ok(generation) => {
                entry.update(
                    "ready",
                    "Recorded login replay and protected GET assertion succeeded",
                    &budget,
                    before,
                    Some(generation),
                )?;
                handle.mark("ready", "Recorded login replay verified");
                handle.public()
            }
            Err(reason) => {
                if let Ok(mut runtime) = entry.runtime.lock() {
                    *runtime = None;
                }
                if let Err(update) = entry.update("failed", &reason, &budget, before, None) {
                    handle.mark("failed", &update);
                    return Err(update);
                }
                handle.mark("failed", &reason);
                Err(reason)
            }
        }
    }
    fn entry(&self, id: &str) -> Result<Arc<Entry>, String> {
        self.entries
            .lock()
            .map_err(|_| "Session registry lock failed")?
            .get(id)
            .cloned()
            .ok_or(
                "Session reference is missing in this workspace/runtime; recreate explicitly"
                    .into(),
            )
    }
    pub fn binding(&self, id: &str) -> Result<Binding, String> {
        Ok(self.entry(id)?.binding.clone())
    }
    fn prepare(
        &self,
        binding: Binding,
        input: Create,
        recording: bool,
    ) -> Result<Arc<Entry>, String> {
        if recording {
            input.validate_recording()?;
        } else {
            input.validate()?;
        }
        binding.validate()?;
        if input.task_id != binding.task_id
            || crate::targets::Target::parse(&input.host)?.host != binding.host
            || input.port != binding.address.port()
            || (input.scheme == "https") != binding.tls
            || input.root != binding.root
        {
            return Err("Session input differs from its observed endpoint binding".into());
        }
        let now = crate::store::now();
        let id = crate::operations::id("web-session");
        let expires = Instant::now() + Duration::from_secs(input.ttl_seconds);
        let journey = input
            .browser_journey
            .as_ref()
            .map(|program| program.requirements());
        let metadata = Snapshot {
            id: id.clone(),
            task_id: binding.task_id.clone(),
            role: input.role.name.clone(),
            host: binding.asset_host.clone(),
            origin: binding.origin(),
            root: binding.root.clone(),
            created_at: now,
            expires_at: now + input.ttl_seconds,
            asserted_at: None,
            generation: 0,
            can_refresh: !input.refresh.is_empty(),
            browser_login_steps: input
                .browser_login
                .as_ref()
                .map_or(0, |program| program.count()),
            browser_journey_steps: journey.map_or(0, |need| need.steps),
            browser_journey_interactions: journey.map_or(0, |need| need.interactions),
            browser_journey_min_requests: journey.map_or(0, |need| need.requests),
            state: "preparing".into(),
            reason: "Explicit login and success assertion pending".into(),
            requests: 0,
            bytes: 0,
        };
        let runtime = Runtime::new(input, expires)?;
        let entry = Arc::new(Entry {
            binding,
            expires,
            epoch: self.epoch.load(Ordering::Acquire),
            registry_epoch: self.epoch.clone(),
            revoked: AtomicBool::new(false),
            metadata: Mutex::new(metadata),
            runtime: Mutex::new(Some(runtime)),
        });
        {
            let mut entries = self
                .entries
                .lock()
                .map_err(|_| "Session registry lock failed")?;
            entries.retain(|_, entry| {
                entry.live()
                    && entry
                        .metadata
                        .lock()
                        .is_ok_and(|meta| meta.state != "failed")
            });
            if entries.len() >= 12 {
                return Err("This workspace already has 12 live sessions; revoke one first".into());
            }
            entries.insert(id, entry.clone());
        }
        Ok(entry)
    }
    pub fn create(
        &self,
        binding: Binding,
        input: Create,
        budget: &mut Budget,
        active: &mut dyn FnMut() -> bool,
    ) -> Result<Snapshot, String> {
        let before = (budget.requests, budget.bytes);
        let entry = self.prepare(binding, input, false)?;
        {
            let mut runtime = entry
                .runtime
                .lock()
                .map_err(|_| "Session runtime lock failed")?;
            let result = runtime
                .as_mut()
                .ok_or_else(|| "Session revoked during preparation".to_string())
                .and_then(|runtime| flow::establish(&entry, runtime, false, budget, active));
            match result {
                Ok(_) => entry.update(
                    "ready",
                    "Explicit success assertion observed",
                    budget,
                    before,
                    runtime.as_ref().map(|runtime| runtime.generation),
                )?,
                Err(reason) => {
                    *runtime = None;
                    entry.update("failed", &reason, budget, before, None)?;
                }
            }
        }
        entry.snapshot()
    }
    pub fn refresh(
        &self,
        id: &str,
        budget: &mut Budget,
        active: &mut dyn FnMut() -> bool,
    ) -> Result<Snapshot, String> {
        let entry = self.entry(id)?;
        let before = (budget.requests, budget.bytes);
        if !entry.live() {
            return entry.snapshot();
        }
        if !entry
            .metadata
            .lock()
            .map_err(|_| "Session metadata lock failed")?
            .can_refresh
        {
            return Err("No explicit refresh program configured; recreate the session".into());
        }
        let mut runtime = entry
            .runtime
            .try_lock()
            .map_err(|_| "Session is busy or unavailable")?;
        let result = runtime
            .as_mut()
            .ok_or_else(|| "Session is not ready".to_string())
            .and_then(|runtime| flow::establish(&entry, runtime, true, budget, active));
        match result {
            Ok(_) => entry.update(
                "ready",
                "Refresh and explicit success assertion observed",
                budget,
                before,
                runtime.as_ref().map(|runtime| runtime.generation),
            )?,
            Err(reason) => {
                *runtime = None;
                entry.update("failed", &reason, budget, before, None)?;
            }
        }
        drop(runtime);
        entry.snapshot()
    }
    pub fn fetch(
        &self,
        request: SessionRequest<'_>,
        budget: &mut Budget,
        active: &mut dyn FnMut() -> bool,
    ) -> Result<WorkflowResponse, String> {
        let SessionRequest {
            id,
            role,
            binding,
            path,
        } = request;
        let entry = self.entry(id)?;
        let before = (budget.requests, budget.bytes);
        if !entry.live() {
            entry.snapshot()?;
            return Err("Session expired or revoked; recreate explicitly".into());
        }
        if !entry.binding.same_endpoint(binding)
            || !valid_path(path)
            || !within(&entry.binding.root, path)
            || entry
                .metadata
                .lock()
                .map_err(|_| "Session metadata lock failed")?
                .role
                != role
        {
            return Err("Session expired, revoked or differs from the selected workspace/role/origin/path binding".into());
        }
        let mut guard = entry
            .runtime
            .try_lock()
            .map_err(|_| "Session is busy or unavailable")?;
        let runtime = guard
            .as_mut()
            .ok_or("Session is not ready; recreate explicitly")?;
        let result = flow::fetch(&entry, runtime, path, budget, active);
        match &result {
            Ok(_) => entry.update(
                "ready",
                "Success assertion checked before scoped collection",
                budget,
                before,
                Some(runtime.generation),
            )?,
            Err(reason) => {
                *guard = None;
                entry.update("failed", reason, budget, before, None)?;
            }
        }
        result
    }
}

#[cfg(test)]
pub(crate) mod tests;
