// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::{
    chromium::{Driver, Fulfillment, Handler, Limits, ScriptedCommand, Snapshot, Stop},
    web_scanner::browser::{Epoch, Event, Report as BrowserReport, State as BrowserState},
};
use std::collections::{BTreeMap, BTreeSet};
mod contexts;
mod journey;
#[derive(Clone)]
struct Cached {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    usable: bool,
    expires_at: Option<Instant>,
}
// A short-lived handoff avoids downloading explicitly immutable anonymous scripts
// once for static discovery and again for rendering. It is not a shared HTTP cache.
const STATIC_CACHE_BYTES: usize = 4 * 1024 * 1024;
#[derive(Default)]
pub(super) struct StaticAssets {
    entries: BTreeMap<String, Cached>,
    bytes: usize,
}
impl StaticAssets {
    pub(super) fn remember(&mut self, path: &str, response: &Response) {
        if self.entries.contains_key(path)
            || self.entries.len() >= super::super::javascript::MAX_SCRIPT_ASSETS
            || self.bytes.saturating_add(response.body.len()) > STATIC_CACHE_BYTES
        {
            return;
        }
        let Some(expires_at) =
            immutable_script_expiry(response, crate::store::now(), Instant::now())
        else {
            return;
        };
        self.bytes += response.body.len();
        self.entries.insert(
            path.into(),
            Cached {
                status: response.status,
                headers: response
                    .headers
                    .iter()
                    .filter(|(name, _)| {
                        ![
                            "connection",
                            "transfer-encoding",
                            "content-length",
                            "keep-alive",
                            "upgrade",
                            "trailer",
                            "te",
                        ]
                        .contains(&name.as_str())
                    })
                    .map(|(name, value)| (name.clone(), value.clone()))
                    .chain(std::iter::once((
                        "Content-Length".into(),
                        response.body.len().to_string(),
                    )))
                    .collect(),
                body: response.body.clone(),
                usable: true,
                expires_at: Some(expires_at),
            },
        );
    }
    fn into_browser_cache(self) -> BTreeMap<(u64, String), Cached> {
        self.entries
            .into_iter()
            .filter(|(_, cached)| {
                cached
                    .expires_at
                    .is_some_and(|expiry| expiry > Instant::now())
            })
            .map(|(path, cached)| ((0, path), cached))
            .collect()
    }
}
fn immutable_script_expiry(response: &Response, now: u64, monotonic: Instant) -> Option<Instant> {
    if response.status != 200
        || !response.ambiguous.is_empty()
        || !response.cookies.is_empty()
        || [
            "set-cookie",
            "vary",
            "location",
            "www-authenticate",
            "authorization",
            "authentication-info",
            "proxy-authenticate",
            "proxy-authorization",
            "content-range",
            "content-disposition",
        ]
        .iter()
        .any(|name| response.headers.contains_key(*name))
        || response
            .headers
            .get("content-encoding")
            .is_some_and(|value| !value.eq_ignore_ascii_case("identity"))
    {
        return None;
    }
    let media = response
        .headers
        .get("content-type")?
        .split(';')
        .next()?
        .trim()
        .to_ascii_lowercase();
    if ![
        "application/javascript",
        "text/javascript",
        "application/ecmascript",
        "text/ecmascript",
    ]
    .contains(&media.as_str())
    {
        return None;
    }
    let mut public = false;
    let mut immutable = false;
    let mut max_age = None;
    for directive in response.headers.get("cache-control")?.split(',') {
        let directive = directive.trim().to_ascii_lowercase();
        match directive.as_str() {
            "public" => public = true,
            "immutable" => immutable = true,
            _ => {
                let (name, value) = directive.split_once('=').unwrap_or((&directive, ""));
                if [
                    "private",
                    "no-store",
                    "no-cache",
                    "must-revalidate",
                    "proxy-revalidate",
                ]
                .contains(&name.trim())
                {
                    return None;
                }
                if name.trim() == "max-age" {
                    if max_age.is_some()
                        || value.is_empty()
                        || !value.bytes().all(|byte| byte.is_ascii_digit())
                    {
                        return None;
                    }
                    max_age = Some(value.parse::<u64>().ok()?);
                }
            }
        }
    }
    if !public || !immutable {
        return None;
    }
    let mut age = response
        .headers
        .get("age")
        .map(|value| value.trim().parse::<u64>())
        .transpose()
        .ok()?
        .unwrap_or(0);
    if let Some(date) = response.headers.get("date") {
        let timestamp = u64::try_from(crate::time_format::http_date(date, now)?).ok()?;
        age = age.max(now.saturating_sub(timestamp));
    }
    let remaining = max_age?.checked_sub(age)?.min(60);
    if remaining == 0 {
        return None;
    }
    monotonic.checked_add(Duration::from_secs(remaining))
}

struct Bridge<'a, 'b> {
    state: &'a mut State<'b>,
    endpoint: Endpoint<'a>,
    deadline: Instant,
    active: &'a mut dyn FnMut() -> bool,
    report: BrowserReport,
    sequence: usize,
    sequence_offset: usize,
    depth: u8,
    base: String,
    cache: BTreeMap<(u64, String), Cached>,
    renderer_generation: Option<u64>,
    restart_requested: bool,
    dom_seen: BTreeSet<String>,
    advertisements: BTreeSet<Vec<u8>>,
    cancelled: bool,
    halted: bool,
    throttled: bool,
    cadence: Instant,
    journey: Option<journey::Flow>,
}
impl Bridge<'_, '_> {
    fn generation(&self) -> u64 {
        self.state
            .report
            .session
            .as_ref()
            .map_or(0, |session| session.final_generation)
    }
    fn cache_key(&self, path: &str) -> (u64, String) {
        (self.generation(), path.into())
    }
    fn check_identity(&mut self) -> bool {
        let Some(transport) = &mut self.state.transport else {
            return true;
        };
        if self.halted {
            return false;
        }
        let result = transport.verify(&mut *self.active);
        let valid = self.state.apply_collection(result).is_ok();
        let changed = self
            .renderer_generation
            .is_some_and(|generation| generation != self.generation());
        if !valid || changed {
            self.halted = true;
            self.cache.clear();
            self.dom_seen.clear();
            if changed {
                self.restart_requested = valid;
                if let Some(session) = &mut self.state.report.session {
                    session.state = "unassessed".into();
                    session.reason =
                        "Session generation changed; a fresh browser context is required".into();
                }
                self.note("Session refresh invalidated this browser context; no old response or storage was replayed");
            } else {
                self.note("Live identity assertion failed; browser state and cache reuse stopped without anonymous fallback");
            }
            return false;
        }
        self.renderer_generation = Some(self.generation());
        true
    }
    fn note(&mut self, reason: &str) {
        if self.report.limitations.len() < 16
            && !self.report.limitations.iter().any(|old| old == reason)
        {
            self.report.limitations.push(reason.into());
        }
        if self.report.status == "complete" {
            self.report.status = "limited".into();
        }
    }
    fn event_row(&self, source: &str, url: &str, method: &str, resource: &str) -> Event {
        let url = if let Some(url) = url.strip_prefix("wss://") {
            format!("https://{url}")
        } else if let Some(url) = url.strip_prefix("ws://") {
            format!("http://{url}")
        } else {
            url.into()
        };
        let path =
            self.state
                .scope
                .resolve_for_coverage(&self.base, &url, self.state.config.full_site);
        let generation = self.generation();
        let request_hash = path
            .as_ref()
            .map(|path| frontier::hash(path))
            .unwrap_or_default();
        Event {
            state: self.sequence,
            source: source.into(),
            path: path
                .as_ref()
                .map(|path| policy::display(path, self.state.config, false)),
            identity_hash: path
                .as_ref()
                .map(|path| {
                    if generation > 0 {
                        self.state.identity(path, Kind::Page)
                    } else {
                        frontier::hash(path)
                    }
                })
                .unwrap_or_default(),
            query_names: path
                .as_ref()
                .and_then(|path| path.split_once('?'))
                .map(|(_, query)| scope::names(query))
                .unwrap_or_default(),
            method: method.into(),
            resource_type: resource.into(),
            outcome: "blocked".into(),
            reason: if path.is_some() {
                "policy_excluded"
            } else {
                "scope_excluded"
            }
            .into(),
            requested: false,
            status_code: None,
            bytes: 0,
            session_generation: generation,
            request_hash: if generation > 0 {
                request_hash
            } else {
                String::new()
            },
        }
    }
    fn push(&mut self, event: Event) {
        if self.state.config.full_site
            && event.outcome == "advertised"
            && !event.requested
            && event.bytes == 0
        {
            let mut identity = event.clone();
            identity.state = 0;
            if let Ok(bytes) = serde_json::to_vec(&identity)
                && !self.advertisements.insert(bytes)
            {
                return;
            }
        }
        if !self.state.config.full_site
            && self.report.events.len() >= self.state.config.browser.max_events
        {
            self.report.omitted_events += 1;
            self.halted = true;
            self.note("Browser event budget reached; remaining work was not executed");
            return;
        }
        self.report.requests += usize::from(event.requested);
        self.report.bytes += event.bytes;
        self.report.events.push(event);
    }
    fn allows(&self, path: &str) -> bool {
        policy::allows(self.state.config, path)
            && scope::navigable(scope::location(path).as_str())
            && (path == self.state.seed
                || !path.contains('?')
                || (self.state.config.max_query_variants > 0
                    && policy::query_allowed(path, self.state.config)))
    }
    fn quota(&self) -> bool {
        if self.state.config.full_site {
            return true;
        }
        self.state.report.requests < self.state.config.max_requests
            && self.state.report.pages.len() < self.state.config.max_pages
            && self.state.report.bytes
                + self.state.report.coverage.unknown_body_reserve
                + 1024
                + if self.state.transport.is_some() {
                    32768
                } else {
                    0
                }
                <= self.state.config.max_bytes
    }
    fn accept(&mut self, path: &str, kind: Kind) -> bool {
        if self.state.config.full_site
            && self.state.frontier.seen.contains(&frontier::hash(path))
            && !self.state.frontier.queue.iter().any(|job| job.path == path)
        {
            return true;
        }
        if self.state.frontier.queue.iter().any(|job| job.path == path) {
            self.state.frontier.queue.retain(|job| job.path != path);
            return true;
        }
        self.state.frontier.offer(
            path.into(),
            self.depth.saturating_add(u8::from(kind == Kind::Asset)),
            "browser",
            kind,
            self.state.config,
            &mut self.state.report.coverage,
        );
        let accepted = self.state.frontier.queue.iter().any(|job| job.path == path);
        self.state.frontier.queue.retain(|job| job.path != path);
        accepted
    }
    fn collect(
        &mut self,
        path: &str,
        kind: Kind,
        source: &str,
        mut event: Event,
    ) -> Option<Fulfillment> {
        for attempt in 0..=self.state.config.max_retries {
            if !self.state.config.full_site
                && self.report.events.len() >= self.state.config.browser.max_events
            {
                self.halted = true;
                self.report.omitted_events += 1;
                self.note("Browser event budget reached before another HTTP attempt");
                return None;
            }
            if !self.active() || !self.quota() || self.throttled {
                event.outcome = "blocked".into();
                event.reason = "request_budget".into();
                event.status_code = None;
                event.bytes = 0;
                event.requested = false;
                self.push(event);
                self.note("Browser HTTP/page/body budget or origin backoff excluded requests");
                return None;
            }
            while Instant::now() < self.cadence {
                if !self.active() || Instant::now() >= self.deadline {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            let bytes_left = if self.state.config.full_site {
                usize::MAX
            } else {
                self.state
                    .config
                    .max_bytes
                    .saturating_sub(self.state.report.bytes)
                    .saturating_sub(self.state.report.coverage.unknown_body_reserve)
            };
            let authenticated = self.state.transport.is_some();
            let bound = bytes_left
                .saturating_sub(if authenticated { 32768 } else { 0 })
                .min(self.state.config.browser.max_resource_bytes);
            let before = (
                self.state.report.requests,
                self.state.report.coverage.maintenance_requests,
            );
            if !authenticated {
                self.state.report.requests += 1;
            }
            if attempt > 0 {
                self.state.report.coverage.retries += 1;
            }
            event.requested = true;
            let response = if let Some(transport) = &mut self.state.transport {
                let collection = transport.fetch(path, kind, bound, &mut *self.active);
                self.state.apply_collection(collection)
            } else {
                crate::native_http::browser_resource(
                    self.endpoint,
                    path,
                    bound,
                    self.deadline,
                    &mut *self.active,
                )
                .map_err(|_| "Browser HTTP collection failed".to_string())
            };
            event.requested = self.state.report.requests - before.0
                > self.state.report.coverage.maintenance_requests - before.1;
            self.cadence = Instant::now()
                + if crate::scan_runtime::live::current().is_some() {
                    Duration::ZERO
                } else {
                    Duration::from_millis(100)
                };
            let response = match response {
                Ok(response) => response,
                Err(_) => {
                    self.state.report.coverage.failures +=
                        usize::from(self.state.report.requests > before.0);
                    if !authenticated {
                        self.state.report.coverage.unknown_body_reserve += bound;
                    }
                    event.outcome = "not_assessed".into();
                    event.reason = if authenticated {
                        if self
                            .renderer_generation
                            .is_some_and(|generation| generation != self.generation())
                        {
                            "session_generation_changed"
                        } else {
                            "session_unavailable"
                        }
                    } else {
                        "transport_failed"
                    }
                    .into();
                    if authenticated {
                        if event.reason == "session_generation_changed" {
                            self.restart_requested = true;
                        }
                        event.session_generation = self.generation();
                        event.identity_hash = self.state.identity(path, kind);
                        self.halted = true;
                        self.cache.clear();
                        self.dom_seen.clear();
                    }
                    event.status_code = None;
                    event.bytes = 0;
                    self.push(event);
                    self.note("Browser HTTP collection failed; framing, reachability or body limits remain unassessed");
                    self.cache.insert(
                        self.cache_key(path),
                        Cached {
                            status: 0,
                            headers: vec![],
                            body: vec![],
                            usable: false,
                            expires_at: None,
                        },
                    );
                    return None;
                }
            };
            self.state.report.bytes += response.collected_bytes;
            event.status_code = Some(response.status);
            event.bytes = response.collected_bytes;
            event.outcome = "response_observed".into();
            event.reason = "response_only".into();
            if [429, 502, 503, 504].contains(&response.status)
                && attempt < self.state.config.max_retries
                && self.quota()
                && let Some(delay) = retry_delay(&response, attempt)
                && Instant::now() + delay < self.deadline
            {
                self.state.report.coverage.discarded_bytes += response.collected_bytes;
                let mut retry = event.clone();
                retry.reason = "retry_scheduled".into();
                self.push(retry);
                self.cadence = self.cadence.max(Instant::now() + delay);
                continue;
            }
            if matches!(response.status, 429 | 503) {
                self.throttled = true;
                self.note(
                    "Origin throttled or unavailable; further browser HTTP requests were deferred",
                );
            }
            let encoded = response.ambiguous.contains("content-encoding")
                || response
                    .headers
                    .get("content-encoding")
                    .is_some_and(|value| !value.eq_ignore_ascii_case("identity"));
            let ambiguous = !response.ambiguous.is_empty();
            if encoded {
                event.reason = "encoded_body".into();
                self.note("Encoded browser responses were not decoded or executed");
            } else if ambiguous {
                event.reason = "ambiguous_headers".into();
                self.note("Ambiguous browser response headers prevented execution without weakening policy");
            }
            let mut headers = response
                .headers
                .iter()
                .filter(|(key, _)| {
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
                    ]
                    .contains(&key.as_str())
                })
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect::<Vec<_>>();
            for cookie in &response.cookies {
                if self.state.transport.is_none() {
                    headers.push(("Set-Cookie".into(), cookie.clone()));
                }
            }
            headers.push(("Content-Length".into(), response.body.len().to_string()));
            let cached = Cached {
                status: response.status,
                headers,
                body: response.body.clone(),
                usable: !encoded && !ambiguous,
                expires_at: None,
            };
            let identity = self.state.identity(path, kind);
            let duplicate = self.state.config.full_site
                && self.state.report.pages.iter().any(|page| {
                    page.path == policy::display(path, self.state.config, false)
                        && page.identity_hash == identity
                });
            if duplicate {
                self.state.report.coverage.discarded_bytes += response.collected_bytes;
            } else {
                self.state
                    .consume(&Job::new(path.into(), self.depth, source, kind), response);
            }

            self.state.publish_live();
            self.push(event);
            let result = cached.usable.then(|| Fulfillment {
                status: cached.status,
                headers: cached.headers.clone(),
                body: cached.body.clone(),
            });
            self.cache.insert(self.cache_key(path), cached);
            if self.state.config.full_site {
                while self.cache.len() > 1
                    && self
                        .cache
                        .values()
                        .map(|entry| entry.body.len())
                        .sum::<usize>()
                        > 67108864
                {
                    let Some(key) = self.cache.keys().next().cloned() else {
                        break;
                    };
                    self.cache.remove(&key);
                }
            }
            return result;
        }
        None
    }
}
impl Handler for Bridge<'_, '_> {
    fn scripted(&self) -> bool {
        self.journey.is_some()
    }
    fn scripted_command(&mut self) -> Option<ScriptedCommand> {
        journey::command(self)
    }
    fn scripted_result(&mut self, success: bool) {
        journey::result(self, success);
    }
    fn scripted_limit(&mut self) {
        journey::finish(self, false, "budget");
    }
    fn browser_cookies(&mut self) -> Result<Vec<serde_json::Value>, Stop> {
        match &self.state.transport {
            Some(transport) => transport
                .browser_cookies()
                .map_err(|_| Stop::Initialization),
            None => Ok(Vec::new()),
        }
    }
    fn full_site(&self) -> bool {
        self.state.config.full_site
    }
    fn initialization(&mut self, marker: &str) -> Result<Option<String>, Stop> {
        let Some(transport) = &self.state.transport else {
            return Ok(None);
        };
        let storage = transport
            .storage_script(marker)
            .map_err(|_| Stop::Initialization)?;
        let program = transport.journey().map_err(|_| Stop::Initialization)?;
        journey::initialize(self, program)?;
        Ok(storage)
    }
    fn active(&mut self) -> bool {
        if !(self.active)() {
            self.cancelled = true;
            return false;
        }
        if self
            .state
            .transport
            .as_ref()
            .is_some_and(|transport| !transport.live())
        {
            self.halted = true;
            self.cache.clear();
            self.dom_seen.clear();
            if let Some(session) = &mut self.state.report.session {
                session.state = "unavailable".into();
                session.reason="Session expired/revoked or its source observation changed during browser execution".into();
            }
            self.note("Live session scope ended; the isolated browser was stopped");
        }
        !self.halted
    }
    fn next_navigation(&mut self) -> Option<String> {
        if self.halted {
            return None;
        }
        while let Some(job) = self.state.frontier.queue.pop_front() {
            if job.kind != Kind::Page || self.cache.contains_key(&self.cache_key(&job.path)) {
                continue;
            }
            if job.source == "api" && !self.state.api.permitted(&self.state.report.api, &job.path) {
                self.state.report.coverage.api_deferred += 1;
                continue;
            }
            self.depth = job.depth;
            self.base = job.path.clone();
            // The pending admission remains until the actual paused document request arrives.
            self.state.frontier.queue.push_front(job);
            return Some(format!("{}{}", self.state.scope.origin, self.base));
        }
        None
    }
    fn begin_state(&mut self, sequence: usize, source: &str) {
        let sequence = sequence + self.sequence_offset;
        self.sequence = sequence;
        self.check_identity();
        if source == "interaction"
            && !(self.journey.is_some()
                && self.state.config.browser.profile == super::super::browser::Profile::Workflow)
        {
            self.depth = self.depth.saturating_add(1);
        }
        let context_hash = frontier::hash(&format!(
            "{}|{sequence}|{}",
            self.state.scope.origin, self.base
        ));
        let generation = self
            .renderer_generation
            .unwrap_or_else(|| self.generation());
        self.report.states.push(BrowserState {
            sequence,
            id: self.state.report.session.as_ref().map_or_else(
                || context_hash.clone(),
                |session| session.identity(&context_hash, generation),
            ),
            source: source.into(),
            path: Some(policy::display(&self.base, self.state.config, false)),
            query_names: vec![],
            client_route: None,
            client_query_names: vec![],
            dom_hash: None,
            dom_complete: false,
            outcome: "not_assessed".into(),
            session_generation: generation,
            context_hash: if generation > 0 {
                context_hash
            } else {
                String::new()
            },
        });
    }
    fn request(
        &mut self,
        url: &str,
        method: &str,
        resource: &str,
        context: &str,
    ) -> Option<Fulfillment> {
        let source = if context == "frame" {
            "frame"
        } else if context == "worker" {
            "worker"
        } else {
            match resource {
                "Document" => "document",
                "Script" => "script",
                "Stylesheet" => "stylesheet",
                "Fetch" => "fetch",
                "XHR" => "xhr",
                "FetchOrXHR" => "fetch_xhr",
                _ => "resource",
            }
        };
        let mut event = self.event_row(source, url, method, resource);
        if !self.state.config.full_site
            && self.report.events.len() >= self.state.config.browser.max_events
        {
            self.push(event);
            return None;
        }
        let Some(path) =
            self.state
                .scope
                .resolve_for_coverage(&self.base, url, self.state.config.full_site)
        else {
            self.push(event);
            return None;
        };
        if method != "GET" {
            event.reason = "method_excluded".into();
            self.push(event);
            self.note("Browser mutation methods and automatic session headers were not forwarded");
            return None;
        }
        if ![
            "Document",
            "Script",
            "Stylesheet",
            "Fetch",
            "XHR",
            "FetchOrXHR",
            "Other",
        ]
        .contains(&resource)
        {
            event.reason = "resource_excluded".into();
            self.push(event);
            return None;
        }
        if !self.allows(&path) {
            event.reason = "policy_excluded".into();
            self.push(event);
            return None;
        }
        if self.state.robots_blocked
            || self
                .state
                .robots
                .as_ref()
                .is_some_and(|robots| !robots.allows(&path))
        {
            event.reason = "robots_excluded".into();
            self.push(event);
            return None;
        }
        if !self.state.config.full_site && self.depth > self.state.config.max_depth {
            event.reason = "depth_limit".into();
            self.push(event);
            return None;
        }
        let cache_key = self.cache_key(&path);
        if self.cache.get(&cache_key).is_some_and(|entry| {
            entry
                .expires_at
                .is_some_and(|expiry| expiry <= Instant::now())
        }) {
            self.cache.remove(&cache_key);
        }
        if self.cache.contains_key(&self.cache_key(&path)) && !self.check_identity() {
            event.outcome = "not_assessed".into();
            event.reason = if event.session_generation != self.generation() {
                "session_generation_changed"
            } else {
                "session_unavailable"
            }
            .into();
            event.session_generation = self.generation();
            event.identity_hash = self.state.identity(&path, Kind::Page);
            self.push(event);
            return None;
        }
        if let Some(cached) = self.cache.get(&self.cache_key(&path)) {
            let result = cached.usable.then(|| Fulfillment {
                status: cached.status,
                headers: cached
                    .headers
                    .iter()
                    .filter(|(name, _)| {
                        self.state.transport.is_none() || !name.eq_ignore_ascii_case("set-cookie")
                    })
                    .cloned()
                    .collect(),
                body: cached.body.clone(),
            });
            event.outcome = "cache_replay".into();
            event.reason = "cache_replay".into();
            if cached.status > 0 {
                event.status_code = Some(cached.status);
            }
            self.push(event);
            return result;
        }
        let kind = if ["Document", "Fetch", "XHR", "FetchOrXHR"].contains(&resource) {
            Kind::Page
        } else {
            Kind::Asset
        };
        if !self.accept(&path, kind) {
            event.reason = "policy_excluded".into();
            self.push(event);
            return None;
        }
        self.collect(&path, kind, "browser", event)
    }
    fn message(&mut self, row: super::super::browser::PostMessage) {
        // The driver numbers states within one renderer; a restarted context continues
        // the retained sequence, so rows must join the same numbering as `begin_state`.
        let row = row.renumber(self.sequence_offset);
        // The driver already bounds rows per state and per run; keep a defensive
        // run-wide cap so a misbehaving page cannot grow the retained report.
        if self.report.postmessage.len() < super::super::browser::MAX_POSTMESSAGE_PER_STATE * 8 {
            self.report.postmessage.push(row);
        }
    }
    fn storage(&mut self, row: super::super::browser::Storage) {
        let row = row.renumber(self.sequence_offset);
        if self.report.storage.len() < super::super::browser::MAX_STORAGE {
            self.report.storage.push(row);
        }
    }
    fn event(&mut self, source: &str, url: &str) {
        let mut event = self.event_row(source, url, "", "event");
        event.outcome = "advertised".into();
        event.reason = if event.path.is_some() {
            "advertisement_only"
        } else {
            "scope_excluded"
        }
        .into();
        self.push(event);
        if [
            "worker",
            "websocket",
            "websocket_advertised",
            "service_worker",
        ]
        .contains(&source)
        {
            self.note("Worker/socket/service-worker events are advertisements or guarded requests, not message-protocol or offline-cache coverage");
        }
    }
    fn snapshot(&mut self, sequence: usize, url: &str, snapshot: &Snapshot) {
        let sequence = sequence + self.sequence_offset;
        if !self.check_identity() {
            return;
        }
        let Some(path) =
            self.state
                .scope
                .resolve_for_coverage(&self.base, url, self.state.config.full_site)
        else {
            if let Some(state) = self
                .report
                .states
                .iter_mut()
                .find(|state| state.sequence == sequence)
            {
                state.path = None;
            }
            self.note(
                "Browser document URL left the selected subtree; its DOM was not inventoried",
            );
            return;
        };
        self.base = path.clone();
        let hash = crate::operations::hash(snapshot.html.as_bytes());
        let context_hash = frontier::hash(&format!("{url}|{hash}"));
        let generation = self.generation();
        let identity = self.state.report.session.as_ref().map_or_else(
            || context_hash.clone(),
            |session| session.identity(&context_hash, generation),
        );
        let duplicate = !self.dom_seen.insert(identity.clone());
        let client = url
            .split_once('#')
            .map(|(_, route)| route.trim_start_matches('!'))
            .filter(|route| route.starts_with('/'))
            .and_then(scope::normalize);
        if let Some(state) = self
            .report
            .states
            .iter_mut()
            .find(|state| state.sequence == sequence)
        {
            state.id = identity;
            state.context_hash = if generation > 0 {
                context_hash
            } else {
                String::new()
            };
            state.path = Some(policy::display(&path, self.state.config, false));
            state.query_names = path
                .split_once('?')
                .map(|(_, q)| scope::names(q))
                .unwrap_or_default();
            state.client_query_names = client
                .as_ref()
                .and_then(|path| path.split_once('?'))
                .map(|(_, query)| scope::names(query))
                .unwrap_or_default();
            state.client_route = client
                .as_ref()
                .map(|path| policy::display(path, self.state.config, false));
            state.dom_hash = Some(hash);
            state.dom_complete = snapshot.complete;
            state.outcome = if duplicate {
                "duplicate"
            } else if snapshot.complete {
                "observed"
            } else {
                "partial"
            }
            .into();
        }
        if !snapshot.complete {
            self.note("DOM/shadow/frame inventory hit conservative node/root/text bounds");
        }
        for link in &snapshot.links {
            let source = if link.frame {
                "frame"
            } else if link.shadow {
                "shadow_link"
            } else {
                "dom_link"
            };
            self.event(source, &link.url);
            self.state.offer(
                &self.base,
                &link.url,
                self.depth.saturating_add(1),
                "browser",
                Kind::Page,
            );
        }
        for form in &snapshot.forms {
            let mut event = self.event_row(
                if form.frame {
                    "frame"
                } else if form.shadow {
                    "shadow_form"
                } else {
                    "form"
                },
                &form.action,
                &form.method,
                "form",
            );
            event.outcome = "advertised".into();
            event.reason = "advertisement_only".into();
            self.push(event);
            if let Some(path) = self.state.scope.resolve_for_coverage(
                &self.base,
                &form.action,
                self.state.config.full_site,
            ) && policy::allows(self.state.config, &path)
            {
                let (inputs, insertions) = crate::web_scanner::checks::inventory_for_coverage(
                    form.inputs
                        .iter()
                        .filter(|input| scope::valid_name(&input.name))
                        .map(|input| (input.name.clone(), crate::web_scanner::Placement::Form)),
                    self.state.config.full_site,
                );
                record(
                    &mut self.state.report,
                    Surface {
                        path: policy::display(&path, self.state.config, false),
                        source: if form.shadow { "shadow_dom" } else { "browser" }.into(),
                        method: if ["GET", "POST"].contains(&form.method.as_str()) {
                            form.method.clone()
                        } else {
                            "OTHER".into()
                        },
                        inputs: inputs.clone(),
                        insertions,
                        password: form.inputs.iter().any(|input| input.kind == "password"),
                    },
                );
            }
        }
    }
    fn interaction_allowed(&mut self, href: &str, label: &str) -> bool {
        if self.halted {
            return false;
        }
        if !self.state.config.full_site && self.depth >= self.state.config.max_depth {
            return false;
        }
        let label = label.to_ascii_lowercase();
        if [
            "delete",
            "remove",
            "logout",
            "sign out",
            "purchase",
            "pay",
            "reset",
            "submit",
            "save",
            "create",
            "update",
            "unsubscribe",
        ]
        .iter()
        .any(|word| {
            label
                .split(|c: char| !c.is_ascii_alphabetic())
                .any(|part| part == *word)
                || label.contains(word)
        }) {
            return false;
        }
        if href.is_empty() {
            return true;
        }
        self.state
            .scope
            .resolve_for_coverage(&self.base, href, self.state.config.full_site)
            .is_some_and(|path| {
                self.allows(&path)
                    && self
                        .state
                        .robots
                        .as_ref()
                        .is_none_or(|robots| robots.allows(&path))
            })
    }
}
pub(super) fn run(
    state: &mut State<'_>,
    endpoint: Endpoint<'_>,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) {
    let config = state.config.browser.clone();
    let cache = if state.transport.is_none() {
        std::mem::take(&mut state.static_assets).into_browser_cache()
    } else {
        BTreeMap::new()
    };
    let mut bridge = Bridge {
        base: state.seed.clone(),
        state,
        endpoint,
        deadline,
        active,
        report: BrowserReport {
            profile: config.profile,
            status: "complete".into(),
            ..Default::default()
        },
        sequence: 0,
        sequence_offset: 0,
        depth: 0,
        cache,
        renderer_generation: None,
        restart_requested: false,
        dom_seen: BTreeSet::new(),
        advertisements: BTreeSet::new(),
        cancelled: false,
        halted: false,
        throttled: false,
        cadence: Instant::now(),
        journey: None,
    };
    if bridge.state.transport.is_some() {
        bridge.report.version = 3;
        bridge.note("Isolated role browser GET discovery; only the selected native session supplies credentials, browser-added headers and mutations are not forwarded");
    } else {
        bridge.note("Isolated anonymous browser GET discovery; cookies/authorization are not forwarded, forms are not submitted and injection verification is unassessed");
    }
    contexts::run(&mut bridge, &config, deadline);
    if bridge
        .report
        .events
        .iter()
        .any(|event| event.outcome == "cache_replay")
    {
        bridge.note(if bridge.state.transport.is_some() {"GET cache replay is confined to this role and generation and requires a live identity assertion"}else{"Identical anonymous GET responses were replayed only within this run; changing server state/session behavior is unassessed"});
    }
    if bridge.report.status != "complete" {
        limit(
            &mut bridge.state.report,
            "Browser exploration was bounded or incomplete; inspect browser state/event coverage",
        );
    }
    bridge.state.report.browser = Some(bridge.report);
}

#[cfg(test)]
mod static_asset_tests {
    use super::*;
    fn response() -> Response {
        Response {
            request_wire: Vec::new(),
            response_wire: Vec::new(),
            collected_bytes: 32,
            status: 200,
            headers: BTreeMap::from([
                ("content-type".into(), "application/javascript".into()),
                (
                    "cache-control".into(),
                    "public, max-age=300, immutable".into(),
                ),
            ]),
            ambiguous: BTreeSet::new(),
            cookies: vec![],
            body: b"globalThis.staticFixture=true;".to_vec(),
        }
    }
    #[test]
    fn only_fresh_explicitly_public_immutable_scripts_can_be_handed_off() {
        let mut value = response();
        let instant = Instant::now();
        assert_eq!(
            immutable_script_expiry(&value, 784111777, instant),
            Some(instant + Duration::from_secs(60))
        );
        value.headers.insert("age".into(), "299".into());
        assert_eq!(
            immutable_script_expiry(&value, 784111777, instant),
            Some(instant + Duration::from_secs(1))
        );
        value.headers.insert("age".into(), "300".into());
        assert!(immutable_script_expiry(&value, 784111777, instant).is_none());
        value.headers.remove("age");
        value
            .headers
            .insert("date".into(), "Sun, 06 Nov 1994 08:49:37 GMT".into());
        assert!(immutable_script_expiry(&value, 784112077, instant).is_none());
        for directives in [
            "public, max-age=300",
            "immutable, max-age=300",
            "public, immutable, max-age=0",
            "public, immutable, max-age=300, no-cache",
            "public, immutable, max-age=300, private",
            "public, immutable, max-age=300, no-store",
            "public, immutable, max-age=300, max-age=300",
        ] {
            let mut value = response();
            value
                .headers
                .insert("cache-control".into(), directives.into());
            assert!(
                immutable_script_expiry(&value, 0, instant).is_none(),
                "{directives}"
            );
        }
    }
    #[test]
    fn cookies_variants_credentials_redirects_encoding_and_ambiguity_prevent_handoff() {
        let instant = Instant::now();
        for name in [
            "set-cookie",
            "vary",
            "authorization",
            "location",
            "www-authenticate",
            "content-range",
        ] {
            let mut value = response();
            value.headers.insert(name.into(), "private-fixture".into());
            assert!(
                immutable_script_expiry(&value, 0, instant).is_none(),
                "{name}"
            );
        }
        let mut value = response();
        value.cookies.push("session=private-fixture".into());
        assert!(immutable_script_expiry(&value, 0, instant).is_none());
        let mut value = response();
        value.ambiguous.insert("content-type".into());
        assert!(immutable_script_expiry(&value, 0, instant).is_none());
        let mut value = response();
        value
            .headers
            .insert("content-encoding".into(), "gzip".into());
        assert!(immutable_script_expiry(&value, 0, instant).is_none());
        let mut value = response();
        value
            .headers
            .insert("content-type".into(), "application/json".into());
        assert!(immutable_script_expiry(&value, 0, instant).is_none());
        value = response();
        value.status = 302;
        assert!(immutable_script_expiry(&value, 0, instant).is_none());
    }
    #[test]
    fn handoff_has_byte_and_entry_caps_and_drops_expired_entries() {
        let mut cache = StaticAssets::default();
        for index in 0..super::super::super::javascript::MAX_SCRIPT_ASSETS + 1 {
            cache.remember(&format!("/script-{index}.js"), &response());
        }
        assert_eq!(
            cache.entries.len(),
            super::super::super::javascript::MAX_SCRIPT_ASSETS
        );
        let mut cache = StaticAssets::default();
        let mut large = response();
        large.body = vec![b';'; 1024 * 1024];
        for index in 0..5 {
            cache.remember(&format!("/large-{index}.js"), &large);
        }
        assert_eq!(cache.entries.len(), 4);
        assert_eq!(cache.bytes, STATIC_CACHE_BYTES);
        cache.entries.get_mut("/large-0.js").unwrap().expires_at =
            Some(Instant::now() - Duration::from_secs(1));
        let handed_off = cache.into_browser_cache();
        assert_eq!(handed_off.len(), 3);
        assert!(handed_off.keys().all(|(generation, _)| *generation == 0));
    }
}
