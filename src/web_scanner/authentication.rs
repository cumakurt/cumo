// SPDX-License-Identifier: AGPL-3.0-only
//! Public role evidence and one shared operation allowance across discovery contexts.
use super::*;
use crate::{
    native_http::WorkflowResponse,
    web_sessions::{Binding, Budget, CrawlAccess, Registry},
};
use std::time::{Duration, Instant};
mod allowances;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionEvidence {
    pub reference: SessionReference,
    pub initial_generation: u64,
    pub final_generation: u64,
    pub asserted_at: Option<u64>,
    pub state: String,
    pub reason: String,
}
impl SessionEvidence {
    fn empty(reference: &SessionReference, reason: &str) -> Self {
        Self {
            reference: reference.clone(),
            initial_generation: 0,
            final_generation: 0,
            asserted_at: None,
            state: "unassessed".into(),
            reason: reason.into(),
        }
    }
    pub(super) fn validate(&self) -> Result<(), String> {
        self.reference.validate()?;
        if !["observed", "unassessed", "limited", "unavailable"].contains(&self.state.as_str())
            || self.reason.len() > 300
            || self.reason.chars().any(char::is_control)
            || self.final_generation < self.initial_generation
            || self.final_generation > 9007199254740991
            || (self.initial_generation == 0) != (self.final_generation == 0)
            || (self.state == "observed"
                && (self.initial_generation == 0 || self.asserted_at.is_none()))
        {
            return Err("Invalid scoped session evidence".into());
        }
        Ok(())
    }
    pub(super) fn identity(&self, path_digest: &str, generation: u64) -> String {
        frontier::hash(&format!(
            "{}|{}|{generation}|{path_digest}",
            self.reference.id, self.reference.role
        ))
    }
}

pub struct RunRequest<'a> {
    pub endpoint: Endpoint<'a>,
    pub seed: &'a str,
    pub restricted: bool,
    pub proxy: &'a str,
    pub config: &'a Config,
}
pub(super) struct Accounting {
    pub requests: usize,
    pub bytes: usize,
    pub unknown: usize,
    pub maintenance_requests: usize,
    pub maintenance_bytes: usize,
}
pub(super) struct Collection {
    pub response: Result<WorkflowResponse, String>,
    pub accounting: Accounting,
    pub session: SessionEvidence,
}
pub(super) trait Transport {
    fn live(&self) -> bool;
    fn evidence(&self) -> SessionEvidence;
    fn fetch(
        &mut self,
        path: &str,
        kind: Kind,
        bound: usize,
        active: &mut dyn FnMut() -> bool,
    ) -> Collection;
    fn verify(&mut self, active: &mut dyn FnMut() -> bool) -> Collection;
    fn storage_script(&self, marker: &str) -> Result<Option<String>, String>;
    fn browser_cookies(&self) -> Result<Vec<serde_json::Value>, String>;
    fn journey(&self) -> Result<Option<crate::web_sessions::journey::Resolved>, String>;
}
struct RoleTransport<'a> {
    access: CrawlAccess,
    budget: Budget,
    evidence: SessionEvidence,
    observer: &'a dyn Fn(&Binding) -> bool,
    browser: bool,
}
impl Transport for RoleTransport<'_> {
    fn journey(&self) -> Result<Option<crate::web_sessions::journey::Resolved>, String> {
        if !self.live() {
            return Err("Session source or lifetime ended".into());
        }
        self.access.journey()
    }
    fn browser_cookies(&self) -> Result<Vec<serde_json::Value>, String> {
        if !self.live() {
            return Err("Session source or lifetime ended".into());
        }
        self.access.browser_cookies()
    }
    fn live(&self) -> bool {
        self.access.live() && (self.observer)(self.access.source())
    }
    fn evidence(&self) -> SessionEvidence {
        self.evidence.clone()
    }
    fn fetch(
        &mut self,
        path: &str,
        kind: Kind,
        bound: usize,
        active: &mut dyn FnMut() -> bool,
    ) -> Collection {
        self.perform(Some(path), kind, bound, active)
    }
    fn verify(&mut self, active: &mut dyn FnMut() -> bool) -> Collection {
        self.perform(None, Kind::Page, 32768, active)
    }
    fn storage_script(&self, marker: &str) -> Result<Option<String>, String> {
        if !(self.observer)(self.access.source()) {
            return Err("Session source observation is no longer live".into());
        }
        self.access.storage_script(marker)
    }
}
impl RoleTransport<'_> {
    fn perform(
        &mut self,
        path: Option<&str>,
        kind: Kind,
        bound: usize,
        active: &mut dyn FnMut() -> bool,
    ) -> Collection {
        let before = (
            self.budget.requests,
            self.budget.bytes,
            self.budget.unknown_bytes,
            self.budget.maintenance_requests,
            self.budget.maintenance_bytes,
        );
        let source = self.access.source().clone();
        let live = self.access.guard();
        let mut allowed = || live() && active() && live() && (self.observer)(&source);
        let budget_limited = if path.is_none() {
            !self.budget.can_maintain()
        } else {
            !matches!(kind, Kind::Robots | Kind::Sitemap) && !self.budget.can_collect(bound)
        };
        let response = if budget_limited {
            Err("Shared session budget cannot cover identity assertion and collection".into())
        } else if !self.access.live() || !allowed() {
            Err("Session reference or its source observation is no longer live".into())
        } else if let Some(path) = path {
            if matches!(kind, Kind::Robots | Kind::Sitemap) {
                self.budget.public_metadata(&source, path, &mut allowed)
            } else if self.browser {
                self.access
                    .browser_fetch(path, bound, &mut self.budget, &mut allowed)
            } else {
                self.access
                    .fetch(path, bound, &mut self.budget, &mut allowed)
            }
        } else {
            self.access.verify(&mut self.budget, &mut allowed)
        };
        let generation_changed = self.evidence.final_generation != self.access.generation();
        self.evidence.final_generation = self.access.generation();
        if generation_changed {
            self.evidence.asserted_at = self.access.asserted_at();
        }
        if response.is_ok() && !matches!(kind, Kind::Robots | Kind::Sitemap) {
            self.evidence.asserted_at = self.access.asserted_at();
            self.evidence.state = "observed".into();
            self.evidence.reason = "Explicit identity assertion and scoped GET observed".into();
        } else if let Err(reason) = &response {
            self.evidence.state = if generation_changed {
                "unassessed"
            } else if budget_limited {
                "limited"
            } else {
                "unavailable"
            }
            .into();
            self.evidence.reason = reason.clone();
        }
        Collection {
            response,
            accounting: Accounting {
                requests: self.budget.requests - before.0,
                bytes: self.budget.bytes - before.1,
                unknown: self.budget.unknown_bytes - before.2,
                maintenance_requests: self.budget.maintenance_requests - before.3,
                maintenance_bytes: self.budget.maintenance_bytes - before.4,
            },
            session: self.evidence.clone(),
        }
    }
}
/// Anonymous baseline and selected roles share the configured counters and deadline.
pub fn run_contexts(
    request: RunRequest<'_>,
    registry: &Registry,
    observer: &dyn Fn(&Binding) -> bool,
    active: &mut dyn FnMut() -> bool,
) -> Vec<Report> {
    if request.config.sessions.is_empty() {
        return vec![engine::run(
            request.endpoint,
            request.seed,
            request.restricted,
            request.proxy,
            request.config,
            active,
        )];
    }
    if request.config.validate().is_err() || !request.restricted {
        let mut report = engine::initial_report(
            request.endpoint,
            request.seed,
            request.restricted,
            request.config,
        );
        report.status = "unassessed".into();
        limit(
            &mut report,
            "Session discovery requires valid settings and an explicitly scoped URL",
        );
        return vec![report];
    }
    let deadline = Instant::now() + Duration::from_secs(request.config.max_seconds.min(30));
    let mut used = (0usize, 0usize, 0usize, 0usize);
    let mut reports = Vec::new();
    let mut origin_throttled = false;
    let mut used_browser = (0usize, 0usize, 0usize, 0u64);
    let phases = 1 + request.config.sessions.len();
    let workflow = request.config.browser.enabled
        && request.config.browser.profile == browser::Profile::Workflow;
    let allowances = workflow.then(|| allowances::Plan::new(request.config, registry.list()));
    for index in 0..phases {
        let reference = index
            .checked_sub(1)
            .and_then(|n| request.config.sessions.get(n));
        let mut config = request.config.clone();
        config.sessions.clear();
        config.resume = None;
        let count = phases - index;
        let requests = request.config.max_requests.saturating_sub(used.0);
        let bytes = request.config.max_bytes.saturating_sub(used.1 + used.2);
        let pages = request.config.max_pages.saturating_sub(used.3);
        let quota = allowances.as_ref().map_or(requests / count, |plan| {
            plan.share(requests, index, |need| need.requests)
        });
        let mut empty =
            engine::initial_report(request.endpoint, request.seed, request.restricted, &config);
        if let Some(reference) = reference {
            empty.version = 5;
            empty.session = Some(SessionEvidence::empty(reference, "Role discovery pending"));
        }
        if reference.is_some()
            && let Some(reason) = allowances
                .as_ref()
                .and_then(|plan| plan.metadata_error.as_ref())
        {
            empty.status = "unassessed".into();
            if let Some(session) = &mut empty.session {
                session.state = "unavailable".into();
                session.reason = reason.clone();
            }
            reports.push(empty);
            continue;
        }
        if origin_throttled {
            empty.status = "unassessed".into();
            let reason = "Origin throttled or unavailable; remaining role contexts were deferred";
            limit(&mut empty, reason);
            if let Some(session) = &mut empty.session {
                session.state = "limited".into();
                session.reason = reason.into();
            }
            reports.push(empty);
            continue;
        }
        if request.config.validate().is_err()
            || quota < if reference.is_some() { 2 } else { 1 }
            || bytes < if reference.is_some() { 65536 } else { 32768 }
            || pages == 0
            || Instant::now() >= deadline
            || !active()
            || (config.browser.enabled
                && (request
                    .config
                    .browser
                    .max_states
                    .saturating_sub(used_browser.0)
                    < count
                    || request
                        .config
                        .browser
                        .max_events
                        .saturating_sub(used_browser.2)
                        < 16 * count
                    || (request.config.browser.max_cpu_seconds * 1000)
                        .saturating_sub(used_browser.3)
                        < 1000 * count as u64))
        {
            empty.status = "unassessed".into();
            limit(
                &mut empty,
                "Shared role budget, scope or configuration did not permit this context",
            );
            if let Some(session) = &mut empty.session {
                session.state = "limited".into();
                session.reason =
                    "Shared budget/deadline or cancellation prevented this role context".into();
            }
            reports.push(empty);
            continue;
        }
        config.max_requests = quota;
        config.max_pages = allowances
            .as_ref()
            .map_or(pages / count, |plan| {
                plan.share(pages, index, |need| need.pages)
            })
            .max(1)
            .min(quota);
        config.max_bytes = bytes;
        if config.browser.enabled {
            let states = request.config.browser.max_states - used_browser.0;
            let interactions = request
                .config
                .browser
                .max_interactions
                .saturating_sub(used_browser.1);
            config.browser.max_states = allowances.as_ref().map_or(states / count, |plan| {
                plan.share(states, index, |need| need.states)
            });
            config.browser.max_interactions =
                allowances.as_ref().map_or(interactions / count, |plan| {
                    plan.share(interactions, index, |need| need.interactions)
                });
            config.browser.max_events =
                (request.config.browser.max_events - used_browser.2) / count;
            config.browser.max_cpu_seconds = (request.config.browser.max_cpu_seconds * 1000
                - used_browser.3)
                / count as u64
                / 1000;
        }
        let report = if let Some(reference) = reference {
            let root = scope::Scope::new(
                request.endpoint.host,
                request.endpoint.address.port(),
                request.endpoint.tls,
                request.seed,
                request.restricted,
            )
            .map(|scope| scope.root);
            match root
                .as_deref()
                .ok_or("Unsupported session crawl scope".to_string())
                .and_then(|root| {
                    registry.crawl_access(reference, request.endpoint, root, &|path| {
                        policy::allows(request.config, path)
                    })
                }) {
                Ok(access) => {
                    let mut evidence = SessionEvidence::empty(reference, "Role discovery pending");
                    evidence.initial_generation = access.generation();
                    evidence.final_generation = access.generation();
                    let role_deadline = access.deadline(deadline);
                    let mut transport = RoleTransport {
                        access,
                        budget: Budget::crawl(quota, bytes, role_deadline),
                        evidence,
                        observer,
                        browser: config.browser.enabled,
                    };
                    let report = engine::run_with_runtime(
                        request.endpoint,
                        request.seed,
                        request.restricted,
                        request.proxy,
                        &config,
                        active,
                        engine::Runtime {
                            deadline: role_deadline,
                            transport: Some(&mut transport),
                            account_collected_bytes: true,
                        },
                    );
                    origin_throttled = transport.budget.is_throttled();
                    report
                }
                Err(reason) => {
                    empty.status = "unassessed".into();
                    if let Some(session) = &mut empty.session {
                        session.state = "unavailable".into();
                        session.reason = reason;
                    }
                    empty
                }
            }
        } else {
            engine::run_with_runtime(
                request.endpoint,
                request.seed,
                request.restricted,
                request.proxy,
                &config,
                active,
                engine::Runtime {
                    deadline,
                    transport: None,
                    account_collected_bytes: true,
                },
            )
        };
        origin_throttled |= report
            .pages
            .iter()
            .any(|page| matches!(page.status, 429 | 503));
        used.0 += report.requests;
        used.1 += report.bytes;
        used.2 += report.coverage.unknown_body_reserve;
        used.3 += report.pages.len();
        if let Some(browser) = &report.browser {
            used_browser.0 += browser.states.len();
            used_browser.1 += browser.interactions;
            used_browser.2 += browser.events.len();
            used_browser.3 += browser.cpu_ms;
        }
        reports.push(report);
    }
    reports
}
