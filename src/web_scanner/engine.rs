// SPDX-License-Identifier: AGPL-3.0-only
mod browser;
use super::authentication::{Collection, Transport};
use super::command::{
    CandidateObservation as CommandCandidate, Command, Observation as CommandObservation,
};
use super::crlf::{CandidateObservation as CrlfCandidate, Crlf, Observation as CrlfObservation};
use super::ldap::{
    CandidateObservation as LdapCandidate, Ldap, Observation as LdapObservation, Round as LdapRound,
};
use super::markup::{
    CandidateObservation as MarkupCandidate, Markup, Observation as MarkupObservation,
};
use super::nosql::{
    CandidateObservation as NoSqlCandidate, NoSql, Observation as NoSqlObservation,
};
use super::redirect::{
    CandidateObservation as RedirectCandidate, Observation as RedirectObservation, Redirect,
};
use super::sql::{CandidateObservation as SqlCandidate, Observation as SqlObservation, Sql};
use super::sql_diff::{
    CandidateObservation as SqlDiffCandidate, Family as SqlDiffFamily,
    Observation as SqlDiffObservation, Round as SqlDiffRound,
};
use super::ssrf::{CandidateObservation as SsrfCandidate, Observation as SsrfObservation, Ssrf};
use super::stored_xss::{
    CandidateObservation as StoredCandidate, Observation as StoredObservation, Restoration,
    StoredXss, TestObservation as StoredTest, WriteObservation as StoredWrite,
};
use super::template::{
    CandidateObservation as TemplateCandidate, Observation as TemplateObservation, Template,
};
use super::traversal::{
    CandidateObservation as TraversalCandidate, Observation as TraversalObservation, Traversal,
};
use super::verification::{CandidateObservation, Observation, Row, Verification};
use super::xpath::{
    CandidateObservation as XpathCandidate, Observation as XpathObservation, Round as XpathRound,
    Xpath,
};
use super::xss::{CandidateObservation as XssCandidate, Observation as XssObservation, Xss};
use super::xxe::{CandidateObservation as XxeCandidate, Observation as XxeObservation, Xxe};
use super::{discovery::Robots, *};
use crate::native_http::WorkflowResponse as Response;
use std::collections::{BTreeSet, VecDeque};
use std::time::{Duration, Instant};
pub(super) struct Runtime<'a> {
    pub deadline: Instant,
    pub transport: Option<&'a mut dyn Transport>,
    pub account_collected_bytes: bool,
}

// Deferred API routes and robots exclusions must not leave unused responses in
// the batch cache, which would suppress every subsequent parallel batch.
fn prefetch_candidate(job: &Job, robots: Option<&Robots>) -> bool {
    job.kind == Kind::Page
        && job.attempt == 0
        && job.source != "api"
        && robots.is_none_or(|policy| policy.allows(&job.path))
}

#[cfg(test)]
mod prefetch_selection_tests {
    use super::*;
    #[test]
    fn excluded_routes_cannot_poison_the_parallel_batch_cache() {
        let robots = Robots::parse(b"User-agent: *\nDisallow: /private\n").unwrap();
        assert!(!prefetch_candidate(
            &Job::new("/private".into(), 1, "link", Kind::Page),
            Some(&robots)
        ));
        assert!(!prefetch_candidate(
            &Job::new("/api/items".into(), 1, "api", Kind::Page),
            None
        ));
        assert!(prefetch_candidate(
            &Job::new("/public".into(), 1, "link", Kind::Page),
            Some(&robots)
        ));
        let mut retry = Job::new("/public".into(), 1, "link", Kind::Page);
        retry.attempt = 1;
        assert!(!prefetch_candidate(&retry, None));
    }
}

// A full-site crawl may discover an unbounded sequence of new routes. Schedule
// checks on newly observed insertion points without waiting for frontier exhaustion.
fn fresh_candidates(
    eligible: BTreeSet<(String, String)>,
    seen: &mut BTreeSet<(String, String)>,
) -> BTreeSet<(String, String)> {
    eligible
        .into_iter()
        .filter(|candidate| seen.insert(candidate.clone()))
        .collect()
}

macro_rules! append_section {
    ($slot:expr, $next:expr $(, $confirmed:ident)?) => {{
        let next = $next;
        if let Some(previous) = &mut $slot {
            previous.candidates += next.candidates;
            previous.evaluated += next.evaluated;
            previous.omitted += next.omitted;
            $(previous.$confirmed += next.$confirmed;)?
            previous.rows.extend(next.rows);
        } else {
            $slot = Some(next);
        }
    }};
}

struct State<'a> {
    declared_checks_done: bool,
    script_assets: BTreeSet<String>,
    static_assets: browser::StaticAssets,
    verified_surface_count: usize,
    checked_inputs: std::collections::BTreeMap<&'static str, BTreeSet<(String, String)>>,
    live: Option<crate::scan_runtime::web_progress::Observer>,
    config: &'a Config,
    scope: scope::Scope,
    origin_scope: scope::Scope,
    seed: String,
    frontier: Frontier,
    report: Report,
    robots: Option<Robots>,
    robots_blocked: bool,
    controls: Vec<(u16, String, String)>,
    control_generation: u64,
    sitemap_jobs: usize,
    prefetched: std::collections::BTreeMap<String, Result<Response, crate::native_wire::Error>>,
    render_queue: VecDeque<Job>,
    collecting_static: bool,
    api: inventory::Tracker,
    transport: Option<&'a mut dyn Transport>,
}
impl State<'_> {
    fn verify_discovered(
        &mut self,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
    ) {
        let inventory = if self.config.full_site {
            let inventory = std::mem::take(&mut self.report.surfaces);
            let start = self.verified_surface_count.min(inventory.len());
            self.report.surfaces = inventory[start..].to_vec();
            self.verified_surface_count = inventory.len();
            Some(inventory)
        } else {
            None
        };
        self.live_phase("detection");
        self.verify_phase(
            super::rules::Phase::DiscoveredInput,
            endpoint,
            deadline,
            active,
        );
        if let Some(inventory) = inventory {
            self.report.surfaces = inventory;
        }
        self.live_check(None);
    }

    fn verify_declared(
        &mut self,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
    ) {
        if self.declared_checks_done {
            return;
        }
        self.declared_checks_done = true;
        self.verify_phase(
            super::rules::Phase::DeclaredFixture,
            endpoint,
            deadline,
            active,
        );
        self.live_check(None);
    }

    fn verify_phase(
        &mut self,
        phase: super::rules::Phase,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
    ) {
        use super::rules::Detector;
        for detector in Detector::ALL {
            if detector.phase() != phase
                || !detector.runnable(self.config, self.transport.is_some())
            {
                continue;
            }
            self.live_check(Some(detector.live_id()));
            match detector {
                Detector::Reflection => self.verify(endpoint, deadline, active),
                Detector::Markup => self.verify_markup(endpoint, deadline, active),
                Detector::Sql => self.verify_sql(endpoint, deadline, active),
                Detector::SqlBoolean => {
                    self.verify_sql_diff_family(endpoint, SqlDiffFamily::Boolean, deadline, active)
                }
                Detector::SqlTiming => {
                    self.verify_sql_diff_family(endpoint, SqlDiffFamily::Timing, deadline, active)
                }
                Detector::Traversal => self.verify_traversal(endpoint, deadline, active),
                Detector::Template => self.verify_template(endpoint, deadline, active),
                Detector::Nosql => self.verify_nosql(endpoint, deadline, active),
                Detector::Ssrf => self.verify_ssrf(endpoint, deadline, active),
                Detector::XssExecution => self.verify_xss(endpoint, deadline, active),
                Detector::Command => self.verify_command(endpoint, deadline, active),
                Detector::Crlf => self.verify_crlf(endpoint, deadline, active),
                Detector::Redirect => self.verify_redirect(endpoint, deadline, active),
                Detector::Ldap => self.verify_ldap(endpoint, deadline, active),
                Detector::Xpath => self.verify_xpath(endpoint, deadline, active),
                Detector::Xxe => self.verify_xxe(endpoint, deadline, active),
                Detector::StoredXss => self.verify_stored_xss(endpoint, deadline, active),
            }
            self.publish_live();
        }
    }

    fn publish_live(&self) {
        if let Some(live) = &self.live {
            live.publish(&self.report, self.frontier.queue.len());
        }
    }
    fn live_check(&mut self, family: Option<&'static str>) {
        if let Some(live) = &mut self.live {
            live.active_check(family);
        }
        self.publish_live();
    }
    fn live_phase(&mut self, phase: &'static str) {
        if let Some(live) = &mut self.live {
            live.phase(phase);
        }
        self.publish_live();
    }

    fn generation(&self, kind: Kind) -> u64 {
        if matches!(kind, Kind::Robots | Kind::Sitemap) {
            0
        } else {
            self.report
                .session
                .as_ref()
                .map_or(0, |s| s.final_generation)
        }
    }
    fn identity(&self, path: &str, kind: Kind) -> String {
        if let Some(session) = &self.report.session
            && self.generation(kind) > 0
        {
            session.identity(&frontier::hash(path), self.generation(kind))
        } else if kind == Kind::Control {
            frontier::hash(path)
        } else {
            policy::identity(path, self.config)
        }
    }
    fn prefetch(
        &mut self,
        first: &Job,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
    ) {
        if !self.config.full_site
            || self.transport.is_some()
            || first.kind != Kind::Page
            || first.attempt > 0
            || !self.prefetched.is_empty()
            || !active()
        {
            return;
        }
        let pacing = crate::scan_runtime::live::current();
        let parallel = pacing
            .as_ref()
            .map_or(4, |control| control.concurrency())
            .clamp(1, 64);
        let mut paths = vec![first.path.clone()];
        paths.extend(
            self.frontier
                .queue
                .iter()
                .filter(|job| prefetch_candidate(job, self.robots.as_ref()))
                .take(parallel - 1)
                .map(|job| job.path.clone()),
        );
        let cancelled = std::sync::atomic::AtomicBool::new(false);
        let responses = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for path in paths {
                let pacing = pacing.clone();
                let cancelled = &cancelled;
                handles.push(scope.spawn(move || {
                    let _pacing = crate::scan_runtime::live::enter(pacing);
                    // Prefetch is the discovery fetch for full-site crawls, so it must
                    // share the serial crawl's tolerance for a response body that ends
                    // before its declared Content-Length. Strict asset framing would
                    // cache a transport error and permanently miss the page.
                    let response = crate::native_http::crawl_resource(
                        endpoint,
                        &path,
                        1024 * 1024,
                        deadline,
                        &mut || !cancelled.load(std::sync::atomic::Ordering::Acquire),
                    );
                    (path, response)
                }));
            }
            while handles.iter().any(|handle| !handle.is_finished()) {
                if !active() {
                    cancelled.store(true, std::sync::atomic::Ordering::Release);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            handles
                .into_iter()
                .map(|handle| handle.join())
                .collect::<Vec<_>>()
        });
        for response in responses {
            match response {
                Ok((path, response)) => {
                    self.report.requests += 1;
                    if response.is_err() {
                        self.report.coverage.failures += 1;
                        self.report.coverage.unknown_body_reserve += 1064960;
                    }
                    if let Ok(response) = &response
                        && self.config.retain_http_evidence
                    {
                        super::http_evidence::record(&mut self.report, &path, response);
                    }
                    self.prefetched.insert(path, response);
                }
                Err(_) => limit(
                    &mut self.report,
                    "A web fetch worker exited unexpectedly; affected work remains unassessed",
                ),
            }
        }
    }
    fn collect(
        &mut self,
        endpoint: Endpoint<'_>,
        job: &Job,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
    ) -> Result<Response, String> {
        if let Some(response) = self.prefetched.remove(&job.path) {
            return response.map_err(|error| error.reason().to_string());
        }
        if let Some(transport) = &mut self.transport {
            let result = transport.fetch(&job.path, job.kind, 32768, active);
            let response = self.apply_collection(result)?;
            if self.config.retain_http_evidence {
                super::http_evidence::record(&mut self.report, &job.path, &response);
            }
            Ok(response)
        } else {
            self.report.requests += 1;
            fetch_resource(
                &mut self.report,
                self.config,
                endpoint,
                &job.path,
                job.kind,
                deadline,
                active,
            )
            .map_err(|_| {
                self.report.coverage.unknown_body_reserve += if self.config.full_site {
                    1064960
                } else {
                    32768
                };
                "HTTP collection failed".into()
            })
        }
    }
    fn apply_collection(&mut self, result: Collection) -> Result<Response, String> {
        let a = result.accounting;
        self.report.session = Some(result.session);
        self.report.requests += a.requests;
        self.report.bytes += a.maintenance_bytes;
        self.report.coverage.maintenance_requests += a.maintenance_requests;
        self.report.coverage.maintenance_bytes += a.maintenance_bytes;
        self.report.coverage.unknown_body_reserve += a.unknown;
        if result.response.is_err() {
            let discarded = a.bytes - a.maintenance_bytes;
            self.report.bytes += discarded;
            self.report.coverage.discarded_bytes += discarded;
        }
        result.response
    }
    fn catalog(&mut self, catalog: contracts::Catalog, depth: u8) {
        limit(
            &mut self.report,
            "API declarations are inventory; authenticated access and protocol execution remain unassessed",
        );
        let candidates = if self.report.session.is_some() {
            self.api.ingest_context(
                catalog,
                self.config,
                &self.scope,
                &mut self.report.api,
                true,
            )
        } else {
            self.api
                .ingest(catalog, self.config, &self.scope, &mut self.report.api)
        };
        for path in candidates {
            self.offer("/", &path, depth, "api", Kind::Page);
            let queued = self.frontier.queue.iter().any(|job| job.path == path);
            if let Some(page) = self.report.pages.iter().find(|page| {
                page.identity_hash == self.identity(&path, Kind::Page)
                    && page.path == policy::display(&path, self.config, false)
                    && page.kind == Kind::Page
                    && page.query_names.is_empty()
            }) {
                self.api.update_generation(
                    &mut self.report.api,
                    &path,
                    "response_observed",
                    "response_only",
                    Some(page.status),
                    page.session_generation,
                );
            } else {
                self.api.update(
                    &mut self.report.api,
                    &path,
                    if queued { "queued" } else { "not_assessed" },
                    if queued {
                        "eligible_get"
                    } else {
                        "frontier_or_budget"
                    },
                    None,
                );
            }
        }
    }

    fn offer(&mut self, base: &str, reference: &str, depth: u8, source: &str, kind: Kind) {
        if scope::has_session_path_parameter(reference) {
            self.report.coverage.candidates += 1;
            self.report.coverage.rejected_policy += 1;
            return;
        }
        let next = if kind == Kind::Sitemap {
            self.origin_scope
                .resolve_for_coverage(base, reference, self.config.full_site)
        } else {
            self.scope
                .resolve_for_coverage(base, reference, self.config.full_site)
        };
        let Some(next) = next else {
            suggestions::record(&mut self.report, self.config, base, reference, source);
            self.report.coverage.candidates += 1;
            self.report.coverage.rejected_scope += 1;
            return;
        };
        if kind == Kind::Page && policy::allows(self.config, &next) {
            let (inputs, insertions) = super::checks::inventory_for_coverage(
                next.split_once('?')
                    .map(|(_, q)| scope::names(q))
                    .unwrap_or_default()
                    .into_iter()
                    .map(|name| (name, super::Placement::Query)),
                self.config.full_site,
            );
            record(
                &mut self.report,
                Surface {
                    path: policy::display(&next, self.config, false),
                    source: source.into(),
                    method: "GET".into(),
                    inputs,
                    insertions,
                    password: false,
                },
            );
        }
        if !self.config.full_site
            && kind == Kind::Sitemap
            && self.sitemap_jobs >= 4
            && !self.frontier.seen.contains(&frontier::hash(&next))
        {
            self.report.coverage.candidates += 1;
            self.report.coverage.frontier_limited += 1;
            limit(&mut self.report, "Sitemap document limit reached");
            return;
        }
        let before = self.frontier.queue.len();
        self.frontier.offer(
            next,
            depth,
            source,
            kind,
            self.config,
            &mut self.report.coverage,
        );
        if kind == Kind::Sitemap && self.frontier.queue.len() > before {
            self.sitemap_jobs += 1;
        }
    }
    fn prefix(&mut self, path: String, kind: Kind) -> Option<Job> {
        self.report.coverage.candidates += 1;
        if !policy::allows(self.config, &path) {
            self.report.coverage.rejected_policy += 1;
            return None;
        }
        self.report.coverage.admitted += 1;
        // Metadata jobs are queued outside the frontier. Mark the path so the
        // built-in directory corpus cannot re-admit `/robots.txt` or
        // `/sitemap.xml` as an ordinary page and create a duplicate page identity.
        self.frontier.seen.insert(frontier::hash(&path));
        Some(Job::new(path, 0, "seed", kind))
    }
    fn consume(&mut self, job: &Job, response: Response) {
        if self.collecting_static
            && self.config.browser.enabled
            && self.transport.is_none()
            && job.kind == Kind::Asset
            && job.source == "script"
        {
            self.static_assets.remember(&job.path, &response);
        }
        let body_complete = !response.ambiguous.contains("content-encoding")
            && response
                .headers
                .get("content-encoding")
                .is_none_or(|v| v.eq_ignore_ascii_case("identity"));
        if !body_complete {
            if self.report.version < 4 {
                self.report.coverage.unknown_body_reserve += 32768;
            }
            limit(
                &mut self.report,
                "Encoded or ambiguous response bodies were not decoded; content analysis is unassessed",
            );
        }
        let media = response
            .headers
            .get("content-type")
            .filter(|_| !response.ambiguous.contains("content-type"))
            .map(|s| {
                s.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase()
            })
            .filter(|s| s.len() <= 100)
            .unwrap_or_default();
        if self.collecting_static
            && self.config.browser.enabled
            && job.kind == Kind::Page
            && (200..300).contains(&response.status)
            && media == "text/html"
        {
            self.render_queue.push_back(job.clone());
        }
        if media.is_empty() {
            limit(
                &mut self.report,
                "Missing or ambiguous Content-Type prevented content classification",
            );
        }
        let signature = (
            response.status,
            media.clone(),
            crate::operations::hash(&response.body),
        );
        let catch_all = job.kind == Kind::Page
            && self.control_generation == self.generation(job.kind)
            && job.path != self.seed
            && body_complete
            && !response.body.is_empty()
            && self.controls.len() == 2
            && self.controls[0] == self.controls[1]
            && signature == self.controls[0];
        if catch_all {
            self.report.coverage.soft404_candidates += 1;
            limit(
                &mut self.report,
                "A response matched two missing-path controls; catch-all candidate, not proof of a missing or vulnerable route",
            );
        }
        let mut checks = if job.kind == Kind::Page && !catch_all && response.status < 400 {
            crate::native_http_resources::passive_checks(
                &response,
                self.scope.origin.starts_with("https:"),
                self.report.session.is_some(),
            )
        } else {
            vec![]
        };
        if job.kind == Kind::Page && !catch_all {
            checks.extend(super::modern::evaluate(
                &response,
                body_complete,
                self.report.session.is_none(),
            ));
            checks.extend(super::passive::evaluate(
                &job.path,
                &response,
                body_complete,
                self.report.session.is_none(),
            ));
            if let Some(row) = super::passive::mixed_content(
                &response,
                body_complete,
                self.scope.origin.starts_with("https:"),
            ) {
                checks.push(row);
            }
            if let Some(row) = super::passive::mixed_stylesheet(
                &response,
                body_complete,
                self.scope.origin.starts_with("https:"),
            ) {
                checks.push(row);
            }
            checks.extend(super::exposure::evaluate(
                &job.path,
                &response,
                body_complete,
                self.report.session.is_none(),
            ));
        }
        let selected = policy::display(&job.path, self.config, false);
        if job.kind == Kind::Control {
            let generation = self.generation(job.kind);
            if self.control_generation != generation {
                self.controls.clear();
                self.control_generation = generation;
            }
            if body_complete
                && response.status == 200
                && media == "text/html"
                && !response.body.is_empty()
            {
                self.controls.push(signature.clone());
            }
        } else if job.kind == Kind::Robots {
            if response.status == 200 && body_complete {
                if let Some(robots) = Robots::parse(&response.body) {
                    if self.config.discover_sitemap {
                        for url in &robots.sitemaps {
                            self.offer(&job.path, url, 0, "sitemap", Kind::Sitemap);
                        }
                    }
                    if !self.config.full_site {
                        self.robots = Some(robots);
                    }
                } else {
                    self.robots_blocked = !self.config.full_site;
                    self.report.coverage.unsupported_documents += 1;
                    limit(
                        &mut self.report,
                        "Unsupported robots policy; application navigation stopped without assuming permission",
                    );
                }
            } else if matches!(response.status, 404 | 410) {
                self.robots = Some(Robots::default());
            } else {
                self.robots_blocked = !self.config.full_site;
                limit(
                    &mut self.report,
                    "Robots policy unavailable, redirected or inaccessible; application navigation stopped",
                );
            }
        } else if job.kind == Kind::Sitemap {
            self.report.coverage.sitemaps += 1;
            if response.status == 200 && body_complete {
                if let Some(map) =
                    discovery::sitemap_for_coverage(&response.body, self.config.full_site)
                {
                    for url in map.locations {
                        self.offer(
                            &job.path,
                            &url,
                            if map.index { 0 } else { 1 },
                            "sitemap",
                            if map.index { Kind::Sitemap } else { Kind::Page },
                        );
                    }
                } else {
                    self.report.coverage.unsupported_documents += 1;
                    limit(
                        &mut self.report,
                        "Unsupported sitemap XML; no advertised location was inferred",
                    );
                }
            } else {
                limit(
                    &mut self.report,
                    "Sitemap did not return complete supported content",
                );
            }
        } else if !catch_all && job.kind == Kind::Page {
            if let Some((_, query)) = job.path.split_once('?') {
                let (inputs, insertions) = super::checks::inventory_for_coverage(
                    scope::names(query)
                        .into_iter()
                        .map(|name| (name, super::Placement::Query)),
                    self.config.full_site,
                );
                record(
                    &mut self.report,
                    Surface {
                        path: selected.clone(),
                        source: job.source.clone(),
                        method: "GET".into(),
                        inputs,
                        insertions,
                        password: false,
                    },
                );
            }
            if (300..400).contains(&response.status) {
                if let Some(location) = response
                    .headers
                    .get("location")
                    .filter(|_| !response.ambiguous.contains("location"))
                {
                    self.offer(
                        &job.path,
                        location,
                        job.depth.saturating_add(1),
                        "link",
                        Kind::Page,
                    );
                } else {
                    limit(
                        &mut self.report,
                        "Redirect without an unambiguous Location was not followed",
                    );
                }
            }
            if body_complete && (200..300).contains(&response.status) && media == "text/html" {
                if let Some(document) =
                    surface::parse_for_coverage(&response.body, self.config.full_site)
                {
                    for reference in document.script_sources {
                        let Some(path) = self.scope.resolve_for_coverage(
                            &job.path,
                            &reference,
                            self.config.full_site,
                        ) else {
                            self.report.coverage.candidates += 1;
                            self.report.coverage.rejected_scope += 1;
                            continue;
                        };
                        if self.script_assets.contains(&path) {
                            continue;
                        }
                        if self.script_assets.len() >= super::javascript::MAX_SCRIPT_ASSETS {
                            limit(
                                &mut self.report,
                                "Static JavaScript asset limit reached; remaining bundles unassessed",
                            );
                            break;
                        }
                        self.script_assets.insert(path);
                        self.offer(
                            &job.path,
                            &reference,
                            job.depth.saturating_add(1),
                            "script",
                            Kind::Asset,
                        );
                    }
                    if document.omitted_script_sources > 0 {
                        limit(
                            &mut self.report,
                            "HTML script-source limit reached; remaining bundles unassessed",
                        );
                    }
                    for reference in document.links {
                        self.offer(
                            &job.path,
                            &reference,
                            job.depth.saturating_add(1),
                            "link",
                            Kind::Page,
                        );
                    }
                    for reference in document.pagination {
                        self.offer(
                            &job.path,
                            &reference,
                            job.depth.saturating_add(1),
                            "pagination",
                            Kind::Page,
                        );
                    }
                    let (mut post_forms, mut forms_without_token) = (0usize, 0usize);
                    for form in document.forms {
                        let state_changing =
                            ["POST", "PUT", "PATCH", "DELETE"].contains(&form.method.as_str());
                        let has_token = form
                            .fields
                            .iter()
                            .any(|field| super::passive::token_field(field));
                        if state_changing {
                            post_forms += 1;
                            if !has_token {
                                forms_without_token += 1;
                            }
                        }
                        if let Some(action) = self.scope.resolve_for_coverage(
                            &job.path,
                            &form.action,
                            self.config.full_site,
                        ) {
                            let query = action
                                .split_once('?')
                                .map(|(_, query)| scope::names(query))
                                .unwrap_or_default();
                            let (inputs, insertions) = super::checks::inventory_for_coverage(
                                form.fields
                                    .iter()
                                    .cloned()
                                    .map(|name| (name, super::Placement::Form))
                                    .chain(
                                        query
                                            .into_iter()
                                            .map(|name| (name, super::Placement::Query)),
                                    ),
                                self.config.full_site,
                            );
                            if policy::allows(self.config, &action) {
                                record(
                                    &mut self.report,
                                    Surface {
                                        path: policy::display(&action, self.config, false),
                                        source: "form".into(),
                                        method: if ["GET", "POST"].contains(&form.method.as_str()) {
                                            form.method
                                        } else {
                                            "OTHER".into()
                                        },
                                        inputs,
                                        insertions,
                                        password: form.password,
                                    },
                                );
                            }
                        } else {
                            self.report.coverage.rejected_scope += 1;
                            self.report.coverage.candidates += 1;
                        }
                    }
                    if let Some(row) =
                        super::passive::form_token_absence(post_forms, forms_without_token)
                    {
                        checks.push(row);
                    }
                    for (source, count) in [
                        ("script", document.scripts),
                        ("websocket", document.websocket_hints),
                    ] {
                        if count > 0 {
                            record(
                                &mut self.report,
                                Surface {
                                    path: selected.clone(),
                                    source: source.into(),
                                    method: "OTHER".into(),
                                    inputs: vec![],
                                    insertions: vec![],
                                    password: false,
                                },
                            );
                        }
                    }
                    if document.scripts > 0 {
                        limit(
                            &mut self.report,
                            if self.config.browser.enabled {
                                "Browser execution covers only collected states; advertised scripts do not establish complete application coverage"
                            } else {
                                "JavaScript was advertised; script execution and browser-only routes are unassessed"
                            },
                        );
                    }
                } else {
                    self.report.coverage.unsupported_documents += 1;
                    limit(
                        &mut self.report,
                        "Ambiguous, unsupported or oversized HTML prevented surface extraction",
                    );
                }
            } else if body_complete && media == "application/xhtml+xml" {
                self.report.coverage.unsupported_documents += 1;
                limit(
                    &mut self.report,
                    "XHTML parsing is not implemented; response was not traversed",
                );
            }
            if body_complete
                && response.body.len() > 32768
                && (media == "application/json"
                    || media.ends_with("+json")
                    || [
                        "application/xml",
                        "text/xml",
                        "application/wsdl+xml",
                        "application/graphql",
                        "application/graphql-schema",
                    ]
                    .contains(&media.as_str()))
            {
                self.report.coverage.unsupported_documents += 1;
                limit(
                    &mut self.report,
                    "Structured response exceeded the 32 KiB API contract parser budget; operation inventory for that response is unassessed",
                );
            }
            if body_complete
                && (200..300).contains(&response.status)
                && let Some(result) =
                    contracts::detect(&response.body, &scope::location(&job.path), &media)
            {
                match result {
                    Ok(catalog) => {
                        record(
                            &mut self.report,
                            Surface {
                                path: selected.clone(),
                                source: if catalog.dialect.starts_with("openapi") {
                                    "openapi"
                                } else if catalog.dialect.starts_with("graphql") {
                                    "graphql"
                                } else {
                                    "api"
                                }
                                .into(),
                                method: "GET".into(),
                                inputs: vec![],
                                insertions: vec![],
                                password: false,
                            },
                        );
                        self.catalog(catalog, job.depth.saturating_add(1));
                    }
                    Err(_) => {
                        self.report.coverage.unsupported_documents += 1;
                        limit(
                            &mut self.report,
                            "Unsupported or ambiguous API contract; no operation was inferred or executed",
                        );
                    }
                }
            }
        }
        if job.kind == Kind::Asset
            && body_complete
            && (200..300).contains(&response.status)
            && [
                "application/javascript",
                "text/javascript",
                "application/ecmascript",
                "text/ecmascript",
            ]
            .contains(&media.as_str())
        {
            let extraction = super::javascript::extract(&response.body);
            for route in extraction.routes {
                let resolved = self
                    .scope
                    .resolve_for_coverage("/", &route, self.config.full_site);
                if resolved.as_ref().is_some_and(|path| {
                    !scope::navigable(&scope::location(path))
                        || !policy::query_allowed(path, self.config)
                }) {
                    self.report.coverage.candidates += 1;
                    self.report.coverage.rejected_policy += 1;
                    continue;
                }
                self.offer(
                    "/",
                    &route,
                    job.depth.saturating_add(1),
                    "javascript",
                    Kind::Page,
                );
            }
            if extraction.limited {
                limit(
                    &mut self.report,
                    "Static JavaScript parser/candidate budget reached; remaining code unassessed",
                );
            }
            limit(
                &mut self.report,
                "Static JavaScript GET-call literals are discovery candidates; dynamic URLs, request bodies, relative calls and runtime reachability are unassessed",
            );
        }
        let generation = self.generation(job.kind);
        self.api.update_generation(
            &mut self.report.api,
            &job.path,
            "response_observed",
            "response_only",
            Some(response.status),
            generation,
        );
        let shown = if job.kind == Kind::Control {
            format!(
                "{}/{{control}}",
                policy::display(&self.scope.root, self.config, false)
            )
        } else {
            selected
        };
        self.report.pages.push(Page {
            path: shown,
            kind: job.kind,
            identity_hash: self.identity(&job.path, job.kind),
            session_generation: generation,
            request_hash: if generation > 0 {
                frontier::hash(&job.path)
            } else {
                String::new()
            },
            template: policy::display(&job.path, self.config, true),
            query_names: job
                .path
                .split_once('?')
                .map(|(_, q)| scope::names(q))
                .unwrap_or_default(),
            catch_all,
            status: response.status,
            media_type: media,
            depth: job.depth,
            bytes: if self.report.version >= 4 {
                response.collected_bytes
            } else {
                response.body.len()
            },
            body_hash: body_complete.then_some(signature.2),
            body_complete,
            checks,
        });
    }

    /// Bounded non-mutating verification. Requests reuse the pinned endpoint and the same
    /// policy/robots/budget/cancellation gates as discovery; redirects are never followed.
    fn verify(
        &mut self,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
    ) {
        let mut eligible = std::collections::BTreeSet::new();
        for surface in &self.report.surfaces {
            if surface.method != "GET" || surface.source == "form" {
                continue;
            }
            for insertion in &surface.insertions {
                let name = &insertion.name;
                if insertion.placement != Placement::Query
                    || policy::sensitive(name, self.config)
                    || !policy::allows(self.config, &surface.path)
                    || !in_scope(&self.scope.root, &surface.path)
                    || verification::probe_path(&surface.path, name, "x").is_none()
                {
                    continue;
                }
                eligible.insert((surface.path.clone(), name.clone()));
            }
        }
        let eligible = if self.config.full_site {
            fresh_candidates(eligible, self.checked_inputs.entry("verify").or_default())
        } else {
            eligible
        };
        let total = eligible.len();
        let selected = eligible
            .into_iter()
            .take(
                self.config
                    .candidate_limit(self.config.max_reflection_checks),
            )
            .collect::<Vec<_>>();
        let mut omitted = total.saturating_sub(selected.len());
        let nonce = crate::operations::id("verification");
        let mut rows = Vec::new();
        let mut evaluated = 0;
        for (index, (route, name)) in selected.iter().enumerate() {
            let remaining = selected.len() - index;
            if self
                .robots
                .as_ref()
                .is_some_and(|robots| !robots.allows(route))
            {
                omitted += remaining;
                limit(
                    &mut self.report,
                    "Robots policy excluded remaining query verification requests",
                );
                break;
            }
            let (baseline_marker, control_marker, test_marker) =
                verification::markers(&nonce, index);
            let mut candidate = CandidateObservation::default();
            let mut stopped = false;
            let mut cancelled = false;
            for (kind, marker) in [
                (0u8, &baseline_marker),
                (1, &control_marker),
                (2, &test_marker),
            ] {
                let Some(path) = verification::probe_path(route, name, marker) else {
                    break;
                };
                if self
                    .robots
                    .as_ref()
                    .is_some_and(|robots| !robots.allows(&path))
                {
                    limit(
                        &mut self.report,
                        "Robots policy excluded remaining query verification requests",
                    );
                    stopped = true;
                    break;
                }
                if let Some(reason) = self.probe_budget(deadline) {
                    limit(&mut self.report, reason);
                    stopped = true;
                    break;
                }
                if !active() {
                    self.report.status = "cancelled".into();
                    cancelled = true;
                    break;
                }
                self.report.requests += 1;
                self.report.coverage.maintenance_requests += 1;
                let response = fetch_probe_resource(
                    &mut self.report,
                    self.config,
                    endpoint,
                    &path,
                    deadline,
                    active,
                );
                let response = match response {
                    Ok(response) => response,
                    Err(_) => {
                        self.report.coverage.unknown_body_reserve += if self.config.full_site {
                            1064960
                        } else {
                            32768
                        };
                        self.report.coverage.failures += 1;
                        if !active() {
                            self.report.status = "cancelled".into();
                            cancelled = true;
                        } else {
                            limit(
                                &mut self.report,
                                "Query verification request failed; transport errors were not blindly retried",
                            );
                            stopped = true;
                        }
                        break;
                    }
                };
                let collected = if self.report.version >= 4 {
                    response.collected_bytes
                } else {
                    response.body.len()
                };
                self.report.bytes += collected;
                self.report.coverage.maintenance_bytes += collected;
                let complete = !response.ambiguous.contains("content-encoding")
                    && response
                        .headers
                        .get("content-encoding")
                        .is_none_or(|value| value.eq_ignore_ascii_case("identity"));
                if !complete {
                    self.report.coverage.unknown_body_reserve += response.body.len();
                }
                let marker_present = complete
                    && !marker.is_empty()
                    && response
                        .body
                        .windows(marker.len())
                        .any(|window| window == marker.as_bytes());
                let observation = Observation {
                    status: response.status,
                    body_hash: complete.then(|| crate::operations::hash(&response.body)),
                    length: response.body.len(),
                    complete,
                };
                match kind {
                    0 => candidate.baseline = Some(observation),
                    1 => candidate.control = Some(observation),
                    _ => {
                        candidate.test = Some(observation);
                        candidate.test_marker_present = marker_present;
                    }
                }
            }
            if candidate.baseline.is_none()
                && candidate.control.is_none()
                && candidate.test.is_none()
            {
                omitted += 1;
            } else {
                if candidate
                    .baseline
                    .as_ref()
                    .zip(candidate.control.as_ref())
                    .zip(candidate.test.as_ref())
                    .is_some_and(|((baseline, control), test)| {
                        baseline.complete && control.complete && test.complete
                    })
                {
                    evaluated += 1;
                }
                if self.config.full_site || rows.len() < 8 {
                    rows.push(Row::assess(route, name, &candidate));
                } else {
                    omitted += 1;
                }
            }
            if stopped || cancelled {
                omitted += selected.len() - index - 1;
                break;
            }
        }
        append_section!(
            self.report.verification,
            Verification {
                candidates: rows.len() + omitted,
                evaluated,
                omitted,
                rows,
            }
        );
        let note = "Query marker reflection uses benign baseline/control/test values; reflections and response differences are unconfirmed and never establish XSS, SQL injection or any vulnerability";
        if !self.report.limitations.iter().any(|text| text == note)
            && self.report.limitations.len() < 16
        {
            self.report.limitations.push(note.into());
        }
    }

    fn probe_budget(&self, deadline: Instant) -> Option<&'static str> {
        if Instant::now() >= deadline {
            Some("Elapsed-time limit reached")
        } else if !self.config.full_site && self.report.requests >= self.config.max_requests {
            Some("Page/request limit reached")
        } else if !self.config.full_site
            && self
                .report
                .bytes
                .saturating_add(self.report.coverage.unknown_body_reserve)
                .saturating_add(32768)
                > self.config.max_bytes
        {
            Some("Response-body byte budget reached")
        } else {
            None
        }
    }

    /// Bounded reflected-markup verification. Baseline, control and two independent payload
    /// probes reuse the pinned endpoint and the same policy/robots/budget/cancellation gates
    /// as discovery; redirects are never followed. Only a stable pair with both payloads
    /// reflected as element markup can become `confirmed`.
    fn verify_markup(
        &mut self,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
    ) {
        let mut eligible = std::collections::BTreeSet::new();
        for surface in &self.report.surfaces {
            if surface.method != "GET" || surface.source == "form" {
                continue;
            }
            for insertion in &surface.insertions {
                let name = &insertion.name;
                if insertion.placement != Placement::Query
                    || policy::sensitive(name, self.config)
                    || !policy::allows(self.config, &surface.path)
                    || !in_scope(&self.scope.root, &surface.path)
                    || markup::probe_path(&surface.path, name, "x").is_none()
                {
                    continue;
                }
                eligible.insert((surface.path.clone(), name.clone()));
            }
        }
        let eligible = if self.config.full_site {
            fresh_candidates(
                eligible,
                self.checked_inputs.entry("verify_markup").or_default(),
            )
        } else {
            eligible
        };
        let total = eligible.len();
        let selected = eligible
            .into_iter()
            .take(self.config.candidate_limit(self.config.max_markup_checks))
            .collect::<Vec<_>>();
        let mut omitted = total.saturating_sub(selected.len());
        let nonce = crate::operations::id("markup");
        let mut rows = Vec::new();
        let mut evaluated = 0;
        let mut confirmed = 0;
        for (index, (route, name)) in selected.iter().enumerate() {
            let remaining = selected.len() - index;
            if self
                .robots
                .as_ref()
                .is_some_and(|robots| !robots.allows(route))
            {
                omitted += remaining;
                limit(
                    &mut self.report,
                    "Robots policy excluded remaining reflected-markup requests",
                );
                break;
            }
            let (baseline_marker, control_marker, _) = verification::markers(&nonce, index);
            let (first_payload, second_payload) = markup::payloads(&nonce, index);
            let mut candidate = MarkupCandidate::default();
            let mut stopped = false;
            let mut cancelled = false;
            for (kind, value) in [
                (0u8, &baseline_marker),
                (1, &control_marker),
                (2, &first_payload),
                (3, &second_payload),
            ] {
                let Some(path) = markup::probe_path(route, name, value) else {
                    break;
                };
                if self
                    .robots
                    .as_ref()
                    .is_some_and(|robots| !robots.allows(&path))
                {
                    limit(
                        &mut self.report,
                        "Robots policy excluded remaining reflected-markup requests",
                    );
                    stopped = true;
                    break;
                }
                if let Some(reason) = self.probe_budget(deadline) {
                    limit(&mut self.report, reason);
                    stopped = true;
                    break;
                }
                if !active() {
                    self.report.status = "cancelled".into();
                    cancelled = true;
                    break;
                }
                self.report.requests += 1;
                self.report.coverage.maintenance_requests += 1;
                let response = fetch_probe_resource(
                    &mut self.report,
                    self.config,
                    endpoint,
                    &path,
                    deadline,
                    active,
                );
                let response = match response {
                    Ok(response) => response,
                    Err(_) => {
                        self.report.coverage.unknown_body_reserve += if self.config.full_site {
                            1064960
                        } else {
                            32768
                        };
                        self.report.coverage.failures += 1;
                        if !active() {
                            self.report.status = "cancelled".into();
                            cancelled = true;
                        } else {
                            limit(
                                &mut self.report,
                                "Reflected-markup request failed; transport errors were not blindly retried",
                            );
                            stopped = true;
                        }
                        break;
                    }
                };
                let collected = if self.report.version >= 4 {
                    response.collected_bytes
                } else {
                    response.body.len()
                };
                self.report.bytes += collected;
                self.report.coverage.maintenance_bytes += collected;
                let complete = !response.ambiguous.contains("content-encoding")
                    && response
                        .headers
                        .get("content-encoding")
                        .is_none_or(|value| value.eq_ignore_ascii_case("identity"));
                if !complete {
                    self.report.coverage.unknown_body_reserve += response.body.len();
                }
                let context = if kind >= 2 && complete {
                    markup::classify(&response.body, value)
                } else {
                    None
                };
                let payload_present = complete
                    && if kind >= 2 {
                        context.is_some()
                    } else {
                        [&first_payload, &second_payload].iter().any(|payload| {
                            response
                                .body
                                .windows(payload.len())
                                .any(|window| window == payload.as_bytes())
                        })
                    };
                let observation = MarkupObservation {
                    status: response.status,
                    body_hash: complete.then(|| crate::operations::hash(&response.body)),
                    length: response.body.len(),
                    complete,
                    payload_present,
                    context,
                };
                match kind {
                    0 => candidate.baseline = Some(observation),
                    1 => candidate.control = Some(observation),
                    _ => candidate.tests.push(observation),
                }
            }
            if candidate.baseline.is_none()
                && candidate.control.is_none()
                && candidate.tests.is_empty()
            {
                omitted += 1;
            } else {
                if candidate
                    .baseline
                    .as_ref()
                    .is_some_and(|value| value.complete)
                    && candidate
                        .control
                        .as_ref()
                        .is_some_and(|value| value.complete)
                    && candidate.tests.len() == 2
                    && candidate.tests.iter().all(|test| test.complete)
                {
                    evaluated += 1;
                }
                if self.config.full_site || rows.len() < 4 {
                    let row = markup::Row::assess(route, name, &candidate);
                    if row.confidence == markup::Confidence::Confirmed {
                        confirmed += 1;
                    }
                    rows.push(row);
                } else {
                    omitted += 1;
                }
            }
            if stopped || cancelled {
                omitted += selected.len() - index - 1;
                break;
            }
        }
        append_section!(
            self.report.markup,
            Markup {
                candidates: rows.len() + omitted,
                evaluated,
                omitted,
                confirmed,
                rows,
            },
            confirmed
        );
        let note = "Reflected-markup probes use benign balanced elements; a confirmed row means query input bytes were reflected as HTML element markup and does not establish script execution, XSS, SQL injection or any other vulnerability";
        if !self.report.limitations.iter().any(|text| text == note)
            && self.report.limitations.len() < 16
        {
            self.report.limitations.push(note.into());
        }
    }

    /// Bounded differential SQL error-signature verification. Baseline, control and two
    /// independent syntactically inert SQL-metacharacter probes reuse the pinned endpoint
    /// and the same policy/robots/budget/cancellation gates as discovery; redirects are
    /// never followed. Only a stable pair whose bodies are byte-identical and both carry
    /// the same database error-class signature, absent from baseline/control, can become
    /// `confirmed`. Confirmation is an SQL error-disclosure indicator only and never
    /// establishes injection, exploitation or data access.
    fn verify_sql(
        &mut self,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
    ) {
        let mut eligible = std::collections::BTreeSet::new();
        for surface in &self.report.surfaces {
            if surface.method != "GET" || surface.source == "form" {
                continue;
            }
            for insertion in &surface.insertions {
                let name = &insertion.name;
                if insertion.placement != Placement::Query
                    || policy::sensitive(name, self.config)
                    || !policy::allows(self.config, &surface.path)
                    || !in_scope(&self.scope.root, &surface.path)
                    || sql::probe_path(&surface.path, name, "x").is_none()
                {
                    continue;
                }
                eligible.insert((surface.path.clone(), name.clone()));
            }
        }
        let eligible = if self.config.full_site {
            fresh_candidates(
                eligible,
                self.checked_inputs.entry("verify_sql").or_default(),
            )
        } else {
            eligible
        };
        let total = eligible.len();
        let selected = eligible
            .into_iter()
            .take(self.config.candidate_limit(self.config.max_sql_checks))
            .collect::<Vec<_>>();
        let mut omitted = total.saturating_sub(selected.len());
        let nonce = crate::operations::id("sql");
        let mut rows = Vec::new();
        let mut evaluated = 0;
        let mut confirmed = 0;
        for (index, (route, name)) in selected.iter().enumerate() {
            let remaining = selected.len() - index;
            if self
                .robots
                .as_ref()
                .is_some_and(|robots| !robots.allows(route))
            {
                omitted += remaining;
                limit(
                    &mut self.report,
                    "Robots policy excluded remaining SQL error-signature requests",
                );
                break;
            }
            let (baseline_marker, control_marker, _) = verification::markers(&nonce, index);
            let (first_payload, second_payload) = sql::payloads(&nonce, index);
            let mut candidate = SqlCandidate::default();
            let mut stopped = false;
            let mut cancelled = false;
            for (kind, value) in [
                (0u8, &baseline_marker),
                (1, &control_marker),
                (2, &first_payload),
                (3, &second_payload),
            ] {
                let Some(path) = sql::probe_path(route, name, value) else {
                    break;
                };
                if self
                    .robots
                    .as_ref()
                    .is_some_and(|robots| !robots.allows(&path))
                {
                    limit(
                        &mut self.report,
                        "Robots policy excluded remaining SQL error-signature requests",
                    );
                    stopped = true;
                    break;
                }
                if let Some(reason) = self.probe_budget(deadline) {
                    limit(&mut self.report, reason);
                    stopped = true;
                    break;
                }
                if !active() {
                    self.report.status = "cancelled".into();
                    cancelled = true;
                    break;
                }
                self.report.requests += 1;
                self.report.coverage.maintenance_requests += 1;
                let response = fetch_probe_resource(
                    &mut self.report,
                    self.config,
                    endpoint,
                    &path,
                    deadline,
                    active,
                );
                let response = match response {
                    Ok(response) => response,
                    Err(_) => {
                        self.report.coverage.unknown_body_reserve += if self.config.full_site {
                            1064960
                        } else {
                            32768
                        };
                        self.report.coverage.failures += 1;
                        if !active() {
                            self.report.status = "cancelled".into();
                            cancelled = true;
                        } else {
                            limit(
                                &mut self.report,
                                "SQL error-signature request failed; transport errors were not blindly retried",
                            );
                            stopped = true;
                        }
                        break;
                    }
                };
                let collected = if self.report.version >= 4 {
                    response.collected_bytes
                } else {
                    response.body.len()
                };
                self.report.bytes += collected;
                self.report.coverage.maintenance_bytes += collected;
                let complete = !response.ambiguous.contains("content-encoding")
                    && response
                        .headers
                        .get("content-encoding")
                        .is_none_or(|value| value.eq_ignore_ascii_case("identity"));
                if !complete {
                    self.report.coverage.unknown_body_reserve += response.body.len();
                }
                let payload_present = complete
                    && [&first_payload, &second_payload].iter().any(|payload| {
                        response
                            .body
                            .windows(payload.len())
                            .any(|window| window == payload.as_bytes())
                    });
                let error_class = complete.then(|| sql::error_class(&response.body)).flatten();
                let observation = SqlObservation {
                    status: response.status,
                    body_hash: complete.then(|| crate::operations::hash(&response.body)),
                    length: response.body.len(),
                    complete,
                    payload_present,
                    error_class,
                };
                match kind {
                    0 => candidate.baseline = Some(observation),
                    1 => candidate.control = Some(observation),
                    _ => candidate.tests.push(observation),
                }
            }
            if candidate.baseline.is_none()
                && candidate.control.is_none()
                && candidate.tests.is_empty()
            {
                omitted += 1;
            } else {
                if candidate
                    .baseline
                    .as_ref()
                    .is_some_and(|value| value.complete)
                    && candidate
                        .control
                        .as_ref()
                        .is_some_and(|value| value.complete)
                    && candidate.tests.len() == 2
                    && candidate.tests.iter().all(|test| test.complete)
                {
                    evaluated += 1;
                }
                if self.config.full_site || rows.len() < 4 {
                    let row = sql::Row::assess(route, name, &candidate);
                    if row.confidence == sql::Confidence::Confirmed {
                        confirmed += 1;
                    }
                    rows.push(row);
                } else {
                    omitted += 1;
                }
            }
            if stopped || cancelled {
                omitted += selected.len() - index - 1;
                break;
            }
        }
        append_section!(
            self.report.sql,
            Sql {
                candidates: rows.len() + omitted,
                evaluated,
                omitted,
                confirmed,
                rows,
            },
            confirmed
        );
        let note = "SQL probes use benign syntactically inert metacharacter values; a confirmed row means a stable database error-signature reflection for a query input and does not establish SQL injection, exploitation, data access or any other vulnerability";
        if !self.report.limitations.iter().any(|text| text == note)
            && self.report.limitations.len() < 16
        {
            self.report.limitations.push(note.into());
        }
    }

    /// Bounded differential SQL verification (boolean or time-based). Each eligible typed GET
    /// query input receives two interleaved rounds of six probes in the documented order
    /// T, F, B, C, T', F' (boolean) or D, N, B, C, D', N' (timing), with independent hex
    /// markers and matched baseline/control markers. Requests reuse the pinned endpoint and
    /// the same policy/robots/budget/cancellation gates as discovery; redirects are never
    /// followed. Confirmation is a differential ledger only and never establishes injection,
    /// exploitation or data extraction.
    fn verify_sql_diff_family(
        &mut self,
        endpoint: Endpoint<'_>,
        family: SqlDiffFamily,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
    ) {
        let candidate_limit = match family {
            SqlDiffFamily::Boolean => self.config.max_sql_diff_checks,
            SqlDiffFamily::Timing => self.config.max_sql_timing_checks,
        };
        let mut eligible = std::collections::BTreeSet::new();
        for surface in &self.report.surfaces {
            if surface.method != "GET" || surface.source == "form" {
                continue;
            }
            for insertion in &surface.insertions {
                let name = &insertion.name;
                if insertion.placement != Placement::Query
                    || policy::sensitive(name, self.config)
                    || !policy::allows(self.config, &surface.path)
                    || !in_scope(&self.scope.root, &surface.path)
                    || sql_diff::probe_path(&surface.path, name, "x").is_none()
                {
                    continue;
                }
                eligible.insert((surface.path.clone(), name.clone()));
            }
        }
        let eligible = if self.config.full_site {
            fresh_candidates(
                eligible,
                self.checked_inputs
                    .entry(match family {
                        SqlDiffFamily::Boolean => "sql_boolean",
                        SqlDiffFamily::Timing => "sql_timing",
                    })
                    .or_default(),
            )
        } else {
            eligible
        };
        let total = eligible.len();
        let selected = eligible
            .into_iter()
            .take(self.config.candidate_limit(candidate_limit))
            .collect::<Vec<_>>();
        let mut omitted = total.saturating_sub(selected.len());
        let nonce = crate::operations::id("sql-diff");
        let mut rows = Vec::new();
        let mut evaluated = 0;
        let mut confirmed = 0;
        for (index, (route, name)) in selected.iter().enumerate() {
            let remaining = selected.len() - index;
            if self
                .robots
                .as_ref()
                .is_some_and(|robots| !robots.allows(route))
            {
                omitted += remaining;
                limit(
                    &mut self.report,
                    "Robots policy excluded remaining SQL differential requests",
                );
                break;
            }
            let candidate_start = Instant::now();
            let mut candidate = SqlDiffCandidate {
                family,
                rounds: Vec::new(),
            };
            let mut stopped = false;
            let mut cancelled = false;
            for round_index in 0..2 {
                let mut round = SqlDiffRound::default();
                let (baseline_marker, control_marker, _) =
                    verification::markers(&nonce, index * 2 + round_index);
                let (positive_a, negative_a, positive_b, negative_b) = match family {
                    SqlDiffFamily::Boolean => sql_diff::boolean_payloads(&nonce, round_index),
                    SqlDiffFamily::Timing => sql_diff::timing_payloads(&nonce, round_index),
                };
                // Documented interleaved order: T, F, B, C, T', F' (or D, N, B, C, D', N').
                for (kind, value) in [
                    (0u8, &positive_a),
                    (1, &negative_a),
                    (2, &baseline_marker),
                    (3, &control_marker),
                    (4, &positive_b),
                    (5, &negative_b),
                ] {
                    if family == SqlDiffFamily::Timing
                        && candidate_start.elapsed() > sql_diff::PER_CANDIDATE_TIME_CEILING
                    {
                        limit(
                            &mut self.report,
                            "SQL time-based differential per-candidate time ceiling reached",
                        );
                        stopped = true;
                        break;
                    }
                    let Some(path) = sql_diff::probe_path(route, name, value) else {
                        break;
                    };
                    if self
                        .robots
                        .as_ref()
                        .is_some_and(|robots| !robots.allows(&path))
                    {
                        limit(
                            &mut self.report,
                            "Robots policy excluded remaining SQL differential requests",
                        );
                        stopped = true;
                        break;
                    }
                    if let Some(reason) = self.probe_budget(deadline) {
                        limit(&mut self.report, reason);
                        stopped = true;
                        break;
                    }
                    if !active() {
                        self.report.status = "cancelled".into();
                        cancelled = true;
                        break;
                    }
                    let started = Instant::now();
                    self.report.requests += 1;
                    self.report.coverage.maintenance_requests += 1;
                    let response = fetch_probe_resource(
                        &mut self.report,
                        self.config,
                        endpoint,
                        &path,
                        deadline,
                        active,
                    );
                    let elapsed_ms =
                        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    let response = match response {
                        Ok(response) => response,
                        Err(_) => {
                            self.report.coverage.unknown_body_reserve += if self.config.full_site {
                                1064960
                            } else {
                                32768
                            };
                            self.report.coverage.failures += 1;
                            if !active() {
                                self.report.status = "cancelled".into();
                                cancelled = true;
                            } else {
                                limit(
                                    &mut self.report,
                                    "SQL differential request failed; transport errors were not blindly retried",
                                );
                                stopped = true;
                            }
                            break;
                        }
                    };
                    let collected = if self.report.version >= 4 {
                        response.collected_bytes
                    } else {
                        response.body.len()
                    };
                    self.report.bytes += collected;
                    self.report.coverage.maintenance_bytes += collected;
                    let complete = !response.ambiguous.contains("content-encoding")
                        && response
                            .headers
                            .get("content-encoding")
                            .is_none_or(|value| value.eq_ignore_ascii_case("identity"));
                    if !complete {
                        self.report.coverage.unknown_body_reserve += response.body.len();
                    }
                    let response_context = sql_diff::ResponseContext::observe(&response);
                    let complete = complete && response_context.hash.is_some();
                    let payload_present = complete
                        && [&positive_a, &negative_a, &positive_b, &negative_b]
                            .iter()
                            .any(|payload| {
                                response
                                    .body
                                    .windows(payload.len())
                                    .any(|window| window == payload.as_bytes())
                            });
                    let observation = SqlDiffObservation {
                        status: response.status,
                        response_context: Some(response_context),
                        body_hash: complete.then(|| crate::operations::hash(&response.body)),
                        length: response.body.len(),
                        complete,
                        payload_present,
                        elapsed_ms: (family == SqlDiffFamily::Timing).then_some(elapsed_ms),
                    };
                    match kind {
                        0 => round.positive_a = Some(observation),
                        1 => round.negative_a = Some(observation),
                        2 => round.baseline = Some(observation),
                        3 => round.control = Some(observation),
                        4 => round.positive_b = Some(observation),
                        _ => round.negative_b = Some(observation),
                    }
                }
                candidate.rounds.push(round);
                if stopped || cancelled {
                    break;
                }
            }
            if candidate.rounds.iter().all(|round| {
                round.baseline.is_none()
                    && round.control.is_none()
                    && round.positive_a.is_none()
                    && round.negative_a.is_none()
                    && round.positive_b.is_none()
                    && round.negative_b.is_none()
            }) {
                omitted += 1;
            } else {
                if candidate.rounds.len() == 2
                    && candidate.rounds.iter().all(|round| {
                        [
                            round.positive_a.as_ref(),
                            round.negative_a.as_ref(),
                            round.baseline.as_ref(),
                            round.control.as_ref(),
                            round.positive_b.as_ref(),
                            round.negative_b.as_ref(),
                        ]
                        .iter()
                        .all(|slot| slot.is_some_and(|observation| observation.complete))
                    })
                {
                    evaluated += 1;
                }
                if self.config.full_site || rows.len() < 8 {
                    let row = sql_diff::Row::assess(route, name, &candidate);
                    if row.confidence == sql_diff::Confidence::Confirmed {
                        confirmed += 1;
                    }
                    rows.push(row);
                } else {
                    omitted += 1;
                }
            }
            if stopped || cancelled {
                omitted += selected.len() - index - 1;
                break;
            }
        }
        let mut section = self.report.sql_diff.take().unwrap_or_default();
        section.candidates += rows.len() + omitted;
        section.evaluated += evaluated;
        section.omitted += omitted;
        section.confirmed += confirmed;
        section.rows.extend(rows);
        self.report.sql_diff = Some(section);
        let note = match family {
            SqlDiffFamily::Boolean => {
                "SQL boolean differential probes use inert tautology/contradiction values with independent markers; a confirmed row means a true/false class separation reproduced on two independent rounds and does not establish SQL injection, exploitation, data extraction or any other vulnerability"
            }
            SqlDiffFamily::Timing => {
                "SQL time-based differential probes use bounded delay and no-delay values; a confirmed row means both delay pairs exceeded the baseline median while both no-delay pairs stayed within jitter on two independent rounds. Timing alone is never proof of injection, exploitation or data extraction"
            }
        };
        if !self.report.limitations.iter().any(|text| text == note)
            && self.report.limitations.len() < 16
        {
            self.report.limitations.push(note.into());
        }
    }

    /// Eligible typed GET query insertion points for indicator families. Forms, POST,
    /// action-like names and out-of-scope routes are excluded exactly as in markup/sql.
    fn indicator_eligible(
        &self,
        probe_path: fn(&str, &str, &str) -> Option<String>,
    ) -> std::collections::BTreeSet<(String, String)> {
        let mut eligible = std::collections::BTreeSet::new();
        for surface in &self.report.surfaces {
            if surface.method != "GET" || surface.source == "form" {
                continue;
            }
            for insertion in &surface.insertions {
                let name = &insertion.name;
                if insertion.placement != Placement::Query
                    || policy::sensitive(name, self.config)
                    || !policy::allows(self.config, &surface.path)
                    || !in_scope(&self.scope.root, &surface.path)
                    || probe_path(&surface.path, name, "x").is_none()
                {
                    continue;
                }
                eligible.insert((surface.path.clone(), name.clone()));
            }
        }
        eligible
    }

    /// Bounded traversal sensitive-file-signature verification. See `traversal::evaluate`.
    fn verify_traversal(
        &mut self,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
    ) {
        let eligible = self.indicator_eligible(traversal::probe_path);
        let eligible = if self.config.full_site {
            fresh_candidates(
                eligible,
                self.checked_inputs.entry("verify_traversal").or_default(),
            )
        } else {
            eligible
        };
        let total = eligible.len();
        let selected = eligible
            .into_iter()
            .take(
                self.config
                    .candidate_limit(self.config.max_traversal_checks),
            )
            .collect::<Vec<_>>();
        let mut omitted = total.saturating_sub(selected.len());
        let nonce = crate::operations::id("traversal");
        let mut rows = Vec::new();
        let mut evaluated = 0;
        let mut confirmed = 0;
        for (index, (route, name)) in selected.iter().enumerate() {
            let remaining = selected.len() - index;
            if self
                .robots
                .as_ref()
                .is_some_and(|robots| !robots.allows(route))
            {
                omitted += remaining;
                limit(
                    &mut self.report,
                    "Robots policy excluded remaining traversal verification requests",
                );
                break;
            }
            let payloads = traversal::payloads(&nonce, index);
            let mut candidate = TraversalCandidate::default();
            let mut stopped = false;
            let mut cancelled = false;
            {
                let report = &mut self.report;
                let robots = self.robots.as_ref();
                let config = self.config;
                let _ = config;
                let mut baseline = None;
                let mut control = None;
                let mut tests = Vec::new();
                let (marker_a, marker_b, _) = verification::markers(&nonce, index);
                for (kind, value) in [
                    (0u8, marker_a.as_str()),
                    (1, marker_b.as_str()),
                    (2, payloads.0.as_str()),
                    (3, payloads.1.as_str()),
                ] {
                    let Some(path) = verification::probe_path(route, name, value) else {
                        break;
                    };
                    if robots.is_some_and(|robots| !robots.allows(&path)) {
                        limit(
                            report,
                            "Robots policy excluded remaining traversal verification requests",
                        );
                        stopped = true;
                        break;
                    }
                    if let Some(reason) = probe_budget_static(report, config, deadline) {
                        limit(report, reason);
                        stopped = true;
                        break;
                    }
                    if !active() {
                        report.status = "cancelled".into();
                        cancelled = true;
                        break;
                    }
                    report.requests += 1;
                    report.coverage.maintenance_requests += 1;
                    let response = fetch_probe_resource(
                        report,
                        self.config,
                        endpoint,
                        &path,
                        deadline,
                        active,
                    );
                    let response = match response {
                        Ok(response) => response,
                        Err(_) => {
                            report.coverage.unknown_body_reserve += if self.config.full_site {
                                1064960
                            } else {
                                32768
                            };
                            report.coverage.failures += 1;
                            if !active() {
                                report.status = "cancelled".into();
                                cancelled = true;
                            } else {
                                limit(
                                    report,
                                    "Traversal verification request failed; transport errors were not blindly retried",
                                );
                                stopped = true;
                            }
                            break;
                        }
                    };
                    let collected = if report.version >= 4 {
                        response.collected_bytes
                    } else {
                        response.body.len()
                    };
                    report.bytes += collected;
                    report.coverage.maintenance_bytes += collected;
                    let complete = !response.ambiguous.contains("content-encoding")
                        && response
                            .headers
                            .get("content-encoding")
                            .is_none_or(|value| value.eq_ignore_ascii_case("identity"));
                    if !complete {
                        report.coverage.unknown_body_reserve += response.body.len();
                    }
                    let payload_present = complete
                        && [&payloads.0, &payloads.1].iter().any(|payload| {
                            response
                                .body
                                .windows(payload.len())
                                .any(|window| window == payload.as_bytes())
                        });
                    let signature = complete
                        .then(|| traversal::file_signature(&response.body))
                        .flatten();
                    let observation = TraversalObservation {
                        status: response.status,
                        body_hash: complete.then(|| crate::operations::hash(&response.body)),
                        length: response.body.len(),
                        complete,
                        payload_present,
                        signature,
                    };
                    match kind {
                        0 => baseline = Some(observation),
                        1 => control = Some(observation),
                        _ => tests.push(observation),
                    }
                }
                candidate.baseline = baseline;
                candidate.control = control;
                candidate.tests = tests;
            }
            if candidate.baseline.is_none()
                && candidate.control.is_none()
                && candidate.tests.is_empty()
            {
                omitted += 1;
            } else {
                if candidate
                    .baseline
                    .as_ref()
                    .is_some_and(|value| value.complete)
                    && candidate
                        .control
                        .as_ref()
                        .is_some_and(|value| value.complete)
                    && candidate.tests.len() == 2
                    && candidate.tests.iter().all(|test| test.complete)
                {
                    evaluated += 1;
                }
                if self.config.full_site || rows.len() < 4 {
                    let row = traversal::Row::assess(route, name, &candidate);
                    if row.confidence == traversal::Confidence::Confirmed {
                        confirmed += 1;
                    }
                    rows.push(row);
                } else {
                    omitted += 1;
                }
            }
            if stopped || cancelled {
                omitted += selected.len() - index - 1;
                break;
            }
        }
        append_section!(
            self.report.traversal,
            Traversal {
                candidates: rows.len() + omitted,
                evaluated,
                omitted,
                confirmed,
                rows,
            },
            confirmed
        );
        let note = "Traversal probes use benign path-shaped query values; a confirmed row means a stable known sensitive-file signature was returned for a query input and does not establish path traversal, exploitation, file access or any other vulnerability";
        if !self.report.limitations.iter().any(|text| text == note)
            && self.report.limitations.len() < 16
        {
            self.report.limitations.push(note.into());
        }
    }

    /// Bounded template/expression evaluation verification. See `template::evaluate`.
    fn verify_template(
        &mut self,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
    ) {
        let eligible = self.indicator_eligible(template::probe_path);
        let eligible = if self.config.full_site {
            fresh_candidates(
                eligible,
                self.checked_inputs.entry("verify_template").or_default(),
            )
        } else {
            eligible
        };
        let total = eligible.len();
        let selected = eligible
            .into_iter()
            .take(self.config.candidate_limit(self.config.max_template_checks))
            .collect::<Vec<_>>();
        let mut omitted = total.saturating_sub(selected.len());
        let nonce = crate::operations::id("template");
        let mut rows = Vec::new();
        let mut evaluated = 0;
        let mut confirmed = 0;
        for (index, (route, name)) in selected.iter().enumerate() {
            let remaining = selected.len() - index;
            if self
                .robots
                .as_ref()
                .is_some_and(|robots| !robots.allows(route))
            {
                omitted += remaining;
                limit(
                    &mut self.report,
                    "Robots policy excluded remaining template verification requests",
                );
                break;
            }
            let payloads = template::payloads(&nonce, index);
            let mut candidate = TemplateCandidate::default();
            let mut stopped = false;
            let mut cancelled = false;
            {
                let report = &mut self.report;
                let robots = self.robots.as_ref();
                let mut baseline = None;
                let mut control = None;
                let mut tests = Vec::new();
                let (marker_a, marker_b, _) = verification::markers(&nonce, index);
                for (kind, value, evaluated) in [
                    (0u8, marker_a.as_str(), None),
                    (1, marker_b.as_str(), None),
                    (2, payloads.0.value.as_str(), Some(payloads.0.evaluated)),
                    (3, payloads.1.value.as_str(), Some(payloads.1.evaluated)),
                ] {
                    let Some(path) = verification::probe_path(route, name, value) else {
                        break;
                    };
                    if robots.is_some_and(|robots| !robots.allows(&path)) {
                        limit(
                            report,
                            "Robots policy excluded remaining template verification requests",
                        );
                        stopped = true;
                        break;
                    }
                    if let Some(reason) = probe_budget_static(report, self.config, deadline) {
                        limit(report, reason);
                        stopped = true;
                        break;
                    }
                    if !active() {
                        report.status = "cancelled".into();
                        cancelled = true;
                        break;
                    }
                    report.requests += 1;
                    report.coverage.maintenance_requests += 1;
                    let response = fetch_probe_resource(
                        report,
                        self.config,
                        endpoint,
                        &path,
                        deadline,
                        active,
                    );
                    let response = match response {
                        Ok(response) => response,
                        Err(_) => {
                            report.coverage.unknown_body_reserve += if self.config.full_site {
                                1064960
                            } else {
                                32768
                            };
                            report.coverage.failures += 1;
                            if !active() {
                                report.status = "cancelled".into();
                                cancelled = true;
                            } else {
                                limit(
                                    report,
                                    "Template verification request failed; transport errors were not blindly retried",
                                );
                                stopped = true;
                            }
                            break;
                        }
                    };
                    let collected = if report.version >= 4 {
                        response.collected_bytes
                    } else {
                        response.body.len()
                    };
                    report.bytes += collected;
                    report.coverage.maintenance_bytes += collected;
                    let complete = !response.ambiguous.contains("content-encoding")
                        && response
                            .headers
                            .get("content-encoding")
                            .is_none_or(|value| value.eq_ignore_ascii_case("identity"));
                    if !complete {
                        report.coverage.unknown_body_reserve += response.body.len();
                    }
                    let payload_present = complete
                        && [&payloads.0.value, &payloads.1.value]
                            .iter()
                            .any(|payload| {
                                response
                                    .body
                                    .windows(payload.len())
                                    .any(|window| window == payload.as_bytes())
                            });
                    // Controls carry no probe token of their own, so any evaluated
                    // result there rejects the differential.
                    let evaluated_present = complete
                        && match evaluated {
                            Some(token) => template::evaluated_token(&response.body, token),
                            None => [payloads.0.evaluated, payloads.1.evaluated]
                                .iter()
                                .any(|token| template::evaluated_token(&response.body, token)),
                        };
                    let observation = TemplateObservation {
                        status: response.status,
                        body_hash: complete.then(|| crate::operations::hash(&response.body)),
                        length: response.body.len(),
                        complete,
                        payload_present,
                        evaluated_present,
                    };
                    match kind {
                        0 => baseline = Some(observation),
                        1 => control = Some(observation),
                        _ => tests.push(observation),
                    }
                }
                candidate.baseline = baseline;
                candidate.control = control;
                candidate.tests = tests;
            }
            if candidate.baseline.is_none()
                && candidate.control.is_none()
                && candidate.tests.is_empty()
            {
                omitted += 1;
            } else {
                if candidate
                    .baseline
                    .as_ref()
                    .is_some_and(|value| value.complete)
                    && candidate
                        .control
                        .as_ref()
                        .is_some_and(|value| value.complete)
                    && candidate.tests.len() == 2
                    && candidate.tests.iter().all(|test| test.complete)
                {
                    evaluated += 1;
                }
                if self.config.full_site || rows.len() < 4 {
                    let row = template::Row::assess(route, name, &candidate);
                    if row.confidence == template::Confidence::Confirmed {
                        confirmed += 1;
                    }
                    rows.push(row);
                } else {
                    omitted += 1;
                }
            }
            if stopped || cancelled {
                omitted += selected.len() - index - 1;
                break;
            }
        }
        append_section!(
            self.report.template,
            Template {
                candidates: rows.len() + omitted,
                evaluated,
                omitted,
                confirmed,
                rows,
            },
            confirmed
        );
        let note = "Template probes use inert arithmetic expressions; a confirmed row means the evaluated result was reflected for a query input and does not establish template injection, exploitation, code execution or any other vulnerability";
        if !self.report.limitations.iter().any(|text| text == note)
            && self.report.limitations.len() < 16
        {
            self.report.limitations.push(note.into());
        }
    }

    /// Bounded NoSQL/XML error-signature verification. See `nosql::evaluate`.
    fn verify_nosql(
        &mut self,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
    ) {
        let eligible = self.indicator_eligible(nosql::probe_path);
        let eligible = if self.config.full_site {
            fresh_candidates(
                eligible,
                self.checked_inputs.entry("verify_nosql").or_default(),
            )
        } else {
            eligible
        };
        let total = eligible.len();
        let selected = eligible
            .into_iter()
            .take(self.config.candidate_limit(self.config.max_nosql_checks))
            .collect::<Vec<_>>();
        let mut omitted = total.saturating_sub(selected.len());
        let nonce = crate::operations::id("nosql");
        let mut rows = Vec::new();
        let mut evaluated = 0;
        let mut confirmed = 0;
        for (index, (route, name)) in selected.iter().enumerate() {
            let remaining = selected.len() - index;
            if self
                .robots
                .as_ref()
                .is_some_and(|robots| !robots.allows(route))
            {
                omitted += remaining;
                limit(
                    &mut self.report,
                    "Robots policy excluded remaining NoSQL/XML verification requests",
                );
                break;
            }
            let payloads = nosql::payloads(&nonce, index);
            let mut candidate = NoSqlCandidate::default();
            let mut stopped = false;
            let mut cancelled = false;
            {
                let report = &mut self.report;
                let robots = self.robots.as_ref();
                let mut baseline = None;
                let mut control = None;
                let mut tests = Vec::new();
                let (marker_a, marker_b, _) = verification::markers(&nonce, index);
                for (kind, value) in [
                    (0u8, marker_a.as_str()),
                    (1, marker_b.as_str()),
                    (2, payloads.0.as_str()),
                    (3, payloads.1.as_str()),
                ] {
                    let Some(path) = verification::probe_path(route, name, value) else {
                        break;
                    };
                    if robots.is_some_and(|robots| !robots.allows(&path)) {
                        limit(
                            report,
                            "Robots policy excluded remaining NoSQL/XML verification requests",
                        );
                        stopped = true;
                        break;
                    }
                    if let Some(reason) = probe_budget_static(report, self.config, deadline) {
                        limit(report, reason);
                        stopped = true;
                        break;
                    }
                    if !active() {
                        report.status = "cancelled".into();
                        cancelled = true;
                        break;
                    }
                    report.requests += 1;
                    report.coverage.maintenance_requests += 1;
                    let response = fetch_probe_resource(
                        report,
                        self.config,
                        endpoint,
                        &path,
                        deadline,
                        active,
                    );
                    let response = match response {
                        Ok(response) => response,
                        Err(_) => {
                            report.coverage.unknown_body_reserve += if self.config.full_site {
                                1064960
                            } else {
                                32768
                            };
                            report.coverage.failures += 1;
                            if !active() {
                                report.status = "cancelled".into();
                                cancelled = true;
                            } else {
                                limit(
                                    report,
                                    "NoSQL/XML verification request failed; transport errors were not blindly retried",
                                );
                                stopped = true;
                            }
                            break;
                        }
                    };
                    let collected = if report.version >= 4 {
                        response.collected_bytes
                    } else {
                        response.body.len()
                    };
                    report.bytes += collected;
                    report.coverage.maintenance_bytes += collected;
                    let complete = !response.ambiguous.contains("content-encoding")
                        && response
                            .headers
                            .get("content-encoding")
                            .is_none_or(|value| value.eq_ignore_ascii_case("identity"));
                    if !complete {
                        report.coverage.unknown_body_reserve += response.body.len();
                    }
                    let payload_present = complete
                        && [&payloads.0, &payloads.1].iter().any(|payload| {
                            response
                                .body
                                .windows(payload.len())
                                .any(|window| window == payload.as_bytes())
                        });
                    let error_class = complete
                        .then(|| nosql::error_class(&response.body))
                        .flatten();
                    let observation = NoSqlObservation {
                        status: response.status,
                        body_hash: complete.then(|| crate::operations::hash(&response.body)),
                        length: response.body.len(),
                        complete,
                        payload_present,
                        error_class,
                    };
                    match kind {
                        0 => baseline = Some(observation),
                        1 => control = Some(observation),
                        _ => tests.push(observation),
                    }
                }
                candidate.baseline = baseline;
                candidate.control = control;
                candidate.tests = tests;
            }
            if candidate.baseline.is_none()
                && candidate.control.is_none()
                && candidate.tests.is_empty()
            {
                omitted += 1;
            } else {
                if candidate
                    .baseline
                    .as_ref()
                    .is_some_and(|value| value.complete)
                    && candidate
                        .control
                        .as_ref()
                        .is_some_and(|value| value.complete)
                    && candidate.tests.len() == 2
                    && candidate.tests.iter().all(|test| test.complete)
                {
                    evaluated += 1;
                }
                if self.config.full_site || rows.len() < 4 {
                    let row = nosql::Row::assess(route, name, &candidate);
                    if row.confidence == nosql::Confidence::Confirmed {
                        confirmed += 1;
                    }
                    rows.push(row);
                } else {
                    omitted += 1;
                }
            }
            if stopped || cancelled {
                omitted += selected.len() - index - 1;
                break;
            }
        }
        append_section!(
            self.report.nosql,
            NoSql {
                candidates: rows.len() + omitted,
                evaluated,
                omitted,
                confirmed,
                rows,
            },
            confirmed
        );
        let note = "NoSQL/XML probes use inert metacharacter values; a confirmed row means a stable database/driver error-signature reflection for a query input and does not establish NoSQL injection, XML external entity processing, exploitation or data access";
        if !self.report.limitations.iter().any(|text| text == note)
            && self.report.limitations.len() < 16
        {
            self.report.limitations.push(note.into());
        }
    }

    /// Bounded scoped SSRF metadata-fingerprint verification. See `ssrf::evaluate`.
    /// No request to any external host is ever sent.
    fn verify_ssrf(
        &mut self,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
    ) {
        let eligible = self.indicator_eligible(ssrf::probe_path);
        let eligible = if self.config.full_site {
            fresh_candidates(
                eligible,
                self.checked_inputs.entry("verify_ssrf").or_default(),
            )
        } else {
            eligible
        };
        let total = eligible.len();
        let selected = eligible
            .into_iter()
            .take(self.config.candidate_limit(self.config.max_ssrf_checks))
            .collect::<Vec<_>>();
        let mut omitted = total.saturating_sub(selected.len());
        let nonce = crate::operations::id("ssrf");
        let mut rows = Vec::new();
        let mut evaluated = 0;
        let mut confirmed = 0;
        for (index, (route, name)) in selected.iter().enumerate() {
            let remaining = selected.len() - index;
            if self
                .robots
                .as_ref()
                .is_some_and(|robots| !robots.allows(route))
            {
                omitted += remaining;
                limit(
                    &mut self.report,
                    "Robots policy excluded remaining SSRF verification requests",
                );
                break;
            }
            let payloads = ssrf::payloads(&nonce, index);
            let mut candidate = SsrfCandidate::default();
            let mut stopped = false;
            let mut cancelled = false;
            {
                let report = &mut self.report;
                let robots = self.robots.as_ref();
                let mut baseline = None;
                let mut control = None;
                let mut tests = Vec::new();
                let (marker_a, marker_b, _) = verification::markers(&nonce, index);
                for (kind, value) in [
                    (0u8, marker_a.as_str()),
                    (1, marker_b.as_str()),
                    (2, payloads.0.as_str()),
                    (3, payloads.1.as_str()),
                ] {
                    let Some(path) = verification::probe_path(route, name, value) else {
                        break;
                    };
                    if robots.is_some_and(|robots| !robots.allows(&path)) {
                        limit(
                            report,
                            "Robots policy excluded remaining SSRF verification requests",
                        );
                        stopped = true;
                        break;
                    }
                    if let Some(reason) = probe_budget_static(report, self.config, deadline) {
                        limit(report, reason);
                        stopped = true;
                        break;
                    }
                    if !active() {
                        report.status = "cancelled".into();
                        cancelled = true;
                        break;
                    }
                    report.requests += 1;
                    report.coverage.maintenance_requests += 1;
                    let response = fetch_probe_resource(
                        report,
                        self.config,
                        endpoint,
                        &path,
                        deadline,
                        active,
                    );
                    let response = match response {
                        Ok(response) => response,
                        Err(_) => {
                            report.coverage.unknown_body_reserve += if self.config.full_site {
                                1064960
                            } else {
                                32768
                            };
                            report.coverage.failures += 1;
                            if !active() {
                                report.status = "cancelled".into();
                                cancelled = true;
                            } else {
                                limit(
                                    report,
                                    "SSRF verification request failed; transport errors were not blindly retried",
                                );
                                stopped = true;
                            }
                            break;
                        }
                    };
                    let collected = if report.version >= 4 {
                        response.collected_bytes
                    } else {
                        response.body.len()
                    };
                    report.bytes += collected;
                    report.coverage.maintenance_bytes += collected;
                    let complete = !response.ambiguous.contains("content-encoding")
                        && response
                            .headers
                            .get("content-encoding")
                            .is_none_or(|value| value.eq_ignore_ascii_case("identity"));
                    if !complete {
                        report.coverage.unknown_body_reserve += response.body.len();
                    }
                    let payload_present = complete
                        && [&payloads.0, &payloads.1].iter().any(|payload| {
                            response
                                .body
                                .windows(payload.len())
                                .any(|window| window == payload.as_bytes())
                        });
                    let fingerprint = complete
                        .then(|| ssrf::fingerprint(&response.body))
                        .flatten();
                    let observation = SsrfObservation {
                        status: response.status,
                        body_hash: complete.then(|| crate::operations::hash(&response.body)),
                        length: response.body.len(),
                        complete,
                        payload_present,
                        fingerprint,
                    };
                    match kind {
                        0 => baseline = Some(observation),
                        1 => control = Some(observation),
                        _ => tests.push(observation),
                    }
                }
                candidate.baseline = baseline;
                candidate.control = control;
                candidate.tests = tests;
            }
            if candidate.baseline.is_none()
                && candidate.control.is_none()
                && candidate.tests.is_empty()
            {
                omitted += 1;
            } else {
                if candidate
                    .baseline
                    .as_ref()
                    .is_some_and(|value| value.complete)
                    && candidate
                        .control
                        .as_ref()
                        .is_some_and(|value| value.complete)
                    && candidate.tests.len() == 2
                    && candidate.tests.iter().all(|test| test.complete)
                {
                    evaluated += 1;
                }
                if self.config.full_site || rows.len() < 4 {
                    let row = ssrf::Row::assess(route, name, &candidate);
                    if row.confidence == ssrf::Confidence::Confirmed {
                        confirmed += 1;
                    }
                    rows.push(row);
                } else {
                    omitted += 1;
                }
            }
            if stopped || cancelled {
                omitted += selected.len() - index - 1;
                break;
            }
        }
        append_section!(
            self.report.ssrf,
            Ssrf {
                candidates: rows.len() + omitted,
                evaluated,
                omitted,
                confirmed,
                rows,
            },
            confirmed
        );
        let note = "SSRF probes place host-shaped values in GET query parameters only; no request to any external host is ever sent. A confirmed row means a stable metadata-endpoint fingerprint was returned for a query input and does not establish SSRF, exploitation or cloud credential access";
        if !self.report.limitations.iter().any(|text| text == note)
            && self.report.limitations.len() < 16
        {
            self.report.limitations.push(note.into());
        }
    }

    /// Bounded execution-backed XSS confirmation. Matched baseline/control pages are fetched
    /// through the pinned native transport, then each independent inert payload is executed
    /// in one freshly launched isolated renderer that may load only the scoped same-origin
    /// probe URL (and bounded same-origin subresources). No POST, download, popup, worker,
    /// cross-origin request or page-added data extraction is possible. Only a stable
    /// marker-free control pair plus oracle execution for BOTH independent markers can
    /// confirm.
    fn verify_xss(
        &mut self,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
    ) {
        let mut eligible = BTreeSet::new();
        for surface in &self.report.surfaces {
            if surface.method != "GET" || surface.source == "form" {
                continue;
            }
            for insertion in &surface.insertions {
                let name = &insertion.name;
                if insertion.placement != Placement::Query
                    || policy::sensitive(name, self.config)
                    || !policy::allows(self.config, &surface.path)
                    || !in_scope(&self.scope.root, &surface.path)
                    || verification::probe_path(&surface.path, name, "x").is_none()
                {
                    continue;
                }
                eligible.insert((surface.path.clone(), name.clone()));
            }
        }
        let eligible = if self.config.full_site {
            fresh_candidates(
                eligible,
                self.checked_inputs.entry("verify_xss").or_default(),
            )
        } else {
            eligible
        };
        let total = eligible.len();
        let selected = eligible
            .into_iter()
            .take(
                self.config
                    .candidate_limit(self.config.max_xss_execution_checks),
            )
            .collect::<Vec<_>>();
        let mut omitted = total.saturating_sub(selected.len());
        let nonce = crate::operations::id("xss");
        let mut rows = Vec::new();
        let mut evaluated = 0;
        let mut confirmed = 0;
        for (index, (route, name)) in selected.iter().enumerate() {
            let remaining = selected.len() - index;
            if self
                .robots
                .as_ref()
                .is_some_and(|robots| !robots.allows(route))
            {
                omitted += remaining;
                limit(
                    &mut self.report,
                    "Robots policy excluded remaining XSS execution probes",
                );
                break;
            }
            let (baseline_marker, control_marker, _) = verification::markers(&nonce, index);
            let (first, second) = xss::payloads(&nonce, index);
            let mut candidate = XssCandidate::default();
            let mut stopped = false;
            let mut cancelled = false;
            for (slot, marker) in [(0u8, &baseline_marker), (1, &control_marker)] {
                let Some(path) = verification::probe_path(route, name, marker) else {
                    stopped = true;
                    break;
                };
                if let Some(reason) = self.probe_budget(deadline) {
                    limit(&mut self.report, reason);
                    stopped = true;
                    break;
                }
                if !active() {
                    self.report.status = "cancelled".into();
                    cancelled = true;
                    break;
                }
                self.report.requests += 1;
                self.report.coverage.maintenance_requests += 1;
                let response = fetch_probe_resource(
                    &mut self.report,
                    self.config,
                    endpoint,
                    &path,
                    deadline,
                    active,
                );
                let response = match response {
                    Ok(response) => response,
                    Err(_) => {
                        self.report.coverage.unknown_body_reserve += if self.config.full_site {
                            1064960
                        } else {
                            32768
                        };
                        self.report.coverage.failures += 1;
                        if !active() {
                            self.report.status = "cancelled".into();
                            cancelled = true;
                        } else {
                            limit(
                                &mut self.report,
                                "XSS execution control request failed; transport errors were not blindly retried",
                            );
                            stopped = true;
                        }
                        break;
                    }
                };
                let collected = if self.report.version >= 4 {
                    response.collected_bytes
                } else {
                    response.body.len()
                };
                self.report.bytes += collected;
                self.report.coverage.maintenance_bytes += collected;
                let complete = !response.ambiguous.contains("content-encoding")
                    && response
                        .headers
                        .get("content-encoding")
                        .is_none_or(|value| value.eq_ignore_ascii_case("identity"));
                if !complete {
                    self.report.coverage.unknown_body_reserve += response.body.len();
                }
                let observation = XssObservation {
                    status: response.status,
                    body_hash: complete.then(|| crate::operations::hash(&response.body)),
                    length: response.body.len(),
                    complete,
                    payload_present: false,
                    context: None,
                    oracle_fired: false,
                    csp_violation: false,
                };
                if slot == 0 {
                    candidate.baseline = Some(observation);
                } else {
                    candidate.control = Some(observation);
                }
            }
            if !stopped && !cancelled {
                for payload in [&first, &second] {
                    let Some(path) = xss::probe_path(route, name, &payload.text) else {
                        stopped = true;
                        break;
                    };
                    if let Some(reason) = self.probe_budget(deadline) {
                        limit(&mut self.report, reason);
                        stopped = true;
                        break;
                    }
                    if !active() {
                        self.report.status = "cancelled".into();
                        cancelled = true;
                        break;
                    }
                    let requests_left = self
                        .config
                        .max_requests
                        .saturating_sub(self.report.requests);
                    let bytes_left = self.config.max_bytes.saturating_sub(
                        self.report.bytes + self.report.coverage.unknown_body_reserve,
                    );
                    if requests_left == 0 || bytes_left < 32768 {
                        limit(
                            &mut self.report,
                            "XSS execution requires a fresh document and response-body budget",
                        );
                        stopped = true;
                        break;
                    }
                    let execution = xss::execute(
                        endpoint,
                        self.config,
                        &self.scope.origin,
                        &self.scope.root,
                        &path,
                        payload,
                        deadline,
                        active,
                        requests_left,
                        bytes_left,
                    );
                    self.report.requests += execution.usage.requests;
                    self.report.coverage.maintenance_requests += execution.usage.requests;
                    self.report.bytes += execution.usage.bytes;
                    self.report.coverage.maintenance_bytes += execution.usage.bytes;
                    self.report.coverage.unknown_body_reserve += execution.usage.unknown;
                    self.report.coverage.failures += execution.usage.failures;
                    if execution.stop == Some("cancelled") || !active() {
                        self.report.status = "cancelled".into();
                        cancelled = true;
                        break;
                    }
                    if execution.usage.requests == 0 {
                        limit(
                            &mut self.report,
                            "Isolated XSS execution renderer could not load the probe; the renderer, Chromium or remaining time was unavailable",
                        );
                        stopped = true;
                        break;
                    }
                    candidate.tests.push(execution.observation);
                }
            }
            if candidate.baseline.is_none()
                && candidate.control.is_none()
                && candidate.tests.is_empty()
            {
                omitted += 1;
            } else {
                if candidate
                    .baseline
                    .as_ref()
                    .is_some_and(|value| value.complete)
                    && candidate
                        .control
                        .as_ref()
                        .is_some_and(|value| value.complete)
                    && candidate.tests.len() == 2
                    && candidate.tests.iter().all(|test| test.complete)
                {
                    evaluated += 1;
                }
                if self.config.full_site || rows.len() < 4 {
                    let row = xss::Row::assess(route, name, &candidate);
                    if row.confidence == xss::Confidence::Confirmed {
                        confirmed += 1;
                    }
                    rows.push(row);
                } else {
                    omitted += 1;
                }
            }
            if stopped || cancelled {
                omitted += selected.len() - index - 1;
                break;
            }
        }
        append_section!(
            self.report.xss,
            Xss {
                candidates: rows.len() + omitted,
                evaluated,
                omitted,
                confirmed,
                rows,
            },
            confirmed
        );
        let note = "XSS execution runs only in isolated Chromium with the egress restriction and an inert marker oracle; payloads extract no data, read no cookies/storage/DOM text and send no external request. Confirmation means both markers executed with stable controls, not data access";
        if !self.report.limitations.iter().any(|text| text == note)
            && self.report.limitations.len() < 16
        {
            self.report.limitations.push(note.into());
        }
    }

    /// Bounded command-engine output-signature verification. See `command::evaluate`.
    fn verify_command(
        &mut self,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
    ) {
        let eligible = self.indicator_eligible(super::command::probe_path);
        let eligible = if self.config.full_site {
            fresh_candidates(
                eligible,
                self.checked_inputs.entry("verify_command").or_default(),
            )
        } else {
            eligible
        };
        let total = eligible.len();
        let selected = eligible
            .into_iter()
            .take(self.config.candidate_limit(self.config.max_command_checks))
            .collect::<Vec<_>>();
        let mut omitted = total.saturating_sub(selected.len());
        let nonce = crate::operations::id("command");
        let mut rows = Vec::new();
        let mut evaluated = 0;
        let mut confirmed = 0;
        for (index, (route, name)) in selected.iter().enumerate() {
            let (first, second) = super::command::payloads(&nonce, index);
            let (baseline_marker, control_marker, _) = verification::markers(&nonce, index);
            let mut candidate = CommandCandidate::default();
            let mut stopped = false;
            let mut cancelled = false;
            for (slot, value) in [
                (0u8, baseline_marker.as_str()),
                (1, control_marker.as_str()),
                (2, first.as_str()),
                (3, second.as_str()),
            ] {
                let Some(path) = super::command::probe_path(route, name, value) else {
                    stopped = true;
                    break;
                };
                let probe = {
                    let report = &mut self.report;
                    let robots = self.robots.as_ref();
                    fetch_probe(
                        report,
                        self.config,
                        endpoint,
                        robots,
                        deadline,
                        active,
                        &path,
                        "Robots policy excluded remaining command verification requests",
                        "Command verification request failed; transport errors were not blindly retried",
                    )
                };
                let probe = match probe {
                    Ok(probe) => probe,
                    Err(ProbeFailure::Cancelled) => {
                        cancelled = true;
                        break;
                    }
                    Err(ProbeFailure::Stopped) => {
                        stopped = true;
                        break;
                    }
                };
                let payload_present = probe.complete
                    && [&first, &second].iter().any(|payload| {
                        probe
                            .body
                            .windows(payload.len())
                            .any(|window| window == payload.as_bytes())
                    });
                let observation = CommandObservation {
                    status: probe.status,
                    body_hash: probe.complete.then(|| crate::operations::hash(&probe.body)),
                    length: probe.body.len(),
                    complete: probe.complete,
                    payload_present,
                    signature: probe
                        .complete
                        .then(|| super::command::signature(&probe.body))
                        .flatten(),
                };
                match slot {
                    0 => candidate.baseline = Some(observation),
                    1 => candidate.control = Some(observation),
                    _ => candidate.tests.push(observation),
                }
            }
            if candidate.baseline.is_none()
                && candidate.control.is_none()
                && candidate.tests.is_empty()
            {
                omitted += 1;
            } else {
                if candidate
                    .baseline
                    .as_ref()
                    .is_some_and(|value| value.complete)
                    && candidate
                        .control
                        .as_ref()
                        .is_some_and(|value| value.complete)
                    && candidate.tests.len() == 2
                    && candidate.tests.iter().all(|test| test.complete)
                {
                    evaluated += 1;
                }
                if self.config.full_site || rows.len() < 4 {
                    let row = super::command::Row::assess(route, name, &candidate);
                    if row.confidence == super::command::Confidence::Confirmed {
                        confirmed += 1;
                    }
                    rows.push(row);
                } else {
                    omitted += 1;
                }
            }
            if stopped || cancelled {
                omitted += selected.len() - index - 1;
                break;
            }
        }
        append_section!(
            self.report.command,
            Command {
                candidates: rows.len() + omitted,
                evaluated,
                omitted,
                confirmed,
                rows,
            },
            confirmed
        );
        let note = "Command-engine probes use inert shell-metacharacter GET query values; confirmation means both independent probes produced one stable command-engine signature with a shared body hash and controls did not. Injection, execution and data access are not established";
        if !self.report.limitations.iter().any(|text| text == note)
            && self.report.limitations.len() < 16
        {
            self.report.limitations.push(note.into());
        }
    }

    /// Bounded CRLF/header-injection verification. See `crlf::evaluate`.
    fn verify_crlf(
        &mut self,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
    ) {
        let eligible = self.indicator_eligible(super::crlf::probe_path);
        let eligible = if self.config.full_site {
            fresh_candidates(
                eligible,
                self.checked_inputs.entry("verify_crlf").or_default(),
            )
        } else {
            eligible
        };
        let total = eligible.len();
        let selected = eligible
            .into_iter()
            .take(self.config.candidate_limit(self.config.max_crlf_checks))
            .collect::<Vec<_>>();
        let mut omitted = total.saturating_sub(selected.len());
        let nonce = crate::operations::id("crlf");
        let mut rows = Vec::new();
        let mut evaluated = 0;
        let mut confirmed = 0;
        for (index, (route, name)) in selected.iter().enumerate() {
            let (first, second) = super::crlf::payloads(&nonce, index);
            let (baseline_marker, control_marker, _) = verification::markers(&nonce, index);
            let mut candidate = CrlfCandidate::default();
            let mut stopped = false;
            let mut cancelled = false;
            for (slot, value) in [
                (0u8, baseline_marker.as_str()),
                (1, control_marker.as_str()),
                (2, first.as_str()),
                (3, second.as_str()),
            ] {
                let Some(path) = super::crlf::probe_path(route, name, value) else {
                    stopped = true;
                    break;
                };
                let probe = {
                    let report = &mut self.report;
                    let robots = self.robots.as_ref();
                    fetch_probe(
                        report,
                        self.config,
                        endpoint,
                        robots,
                        deadline,
                        active,
                        &path,
                        "Robots policy excluded remaining CRLF verification requests",
                        "CRLF verification request failed; transport errors were not blindly retried",
                    )
                };
                let probe = match probe {
                    Ok(probe) => probe,
                    Err(ProbeFailure::Cancelled) => {
                        cancelled = true;
                        break;
                    }
                    Err(ProbeFailure::Stopped) => {
                        stopped = true;
                        break;
                    }
                };
                let payload_present = probe.complete
                    && [&first, &second].iter().any(|payload| {
                        probe
                            .body
                            .windows(payload.len())
                            .any(|window| window == payload.as_bytes())
                    });
                let observation = CrlfObservation {
                    status: probe.status,
                    body_hash: probe.complete.then(|| crate::operations::hash(&probe.body)),
                    length: probe.body.len(),
                    complete: probe.complete,
                    payload_present,
                    signature: probe
                        .complete
                        .then(|| super::crlf::header_signature(&probe.headers))
                        .flatten(),
                };
                match slot {
                    0 => candidate.baseline = Some(observation),
                    1 => candidate.control = Some(observation),
                    _ => candidate.tests.push(observation),
                }
            }
            if candidate.baseline.is_none()
                && candidate.control.is_none()
                && candidate.tests.is_empty()
            {
                omitted += 1;
            } else {
                if candidate
                    .baseline
                    .as_ref()
                    .is_some_and(|value| value.complete)
                    && candidate
                        .control
                        .as_ref()
                        .is_some_and(|value| value.complete)
                    && candidate.tests.len() == 2
                    && candidate.tests.iter().all(|test| test.complete)
                {
                    evaluated += 1;
                }
                if self.config.full_site || rows.len() < 4 {
                    let row = super::crlf::Row::assess(route, name, &candidate);
                    if row.confidence == super::crlf::Confidence::Confirmed {
                        confirmed += 1;
                    }
                    rows.push(row);
                } else {
                    omitted += 1;
                }
            }
            if stopped || cancelled {
                omitted += selected.len() - index - 1;
                break;
            }
        }
        append_section!(
            self.report.crlf,
            Crlf {
                candidates: rows.len() + omitted,
                evaluated,
                omitted,
                confirmed,
                rows,
            },
            confirmed
        );
        let note = "CRLF probes place percent-encoded CR/LF GET query values and inspect response header names; confirmation means both probes injected the same bounded response header and controls did not. Response splitting, cache poisoning and exploitation are not established";
        if !self.report.limitations.iter().any(|text| text == note)
            && self.report.limitations.len() < 16
        {
            self.report.limitations.push(note.into());
        }
    }

    /// Bounded open-redirect verification. See `redirect::evaluate`.
    fn verify_redirect(
        &mut self,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
    ) {
        let eligible = self
            .indicator_eligible(super::redirect::probe_path)
            .into_iter()
            .filter(|(_, name)| super::redirect::parameter(name))
            .collect::<std::collections::BTreeSet<_>>();
        let eligible = if self.config.full_site {
            fresh_candidates(
                eligible,
                self.checked_inputs.entry("verify_redirect").or_default(),
            )
        } else {
            eligible
        };
        let total = eligible.len();
        let selected = eligible
            .into_iter()
            .take(self.config.candidate_limit(self.config.max_redirect_checks))
            .collect::<Vec<_>>();
        let mut omitted = total.saturating_sub(selected.len());
        let nonce = crate::operations::id("redirect");
        let mut rows = Vec::new();
        let mut evaluated = 0;
        let mut confirmed = 0;
        for (index, (route, name)) in selected.iter().enumerate() {
            let (absolute, relative) = super::redirect::payloads(&nonce, index);
            let expected = super::redirect::probe_token(&nonce, index);
            let (baseline_marker, control_marker, _) = verification::markers(&nonce, index);
            let mut candidate = RedirectCandidate::default();
            let mut stopped = false;
            let mut cancelled = false;
            for (slot, value) in [
                (0u8, baseline_marker.as_str()),
                (1, control_marker.as_str()),
                (2, absolute.as_str()),
                (3, relative.as_str()),
            ] {
                let Some(path) = super::redirect::probe_path(route, name, value) else {
                    stopped = true;
                    break;
                };
                let probe = {
                    let report = &mut self.report;
                    let robots = self.robots.as_ref();
                    fetch_probe(
                        report,
                        self.config,
                        endpoint,
                        robots,
                        deadline,
                        active,
                        &path,
                        "Robots policy excluded remaining open-redirect verification requests",
                        "Open-redirect verification request failed; transport errors were not blindly retried",
                    )
                };
                let probe = match probe {
                    Ok(probe) => probe,
                    Err(ProbeFailure::Cancelled) => {
                        cancelled = true;
                        break;
                    }
                    Err(ProbeFailure::Stopped) => {
                        stopped = true;
                        break;
                    }
                };
                let observation = RedirectObservation {
                    status: probe.status,
                    body_hash: probe.complete.then(|| crate::operations::hash(&probe.body)),
                    length: probe.body.len(),
                    complete: probe.complete,
                    redirect_token: probe
                        .complete
                        .then(|| {
                            probe.headers.get("location").and_then(|location| {
                                super::redirect::location_token(location, &expected)
                            })
                        })
                        .flatten(),
                };
                match slot {
                    0 => candidate.baseline = Some(observation),
                    1 => candidate.control = Some(observation),
                    _ => candidate.tests.push(observation),
                }
            }
            if candidate.baseline.is_none()
                && candidate.control.is_none()
                && candidate.tests.is_empty()
            {
                omitted += 1;
            } else {
                if candidate
                    .baseline
                    .as_ref()
                    .is_some_and(|value| value.complete)
                    && candidate
                        .control
                        .as_ref()
                        .is_some_and(|value| value.complete)
                    && candidate.tests.len() == 2
                    && candidate.tests.iter().all(|test| test.complete)
                {
                    evaluated += 1;
                }
                if self.config.full_site || rows.len() < 4 {
                    let row = super::redirect::Row::assess(route, name, &candidate);
                    if row.confidence == super::redirect::Confidence::Confirmed {
                        confirmed += 1;
                    }
                    rows.push(row);
                } else {
                    omitted += 1;
                }
            }
            if stopped || cancelled {
                omitted += selected.len() - index - 1;
                break;
            }
        }
        append_section!(
            self.report.redirect,
            Redirect {
                candidates: rows.len() + omitted,
                evaluated,
                omitted,
                confirmed,
                rows,
            },
            confirmed
        );
        let note = "Open-redirect probes use absolute and scheme-relative .invalid URLs as GET query values and inspect only the Location host. Confirmation means both redirected to the reserved host while controls did not; no destination was contacted and victim impact is not established";
        if !self.report.limitations.iter().any(|text| text == note)
            && self.report.limitations.len() < 16
        {
            self.report.limitations.push(note.into());
        }
    }

    /// Bounded two-round LDAP directory-signature verification. See `ldap::evaluate`.
    fn verify_ldap(
        &mut self,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
    ) {
        let eligible = self.indicator_eligible(super::ldap::probe_path);
        let eligible = if self.config.full_site {
            fresh_candidates(
                eligible,
                self.checked_inputs.entry("verify_ldap").or_default(),
            )
        } else {
            eligible
        };
        let total = eligible.len();
        let selected = eligible
            .into_iter()
            .take(self.config.candidate_limit(self.config.max_ldap_checks))
            .collect::<Vec<_>>();
        let mut omitted = total.saturating_sub(selected.len());
        let nonce = crate::operations::id("ldap");
        let mut rows = Vec::new();
        let mut evaluated = 0;
        let mut confirmed = 0;
        for (index, (route, name)) in selected.iter().enumerate() {
            let (first, second) = super::ldap::payloads(&nonce, index);
            let mut candidate = LdapCandidate::default();
            let mut stopped = false;
            let mut cancelled = false;
            for round_index in 0..2 {
                let mut round = LdapRound::default();
                let (baseline_marker, control_marker, _) =
                    verification::markers(&nonce, index * 2 + round_index);
                for (slot, value) in [
                    (0u8, first.as_str()),
                    (1, second.as_str()),
                    (2, baseline_marker.as_str()),
                    (3, control_marker.as_str()),
                ] {
                    let Some(path) = super::ldap::probe_path(route, name, value) else {
                        stopped = true;
                        break;
                    };
                    let probe = {
                        let report = &mut self.report;
                        let robots = self.robots.as_ref();
                        fetch_probe(
                            report,
                            self.config,
                            endpoint,
                            robots,
                            deadline,
                            active,
                            &path,
                            "Robots policy excluded remaining LDAP verification requests",
                            "LDAP verification request failed; transport errors were not blindly retried",
                        )
                    };
                    let probe = match probe {
                        Ok(probe) => probe,
                        Err(ProbeFailure::Cancelled) => {
                            cancelled = true;
                            break;
                        }
                        Err(ProbeFailure::Stopped) => {
                            stopped = true;
                            break;
                        }
                    };
                    let payload_present = probe.complete
                        && [&first, &second].iter().any(|payload| {
                            probe
                                .body
                                .windows(payload.len())
                                .any(|window| window == payload.as_bytes())
                        });
                    let observation = LdapObservation {
                        status: probe.status,
                        body_hash: probe.complete.then(|| crate::operations::hash(&probe.body)),
                        length: probe.body.len(),
                        complete: probe.complete,
                        payload_present,
                        error_class: probe
                            .complete
                            .then(|| super::ldap::error_class(&probe.body))
                            .flatten(),
                    };
                    match slot {
                        0 => round.probe_a = Some(observation),
                        1 => round.probe_b = Some(observation),
                        2 => round.baseline = Some(observation),
                        _ => round.control = Some(observation),
                    }
                }
                candidate.rounds.push(round);
                if stopped || cancelled {
                    break;
                }
            }
            if candidate.rounds.iter().all(|round| {
                round.probe_a.is_none()
                    && round.probe_b.is_none()
                    && round.baseline.is_none()
                    && round.control.is_none()
            }) {
                omitted += 1;
            } else {
                if candidate.rounds.len() == 2
                    && candidate.rounds.iter().all(|round| {
                        [
                            round.probe_a.as_ref(),
                            round.probe_b.as_ref(),
                            round.baseline.as_ref(),
                            round.control.as_ref(),
                        ]
                        .iter()
                        .all(|slot| slot.is_some_and(|observation| observation.complete))
                    })
                {
                    evaluated += 1;
                }
                if self.config.full_site || rows.len() < 4 {
                    let row = super::ldap::Row::assess(route, name, &candidate);
                    if row.confidence == super::ldap::Confidence::Confirmed {
                        confirmed += 1;
                    }
                    rows.push(row);
                } else {
                    omitted += 1;
                }
            }
            if stopped || cancelled {
                omitted += selected.len() - index - 1;
                break;
            }
        }
        append_section!(
            self.report.ldap,
            Ldap {
                candidates: rows.len() + omitted,
                evaluated,
                omitted,
                confirmed,
                rows,
            },
            confirmed
        );
        let note = "LDAP probes use inert filter-shaped GET query values; confirmation means the same stable directory-error or result-differential signature reproduced on two rounds and controls did not. Injection, bypass, enumeration and data access are not established";
        if !self.report.limitations.iter().any(|text| text == note)
            && self.report.limitations.len() < 16
        {
            self.report.limitations.push(note.into());
        }
    }

    /// Bounded two-round XPath signature verification. See `xpath::evaluate`.
    fn verify_xpath(
        &mut self,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
    ) {
        let eligible = self.indicator_eligible(super::xpath::probe_path);
        let eligible = if self.config.full_site {
            fresh_candidates(
                eligible,
                self.checked_inputs.entry("verify_xpath").or_default(),
            )
        } else {
            eligible
        };
        let total = eligible.len();
        let selected = eligible
            .into_iter()
            .take(self.config.candidate_limit(self.config.max_xpath_checks))
            .collect::<Vec<_>>();
        let mut omitted = total.saturating_sub(selected.len());
        let nonce = crate::operations::id("xpath");
        let mut rows = Vec::new();
        let mut evaluated = 0;
        let mut confirmed = 0;
        for (index, (route, name)) in selected.iter().enumerate() {
            let (first, second) = super::xpath::payloads(&nonce, index);
            let mut candidate = XpathCandidate::default();
            let mut stopped = false;
            let mut cancelled = false;
            for round_index in 0..2 {
                let mut round = XpathRound::default();
                let (baseline_marker, control_marker, _) =
                    verification::markers(&nonce, index * 2 + round_index);
                for (slot, value) in [
                    (0u8, first.as_str()),
                    (1, second.as_str()),
                    (2, baseline_marker.as_str()),
                    (3, control_marker.as_str()),
                ] {
                    let Some(path) = super::xpath::probe_path(route, name, value) else {
                        stopped = true;
                        break;
                    };
                    let probe = {
                        let report = &mut self.report;
                        let robots = self.robots.as_ref();
                        fetch_probe(
                            report,
                            self.config,
                            endpoint,
                            robots,
                            deadline,
                            active,
                            &path,
                            "Robots policy excluded remaining XPath verification requests",
                            "XPath verification request failed; transport errors were not blindly retried",
                        )
                    };
                    let probe = match probe {
                        Ok(probe) => probe,
                        Err(ProbeFailure::Cancelled) => {
                            cancelled = true;
                            break;
                        }
                        Err(ProbeFailure::Stopped) => {
                            stopped = true;
                            break;
                        }
                    };
                    let payload_present = probe.complete
                        && [&first, &second].iter().any(|payload| {
                            probe
                                .body
                                .windows(payload.len())
                                .any(|window| window == payload.as_bytes())
                        });
                    let observation = XpathObservation {
                        status: probe.status,
                        body_hash: probe.complete.then(|| crate::operations::hash(&probe.body)),
                        length: probe.body.len(),
                        complete: probe.complete,
                        payload_present,
                        error_class: probe
                            .complete
                            .then(|| super::xpath::error_class(&probe.body))
                            .flatten(),
                    };
                    match slot {
                        0 => round.probe_a = Some(observation),
                        1 => round.probe_b = Some(observation),
                        2 => round.baseline = Some(observation),
                        _ => round.control = Some(observation),
                    }
                }
                candidate.rounds.push(round);
                if stopped || cancelled {
                    break;
                }
            }
            if candidate.rounds.iter().all(|round| {
                round.probe_a.is_none()
                    && round.probe_b.is_none()
                    && round.baseline.is_none()
                    && round.control.is_none()
            }) {
                omitted += 1;
            } else {
                if candidate.rounds.len() == 2
                    && candidate.rounds.iter().all(|round| {
                        [
                            round.probe_a.as_ref(),
                            round.probe_b.as_ref(),
                            round.baseline.as_ref(),
                            round.control.as_ref(),
                        ]
                        .iter()
                        .all(|slot| slot.is_some_and(|observation| observation.complete))
                    })
                {
                    evaluated += 1;
                }
                if self.config.full_site || rows.len() < 4 {
                    let row = super::xpath::Row::assess(route, name, &candidate);
                    if row.confidence == super::xpath::Confidence::Confirmed {
                        confirmed += 1;
                    }
                    rows.push(row);
                } else {
                    omitted += 1;
                }
            }
            if stopped || cancelled {
                omitted += selected.len() - index - 1;
                break;
            }
        }
        append_section!(
            self.report.xpath,
            Xpath {
                candidates: rows.len() + omitted,
                evaluated,
                omitted,
                confirmed,
                rows,
            },
            confirmed
        );
        let note = "XPath probes use inert predicate-shaped GET query values; confirmation means the same stable parser/evaluation signature or result differential reproduced on two rounds and controls did not. Injection, disclosure and data access are not established";
        if !self.report.limitations.iter().any(|text| text == note)
            && self.report.limitations.len() < 16
        {
            self.report.limitations.push(note.into());
        }
    }

    /// Bounded XML entity-expansion verification behind the declared fixtures. See
    /// `xxe::evaluate`. No external entity, network request or file path is ever sent.
    fn verify_xxe(
        &mut self,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
    ) {
        let fixtures = self.config.xxe_fixtures.clone();
        let total = fixtures.len();
        let selected = fixtures
            .into_iter()
            .take(self.config.candidate_limit(self.config.max_xxe_checks))
            .collect::<Vec<_>>();
        let mut omitted = total.saturating_sub(selected.len());
        let nonce = crate::operations::id("xxe");
        let mut rows = Vec::new();
        let mut evaluated = 0;
        let mut confirmed = 0;
        for (index, fixture) in selected.iter().enumerate() {
            if !in_scope(&self.scope.root, &fixture.path)
                || !policy::allows(self.config, &fixture.path)
                || self
                    .robots
                    .as_ref()
                    .is_some_and(|robots| !robots.allows(&fixture.path))
            {
                omitted += 1;
                limit(
                    &mut self.report,
                    "Declared XML fixtures outside the selected scope, path policy or robots rules were not probed",
                );
                continue;
            }
            let (first, second) = super::xxe::payloads(&nonce, index);
            let (Some(control_body), Some(first_body), Some(second_body)) = (
                super::xxe::body(&fixture.part, &fixture.filename, super::xxe::control_xml()),
                super::xxe::body(&fixture.part, &fixture.filename, &first.xml),
                super::xxe::body(&fixture.part, &fixture.filename, &second.xml),
            ) else {
                omitted += 1;
                continue;
            };
            let content_type = super::xxe::content_type();
            let mut permit = super::xxe::Permit::new();
            let mut candidate = XxeCandidate::default();
            let mut stopped = false;
            let mut cancelled = false;
            for (slot, (body, payload)) in [
                (0u8, (control_body.as_str(), None)),
                (1, (control_body.as_str(), None)),
                (2, (first_body.as_str(), Some(&first))),
                (3, (second_body.as_str(), Some(&second))),
            ] {
                if !permit.claim() {
                    stopped = true;
                    break;
                }
                let probe = {
                    let report = &mut self.report;
                    post_probe(
                        report,
                        self.config,
                        endpoint,
                        deadline,
                        active,
                        &fixture.path,
                        &content_type,
                        body.as_bytes(),
                        "XML verification request failed; transport errors were not blindly retried",
                    )
                };
                let probe = match probe {
                    Ok(probe) => probe,
                    Err(ProbeFailure::Cancelled) => {
                        cancelled = true;
                        break;
                    }
                    Err(ProbeFailure::Stopped) => {
                        stopped = true;
                        break;
                    }
                };
                let payload_present =
                    probe.complete && super::xxe::raw_payload_present(&probe.body);
                let observation = XxeObservation {
                    status: probe.status,
                    body_hash: probe.complete.then(|| crate::operations::hash(&probe.body)),
                    length: probe.body.len(),
                    complete: probe.complete,
                    payload_present,
                    signature: probe
                        .complete
                        .then(|| {
                            payload.and_then(|payload| {
                                super::xxe::entity_signature(&probe.body, payload)
                            })
                        })
                        .flatten(),
                };
                match slot {
                    0 => candidate.baseline = Some(observation),
                    1 => candidate.control = Some(observation),
                    _ => candidate.tests.push(observation),
                }
            }
            if candidate.baseline.is_none()
                && candidate.control.is_none()
                && candidate.tests.is_empty()
            {
                omitted += 1;
            } else {
                if candidate
                    .baseline
                    .as_ref()
                    .is_some_and(|value| value.complete)
                    && candidate
                        .control
                        .as_ref()
                        .is_some_and(|value| value.complete)
                    && candidate.tests.len() == 2
                    && candidate.tests.iter().all(|test| test.complete)
                {
                    evaluated += 1;
                }
                if self.config.full_site || rows.len() < 4 {
                    let row = super::xxe::Row::assess(&fixture.path, &fixture.part, &candidate);
                    if row.confidence == super::xxe::Confidence::Confirmed {
                        confirmed += 1;
                    }
                    rows.push(row);
                } else {
                    omitted += 1;
                }
            }
            if stopped || cancelled {
                omitted += selected.len() - index - 1;
                break;
            }
        }
        self.report.xxe = Some(Xxe {
            candidates: rows.len() + omitted,
            evaluated,
            omitted,
            confirmed,
            rows,
        });
        let note = "XML entity probes send one approved XML document as a single multipart text/xml part; confirmation means both documents expanded their own local entity and controls did not. External entities, file disclosure, SSRF and data access are not established";
        if !self.report.limitations.iter().any(|text| text == note)
            && self.report.limitations.len() < 16
        {
            self.report.limitations.push(note.into());
        }
    }

    /// Bounded stored-XSS confirmation behind the declared write/read fixtures. Two approved
    /// writes are sent exactly once each; the read-back document is executed once per payload in
    /// the isolated renderer. Restoration failure is never confirmed.
    fn verify_stored_xss(
        &mut self,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
    ) {
        let fixtures = self.config.stored_xss_fixtures.clone();
        let total = fixtures.len();
        let selected = fixtures
            .into_iter()
            .take(
                self.config
                    .candidate_limit(self.config.max_stored_xss_checks),
            )
            .collect::<Vec<_>>();
        let mut omitted = total.saturating_sub(selected.len());
        let nonce = crate::operations::id("stored-xss");
        let mut rows = Vec::new();
        let mut evaluated = 0;
        let mut confirmed = 0;
        for (index, fixture) in selected.iter().enumerate() {
            let declared = std::iter::once(fixture.read_path.as_str())
                .chain(std::iter::once(fixture.permit.path.as_str()))
                .chain(fixture.restoration.iter().map(|step| step.path.as_str()));
            if declared.clone().any(|path| {
                !in_scope(&self.scope.root, path)
                    || !policy::allows(self.config, path)
                    || self
                        .robots
                        .as_ref()
                        .is_some_and(|robots| !robots.allows(path))
            }) {
                omitted += 1;
                limit(
                    &mut self.report,
                    "Declared stored-XSS fixture paths outside the selected scope, path policy or robots rules were not probed",
                );
                continue;
            }
            let (first, second) = super::stored_xss::payloads(&nonce, index);
            let mut permit = super::stored_xss::WritePermit::new();
            let mut candidate = StoredCandidate::default();
            let mut stopped = false;
            let mut cancelled = false;
            let mut wrote = 0usize;
            let read = |state: &mut Self,
                        active: &mut dyn FnMut() -> bool,
                        reason: &'static str|
             -> Result<Probe, ProbeFailure> {
                let report = &mut state.report;
                let robots = state.robots.as_ref();
                fetch_probe(
                    report,
                    state.config,
                    endpoint,
                    robots,
                    deadline,
                    active,
                    &fixture.read_path,
                    "Robots policy excluded remaining stored-XSS read-back requests",
                    reason,
                )
            };
            for slot in 0..2 {
                let probe = match read(
                    self,
                    active,
                    "Stored-XSS read-back control failed; transport errors were not blindly retried",
                ) {
                    Ok(probe) => probe,
                    Err(ProbeFailure::Cancelled) => {
                        cancelled = true;
                        break;
                    }
                    Err(ProbeFailure::Stopped) => {
                        stopped = true;
                        break;
                    }
                };
                let observation = StoredObservation {
                    status: probe.status,
                    body_hash: probe.complete.then(|| crate::operations::hash(&probe.body)),
                    length: probe.body.len(),
                    complete: probe.complete,
                    marker_present: false,
                    oracle_fired: false,
                };
                if slot == 0 {
                    candidate.baseline = Some(observation);
                } else {
                    candidate.control = Some(observation);
                }
            }
            if !stopped && !cancelled {
                for payload in [&first, &second] {
                    let Some((content_type, body)) =
                        fixture.permit.render(&fixture.payload_field, &payload.text)
                    else {
                        stopped = true;
                        break;
                    };
                    if !permit.claim() {
                        stopped = true;
                        break;
                    }
                    let write = {
                        let report = &mut self.report;
                        post_probe(
                            report,
                            self.config,
                            endpoint,
                            deadline,
                            active,
                            &fixture.permit.path,
                            &content_type,
                            body.as_bytes(),
                            "Stored-XSS approved write failed; the write was not retried",
                        )
                    };
                    let write = match write {
                        Ok(probe) => {
                            wrote += 1;
                            StoredWrite {
                                status: probe.status,
                                length: probe.body.len(),
                                complete: probe.complete,
                                attempts: 1,
                            }
                        }
                        Err(ProbeFailure::Cancelled) => {
                            cancelled = true;
                            break;
                        }
                        Err(ProbeFailure::Stopped) => {
                            stopped = true;
                            break;
                        }
                    };
                    let read_back = match read(
                        self,
                        active,
                        "Stored-XSS read-back request failed; transport errors were not blindly retried",
                    ) {
                        Ok(probe) => probe,
                        Err(ProbeFailure::Cancelled) => {
                            cancelled = true;
                            break;
                        }
                        Err(ProbeFailure::Stopped) => {
                            stopped = true;
                            break;
                        }
                    };
                    let marker_present = read_back.complete
                        && super::stored_xss::contains_marker(&read_back.body, &payload.marker);
                    let requests_left = self
                        .config
                        .max_requests
                        .saturating_sub(self.report.requests);
                    let bytes_left = self.config.max_bytes.saturating_sub(
                        self.report.bytes + self.report.coverage.unknown_body_reserve,
                    );
                    if requests_left == 0 || bytes_left < 32768 {
                        limit(
                            &mut self.report,
                            "Stored-XSS execution requires a fresh document and response-body budget",
                        );
                        stopped = true;
                        break;
                    }
                    let execution = super::xss::execute(
                        endpoint,
                        self.config,
                        &self.scope.origin,
                        &self.scope.root,
                        &fixture.read_path,
                        &super::xss::Payload {
                            kind: super::xss::PayloadKind::TagContext,
                            text: payload.text.clone(),
                            marker: payload.marker.clone(),
                        },
                        deadline,
                        active,
                        requests_left,
                        bytes_left,
                    );
                    self.report.requests += execution.usage.requests;
                    self.report.coverage.maintenance_requests += execution.usage.requests;
                    self.report.bytes += execution.usage.bytes;
                    self.report.coverage.maintenance_bytes += execution.usage.bytes;
                    self.report.coverage.unknown_body_reserve += execution.usage.unknown;
                    self.report.coverage.failures += execution.usage.failures;
                    if execution.stop == Some("cancelled") || !active() {
                        self.report.status = "cancelled".into();
                        cancelled = true;
                        break;
                    }
                    let observation = StoredObservation {
                        status: read_back.status,
                        body_hash: read_back
                            .complete
                            .then(|| crate::operations::hash(&read_back.body)),
                        length: read_back.body.len(),
                        complete: read_back.complete,
                        marker_present,
                        oracle_fired: execution.observation.oracle_fired,
                    };
                    candidate.tests.push(StoredTest {
                        write,
                        read: observation,
                    });
                }
            }
            // A write that already reached the origin must be restored even when a later
            // read-back or render step stopped; cancellation cannot send anything further.
            let restoration = if fixture.disposable {
                Restoration::Disposable
            } else if cancelled || wrote == 0 {
                Restoration::NotRun
            } else {
                self.run_restoration(endpoint, deadline, active, fixture)
            };
            candidate.restoration = Some(restoration);
            if candidate.baseline.is_none()
                && candidate.control.is_none()
                && candidate.tests.is_empty()
            {
                omitted += 1;
            } else {
                if candidate
                    .baseline
                    .as_ref()
                    .is_some_and(|value| value.complete)
                    && candidate
                        .control
                        .as_ref()
                        .is_some_and(|value| value.complete)
                    && candidate.tests.len() == 2
                    && candidate.tests.iter().all(|test| {
                        test.write.complete && test.write.attempts == 1 && test.read.complete
                    })
                {
                    evaluated += 1;
                }
                if self.config.full_site || rows.len() < 4 {
                    let row = super::stored_xss::Row::assess(
                        &fixture.read_path,
                        &fixture.permit.path,
                        &fixture.payload_field,
                        &candidate,
                    );
                    if row.confidence == super::stored_xss::Confidence::Confirmed {
                        confirmed += 1;
                    }
                    rows.push(row);
                } else {
                    omitted += 1;
                }
            }
            if stopped || cancelled {
                omitted += selected.len() - index - 1;
                break;
            }
        }
        self.report.stored_xss = Some(StoredXss {
            candidates: rows.len() + omitted,
            evaluated,
            omitted,
            confirmed,
            rows,
        });
        let note = "Stored-XSS verification needs an operator-declared write/read fixture and one-use permit; each payload is written and read back once and runs only the inert marker oracle. Confirmation means stored marker execution in this scoped fixture, not data access";
        if !self.report.limitations.iter().any(|text| text == note)
            && self.report.limitations.len() < 16
        {
            self.report.limitations.push(note.into());
        }
    }

    /// Run the declared restoration program at most once. Any failed or unreachable step is
    /// reported as failure so the row can never be confirmed.
    fn run_restoration(
        &mut self,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
        fixture: &super::stored_xss::Fixture,
    ) -> Restoration {
        for step in &fixture.restoration {
            let result = match step.method {
                super::stored_xss::RestoreMethod::Get => {
                    let report = &mut self.report;
                    let robots = self.robots.as_ref();
                    fetch_probe(
                        report,
                        self.config,
                        endpoint,
                        robots,
                        deadline,
                        active,
                        &step.path,
                        "Robots policy excluded the declared restoration request",
                        "Restoration request failed; transport errors were not blindly retried",
                    )
                }
                super::stored_xss::RestoreMethod::Post => {
                    let Some((content_type, body)) = step.render() else {
                        return Restoration::Failed;
                    };
                    let report = &mut self.report;
                    post_probe(
                        report,
                        self.config,
                        endpoint,
                        deadline,
                        active,
                        &step.path,
                        &content_type,
                        body.as_bytes(),
                        "Restoration request failed; transport errors were not blindly retried",
                    )
                }
            };
            match result {
                Ok(probe) if probe.complete && (200..400).contains(&probe.status) => {}
                Ok(_) => return Restoration::Failed,
                Err(ProbeFailure::Cancelled) => {
                    self.report.status = "cancelled".into();
                    return Restoration::NotRun;
                }
                Err(ProbeFailure::Stopped) => return Restoration::NotRun,
            }
        }
        Restoration::Succeeded
    }
}

fn in_scope(root: &str, path: &str) -> bool {
    root.is_empty() || path == root || path.starts_with(&format!("{root}/"))
}

/// One bounded probe response used by the W4 injection families.
struct Probe {
    status: u16,
    headers: std::collections::BTreeMap<String, String>,
    body: Vec<u8>,
    complete: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProbeFailure {
    /// Robots policy, budget, deadline or transport stopped the probe.
    Stopped,
    /// The run was cancelled; the report status is already set.
    Cancelled,
}

/// One bounded GET probe through the pinned native transport with the shared policy gates,
/// budget and maintenance accounting. Redirects are never followed.
#[allow(clippy::too_many_arguments)]
// Web documents need a larger response allowance than protocol metadata probes.
// Reserve header space and charge failed reads conservatively against the same budget.
fn response_allowance(report: &Report, config: &Config) -> usize {
    if config.full_site {
        return crate::native_http::CRAWL_BODY_LIMIT;
    }
    config
        .max_bytes
        .saturating_sub(report.bytes)
        .saturating_sub(report.coverage.unknown_body_reserve)
        .saturating_sub(16384)
        .min(crate::native_http::CRAWL_BODY_LIMIT)
}
/// Injected-probe fetch. Probes stay on the short workflow timeout and keep the
/// strict parser: a probe response that is short of its declared length or
/// otherwise framed differently is `not_assessed`, never analysed.
fn fetch_probe_resource(
    report: &mut Report,
    config: &Config,
    endpoint: Endpoint<'_>,
    path: &str,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<Response, crate::native_wire::Error> {
    let response = if !config.full_site {
        crate::native_http::workflow_resource(endpoint, path, "GET", deadline, active)
    } else {
        let allowance = response_allowance(report, config).min(1024 * 1024);
        if allowance < 1024 {
            return Err(crate::native_wire::Error::ByteLimit);
        }
        crate::native_http::browser_resource(endpoint, path, allowance, deadline, active)
    };
    if let Ok(response) = &response
        && config.retain_http_evidence
    {
        super::http_evidence::record(report, path, response);
    }
    response
}
fn fetch_resource(
    report: &mut Report,
    config: &Config,
    endpoint: Endpoint<'_>,
    path: &str,
    kind: Kind,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<Response, crate::native_wire::Error> {
    // Discovery analyses the response itself, so it uses the remaining byte
    // allowance (bounded by the crawl ceiling) rather than the short protocol
    // probe limit. Assets get the larger ceiling because bundles are large.
    let allowance = response_allowance(report, config);
    let cap = if kind == Kind::Asset {
        crate::native_http::CRAWL_BODY_LIMIT
    } else {
        1024 * 1024
    };
    let limit = allowance.min(cap);
    if limit < 1024 {
        return Err(crate::native_wire::Error::ByteLimit);
    }
    let response = crate::native_http::crawl_resource(endpoint, path, limit, deadline, active);
    if let Ok(response) = &response
        && config.retain_http_evidence
    {
        super::http_evidence::record(report, path, response);
    }
    response
}

#[allow(clippy::too_many_arguments)]
fn fetch_probe(
    report: &mut Report,
    config: &Config,
    endpoint: Endpoint<'_>,
    robots: Option<&Robots>,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
    path: &str,
    robots_reason: &'static str,
    failure_reason: &'static str,
) -> Result<Probe, ProbeFailure> {
    if robots.is_some_and(|robots| !robots.allows(path)) {
        limit(report, robots_reason);
        return Err(ProbeFailure::Stopped);
    }
    if let Some(reason) = probe_budget_static(report, config, deadline) {
        limit(report, reason);
        return Err(ProbeFailure::Stopped);
    }
    if !active() {
        report.status = "cancelled".into();
        return Err(ProbeFailure::Cancelled);
    }
    report.requests += 1;
    report.coverage.maintenance_requests += 1;
    let response = fetch_probe_resource(report, config, endpoint, path, deadline, active);
    let response = match response {
        Ok(response) => response,
        Err(_) => {
            report.coverage.unknown_body_reserve += if config.full_site { 1064960 } else { 32768 };
            report.coverage.failures += 1;
            if !active() {
                report.status = "cancelled".into();
                return Err(ProbeFailure::Cancelled);
            }
            limit(report, failure_reason);
            return Err(ProbeFailure::Stopped);
        }
    };
    let collected = if report.version >= 4 {
        response.collected_bytes
    } else {
        response.body.len()
    };
    report.bytes += collected;
    report.coverage.maintenance_bytes += collected;
    let complete = !response.ambiguous.contains("content-encoding")
        && response
            .headers
            .get("content-encoding")
            .is_none_or(|value| value.eq_ignore_ascii_case("identity"));
    if !complete {
        report.coverage.unknown_body_reserve += response.body.len();
    }
    Ok(Probe {
        status: response.status,
        headers: response.headers,
        body: response.body,
        complete,
    })
}

/// One bounded approved POST through the existing credential transport. The caller owns the
/// one-use permit; this helper never retries and accounts every request as maintenance work.
#[allow(clippy::too_many_arguments)]
fn post_probe(
    report: &mut Report,
    config: &Config,
    endpoint: Endpoint<'_>,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
    path: &str,
    content_type: &str,
    body: &[u8],
    failure_reason: &'static str,
) -> Result<Probe, ProbeFailure> {
    if let Some(reason) = probe_budget_static(report, config, deadline) {
        limit(report, reason);
        return Err(ProbeFailure::Stopped);
    }
    if !active() {
        report.status = "cancelled".into();
        return Err(ProbeFailure::Cancelled);
    }
    report.requests += 1;
    report.coverage.maintenance_requests += 1;
    let request = crate::native_http::CredentialRequest {
        path,
        method: "POST",
        headers: &[],
        body,
        content_type,
    };
    let response = crate::native_http::credential_resource(endpoint, request, "", deadline, active);
    let response = match response {
        Ok(response) => response,
        Err(_) => {
            report.coverage.unknown_body_reserve += 32768;
            report.coverage.failures += 1;
            if !active() {
                report.status = "cancelled".into();
                return Err(ProbeFailure::Cancelled);
            }
            limit(report, failure_reason);
            return Err(ProbeFailure::Stopped);
        }
    };
    if config.retain_http_evidence {
        super::http_evidence::record(report, path, &response);
    }
    let collected = if report.version >= 4 {
        response.collected_bytes
    } else {
        response.body.len()
    };
    report.bytes += collected;
    report.coverage.maintenance_bytes += collected;
    let complete = !response.ambiguous.contains("content-encoding")
        && response
            .headers
            .get("content-encoding")
            .is_none_or(|value| value.eq_ignore_ascii_case("identity"));
    if !complete {
        report.coverage.unknown_body_reserve += response.body.len();
    }
    Ok(Probe {
        status: response.status,
        headers: response.headers,
        body: response.body,
        complete,
    })
}
fn probe_budget_static(
    report: &Report,
    config: &Config,
    deadline: Instant,
) -> Option<&'static str> {
    if Instant::now() >= deadline {
        Some("Elapsed-time limit reached")
    } else if !config.full_site && report.requests >= config.max_requests {
        Some("Page/request limit reached")
    } else if !config.full_site
        && report
            .bytes
            .saturating_add(report.coverage.unknown_body_reserve)
            .saturating_add(32768)
            > config.max_bytes
    {
        Some("Response-body byte budget reached")
    } else {
        None
    }
}
fn retry_delay(response: &Response, attempt: u8) -> Option<Duration> {
    if response.ambiguous.contains("retry-after") {
        return None;
    }
    if let Some(value) = response.headers.get("retry-after") {
        let seconds = value.parse::<u64>().ok()?;
        return (seconds <= 2).then(|| Duration::from_secs(seconds));
    }
    Some(Duration::from_millis(100u64 << attempt))
}
pub(super) fn initial_report(
    endpoint: Endpoint<'_>,
    seed: &str,
    restricted: bool,
    config: &Config,
) -> Report {
    let scope = scope::Scope::new(
        endpoint.host,
        endpoint.address.port(),
        endpoint.tls,
        seed,
        restricted && !config.full_site,
    );
    let fallback = crate::targets::http_url(
        if endpoint.tls { "https" } else { "http" },
        endpoint.host,
        endpoint.address.port(),
        "/",
    );
    Report {exchanges:vec![],suggestions:vec![],full_site:config.full_site,version:if config.browser.enabled {4}else{3},assessed_at:crate::store::now(),origin:scope.as_ref().map(|s|s.origin.clone()).unwrap_or_else(||fallback.trim_end_matches('/').into()),root:scope.as_ref().map(|s|policy::display(&s.root,config,false)).unwrap_or_default(),status:"complete".into(),requests:0,bytes:0,blocked:0,pages:vec![],surfaces:vec![],limitations:vec!["Bounded unauthenticated GET discovery; no form submission, authenticated journey replay or injection verification".into()],coverage:Coverage::default(),templates:Default::default(),checkpoint:None,api:Default::default(),browser:None,session:None,verification:None,markup:None,sql:None,sql_diff:None,traversal:None,template:None,nosql:None,ssrf:None,xss:None,authorization:None,bfla:None,stored_xss:None,command:None,ldap:None,xpath:None,xxe:None,crlf:None,redirect:None}
}
pub fn run(
    endpoint: Endpoint<'_>,
    seed: &str,
    restricted: bool,
    proxy: &str,
    config: &Config,
    active: &mut dyn FnMut() -> bool,
) -> Report {
    if !config.sessions.is_empty() {
        let mut report = initial_report(endpoint, seed, restricted, config);
        report.status = "unassessed".into();
        limit(
            &mut report,
            "Session references require a workspace-aware discovery context",
        );
        return report;
    }
    run_with_runtime(
        endpoint,
        seed,
        restricted,
        proxy,
        config,
        active,
        Runtime {
            deadline: config.deadline(),
            transport: None,
            account_collected_bytes: false,
        },
    )
}
pub(super) fn run_with_runtime<'a>(
    endpoint: Endpoint<'_>,
    seed: &str,
    restricted: bool,
    proxy: &str,
    config: &'a Config,
    active: &mut dyn FnMut() -> bool,
    runtime: Runtime<'a>,
) -> Report {
    let scope = scope::Scope::new(
        endpoint.host,
        endpoint.address.port(),
        endpoint.tls,
        seed,
        restricted && !config.full_site,
    );
    let mut report = initial_report(endpoint, seed, restricted, config);
    if runtime.account_collected_bytes {
        report.version = 5;
    }
    if let Some(transport) = runtime.transport.as_ref() {
        report.version = 5;
        report.session = Some(transport.evidence());
        report.limitations.clear();
        report.limitations.push("Scoped GET discovery with explicit identity assertions; no form submission or injection verification".into());
    }
    if !config.enabled || config.validate().is_err() || scope.is_none() || !endpoint.is_unicast() {
        report.status = "unassessed".into();
        report
            .limitations
            .push("Disabled or unsupported discovery scope/configuration".into());
        return report;
    }
    if !proxy.is_empty() {
        report.status = "unassessed".into();
        report.limitations.push(
            "Native crawler proxy transport is unavailable; no direct connection was substituted"
                .into(),
        );
        return report;
    }
    let scope = scope.unwrap();
    let Some(seed) = scope.resolve(seed, seed) else {
        report.status = "unassessed".into();
        return report;
    };
    if config.resume.as_ref().is_some_and(|checkpoint| {
        checkpoint.origin != scope.origin || checkpoint.root != scope.root
    }) {
        report.status = "unassessed".into();
        report.limitations.push(
            "Resume origin/subtree differs from the selected endpoint; no request sent".into(),
        );
        return report;
    }
    let origin_scope = scope::Scope::new(
        endpoint.host,
        endpoint.address.port(),
        endpoint.tls,
        "/",
        false,
    )
    .unwrap();
    let mut state = State {
        declared_checks_done: false,
        script_assets: Default::default(),
        static_assets: Default::default(),
        verified_surface_count: 0,
        checked_inputs: Default::default(),
        live: crate::scan_runtime::live::current()
            .map(|control| control.web.observer().configured(config)),
        config,
        scope,
        origin_scope,
        seed: seed.clone(),
        frontier: Frontier::new(config),
        report,
        robots: None,
        robots_blocked: false,
        controls: vec![],
        control_generation: 0,
        sitemap_jobs: 0,
        prefetched: Default::default(),
        render_queue: Default::default(),
        collecting_static: config.full_site,
        api: inventory::Tracker::default(),
        transport: runtime.transport,
    };
    if let Some(checkpoint) = &config.resume {
        state.report.coverage.inherited_omissions = checkpoint.omitted;
        if checkpoint.omitted > 0 {
            limit(
                &mut state.report,
                "Earlier run omitted candidates or content; this continuation does not restore that missing coverage",
            );
        }
    }
    if config.resume.is_none() {
        if config.full_site {
            state.frontier.offer(
                "/".into(),
                0,
                "seed",
                Kind::Page,
                config,
                &mut state.report.coverage,
            );
        }
        state.frontier.offer(
            seed,
            0,
            "seed",
            Kind::Page,
            config,
            &mut state.report.coverage,
        );
    }
    for catalog in &config.api_catalogs {
        state.catalog(catalog.clone(), 1);
    }
    let mut prefix = VecDeque::new();
    if config.discover_robots
        && let Some(job) = state.prefix("/robots.txt".into(), Kind::Robots)
    {
        prefix.push_back(job);
    }
    if config.soft404_checks {
        let nonce = crate::operations::id("control");
        for index in 0..2 {
            let path = format!("{}/.cumo-absent-{nonce}-{index}", state.scope.root);
            if let Some(job) = state.prefix(path, Kind::Control) {
                prefix.push_back(job);
            }
        }
    }
    if config.discover_sitemap
        && let Some(job) = state.prefix("/sitemap.xml".into(), Kind::Sitemap)
    {
        prefix.push_back(job);
        state.sitemap_jobs += 1;
    }
    if config.discover_paths && config.max_path_probes > 0 {
        // Directory discovery is part of the crawl phase. Candidates are seeded into the
        // same bounded frontier before the crawl loop, so they obey scope, robots, path
        // policy, depth, duplicate and budget gates exactly like discovered links, and no
        // detection family can start until this frontier is exhausted.
        let seed_route = state.seed.split('?').next().unwrap_or("");
        let last_segment = seed_route.rsplit('/').next().unwrap_or("");
        if !last_segment.is_empty() && last_segment.contains('.') {
            // A file-like seed such as `/app/index.php` scopes discovery to one
            // resource. Joining directory candidates to it would probe
            // `/app/index.php/admin` and consume the budget without evidence.
            limit(
                &mut state.report,
                "Directory discovery skipped because the target path names a single resource",
            );
        } else {
            let prefix_root = if state.scope.root == "/" {
                "/".to_string()
            } else {
                format!("{}/", state.scope.root)
            };
            for candidate in paths::candidates().into_iter().take(config.max_path_probes) {
                let Some(path) = paths::under(&prefix_root, candidate) else {
                    continue;
                };
                state.frontier.offer(
                    path,
                    1,
                    "directory",
                    Kind::Page,
                    config,
                    &mut state.report.coverage,
                );
            }
        }
    }
    if config.full_site && config.discover_paths {
        let (checks, _) = crate::vulnerability::exposure_probe_plan(None);
        for check in checks {
            state.offer("/", &check.path, 1, "cumo-rule", Kind::Page);
        }
    }
    prefix.append(&mut state.frontier.queue);
    state.frontier.queue = prefix;
    let deadline = runtime.deadline;
    let mut cadence = Instant::now();
    let mut next_verification = 1;
    while let Some(mut job) = state.frontier.queue.pop_front() {
        if config.browser.enabled && !config.full_site && job.kind == Kind::Page {
            state.frontier.queue.push_front(job);
            break;
        }
        let reason = if state.robots_blocked {
            Some("Robots policy blocked the remaining frontier")
        } else if Instant::now() >= deadline {
            Some("Elapsed-time limit reached")
        } else if !config.full_site
            && (state.report.requests >= config.max_requests
                || state.report.pages.len() >= config.max_pages)
        {
            Some("Page/request limit reached")
        } else if !config.full_site
            && state
                .report
                .bytes
                .saturating_add(state.report.coverage.unknown_body_reserve)
                .saturating_add(32768)
                > config.max_bytes
        {
            Some("Response-body byte budget reached")
        } else {
            None
        };
        if let Some(reason) = reason {
            state.frontier.queue.push_front(job);
            limit(&mut state.report, reason);
            break;
        }
        if !active() {
            state.frontier.queue.push_front(job);
            state.report.status = "cancelled".into();
            break;
        }
        if job.source == "api" && !state.api.permitted(&state.report.api, &job.path) {
            state.report.coverage.api_deferred += 1;
            limit(
                &mut state.report,
                "API continuation requires the original eligible declaration; missing/conflicting declarations were not executed",
            );
            continue;
        }
        if job.kind != Kind::Robots
            && state
                .robots
                .as_ref()
                .is_some_and(|policy| !policy.allows(&job.path))
        {
            state.report.coverage.rejected_robots += 1;
            state.api.update(
                &mut state.report.api,
                &job.path,
                "not_assessed",
                "robots_excluded",
                None,
            );
            continue;
        }
        while Instant::now() < cadence && Instant::now() < deadline && active() {
            std::thread::sleep(Duration::from_millis(5));
        }
        if !active() {
            state.frontier.queue.push_front(job);
            state.report.status = "cancelled".into();
            break;
        }
        if Instant::now() >= deadline {
            state.frontier.queue.push_front(job);
            limit(&mut state.report, "Elapsed-time limit reached");
            break;
        }
        if job.attempt > 0 {
            state.report.coverage.retries += 1;
        }
        if state.frontier.seen.len() < 128 {
            state.frontier.seen.insert(frontier::hash(&job.path));
        }
        state.prefetch(&job, endpoint, deadline, active);
        let attempted = state.report.requests;
        let response = state.collect(endpoint, &job, deadline, active);
        cadence = Instant::now()
            + if crate::scan_runtime::live::current().is_some() {
                Duration::ZERO
            } else {
                Duration::from_millis(100)
            };
        let response = match response {
            Ok(response) => response,
            Err(_) => {
                state.report.coverage.failures += usize::from(state.report.requests > attempted);
                state.api.update(
                    &mut state.report.api,
                    &job.path,
                    "not_assessed",
                    "transport_failed",
                    None,
                );
                if !active() {
                    state.frontier.queue.push_front(job);
                    state.report.status = "cancelled".into();
                    break;
                }
                if state.report.session.is_some() {
                    state.frontier.queue.push_front(job);
                    limit(
                        &mut state.report,
                        "Session identity, scope or shared budget stopped this role; no anonymous fallback",
                    );
                    break;
                }
                if job.kind == Kind::Robots {
                    state.robots_blocked = !config.full_site;
                }
                limit(
                    &mut state.report,
                    "Request failed or returned unsupported framing; transport/parser errors were not blindly retried",
                );
                continue;
            }
        };
        state.report.bytes += if state.report.version >= 4 {
            response.collected_bytes
        } else {
            response.body.len()
        };
        if [429, 502, 503, 504].contains(&response.status) && job.attempt < config.max_retries {
            if let Some(delay) = retry_delay(&response, job.attempt) {
                state.report.coverage.discarded_bytes += if state.report.version >= 4 {
                    response.collected_bytes
                } else {
                    response.body.len()
                };
                job.attempt += 1;
                state.frontier.queue.push_front(job);
                cadence = cadence.max(Instant::now() + delay);
                continue;
            } else {
                limit(
                    &mut state.report,
                    "Unsupported or excessive Retry-After; no earlier retry was substituted",
                );
            }
        }
        let throttled = matches!(response.status, 429 | 503);
        state.consume(&job, response);
        state.publish_live();
        if config.full_site
            && job.kind == Kind::Page
            && state.transport.is_none()
            && !throttled
            && state.report.pages.len() >= next_verification
            && active()
        {
            state.verify_discovered(endpoint, deadline, active);
            state.verify_declared(endpoint, deadline, active);
            next_verification = state.report.pages.len().saturating_add(32);
            state.live_phase("crawl");
        }
        if throttled {
            state.frontier.queue.push_front(job);
            limit(
                &mut state.report,
                "Origin throttled or unavailable; remaining requests deferred",
            );
            break;
        }
    }
    // Drain cached transport responses before rendering. Full-site verification
    // already runs in discovery batches; the final pass covers remaining inputs.
    state.collecting_static = false;
    for (_, response) in std::mem::take(&mut state.prefetched) {
        if let Ok(response) = response {
            let bytes = if state.report.version >= 4 {
                response.collected_bytes
            } else {
                response.body.len()
            };
            state.report.bytes += bytes;
            state.report.coverage.discarded_bytes += bytes;
        }
    }
    if config.browser.enabled {
        if config.full_site {
            state.frontier.queue.append(&mut state.render_queue);
        }
        state.live_phase("browser");
        browser::run(&mut state, endpoint, deadline, active);
    }
    state.verify_discovered(endpoint, deadline, active);
    state.verify_declared(endpoint, deadline, active);
    state.live_check(None);
    let c = &state.report.coverage;
    state.report.blocked = c.rejected_scope
        + c.rejected_policy
        + c.rejected_robots
        + c.query_suppressed
        + c.query_limited
        + state.report.browser.as_ref().map_or(0, |browser| {
            browser
                .events
                .iter()
                .filter(|event| event.outcome == "blocked")
                .count()
        });
    if c.query_suppressed
        + c.query_limited
        + c.depth_limited
        + c.frontier_limited
        + c.template_limited
        + c.rejected_policy
        + c.rejected_robots
        > 0
    {
        limit(
            &mut state.report,
            "Configured path/query/depth/template/robots limits excluded candidates; see exact coverage counters",
        );
    }
    if state.report.session.is_some() {
        state.report.coverage.pending = state.frontier.queue.len();
        state.report.coverage.checkpoint_omitted = state.report.coverage.pending;
    } else {
        state.report.checkpoint = state.frontier.checkpoint(
            &state.scope.origin,
            &state.scope.root,
            config,
            &mut state.report.coverage,
        );
    }
    state.report.templates = std::mem::take(&mut state.frontier.templates);
    if state.report.coverage.pending > 0 {
        limit(
            &mut state.report,
            "Frontier remains; only safe non-query paths can be resumed",
        );
    }
    if state.report.requests == 0 && state.report.status != "cancelled" {
        state.report.status = "unassessed".into();
    } else if state.report.pages.is_empty()
        && state.report.coverage.pending == 0
        && state.report.status != "cancelled"
    {
        state.report.status = "failed".into();
    }
    for row in &mut state.report.api.operations {
        for binding in &mut row.bindings {
            if binding.state == "queued" {
                binding.state = "not_assessed".into();
                binding.reason = "frontier_or_budget".into();
            }
        }
        inventory::summarize(row);
    }
    if state.report.api.omitted > 0 {
        limit(
            &mut state.report,
            "API operation inventory limit reached; omitted declarations remain unassessed",
        );
    }
    state.publish_live();
    state.report
}

#[cfg(test)]
mod discovery_order_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use std::thread;

    /// Records the request order so the assertion can show that no detection
    /// probe was sent while the crawl frontier still had pages to fetch.
    #[test]
    fn detection_starts_only_after_the_crawl_frontier_is_exhausted() {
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
                paths.push(path);
                let body = "<a href='child'>child</a>";
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
            }
            paths
        });
        let endpoint = Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        };
        let config = Config {
            enabled: true,
            reflection_checks: true,
            max_reflection_checks: 1,
            ..Default::default()
        };
        let report = run(endpoint, "/?id=1", false, "", &config, &mut || true);
        done.store(true, Ordering::Release);
        let paths = worker.join().unwrap();
        let child = paths
            .iter()
            .position(|path| path == "/child")
            .unwrap_or_else(|| panic!("crawl did not reach the child page: {paths:?}"));
        let probe = paths
            .iter()
            .position(|path| path.contains("cumo-"))
            .unwrap_or_else(|| panic!("verification sent no probe: {paths:?}"));
        assert!(
            child < probe,
            "detection probe ran before the crawl finished: {paths:?}"
        );
        assert!(
            report
                .surfaces
                .iter()
                .any(|surface| surface.insertions.iter().any(|i| i.name == "id"))
        );
    }
}

#[cfg(test)]
mod progressive_tests {
    use super::*;
    #[test]
    fn new_inputs_are_checked_before_frontier_exhaustion_without_rechecking_old_inputs() {
        let config = Config {
            full_site: true,
            reflection_checks: true,
            sql_checks: true,
            ..Default::default()
        };
        let endpoint = Endpoint {
            address: "127.0.0.1:80".parse().unwrap(),
            host: "example.test",
            interface: "",
            tls: false,
        };
        let scope = scope::Scope::new(endpoint.host, 80, false, "/", false).unwrap();
        let mut state = State {
            declared_checks_done: false,
            script_assets: Default::default(),
            static_assets: Default::default(),
            verified_surface_count: 0,
            checked_inputs: Default::default(),
            live: None,
            config: &config,
            scope: scope.clone(),
            origin_scope: scope,
            seed: "/".into(),
            frontier: Frontier::new(&config),
            report: initial_report(endpoint, "/", false, &config),
            robots: None,
            robots_blocked: false,
            controls: vec![],
            control_generation: 0,
            sitemap_jobs: 0,
            prefetched: Default::default(),
            render_queue: Default::default(),
            collecting_static: true,
            api: Default::default(),
            transport: None,
        };
        state.frontier.queue.push_back(Job::new(
            "/still-discovering".into(),
            1,
            "link",
            Kind::Page,
        ));
        let surface = |name: &str| Surface {
            path: "/search".into(),
            source: "link".into(),
            method: "GET".into(),
            inputs: vec![name.into()],
            insertions: vec![Insertion {
                name: name.into(),
                placement: Placement::Query,
            }],
            password: false,
        };
        state.report.surfaces.push(surface("q"));
        // Cancellation at the transport boundary guarantees this test sends no traffic.
        state.verify_discovered(
            endpoint,
            Instant::now() + Duration::from_secs(1),
            &mut || false,
        );
        assert_eq!(state.frontier.queue.len(), 1);
        assert_eq!(state.report.verification.as_ref().unwrap().candidates, 1);
        assert_eq!(state.report.sql.as_ref().unwrap().candidates, 1);
        state.report.surfaces.push(surface("q"));
        state.report.surfaces.push(surface("page"));
        state.verify_discovered(
            endpoint,
            Instant::now() + Duration::from_secs(1),
            &mut || false,
        );
        assert_eq!(state.report.verification.as_ref().unwrap().candidates, 2);
        assert_eq!(state.report.sql.as_ref().unwrap().candidates, 2);
        assert_eq!(state.report.surfaces.len(), 3);
        assert_eq!(state.report.requests, 0);
        state.verify_discovered(
            endpoint,
            Instant::now() + Duration::from_secs(1),
            &mut || false,
        );
        assert_eq!(state.report.verification.as_ref().unwrap().candidates, 2);
        assert_eq!(state.report.sql.as_ref().unwrap().omitted, 2);
        assert!(
            state.report.validate().is_ok(),
            "{:?}",
            state.report.validate()
        );
    }
    #[test]
    fn merging_batches_retains_rows_and_counters() {
        let row = |name: &str| sql::Row::assess("/search", name, &SqlCandidate::default());
        let mut section = Some(Sql {
            candidates: 1,
            evaluated: 0,
            omitted: 0,
            confirmed: 0,
            rows: vec![row("q")],
        });
        append_section!(
            section,
            Sql {
                candidates: 2,
                evaluated: 0,
                omitted: 1,
                confirmed: 0,
                rows: vec![row("page")]
            },
            confirmed
        );
        let section = section.unwrap();
        assert_eq!(section.candidates, 3);
        assert_eq!(section.omitted, 1);
        assert_eq!(section.rows.len(), 2);
        assert_eq!(section.rows[0].name, "q");
        assert_eq!(section.rows[1].name, "page");
        section.validate_for_coverage(|_| true, true).unwrap();
    }
}
