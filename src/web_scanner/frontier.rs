// SPDX-License-Identifier: AGPL-3.0-only
use super::{Config, MAX_DEPTH_CEILING, MAX_PAGES_CEILING, ResourceBudget, policy, scope};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Coverage {
    pub candidates: usize,
    pub api_deferred: usize,
    pub admitted: usize,
    pub sitemaps: usize,
    pub unsupported_documents: usize,
    pub duplicates: usize,
    pub rejected_scope: usize,
    pub rejected_policy: usize,
    pub rejected_robots: usize,
    pub query_suppressed: usize,
    pub query_limited: usize,
    pub depth_limited: usize,
    pub frontier_limited: usize,
    pub template_limited: usize,
    pub retries: usize,
    pub failures: usize,
    pub soft404_candidates: usize,
    pub omitted_surfaces: usize,
    pub checkpoint_omitted: usize,
    pub inherited_omissions: usize,
    pub pending: usize,
    pub discarded_bytes: usize,
    pub unknown_body_reserve: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub maintenance_requests: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub maintenance_bytes: usize,
    /// Effective whole-site resource envelope for report validation and surface
    /// recording; kept out of the serialized report so the wire format is stable.
    #[serde(skip)]
    pub(crate) resource_budget: ResourceBudget,
}
fn is_zero(value: &usize) -> bool {
    *value == 0
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    #[default]
    Page,
    Robots,
    Sitemap,
    Control,
    Asset,
    /// Sensitive file/backup/directory candidate from the bounded plan5 corpus.
    Sensitive,
    /// Nonce control used to model a soft-404 catch-all in one directory.
    SensitiveControl,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pending {
    pub path: String,
    pub depth: u8,
    pub source: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub version: u8,
    pub origin: String,
    pub root: String,
    pub policy_hash: String,
    pub omitted: usize,
    pub seen: Vec<String>,
    pub pending: Vec<Pending>,
    pub templates: BTreeMap<String, usize>,
    pub queries: BTreeMap<String, usize>,
}
pub fn hash(value: &str) -> String {
    crate::operations::hash(value.as_bytes())
}
fn digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}
impl Checkpoint {
    pub fn validate(&self) -> Result<(), String> {
        let origin =
            crate::targets::Target::parse(&self.origin).map_err(|_| "Invalid checkpoint origin")?;
        if self.version != 1
            || self.origin.len() > 320
            || origin.scheme.is_none()
            || origin.path != "/"
            || !digest(&self.policy_hash)
            || self.seen.len() > MAX_PAGES_CEILING
            || self.pending.len() > MAX_PAGES_CEILING
            || self.templates.len() > MAX_PAGES_CEILING
            || self.queries.len() > MAX_PAGES_CEILING
            || !self.seen.iter().all(|value| digest(value))
            || self.seen.iter().collect::<BTreeSet<_>>().len() != self.seen.len()
            || self.pending.is_empty()
            || self.omitted > 16384
        {
            return Err("Invalid native web checkpoint envelope".into());
        }
        let root = if self.root.is_empty() {
            "/"
        } else {
            &self.root
        };
        if scope::normalize(root).as_deref() != Some(root)
            || root.contains('?')
            || self.root.contains('{')
        {
            return Err("Invalid checkpoint root".into());
        }
        let mut keys = BTreeSet::new();
        let root_prefix = if self.root.is_empty() || self.root == "/" {
            "/".to_string()
        } else {
            format!("{}/", self.root)
        };
        for job in &self.pending {
            if scope::normalize(&job.path).as_deref() != Some(&job.path)
                || job.path.contains('?')
                || job.depth > MAX_DEPTH_CEILING
                || ![
                    "seed",
                    "link",
                    "pagination",
                    "sitemap",
                    "javascript",
                    "directory",
                    "cumo-rule",
                ]
                .contains(&job.source.as_str())
                || !scope::navigable(&job.path)
                || !self.seen.contains(&hash(&job.path))
                || !keys.insert(&job.path)
                || (!self.root.is_empty()
                    && job.path != self.root
                    && !job.path.starts_with(&root_prefix))
            {
                return Err("Invalid checkpoint pending path".into());
            }
        }
        if self.templates.iter().any(|(path, count)| {
            scope::normalize(path).as_deref() != Some(path)
                || path.contains('?')
                || *count == 0
                || *count > MAX_PAGES_CEILING
        }) || self
            .queries
            .iter()
            .any(|(key, count)| !digest(key) || *count == 0 || *count > 8)
        {
            return Err("Invalid checkpoint frontier accounting".into());
        }
        Ok(())
    }
}
#[derive(Clone)]
pub struct Job {
    pub path: String,
    pub depth: u8,
    pub source: String,
    pub kind: Kind,
    pub attempt: u8,
}
impl Job {
    pub fn new(path: String, depth: u8, source: &str, kind: Kind) -> Self {
        Self {
            path,
            depth,
            source: source.into(),
            kind,
            attempt: 0,
        }
    }
}
pub struct Frontier {
    pub queue: VecDeque<Job>,
    pub seen: BTreeSet<String>,
    pub templates: BTreeMap<String, usize>,
    pub queries: BTreeMap<String, usize>,
    generation_seen: Option<BTreeSet<String>>,
}
impl Frontier {
    pub fn new(config: &Config) -> Self {
        let mut result = Self {
            queue: VecDeque::new(),
            seen: BTreeSet::new(),
            templates: BTreeMap::new(),
            queries: BTreeMap::new(),
            generation_seen: None,
        };
        if let Some(checkpoint) = &config.resume {
            result.seen.extend(checkpoint.seen.clone());
            result.templates = checkpoint.templates.clone();
            result.queries = checkpoint.queries.clone();
            result.queue.extend(
                checkpoint
                    .pending
                    .iter()
                    .map(|job| Job::new(job.path.clone(), job.depth, &job.source, Kind::Page)),
            );
        }
        result
    }
    pub fn offer(
        &mut self,
        path: String,
        depth: u8,
        source: &str,
        kind: Kind,
        config: &Config,
        coverage: &mut Coverage,
    ) {
        coverage.candidates += 1;
        if !policy::allows(config, &path) {
            coverage.rejected_policy += 1;
            return;
        }
        if !scope::navigable(scope::location(&path).as_str()) {
            coverage.rejected_policy += 1;
            return;
        }
        if source != "seed"
            && path.contains('?')
            && (kind != Kind::Page
                || (!config.full_site && config.max_query_variants == 0)
                || !policy::query_allowed(&path, config))
        {
            coverage.query_suppressed += 1;
            return;
        }
        let key = hash(&path);
        if self
            .generation_seen
            .as_ref()
            .unwrap_or(&self.seen)
            .contains(&key)
        {
            coverage.duplicates += 1;
            return;
        }
        if !config.full_site && depth > config.max_depth {
            coverage.depth_limited += 1;
            return;
        }
        let known = self.seen.contains(&key);
        let seen_limit = if config.full_site {
            config.budget.max_pages
        } else {
            MAX_PAGES_CEILING
        };
        if !known && self.seen.len() >= seen_limit {
            coverage.frontier_limited += 1;
            return;
        }
        let queue_limit = if config.full_site {
            config.budget.max_frontier
        } else {
            super::HARD_MAX_FRONTIER
        };
        if self.queue.len() >= queue_limit {
            coverage.frontier_limited += 1;
            return;
        }
        let template = policy::display(&path, config, true);
        if !config.full_site
            && !known
            && self.templates.get(&template).copied().unwrap_or(0) >= config.max_template_variants
        {
            coverage.template_limited += 1;
            return;
        }
        let query = policy::query_key(&path);
        if !config.full_site
            && source != "seed"
            && path.contains('?')
            && !known
            && self.queries.get(&query).copied().unwrap_or(0) >= config.max_query_variants
        {
            coverage.query_limited += 1;
            return;
        }
        if !known {
            *self.templates.entry(template).or_default() += 1;
        }
        if !known && path.contains('?') {
            *self.queries.entry(query).or_default() += 1;
        }
        coverage.admitted += 1;
        self.seen.insert(key.clone());
        if let Some(seen) = &mut self.generation_seen {
            seen.insert(key);
        }
        self.queue.push_back(Job::new(path, depth, source, kind));
    }
    /// Recollect a seed in a fresh renderer while retaining unique path/variant limits
    /// and outstanding admissions. No old response is reusable in the new generation.
    pub fn restart_generation(
        &mut self,
        seed: &str,
        config: &Config,
        coverage: &mut Coverage,
    ) -> bool {
        self.generation_seen = Some(self.queue.iter().map(|job| hash(&job.path)).collect());
        if let Some(index) = self.queue.iter().position(|job| job.path == seed) {
            let job = self.queue.remove(index).expect("existing queued seed");
            self.queue.push_front(job);
            return true;
        }
        self.offer(seed.into(), 0, "seed", Kind::Page, config, coverage);
        if let Some(index) = self.queue.iter().position(|job| job.path == seed) {
            let job = self.queue.remove(index).expect("admitted queued seed");
            self.queue.push_front(job);
            return true;
        }
        false
    }
    pub fn checkpoint(
        &self,
        origin: &str,
        root: &str,
        config: &Config,
        coverage: &mut Coverage,
    ) -> Option<Checkpoint> {
        coverage.pending = self.queue.len();
        if config.full_site {
            coverage.checkpoint_omitted = coverage.pending;
            return None;
        }
        if config.browser.enabled {
            coverage.checkpoint_omitted += self.queue.len();
            return None;
        }
        if policy::display(root, config, false) != root {
            coverage.checkpoint_omitted += self.queue.len();
            return None;
        }
        let pending = self
            .queue
            .iter()
            .filter_map(|job| {
                if job.kind != Kind::Page
                    || job.source == "api"
                    || job.path.contains('?')
                    || policy::display(&job.path, config, false) != job.path
                {
                    coverage.checkpoint_omitted += 1;
                    None
                } else {
                    Some(Pending {
                        path: job.path.clone(),
                        depth: job.depth,
                        source: job.source.clone(),
                    })
                }
            })
            .collect::<Vec<_>>();
        if pending.is_empty() {
            return None;
        }
        let omitted = config
            .resume
            .as_ref()
            .map_or(0, |checkpoint| checkpoint.omitted)
            + coverage.checkpoint_omitted
            + coverage.depth_limited
            + coverage.frontier_limited
            + coverage.template_limited
            + coverage.query_limited
            + coverage.failures
            + coverage.unsupported_documents;
        if omitted > 16384 {
            coverage.checkpoint_omitted = coverage.pending;
            return None;
        }
        Some(Checkpoint {
            version: 1,
            origin: origin.into(),
            root: root.into(),
            policy_hash: policy::fingerprint(config),
            omitted,
            seen: self.seen.iter().cloned().collect(),
            pending,
            templates: self.templates.clone(),
            queries: self.queries.clone(),
        })
    }
}

#[cfg(test)]
mod full_site_checkpoint_tests {
    use super::*;
    #[test]
    fn full_site_admits_the_configured_directory_corpus() {
        let config = Config {
            enabled: true,
            full_site: true,
            discover_paths: true,
            max_path_probes: 512,
            ..Default::default()
        };
        let mut frontier = Frontier::new(&config);
        let mut coverage = Coverage::default();
        for candidate in crate::web_scanner::paths::candidates() {
            frontier.offer(
                candidate.into(),
                1,
                "directory",
                Kind::Page,
                &config,
                &mut coverage,
            );
        }
        let corpus = crate::web_scanner::paths::candidates();
        assert_eq!(coverage.candidates, corpus.len());
        assert_eq!(coverage.admitted + coverage.rejected_policy, corpus.len());
        assert!(
            frontier
                .queue
                .iter()
                .any(|job| job.path == "/ftp" && job.source == "directory"),
            "full-site discovery must admit the built-in /ftp candidate"
        );
    }
    #[test]
    fn directory_candidates_remain_valid_in_a_bounded_checkpoint() {
        let config = Config {
            enabled: true,
            max_pages: 8,
            max_requests: 16,
            ..Default::default()
        };
        let mut frontier = Frontier::new(&config);
        let mut coverage = Coverage::default();
        frontier.offer(
            "/admin".into(),
            1,
            "directory",
            Kind::Page,
            &config,
            &mut coverage,
        );
        let checkpoint = frontier
            .checkpoint("https://example.test", "/", &config, &mut coverage)
            .expect("bounded directory candidates form a checkpoint");
        checkpoint
            .validate()
            .expect("a checkpoint written by the scanner must reopen");
    }
    #[test]
    fn pending_full_site_paths_are_explicitly_unrepresented_by_a_legacy_checkpoint() {
        let config = Config {
            full_site: true,
            ..Default::default()
        };
        let mut frontier = Frontier::new(&config);
        let mut coverage = Coverage::default();
        frontier.offer(
            "/pending".into(),
            0,
            "seed",
            Kind::Page,
            &config,
            &mut coverage,
        );
        assert!(
            frontier
                .checkpoint("https://example.test", "/", &config, &mut coverage)
                .is_none()
        );
        assert_eq!(coverage.pending, 1);
        assert_eq!(coverage.checkpoint_omitted, coverage.pending);
    }
}
