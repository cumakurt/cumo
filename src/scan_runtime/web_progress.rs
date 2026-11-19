// SPDX-License-Identifier: AGPL-3.0-only
//! Ephemeral, redacted Web scan observations for the task workspace.
use crate::web_scanner::{Page, Report, Suggestion};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
static NEXT_OBSERVER: AtomicU64 = AtomicU64::new(1);
const PREVIEW_PAGES: usize = 64;
#[derive(Clone, Debug, Serialize)]
pub struct PagePreview {
    pub path: String,
    pub status: u16,
    pub media_type: String,
    pub identity_hash: String,
}
impl From<&Page> for PagePreview {
    fn from(page: &Page) -> Self {
        Self {
            path: page.path.clone(),
            status: page.status,
            media_type: page.media_type.clone(),
            identity_hash: page.identity_hash.clone(),
        }
    }
}
// Keep the same chronological order as persisted pages. Consumers can take
// the tail for recent discoveries without selecting the oldest live entries.
fn page_preview(pages: &[Page]) -> Vec<PagePreview> {
    pages[pages.len().saturating_sub(PREVIEW_PAGES)..]
        .iter()
        .map(PagePreview::from)
        .collect()
}
#[derive(Clone, Debug, Default, Serialize)]
pub struct RuleProgress {
    pub id: String,
    pub title: String,
    pub evaluated: usize,
    pub indicators: usize,
    pub observed: usize,
    pub unassessed: usize,
}
fn accumulate_checks(rows: &mut BTreeMap<String, RuleProgress>, pages: &[Page]) {
    for page in pages {
        for check in &page.checks {
            let row = rows
                .entry(check.id.clone())
                .or_insert_with(|| RuleProgress {
                    id: check.id.clone(),
                    title: check.title.clone(),
                    ..Default::default()
                });
            match check.status.as_str() {
                "risk_indicator" => {
                    row.evaluated += 1;
                    row.indicators += 1;
                }
                "observed" => {
                    row.evaluated += 1;
                    row.observed += 1;
                }
                _ => row.unassessed += 1,
            }
        }
    }
}
pub fn recorded_checks(report: &Report) -> Vec<RuleProgress> {
    let mut rows = BTreeMap::new();
    accumulate_checks(&mut rows, &report.pages);
    rows.into_values().collect()
}
#[derive(Clone, Debug, Serialize)]
pub struct FamilyProgress {
    pub id: &'static str,
    pub enabled: bool,
    pub state: &'static str,
    pub candidates: Option<usize>,
    pub evaluated: Option<usize>,
    pub omitted: Option<usize>,
}
pub fn families(
    report: &Report,
    config: &crate::web_scanner::Config,
    active: Option<&str>,
    ended: bool,
) -> Vec<FamilyProgress> {
    let mut rows = Vec::new();
    macro_rules! family {
        ($id:literal, $enabled:expr, $section:ident) => {{
            let section = report.$section.as_ref();
            rows.push(FamilyProgress {
                id: $id,
                enabled: $enabled || section.is_some(),
                state: if active == Some($id) && $enabled {
                    "running"
                } else if report.status == "unassessed" && section.is_some() {
                    "not_assessed"
                } else if let Some(section) = section {
                    if section.candidates == 0 {
                        "no_candidates"
                    } else if section.evaluated == 0 {
                        "not_assessed"
                    } else if section.omitted > 0 || section.evaluated < section.candidates {
                        "partial"
                    } else {
                        "evaluated"
                    }
                } else if !$enabled {
                    "disabled"
                } else if active == Some($id) {
                    "running"
                } else if ended {
                    "not_assessed"
                } else {
                    "pending"
                },
                candidates: section.map(|row| row.candidates),
                evaluated: section.map(|row| row.evaluated),
                omitted: section.map(|row| row.omitted),
            });
        }};
    }
    family!("reflection", config.reflection_checks, verification);
    family!("markup", config.markup_checks, markup);
    family!("sql", config.sql_checks, sql);
    family!(
        "sql_diff",
        config.sql_diff_checks || config.sql_timing_checks,
        sql_diff
    );
    family!("traversal", config.traversal_checks, traversal);
    family!("template", config.template_checks, template);
    family!("nosql", config.nosql_checks, nosql);
    family!("ssrf", config.ssrf_checks, ssrf);
    family!("xss_execution", config.xss_execution_checks, xss);
    family!("command", config.command_checks, command);
    family!("crlf", config.crlf_checks, crlf);
    family!("redirect", config.redirect_checks, redirect);
    family!("ldap", config.ldap_checks, ldap);
    family!("xpath", config.xpath_checks, xpath);
    family!("xxe", config.xxe_checks, xxe);
    family!("stored_xss", config.stored_xss_checks, stored_xss);
    family!("authorization", config.authorization_checks, authorization);
    family!("bfla", config.bfla_checks, bfla);
    rows
}
#[derive(Clone, Debug, Serialize)]
pub struct Progress {
    pub origin: String,
    pub phase: String,
    pub requests: usize,
    pub pages: usize,
    pub pending: usize,
    pub failures: usize,
    pub preview: Vec<PagePreview>,
    pub preview_limit: usize,
    pub suggestions: Vec<Suggestion>,
    pub active_check: Option<&'static str>,
    pub rule_checks: Vec<RuleProgress>,
    pub families: Vec<FamilyProgress>,
}
#[derive(Default)]
pub struct Registry(Mutex<BTreeMap<u64, Progress>>);
impl Registry {
    pub fn snapshot(&self) -> Vec<Progress> {
        self.0.lock().unwrap().values().cloned().collect()
    }
    pub fn observer(self: &Arc<Self>) -> Observer {
        Observer {
            registry: self.clone(),
            id: NEXT_OBSERVER.fetch_add(1, Ordering::Relaxed),
            phase: "crawl",
            active_check: None,
            config: crate::web_scanner::Config::default(),
        }
    }
}
pub struct Observer {
    registry: Arc<Registry>,
    id: u64,
    phase: &'static str,
    active_check: Option<&'static str>,
    config: crate::web_scanner::Config,
}
impl Observer {
    pub fn configured(mut self, config: &crate::web_scanner::Config) -> Self {
        self.config = config.clone();
        self
    }
    pub fn active_check(&mut self, family: Option<&'static str>) {
        self.active_check = family;
    }

    pub fn phase(&mut self, phase: &'static str) {
        self.phase = phase;
    }
    pub fn publish(&self, report: &Report, pending: usize) {
        // Paths are the report's privacy projection, never the raw frontier or body.
        let preview = page_preview(&report.pages);
        let mut registry = self.registry.0.lock().unwrap();
        let previous = registry
            .get(&self.id)
            .filter(|row| row.pages <= report.pages.len());
        let start = previous.map_or(0, |row| row.pages);
        let mut rules = previous
            .map(|row| {
                row.rule_checks
                    .iter()
                    .cloned()
                    .map(|check| (check.id.clone(), check))
                    .collect()
            })
            .unwrap_or_default();
        accumulate_checks(&mut rules, &report.pages[start..]);
        registry.insert(
            self.id,
            Progress {
                origin: report.origin.clone(),
                phase: self.phase.into(),
                requests: report.requests,
                pages: report.pages.len(),
                pending,
                failures: report.coverage.failures,
                preview,
                preview_limit: PREVIEW_PAGES,
                suggestions: report.suggestions.clone(),
                active_check: self.active_check,
                rule_checks: rules.into_values().collect(),
                families: families(report, &self.config, self.active_check, false),
            },
        );
    }
}
impl Drop for Observer {
    fn drop(&mut self) {
        if let Some(progress) = self.registry.0.lock().unwrap().get_mut(&self.id) {
            progress.phase = "complete".into();
            progress.active_check = None;
            for family in &mut progress.families {
                if matches!(family.state, "pending" | "running") {
                    family.state = "not_assessed";
                }
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn redirect_authorization_and_historical_ledgers_have_explicit_states() {
        let endpoint = crate::native_wire::Endpoint {
            address: "127.0.0.1:80".parse().unwrap(),
            host: "fixture.test",
            interface: "",
            tls: false,
        };
        let mut report =
            crate::web_scanner::run(endpoint, "/", false, "", &Default::default(), &mut || false);
        let config = crate::web_scanner::Config {
            redirect_checks: true,
            authorization_checks: true,
            bfla_checks: true,
            ..Default::default()
        };
        let rows = families(&report, &config, None, true);
        for id in ["redirect", "authorization", "bfla"] {
            assert_eq!(
                rows.iter().find(|row| row.id == id).unwrap().state,
                "not_assessed"
            );
        }
        report.status = "complete".into();
        report.redirect = Some(serde_json::from_value(serde_json::json!({"candidates":0,"evaluated":0,"omitted":0,"confirmed":0,"rows":[]})).unwrap());
        assert_eq!(
            families(&report, &config, None, true)
                .iter()
                .find(|row| row.id == "redirect")
                .unwrap()
                .state,
            "no_candidates"
        );
        report.status = "unassessed".into();
        assert_eq!(
            families(&report, &config, None, true)
                .iter()
                .find(|row| row.id == "redirect")
                .unwrap()
                .state,
            "not_assessed"
        );
    }

    #[test]
    fn execution_counts_do_not_invent_findings_or_repeat_pages() {
        let endpoint = crate::native_wire::Endpoint {
            address: "127.0.0.1:80".parse().unwrap(),
            host: "example.test",
            interface: "",
            tls: false,
        };
        let mut config = crate::web_scanner::Config::default();
        assert!(!config.enabled); // Disabled runner constructs a report without network traffic.
        let mut report = crate::web_scanner::run(endpoint, "/", false, "", &config, &mut || false);
        config.sql_checks = true;
        let registry = Arc::new(Registry::default());
        let mut observer = registry.observer().configured(&config);
        report.pages.push(serde_json::from_value(serde_json::json!({
            "path":"/", "status":200,"media_type":"text/html","depth":0,"bytes":1,"body_hash":null,"body_complete":true,
            "checks":[{"id":"info","title":"Observed header","status":"observed","severity":"info"},{"id":"risk","title":"Missing policy","status":"risk_indicator","severity":"low"}]
        })).unwrap());
        observer.publish(&report, 0);
        observer.publish(&report, 0);
        let snapshot = registry.snapshot();
        assert_eq!(
            snapshot[0]
                .rule_checks
                .iter()
                .map(|row| row.evaluated)
                .sum::<usize>(),
            2
        );
        assert_eq!(
            snapshot[0]
                .rule_checks
                .iter()
                .map(|row| row.indicators)
                .sum::<usize>(),
            1
        );
        assert_eq!(
            snapshot[0]
                .families
                .iter()
                .find(|row| row.id == "sql")
                .unwrap()
                .state,
            "pending"
        );
        report.sql = Some(serde_json::from_value(serde_json::json!({"candidates":0,"evaluated":0,"omitted":0,"confirmed":0,"rows":[]})).unwrap());
        observer.active_check(Some("sql"));
        observer.publish(&report, 0);
        assert_eq!(
            registry.snapshot()[0]
                .families
                .iter()
                .find(|row| row.id == "sql")
                .unwrap()
                .state,
            "running"
        );
        drop(observer);
        assert_eq!(
            registry.snapshot()[0]
                .families
                .iter()
                .find(|row| row.id == "sql")
                .unwrap()
                .state,
            "not_assessed"
        );
    }
    #[test]
    fn live_preview_is_chronological_and_retains_the_newest_pages() {
        let pages: Vec<Page> = (0..70)
            .map(|index| {
                serde_json::from_value(serde_json::json!({
                    "path": format!("/page/{index}"), "status":200,"media_type":"text/html",
                    "depth":0,"bytes":1,"body_hash":null,"body_complete":true,"checks":[]
                }))
                .unwrap()
            })
            .collect();
        let preview = page_preview(&pages);
        assert_eq!(preview.len(), 64);
        assert_eq!(preview.first().unwrap().path, "/page/6");
        assert_eq!(preview.last().unwrap().path, "/page/69");
        assert_eq!(pages.len(), 70);
        assert!(page_preview(&[]).is_empty());
    }
    #[test]
    fn contexts_keep_separate_totals_and_finish_without_losing_observations() {
        let registry = Arc::new(Registry::default());
        let endpoint = crate::native_wire::Endpoint {
            address: "127.0.0.1:80".parse().unwrap(),
            host: "example.test",
            interface: "",
            tls: false,
        };
        let config = crate::web_scanner::Config::default();
        let mut report = crate::web_scanner::run(endpoint, "/", false, "", &config, &mut || false);
        report.requests = 7;
        let first = registry.observer();
        first.publish(&report, 3);
        let mut second = registry.observer();
        second.phase("detection");
        second.publish(&report, 0);
        assert_eq!(
            registry
                .snapshot()
                .iter()
                .map(|row| row.requests)
                .sum::<usize>(),
            14
        );
        drop(first);
        let rows = registry.snapshot();
        assert_eq!(rows[0].phase, "complete");
        assert_eq!(rows[0].pending, 3);
        assert_eq!(rows[1].phase, "detection");
    }
}
