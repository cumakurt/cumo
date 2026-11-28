// SPDX-License-Identifier: AGPL-3.0-only
//! First-party bounded web discovery and reusable passive assessments. No Nuclei execution.
mod authentication;
pub mod authorization;
pub mod authorization_depth;
pub mod browser;
pub mod contracts;
pub use crate::web_sessions::model::Reference as SessionReference;
pub use authentication::{RunRequest, SessionEvidence};
mod checks;
mod exposure;
pub mod http_evidence;
mod javascript;
mod modern;
mod paths;
pub(crate) mod rules;
pub use paths::MAX_DISCOVERY_PATHS;
mod command;
mod crlf;
mod discovery;
mod dom_analysis;
mod encoding;
pub(crate) mod evidence;
mod frontier;
mod input;
pub mod inventory;
mod ldap;
mod markup;
mod nosql;
mod passive;
mod field_policy;
mod policy;
mod redirect;
mod scope;
mod sensitive;
mod sensitive_evidence;
#[cfg(test)]
mod sensitive_evidence_sweep_tests;
mod soft404;
mod sql;
mod sql_diff;
mod sql_oob;
mod sql_union;
mod ssrf;
mod stored_xss;
mod template;
mod traversal;
mod verification;
mod xpath;
mod xss;
mod xxe;
pub use checks::{Insertion, Placement};
pub use frontier::Kind;
pub use frontier::{Checkpoint, Coverage};
use frontier::{Frontier, Job};
mod suggestions;
mod surface;
use crate::{native_wire::Endpoint, protocol_checks::ResultRow};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
pub use suggestions::Suggestion;
/// Same canonical request grammar used by discovery; direct role routes stay query-free.
pub(crate) fn valid_session_request(path: &str) -> bool {
    scope::normalize(path).as_deref() == Some(path)
        && crate::web_sessions::valid_path(path.split('?').next().unwrap_or(""))
}

/// Per-page retained-body bound used by report validation.
///
/// The bound follows the ceiling the engine actually applied when fetching that
/// job: whole-site and browser scans allow the full crawl ceiling, script assets
/// use the asset ceiling, and sensitive candidates use the ordinary document
/// ceiling. All other bounded documents keep the smaller historical bound.
fn page_byte_limit(full_site: bool, kind: &Kind, version: u8, browser: bool) -> usize {
    if full_site || *kind == Kind::Asset || (version >= 4 && browser) {
        2 * 1024 * 1024
    } else if matches!(kind, Kind::Sensitive | Kind::SensitiveControl) {
        1024 * 1024
    } else {
        32768
    }
}

/// Internal safety ceilings for the no-limit web scan launcher.
///
/// These are not operator inputs: normal scans keep the smaller defaults in
/// [`Config::default`]. The launcher sets every ceiling, and the engine,
/// report and checkpoint validation accept up to these values so the ceiling
/// is a real bound rather than a silently truncated one.
pub const MAX_PAGES_CEILING: usize = 10_000;
pub const MAX_REQUESTS_CEILING: usize = 200_000;
pub const MAX_DEPTH_CEILING: u8 = 32;
pub const MAX_BYTES_CEILING: usize = 1 << 30;
pub const MAX_SECONDS_CEILING: u64 = 86_400;
/// Advertised surfaces across all pages; bounded independently of pages.
pub const MAX_SURFACES_CEILING: usize = 65_536;

/// Mandatory process-resource envelopes. Whole-site mode may exceed the operator
/// quotas above, but it must never grow the in-memory frontier or report without
/// bound. Reaching one of these bounds produces an explicit limited report.
pub const HARD_MAX_PAGES: usize = 250_000;
pub const HARD_MAX_REQUESTS: usize = 2_000_000;
pub const HARD_MAX_BYTES: usize = 2 * (1 << 30);
pub const HARD_MAX_SURFACES: usize = 262_144;
pub const HARD_MAX_FRONTIER: usize = 500_000;
pub const HARD_MAX_SECONDS: u64 = 7 * 86_400;

/// Effective whole-site resource envelope.
///
/// The defaults are the mandatory compile-time bounds above. The field exists on
/// [`Config`] so tests can exercise the plateau with small deterministic limits;
/// it is never part of the serialized configuration, and operator input cannot
/// raise it past the compile-time bounds.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ResourceBudget {
    pub(crate) max_pages: usize,
    pub(crate) max_requests: usize,
    pub(crate) max_bytes: usize,
    pub(crate) max_surfaces: usize,
    pub(crate) max_frontier: usize,
    pub(crate) max_seconds: u64,
}
impl Default for ResourceBudget {
    fn default() -> Self {
        Self {
            max_pages: HARD_MAX_PAGES,
            max_requests: HARD_MAX_REQUESTS,
            max_bytes: HARD_MAX_BYTES,
            max_surfaces: HARD_MAX_SURFACES,
            max_frontier: HARD_MAX_FRONTIER,
            max_seconds: HARD_MAX_SECONDS,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Persist bounded HTTP request/response evidence for explicitly prepared web scans.
    #[serde(default, skip_serializing_if = "is_false")]
    pub retain_http_evidence: bool,
    /// Traverse the entire origin without operator quotas or sampling candidates.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub full_site: bool,
    pub enabled: bool,
    pub max_pages: usize,
    pub max_requests: usize,
    pub max_depth: u8,
    pub max_bytes: usize,
    pub max_seconds: u64,
    /// Bounded directory/path discovery during the crawl phase.
    #[serde(default, skip_serializing_if = "is_false")]
    pub discover_paths: bool,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub max_path_probes: usize,
    pub discover_robots: bool,
    pub discover_sitemap: bool,
    pub soft404_checks: bool,
    /// Enable bounded sensitive file/backup/directory discovery. It operates on
    /// the same frontier and gates as link discovery and does not require
    /// `discover_paths`; the two corpora are additive when both are enabled.
    #[serde(default, skip_serializing_if = "is_false")]
    pub sensitive_checks: bool,
    pub allow_paths: Vec<String>,
    pub deny_paths: Vec<String>,
    pub redact_path_keys: Vec<String>,
    pub redact_identifiers: bool,
    pub max_query_variants: usize,
    pub max_template_variants: usize,
    pub max_retries: u8,
    pub resume: Option<Checkpoint>,
    pub api_catalogs: Vec<contracts::Catalog>,
    pub api_get_discovery: bool,
    pub api_get_paths: Vec<String>,
    pub max_api_operations: usize,
    pub browser: browser::Config,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sessions: Vec<SessionReference>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub field_policies: Vec<field_policy::Policy>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reviewed_build_sha256: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub reflection_checks: bool,
    #[serde(
        default = "default_reflection_checks",
        skip_serializing_if = "is_default_reflection_checks"
    )]
    pub max_reflection_checks: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    pub markup_checks: bool,
    #[serde(
        default = "default_markup_checks",
        skip_serializing_if = "is_default_markup_checks"
    )]
    pub max_markup_checks: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    pub sql_checks: bool,
    #[serde(
        default = "default_sql_checks",
        skip_serializing_if = "is_default_sql_checks"
    )]
    pub max_sql_checks: usize,
    /// Apply deterministic encoding variants to live SQL and XSS query probes. The
    /// baseline and control markers always stay plain, and confirmation conditions are
    /// unchanged.
    #[serde(default, skip_serializing_if = "is_false")]
    pub waf_encoding: bool,
    /// Probe typed input points derived from API catalog `body` parameters.
    #[serde(default, skip_serializing_if = "is_false")]
    pub json_body_checks: bool,
    /// Probe allow-listed header input points derived from API catalogs.
    #[serde(default, skip_serializing_if = "is_false")]
    pub header_checks: bool,
    /// Probe declared path parameters derived from API catalogs.
    #[serde(default, skip_serializing_if = "is_false")]
    pub path_checks: bool,
    /// Probe query inputs with nonce-only UNION marker payloads.
    #[serde(default, skip_serializing_if = "is_false")]
    pub sql_union_checks: bool,
    /// Probe JSON body inputs with a MongoDB operator differential.
    #[serde(default, skip_serializing_if = "is_false")]
    pub nosql_mongo_checks: bool,
    /// Opt-in out-of-band SQL callback configuration. Disabled by default.
    #[serde(default, skip_serializing_if = "is_default_oob")]
    pub oob: sql_oob::OobConfig,
    #[serde(default, skip_serializing_if = "is_false")]
    pub sql_diff_checks: bool,
    #[serde(
        default = "default_sql_diff_checks",
        skip_serializing_if = "is_default_sql_diff_checks"
    )]
    pub max_sql_diff_checks: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    pub sql_timing_checks: bool,
    #[serde(
        default = "default_sql_timing_checks",
        skip_serializing_if = "is_default_sql_timing_checks"
    )]
    pub max_sql_timing_checks: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    pub traversal_checks: bool,
    #[serde(
        default = "default_traversal_checks",
        skip_serializing_if = "is_default_traversal_checks"
    )]
    pub max_traversal_checks: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    pub template_checks: bool,
    #[serde(
        default = "default_template_checks",
        skip_serializing_if = "is_default_template_checks"
    )]
    pub max_template_checks: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    pub nosql_checks: bool,
    #[serde(
        default = "default_nosql_checks",
        skip_serializing_if = "is_default_nosql_checks"
    )]
    pub max_nosql_checks: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ssrf_checks: bool,
    #[serde(
        default = "default_ssrf_checks",
        skip_serializing_if = "is_default_ssrf_checks"
    )]
    pub max_ssrf_checks: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    pub authorization_checks: bool,
    #[serde(
        default = "default_authorization_checks",
        skip_serializing_if = "is_default_authorization_checks"
    )]
    pub max_authorization_checks: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authorization_expectations: Vec<authorization::Expectation>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub bfla_checks: bool,
    #[serde(
        default = "default_bfla_checks",
        skip_serializing_if = "is_default_bfla_checks"
    )]
    pub max_bfla_checks: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bfla_expectations: Vec<authorization_depth::BflaExpectation>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub xss_execution_checks: bool,
    #[serde(
        default = "default_xss_execution_checks",
        skip_serializing_if = "is_default_xss_execution_checks"
    )]
    pub max_xss_execution_checks: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    pub stored_xss_checks: bool,
    #[serde(
        default = "default_stored_xss_checks",
        skip_serializing_if = "is_default_stored_xss_checks"
    )]
    pub max_stored_xss_checks: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stored_xss_fixtures: Vec<stored_xss::Fixture>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub command_checks: bool,
    #[serde(
        default = "default_command_checks",
        skip_serializing_if = "is_default_command_checks"
    )]
    pub max_command_checks: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ldap_checks: bool,
    #[serde(
        default = "default_ldap_checks",
        skip_serializing_if = "is_default_ldap_checks"
    )]
    pub max_ldap_checks: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    pub xpath_checks: bool,
    #[serde(
        default = "default_xpath_checks",
        skip_serializing_if = "is_default_xpath_checks"
    )]
    pub max_xpath_checks: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    pub xxe_checks: bool,
    #[serde(
        default = "default_xxe_checks",
        skip_serializing_if = "is_default_xxe_checks"
    )]
    pub max_xxe_checks: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub xxe_fixtures: Vec<xxe::Fixture>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub crlf_checks: bool,
    #[serde(
        default = "default_crlf_checks",
        skip_serializing_if = "is_default_crlf_checks"
    )]
    pub max_crlf_checks: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    pub redirect_checks: bool,
    #[serde(
        default = "default_redirect_checks",
        skip_serializing_if = "is_default_redirect_checks"
    )]
    pub max_redirect_checks: usize,
    /// Effective whole-site resource envelope; compile-time defaults and not
    /// operator-serializable because the mandatory bounds must not be raised.
    #[serde(skip)]
    pub(crate) budget: ResourceBudget,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            retain_http_evidence: false,
            full_site: false,
            enabled: false,
            max_pages: 8,
            max_requests: 12,
            max_depth: 2,
            max_bytes: 262144,
            max_seconds: 10,
            discover_paths: false,
            max_path_probes: 0,
            discover_robots: false,
            discover_sitemap: false,
            soft404_checks: false,
            sensitive_checks: false,
            allow_paths: vec![],
            deny_paths: vec![],
            redact_path_keys: vec![],
            redact_identifiers: true,
            max_query_variants: 0,
            max_template_variants: 4,
            max_retries: 0,
            resume: None,
            api_catalogs: vec![],
            api_get_discovery: false,
            api_get_paths: vec![],
            max_api_operations: 64,
            browser: Default::default(),
            sessions: vec![],
            field_policies: vec![],
            reviewed_build_sha256: vec![],
            reflection_checks: false,
            max_reflection_checks: default_reflection_checks(),
            markup_checks: false,
            max_markup_checks: default_markup_checks(),
            sql_checks: false,
            max_sql_checks: default_sql_checks(),
            waf_encoding: false,
            json_body_checks: false,
            header_checks: false,
            path_checks: false,
            sql_union_checks: false,
            nosql_mongo_checks: false,
            oob: Default::default(),
            sql_diff_checks: false,
            max_sql_diff_checks: default_sql_diff_checks(),
            sql_timing_checks: false,
            max_sql_timing_checks: default_sql_timing_checks(),
            traversal_checks: false,
            max_traversal_checks: default_traversal_checks(),
            template_checks: false,
            max_template_checks: default_template_checks(),
            nosql_checks: false,
            max_nosql_checks: default_nosql_checks(),
            ssrf_checks: false,
            max_ssrf_checks: default_ssrf_checks(),
            authorization_checks: false,
            bfla_checks: false,
            max_bfla_checks: default_bfla_checks(),
            bfla_expectations: vec![],
            max_authorization_checks: default_authorization_checks(),
            authorization_expectations: vec![],
            xss_execution_checks: false,
            max_xss_execution_checks: default_xss_execution_checks(),
            stored_xss_checks: false,
            max_stored_xss_checks: default_stored_xss_checks(),
            stored_xss_fixtures: vec![],
            command_checks: false,
            max_command_checks: default_command_checks(),
            ldap_checks: false,
            max_ldap_checks: default_ldap_checks(),
            xpath_checks: false,
            max_xpath_checks: default_xpath_checks(),
            xxe_checks: false,
            max_xxe_checks: default_xxe_checks(),
            xxe_fixtures: vec![],
            crlf_checks: false,
            max_crlf_checks: default_crlf_checks(),
            redirect_checks: false,
            max_redirect_checks: default_redirect_checks(),
            budget: ResourceBudget::default(),
        }
    }
}
fn is_zero_usize(value: &usize) -> bool {
    *value == 0
}
fn is_false(value: &bool) -> bool {
    !*value
}
fn is_default_oob(value: &sql_oob::OobConfig) -> bool {
    value == &sql_oob::OobConfig::default()
}
fn default_reflection_checks() -> usize {
    verification::DEFAULT_MAX_REFLECTION_CHECKS
}
fn is_default_reflection_checks(value: &usize) -> bool {
    *value == verification::DEFAULT_MAX_REFLECTION_CHECKS
}
fn default_markup_checks() -> usize {
    markup::DEFAULT_MAX_MARKUP_CHECKS
}
fn is_default_markup_checks(value: &usize) -> bool {
    *value == markup::DEFAULT_MAX_MARKUP_CHECKS
}
fn default_sql_checks() -> usize {
    sql::DEFAULT_MAX_SQL_CHECKS
}
fn is_default_sql_checks(value: &usize) -> bool {
    *value == sql::DEFAULT_MAX_SQL_CHECKS
}
fn default_sql_diff_checks() -> usize {
    sql_diff::DEFAULT_MAX_SQL_DIFF_CHECKS
}
fn is_default_sql_diff_checks(value: &usize) -> bool {
    *value == sql_diff::DEFAULT_MAX_SQL_DIFF_CHECKS
}
fn default_sql_timing_checks() -> usize {
    sql_diff::DEFAULT_MAX_SQL_TIMING_CHECKS
}
fn is_default_sql_timing_checks(value: &usize) -> bool {
    *value == sql_diff::DEFAULT_MAX_SQL_TIMING_CHECKS
}
fn default_traversal_checks() -> usize {
    traversal::DEFAULT_MAX_TRAVERSAL_CHECKS
}
fn is_default_traversal_checks(value: &usize) -> bool {
    *value == traversal::DEFAULT_MAX_TRAVERSAL_CHECKS
}
fn default_template_checks() -> usize {
    template::DEFAULT_MAX_TEMPLATE_CHECKS
}
fn is_default_template_checks(value: &usize) -> bool {
    *value == template::DEFAULT_MAX_TEMPLATE_CHECKS
}
fn default_nosql_checks() -> usize {
    nosql::DEFAULT_MAX_NOSQL_CHECKS
}
fn is_default_nosql_checks(value: &usize) -> bool {
    *value == nosql::DEFAULT_MAX_NOSQL_CHECKS
}
fn default_ssrf_checks() -> usize {
    ssrf::DEFAULT_MAX_SSRF_CHECKS
}
fn is_default_ssrf_checks(value: &usize) -> bool {
    *value == ssrf::DEFAULT_MAX_SSRF_CHECKS
}
fn default_bfla_checks() -> usize {
    authorization_depth::DEFAULT_MAX_BFLA_CHECKS
}
fn is_default_bfla_checks(value: &usize) -> bool {
    *value == authorization_depth::DEFAULT_MAX_BFLA_CHECKS
}
fn default_authorization_checks() -> usize {
    authorization::DEFAULT_MAX_AUTHORIZATION_CHECKS
}
fn is_default_authorization_checks(value: &usize) -> bool {
    *value == authorization::DEFAULT_MAX_AUTHORIZATION_CHECKS
}
fn default_xss_execution_checks() -> usize {
    xss::DEFAULT_MAX_XSS_EXECUTION_CHECKS
}
fn is_default_xss_execution_checks(value: &usize) -> bool {
    *value == xss::DEFAULT_MAX_XSS_EXECUTION_CHECKS
}
fn default_stored_xss_checks() -> usize {
    stored_xss::DEFAULT_MAX_STORED_XSS_CHECKS
}
fn is_default_stored_xss_checks(value: &usize) -> bool {
    *value == stored_xss::DEFAULT_MAX_STORED_XSS_CHECKS
}
fn default_command_checks() -> usize {
    command::DEFAULT_MAX_COMMAND_CHECKS
}
fn is_default_command_checks(value: &usize) -> bool {
    *value == command::DEFAULT_MAX_COMMAND_CHECKS
}
fn default_ldap_checks() -> usize {
    ldap::DEFAULT_MAX_LDAP_CHECKS
}
fn is_default_ldap_checks(value: &usize) -> bool {
    *value == ldap::DEFAULT_MAX_LDAP_CHECKS
}
fn default_xpath_checks() -> usize {
    xpath::DEFAULT_MAX_XPATH_CHECKS
}
fn is_default_xpath_checks(value: &usize) -> bool {
    *value == xpath::DEFAULT_MAX_XPATH_CHECKS
}
fn default_xxe_checks() -> usize {
    xxe::DEFAULT_MAX_XXE_CHECKS
}
fn is_default_xxe_checks(value: &usize) -> bool {
    *value == xxe::DEFAULT_MAX_XXE_CHECKS
}
fn default_crlf_checks() -> usize {
    crlf::DEFAULT_MAX_CRLF_CHECKS
}
fn is_default_crlf_checks(value: &usize) -> bool {
    *value == crlf::DEFAULT_MAX_CRLF_CHECKS
}
fn default_redirect_checks() -> usize {
    redirect::DEFAULT_MAX_REDIRECT_CHECKS
}
fn is_default_redirect_checks(value: &usize) -> bool {
    *value == redirect::DEFAULT_MAX_REDIRECT_CHECKS
}
impl Config {
    pub(super) fn candidate_limit(&self, bounded: usize) -> usize {
        if self.full_site { usize::MAX } else { bounded }
    }
    pub(super) fn deadline(&self) -> std::time::Instant {
        // A distant sentinel satisfies the transport APIs; each network operation
        // has its own timeout and cancellation remains authoritative. Whole-site
        // runs still stop at the mandatory execution-lifetime bound.
        std::time::Instant::now()
            + std::time::Duration::from_secs(if self.full_site {
                self.budget.max_seconds
            } else {
                self.max_seconds
            })
    }
    fn validate_budget(&self) -> Result<(), String> {
        let budget = &self.budget;
        if budget.max_pages == 0
            || budget.max_requests == 0
            || budget.max_bytes == 0
            || budget.max_surfaces == 0
            || budget.max_frontier == 0
            || budget.max_seconds == 0
        {
            return Err("Native web scanner resource budget fields must be non-zero".into());
        }
        if budget.max_pages > HARD_MAX_PAGES
            || budget.max_requests > HARD_MAX_REQUESTS
            || budget.max_bytes > HARD_MAX_BYTES
            || budget.max_surfaces > HARD_MAX_SURFACES
            || budget.max_frontier > HARD_MAX_FRONTIER
            || budget.max_seconds > HARD_MAX_SECONDS
        {
            return Err(
                "Native web scanner resource budget cannot exceed the compile-time hard limits"
                    .into(),
            );
        }
        Ok(())
    }
    pub fn validate(&self) -> Result<(), String> {
        self.validate_budget()?;
        if self.full_site {
            if self.resume.is_some() {
                return Err("Whole-site scans cannot resume a bounded legacy checkpoint".into());
            }
            let mut syntax = self.clone();
            syntax.full_site = false;
            syntax.max_pages = MAX_PAGES_CEILING;
            syntax.max_requests = MAX_REQUESTS_CEILING;
            syntax.max_depth = MAX_DEPTH_CEILING;
            syntax.max_bytes = MAX_BYTES_CEILING;
            syntax.max_seconds = MAX_SECONDS_CEILING;
            return syntax.validate();
        }
        if !(1..=MAX_PAGES_CEILING).contains(&self.max_pages)
            || !(1..=MAX_REQUESTS_CEILING).contains(&self.max_requests)
            || self.max_requests < self.max_pages
            || self.max_depth > MAX_DEPTH_CEILING
            || !(32768..=MAX_BYTES_CEILING).contains(&self.max_bytes)
            || !(1..=MAX_SECONDS_CEILING).contains(&self.max_seconds)
        {
            return Err(format!(
                "Native web scanner limits: 1..{MAX_PAGES_CEILING} pages, pages..{MAX_REQUESTS_CEILING} requests, depth 0..{MAX_DEPTH_CEILING}, 32 KiB..1 GiB and 1..{MAX_SECONDS_CEILING} seconds"
            ));
        }
        if self.max_path_probes > paths::MAX_DISCOVERY_PATHS {
            return Err(format!(
                "Path discovery allows at most {} built-in candidates",
                paths::MAX_DISCOVERY_PATHS
            ));
        }
        if self.discover_paths && !self.enabled {
            return Err("Path discovery requires the native web scanner to be enabled".into());
        }
        if self.sensitive_checks && !self.enabled {
            return Err("Sensitive discovery requires the native web scanner to be enabled".into());
        }
        policy::validate(self)?;
        field_policy::validate(self)?;
        if self.reviewed_build_sha256.len() > 64 || self.reviewed_build_sha256.iter().any(|s|s.len()!=64 || !s.bytes().all(|b|b.is_ascii_digit() || (b'a'..=b'f').contains(&b))) {
            return Err("Expected at most 64 lowercase reviewed artifact SHA-256 digests".into());
        }
        self.browser.validate()?;
        if self.browser.profile == browser::Profile::Workflow && !self.browser.enabled {
            return Err("The Workflow profile requires enabled browser discovery".into());
        }
        if self.sessions.len() > 3
            || self
                .sessions
                .iter()
                .map(|r| &r.id)
                .collect::<BTreeSet<_>>()
                .len()
                != self.sessions.len()
            || self
                .sessions
                .iter()
                .map(|r| &r.role)
                .collect::<BTreeSet<_>>()
                .len()
                != self.sessions.len()
        {
            return Err("Use at most three distinct session references and role names".into());
        }
        for session in &self.sessions {
            session.validate()?;
        }
        if !self.sessions.is_empty()
            && self.browser.enabled
            && (self.browser.max_states < self.sessions.len() + 1
                || self.browser.max_events < 16 * (self.sessions.len() + 1)
                || self.browser.max_cpu_seconds < (self.sessions.len() + 1) as u64)
        {
            return Err("Shared browser limits must reserve one state, 16 events and one CPU second per anonymous/role context".into());
        }
        let metadata = usize::from(self.discover_robots) + usize::from(self.discover_sitemap);
        let controls = 2 * usize::from(self.soft404_checks);
        let minimum_pages = (1 + self.sessions.len()) * (metadata + controls + 1);
        let minimum_requests = metadata
            + controls
            + 1
            + self.sessions.len()
                * (metadata + 2 * controls + if self.browser.enabled { 4 } else { 2 });
        if !self.sessions.is_empty()
            && (!self.enabled
                || self.resume.is_some()
                || self.max_pages < minimum_pages
                || self.max_requests < minimum_requests)
        {
            return Err(format!(
                "Session discovery requires a fresh native scan, at least {minimum_pages} pages and {minimum_requests} requests for metadata/controls/roles"
            ));
        }
        if self.browser.enabled && (!self.enabled || self.resume.is_some()) {
            return Err("Browser discovery requires the native web scanner and a fresh scan without a static checkpoint".into());
        }
        if self.api_catalogs.len() > 4
            || self
                .api_catalogs
                .iter()
                .map(|catalog| catalog.operations.len())
                .sum::<usize>()
                > 128
            || !(1..=128).contains(&self.max_api_operations)
            || self.api_get_paths.len() > 16
            || self.api_get_paths.iter().collect::<BTreeSet<_>>().len() != self.api_get_paths.len()
            || self
                .api_get_paths
                .iter()
                .any(|path| !contracts::valid_path(path) || path.contains(['{', '}']))
        {
            return Err("API limits: four catalogs, 128 imported operations, 1..128 inventory operations and 16 concrete GET paths".into());
        }
        for catalog in &self.api_catalogs {
            catalog.validate()?;
        }
        if self.discover_robots && !policy::allows(self, "/robots.txt") {
            return Err(
                "Robots discovery requires /robots.txt to be allowed by the selected path rules"
                    .into(),
            );
        }
        if !(1..=8).contains(&self.max_reflection_checks) {
            return Err(
                "Reflection verification allows a maximum of 1..8 query insertion points".into(),
            );
        }
        if self.reflection_checks
            && (!self.enabled
                || !self.sessions.is_empty()
                || self.resume.is_some()
                || self.max_requests < 1 + 3 * self.max_reflection_checks
                || self.max_bytes < 32768 * (self.max_reflection_checks + 1))
        {
            return Err(format!(
                "Reflection verification requires enabled anonymous fresh native discovery, at least {} requests and {} bytes",
                1 + 3 * self.max_reflection_checks,
                32768 * (self.max_reflection_checks + 1)
            ));
        }
        if !(1..=4).contains(&self.max_markup_checks) {
            return Err(
                "Reflected-markup verification allows a maximum of 1..4 query insertion points"
                    .into(),
            );
        }
        if self.markup_checks
            && (!self.enabled
                || !self.sessions.is_empty()
                || self.resume.is_some()
                || self.max_requests < 1 + 4 * self.max_markup_checks
                || self.max_bytes < 32768 * (self.max_markup_checks + 1))
        {
            return Err(format!(
                "Reflected-markup verification requires enabled anonymous fresh native discovery, at least {} requests and {} bytes",
                1 + 4 * self.max_markup_checks,
                32768 * (self.max_markup_checks + 1)
            ));
        }
        if !(1..=4).contains(&self.max_sql_checks) {
            return Err(
                "SQL error-signature verification allows a maximum of 1..4 query insertion points"
                    .into(),
            );
        }
        if self.sql_checks
            && (!self.enabled
                || !self.sessions.is_empty()
                || self.resume.is_some()
                || self.max_requests < 1 + 4 * self.max_sql_checks
                || self.max_bytes < 32768 * (self.max_sql_checks + 1))
        {
            return Err(format!(
                "SQL error-signature verification requires enabled anonymous fresh native discovery, at least {} requests and {} bytes",
                1 + 4 * self.max_sql_checks,
                32768 * (self.max_sql_checks + 1)
            ));
        }
        if self.waf_encoding && (!self.enabled || (!self.sql_checks && !self.markup_checks)) {
            return Err(
                "WAF encoding variants require enabled SQL error-signature or reflected-markup verification"
                    .into(),
            );
        }
        if (self.json_body_checks || self.header_checks || self.path_checks) && !self.enabled {
            return Err("Typed input probing requires the native web scanner to be enabled".into());
        }
        if self.sql_union_checks && !self.enabled {
            return Err(
                "Union marker probing requires the native web scanner to be enabled".into(),
            );
        }
        if self.nosql_mongo_checks && (!self.enabled || !self.json_body_checks) {
            return Err(
                "MongoDB differential probing requires the native web scanner and JSON body checks"
                    .into(),
            );
        }
        self.oob.validate().map_err(|error| error.to_string())?;
        for (enabled, limit, label) in [
            (
                self.sql_diff_checks,
                self.max_sql_diff_checks,
                "SQL boolean differential",
            ),
            (
                self.sql_timing_checks,
                self.max_sql_timing_checks,
                "SQL time-based differential",
            ),
        ] {
            if !(1..=4).contains(&limit) {
                return Err(format!(
                    "{label} verification allows a maximum of 1..4 query insertion points"
                ));
            }
            // Two interleaved rounds of six probes each (T/F/B/C/T'/F' or D/N/B/C/D'/N').
            if enabled
                && (!self.enabled
                    || !self.sessions.is_empty()
                    || self.resume.is_some()
                    || self.max_requests < 1 + 2 * sql_diff::PROBES_PER_ROUND * limit
                    || self.max_bytes < 32768 * (limit + 1))
            {
                return Err(format!(
                    "{label} verification requires enabled anonymous fresh native discovery, at least {} requests and {} bytes",
                    1 + 2 * sql_diff::PROBES_PER_ROUND * limit,
                    32768 * (limit + 1)
                ));
            }
        }
        for (enabled, limit, label) in [
            (
                self.traversal_checks,
                self.max_traversal_checks,
                "Traversal sensitive-file-signature",
            ),
            (
                self.template_checks,
                self.max_template_checks,
                "Template evaluation",
            ),
            (
                self.nosql_checks,
                self.max_nosql_checks,
                "NoSQL/XML error-signature",
            ),
            (
                self.ssrf_checks,
                self.max_ssrf_checks,
                "SSRF metadata-fingerprint",
            ),
        ] {
            if !(1..=4).contains(&limit) {
                return Err(format!(
                    "{label} verification allows a maximum of 1..4 query insertion points"
                ));
            }
            if enabled
                && (!self.enabled
                    || !self.sessions.is_empty()
                    || self.resume.is_some()
                    || self.max_requests < 1 + 4 * limit
                    || self.max_bytes < 32768 * (limit + 1))
            {
                return Err(format!(
                    "{label} verification requires enabled anonymous fresh native discovery, at least {} requests and {} bytes",
                    1 + 4 * limit,
                    32768 * (limit + 1)
                ));
            }
        }
        if !(1..=4).contains(&self.max_xss_execution_checks) {
            return Err(
                "XSS execution verification allows a maximum of 1..4 query insertion points".into(),
            );
        }
        if self.xss_execution_checks
            && (!self.enabled
                || !self.sessions.is_empty()
                || self.resume.is_some()
                || self.max_requests < 1 + 4 * self.max_xss_execution_checks
                || self.max_bytes < 32768 * (self.max_xss_execution_checks + 1))
        {
            return Err(format!(
                "XSS execution verification requires enabled anonymous fresh native discovery, at least {} requests and {} bytes",
                1 + 4 * self.max_xss_execution_checks,
                32768 * (self.max_xss_execution_checks + 1)
            ));
        }
        if !(1..=4).contains(&self.max_stored_xss_checks)
            || self.stored_xss_fixtures.len() > self.max_stored_xss_checks
        {
            return Err(
                "Stored-XSS verification allows a maximum of 1..4 declared write/read fixtures"
                    .into(),
            );
        }
        if self.stored_xss_checks {
            if self.stored_xss_fixtures.is_empty() {
                return Err(
                    "Stored-XSS verification requires at least one declared fixture".into(),
                );
            }
            let restoration_steps = self
                .stored_xss_fixtures
                .iter()
                .map(|fixture| fixture.restoration.len())
                .sum::<usize>();
            let required_requests = 1 + 8 * self.stored_xss_fixtures.len() + restoration_steps;
            if !self.enabled
                || !self.sessions.is_empty()
                || self.resume.is_some()
                || self.max_requests < required_requests
                || self.max_bytes < 32768 * (self.stored_xss_fixtures.len() + 1 + restoration_steps)
            {
                return Err(format!(
                    "Stored-XSS verification requires enabled anonymous fresh native discovery, at least {required_requests} requests and {} bytes",
                    32768 * (self.stored_xss_fixtures.len() + 1 + restoration_steps)
                ));
            }
        } else if !self.stored_xss_fixtures.is_empty() {
            return Err("Stored-XSS fixtures require stored_xss_checks".into());
        }
        for fixture in &self.stored_xss_fixtures {
            fixture.validate()?;
        }
        // Findings are keyed by origin, read-back path, write path and payload field. Two
        // fixtures with the same key would produce duplicate finding identities, so the
        // configuration must not allow it.
        if self
            .stored_xss_fixtures
            .iter()
            .map(|fixture| {
                (
                    fixture.read_path.as_str(),
                    fixture.permit.path.as_str(),
                    fixture.payload_field.as_str(),
                )
            })
            .collect::<BTreeSet<_>>()
            .len()
            != self.stored_xss_fixtures.len()
        {
            return Err(
                "Stored-XSS fixtures must use unique read-back path, write path and payload field"
                    .into(),
            );
        }
        if !(1..=4).contains(&self.max_xxe_checks) || self.xxe_fixtures.len() > self.max_xxe_checks
        {
            return Err(
                "XML entity verification allows a maximum of 1..4 declared fixtures".into(),
            );
        }
        if self.xxe_checks {
            if self.xxe_fixtures.is_empty() {
                return Err(
                    "XML entity verification requires at least one declared XML endpoint fixture"
                        .into(),
                );
            }
            let required_requests = 1 + 4 * self.xxe_fixtures.len();
            if !self.enabled
                || !self.sessions.is_empty()
                || self.resume.is_some()
                || self.max_requests < required_requests
                || self.max_bytes < 32768 * (self.xxe_fixtures.len() + 1)
            {
                return Err(format!(
                    "XML entity verification requires enabled anonymous fresh native discovery, at least {required_requests} requests and {} bytes",
                    32768 * (self.xxe_fixtures.len() + 1)
                ));
            }
        } else if !self.xxe_fixtures.is_empty() {
            return Err("XML endpoint fixtures require xxe_checks".into());
        }
        for fixture in &self.xxe_fixtures {
            fixture.validate()?;
        }
        // XML rows are keyed by origin, path and multipart part. Duplicate keys would
        // collapse distinct fixtures into one finding identity.
        if self
            .xxe_fixtures
            .iter()
            .map(|fixture| (fixture.path.as_str(), fixture.part.as_str()))
            .collect::<BTreeSet<_>>()
            .len()
            != self.xxe_fixtures.len()
        {
            return Err("XML endpoint fixtures must use a unique path and part pair".into());
        }
        for (enabled, limit, label, probes) in [
            (
                self.command_checks,
                self.max_command_checks,
                "Command-engine signature",
                4,
            ),
            (
                self.ldap_checks,
                self.max_ldap_checks,
                "LDAP directory-signature",
                2 * ldap::PROBES_PER_ROUND,
            ),
            (
                self.xpath_checks,
                self.max_xpath_checks,
                "XPath signature",
                2 * xpath::PROBES_PER_ROUND,
            ),
            (
                self.crlf_checks,
                self.max_crlf_checks,
                "CRLF header-injection",
                4,
            ),
            (
                self.redirect_checks,
                self.max_redirect_checks,
                "Open-redirect",
                4,
            ),
        ] {
            if !(1..=4).contains(&limit) {
                return Err(format!(
                    "{label} verification allows a maximum of 1..4 query insertion points"
                ));
            }
            if enabled
                && (!self.enabled
                    || !self.sessions.is_empty()
                    || self.resume.is_some()
                    || self.max_requests < 1 + probes * limit
                    || self.max_bytes < 32768 * (limit + 1))
            {
                return Err(format!(
                    "{label} verification requires enabled anonymous fresh native discovery, at least {} requests and {} bytes",
                    1 + probes * limit,
                    32768 * (limit + 1)
                ));
            }
        }
        if !self.sessions.is_empty() {
            authorization::validate_config(
                self.authorization_checks,
                self.max_authorization_checks,
                &self.authorization_expectations,
                &self.sessions,
            )?;
            if self.authorization_checks && (!self.enabled || self.resume.is_some()) {
                return Err(
                    "Authorization verification requires enabled native discovery without a static checkpoint"
                        .into(),
                );
            }
        }
        if !(1..=8).contains(&self.max_bfla_checks) {
            return Err("BFLA verification allows a maximum of 1..8 expectations".into());
        }
        if self.bfla_checks {
            if !self.enabled
                || self.sessions.len() < 2
                || self.resume.is_some()
                || self.bfla_expectations.is_empty()
                || self.bfla_expectations.len() > 8
            {
                return Err(
                    "BFLA verification requires enabled anonymous fresh native discovery with two session references and one to eight expectations"
                        .into(),
                );
            }
            let roles: BTreeSet<&str> = self
                .sessions
                .iter()
                .map(|session| session.role.as_str())
                .collect();
            for expectation in &self.bfla_expectations {
                expectation.validate(&roles)?;
                if matches!(
                    expectation.method,
                    authorization_depth::BflaMethod::Post { .. }
                ) {
                    return Err(
                        "BFLA POST expectations require a mutation-capable scanner transport and are not executed in this increment"
                            .into(),
                    );
                }
            }
        }
        if let Some(checkpoint) = &self.resume {
            checkpoint.validate()?;
            let prefix = usize::from(self.discover_robots)
                + usize::from(self.discover_sitemap && policy::allows(self, "/sitemap.xml"))
                + 2 * usize::from(self.soft404_checks);
            if self.max_pages <= prefix || self.max_requests <= prefix {
                return Err("Increase continuation page/request budgets to cover metadata, controls and at least one pending page".into());
            }
            if checkpoint.policy_hash != policy::fingerprint(self)
                || policy::display(&checkpoint.root, self, false) != checkpoint.root
                || checkpoint.pending.iter().any(|job| {
                    policy::display(&job.path, self, false) != job.path
                        || !policy::allows(self, &job.path)
                        || job.depth > self.max_depth
                })
            {
                return Err(
                    "Resume checkpoint differs from the selected discovery/privacy policy".into(),
                );
            }
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub path: String,
    pub status: u16,
    pub media_type: String,
    pub depth: u8,
    pub bytes: usize,
    pub body_hash: Option<String>,
    pub body_complete: bool,
    pub checks: Vec<ResultRow>,
    #[serde(default)]
    pub kind: Kind,
    #[serde(default)]
    pub identity_hash: String,
    #[serde(default)]
    pub template: String,
    #[serde(default)]
    pub query_names: Vec<String>,
    #[serde(default)]
    pub catch_all: bool,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub session_generation: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub request_hash: String,
    /// Bounded, redacted exchange for the response that produced this page's checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_exchange: Option<crate::model::HttpExchange>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Surface {
    pub path: String,
    pub source: String,
    pub method: String,
    pub inputs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub insertions: Vec<Insertion>,
    pub password: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exchanges: Vec<http_evidence::Exchange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suggestions: Vec<Suggestion>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub full_site: bool,
    pub version: u8,
    pub assessed_at: u64,
    pub origin: String,
    pub root: String,
    pub status: String,
    pub requests: usize,
    pub bytes: usize,
    pub blocked: usize,
    pub pages: Vec<Page>,
    pub surfaces: Vec<Surface>,
    pub limitations: Vec<String>,
    #[serde(default)]
    pub coverage: Coverage,
    #[serde(default)]
    pub templates: std::collections::BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<Checkpoint>,
    #[serde(default)]
    pub api: inventory::Inventory,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser: Option<browser::Report>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<verification::Verification>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub markup: Option<markup::Markup>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sql: Option<sql::Sql>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sql_diff: Option<sql_diff::SqlDiff>,
    /// Opt-in out-of-band callback evidence. Never contains payloads, request bodies or markers
    /// themselves; only a bounded digest and static explanation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub oob: Vec<sql_oob::OobRow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traversal: Option<traversal::Traversal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<template::Template>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nosql: Option<nosql::NoSql>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssrf: Option<ssrf::Ssrf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xss: Option<xss::Xss>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<authorization::Authorization>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bfla: Option<authorization_depth::Bfla>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stored_xss: Option<stored_xss::StoredXss>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<command::Command>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ldap: Option<ldap::Ldap>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xpath: Option<xpath::Xpath>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xxe: Option<xxe::Xxe>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crlf: Option<crlf::Crlf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect: Option<redirect::Redirect>,
    /// Bounded sensitive file/backup/directory discovery results with redacted
    /// evidence. Absent when sensitive checks are disabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensitive: Option<sensitive::Report>,
    /// Bounded static source→sink hints observed while crawling. A hint is informational and
    /// never confirms a vulnerability.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dom_hints: Vec<dom_analysis::DomHint>,
    /// A per-script or per-hint bound truncated static DOM analysis.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dom_analysis_truncated: bool,
    /// Bounded diagnostic rows for typed JSON-body, header and path input probes
    /// derived from API catalogs. Rows are indicators, never exploitation claims.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub input_probes: Vec<input::InputProbeRow>,
    /// Nonce-only union marker evidence. Never contains payloads or extracted data.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sql_union: Vec<input::InputProbeRow>,
    /// MongoDB operator-differential evidence. Never contains payloads or documents.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nosql_mongo: Vec<input::InputProbeRow>,
}
fn is_zero(value: &u64) -> bool {
    *value == 0
}
impl Report {
    pub fn validate(&self) -> Result<(), String> {
        suggestions::validate(&self.suggestions, self.full_site)?;
        let origin =
            crate::targets::Target::parse(&self.origin).map_err(|_| "Invalid native web origin")?;
        let valid_path = |path: &str| {
            scope::normalize_for_coverage(path, self.full_site).as_deref() == Some(path)
                && !path.contains('?')
        };
        http_evidence::validate(&self.exchanges)?;
        self.api.validate()?;
        if let Some(session) = &self.session {
            session.validate()?;
        }
        if let Some(verification) = &self.verification {
            if self.version < 3 {
                return Err("Query verification requires a current report version".into());
            }
            let in_scope = |path: &str| {
                self.root.is_empty()
                    || path == self.root
                    || path.starts_with(&format!("{}/", self.root))
            };
            if self.full_site {
                verification.validate_for_coverage(in_scope, true)?;
            } else {
                verification.validate(in_scope)?;
            }
        }
        if let Some(markup) = &self.markup {
            if self.version < 3 {
                return Err(
                    "Reflected-markup verification requires a current report version".into(),
                );
            }
            let in_scope = |path: &str| {
                self.root.is_empty()
                    || path == self.root
                    || path.starts_with(&format!("{}/", self.root))
            };
            if self.full_site {
                markup.validate_for_coverage(in_scope, true)?;
            } else {
                markup.validate(in_scope)?;
            }
        }
        if let Some(sql) = &self.sql {
            if self.version < 3 {
                return Err(
                    "SQL error-signature verification requires a current report version".into(),
                );
            }
            let in_scope = |path: &str| {
                self.root.is_empty()
                    || path == self.root
                    || path.starts_with(&format!("{}/", self.root))
            };
            if self.full_site {
                sql.validate_for_coverage(in_scope, true)?;
            } else {
                sql.validate(in_scope)?;
            }
        }
        if let Some(sql_diff) = &self.sql_diff {
            if self.version < 3 {
                return Err(
                    "SQL differential verification requires a current report version".into(),
                );
            }
            let in_scope = |path: &str| {
                self.root.is_empty()
                    || path == self.root
                    || path.starts_with(&format!("{}/", self.root))
            };
            if self.full_site {
                sql_diff.validate_for_coverage(in_scope, true)?;
            } else {
                sql_diff.validate(in_scope)?;
            }
        }
        if let Some(traversal) = &self.traversal {
            if self.version < 3 {
                return Err(
                    "Traversal sensitive-file-signature verification requires a current report version".into(),
                );
            }
            let in_scope = |path: &str| {
                self.root.is_empty()
                    || path == self.root
                    || path.starts_with(&format!("{}/", self.root))
            };
            if self.full_site {
                traversal.validate_for_coverage(in_scope, true)?;
            } else {
                traversal.validate(in_scope)?;
            }
        }
        if let Some(template) = &self.template {
            if self.version < 3 {
                return Err(
                    "Template evaluation verification requires a current report version".into(),
                );
            }
            let in_scope = |path: &str| {
                self.root.is_empty()
                    || path == self.root
                    || path.starts_with(&format!("{}/", self.root))
            };
            if self.full_site {
                template.validate_for_coverage(in_scope, true)?;
            } else {
                template.validate(in_scope)?;
            }
        }
        if let Some(nosql) = &self.nosql {
            if self.version < 3 {
                return Err(
                    "NoSQL/XML error-signature verification requires a current report version"
                        .into(),
                );
            }
            let in_scope = |path: &str| {
                self.root.is_empty()
                    || path == self.root
                    || path.starts_with(&format!("{}/", self.root))
            };
            if self.full_site {
                nosql.validate_for_coverage(in_scope, true)?;
            } else {
                nosql.validate(in_scope)?;
            }
        }
        if let Some(ssrf) = &self.ssrf {
            if self.version < 3 {
                return Err(
                    "SSRF metadata-fingerprint verification requires a current report version"
                        .into(),
                );
            }
            let in_scope = |path: &str| {
                self.root.is_empty()
                    || path == self.root
                    || path.starts_with(&format!("{}/", self.root))
            };
            if self.full_site {
                ssrf.validate_for_coverage(in_scope, true)?;
            } else {
                ssrf.validate(in_scope)?;
            }
        }
        if let Some(xss) = &self.xss {
            if self.version < 3 {
                return Err("XSS execution verification requires a current report version".into());
            }
            let in_scope = |path: &str| {
                self.root.is_empty()
                    || path == self.root
                    || path.starts_with(&format!("{}/", self.root))
            };
            if self.full_site {
                xss.validate_for_coverage(in_scope, true)?;
            } else {
                xss.validate(in_scope)?;
            }
        }
        if let Some(bfla) = &self.bfla {
            bfla.validate(|path| {
                self.root.is_empty()
                    || path == self.root
                    || path.starts_with(&format!("{}/", self.root))
            })?;
        }
        if let Some(authorization) = &self.authorization {
            if self.version < 5 || self.session.is_none() {
                return Err("Authorization expectations require a role session report".into());
            }
            let in_scope = |path: &str| {
                self.root.is_empty()
                    || path == self.root
                    || path.starts_with(&format!("{}/", self.root))
            };
            authorization.validate(in_scope)?;
        }
        if let Some(stored_xss) = &self.stored_xss {
            if self.version < 3 {
                return Err("Stored-XSS verification requires a current report version".into());
            }
            let in_scope = |path: &str| {
                self.root.is_empty()
                    || path == self.root
                    || path.starts_with(&format!("{}/", self.root))
            };
            stored_xss.validate(in_scope)?;
        }
        if let Some(command) = &self.command {
            if self.version < 3 {
                return Err("Command-engine verification requires a current report version".into());
            }
            let in_scope = |path: &str| {
                self.root.is_empty()
                    || path == self.root
                    || path.starts_with(&format!("{}/", self.root))
            };
            if self.full_site {
                command.validate_for_coverage(in_scope, true)?;
            } else {
                command.validate(in_scope)?;
            }
        }
        if let Some(ldap) = &self.ldap {
            if self.version < 3 {
                return Err("LDAP directory verification requires a current report version".into());
            }
            let in_scope = |path: &str| {
                self.root.is_empty()
                    || path == self.root
                    || path.starts_with(&format!("{}/", self.root))
            };
            if self.full_site {
                ldap.validate_for_coverage(in_scope, true)?;
            } else {
                ldap.validate(in_scope)?;
            }
        }
        if let Some(xpath) = &self.xpath {
            if self.version < 3 {
                return Err("XPath verification requires a current report version".into());
            }
            let in_scope = |path: &str| {
                self.root.is_empty()
                    || path == self.root
                    || path.starts_with(&format!("{}/", self.root))
            };
            if self.full_site {
                xpath.validate_for_coverage(in_scope, true)?;
            } else {
                xpath.validate(in_scope)?;
            }
        }
        if let Some(xxe) = &self.xxe {
            if self.version < 3 {
                return Err("XML entity verification requires a current report version".into());
            }
            let in_scope = |path: &str| {
                self.root.is_empty()
                    || path == self.root
                    || path.starts_with(&format!("{}/", self.root))
            };
            xxe.validate(in_scope)?;
        }
        if let Some(crlf) = &self.crlf {
            if self.version < 3 {
                return Err("CRLF verification requires a current report version".into());
            }
            let in_scope = |path: &str| {
                self.root.is_empty()
                    || path == self.root
                    || path.starts_with(&format!("{}/", self.root))
            };
            if self.full_site {
                crlf.validate_for_coverage(in_scope, true)?;
            } else {
                crlf.validate(in_scope)?;
            }
        }
        if let Some(redirect) = &self.redirect {
            if self.version < 3 {
                return Err("Open-redirect verification requires a current report version".into());
            }
            let in_scope = |path: &str| {
                self.root.is_empty()
                    || path == self.root
                    || path.starts_with(&format!("{}/", self.root))
            };
            if self.full_site {
                redirect.validate_for_coverage(in_scope, true)?;
            } else {
                redirect.validate(in_scope)?;
            }
        }
        if let Some(sensitive) = &self.sensitive {
            sensitive.validate()?;
        }
        if self.input_probes.len() > input::MAX_INPUT_PROBES
            || self.input_probes.iter().any(|row| row.validate().is_err())
        {
            return Err("Invalid typed input-probe evidence".into());
        }
        if self.sql_union.len() > input::MAX_INPUT_PROBES
            || self.sql_union.iter().any(|row| row.validate().is_err())
        {
            return Err("Invalid union marker evidence".into());
        }
        if self.nosql_mongo.len() > input::MAX_INPUT_PROBES
            || self.nosql_mongo.iter().any(|row| row.validate().is_err())
        {
            return Err("Invalid MongoDB differential evidence".into());
        }
        if self.dom_hints.len() > dom_analysis::MAX_HINTS
            || self.dom_hints.iter().any(|hint| {
                hint.source.is_empty()
                    || hint.source.len() > 64
                    || !hint.source.is_ascii()
                    || hint.sink.is_empty()
                    || hint.sink.len() > 64
                    || !hint.sink.is_ascii()
                    || hint.block_index >= dom_analysis::MAX_SCRIPTS
                    || hint.confidence != dom_analysis::HINT_CONFIDENCE
            })
        {
            return Err("Invalid static DOM hint evidence".into());
        }
        if self.oob.len() > sql_oob::MAX_REPORT_ROWS
            || self.oob.iter().any(|row| {
                !valid_path(&row.location) || !scope::valid_name(&row.name) || !row.is_valid()
            })
        {
            return Err("Invalid OOB callback evidence".into());
        }
        if ![1, 2, 3, 4, 5].contains(&self.version)
            || (self.session.is_some() && (self.version != 5 || self.checkpoint.is_some()))
            || origin.scheme.is_none()
            || origin.path != "/"
            || !self.origin.is_ascii()
            || self.origin.len() > 320
            || !valid_path(if self.root.is_empty() {
                "/"
            } else {
                &self.root
            })
            || !["complete", "limited", "cancelled", "unassessed", "failed"]
                .contains(&self.status.as_str())
            || (!self.full_site && self.requests > MAX_REQUESTS_CEILING)
            || (!self.full_site && self.bytes > MAX_BYTES_CEILING)
            || (!self.full_site && self.pages.len() > MAX_PAGES_CEILING)
            || (!self.full_site && self.surfaces.len() > MAX_SURFACES_CEILING)
            || self.requests > self.coverage.resource_budget.max_requests
            || self.bytes > self.coverage.resource_budget.max_bytes
            || self.pages.len() > self.coverage.resource_budget.max_pages
            || self.surfaces.len() > self.coverage.resource_budget.max_surfaces
            || self.limitations.len() > 16
            || self
                .limitations
                .iter()
                .any(|s| s.len() > 300 || s.chars().any(char::is_control))
            || self.pages.len() > self.requests
        {
            return Err("Invalid native web report envelope".into());
        }
        let counts =
            serde_json::to_value(&self.coverage).map_err(|_| "Invalid coverage counters")?;
        if counts.as_object().is_none_or(|object| {
            object.values().any(|value| {
                value
                    .as_u64()
                    .is_none_or(|n| !self.full_site && n > MAX_BYTES_CEILING as u64)
            })
        }) || self.pages.iter().any(|page| {
            page.bytes
                > page_byte_limit(
                    self.full_site,
                    &page.kind,
                    self.version,
                    self.browser.is_some(),
                )
        }) {
            return Err("Invalid discovery counters or response byte size".into());
        }
        let mut locations = BTreeSet::new();
        let in_scope = |path: &str| {
            self.root.is_empty()
                || path == self.root
                || path.starts_with(&format!("{}/", self.root))
        };
        if self.coverage.maintenance_requests > self.requests
            || self.pages.len() > self.requests - self.coverage.maintenance_requests
            || self.coverage.maintenance_bytes > self.bytes
            || (self.session.is_none()
                && ((self.verification.is_none()
                    && self.markup.is_none()
                    && self.sql.is_none()
                    && self.sql_diff.is_none()
                    && self.traversal.is_none()
                    && self.template.is_none()
                    && self.nosql.is_none()
                    && self.ssrf.is_none()
                    && self.xss.is_none()
                    && self.stored_xss.is_none()
                    && self.command.is_none()
                    && self.ldap.is_none()
                    && self.xpath.is_none()
                    && self.xxe.is_none()
                    && self.crlf.is_none()
                    && self.redirect.is_none()
                    && self.input_probes.is_empty()
                    && self.sql_union.is_empty()
                    && (self.coverage.maintenance_requests != 0
                        || self.coverage.maintenance_bytes != 0))
                    || self
                        .pages
                        .iter()
                        .any(|page| page.session_generation != 0 || !page.request_hash.is_empty())))
            || self.bytes
                != self.pages.iter().map(|p| p.bytes).sum::<usize>()
                    + self.coverage.discarded_bytes
                    + self.coverage.maintenance_bytes
        {
            return Err("Native web byte counters differ from retained pages".into());
        }
        for page in &self.pages {
            if let Some(session) = &self.session {
                if matches!(page.kind, Kind::Robots | Kind::Sitemap) {
                    if page.session_generation != 0 || !page.request_hash.is_empty() {
                        return Err("Origin metadata must remain anonymous".into());
                    }
                } else if page.session_generation == 0
                    || page.session_generation < session.initial_generation
                    || page.session_generation > session.final_generation
                    || !contracts::digest(&page.request_hash)
                    || page.identity_hash
                        != session.identity(&page.request_hash, page.session_generation)
                {
                    return Err(
                        "Page identity differs from the role session generation range".into(),
                    );
                }
            }
            if (!(matches!(page.kind, Kind::Robots | Kind::Sitemap)) && !in_scope(&page.path))
                || (page.kind == Kind::Robots && page.path != "/robots.txt")
                || !valid_path(&page.path)
                || !locations.insert((&page.path, &page.identity_hash))
                || (!page.identity_hash.is_empty()
                    && (page.identity_hash.len() != 64
                        || !page.identity_hash.bytes().all(|b| b.is_ascii_hexdigit())))
                || (!page.template.is_empty() && !valid_path(&page.template))
                || (!self.full_site && page.query_names.len() > 64)
                || page.query_names.iter().any(|name| !scope::valid_name(name))
                || !(200..=599).contains(&page.status)
                || page.media_type.len() > 100
                || (!self.full_site && page.depth > MAX_DEPTH_CEILING)
                || page.bytes
                    > page_byte_limit(
                        self.full_site,
                        &page.kind,
                        self.version,
                        self.browser.is_some(),
                    )
                || page.body_complete != page.body_hash.is_some()
                || (!page.body_complete
                    && page.bytes != 0
                    && (self.version < 5 && (self.version < 4 || self.browser.is_none())))
                || page.body_hash.as_ref().is_some_and(|hash| {
                    hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit())
                })
                || (page.catch_all && !page.checks.is_empty())
                || (page.kind != Kind::Page && page.checks.iter().any(|c|
                    page.kind != Kind::Asset || c.id != "native-web-reviewed-build-key"))
                || (page.catch_all && page.kind != Kind::Page)
                || page
                    .http_exchange
                    .as_ref()
                    .is_some_and(|exchange| exchange.validate().is_err())
                || !crate::protocol_checks::validate(&page.checks)
            {
                return Err("Invalid native web page evidence".into());
            }
        }
        for operation in &self.api.operations {
            for binding in &operation.bindings {
                if binding.session_generation != 0
                    && (self.session.is_none() || binding.status_code.is_none())
                {
                    return Err("API session generation has no scoped response evidence".into());
                }
                if let Some(code) = binding.status_code
                    && !self.pages.iter().any(|page| {
                        page.kind == Kind::Page
                            && page.status == code
                            && page.path == binding.path
                            && page.query_names.is_empty()
                            && page.session_generation == binding.session_generation
                            && (page.identity_hash
                                == self
                                    .session
                                    .as_ref()
                                    .filter(|_| binding.session_generation > 0)
                                    .map(|session| {
                                        session.identity(
                                            &binding.identity_hash,
                                            binding.session_generation,
                                        )
                                    })
                                    .unwrap_or_else(|| binding.identity_hash.clone())
                                || (page.identity_hash.is_empty()
                                    && frontier::hash(&page.path) == binding.identity_hash))
                    })
                {
                    return Err(
                        "API response observation has no matching retained HTTP page".into(),
                    );
                }
            }
        }
        for entry in &self.surfaces {
            if !in_scope(&entry.path)
                || !valid_path(&entry.path)
                || ![
                    "link",
                    "form",
                    "openapi",
                    "graphql",
                    "script",
                    "javascript",
                    "websocket",
                    "pagination",
                    "sitemap",
                    "seed",
                    "api",
                    "browser",
                    "shadow_dom",
                    "cumo-rule",
                ]
                .contains(&entry.source.as_str())
                || !["GET", "POST", "OTHER"].contains(&entry.method.as_str())
                || (!self.full_site && entry.insertions.len() > 64)
                || entry.insertions.windows(2).any(|pair| pair[0] >= pair[1])
                || entry.insertions.iter().any(|insertion| {
                    !scope::valid_name(&insertion.name) || !entry.inputs.contains(&insertion.name)
                })
                || (!self.full_site && entry.inputs.len() > 64)
                || entry.inputs.iter().any(|s| !scope::valid_name(s))
            {
                return Err("Invalid native web surface evidence".into());
            }
        }
        if self.coverage.retries > self.requests
            || self.coverage.failures > self.requests
            || self.coverage.soft404_candidates > self.pages.len()
            || (!self.full_site
                && self
                    .bytes
                    .saturating_add(self.coverage.unknown_body_reserve)
                    > MAX_BYTES_CEILING)
            || (!self.full_site && self.templates.len() > MAX_PAGES_CEILING)
            || self.templates.iter().any(|(path, count)| {
                !valid_path(path) || *count == 0 || (!self.full_site && *count > MAX_PAGES_CEILING)
            })
        {
            return Err("Invalid discovery coverage accounting".into());
        }
        let c = &self.coverage;
        if self.version >= 2
            && (c.candidates
                != c.admitted
                    + c.duplicates
                    + c.rejected_scope
                    + c.rejected_policy
                    + c.query_suppressed
                    + c.query_limited
                    + c.depth_limited
                    + c.frontier_limited
                    + c.template_limited
                || c.soft404_candidates != self.pages.iter().filter(|page| page.catch_all).count()
                || c.sitemaps
                    != self
                        .pages
                        .iter()
                        .filter(|page| page.kind == Kind::Sitemap)
                        .count()
                || c.checkpoint_omitted
                    + self
                        .checkpoint
                        .as_ref()
                        .map_or(0, |checkpoint| checkpoint.pending.len())
                    != c.pending)
        {
            return Err(
                "Discovery counters do not match candidate outcomes or retained evidence".into(),
            );
        }
        if let Some(checkpoint) = &self.checkpoint {
            checkpoint.validate()?;
            if self.version < 2
                || checkpoint.origin != self.origin
                || checkpoint.root != self.root
                || checkpoint.pending.len() > self.coverage.pending
            {
                return Err("Checkpoint does not match report scope".into());
            }
        }
        if let Some(browser) = &self.browser {
            browser.validate(self)?;
        }
        Ok(())
    }
}
fn limit(report: &mut Report, reason: &str) {
    if !report.limitations.iter().any(|s| s == reason) && report.limitations.len() < 16 {
        report.limitations.push(reason.into());
    }
    if report.status == "complete" {
        report.status = "limited".into();
    }
}
fn record(report: &mut Report, surface: Surface) {
    if report.full_site && report.surfaces.contains(&surface) {
        return;
    }
    let ceiling = if report.full_site {
        report.coverage.resource_budget.max_surfaces
    } else {
        MAX_SURFACES_CEILING
    };
    if report.surfaces.len() < ceiling {
        report.surfaces.push(surface);
    } else {
        report.coverage.omitted_surfaces += 1;
        limit(
            report,
            "Surface inventory limit reached; additional advertisements were omitted",
        );
    }
}
mod engine;

#[cfg(test)]
pub use engine::run;
/// Discovery and optional authorization-expectation checks over the selected role contexts.
///
/// When `authorization_checks` is disabled the reports are exactly those produced by the
/// existing authenticated discovery contexts.
pub fn run_contexts(
    request: RunRequest<'_>,
    registry: &crate::web_sessions::Registry,
    observer: &dyn Fn(&crate::web_sessions::Binding) -> bool,
    active: &mut dyn FnMut() -> bool,
) -> Vec<Report> {
    let config = request.config;
    let endpoint = request.endpoint;
    let seed = request.seed;
    let restricted = request.restricted;
    let mut reports = authentication::run_contexts(request, registry, observer, active);
    authorization::apply(
        &mut reports,
        &authorization::Context {
            config,
            endpoint,
            seed,
            restricted,
            registry,
            observer,
        },
        active,
    );
    authorization::apply_bfla(
        &mut reports,
        &authorization::Context {
            config,
            endpoint,
            seed,
            restricted,
            registry,
            observer,
        },
        active,
    );
    reports
}
/// Validate explicit continuation scope before discovery or DNS resolution can start.
pub fn validate_resume_targets(
    config: &Config,
    hosts: &[String],
    ports: &[u16],
) -> Result<(), String> {
    if !config.field_policies.is_empty() && config.sessions.is_empty() {
        return Err("JSON field policies require an authenticated session".into());
    }
    if !config.sessions.is_empty() {
        if hosts.len() != 1 || ports.len() != 1 {
            return Err(
                "Session discovery requires one explicit HTTP(S) origin and TCP port".into(),
            );
        }
        let target = crate::targets::Target::parse(&hosts[0])?;
        let Some(scheme) = target.scheme.as_deref() else {
            return Err("Session discovery requires an explicit HTTP(S) URL".into());
        };
        if ports[0]
            != target
                .port
                .unwrap_or(if scheme == "https" { 443 } else { 80 })
            || scope::normalize(&target.path).as_deref() != Some(&target.path)
            || (scheme == "http"
                && !target
                    .host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback()))
        {
            return Err(
                "Session URL/port must match exactly; plaintext sessions require literal loopback"
                    .into(),
            );
        }
    }
    let Some(checkpoint) = &config.resume else {
        return Ok(());
    };
    if hosts.len() != 1 || ports.len() != 1 {
        return Err("Resume requires one explicit HTTP(S) origin and one TCP port".into());
    }
    let target = crate::targets::Target::parse(&hosts[0])?;
    let Some(scheme) = target.scheme.as_deref() else {
        return Err("Resume requires an explicit HTTP(S) URL".into());
    };
    if target.path.contains('?') {
        return Err("Resume URL must not add query values to the saved subtree".into());
    }
    let scope = scope::Scope::new(
        &target.host,
        target
            .port
            .unwrap_or(if scheme == "https" { 443 } else { 80 }),
        scheme == "https",
        &target.path,
        true,
    )
    .ok_or("Unsupported resume target")?;
    if scope.origin != checkpoint.origin
        || scope.root != checkpoint.root
        || ports[0]
            != target
                .port
                .unwrap_or(if scheme == "https" { 443 } else { 80 })
    {
        return Err("Resume target differs from the saved origin/subtree".into());
    }
    Ok(())
}
/// Preserve earlier origin evidence explicitly as historical when an update omits it.
pub fn retain_previous(current: &mut Vec<Report>, previous: &[Report]) {
    for old in previous {
        if let Some(index) = current.iter().position(|report| {
            report.origin == old.origin
                && report.session.as_ref().map(|s| &s.reference.role)
                    == old.session.as_ref().map(|s| &s.reference.role)
        }) {
            let latest = &current[index];
            if old.session.is_some()
                && old.pages.iter().any(|page| page.session_generation > 0)
                && !latest.pages.iter().any(|page| page.session_generation > 0)
            {
                let reason = latest
                    .session
                    .as_ref()
                    .map(|s| {
                        let mut reason = s.reason.clone();
                        while reason.len() > 180 {
                            reason.pop();
                        }
                        reason
                    })
                    .unwrap_or_default();
                let message = format!(
                    "Retained earlier role evidence; latest attempt: {} requests, {} bytes; {reason}",
                    latest.requests, latest.bytes
                );
                let mut retained = old.clone();
                retained.status = "unassessed".into();
                if let Some(session) = &mut retained.session {
                    session.state = "unassessed".into();
                    session.reason =
                        "Historical evidence; latest attempt produced no authenticated page".into();
                }
                if retained.limitations.len() == 16 {
                    retained.limitations.pop();
                }
                retained.limitations.push(message);
                current[index] = retained;
            }
            continue;
        }
        if current.len() >= 8 {
            continue;
        }
        let mut old = old.clone();
        old.status = "unassessed".into();
        if let Some(session) = &mut old.session {
            session.state = "unassessed".into();
            session.reason =
                "Historical evidence; this update did not assess this role context".into();
        }
        let message = "Retained earlier evidence; this update did not assess this origin";
        if !old.limitations.iter().any(|text| text == message) {
            if old.limitations.len() == 16 {
                old.limitations.pop();
            }
            old.limitations.push(message.into());
        }
        current.push(old);
    }
}
pub fn findings(host: &str, service: &crate::model::Service) -> Vec<crate::model::Finding> {
    let mut published = Vec::new();
    let mut view = service.clone();
    view.fingerprint.web_scans.clear();
    for report in &service.fingerprint.web_scans {
        let mut findings = Vec::new();
        for page in &report.pages {
            let Some(exchange) = page.http_exchange.as_ref().filter(|exchange| {
                exchange.status == page.status
                    && exchange.path == evidence::redact_query(&page.path)
            }) else {
                continue;
            };
            for check in &page.checks {
                if check.status != "risk_indicator" {
                    continue;
                }
                let seed_page = page.path
                    == if report.root.is_empty() {
                        "/"
                    } else {
                        &report.root
                    };
                if seed_page
                    && page.identity_hash.is_empty()
                    && service.fingerprint.protocol_checks.iter().any(|prior| {
                        prior.id == check.id
                            && prior.status == check.status
                            && prior.details == check.details
                            && prior.evidence == check.evidence
                    })
                {
                    continue;
                }

                // Reuse existing normalization while preserving scheme and location identity.
                view.fingerprint.protocol_checks = vec![check.clone()];
                for mut finding in crate::protocol_checks::findings(host, &view) {
                    let location = if page.identity_hash.is_empty() {
                        page.path.clone()
                    } else {
                        format!("{}@{}", page.path, page.identity_hash)
                    };
                    let key = format!("{}|{}|{}", report.origin, location, check.id);
                    let key = if let Some(session) = &report.session {
                        format!(
                            "{key}|{}|{}|{}",
                            session.reference.id, session.reference.role, page.session_generation
                        )
                    } else {
                        key
                    };
                    finding.id = format!(
                        "{host}:{}:web-{}",
                        service.port,
                        crate::operations::hash(key.as_bytes())
                    );
                    finding.rule_id = format!(
                        "web-{}-{}",
                        check.id,
                        &crate::operations::hash(key.as_bytes())[..16]
                    );
                    let catalog_exposure = check.id.starts_with("cumo-rule-");
                    let sensitive_file = check.id == "native-web-sensitive-file-exposure";
                    finding.finding_type = if catalog_exposure || sensitive_file {
                        "web_exposure_indicator"
                    } else {
                        "web_policy_indicator"
                    }
                    .into();
                    finding.confidence = if sensitive_file {
                        "observed_sensitive_artifact"
                    } else if catalog_exposure {
                        "observed_response_markers"
                    } else {
                        "observed_response_policy"
                    }
                    .into();
                    finding.evidence = format!(
                        "{}{}{}: {}",
                        report.origin,
                        page.path,
                        if page.query_names.is_empty() {
                            String::new()
                        } else {
                            format!(" [query names: {}]", page.query_names.join(", "))
                        },
                        check.evidence
                    );
                    if let Some(session) = &report.session {
                        finding.evidence = format!(
                            "Role {} · session generation {} · {}",
                            session.reference.role, page.session_generation, finding.evidence
                        );
                    }
                    // Passive, exposure and policy checks are derived from this page's
                    // response; quote the same bounded exchange as proof.
                    finding.http_exchange = Some(exchange.clone());
                    findings.push(finding);
                }
            }
        }
        if let Some(sensitive) = &report.sensitive {
            for row in &sensitive.findings {
                let key = format!("{}|{}", report.origin, row.id);
                let digest = crate::operations::hash(key.as_bytes());
                let content_signature = format!("{:?}", row.evidence.content_signature);
                let references = Vec::new();
                findings.push(crate::model::Finding {
                    id: format!("{host}:{}:web-sensitive-{digest}", service.port),
                    host: host.into(),
                    port: service.port,
                    title: format!(
                        "Sensitive {} exposure indicator: {}",
                        row.class.label(),
                        row.url
                    ),
                    severity: row.risk.clone(),
                    evidence: format!(
                        "{}{}: {} detection; class {}; confidence {}; status {}; content signature {}; body sha256 {}",
                        report.origin,
                        row.url,
                        row.detection.label(),
                        row.class.label(),
                        row.confidence.label(),
                        row.evidence.status,
                        content_signature,
                        &row.evidence.body_sha256[..16]
                    ),
                    recommendation: row.remediation.summary.clone(),
                    rule_id: format!(
                        "web-sensitive-{}-{}",
                        row.class.label(),
                        &digest[..16]
                    ),
                    status: "open".into(),
                    history: vec![],
                    finding_type: "web_sensitive_discovery".into(),
                    confidence: row.confidence.label().into(),
                    vulnerability_id: None,
                    cvss_score: None,
                    known_exploited: false,
                    epss_score: None,
                    epss_percentile: None,
                    description: None,
                    http_exchange: row.http_exchange.clone(),
                    references,
                });
            }
        }
        if let Some(markup) = &report.markup {
            for row in &markup.rows {
                if row.confidence != markup::Confidence::Confirmed
                    || row.outcome != markup::Outcome::ReflectedMarkup
                {
                    continue;
                }
                let key = format!("{}|{}|{}", report.origin, row.path, row.name);
                let digest = crate::operations::hash(key.as_bytes());
                findings.push(crate::model::Finding {
                    id: format!("{host}:{}:web-markup-{digest}", service.port),
                    host: host.into(),
                    port: service.port,
                    title: "Reflected HTML markup in a query input (script execution not verified)"
                        .into(),
                    severity: web_finding_severity("web_reflected_markup").into(),
                    evidence: format!(
                        "{}{} [query input: {}]: two independent benign markers were reflected verbatim as element markup; script execution was not verified",
                        report.origin, row.path, row.name
                    ),
                    recommendation: "Encode and contextually escape untrusted query values for the observed HTML context, then re-test with an authorized reviewer. Reflected markup does not establish script execution.".into(),
                    rule_id: format!("web-reflected-markup-{}", &digest[..16]),
                    status: "open".into(),
                    history: vec![],
                    finding_type: "web_reflected_markup".into(),
                    confidence: "verified_markup_reflection".into(),
                    vulnerability_id: None,
                    cvss_score: None,
                    known_exploited: false,
                    epss_score: None,
                    epss_percentile: None,
                    description: None,
                    http_exchange: row.http_exchange.clone(),
                    references: vec!["https://cwe.mitre.org/data/definitions/79.html".into()],
                });
            }
        }
        if let Some(sql) = &report.sql {
            for row in &sql.rows {
                if row.confidence != sql::Confidence::Confirmed
                    || row.outcome != sql::Outcome::SqlErrorSignature
                {
                    continue;
                }
                let key = format!("{}|{}|{}", report.origin, row.path, row.name);
                let digest = crate::operations::hash(key.as_bytes());
                let class = row
                    .tests
                    .iter()
                    .find_map(|test| test.error_class)
                    .map(sql::error_class_label)
                    .unwrap_or("unknown");
                findings.push(crate::model::Finding {
                    id: format!("{host}:{}:web-sql-error-{digest}", service.port),
                    host: host.into(),
                    port: service.port,
                    title: "SQL error-signature reflection in a query input (injection not verified)"
                        .into(),
                    severity: web_finding_severity("web_sql_error_signature").into(),
                    evidence: format!(
                        "{}{} [query input: {}]: both independent probes produced a stable {} database error signature absent from the matched baseline/control pair; injection, exploitation and data access are not established",
                        report.origin, row.path, row.name, class
                    ),
                    recommendation: "Stop interpolating untrusted query values into SQL statements; use parameterized queries or safe APIs, then re-test with an authorized reviewer. An SQL error signature does not establish injection or data access.".into(),
                    rule_id: format!("web-sql-error-signature-{}", &digest[..16]),
                    status: "open".into(),
                    history: vec![],
                    finding_type: "web_sql_error_signature".into(),
                    confidence: "verified_sql_error_signature".into(),
                    vulnerability_id: None,
                    cvss_score: None,
                    known_exploited: false,
                    epss_score: None,
                    epss_percentile: None,
                    description: None,
                    http_exchange: row.http_exchange.clone(),
                    references: vec!["https://cwe.mitre.org/data/definitions/89.html".into()],
                });
            }
        }
        if let Some(sql_diff) = &report.sql_diff {
            for row in &sql_diff.rows {
                if row.confidence != sql_diff::Confidence::Confirmed
                    || !matches!(
                        row.outcome,
                        sql_diff::Outcome::BooleanDifferential
                            | sql_diff::Outcome::TimingDifferential
                    )
                {
                    continue;
                }
                let key = format!(
                    "{}|{}|{}|{}",
                    report.origin,
                    row.path,
                    row.name,
                    sql_diff::family_label(row.family)
                );
                let digest = crate::operations::hash(key.as_bytes());
                let channel = match row.outcome {
                    sql_diff::Outcome::TimingDifferential => {
                        "both delay probes exceeded the measured baseline median by the documented threshold while both no-delay probes stayed within jitter, on at least three independent rounds with statistical comparator agreement"
                    }
                    _ => {
                        "both true-class probes shared one body hash and both false-class probes shared another, with true-class differing from baseline and false-class matching it, on two independent rounds"
                    }
                };
                findings.push(crate::model::Finding {
                    id: format!("{host}:{}:web-sql-diff-{digest}", service.port),
                    host: host.into(),
                    port: service.port,
                    title: "SQL differential behavior in a query input (injection behavior observed, data extraction not attempted)"
                        .into(),
                    severity: web_finding_severity("web_sql_differential").into(),
                    evidence: format!(
                        "{}{} [query input: {} · {}]: {channel}; injection behavior observed, data extraction not attempted. Exploitation, data access and every other vulnerability are not established",
                        report.origin,
                        row.path,
                        row.name,
                        sql_diff::family_label(row.family)
                    ),
                    recommendation: "Stop interpolating untrusted query values into SQL statements; use parameterized queries or safe APIs, then re-test with an authorized reviewer. Differential behavior is not proof of data access or exploitation.".into(),
                    rule_id: format!("web-sql-differential-{}", &digest[..16]),
                    status: "open".into(),
                    history: vec![],
                    finding_type: "web_sql_differential".into(),
                    confidence: match row.outcome {
                        sql_diff::Outcome::TimingDifferential => "verified_sql_timing_differential",
                        _ => "verified_sql_boolean_differential",
                    }
                    .into(),
                    vulnerability_id: None,
                    cvss_score: None,
                    known_exploited: false,
                    epss_score: None,
                    epss_percentile: None,
                    description: None,
                    http_exchange: row.http_exchange.clone(),
                    references: vec!["https://cwe.mitre.org/data/definitions/89.html".into()],
                });
            }
        }
        if let Some(traversal) = &report.traversal {
            for row in &traversal.rows {
                if row.confidence != traversal::Confidence::Confirmed
                    || row.outcome != traversal::Outcome::SensitiveFileSignature
                {
                    continue;
                }
                let key = format!("{}|{}|{}", report.origin, row.path, row.name);
                let digest = crate::operations::hash(key.as_bytes());
                let class = row
                    .tests
                    .iter()
                    .find_map(|test| test.signature)
                    .map(traversal::signature_label)
                    .unwrap_or("unknown");
                findings.push(crate::model::Finding {
                    id: format!("{host}:{}:web-traversal-{digest}", service.port),
                    host: host.into(),
                    port: service.port,
                    title: "Sensitive-file signature after traversal-shaped query input (file access not verified)"
                        .into(),
                    severity: web_finding_severity("web_traversal_signature").into(),
                    evidence: format!(
                        "{}{} [query input: {}]: both independent traversal encodings produced a stable {} sensitive-file signature absent from the matched baseline/control pair; path traversal, exploitation and file access are not established",
                        report.origin, row.path, row.name, class
                    ),
                    recommendation: "Stop mapping untrusted query values onto filesystem paths; canonicalize and confine file access to an allow-list, then re-test with an authorized reviewer. A sensitive-file signature does not establish traversal or file access.".into(),
                    rule_id: format!("web-traversal-signature-{}", &digest[..16]),
                    status: "open".into(),
                    history: vec![],
                    finding_type: "web_traversal_signature".into(),
                    confidence: "verified_traversal_signature".into(),
                    vulnerability_id: None,
                    cvss_score: None,
                    known_exploited: false,
                    epss_score: None,
                    epss_percentile: None,
                    description: None,
                    http_exchange: row.http_exchange.clone(),
                    references: vec!["https://cwe.mitre.org/data/definitions/22.html".into()],
                });
            }
        }
        if let Some(template) = &report.template {
            for row in &template.rows {
                if row.confidence != template::Confidence::Confirmed
                    || row.outcome != template::Outcome::EvaluatedExpression
                {
                    continue;
                }
                let key = format!("{}|{}|{}", report.origin, row.path, row.name);
                let digest = crate::operations::hash(key.as_bytes());
                findings.push(crate::model::Finding {
                    id: format!("{host}:{}:web-template-{digest}", service.port),
                    host: host.into(),
                    port: service.port,
                    title: "Evaluated template expression in a query input (injection not verified)"
                        .into(),
                    severity: web_finding_severity("web_template_evaluated").into(),
                    evidence: format!(
                        "{}{} [query input: {}]: both independent expression probes reflected the evaluated result while baseline/control contained neither raw nor evaluated tokens; template injection, exploitation and code execution are not established",
                        report.origin, row.path, row.name
                    ),
                    recommendation: "Do not evaluate untrusted query values as template or expression code; use logic-less templates or explicit escaping, then re-test with an authorized reviewer. An evaluated expression does not establish injection or code execution.".into(),
                    rule_id: format!("web-template-evaluated-{}", &digest[..16]),
                    status: "open".into(),
                    history: vec![],
                    finding_type: "web_template_evaluated".into(),
                    confidence: "verified_template_evaluation".into(),
                    vulnerability_id: None,
                    cvss_score: None,
                    known_exploited: false,
                    epss_score: None,
                    epss_percentile: None,
                    description: None,
                    http_exchange: row.http_exchange.clone(),
                    references: vec!["https://cwe.mitre.org/data/definitions/1336.html".into()],
                });
            }
        }
        if let Some(nosql) = &report.nosql {
            for row in &nosql.rows {
                if row.confidence != nosql::Confidence::Confirmed
                    || row.outcome != nosql::Outcome::DatabaseErrorSignature
                {
                    continue;
                }
                let key = format!("{}|{}|{}", report.origin, row.path, row.name);
                let digest = crate::operations::hash(key.as_bytes());
                let class = row
                    .tests
                    .iter()
                    .find_map(|test| test.error_class)
                    .map(nosql::error_class_label)
                    .unwrap_or("unknown");
                findings.push(crate::model::Finding {
                    id: format!("{host}:{}:web-nosql-error-{digest}", service.port),
                    host: host.into(),
                    port: service.port,
                    title: "NoSQL/XML error-signature reflection in a query input (injection not verified)"
                        .into(),
                    severity: web_finding_severity("web_nosql_error_signature").into(),
                    evidence: format!(
                        "{}{} [query input: {}]: both independent probes produced a stable {} database/driver error signature absent from the matched baseline/control pair; NoSQL injection, XML external entity processing, exploitation and data access are not established",
                        report.origin, row.path, row.name, class
                    ),
                    recommendation: "Stop interpolating untrusted query values into database documents or XML; use parameterized APIs and disable external entity processing, then re-test with an authorized reviewer. An error signature does not establish injection or data access.".into(),
                    rule_id: format!("web-nosql-error-signature-{}", &digest[..16]),
                    status: "open".into(),
                    history: vec![],
                    finding_type: "web_nosql_error_signature".into(),
                    confidence: "verified_nosql_error_signature".into(),
                    vulnerability_id: None,
                    cvss_score: None,
                    known_exploited: false,
                    epss_score: None,
                    epss_percentile: None,
                    description: None,
                    http_exchange: row.http_exchange.clone(),
                    references: vec!["https://cwe.mitre.org/data/definitions/943.html".into()],
                });
            }
        }
        if let Some(ssrf) = &report.ssrf {
            for row in &ssrf.rows {
                if row.confidence != ssrf::Confidence::Confirmed
                    || row.outcome != ssrf::Outcome::MetadataFingerprint
                {
                    continue;
                }
                let key = format!("{}|{}|{}", report.origin, row.path, row.name);
                let digest = crate::operations::hash(key.as_bytes());
                let class = row
                    .tests
                    .iter()
                    .find_map(|test| test.fingerprint)
                    .map(ssrf::fingerprint_label)
                    .unwrap_or("unknown");
                findings.push(crate::model::Finding {
                    id: format!("{host}:{}:web-ssrf-{digest}", service.port),
                    host: host.into(),
                    port: service.port,
                    title: "Metadata-endpoint fingerprint after host-shaped query input (SSRF not verified)"
                        .into(),
                    severity: web_finding_severity("web_ssrf_fingerprint").into(),
                    evidence: format!(
                        "{}{} [query input: {}]: both independent host-shaped probes produced a stable {} metadata-endpoint fingerprint absent from the matched baseline/control pair; SSRF, exploitation and cloud credential access are not established. No request to any external host was sent",
                        report.origin, row.path, row.name, class
                    ),
                    recommendation: "Do not pass untrusted query values to URL or host fetchers; allow-list destinations and block link-local metadata addresses, then re-test with an authorized reviewer. A metadata fingerprint does not establish SSRF or credential access.".into(),
                    rule_id: format!("web-ssrf-fingerprint-{}", &digest[..16]),
                    status: "open".into(),
                    history: vec![],
                    finding_type: "web_ssrf_fingerprint".into(),
                    confidence: "verified_ssrf_fingerprint".into(),
                    vulnerability_id: None,
                    cvss_score: None,
                    known_exploited: false,
                    epss_score: None,
                    epss_percentile: None,
                    description: None,
                    http_exchange: row.http_exchange.clone(),
                    references: vec!["https://cwe.mitre.org/data/definitions/918.html".into()],
                });
            }
        }
        if let Some(xss) = &report.xss {
            for row in &xss.rows {
                if row.confidence != xss::Confidence::Confirmed
                    || !matches!(
                        row.outcome,
                        xss::Outcome::Executed | xss::Outcome::DomExecuted
                    )
                {
                    continue;
                }
                let key = format!("{}|{}|{}", report.origin, row.path, row.name);
                let digest = crate::operations::hash(key.as_bytes());
                let context = row
                    .context
                    .map(|value| format!("{value:?}").to_ascii_lowercase())
                    .unwrap_or_else(|| "unknown".into());
                let channel = if row.outcome == xss::Outcome::DomExecuted {
                    "the unique markers executed in the scoped page state without server-side reflection"
                } else {
                    "the exact payloads were present in executable response contexts and their unique markers executed"
                };
                findings.push(crate::model::Finding {
                    id: format!("{host}:{}:web-xss-execution-{digest}", service.port),
                    host: host.into(),
                    port: service.port,
                    title: "Script execution observed in an isolated browser (XSS verified)".into(),
                    severity: web_finding_severity("web_xss_execution").into(),
                    evidence: format!(
                        "{}{} [query input: {}]: both independent inert payloads executed their unique markers in the isolated browser; {channel}; context {}. No cookies, storage values, DOM text or page data were read, and no data extraction or exploitation payload was used",
                        report.origin, row.path, row.name, context
                    ),
                    recommendation: "Encode and contextually escape untrusted query values for the observed HTML context and enforce a restrictive Content-Security-Policy, then re-test with an authorized reviewer. Execution of an inert marker is proof of script execution in this scoped state, not proof of data access or exploitation.".into(),
                    rule_id: format!("web-xss-execution-{}", &digest[..16]),
                    status: "open".into(),
                    history: vec![],
                    finding_type: "web_xss_execution".into(),
                    confidence: "verified_xss_execution".into(),
                    vulnerability_id: None,
                    cvss_score: None,
                    known_exploited: false,
                    epss_score: None,
                    epss_percentile: None,
                    description: None,
                    http_exchange: row.http_exchange.clone(),
                    references: vec!["https://cwe.mitre.org/data/definitions/79.html".into()],
                });
            }
        }
        if let Some(stored_xss) = &report.stored_xss {
            for row in &stored_xss.rows {
                if row.confidence != stored_xss::Confidence::Confirmed
                    || row.outcome != stored_xss::Outcome::StoredExecuted
                {
                    continue;
                }
                let key = format!(
                    "{}|{}|{}|{}",
                    report.origin, row.path, row.write_path, row.field
                );
                let digest = crate::operations::hash(key.as_bytes());
                findings.push(crate::model::Finding {
                    id: format!("{host}:{}:web-stored-xss-{digest}", service.port),
                    host: host.into(),
                    port: service.port,
                    title: "Stored script execution observed in an isolated browser (stored XSS indicator)"
                        .into(),
                    severity: web_finding_severity("web_stored_xss").into(),
                    evidence: format!(
                        "{}{} [write path: {} · payload field: {}]: two independent approved writes each completed exactly once, both read-back pages carried their own unique markers verbatim, and both inert markers executed in the isolated browser; restoration: {}. This is a stored-XSS indicator, not proof of data access, account compromise or any other exploitation; no payload, body or marker is retained",
                        report.origin,
                        row.path,
                        row.write_path,
                        row.field,
                        stored_xss::restoration_label(row.restoration)
                    ),
                    recommendation: "Encode and contextually escape stored content for its output context and enforce a restrictive Content-Security-Policy, then re-test with an authorized reviewer. Execution of an inert marker proves stored script execution in this scoped fixture and is not exploitation proof.".into(),
                    rule_id: format!("web-stored-xss-{}", &digest[..16]),
                    status: "open".into(),
                    history: vec![],
                    finding_type: "web_stored_xss".into(),
                    confidence: "verified_stored_xss_execution".into(),
                    vulnerability_id: None,
                    cvss_score: None,
                    known_exploited: false,
                    epss_score: None,
                    epss_percentile: None,
                    description: None,
                    http_exchange: row.http_exchange.clone(),
                    references: vec!["https://cwe.mitre.org/data/definitions/79.html".into()],
                });
            }
        }
        if let Some(command) = &report.command {
            for row in &command.rows {
                if row.confidence != command::Confidence::Confirmed
                    || row.outcome != command::Outcome::CommandSignature
                {
                    continue;
                }
                let key = format!("{}|{}|{}", report.origin, row.path, row.name);
                let digest = crate::operations::hash(key.as_bytes());
                let class = row
                    .tests
                    .iter()
                    .find_map(|test| test.signature)
                    .map(command::signature_label)
                    .unwrap_or("unknown");
                findings.push(crate::model::Finding {
                    id: format!("{host}:{}:web-command-{digest}", service.port),
                    host: host.into(),
                    port: service.port,
                    title: "Command-engine output signature in a query input (injection not verified)"
                        .into(),
                    severity: web_finding_severity("web_command_signature").into(),
                    evidence: format!(
                        "{}{} [query input: {}]: both independent inert probes produced the same stable {} command-engine signature with one shared body hash while the matched baseline/control pair did not; command injection, command execution, exploitation and data access are not established",
                        report.origin, row.path, row.name, class
                    ),
                    recommendation: "Do not pass untrusted query values to a shell or command line; use an argument-vector API with an allow-list, then re-test with an authorized reviewer. A command-engine output signature is not proof of injection or execution.".into(),
                    rule_id: format!("web-command-signature-{}", &digest[..16]),
                    status: "open".into(),
                    history: vec![],
                    finding_type: "web_command_signature".into(),
                    confidence: "verified_command_signature".into(),
                    vulnerability_id: None,
                    cvss_score: None,
                    known_exploited: false,
                    epss_score: None,
                    epss_percentile: None,
                    description: None,
                    http_exchange: row.http_exchange.clone(),
                    references: vec!["https://cwe.mitre.org/data/definitions/78.html".into()],
                });
            }
        }
        if let Some(ldap) = &report.ldap {
            for row in &ldap.rows {
                if row.confidence != ldap::Confidence::Confirmed
                    || row.outcome != ldap::Outcome::DirectorySignature
                {
                    continue;
                }
                let key = format!("{}|{}|{}", report.origin, row.path, row.name);
                let digest = crate::operations::hash(key.as_bytes());
                let class = row
                    .signature
                    .map(ldap::signature_label)
                    .unwrap_or("unknown");
                findings.push(crate::model::Finding {
                    id: format!("{host}:{}:web-ldap-{digest}", service.port),
                    host: host.into(),
                    port: service.port,
                    title: "LDAP directory-filter signature in a query input (injection not verified)"
                        .into(),
                    severity: web_finding_severity("web_ldap_signature").into(),
                    evidence: format!(
                        "{}{} [query input: {}]: both independent filter-shaped probes produced the same stable {} directory signature absent from the matched baseline/control pair, reproduced on two independent rounds; LDAP injection, authentication bypass, directory enumeration and data access are not established",
                        report.origin, row.path, row.name, class
                    ),
                    recommendation: "Stop interpolating untrusted query values into LDAP filters; escape values for the filter grammar or use a safe filter builder, then re-test with an authorized reviewer. A directory-filter signature is not proof of injection or data access.".into(),
                    rule_id: format!("web-ldap-signature-{}", &digest[..16]),
                    status: "open".into(),
                    history: vec![],
                    finding_type: "web_ldap_signature".into(),
                    confidence: "verified_ldap_signature".into(),
                    vulnerability_id: None,
                    cvss_score: None,
                    known_exploited: false,
                    epss_score: None,
                    epss_percentile: None,
                    description: None,
                    http_exchange: row.http_exchange.clone(),
                    references: vec!["https://cwe.mitre.org/data/definitions/90.html".into()],
                });
            }
        }
        if let Some(xpath) = &report.xpath {
            for row in &xpath.rows {
                if row.confidence != xpath::Confidence::Confirmed
                    || row.outcome != xpath::Outcome::XPathSignature
                {
                    continue;
                }
                let key = format!("{}|{}|{}", report.origin, row.path, row.name);
                let digest = crate::operations::hash(key.as_bytes());
                let class = row
                    .signature
                    .map(xpath::signature_label)
                    .unwrap_or("unknown");
                findings.push(crate::model::Finding {
                    id: format!("{host}:{}:web-xpath-{digest}", service.port),
                    host: host.into(),
                    port: service.port,
                    title: "XPath expression signature in a query input (injection not verified)"
                        .into(),
                    severity: web_finding_severity("web_xpath_signature").into(),
                    evidence: format!(
                        "{}{} [query input: {}]: both independent predicate-shaped probes produced the same stable {} XPath signature absent from the matched baseline/control pair, reproduced on two independent rounds; XPath injection, authentication bypass, document disclosure and data access are not established",
                        report.origin, row.path, row.name, class
                    ),
                    recommendation: "Stop interpolating untrusted query values into XPath expressions; escape values for the XPath grammar or use a parameterized query API, then re-test with an authorized reviewer. An XPath signature is not proof of injection or data access.".into(),
                    rule_id: format!("web-xpath-signature-{}", &digest[..16]),
                    status: "open".into(),
                    history: vec![],
                    finding_type: "web_xpath_signature".into(),
                    confidence: "verified_xpath_signature".into(),
                    vulnerability_id: None,
                    cvss_score: None,
                    known_exploited: false,
                    epss_score: None,
                    epss_percentile: None,
                    description: None,
                    http_exchange: row.http_exchange.clone(),
                    references: vec!["https://cwe.mitre.org/data/definitions/643.html".into()],
                });
            }
        }
        if let Some(xxe) = &report.xxe {
            for row in &xxe.rows {
                if row.confidence != xxe::Confidence::Confirmed
                    || row.outcome != xxe::Outcome::EntityExpansion
                {
                    continue;
                }
                let key = format!("{}|{}|{}", report.origin, row.path, row.part);
                let digest = crate::operations::hash(key.as_bytes());
                findings.push(crate::model::Finding {
                    id: format!("{host}:{}:web-xxe-{digest}", service.port),
                    host: host.into(),
                    port: service.port,
                    title: "XML entity expansion observed in a declared fixture (XXE indicator)"
                        .into(),
                    severity: web_finding_severity("web_xxe_expansion").into(),
                    evidence: format!(
                        "{}{} [XML part: {}]: both approved XML documents expanded their own local non-network entity while the matched plain-XML controls did not; no external entity, network request or file path was sent, and external entity processing, file disclosure, SSRF and data access are not established",
                        report.origin, row.path, row.part
                    ),
                    recommendation: "Disable external and general entity processing in every XML parser and reject DTDs, then re-test with an authorized reviewer. Local entity expansion is not proof of file disclosure, SSRF or any other exploitation.".into(),
                    rule_id: format!("web-xxe-expansion-{}", &digest[..16]),
                    status: "open".into(),
                    history: vec![],
                    finding_type: "web_xxe_expansion".into(),
                    confidence: "verified_entity_expansion".into(),
                    vulnerability_id: None,
                    cvss_score: None,
                    known_exploited: false,
                    epss_score: None,
                    epss_percentile: None,
                    description: None,
                    http_exchange: row.http_exchange.clone(),
                    references: vec!["https://cwe.mitre.org/data/definitions/611.html".into()],
                });
            }
        }
        if let Some(crlf) = &report.crlf {
            for row in &crlf.rows {
                if row.confidence != crlf::Confidence::Confirmed
                    || row.outcome != crlf::Outcome::InjectedHeader
                {
                    continue;
                }
                let key = format!("{}|{}|{}", report.origin, row.path, row.name);
                let digest = crate::operations::hash(key.as_bytes());
                findings.push(crate::model::Finding {
                    id: format!("{host}:{}:web-crlf-{digest}", service.port),
                    host: host.into(),
                    port: service.port,
                    title: "Injected response header after an encoded CRLF query input (exploitation not verified)"
                        .into(),
                    severity: web_finding_severity("web_crlf_injection").into(),
                    evidence: format!(
                        "{}{} [query input: {}]: both independent percent-encoded CRLF probes produced the same bounded injected response header while the matched baseline/control pair did not; response splitting, cache poisoning, exploitation and data access are not established",
                        report.origin, row.path, row.name
                    ),
                    recommendation: "Reject CR/LF and control characters in values copied into response headers, then re-test with an authorized reviewer. An injected header is not proof of response splitting or exploitation.".into(),
                    rule_id: format!("web-crlf-injection-{}", &digest[..16]),
                    status: "open".into(),
                    history: vec![],
                    finding_type: "web_crlf_injection".into(),
                    confidence: "verified_crlf_injection".into(),
                    vulnerability_id: None,
                    cvss_score: None,
                    known_exploited: false,
                    epss_score: None,
                    epss_percentile: None,
                    description: None,
                    http_exchange: row.http_exchange.clone(),
                    references: vec!["https://cwe.mitre.org/data/definitions/113.html".into()],
                });
            }
        }
        if let Some(redirect) = &report.redirect {
            for row in &redirect.rows {
                if row.confidence != redirect::Confidence::Confirmed
                    || row.outcome != redirect::Outcome::RedirectedToProbe
                {
                    continue;
                }
                let key = format!("{}|{}|{}", report.origin, row.path, row.name);
                let digest = crate::operations::hash(key.as_bytes());
                findings.push(crate::model::Finding {
                    id: format!("{host}:{}:web-open-redirect-{digest}", service.port),
                    host: host.into(),
                    port: service.port,
                    title: "Query input redirects to an attacker-chosen host (open redirect indicator)"
                        .into(),
                    severity: web_finding_severity("web_open_redirect").into(),
                    evidence: format!(
                        "{}{} [query input: {}]: both independent absolute and scheme-relative probes received a redirect whose Location host was the reserved probe host, while the matched baseline/control pair did not; no probe destination was contacted, no redirect was followed and the Location value was discarded. Victim impact, authentication bypass and phishing success are not established",
                        report.origin, row.path, row.name
                    ),
                    recommendation: "Resolve redirect destinations against a server-side allowlist of relative paths or exact trusted hosts and reject supplied absolute URLs before issuing a redirect. An observed redirect target is not proof of victim impact or authentication bypass.".into(),
                    rule_id: format!("web-open-redirect-{}", &digest[..16]),
                    status: "open".into(),
                    history: vec![],
                    finding_type: "web_open_redirect".into(),
                    confidence: "verified_redirect_target".into(),
                    vulnerability_id: None,
                    cvss_score: None,
                    known_exploited: false,
                    epss_score: None,
                    epss_percentile: None,
                    description: None,
                    http_exchange: row.http_exchange.clone(),
                    references: vec!["https://cwe.mitre.org/data/definitions/601.html".into()],
                });
            }
        }
        if let Some(authorization) = &report.authorization {
            for row in &authorization.rows {
                if row.confidence != authorization::Confidence::Confirmed {
                    continue;
                }
                let object_label = row.object_id.as_deref().unwrap_or("");
                // Preserve the existing finding identity for non-object rows.
                let key = if object_label.is_empty() {
                    format!("{}|{}|{}", report.origin, row.path, row.role)
                } else {
                    format!(
                        "{}|{}|{}|{}",
                        report.origin, row.path, row.role, object_label
                    )
                };
                let digest = crate::operations::hash(key.as_bytes());
                let object = row
                    .object_id
                    .as_deref()
                    .map(|id| format!(" [object: {id}] · evidence hash: {}", row.evidence_hash))
                    .unwrap_or_default();
                let (severity, title, evidence, recommendation, references) = match row.outcome {
                    authorization::Outcome::UnexpectedlyAllowed if row.object_id.is_some() => (
                        "medium",
                        "Authorization expectation violation: declared non-owner role observed the object marker (BOLA/IDOR not verified)",
                        format!(
                            "{}{}{} [role: {}]: the owner-role request returned a complete 200 carrying the owner's object marker, and this declared non-owner role returned a complete 200 carrying its own unique object marker with a body different from both the anonymous and any observed login/error baseline; this is an expectation violation for an operator-declared object and does not prove data access, privilege escalation, BOLA/IDOR or any other vulnerability. No marker, body or secret is retained",
                            report.origin, row.path, object, row.role
                        ),
                        "Review the object's access-control policy for the declared non-owner role and re-test with an authorized reviewer. An expectation violation does not establish unauthorized data access.".to_string(),
                        vec![
                            "https://cwe.mitre.org/data/definitions/285.html".to_string(),
                            "https://cwe.mitre.org/data/definitions/639.html".to_string(),
                        ],
                    ),
                    authorization::Outcome::UnexpectedlyAllowed => (
                        "medium",
                        "Authorization expectation violation: declared denied role observed object success marker (access not verified)",
                        format!(
                            "{}{} [role: {}]: a declared denied role received a complete 200 response whose body differs from the anonymous/login baseline and carries the declared success marker; this is an expectation violation for the declared role/object and does not prove data access, privilege escalation, BOLA/IDOR or any other vulnerability",
                            report.origin, row.path, row.role
                        ),
                        "Review the object's access-control policy for the declared role and re-test with an authorized reviewer. An expectation violation does not establish unauthorized data access.".to_string(),
                        vec!["https://cwe.mitre.org/data/definitions/285.html".to_string()],
                    ),
                    authorization::Outcome::UnexpectedlyDenied => (
                        "low",
                        "Authorization expectation violation: declared allowed role observed denial (access not verified)",
                        format!(
                            "{}{}{} [role: {}]: a declared allowed role received a denial (401/403 or login form); this is an expectation violation for the declared role/object and does not prove a security vulnerability",
                            report.origin, row.path, object, row.role
                        ),
                        "Review the object's access-control policy for the declared role and re-test with an authorized reviewer. An expectation violation does not establish a security vulnerability.".to_string(),
                        vec!["https://cwe.mitre.org/data/definitions/862.html".to_string()],
                    ),
                    _ => continue,
                };
                findings.push(crate::model::Finding {
                    id: format!("{host}:{}:web-authz-{digest}", service.port),
                    host: host.into(),
                    port: service.port,
                    title: title.into(),
                    severity: severity.into(),
                    evidence,
                    recommendation,
                    rule_id: format!("web-authorization-expectation-{}", &digest[..16]),
                    status: "open".into(),
                    history: vec![],
                    finding_type: "web_authorization_expectation".into(),
                    confidence: "verified_authorization_expectation".into(),
                    vulnerability_id: None,
                    cvss_score: None,
                    known_exploited: false,
                    epss_score: None,
                    epss_percentile: None,
                    description: None,
                    http_exchange: row.http_exchange.clone(),
                    references,
                });
            }
        }
        if let Some(bfla) = &report.bfla {
            for row in &bfla.rows {
                if row.confidence != authorization_depth::Confidence::Confirmed
                    || row.outcome != authorization_depth::Outcome::UnexpectedlyAllowed
                {
                    continue;
                }
                let key = format!("{}|{}|{}", report.origin, row.path, row.role);
                let digest = crate::operations::hash(key.as_bytes());
                findings.push(crate::model::Finding {
                    id: format!("{host}:{}:web-bfla-{digest}", service.port),
                    host: host.into(),
                    port: service.port,
                    title: "BFLA expectation violation: declared denied role reached the endpoint with its own marker (access not verified)".into(),
                    severity: web_finding_severity("web_bfla_expectation").into(),
                    evidence: format!(
                        "{}{} [role: {}]: a declared denied role received a complete 200 carrying its own declared endpoint marker with a body different from the anonymous and any observed login/error baseline, while an allowed role proved the endpoint. This is an expectation violation for the declared role/method and does not prove data access, privilege escalation or BOLA/BFLA. No marker, body or secret is retained",
                        report.origin, row.path, row.role
                    ),
                    recommendation: "Review the endpoint's role and method access-control policy, then re-test with an authorized reviewer. An expectation violation does not establish unauthorized access.".into(),
                    rule_id: format!("web-bfla-expectation-{}", &digest[..16]),
                    status: "open".into(),
                    history: vec![],
                    finding_type: "web_bfla_expectation".into(),
                    confidence: "verified_bfla_expectation".into(),
                    vulnerability_id: None,
                    cvss_score: None,
                    known_exploited: false,
                    epss_score: None,
                    epss_percentile: None,
                    description: None,
                    http_exchange: row.http_exchange.clone(),
                    references: vec![
                        "https://cwe.mitre.org/data/definitions/285.html".into(),
                        "https://cwe.mitre.org/data/definitions/639.html".into(),
                    ],
                });
            }
        }
        // Candidate assessments remain in the scan report. Only publish an
        // actionable finding when the detector retained its own valid exchange.
        findings.retain(|finding| {
            finding.http_exchange.as_ref().is_some_and(|exchange| {
                !exchange.request_headers.is_empty() && !exchange.response_headers.is_empty()
            }) && !finding.evidence.trim().is_empty()
                && finding.validate().is_ok()
        });
        published.extend(deduplicate_findings(findings));
    }
    published
}

/// Rule identity without the trailing per-location digest.
///
/// `findings` builds `rule_id` as `<base>-<16 hex>` where the digest folds in
/// the page location. Collapsing repeats of one rule must ignore that digest.
fn finding_rule_base(rule_id: &str) -> &str {
    rule_id
        .rsplit_once('-')
        .filter(|(_, suffix)| {
            suffix.len() == 16 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
        .map_or(rule_id, |(base, _)| base)
}

/// Severity of a verified active-detector finding, keyed by `finding_type`.
///
/// Stored XSS must never rank below reflected XSS, and SQL differential
/// behavior must never rank below an SQL error signature.
fn web_finding_severity(finding_type: &str) -> &'static str {
    match finding_type {
        "web_command_signature" => "critical",
        "web_sql_error_signature"
        | "web_sql_differential"
        | "web_template_evaluated"
        | "web_ssrf_fingerprint"
        | "web_xxe_expansion"
        | "web_stored_xss" => "high",
        "web_xss_execution" | "web_bfla_expectation" => "medium",
        _ => "low",
    }
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        "info" => 1,
        _ => 0,
    }
}

fn confidence_rank(confidence: &str) -> u8 {
    if confidence.starts_with("verified") {
        4
    } else if matches!(
        confidence,
        "confirmed" | "observed_sensitive_artifact" | "observed_response_markers"
    ) {
        3
    } else if confidence.starts_with("observed") {
        2
    } else if confidence == "low" {
        1
    } else {
        0
    }
}

/// Rule families whose finding identity is host-wide rather than per-location.
///
/// CORS policy is advertised by the origin and repeated verbatim on every
/// scanned page. Other passive observations stay per-location because their
/// evidence and rule identity describe a specific response.
const HOST_WIDE_POLICY_RULES: [&str; 3] = [
    "web-native-web-cors-wildcard",
    "web-native-web-cors-null-credentials",
    "web-native-web-cors-cache-missing-vary-origin",
];

/// Collapse repeated findings for the same host-wide policy rule, host, port and title.
///
/// A policy rule such as wildcard CORS is reported once per scanned page even
/// though the policy is identical; the old rows differed only by the internal
/// location digest appended to `rule_id`. The strongest row wins with its own
/// exchange. Distinct rules, hosts and
/// location-specific observations stay separate.
fn deduplicate_findings(findings: Vec<crate::model::Finding>) -> Vec<crate::model::Finding> {
    let mut deduplicated: Vec<crate::model::Finding> = Vec::new();
    let mut index_by_key: BTreeMap<String, usize> = BTreeMap::new();
    for finding in findings {
        let rule = finding_rule_base(&finding.rule_id);
        if !HOST_WIDE_POLICY_RULES.contains(&rule) {
            deduplicated.push(finding);
            continue;
        }
        let key = format!("{rule}|{}|{}|{}", finding.host, finding.port, finding.title);
        let Some(&index) = index_by_key.get(&key) else {
            index_by_key.insert(key, deduplicated.len());
            deduplicated.push(finding);
            continue;
        };
        let existing = &mut deduplicated[index];
        let replacement_rank = (
            severity_rank(&finding.severity),
            confidence_rank(&finding.confidence),
        );
        let existing_rank = (
            severity_rank(&existing.severity),
            confidence_rank(&existing.confidence),
        );
        if replacement_rank > existing_rank {
            *existing = finding;
        }
    }
    deduplicated
}
#[cfg(test)]
use std::time::{Duration, Instant};
#[cfg(test)]
mod tests;

#[cfg(test)]
mod m2_tests;

#[cfg(test)]
mod m3_tests;

#[cfg(test)]
mod authentication_browser_tests;
#[cfg(test)]
mod authentication_tests;
#[cfg(test)]
mod authorization_tests;
#[cfg(test)]
mod m4_tests;
#[cfg(test)]
mod markup_tests;
#[cfg(test)]
mod sql_tests;

#[cfg(test)]
mod sql_diff_tests;

#[cfg(test)]
mod traversal_tests;

#[cfg(test)]
mod template_tests;

#[cfg(test)]
mod nosql_tests;

#[cfg(test)]
mod command_tests;
#[cfg(test)]
mod crlf_tests;
#[cfg(test)]
mod juice_shop_live_tests;
#[cfg(test)]
mod ldap_tests;
#[cfg(test)]
mod passive_tests;
#[cfg(test)]
mod redirect_tests;
#[cfg(test)]
mod sensitive_live_tests;
#[cfg(test)]
mod ssrf_tests;
#[cfg(test)]
mod stored_xss_tests;
#[cfg(test)]
mod verification_tests;
#[cfg(test)]
mod xpath_tests;
#[cfg(test)]
mod xss_tests;
#[cfg(test)]
mod xxe_tests;

#[cfg(test)]
mod local_target_tests;
#[cfg(test)]
mod oob_live_tests;

#[cfg(test)]
mod test_support;

#[cfg(test)]
mod input_live_tests;

#[cfg(test)]
mod mongo_live_tests;

#[cfg(test)]
mod union_live_tests;

#[cfg(test)]
mod dom_hint_report_tests {
    use super::*;

    fn minimal_report() -> serde_json::Value {
        serde_json::json!({
            "version": 3,
            "assessed_at": 1,
            "origin": "http://localhost:8080",
            "root": "",
            "status": "complete",
            "requests": 0,
            "bytes": 0,
            "blocked": 0,
            "pages": [],
            "surfaces": [],
            "limitations": [],
            "coverage": {}
        })
    }

    fn hint(source: &str, sink: &str, block_index: usize) -> serde_json::Value {
        serde_json::json!({
            "source": source,
            "sink": sink,
            "block_index": block_index,
            "confidence": dom_analysis::HINT_CONFIDENCE
        })
    }

    #[test]
    fn report_with_hints_round_trips_and_validates() {
        let mut value = minimal_report();
        value["dom_hints"] = serde_json::json!([
            hint("location.hash", "innerHTML", 0),
            hint("window.name", "eval", 1)
        ]);
        value["dom_analysis_truncated"] = serde_json::json!(true);
        let report: Report = serde_json::from_value(value).expect("report with hints");
        report.validate().expect("bounded hints are valid");
        assert_eq!(report.dom_hints.len(), 2);
        assert!(report.dom_analysis_truncated);

        let encoded = serde_json::to_value(&report).expect("serialize report");
        assert_eq!(encoded["dom_hints"][0]["source"], "location.hash");
        assert_eq!(
            encoded["dom_hints"][0]["confidence"],
            dom_analysis::HINT_CONFIDENCE
        );
        assert_eq!(encoded["dom_analysis_truncated"], true);
        let restored: Report = serde_json::from_value(encoded).expect("restore report");
        assert_eq!(restored.dom_hints, report.dom_hints);
        assert!(restored.dom_analysis_truncated);
    }

    #[test]
    fn over_bound_and_malformed_hints_are_rejected() {
        let mut report: Report = serde_json::from_value(minimal_report()).expect("base report");
        report.dom_hints = (0..=dom_analysis::MAX_HINTS)
            .map(|index| dom_analysis::DomHint {
                source: "location.hash".into(),
                sink: "innerHTML".into(),
                block_index: index,
                confidence: dom_analysis::HINT_CONFIDENCE.into(),
            })
            .collect();
        assert!(report.validate().is_err(), "over-bound hints must fail");

        report.dom_hints = vec![dom_analysis::DomHint {
            source: "location.hash".into(),
            sink: "innerHTML".into(),
            block_index: 0,
            confidence: "confirmed".into(),
        }];
        assert!(report.validate().is_err(), "wrong confidence must fail");

        report.dom_hints = vec![dom_analysis::DomHint {
            source: "location.hash".into(),
            sink: "innerHTML".into(),
            block_index: dom_analysis::MAX_SCRIPTS,
            confidence: dom_analysis::HINT_CONFIDENCE.into(),
        }];
        assert!(report.validate().is_err(), "out-of-range block must fail");

        report.dom_hints = vec![dom_analysis::DomHint {
            source: "l".repeat(65),
            sink: "innerHTML".into(),
            block_index: 0,
            confidence: dom_analysis::HINT_CONFIDENCE.into(),
        }];
        assert!(report.validate().is_err(), "oversized label must fail");
    }

    #[test]
    fn retention_preserves_bounded_hints() {
        let mut previous: Report = serde_json::from_value(minimal_report()).expect("base report");
        previous.origin = "http://localhost:8080".into();
        previous.dom_hints = vec![dom_analysis::DomHint {
            source: "location.hash".into(),
            sink: "innerHTML".into(),
            block_index: 0,
            confidence: dom_analysis::HINT_CONFIDENCE.into(),
        }];
        previous.dom_analysis_truncated = true;

        let mut current = vec![];
        retain_previous(&mut current, &[previous]);
        assert_eq!(current.len(), 1);
        assert_eq!(current[0].dom_hints.len(), 1);
        assert!(current[0].dom_analysis_truncated);
        current[0]
            .validate()
            .expect("retained report remains valid");
    }

    #[test]
    fn report_without_hint_fields_remains_deserializable() {
        let report: Report = serde_json::from_value(minimal_report()).expect("legacy report");
        assert!(report.dom_hints.is_empty());
        assert!(!report.dom_analysis_truncated);
        let encoded = serde_json::to_value(&report).expect("serialize legacy report");
        assert!(encoded.get("dom_hints").is_none());
        assert!(encoded.get("dom_analysis_truncated").is_none());
    }
}
