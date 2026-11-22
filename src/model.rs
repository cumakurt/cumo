// SPDX-License-Identifier: AGPL-3.0-only
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Service {
    pub port: u16,
    pub protocol: String,
    pub name: String,
    pub evidence: String,
    pub basis: String,
    #[serde(default)]
    pub web_pages: Vec<WebPage>,
    #[serde(default)]
    pub desktop_captures: Vec<DesktopCapture>,
    #[serde(default)]
    pub web_probe_error: Option<String>,
    #[serde(default)]
    pub fingerprint: crate::fingerprint::Fingerprint,
    #[serde(default)]
    pub audit: crate::auth::AuditReport,
    /// Positive exposure-probe hits. Response bodies are not retained.
    #[serde(default)]
    pub exposure_observations: Vec<ExposureObservation>,
}

#[derive(Clone, Serialize, Deserialize, Debug, Default)]
#[serde(default)]
pub struct DesktopCapture {
    pub kind: String,
    pub screenshot: Option<String>,
    pub screenshot_error: Option<String>,
    pub captured_at: u64,
    pub width: Option<u32>,
    pub height: Option<u32>,
}

impl DesktopCapture {
    pub fn valid(&self) -> bool {
        matches!(self.kind.as_str(), "rdp" | "vnc")
            && self
                .screenshot
                .as_deref()
                .is_none_or(crate::web::safe_filename)
            && self
                .screenshot_error
                .as_ref()
                .is_none_or(|message| message.len() <= 1000)
            && match (self.width, self.height) {
                (None, None) => self.screenshot.is_none(),
                (Some(width), Some(height)) => {
                    width > 0
                        && height > 0
                        && width <= 8192
                        && height <= 8192
                        && u64::from(width) * u64::from(height) <= 8_388_608
                }
                _ => false,
            }
    }
}

impl Service {
    pub fn is_endpoint(&self) -> bool {
        self.port > 0 && ["tcp", "udp"].contains(&self.protocol.to_ascii_lowercase().as_str())
    }

    pub fn screenshot_names(&self) -> impl Iterator<Item = &str> {
        self.web_pages
            .iter()
            .filter_map(|page| page.screenshot.as_deref())
            .chain(
                self.desktop_captures
                    .iter()
                    .filter_map(|capture| capture.screenshot.as_deref()),
            )
    }
    pub fn valid_desktop_captures(&self) -> bool {
        let mut kinds = BTreeSet::new();
        self.desktop_captures.len() <= 2
            && self
                .desktop_captures
                .iter()
                .all(|capture| capture.valid() && kinds.insert(&capture.kind))
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ExposureObservation {
    pub kind: String,
    pub scheme: String,
    pub path: String,
    pub status_code: u16,
    pub markers: Vec<String>,
    pub hex_prefix: String,
    pub probe: String,
    /// Bounded request/response evidence for a live HTTP exposure probe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_exchange: Option<HttpExchange>,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct WebPage {
    pub url: String,
    pub scheme: String,
    pub status_code: u16,
    pub content_type: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub screenshot: Option<String>,
    #[serde(default)]
    pub screenshot_error: Option<String>,
    /// True when captured after an accepted HTTP(S) Basic/form credential audit.
    #[serde(default)]
    pub authenticated: bool,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Asset {
    pub host: String,
    pub services: Vec<Service>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub tags: String,
    #[serde(default)]
    pub discovery: crate::advanced::Report,
}

/// Bounded, redacted request/response evidence attached to one finding.
///
/// Full bodies are never stored. Query values and sensitive header values are
/// redacted before an exchange is constructed; prefixes are escaped and capped.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HttpExchange {
    pub method: String,
    pub path: String,
    pub request_headers: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_body_prefix: Option<String>,
    pub status: u16,
    pub response_headers: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_body_prefix: Option<String>,
    pub response_sha256: String,
    pub response_length: usize,
    pub truncated: bool,
}

pub const MAX_EXCHANGE_HEADERS: usize = 24;
pub const MAX_EXCHANGE_HEADER_NAME: usize = 64;
pub const MAX_EXCHANGE_HEADER_VALUE: usize = 512;
pub const MAX_EXCHANGE_PREFIX: usize = 256;
pub const MAX_EXCHANGE_PATH: usize = 1024;
pub const MAX_FINDING_DESCRIPTION: usize = 2000;

const ALLOWED_EXCHANGE_METHODS: [&str; 7] =
    ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
const FORBIDDEN_HEADER_NAMES: [&str; 5] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "host",
];
/// Key fragments whose assigned value is treated as a credential.
const SECRET_KEY_FRAGMENTS: [&str; 9] = [
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "private key",
    "authorization",
    "cookie",
];

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_EXCHANGE_HEADER_NAME
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'!'))
        && !FORBIDDEN_HEADER_NAMES.contains(&name.to_ascii_lowercase().as_str())
}

fn valid_header_value(value: &str) -> bool {
    value.len() <= MAX_EXCHANGE_HEADER_VALUE
        && !value.chars().any(char::is_control)
        && !contains_unredacted_secret(value)
}

fn valid_prefix(prefix: &str) -> bool {
    prefix.len() <= MAX_EXCHANGE_PREFIX
        && !prefix.chars().any(char::is_control)
        && !contains_unredacted_secret(prefix)
}

/// Detect an unredacted `key=value` / `key: value` credential assignment.
///
/// Bare words such as "authorization bypass" are prose, not an assignment, and
/// are not rejected. A value that is already `<redacted>` is accepted.
pub(crate) fn contains_unredacted_secret(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    for key in SECRET_KEY_FRAGMENTS {
        let mut from = 0;
        while let Some(offset) = lower[from..].find(key) {
            let after = from + offset + key.len();
            let rest = lower[after..].trim_start_matches([' ', '\t', '"', '\'']);
            let value = rest
                .strip_prefix("=>")
                .or_else(|| rest.strip_prefix('='))
                .or_else(|| rest.strip_prefix(':'))
                .map(|value| value.trim_start_matches([' ', '\t', '"', '\'']));
            if let Some(value) = value
                && !value.starts_with("<redacted>")
            {
                return true;
            }
            from = after;
        }
    }
    false
}

/// Bounded, printable catalogue summary used for `Finding.description`.
pub fn normalize_description(value: &str) -> Option<String> {
    let cleaned = value
        .chars()
        .filter(|character| !character.is_control() || matches!(character, '\n' | '\t'))
        .collect::<String>();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut end = trimmed.len().min(MAX_FINDING_DESCRIPTION);
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    Some(trimmed[..end].to_string())
}

impl HttpExchange {
    /// Validate bounds and redaction before serialization or report rendering.
    pub fn validate(&self) -> Result<(), String> {
        if !ALLOWED_EXCHANGE_METHODS.contains(&self.method.as_str()) {
            return Err("Invalid HTTP exchange method".into());
        }
        if self.path.is_empty()
            || self.path.len() > MAX_EXCHANGE_PATH
            || !self.path.starts_with('/')
            || self.path.chars().any(|character| {
                character.is_control() || character.is_whitespace() || character == '\\'
            })
            || self.path.contains('@')
        {
            return Err("Invalid HTTP exchange path".into());
        }
        if !(100..=599).contains(&self.status) {
            return Err("Invalid HTTP exchange status".into());
        }
        for headers in [&self.request_headers, &self.response_headers] {
            if headers.len() > MAX_EXCHANGE_HEADERS
                || headers
                    .iter()
                    .any(|(name, value)| !valid_header_name(name) || !valid_header_value(value))
            {
                return Err("Invalid HTTP exchange header".into());
            }
        }
        if self
            .request_body_prefix
            .as_deref()
            .is_some_and(|prefix| !valid_prefix(prefix))
            || self
                .response_body_prefix
                .as_deref()
                .is_some_and(|prefix| !valid_prefix(prefix))
        {
            return Err("HTTP exchange body prefix is not bounded or redacted".into());
        }
        if !is_sha256_hex(&self.response_sha256) {
            return Err("Invalid HTTP exchange response digest".into());
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Finding {
    pub id: String,
    pub host: String,
    pub port: u16,
    pub title: String,
    pub severity: String,
    pub evidence: String,
    pub recommendation: String,
    pub rule_id: String,
    pub status: String,
    #[serde(default)]
    pub history: Vec<FindingEvent>,
    /// exposure observations, version matched CVE candidates, or independently verified issue.
    #[serde(default = "default_finding_type")]
    pub finding_type: String,
    /// Describes evidence strength; a version match alone is never a confirmed CVE.
    #[serde(default = "default_finding_confidence")]
    pub confidence: String,
    #[serde(default)]
    pub vulnerability_id: Option<String>,
    #[serde(default)]
    pub cvss_score: Option<f32>,
    #[serde(default)]
    pub known_exploited: bool,
    /// FIRST EPSS exploit-prediction score in \[0, 1\], when a local EPSS catalog entry exists.
    #[serde(default)]
    pub epss_score: Option<f32>,
    /// FIRST EPSS percentile in \[0, 1\].
    #[serde(default)]
    pub epss_percentile: Option<f32>,
    #[serde(default)]
    pub references: Vec<String>,
    /// Bounded, printable vulnerability summary for readable CVE reporting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Bounded, redacted request/response evidence for web findings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_exchange: Option<HttpExchange>,
}

fn default_finding_type() -> String {
    "exposure_observation".into()
}
fn default_finding_confidence() -> String {
    "observed".into()
}

#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(default)]
pub struct FindingEvent {
    pub timestamp: u64,
    pub action: String,
    pub status: String,
    pub evidence: String,
}

impl Default for FindingEvent {
    fn default() -> Self {
        Self {
            timestamp: 0,
            action: String::new(),
            status: "open".into(),
            evidence: String::new(),
        }
    }
}

/// Append-only finding-history action recorded by the finding recheck endpoint.
pub const FINDING_RECHECK_ACTION: &str = "recheck";

impl Finding {
    /// Append one bounded recheck outcome to the immutable history.
    ///
    /// Triage is monotonic: `status` and `evidence` are never rewritten here, so
    /// a passing recheck cannot silently erase prior proof. The event carries the
    /// finding's status after the call. `summary` must already be bounded
    /// (hashes/counters only; no bodies or secrets).
    pub fn record_recheck(&mut self, timestamp: u64, summary: impl Into<String>) {
        self.history.push(FindingEvent {
            timestamp,
            action: FINDING_RECHECK_ACTION.into(),
            status: self.status.clone(),
            evidence: summary.into(),
        });
        if self.history.len() > 64 {
            self.history.drain(..self.history.len() - 64);
        }
    }

    /// Latest recheck summary from history, if any.
    pub fn latest_recheck_summary(&self) -> Option<&str> {
        self.history
            .iter()
            .rev()
            .find(|event| event.action == FINDING_RECHECK_ACTION)
            .map(|event| event.evidence.as_str())
    }

    /// Validate optional structured evidence on this finding.
    ///
    /// Legacy findings carry neither field and remain valid. Descriptions are
    /// bounded and printable; exchanges are bounded and must already be redacted.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(description) = &self.description
            && (description.is_empty()
                || description.len() > MAX_FINDING_DESCRIPTION
                || description
                    .chars()
                    .any(|character| character.is_control() && !matches!(character, '\n' | '\t'))
                || contains_unredacted_secret(description))
        {
            return Err("Invalid finding description".into());
        }
        if let Some(exchange) = &self.http_exchange {
            exchange.validate()?;
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Task {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_tuning: Option<crate::scan_runtime::live::Tuning>,
    /// Durable launcher identity, independent of task names and browser storage.
    #[serde(default)]
    pub web_scan: bool,
    #[serde(default)]
    pub safe_discovery: Option<crate::safe_scan::Config>,
    /// Local configuration snapshot; absent on historical/imported tasks.
    #[serde(default)]
    pub nuclei: Option<crate::nuclei::Config>,
    #[serde(default)]
    pub nuclei_report: crate::nuclei::Report,
    pub id: String,
    pub name: String,
    pub targets: String,
    pub exclusions: String,
    pub ports: String,
    pub status: String,
    pub created_at: u64,
    pub scheduled_at: u64,
    pub finished_at: Option<u64>,
    pub checked: usize,
    pub total: usize,
    pub assets: Vec<Asset>,
    pub findings: Vec<Finding>,
    pub error: Option<String>,
    #[serde(default = "enabled")]
    pub assessments: bool,
    #[serde(default)]
    pub advanced: crate::advanced::Options,
    #[serde(default)]
    pub rule_ids: Option<Vec<String>>,
    /// Immutable custom definitions used by this task, including future reruns.
    #[serde(default)]
    pub custom_rule_snapshot: Vec<crate::vulnerability::ExposureRule>,
    #[serde(default)]
    pub phase: String,
    /// `pcap` or `socket` once discovery starts. Empty while the task is queued.
    #[serde(default)]
    pub discovery_mode: String,
    /// Copied from settings when the task is created. Historical tasks scanned in sorted order.
    #[serde(default)]
    pub random_scan_ip: bool,
    /// Copied from settings when the task is created. Historical tasks always identified services.
    #[serde(default = "default_true")]
    pub deep_analysis: bool,
    #[serde(default)]
    pub audit: crate::auth::AuditConfig,
    /// When true, discovery upserts services/findings instead of replacing the whole inventory.
    #[serde(default)]
    pub append_mode: bool,
    /// Snapshot of workspace interface selection when the task was created.
    #[serde(default)]
    pub network_interface: String,
    /// Snapshot of workspace HTTP(S) proxy when the task was created.
    #[serde(default)]
    pub http_proxy: String,
}

fn default_scan_mode() -> String {
    "pcap".into()
}
fn default_language() -> String {
    "en".into()
}
fn default_scan_rate() -> u32 {
    2000
}
fn default_scan_rate_preset() -> String {
    "normal".into()
}
fn default_socket_concurrency() -> usize {
    256
}
fn default_true() -> bool {
    true
}

/// Named pcap SYN rates. The numeric `scan_rate` is always derived from this preset.
pub fn scan_rate_for_preset(preset: &str) -> Option<u32> {
    Some(match preset {
        "low" => 500,
        "normal" => 2000,
        "high" => 5000,
        "very_high" => 10_000,
        _ => return None,
    })
}

pub fn nearest_scan_rate_preset(rate: u32) -> &'static str {
    let candidates = [
        ("low", 500u32),
        ("normal", 2000),
        ("high", 5000),
        ("very_high", 10_000),
    ];
    candidates
        .iter()
        .min_by_key(|(_, value)| rate.abs_diff(*value))
        .map(|(name, _)| *name)
        .unwrap_or("normal")
}

/// Align preset and rate when loading older workspaces that only stored `scan_rate`.
pub fn migrate_scan_rate_preset(settings: &mut Settings) {
    if scan_rate_for_preset(&settings.scan_rate_preset) != Some(settings.scan_rate) {
        settings.scan_rate_preset = nearest_scan_rate_preset(settings.scan_rate).into();
    }
    settings.scan_rate = scan_rate_for_preset(&settings.scan_rate_preset).unwrap_or(2000);
}

/// Force `scan_rate` from the selected preset before validation/save.
pub fn apply_scan_rate_preset(settings: &mut Settings) -> Result<(), String> {
    settings.scan_rate = scan_rate_for_preset(&settings.scan_rate_preset).ok_or_else(|| {
        "Pcap scan rate preset must be low, normal, high or very_high".to_string()
    })?;
    Ok(())
}

#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(default)]
pub struct Settings {
    pub nuclei: crate::nuclei::Config,
    pub timeout_ms: u64,
    pub workers: usize,
    pub theme: String,
    /// Interface language: English by default or Turkish.
    #[serde(default = "default_language")]
    pub language: String,
    /// `pcap` sends rate-limited SYN probes. `socket` uses concurrent TCP connections.
    #[serde(default = "default_scan_mode")]
    pub scan_mode: String,
    /// Named pcap rate: low, normal, high, or very_high.
    #[serde(default = "default_scan_rate_preset")]
    pub scan_rate_preset: String,
    /// Packets per second derived from `scan_rate_preset`. Used by pcap mode.
    #[serde(default = "default_scan_rate")]
    pub scan_rate: u32,
    /// In-flight TCP connections for socket mode and for the pcap fallback.
    #[serde(default = "default_socket_concurrency")]
    pub socket_concurrency: usize,
    /// Shuffle resolved targets before discovery. Off keeps sorted target order.
    #[serde(default = "default_true")]
    pub random_scan_ip: bool,
    /// Identify services, check exposures and capture web pages after a port is open.
    #[serde(default = "default_true")]
    pub deep_analysis: bool,
    /// Optional Linux network interface for outbound discovery probes (empty = default route).
    #[serde(default)]
    pub network_interface: String,
    /// Optional HTTP(S) proxy for curl web probes and Nuclei. Screenshots stay direct.
    #[serde(default)]
    pub http_proxy: String,
    /// Default for new scans: exclude common printer ports and printer-class deep assessment.
    #[serde(default)]
    pub exclude_printers: bool,
    /// Optional organization name shown on HTML/PDF report covers.
    #[serde(default)]
    pub report_org_name: String,
    /// Optional cover title override for HTML/PDF reports.
    #[serde(default)]
    pub report_cover_title: String,
    /// Optional cover blurb for HTML/PDF reports.
    #[serde(default)]
    pub report_cover_blurb: String,
    /// Optional base64 PNG logo for HTML/PDF report covers (max ~90 KiB decoded).
    #[serde(default)]
    pub report_logo_png_base64: String,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            nuclei: Default::default(),
            timeout_ms: 600,
            workers: 16,
            theme: "light".into(),
            language: default_language(),
            scan_mode: default_scan_mode(),
            scan_rate_preset: default_scan_rate_preset(),
            scan_rate: default_scan_rate(),
            socket_concurrency: default_socket_concurrency(),
            random_scan_ip: true,
            deep_analysis: true,
            network_interface: String::new(),
            http_proxy: String::new(),
            exclude_printers: false,
            report_org_name: String::new(),
            report_cover_title: String::new(),
            report_cover_blurb: String::new(),
            report_logo_png_base64: String::new(),
        }
    }
}

pub fn validate_settings(settings: &Settings) -> Result<(), String> {
    if !(100..=5000).contains(&settings.timeout_ms) || !(1..=32).contains(&settings.workers) {
        return Err("Use a 100–5000 ms timeout and 1–32 workers".into());
    }
    validate_presentation_settings(settings)?;
    validate_scan_settings(settings)
}

pub fn validate_persisted_settings(settings: &Settings) -> Result<(), String> {
    if !(100..=5000).contains(&settings.timeout_ms) || !(1..=32).contains(&settings.workers) {
        return Err("invalid timeout or workers".into());
    }
    validate_presentation_settings(settings)?;
    validate_scan_settings(settings)
}

fn validate_presentation_settings(settings: &Settings) -> Result<(), String> {
    if !["light", "dark", "system"].contains(&settings.theme.as_str()) {
        return Err("Theme must be light, dark or system".into());
    }
    if !["en", "tr"].contains(&settings.language.as_str()) {
        return Err("Language must be en or tr".into());
    }
    crate::net_policy::validate_report_branding(
        &settings.report_org_name,
        &settings.report_cover_title,
        &settings.report_cover_blurb,
        &settings.report_logo_png_base64,
    )?;
    Ok(())
}

fn validate_scan_settings(settings: &Settings) -> Result<(), String> {
    crate::nuclei::validate(&settings.nuclei)?;
    if settings.scan_mode != "pcap" && settings.scan_mode != "socket" {
        return Err("Scan mode must be pcap or socket".into());
    }
    let expected = scan_rate_for_preset(&settings.scan_rate_preset)
        .ok_or("Pcap scan rate preset must be low, normal, high or very_high")?;
    if settings.scan_rate != expected {
        return Err("Pcap scan rate must match the selected preset".into());
    }
    if !(16..=1024).contains(&settings.socket_concurrency) {
        return Err("Socket concurrency must be between 16 and 1024".into());
    }
    crate::net_policy::validate_interface_name(&settings.network_interface)?;
    crate::net_policy::validate_http_proxy(&settings.http_proxy)?;
    Ok(())
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Event {
    pub timestamp: u64,
    pub message: String,
}

#[derive(Clone, Default, Serialize, Deserialize, Debug)]
#[serde(default)]
pub struct Workspace {
    pub detection: crate::detection::Detection,
    pub ad_reports: Vec<crate::ad::Report>,
    pub ad_discoveries: BTreeMap<String, crate::ad_discovery::Job>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub ad_assessments: BTreeMap<String, crate::ad_api::SavedAssessment>,
    pub safe_scans: BTreeMap<String, crate::safe_scan::Config>,
    pub assurance: crate::assurance::Assurance,
    pub operations: crate::operations::Operations,
    pub version: u32,
    pub settings: Settings,
    pub tasks: Vec<Task>,
    pub events: Vec<Event>,
    pub task_logs: BTreeMap<String, crate::task_log::Log>,
    /// Workspace-local passive rules. Missing in older version-1 workspaces.
    #[serde(default)]
    pub custom_rules: Vec<crate::vulnerability::ExposureRule>,
    /// Profile id to canonical dictionary text. Absent profiles use the shipped file.
    #[serde(default)]
    pub dictionary_overrides: BTreeMap<String, String>,
    /// NVD version-range records imported by the operator.
    #[serde(default)]
    pub vulnerability_intel: Vec<crate::vuln_intel::VulnerabilityRecord>,
    #[serde(default)]
    pub nvd_imported_at: Option<u64>,
    /// CVE IDs from the CISA Known Exploited Vulnerabilities catalog.
    #[serde(default)]
    pub kev_ids: BTreeSet<String>,
    #[serde(default)]
    pub kev_imported_at: Option<u64>,
    /// FIRST EPSS scores keyed by CVE ID for triage priority (not exploit proof).
    #[serde(default)]
    pub epss_scores: BTreeMap<String, crate::epss::EpssEntry>,
    #[serde(default)]
    pub epss_imported_at: Option<u64>,
    /// Records that failed load-time validation and were set aside so the rest of
    /// the workspace can open. Nothing is silently deleted: each entry names what
    /// was dropped, why, and keeps a bounded copy of the rejected payload so it can
    /// be inspected or recovered by hand. See `AUD-0021`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quarantine: Vec<QuarantineEntry>,
}

/// One load-time rejection, kept visible instead of aborting startup.
#[derive(Clone, Default, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct QuarantineEntry {
    /// Unix seconds when the record was set aside.
    pub at: u64,
    /// Owning task id, when the record belonged to a task.
    pub task_id: String,
    /// Human-readable location: `host:port` for service-scoped records.
    pub location: String,
    /// What was rejected: `web_scan_report`, `desktop_capture`, `task`, ...
    pub kind: String,
    /// The validation error that caused the rejection.
    pub reason: String,
    /// Bounded JSON copy of the rejected value (max 64 KiB) for manual recovery.
    pub payload: String,
}

#[derive(Deserialize)]
pub struct NewTask {
    #[serde(default)]
    pub web_scan: bool,
    #[serde(default)]
    pub safe_discovery: Option<crate::safe_scan::Config>,
    #[serde(default)]
    pub ad_discovery: bool,
    #[serde(default)]
    pub nuclei: Option<bool>,
    pub name: String,
    pub targets: String,
    #[serde(default)]
    pub ports: String,
    #[serde(default)]
    pub exclusions: String,
    #[serde(default)]
    pub scheduled_at: u64,
    #[serde(default = "enabled")]
    pub assessments: bool,
    #[serde(default)]
    pub advanced: crate::advanced::Options,
    #[serde(default)]
    pub rule_ids: Option<Vec<String>>,
    #[serde(default)]
    pub audit: crate::auth::AuditConfig,
}
fn enabled() -> bool {
    true
}

pub fn parse_ports(input: &str) -> Result<Vec<u16>, String> {
    let mut ports = BTreeSet::new();
    for part in input.split([',', ' ', '\n']).filter(|s| !s.is_empty()) {
        let (start, end) = match part.split_once('-') {
            Some((a, b)) => (a.parse::<u16>(), b.parse::<u16>()),
            None => (part.parse::<u16>(), part.parse::<u16>()),
        };
        let (start, end) = (
            start.map_err(|_| "Invalid TCP port or range")?,
            end.map_err(|_| "Invalid TCP port or range")?,
        );
        if start == 0 || start > end {
            return Err("TCP ports must be between 1 and 65535, with ascending ranges".into());
        }
        ports.extend(start..=end);
    }
    if ports.is_empty() {
        return Err("Enter at least one TCP port".into());
    }
    Ok(ports.into_iter().collect())
}

pub fn parse_targets(input: &str) -> Result<Vec<String>, String> {
    crate::targets::expand(input)
}

pub fn total_endpoints(request: &NewTask, hosts: &[String], ports: &[u16]) -> usize {
    hosts
        .iter()
        .map(|host| {
            if request.advanced.tcp {
                crate::targets::port_count(host, ports)
            } else {
                0
            }
        })
        .sum::<usize>()
        + hosts.len() * crate::advanced::probe_count(&request.advanced)
        + hosts.len() * crate::advanced::liveness_probe_budget(&request.advanced, ports)
}

pub fn task_endpoints(request: &NewTask) -> Result<(Vec<String>, Vec<u16>), String> {
    validate_inventory_credentials(request)?;
    preview_task_endpoints(request)
}

fn validate_inventory_credentials(request: &NewTask) -> Result<(), String> {
    if (request.advanced.smb_inventory
        || request.advanced.smb_server_inventory
        || request.advanced.smb_account_inventory
        || request.advanced.smb_service_inventory
        || request.advanced.smb_registry_inventory)
        && (!request.audit.enabled
            || request.audit.usernames.len() != 1
            || request.audit.passwords.len() != 1)
    {
        return Err("SMB inventory requires credential auditing enabled and exactly one supplied username/password pair".into());
    }
    if (request.advanced.smb_service_inventory || request.advanced.smb_registry_inventory)
        && request.audit.factory_defaults
    {
        return Err(
            "SMB service and registry inventories use one supplied pair; disable factory defaults"
                .into(),
        );
    }
    if request.advanced.omp_target_inventory {
        crate::native_omp_targets::validate_audit(&request.audit)?;
    }
    if request.advanced.metasploit_info_inventory {
        crate::native_metasploit_info::validate_audit(&request.audit)?;
    }
    if request.advanced.netbus_inventory
        && (!request.audit.enabled || request.audit.passwords.len() != 1)
    {
        return Err("NetBus inventory requires credential auditing enabled and exactly one supplied password".into());
    }
    if request.advanced.cics_inventory
        && request.audit.enabled
        && (!request.audit.usernames.is_empty() || !request.audit.passwords.is_empty())
        && (request.audit.usernames.len() != 1 || request.audit.passwords.len() != 1)
    {
        return Err(
            "CICS sign-on accepts exactly one explicitly supplied username/password pair".into(),
        );
    }
    Ok(())
}

/// Scope/readiness previews never consume or validate supplied secret values.
/// Enqueue paths use task_endpoints and retain strict credential requirements.
pub fn preview_task_endpoints(request: &NewTask) -> Result<(Vec<String>, Vec<u16>), String> {
    crate::advanced::validate(&request.advanced)?;
    if request.advanced.web_scanner.enabled && !request.assessments {
        return Err("Native web scanning requires vulnerability assessment".into());
    }
    let hosts = crate::targets::expand_with_exclusions(&request.targets, &request.exclusions)?;
    if request.advanced.trace_route && hosts.len() > 256 {
        return Err("Path probing is limited to 256 explicit targets per task".into());
    }
    if (request.advanced.local_neighbor || request.advanced.arp_discovery) && hosts.len() > 4096 {
        return Err("Local neighbor discovery is limited to 4096 targets per task".into());
    }
    let ports = if request.advanced.tcp {
        crate::net_policy::filter_tcp_ports(
            parse_ports(&request.ports)?,
            request.advanced.exclude_printers,
        )
    } else {
        Vec::new()
    };
    if request.advanced.tcp && ports.is_empty() {
        return Err(
            "TCP discovery needs at least one non-printer port when printer exclusion is enabled"
                .into(),
        );
    }
    if hosts.is_empty() {
        return Err("Exclusions remove every target".into());
    }
    crate::web_scanner::validate_resume_targets(&request.advanced.web_scanner, &hosts, &ports)?;
    let tcp_count = hosts
        .iter()
        .map(|host| crate::targets::port_count(host, &ports))
        .sum::<usize>();
    tcp_count
        .checked_add(hosts.len() * crate::advanced::probe_count(&request.advanced))
        .and_then(|n| {
            n.checked_add(
                hosts.len() * crate::advanced::liveness_probe_budget(&request.advanced, &ports),
            )
        })
        .ok_or("Task endpoint count exceeds platform capacity")?;
    Ok((hosts, ports))
}

pub fn service_name(port: u16) -> &'static str {
    match port {
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 | 465 | 587 => "SMTP",
        53 => "DNS",
        80 | 8000 | 8080 | 8081 | 8888 => "HTTP",
        110 => "POP3",
        135 => "RPC",
        139 | 445 => "SMB",
        143 => "IMAP",
        161 => "SNMP",
        389 | 636 => "LDAP",
        443 | 8443 => "HTTPS",
        1433 => "MSSQL",
        1521 => "Oracle",
        1883 | 8883 => "MQTT",
        2375 => "Docker",
        3306 => "MySQL",
        3389 => "RDP",
        5432 => "PostgreSQL",
        5900 => "VNC",
        6379 => "Redis",
        9200 => "Elasticsearch",
        27017 => "MongoDB",
        _ => "Unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn legacy_findings_without_timeline_deserialize_cleanly() {
        let finding: Finding = serde_json::from_str(
            r#"{"id":"f","host":"192.0.2.1","port":80,"title":"Old","severity":"low","evidence":"fixture","recommendation":"review","rule_id":"old-rule","status":"open"}"#,
        )
        .unwrap();
        assert!(finding.history.is_empty());
        assert!(finding.description.is_none());
        assert!(finding.http_exchange.is_none());
        finding.validate().unwrap();
    }

    fn exchange_fixture() -> HttpExchange {
        HttpExchange {
            method: "GET".into(),
            path: "/search?q=<redacted>".into(),
            request_headers: vec![
                ("User-Agent".into(), "Cumo/0.1".into()),
                ("Accept".into(), "*/*".into()),
            ],
            request_body_prefix: None,
            status: 500,
            response_headers: vec![
                ("content-type".into(), "text/html".into()),
                ("server".into(), "fixture".into()),
            ],
            response_body_prefix: Some("Error: SQLITE_ERROR near <redacted>".into()),
            response_sha256: "a".repeat(64),
            response_length: 1234,
            truncated: false,
        }
    }

    #[test]
    fn http_exchange_round_trips_and_rejects_unknown_fields() {
        let exchange = exchange_fixture();
        exchange.validate().unwrap();
        let encoded = serde_json::to_string(&exchange).unwrap();
        let restored: HttpExchange = serde_json::from_str(&encoded).unwrap();
        assert_eq!(restored, exchange);
        let mut value = serde_json::to_value(&exchange).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("unexpected".into(), serde_json::Value::Bool(true));
        assert!(serde_json::from_value::<HttpExchange>(value).is_err());
    }

    #[test]
    fn http_exchange_validation_bounds_and_secrets() {
        let mut exchange = exchange_fixture();
        exchange.method = "TRACE".into();
        assert!(exchange.validate().is_err(), "unsupported method");
        exchange.method = "GET".into();
        exchange.path = "/search\r\nX-Injected: 1".into();
        assert!(exchange.validate().is_err(), "control characters");
        exchange.path = "/search?q=<redacted>".into();
        exchange.response_sha256 = "not-a-digest".into();
        assert!(exchange.validate().is_err(), "digest");
        exchange.response_sha256 = "a".repeat(64);
        exchange
            .response_headers
            .push(("set-cookie".into(), "session=private-sentinel".into()));
        assert!(exchange.validate().is_err(), "credential header");
        exchange.response_headers.pop();
        exchange.response_body_prefix = Some("password=sentinel-secret".into());
        assert!(exchange.validate().is_err(), "unredacted secret");
        exchange.response_body_prefix = Some("password=<redacted>".into());
        exchange.validate().unwrap();
        exchange.request_headers = vec![("X-Long".into(), "v".repeat(513))];
        assert!(exchange.validate().is_err(), "header value cap");
        exchange.request_headers = (0..25)
            .map(|index| (format!("X-{index}"), "value".into()))
            .collect();
        assert!(exchange.validate().is_err(), "header count cap");
        exchange.request_headers.clear();
        exchange.response_body_prefix = Some("a".repeat(257));
        assert!(exchange.validate().is_err(), "prefix cap");
    }

    #[test]
    fn finding_description_and_exchange_validate() {
        let mut finding = recheck_fixture("open");
        finding.validate().unwrap();
        finding.description = Some("A vendor advisory summary with no credential.".into());
        finding.http_exchange = Some(exchange_fixture());
        finding.validate().unwrap();
        let encoded = serde_json::to_string(&finding).unwrap();
        let restored: Finding = serde_json::from_str(&encoded).unwrap();
        assert_eq!(restored.description, finding.description);
        assert_eq!(restored.http_exchange, finding.http_exchange);
        finding.description = Some("password=sentinel-secret".into());
        assert!(finding.validate().is_err());
        finding.description = Some("x".repeat(MAX_FINDING_DESCRIPTION + 1));
        assert!(finding.validate().is_err());
        finding.description = Some("bell\u{7}".into());
        assert!(finding.validate().is_err());
        finding.description = None;
        finding.http_exchange.as_mut().unwrap().method = "TRACE".into();
        assert!(finding.validate().is_err());
    }

    #[test]
    fn normalize_description_is_bounded_and_printable() {
        assert_eq!(
            normalize_description("  summary \n"),
            Some("summary".into())
        );
        assert_eq!(normalize_description("   "), None);
        assert_eq!(normalize_description("a\u{0}b"), Some("ab".into()));
        assert_eq!(
            normalize_description(&"x".repeat(MAX_FINDING_DESCRIPTION + 10))
                .unwrap()
                .len(),
            MAX_FINDING_DESCRIPTION
        );
    }

    fn recheck_fixture(status: &str) -> Finding {
        Finding {
            id: "f".into(),
            host: "192.0.2.1".into(),
            port: 80,
            title: "Fixture".into(),
            severity: "low".into(),
            evidence: "original evidence body".into(),
            recommendation: "Review".into(),
            rule_id: "rule".into(),
            status: status.into(),
            history: Vec::new(),
            finding_type: "exposure_observation".into(),
            confidence: "observed".into(),
            vulnerability_id: None,
            cvss_score: None,
            known_exploited: false,
            epss_score: None,
            epss_percentile: None,
            references: Vec::new(),
            description: None,
            http_exchange: None,
        }
    }

    #[test]
    fn record_recheck_is_append_only_and_preserves_triage() {
        let mut finding = recheck_fixture("reviewed");
        finding.record_recheck(10, "recheck=confirmed rule_matches=1");
        finding.record_recheck(20, "recheck=not_reproduced rule_matches=0");
        assert_eq!(finding.history.len(), 2);
        assert_eq!(finding.history[0].action, FINDING_RECHECK_ACTION);
        assert_eq!(finding.history[0].status, "reviewed");
        assert_eq!(finding.history[1].action, FINDING_RECHECK_ACTION);
        assert_eq!(finding.history[1].status, "reviewed");
        assert_eq!(finding.status, "reviewed");
        assert_eq!(finding.evidence, "original evidence body");
        assert_eq!(
            finding.latest_recheck_summary(),
            Some("recheck=not_reproduced rule_matches=0")
        );
    }

    #[test]
    fn record_recheck_keeps_monotonic_status_for_every_lifecycle_state() {
        for status in ["open", "reviewed", "accepted", "resolved", "not_applicable"] {
            let mut finding = recheck_fixture(status);
            finding.record_recheck(1, "recheck=confirmed rule_matches=1");
            assert_eq!(finding.status, status);
            assert_eq!(finding.history[0].status, status);
            assert_eq!(finding.evidence, "original evidence body");
        }
    }

    #[test]
    fn record_recheck_history_is_bounded_to_sixty_four_events() {
        let mut finding = recheck_fixture("open");
        for stamp in 0..70 {
            finding.record_recheck(stamp, format!("recheck=confirmed n={stamp}"));
        }
        assert_eq!(finding.history.len(), 64);
        assert!(finding.history[0].evidence.ends_with("n=6"));
        assert!(finding.history[63].evidence.ends_with("n=69"));
    }

    #[test]
    fn ports_are_validated_and_deduplicated() {
        let all = parse_ports("1-65535").unwrap();
        assert_eq!(all.len(), 65535);
        assert_eq!((all[0], all[65534]), (1, 65535));
        assert_eq!(
            parse_ports("80,22,80,8000-8002").unwrap(),
            vec![22, 80, 8000, 8001, 8002]
        );
        for invalid in ["", "0", "65536", "90-80", "U:53"] {
            assert!(parse_ports(invalid).is_err(), "{invalid}");
        }
    }
    #[test]
    fn networks_ranges_and_domains() {
        assert_eq!(
            parse_targets("192.0.2.0/30").unwrap(),
            vec!["192.0.2.1", "192.0.2.2"]
        );
        assert_eq!(parse_targets("192.0.2.1-3").unwrap().len(), 3);
        assert_eq!(parse_targets("192.0.2.0/31").unwrap().len(), 2);
        assert_eq!(
            parse_targets("EXAMPLE.COM example.com").unwrap(),
            vec!["example.com"]
        );
        for invalid in [
            "",
            "999.1.1.1",
            "192.0.0.0/8",
            "a;id",
            "-flag",
            "example..com",
        ] {
            assert!(parse_targets(invalid).is_err(), "{invalid}");
        }
    }
    #[test]
    fn exclusions_and_attempt_limits() {
        let request = NewTask {
            web_scan: false,
            ad_discovery: false,
            safe_discovery: None,
            nuclei: Some(false),
            name: "Test".into(),
            targets: "192.0.2.1-3".into(),
            exclusions: "192.0.2.2".into(),
            ports: "80".into(),
            scheduled_at: 0,
            assessments: true,
            rule_ids: None,
            advanced: Default::default(),
            audit: Default::default(),
        };
        assert_eq!(
            task_endpoints(&request).unwrap().0,
            vec!["192.0.2.1", "192.0.2.3"]
        );
    }
    #[test]
    fn credential_gated_inventory_is_validated_once_and_never_again_from_persisted_state() {
        // Passwords are `skip_serializing`, so a stored task can never carry them.
        // Enqueue-time validation must reject a missing pair, while the scan-time
        // scope expansion must not re-check secrets that were already accepted.
        let base = NewTask {
            web_scan: false,
            safe_discovery: None,
            ad_discovery: false,
            nuclei: Some(false),
            name: "credential gate".into(),
            targets: "192.0.2.1".into(),
            ports: "445".into(),
            exclusions: String::new(),
            scheduled_at: 0,
            assessments: true,
            rule_ids: None,
            advanced: crate::advanced::Options {
                extended_checks: true,
                netbus_inventory: true,
                ..Default::default()
            },
            audit: Default::default(),
        };
        assert!(task_endpoints(&base).is_err());
        assert!(
            preview_task_endpoints(&base).is_ok(),
            "scope expansion for an already accepted task must not require secrets"
        );

        let mut accepted = NewTask {
            web_scan: false,
            safe_discovery: None,
            ad_discovery: false,
            nuclei: Some(false),
            name: "credential gate".into(),
            targets: "192.0.2.1".into(),
            ports: "445".into(),
            exclusions: String::new(),
            scheduled_at: 0,
            assessments: true,
            rule_ids: None,
            advanced: crate::advanced::Options {
                extended_checks: true,
                netbus_inventory: true,
                ..Default::default()
            },
            audit: Default::default(),
        };
        accepted.audit.enabled = true;
        accepted.audit.passwords = vec!["fixture-secret".into()];
        assert!(task_endpoints(&accepted).is_ok());

        // The value a stored/loaded task carries has no passwords at all.
        let persisted: crate::auth::AuditConfig =
            serde_json::from_str(&serde_json::to_string(&accepted.audit).unwrap()).unwrap();
        assert!(persisted.passwords.is_empty());
        let reloaded = NewTask {
            web_scan: false,
            safe_discovery: None,
            ad_discovery: false,
            nuclei: Some(false),
            name: "credential gate".into(),
            targets: "192.0.2.1".into(),
            ports: "445".into(),
            exclusions: String::new(),
            scheduled_at: 0,
            assessments: true,
            rule_ids: None,
            advanced: crate::advanced::Options {
                extended_checks: true,
                netbus_inventory: true,
                ..Default::default()
            },
            audit: persisted,
        };
        assert!(task_endpoints(&reloaded).is_err());
        assert!(
            preview_task_endpoints(&reloaded).is_ok(),
            "scan start must accept a stored task whose secrets were never persisted"
        );
    }
    #[test]
    fn scan_settings_default_to_pcap_and_reject_invalid_ranges() {
        let settings: Settings =
            serde_json::from_str(r#"{"timeout_ms":600,"workers":16,"theme":"light"}"#).unwrap();
        assert_eq!(settings.scan_mode, "pcap");
        assert_eq!(settings.language, "en");
        assert_eq!(settings.scan_rate_preset, "normal");
        assert_eq!(settings.scan_rate, 2000);
        assert_eq!(settings.socket_concurrency, 256);
        assert!(settings.random_scan_ip);
        assert!(settings.deep_analysis);
        validate_settings(&settings).unwrap();
        let mut high = Settings {
            scan_rate_preset: "high".into(),
            ..Default::default()
        };
        apply_scan_rate_preset(&mut high).unwrap();
        assert_eq!(high.scan_rate, 5000);
        validate_settings(&high).unwrap();
        assert_eq!(nearest_scan_rate_preset(4800), "high");
        let disabled: Settings = serde_json::from_str(
            r#"{"timeout_ms":600,"workers":16,"theme":"light","random_scan_ip":false,"deep_analysis":false}"#,
        )
        .unwrap();
        assert!(!disabled.random_scan_ip);
        assert!(!disabled.deep_analysis);
        let turkish: Settings = serde_json::from_str(
            r#"{"timeout_ms":600,"workers":16,"theme":"light","language":"tr"}"#,
        )
        .unwrap();
        validate_settings(&turkish).unwrap();
        let invalid_language = Settings {
            language: "xx".into(),
            ..Settings::default()
        };
        assert!(validate_settings(&invalid_language).is_err());
        assert!(validate_persisted_settings(&invalid_language).is_err());
        let invalid_theme = Settings {
            theme: "neon".into(),
            ..Settings::default()
        };
        assert!(validate_settings(&invalid_theme).is_err());
        assert!(validate_persisted_settings(&invalid_theme).is_err());
        assert!(validate_persisted_settings(&turkish).is_ok());
        validate_settings(&disabled).unwrap();
        let mut invalid = settings.clone();
        invalid.scan_mode = "syn".into();
        assert!(validate_settings(&invalid).is_err());
        invalid.scan_mode = "socket".into();
        invalid.scan_rate_preset = "normal".into();
        invalid.scan_rate = 50;
        assert!(validate_settings(&invalid).is_err());
        invalid.scan_rate = 2000;
        invalid.socket_concurrency = 8;
        assert!(validate_settings(&invalid).is_err());
    }
}
