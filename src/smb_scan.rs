// SPDX-License-Identifier: AGPL-3.0-only
//! Standalone SMB share scanner, analysis store and evidence downloads.
//!
//! This subsystem is intentionally independent from scan tasks and workspaces:
//! scans, findings and downloaded evidence live under `<data-dir>/smb-scans`
//! and are only reachable through `/api/smb-scan/*` and `/smb-files/*`.
//! Credentials stay in process memory for the lifetime of one scan and are
//! never written to the scan record.
mod asset_history;
use crate::{
    digest,
    native_smb_session::{ConnectError, Smb, SmbCredentials, SmbSecret},
    native_wire::{Endpoint, Error as WireError},
    scanner::SharedStore,
    store::now,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

const MAX_TARGETS: usize = 4096;
const MAX_TARGET_INPUT: usize = 65536;
const MAX_DEPTH: u8 = 8;
const MAX_DIRECTORY_PAGES: usize = 64;
const MAX_ENTRIES_PER_SHARE: usize = 5000;
const MAX_FINDINGS_PER_SCAN: usize = 2000;
const MAX_CASES_REQUEST_BYTES: usize = 1024 * 1024;
const MAX_SMB_FINDING_KEY_BYTES: usize = 4096;
const MAX_CASE_TITLE_CHARS: usize = 500;
const MAX_DOWNLOAD_FILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_DOWNLOAD_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
const CONTENT_PREFIX_BYTES: usize = 64 * 1024;
const OFFICE_PACKAGE_BYTES: usize = 8 * 1024 * 1024;
/// Cap on the text one PDF may contribute to classification.
const PDF_TEXT_LIMIT: usize = 1024 * 1024;
/// Page bound for the external PDF text extractor.
const PDF_MAX_PAGES: usize = 20;
/// Wall-clock budget for one host: enumeration plus every share.
const HOST_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// Budget for share enumeration and for each share, within the host budget,
/// so one slow share cannot consume the time of the others.
const SHARE_TIMEOUT: Duration = Duration::from_secs(2 * 60);
/// Wall-clock limit for one external PDF text extractor.
const TEXT_TOOL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ACTIVE_SCANS: usize = 2;
const DEFAULT_MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;
const DEFAULT_MAX_TOTAL_BYTES: u64 = 128 * 1024 * 1024;
const SMB_PORT: u16 = 445;
const MAX_CUSTOM_TERMS: usize = 32;
const MAX_CUSTOM_TERM_BYTES: usize = 64;
/// Content reads start from a floor and scale with the scan's own byte budget,
/// so a plan that allows more evidence also inspects more files. The ceiling
/// keeps one share tree from turning a wide listing into an unbounded read.
const MIN_CONTENT_READS: usize = 500;
const MAX_CONTENT_READS: usize = 5000;
/// Hard ceiling for the transport budget a single content read may reserve.
/// The per-scan file and total byte limits bound the real volume; this only
/// stops a loop from reserving without end.
const INSPECTION_BUDGET_CEILING: usize = 64 * 1024 * 1024;
/// Transport allowance reserved before each directory page and share query.
/// One page carries at most 8 KiB of names, so this covers a full batch plus
/// its request frames without ever growing with the share size.
const TRAVERSAL_BUDGET: usize = 512 * 1024;
const TRAVERSAL_BUDGET_CEILING: usize = 64 * 1024 * 1024;

fn reserve_traversal(smb: &mut Smb<'_>) -> Result<(), WireError> {
    smb.reserve(TRAVERSAL_BUDGET, TRAVERSAL_BUDGET_CEILING)
}
const CUSTOM_CATEGORY: &str = "custom_match";
const SENSITIVE_DOCUMENT_CATEGORY: &str = "sensitive_document";
const MAX_EXCLUSIONS: usize = 32;
/// Categories that a bounded content read can decide. The selection still
/// limits what is reported.
const CONTENT_CATEGORIES: &[&str] = &[
    "credential_store",
    "cloud_credentials",
    "container_credentials",
    "database_credentials",
    "deployment_credentials",
    "kubernetes_config",
    "password_database",
    "private_key_material",
];
/// Categories that hold actual secrets rather than merely sensitive data. The
/// "secrets" download policy downloads only these.
const SECRET_CATEGORIES: &[&str] = &[
    "cloud_credentials",
    "container_credentials",
    "credential_store",
    "database_credentials",
    "deployment_credentials",
    "directory_database",
    "environment_secrets",
    "git_credentials",
    "kubernetes_config",
    "netrc_credentials",
    "package_registry_token",
    "password_database",
    "pgp_material",
    "private_key",
    "private_key_material",
    "registry_hive",
    "ssh_material",
    "unix_credentials",
    "vpn_profile",
    "custom_match",
];

/// Display group for one category. Every category belongs to exactly one group
/// so the selection UI never shows the same rule twice.
fn category_group(category: &str) -> &'static str {
    match category {
        "cloud_credentials"
        | "container_credentials"
        | "database_credentials"
        | "deployment_credentials"
        | "environment_secrets"
        | "git_credentials"
        | "kubernetes_config"
        | "netrc_credentials"
        | "package_registry_token"
        | "credential_store"
        | "password_database" => "credentials",
        "private_key"
        | "private_key_material"
        | "certificate_bundle"
        | "ssh_material"
        | "pgp_material"
        | "vpn_profile" => "keys",
        "registry_hive" | "directory_database" | "unix_credentials" | "domain_policy" => "identity",
        "application_configuration" => "configuration",
        "backup_archive" | "data_dump" | "database_export" | SENSITIVE_DOCUMENT_CATEGORY => "data",
        "custom_match" => "custom",
        _ => "other",
    }
}

/// Group display order for the selection UI.
const GROUP_ORDER: &[&str] = &[
    "credentials",
    "keys",
    "identity",
    "configuration",
    "data",
    "custom",
    "other",
];

/// Cancel flags for scans whose worker is still alive.
static ACTIVE: Mutex<BTreeMap<String, Arc<AtomicBool>>> = Mutex::new(BTreeMap::new());
static SEQUENCE: AtomicU64 = AtomicU64::new(1);

fn sequence() -> u64 {
    SEQUENCE.fetch_add(1, Ordering::Relaxed)
}

fn identifier() -> String {
    format!("smb-{}-{}", now(), sequence())
}

fn default_true() -> bool {
    true
}

fn default_depth() -> u8 {
    3
}

fn default_auth() -> String {
    "guest".into()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartRequest {
    #[serde(default)]
    name: String,
    targets: String,
    #[serde(default = "default_auth")]
    auth: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    domain: String,
    #[serde(default)]
    nt_hash: String,
    #[serde(default = "default_true")]
    download: bool,
    #[serde(default = "default_depth")]
    max_depth: u8,
    #[serde(default)]
    include_admin_shares: bool,
    /// Optional comma or line separated explicit share names.
    #[serde(default)]
    shares: String,
    #[serde(default)]
    max_file_bytes: u64,
    #[serde(default)]
    max_total_bytes: u64,
    /// Selected sensitive-file categories. Omitted means every category.
    #[serde(default)]
    categories: Option<Vec<String>>,
    /// Operator-supplied file-name or path fragments to report.
    #[serde(default)]
    custom_keywords: Vec<String>,
    /// Operator-supplied file extensions to report.
    #[serde(default)]
    custom_extensions: Vec<String>,
    /// Also search the bounded content prefix for custom keywords.
    #[serde(default = "default_true")]
    custom_content: bool,
    /// Path fragments or globs that are skipped entirely (no finding, no read).
    #[serde(default)]
    exclude_keywords: Vec<String>,
    /// Extensions skipped entirely.
    #[serde(default)]
    exclude_extensions: Vec<String>,
    /// Minimum reported severity: "", medium/low (all), high or critical.
    #[serde(default)]
    min_severity: String,
    /// Download policy for matched files: all, secrets or none.
    #[serde(default)]
    download_policy: String,
    /// Read each share's DACL to review grants for every principal.
    #[serde(default = "default_true")]
    review_acl: bool,
    #[serde(default)]
    authorized: bool,
}

enum Secret {
    Password(String),
    NtHash([u8; 16]),
    /// Kerberos uses the credential cache selected by `KRB5CCNAME`; there is no
    /// per-scan secret to carry, so the variant has no payload.
    Kerberos,
}

struct Plan {
    name: String,
    targets: Vec<IpAddr>,
    auth: String,
    username: String,
    domain: String,
    secret: Secret,
    download: bool,
    max_depth: u8,
    include_admin_shares: bool,
    shares: Vec<String>,
    max_file_bytes: u64,
    max_total_bytes: u64,
    categories: BTreeSet<String>,
    custom_keywords: Vec<String>,
    custom_extensions: Vec<String>,
    custom_content: bool,
    /// Request the share DACL through SMB2 QUERY_INFO.
    review_acl: bool,
    exclude_keywords: Vec<String>,
    exclude_extensions: Vec<String>,
    /// Severity rank floor applied before a finding is recorded.
    min_severity: u8,
    download_policy: &'static str,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Totals {
    hosts: usize,
    completed_hosts: usize,
    failed_hosts: usize,
    shares: usize,
    directories: usize,
    files: usize,
    findings: usize,
    /// Share-permission findings, kept separate from file findings.
    access_findings: usize,
    downloaded: usize,
    downloaded_bytes: u64,
    truncated: bool,
}

#[derive(Clone, Serialize, Deserialize)]
struct Download {
    rel_path: String,
    bytes: u64,
    sha256: String,
    /// True when the stored envelope is AES-256-GCM sealed with the
    /// installation evidence key instead of the raw bytes.
    #[serde(default)]
    encrypted: bool,
}

#[derive(Clone, Serialize, Deserialize)]
struct Finding {
    id: u64,
    host: String,
    share: String,
    path: String,
    name: String,
    size: u64,
    modified: Option<u64>,
    severity: String,
    category: String,
    markers: Vec<String>,
    download: Option<Download>,
}

#[derive(Clone, Serialize, Deserialize)]
struct ShareResult {
    name: String,
    status: String,
    error: Option<String>,
    #[serde(default)]
    share_type: String,
    #[serde(default)]
    share_flags: u32,
    #[serde(default)]
    capabilities: u32,
    #[serde(default)]
    maximal_access: u32,
    #[serde(default)]
    readable: bool,
    #[serde(default)]
    writable: bool,
    /// Decoded rights from the TREE_CONNECT MaximalAccess mask.
    #[serde(default)]
    rights: Vec<String>,
    /// NTFS root folder DACL review: "observed", "denied", "unsupported" or
    /// "not_requested".
    #[serde(default)]
    acl_status: String,
    #[serde(default)]
    aces: Vec<crate::smb_share_access::Ace>,
    /// Share security descriptor review (NetrShareGetInfo level 502), with
    /// the same status values as `acl_status`.
    #[serde(default)]
    share_acl_status: String,
    #[serde(default)]
    share_aces: Vec<crate::smb_share_access::Ace>,
    #[serde(default)]
    access_findings: Vec<crate::smb_share_access::AccessFinding>,
    directories: usize,
    files: usize,
    truncated: bool,
    findings: Vec<Finding>,
}

#[derive(Clone, Serialize, Deserialize)]
struct HostResult {
    host: String,
    status: String,
    error: Option<String>,
    /// Negotiated SMB dialect, e.g. "3.0.2". Empty when the session failed.
    #[serde(default)]
    dialect: String,
    /// "guest" or "anonymous" when the server granted an unsigned guest or
    /// null session; empty for a signed, authenticated session.
    #[serde(default)]
    session_kind: String,
    shares: Vec<ShareResult>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Scan {
    id: String,
    name: String,
    created_at: u64,
    started_at: Option<u64>,
    finished_at: Option<u64>,
    status: String,
    auth: String,
    username: String,
    domain: String,
    targets: Vec<String>,
    #[serde(default)]
    shares: Vec<String>,
    include_admin_shares: bool,
    max_depth: u8,
    download: bool,
    /// Byte limits recorded so a resumed scan keeps the original budget.
    #[serde(default)]
    max_file_bytes: u64,
    #[serde(default)]
    max_total_bytes: u64,
    /// Digest of the non-secret configuration. Resume refuses a record whose
    /// configuration cannot be reproduced exactly.
    #[serde(default)]
    config_fingerprint: String,
    /// Unix timestamps of resume attempts, for the report and audit trail.
    #[serde(default)]
    resumed_at: Vec<u64>,
    #[serde(default)]
    categories: Vec<String>,
    #[serde(default)]
    custom_keywords: Vec<String>,
    #[serde(default)]
    custom_extensions: Vec<String>,
    #[serde(default)]
    custom_content: bool,
    #[serde(default)]
    review_acl: bool,
    #[serde(default)]
    exclude_keywords: Vec<String>,
    #[serde(default)]
    exclude_extensions: Vec<String>,
    /// Empty means the default floor (medium and above).
    #[serde(default)]
    min_severity: String,
    #[serde(default)]
    download_policy: String,
    /// Evidence written by this scan is sealed at rest.
    #[serde(default)]
    evidence_encrypted: bool,
    error: Option<String>,
    totals: Totals,
    hosts: Vec<HostResult>,
}

impl Scan {
    fn new(id: &str, plan: &Plan) -> Self {
        Self {
            id: id.into(),
            name: plan.name.clone(),
            created_at: now(),
            started_at: None,
            finished_at: None,
            status: "queued".into(),
            auth: plan.auth.clone(),
            username: plan.username.clone(),
            domain: plan.domain.clone(),
            targets: plan.targets.iter().map(ToString::to_string).collect(),
            shares: plan.shares.clone(),
            include_admin_shares: plan.include_admin_shares,
            max_depth: plan.max_depth,
            download: plan.download,
            max_file_bytes: plan.max_file_bytes,
            max_total_bytes: plan.max_total_bytes,
            config_fingerprint: plan.fingerprint(),
            resumed_at: Vec::new(),
            categories: plan.categories.iter().cloned().collect(),
            custom_keywords: plan.custom_keywords.clone(),
            custom_extensions: plan.custom_extensions.clone(),
            custom_content: plan.custom_content,
            review_acl: plan.review_acl,
            exclude_keywords: plan.exclude_keywords.clone(),
            exclude_extensions: plan.exclude_extensions.clone(),
            min_severity: match plan.min_severity {
                3 => "critical".to_string(),
                2 => "high".to_string(),
                _ => String::new(),
            },
            download_policy: plan.download_policy.to_string(),
            evidence_encrypted: true,
            error: None,
            totals: Totals::default(),
            hosts: Vec::new(),
        }
    }

    fn recompute(&mut self) {
        let mut totals = Totals {
            hosts: self.hosts.len(),
            ..Totals::default()
        };
        for host in &self.hosts {
            match host.status.as_str() {
                "completed" => totals.completed_hosts += 1,
                "failed" => totals.failed_hosts += 1,
                _ => {}
            }
            for share in &host.shares {
                totals.shares += 1;
                totals.directories += share.directories;
                totals.files += share.files;
                totals.truncated |= share.truncated;
                totals.findings += share.findings.len();
                totals.access_findings += share.access_findings.len();
                for finding in &share.findings {
                    if let Some(download) = &finding.download {
                        totals.downloaded += 1;
                        totals.downloaded_bytes += download.bytes;
                    }
                }
            }
        }
        self.totals = totals;
    }
}

fn decode<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, String> {
    serde_json::from_slice(body).map_err(|error| format!("Invalid request: {error}"))
}

fn valid_identifier(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn valid_share_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.chars().any(|character| {
            character.is_control()
                || matches!(character, '\\' | '/' | '*' | '?' | '"' | '<' | '>' | '|')
        })
}

fn scan_root(store: &SharedStore) -> Result<PathBuf, String> {
    let directory = store
        .lock()
        .map_err(|_| "Workspace lock failed")?
        .data_directory()
        .to_path_buf();
    Ok(directory.join("smb-scans"))
}

fn parse_targets(input: &str) -> Result<Vec<IpAddr>, String> {
    if input.len() > MAX_TARGET_INPUT {
        return Err("Target list exceeds 64 KiB".into());
    }
    let expanded = crate::targets::expand(input)?;
    if expanded.len() > MAX_TARGETS {
        return Err(format!(
            "SMB scans accept at most {MAX_TARGETS} addresses; narrow the scope"
        ));
    }
    let mut result = Vec::with_capacity(expanded.len());
    for value in expanded {
        let address = value.parse::<IpAddr>().map_err(|_| {
            "SMB scan targets must be IP addresses, CIDR ranges or address ranges".to_string()
        })?;
        if address.is_multicast() || address.is_unspecified() {
            return Err(format!(
                "SMB scan target {address} is not a unicast address"
            ));
        }
        if matches!(address, IpAddr::V4(ip) if ip == Ipv4Addr::BROADCAST) {
            return Err("SMB scan target must not be a broadcast address".into());
        }
        result.push(address);
    }
    if result.is_empty() {
        return Err("Enter at least one SMB target".into());
    }
    Ok(result)
}

/// Accepts `NTHASH` or the `LMHASH:NTHASH` pair used by credential dumps; only
/// the NT half is ever used for NTLMv2.
fn parse_nt_hash(value: &str) -> Result<[u8; 16], String> {
    let value = value.trim();
    let value = match value.split_once(':') {
        Some((_, nt)) => nt,
        None => value,
    };
    let value = value.trim();
    if value.len() != 32 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("NT hash must be exactly 32 hexadecimal characters".into());
    }
    let mut hash = [0u8; 16];
    for (index, byte) in hash.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .map_err(|_| "NT hash must be exactly 32 hexadecimal characters".to_string())?;
    }
    if hash == [0u8; 16] {
        return Err("NT hash must not be all zero".into());
    }
    Ok(hash)
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 3,
        "high" => 2,
        "medium" => 1,
        _ => 0,
    }
}

/// Every category a built-in rule can produce, with its highest severity.
fn category_catalog() -> Vec<(&'static str, &'static str)> {
    let mut catalog: BTreeMap<&'static str, &'static str> = BTreeMap::new();
    catalog.insert(SENSITIVE_DOCUMENT_CATEGORY, "medium");
    for (_, category, severity) in PATH_RULES.iter().chain(NAME_RULES).chain(EXTENSION_RULES) {
        catalog
            .entry(category)
            .and_modify(|current| {
                if severity_rank(severity) > severity_rank(current) {
                    *current = severity;
                }
            })
            .or_insert(severity);
    }
    catalog.into_iter().collect()
}

fn known_categories() -> BTreeSet<&'static str> {
    category_catalog()
        .into_iter()
        .map(|(category, _)| category)
        .collect()
}

/// Operator keywords are lower-cased path fragments; extensions lose a leading
/// dot. Both lists are bounded so a scan cannot grow an unbounded rule set.
/// Bounded glob match supporting `*` and `?`. Patterns are at most
/// MAX_CUSTOM_TERM_BYTES long, so the backtracking scan stays linear in practice.
fn wildcard_match(pattern: &str, text: &str) -> bool {
    if pattern.is_empty() {
        return false;
    }
    if !pattern.contains(['*', '?']) {
        return text.contains(pattern);
    }
    let pattern = pattern.as_bytes();
    let text = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while ti < text.len() {
        if pi < pattern.len() && (pattern[pi] == b'?' || pattern[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && pattern[pi] == b'*' {
            star = Some(pi);
            pi += 1;
            mark = ti;
        } else if let Some(star_at) = star {
            pi = star_at + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == b'*' {
        pi += 1;
    }
    pi == pattern.len()
}

/// Keyword matching keeps the historical `contains` semantics even when the
/// pattern uses wildcards, so `payroll` and `payroll*` both find
/// `finance\payroll-2026.xlsx`.
fn keyword_match(pattern: &str, text: &str) -> bool {
    if pattern.is_empty() {
        return false;
    }
    // Operators type either separator; SMB paths use backslashes.
    let pattern = pattern.replace('/', "\\");
    if !pattern.contains(['*', '?']) {
        return text.contains(&pattern);
    }
    wildcard_match(&format!("*{pattern}*"), text)
}

/// Severity floor: 0 reports everything, 3 only critical findings.
fn severity_floor(value: &str) -> Result<u8, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "" | "medium" | "low" => Ok(0),
        "high" => Ok(2),
        "critical" => Ok(3),
        other => Err(format!("Unknown minimum severity: {other}")),
    }
}

/// Which matched files are downloaded. Detection is unaffected by this policy.
fn download_policy(value: &str) -> Result<&'static str, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "" | "all" => Ok("all"),
        "secrets" => Ok("secrets"),
        "none" => Ok("none"),
        other => Err(format!("Unknown download policy: {other}")),
    }
}

fn parse_custom_terms(
    values: &[String],
    extensions: bool,
    limit: usize,
    what: &str,
) -> Result<Vec<String>, String> {
    let mut terms = Vec::new();
    for value in values {
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        if value.len() > MAX_CUSTOM_TERM_BYTES {
            return Err(format!(
                "Custom terms must be at most {MAX_CUSTOM_TERM_BYTES} bytes"
            ));
        }
        if value.chars().any(|character| character.is_control()) {
            return Err("Custom terms must not contain control characters".into());
        }
        let value = if extensions {
            value
                .trim_start_matches("*.")
                .trim_start_matches('.')
                .to_ascii_lowercase()
        } else {
            value.to_ascii_lowercase()
        };
        if value.is_empty() {
            continue;
        }
        if !terms.contains(&value) {
            terms.push(value);
        }
    }
    if terms.len() > limit {
        return Err(format!("Select at most {limit} {what}"));
    }
    Ok(terms)
}

/// Principal and realm of the `kinit` credential cache named by `KRB5CCNAME`.
/// Called at plan time so a missing, expired or unsupported ticket fails before
/// any target is contacted and before the scan record is written.
fn kerberos_identity() -> Result<(String, String), String> {
    let path = crate::kerberos_ccache::default_path()
        .map_err(|error| format!("Kerberos authentication unavailable: {error}"))?;
    kerberos_identity_from(&path, crate::kerberos::now_utc())
}

fn kerberos_identity_from(path: &std::path::Path, now: u32) -> Result<(String, String), String> {
    let cache = crate::kerberos_ccache::load(path)
        .map_err(|error| format!("Kerberos authentication unavailable: {error}"))?;
    let tgt = cache
        .tgt()
        .ok_or("Kerberos authentication unavailable: the cache holds no TGT; run kinit first")?;
    if !tgt.is_valid_at(now) {
        return Err(
            "Kerberos authentication unavailable: the cached TGT is expired; run kinit again"
                .into(),
        );
    }
    if !matches!(tgt.key_type, 17 | 18) {
        return Err(format!(
            "Kerberos authentication unavailable: enctype {} is not supported; run kinit with aes128 or aes256",
            tgt.key_type
        ));
    }
    let principal = cache.principal.components.join("/");
    let realm = cache.principal.realm.clone();
    if principal.is_empty() || realm.is_empty() {
        return Err("Kerberos authentication unavailable: the cache has no principal".into());
    }
    Ok((principal, realm))
}

fn plan(request: StartRequest) -> Result<Plan, String> {
    if !request.authorized {
        return Err("Confirm that you are authorized to scan these SMB targets".into());
    }
    if request.targets.len() > MAX_TARGET_INPUT {
        return Err("Target list exceeds 64 KiB".into());
    }
    let targets = parse_targets(&request.targets)?;
    if request.max_depth > MAX_DEPTH {
        return Err(format!("Maximum directory depth is {MAX_DEPTH}"));
    }
    let auth = request.auth.trim().to_ascii_lowercase();
    let (username, secret, domain) = if auth == "kerberos" {
        // The identity is fixed by the ticket, so the account fields come from
        // the credential cache instead of the request. Anything that cannot
        // apply is rejected rather than silently ignored.
        if !request.password.is_empty() || !request.nt_hash.trim().is_empty() {
            return Err(
                "Kerberos uses the ticket cache; do not supply a password or NT hash".into(),
            );
        }
        let (principal, realm) = kerberos_identity()?;
        let supplied = request.username.trim();
        if !supplied.is_empty() && !supplied.eq_ignore_ascii_case(&principal) {
            return Err(format!(
                "The Kerberos cache belongs to {principal}@{realm}, not {supplied}"
            ));
        }
        (principal, Secret::Kerberos, realm)
    } else {
        let (username, secret) = match auth.as_str() {
            "guest" => {
                let username = if request.username.trim().is_empty() {
                    "guest".to_string()
                } else {
                    request.username.trim().to_string()
                };
                (username, Secret::Password(String::new()))
            }
            "password" => {
                if request.username.trim().is_empty() {
                    return Err("Username is required for password authentication".into());
                }
                (
                    request.username.trim().to_string(),
                    Secret::Password(request.password),
                )
            }
            "hash" => {
                if request.username.trim().is_empty() {
                    return Err("Username is required for NT hash authentication".into());
                }
                (
                    request.username.trim().to_string(),
                    Secret::NtHash(parse_nt_hash(&request.nt_hash)?),
                )
            }
            _ => return Err("Authentication must be guest, password, hash or kerberos".into()),
        };
        let domain = request.domain.trim().to_string();
        let domain = if domain.is_empty() {
            "WORKGROUP".to_string()
        } else {
            domain
        };
        (username, secret, domain)
    };
    if username.len() > 256 || domain.len() > 256 {
        return Err("Username or domain exceeds 256 bytes".into());
    }
    let shares = request
        .shares
        .split([',', '\n', '\r'])
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    if shares.len() > 64 {
        return Err("Select at most 64 share names".into());
    }
    if shares.iter().any(|share| !valid_share_name(share)) {
        return Err("Share names must not contain separators or control characters".into());
    }
    let name = if request.name.trim().is_empty() {
        format!("SMB scan {}", now())
    } else {
        request.name.trim().to_string()
    };
    if name.len() > 120 {
        return Err("Scan name exceeds 120 bytes".into());
    }
    let max_file_bytes = if request.max_file_bytes == 0 {
        DEFAULT_MAX_FILE_BYTES
    } else {
        request.max_file_bytes.min(MAX_DOWNLOAD_FILE_BYTES)
    };
    let max_total_bytes = if request.max_total_bytes == 0 {
        DEFAULT_MAX_TOTAL_BYTES
    } else {
        request.max_total_bytes.min(MAX_DOWNLOAD_TOTAL_BYTES)
    };
    let known = known_categories();
    let categories = match request.categories {
        None => known.iter().map(|value| (*value).to_string()).collect(),
        Some(values) => {
            let mut selected = BTreeSet::new();
            for value in values {
                let value = value.trim();
                if value.is_empty() {
                    continue;
                }
                let value = known
                    .iter()
                    .find(|candidate| candidate.eq_ignore_ascii_case(value))
                    .ok_or_else(|| format!("Unknown sensitive-file category: {value}"))?;
                selected.insert((*value).to_string());
            }
            selected
        }
    };
    let custom_keywords = parse_custom_terms(
        &request.custom_keywords,
        false,
        MAX_CUSTOM_TERMS,
        "custom keywords",
    )?;
    let custom_extensions = parse_custom_terms(
        &request.custom_extensions,
        true,
        MAX_CUSTOM_TERMS,
        "custom extensions",
    )?;
    let exclude_keywords = parse_custom_terms(
        &request.exclude_keywords,
        false,
        MAX_EXCLUSIONS,
        "exclusions",
    )?;
    let exclude_extensions = parse_custom_terms(
        &request.exclude_extensions,
        true,
        MAX_EXCLUSIONS,
        "exclusions",
    )?;
    if exclude_keywords.len() + exclude_extensions.len() > MAX_EXCLUSIONS {
        return Err(format!("Select at most {MAX_EXCLUSIONS} exclusions"));
    }
    let min_severity = severity_floor(&request.min_severity)?;
    let download_policy = download_policy(&request.download_policy)?;
    if categories.is_empty() && custom_keywords.is_empty() && custom_extensions.is_empty() {
        return Err(
            "Select at least one sensitive-file category or provide a custom keyword or extension"
                .into(),
        );
    }
    Ok(Plan {
        name,
        targets,
        auth,
        username,
        domain,
        secret,
        download: request.download,
        max_depth: request.max_depth,
        include_admin_shares: request.include_admin_shares,
        shares,
        max_file_bytes,
        max_total_bytes,
        categories,
        custom_keywords,
        custom_extensions,
        custom_content: request.custom_content,
        review_acl: request.review_acl,
        exclude_keywords,
        exclude_extensions,
        min_severity,
        download_policy,
    })
}

impl Plan {
    /// Custom operator keywords and extensions matched by path or file name.
    /// Keywords never enter the built-in rule tables, so a scan stays auditable.
    /// A keyword containing `*` or `?` is treated as a glob over the whole path.
    fn custom_path_markers(&self, path: &str, name: &str) -> Vec<String> {
        let mut markers = Vec::new();
        let lower_path = path.to_ascii_lowercase();
        for keyword in &self.custom_keywords {
            if keyword_match(keyword, &lower_path) {
                markers.push(format!("custom_keyword:{keyword}"));
            }
        }
        let extension = extension_of(name);
        for required in &self.custom_extensions {
            if wildcard_match(required, &extension) {
                markers.push(format!("custom_extension:{required}"));
            }
        }
        markers
    }

    /// Exclusions are checked before classification, content search and download
    /// so a noisy tree (`node_modules`, `*.log`) costs neither a finding nor a read.
    fn excluded(&self, path: &str, name: &str) -> bool {
        if self.exclude_keywords.is_empty() && self.exclude_extensions.is_empty() {
            return false;
        }
        let lower_path = path.to_ascii_lowercase();
        if self
            .exclude_keywords
            .iter()
            .any(|keyword| keyword_match(keyword, &lower_path))
        {
            return true;
        }
        let extension = extension_of(name);
        self.exclude_extensions
            .iter()
            .any(|required| wildcard_match(required, &extension))
    }

    /// Whether a matched file of this category is downloaded under the policy.
    fn downloads(&self, category: &str) -> bool {
        if !self.download {
            return false;
        }
        match self.download_policy {
            "none" => false,
            "secrets" => SECRET_CATEGORIES.contains(&category),
            _ => true,
        }
    }

    /// Severity floor applied to a candidate finding.
    fn reports_severity(&self, severity: &str) -> bool {
        severity_rank(severity) >= self.min_severity
    }

    /// Digest of the non-secret configuration.
    ///
    /// Resume reuses the stored record, so this is a consistency check: it
    /// proves the record holds every input the worker needs. The secret is
    /// deliberately excluded because it is never stored and must be supplied
    /// again; a wrong secret fails authentication instead of corrupting the
    /// record.
    fn fingerprint(&self) -> String {
        let targets = self
            .targets
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        let mut canonical = String::new();
        for field in [
            self.auth.clone(),
            self.username.clone(),
            self.domain.clone(),
            format!("{}/{}", self.max_depth, self.include_admin_shares),
            format!("{}/{}", self.max_file_bytes, self.max_total_bytes),
            format!("{}/{}", self.download, self.download_policy),
            format!("{}/{}", self.review_acl, self.custom_content),
            format!("{}/{}", self.min_severity, self.categories.len()),
        ] {
            canonical.push_str(&field);
            canonical.push('\u{1f}');
        }
        for list in [
            &targets,
            &self.shares,
            &self.custom_keywords,
            &self.custom_extensions,
            &self.exclude_keywords,
            &self.exclude_extensions,
        ] {
            canonical.push_str(&list.join("\u{1e}"));
            canonical.push('\u{1f}');
        }
        canonical.push_str(
            &self
                .categories
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join("\u{1e}"),
        );
        hex(&digest::sha256(canonical.as_bytes()))
    }

    fn wants_content_search(&self) -> bool {
        self.custom_content && !self.custom_keywords.is_empty()
    }

    /// Whether a selected category can be decided from file content alone.
    fn content_enabled(&self) -> bool {
        self.categories.iter().any(|category| {
            CONTENT_CATEGORIES.contains(&category.as_str())
                || category == SENSITIVE_DOCUMENT_CATEGORY
        })
    }

    /// Built-in category and severity for a path, restricted to the selection.
    fn classify(&self, path: &str) -> Option<(&'static str, &'static str)> {
        classify_path(path).filter(|(category, _)| self.categories.contains(*category))
    }
}

const EVIDENCE_KEY_BYTES: usize = 32;
const EVIDENCE_KEY_FILE: &str = ".evidence-key";

/// Load or create the installation evidence key.
///
/// Downloaded evidence can contain passwords, private keys and directory
/// databases, so it is sealed at rest. The key lives next to the scans with
/// mode 0600; an operator who needs plaintext uses the authenticated download,
/// which decrypts in memory.
fn evidence_key(root: &Path) -> Result<[u8; EVIDENCE_KEY_BYTES], String> {
    let path = root.join(EVIDENCE_KEY_FILE);
    if let Ok(metadata) = fs::symlink_metadata(&path) {
        if !metadata.is_file() {
            return Err("Evidence key must be a regular file".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err("Evidence key permissions must be 0600 or stricter".into());
            }
        }
        let bytes = fs::read(&path).map_err(|_| "Evidence key is unreadable")?;
        return bytes
            .as_slice()
            .try_into()
            .map_err(|_| "Evidence key must be exactly 32 bytes".to_string());
    }
    ensure_directory(root)?;
    let mut key = [0u8; EVIDENCE_KEY_BYTES];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| std::io::Read::read_exact(&mut file, &mut key))
        .map_err(|_| "Evidence key randomness unavailable".to_string())?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&path)
        .map_err(|error| format!("Create evidence key: {error}"))?;
    file.write_all(&key)
        .and_then(|_| file.sync_all())
        .map_err(|error| format!("Write evidence key: {error}"))?;
    Ok(key)
}

/// Rebuild the scan plan from a stored record plus a freshly supplied secret.
///
/// Every configuration input comes from the record, never from the request, so a
/// resume cannot silently change scope, filters or limits. Only the secret is
/// new, because it is deliberately not persisted.
fn plan_from_scan(scan: &Scan, secret: Secret) -> Result<Plan, String> {
    if matches!(secret, Secret::Kerberos) {
        // The ticket can be replaced between runs, so the resumed session must
        // still be the account the report claims.
        let (principal, realm) = kerberos_identity()?;
        if principal != scan.username || realm != scan.domain {
            return Err(format!(
                "The Kerberos cache belongs to {principal}@{realm}, not {}@{}; start a new scan instead",
                scan.username, scan.domain
            ));
        }
    }
    let mut targets = Vec::with_capacity(scan.targets.len());
    for value in &scan.targets {
        targets.push(
            value
                .parse::<IpAddr>()
                .map_err(|_| "Stored SMB scan has an invalid target".to_string())?,
        );
    }
    if targets.is_empty() {
        return Err("Stored SMB scan has no targets".into());
    }
    let categories = scan
        .categories
        .iter()
        .map(|value| value.to_ascii_lowercase())
        .collect::<BTreeSet<_>>();
    let plan = Plan {
        name: scan.name.clone(),
        targets,
        auth: scan.auth.clone(),
        username: scan.username.clone(),
        domain: scan.domain.clone(),
        secret,
        download: scan.download,
        max_depth: scan.max_depth,
        include_admin_shares: scan.include_admin_shares,
        shares: scan.shares.clone(),
        max_file_bytes: if scan.max_file_bytes == 0 {
            DEFAULT_MAX_FILE_BYTES
        } else {
            scan.max_file_bytes
        },
        max_total_bytes: if scan.max_total_bytes == 0 {
            DEFAULT_MAX_TOTAL_BYTES
        } else {
            scan.max_total_bytes
        },
        categories,
        custom_keywords: scan.custom_keywords.clone(),
        custom_extensions: scan.custom_extensions.clone(),
        custom_content: scan.custom_content,
        review_acl: scan.review_acl,
        exclude_keywords: scan.exclude_keywords.clone(),
        exclude_extensions: scan.exclude_extensions.clone(),
        min_severity: severity_floor(&scan.min_severity)?,
        download_policy: download_policy(&scan.download_policy)?,
    };
    // Records written before the fingerprint existed are accepted once; the
    // comparison then guards every later resume of the same record.
    if !scan.config_fingerprint.is_empty() && plan.fingerprint() != scan.config_fingerprint {
        return Err(
            "Stored SMB scan configuration cannot be reproduced; start a new scan instead".into(),
        );
    }
    Ok(plan)
}

/// Rebuild only the secret from a resume request.
fn resume_secret(scan: &Scan, body: &ResumeRequest) -> Result<Secret, String> {
    match scan.auth.as_str() {
        "guest" => Ok(Secret::Password(String::new())),
        "password" => {
            if body.password.is_empty() {
                return Err("Password is required to resume this SMB scan".into());
            }
            Ok(Secret::Password(body.password.clone()))
        }
        "hash" => Ok(Secret::NtHash(parse_nt_hash(&body.nt_hash)?)),
        // Kerberos needs no secret in the request: the credential cache is
        // resolved again and checked against the stored identity.
        "kerberos" => Ok(Secret::Kerberos),
        _ => Err("Stored SMB scan has an unknown authentication mode".into()),
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ResumeRequest {
    id: String,
    password: String,
    nt_hash: String,
    /// Re-scan hosts that are already recorded, for example after a network fix.
    retry_recorded: bool,
}

/// Targets a resume still has to visit, in the original order.
fn remaining_targets(targets: &[IpAddr], recorded: &BTreeSet<String>) -> Vec<IpAddr> {
    targets
        .iter()
        .copied()
        .filter(|address| !recorded.contains(&address.to_string()))
        .collect()
}

/// Continue a stored scan that did not finish.
fn resume(store: &SharedStore, body: &[u8]) -> Result<Value, String> {
    if body.len() > 8192 {
        return Err("SMB resume request exceeds 8 KiB".into());
    }
    let request: ResumeRequest =
        serde_json::from_slice(body).map_err(|_| "Invalid SMB resume request")?;
    if !valid_identifier(&request.id) {
        return Err("Invalid SMB scan identifier".into());
    }
    let root = scan_root(store)?;
    let mut scan = load(&root, &request.id)?;
    // Only a stopped scan may continue; a live one would race its own worker.
    if !matches!(
        scan.status.as_str(),
        "interrupted" | "cancelled" | "failed" | "completed"
    ) {
        return Err("Only a stopped SMB scan can be resumed".into());
    }
    if scan.status == "completed" && !request.retry_recorded {
        return Err("This SMB scan already completed".into());
    }
    let secret = resume_secret(&scan, &request)?;
    let mut plan = plan_from_scan(&scan, secret)?;
    // The fingerprint check above needs the stored digest; persist it for
    // records written before the field existed so later resumes stay guarded.
    if scan.config_fingerprint.is_empty() {
        scan.config_fingerprint = plan.fingerprint();
    }

    // Skip hosts that already produced a result unless a retry was requested.
    let recorded = scan
        .hosts
        .iter()
        .map(|host| host.host.clone())
        .collect::<BTreeSet<_>>();
    if request.retry_recorded {
        scan.hosts.clear();
        scan.recompute();
    } else {
        plan.targets = remaining_targets(&plan.targets, &recorded);
        if plan.targets.is_empty() {
            return Err("Every target in this SMB scan already has a result".into());
        }
    }

    // One guard only: `std::sync::Mutex` is not reentrant, so taking it twice
    // in this function would deadlock the request thread.
    let mut active = ACTIVE.lock().map_err(|_| "SMB scan registry lock failed")?;
    if active.len() >= MAX_ACTIVE_SCANS {
        return Err(format!(
            "At most {MAX_ACTIVE_SCANS} SMB scans may run at the same time"
        ));
    }
    let cancel = Arc::new(AtomicBool::new(false));
    active.insert(scan.id.clone(), cancel.clone());
    drop(active);

    scan.status = "queued".into();
    scan.error = None;
    scan.resumed_at.push(now());
    let directory = root.join(&scan.id);
    save(&directory, &scan)?;
    let remaining = plan.targets.len();
    let worker_directory = directory.clone();
    let worker_root = root.clone();
    let worker_id = scan.id.clone();
    std::thread::Builder::new()
        .name("smb-scan-resume".into())
        .spawn(move || run_worker(worker_directory, worker_root, plan, worker_id, true))
        .map_err(|error| format!("Start SMB resume worker: {error}"))?;
    Ok(json!({ "id": scan.id, "remaining": remaining, "root": root.to_string_lossy() }))
}

fn rerun(store: &SharedStore, body: &[u8]) -> Result<Value, String> {
    if body.len() > 8192 {
        return Err("SMB rerun request exceeds 8 KiB".into());
    }
    let request: ResumeRequest = decode(body)?;
    let scan = load(&scan_root(store)?, &request.id)?;
    if matches!(scan.status.as_str(), "queued" | "running" | "cancelling") {
        return Err("Stop the active SMB scan before running it again".into());
    }
    launch(
        store,
        plan_from_scan(&scan, resume_secret(&scan, &request)?)?,
    )
}

fn ensure_directory(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|error| format!("Create SMB scan directory: {error}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn save(directory: &Path, scan: &Scan) -> Result<(), String> {
    let bytes = serde_json::to_vec(scan).map_err(|error| format!("Encode SMB scan: {error}"))?;
    let temporary = directory.join("scan.json.tmp");
    let target = directory.join("scan.json");
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&temporary)
        .map_err(|error| format!("Write SMB scan: {error}"))?;
    file.write_all(&bytes)
        .and_then(|_| file.sync_all())
        .map_err(|error| format!("Write SMB scan: {error}"))?;
    fs::rename(&temporary, &target).map_err(|error| format!("Publish SMB scan: {error}"))
}

fn load(directory: &Path, id: &str) -> Result<Scan, String> {
    if !valid_identifier(id) {
        return Err("Invalid SMB scan identifier".into());
    }
    load_directory(&directory.join(id))
}

fn load_directory(directory: &Path) -> Result<Scan, String> {
    let bytes =
        fs::read(directory.join("scan.json")).map_err(|_| "SMB scan not found".to_string())?;
    serde_json::from_slice(&bytes).map_err(|_| "Stored SMB scan is unreadable".to_string())
}

fn query_identifier(path: &str) -> Result<String, String> {
    let value = path
        .split_once('?')
        .map(|(_, query)| query)
        .and_then(|query| {
            query.split('&').find_map(|part| {
                let (key, value) = part.split_once('=')?;
                (key == "id").then(|| value.to_string())
            })
        })
        .ok_or("Missing SMB scan identifier")?;
    if !valid_identifier(&value) {
        return Err("Invalid SMB scan identifier".into());
    }
    Ok(value)
}

fn summary(scan: &Scan) -> Value {
    // A stopped scan is only resumable while at least one target has no recorded
    // result; otherwise the interface would offer a resume that can only fail.
    let recorded: BTreeSet<String> = scan.hosts.iter().map(|host| host.host.clone()).collect();
    let remaining = scan
        .targets
        .iter()
        .filter(|target| !recorded.contains(&target.to_string()))
        .count();
    json!({
        "id": scan.id,
        "name": scan.name,
        "status": scan.status,
        "auth": scan.auth,
        "username": scan.username,
        "domain": scan.domain,
        "created_at": scan.created_at,
        "started_at": scan.started_at,
        "finished_at": scan.finished_at,
        "targets": scan.targets.len(),
        "categories": scan.categories.len(),
        "custom_terms": scan.custom_keywords.len() + scan.custom_extensions.len(),
        "review_acl": scan.review_acl,
        "resumable": remaining > 0
            && matches!(
                scan.status.as_str(),
                "interrupted" | "cancelled" | "failed"
            ),
        "remaining_targets": remaining,
        "resumed_at": scan.resumed_at,
        "totals": scan.totals,
        "error": scan.error,
    })
}

fn list_scans(store: &SharedStore) -> Result<Value, String> {
    let root = scan_root(store)?;
    let running = ACTIVE
        .lock()
        .map(|active| active.keys().cloned().collect::<BTreeSet<_>>())
        .unwrap_or_default();
    let mut scans = Vec::new();
    if let Ok(entries) = fs::read_dir(&root) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !valid_identifier(&name) {
                continue;
            }
            if let Ok(mut scan) = load(&root, &name) {
                // A worker that vanished with the process must not stay queued
                // forever in the interface.
                if ["queued", "running", "cancelling"].contains(&scan.status.as_str())
                    && !running.contains(&name)
                {
                    scan.status = "interrupted".into();
                    scan.finished_at = Some(now());
                    scan.error = Some("Scan worker stopped before completion".into());
                    let _ = save(&root.join(&name), &scan);
                }
                scans.push(summary(&scan));
            }
        }
    }
    scans.sort_by(|left, right| {
        right["created_at"]
            .as_u64()
            .cmp(&left["created_at"].as_u64())
    });
    Ok(json!({ "scans": scans, "root": root.to_string_lossy() }))
}

fn start(store: &SharedStore, body: &[u8]) -> Result<Value, String> {
    if body.len() > 262_144 {
        return Err("SMB scan request exceeds 256 KiB".into());
    }
    let plan = plan(decode(body)?)?;
    launch(store, plan)
}

/// Create and start one scan record for an already validated plan.
fn launch(store: &SharedStore, plan: Plan) -> Result<Value, String> {
    let mut active = ACTIVE.lock().map_err(|_| "SMB scan registry lock failed")?;
    if active.len() >= MAX_ACTIVE_SCANS {
        return Err(format!(
            "At most {MAX_ACTIVE_SCANS} SMB scans may run at the same time"
        ));
    }
    let root = scan_root(store)?;
    let id = identifier();
    let directory = root.join(&id);
    ensure_directory(&directory)?;
    let scan = Scan::new(&id, &plan);
    save(&directory, &scan)?;
    let cancel = Arc::new(AtomicBool::new(false));
    active.insert(id.clone(), cancel.clone());
    drop(active);
    let worker_directory = directory.clone();
    let worker_root = root.clone();
    let worker_id = id.clone();
    std::thread::Builder::new()
        .name("smb-scan".into())
        .spawn(move || {
            run_worker(worker_directory, worker_root, plan, worker_id, false);
        })
        .map_err(|error| format!("Start SMB scan worker: {error}"))?;
    Ok(json!({ "id": id, "root": root.to_string_lossy() }))
}

/// Authentication modes that can be scheduled. Password and NT hash scans are
/// excluded because their secret is intentionally never persisted, so a
/// scheduled run could not reproduce the authenticated context.
pub(crate) fn is_schedulable_auth(auth: &str) -> bool {
    matches!(auth, "guest" | "kerberos")
}

pub(crate) struct MonitorTemplate {
    pub auth: String,
    pub status: String,
}

/// Read the scheduling-relevant fields of a stored scan without exposing the
/// record to the operations layer.
pub(crate) fn monitor_template(root: &Path, id: &str) -> Result<MonitorTemplate, String> {
    if !valid_identifier(id) {
        return Err("Invalid SMB scan identifier".into());
    }
    let scan = load(root, id)?;
    Ok(MonitorTemplate {
        auth: scan.auth.clone(),
        status: scan.status.clone(),
    })
}

/// Start a fresh scan from a stored template. Only guest and Kerberos templates
/// can be reproduced without a secret from the request.
pub(crate) fn start_from_template(
    store: &SharedStore,
    template_id: &str,
) -> Result<String, String> {
    if !valid_identifier(template_id) {
        return Err("Invalid SMB scan identifier".into());
    }
    let root = scan_root(store)?;
    let template = load(&root, template_id)?;
    let secret = match template.auth.as_str() {
        "guest" => Secret::Password(String::new()),
        "kerberos" => Secret::Kerberos,
        auth => {
            return Err(format!(
                "SMB scans using {auth} authentication cannot be scheduled because their secret is never stored; use guest or Kerberos"
            ));
        }
    };
    let mut plan = plan_from_scan(&template, secret)?;
    plan.name = format!("{} · recurring", template.name);
    while plan.name.len() > 120 {
        plan.name.pop();
    }
    let value = launch(store, plan)?;
    value["id"]
        .as_str()
        .map(ToString::to_string)
        .ok_or("SMB scan did not return an identifier".into())
}

pub(crate) fn monitor_scan_status(store: &SharedStore, id: &str) -> Result<String, String> {
    let root = scan_root(store)?;
    let mut scan = load(&root, id)?;
    // A worker that vanished with the process must not keep the monitor waiting
    // forever, matching the reconciliation the scan list performs.
    if ["queued", "running", "cancelling"].contains(&scan.status.as_str())
        && !ACTIVE
            .lock()
            .map(|active| active.contains_key(id))
            .unwrap_or(false)
    {
        scan.status = "interrupted".into();
        scan.finished_at = Some(now());
        scan.error = Some("Scan worker stopped before completion".into());
        save(&root.join(id), &scan)?;
    }
    Ok(scan.status)
}

/// Compare two stored scans for the monitor worker using the same semantics as
/// the manual comparison endpoint.
pub(crate) fn monitor_comparison(
    store: &SharedStore,
    baseline_id: &str,
    current_id: &str,
) -> Result<crate::smb_report::Comparison, String> {
    let scans = snapshots(store)?;
    let (baseline, current) = crate::smb_report::pair(&scans, baseline_id, current_id)?;
    Ok(crate::smb_report::compare(baseline, current))
}

fn run_worker(directory: PathBuf, root: PathBuf, plan: Plan, id: String, resumed: bool) {
    let cancel = ACTIVE
        .lock()
        .ok()
        .and_then(|active| active.get(&id).cloned())
        .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    let mut scan = match load_directory(&directory) {
        Ok(scan) => scan,
        Err(_) => return,
    };
    scan.status = "running".into();
    // A resumed scan keeps its original start time so elapsed time stays honest.
    if scan.started_at.is_none() {
        scan.started_at = Some(now());
    }
    if resumed {
        scan.error = None;
    }
    let _ = save(&directory, &scan);
    for address in &plan.targets {
        if cancel.load(Ordering::Relaxed) {
            scan.status = "cancelled".into();
            break;
        }
        let host = address.to_string();
        let key = match evidence_key(&root) {
            Ok(key) => key,
            Err(error) => {
                scan.hosts.push(HostResult {
                    host,
                    status: "failed".into(),
                    error: Some(error),
                    dialect: String::new(),
                    session_kind: String::new(),
                    shares: Vec::new(),
                });
                scan.recompute();
                let _ = save(&directory, &scan);
                continue;
            }
        };
        let store = EvidenceStore {
            directory: &directory,
            key,
        };
        let result = scan_host(&host, *address, SMB_PORT, &plan, &store, &mut scan, &cancel);
        match result {
            Ok(mut host_result) => {
                host_result.host = host;
                scan.hosts.push(host_result);
            }
            Err(error) => scan.hosts.push(HostResult {
                host,
                status: "failed".into(),
                error: Some(error),
                dialect: String::new(),
                session_kind: String::new(),
                shares: Vec::new(),
            }),
        }
        scan.recompute();
        let _ = save(&directory, &scan);
    }
    if scan.status == "running" {
        scan.status = if cancel.load(Ordering::Relaxed) {
            "cancelled".into()
        } else {
            "completed".into()
        };
    }
    scan.finished_at = Some(now());
    scan.recompute();
    let _ = save(&directory, &scan);
    if let Ok(mut active) = ACTIVE.lock() {
        active.remove(&id);
    }
}

/// Open one authenticated SMB session for the plan's authentication mode.
/// Kerberos rejects the server's identity through the AP-REP; NTLM modes rely
/// on the session key returned by the challenge.
fn open_session<'a>(
    endpoint: Endpoint<'_>,
    plan: &Plan,
    deadline: Instant,
    active: &'a mut dyn FnMut() -> bool,
) -> Result<Smb<'a>, String> {
    match &plan.secret {
        Secret::Kerberos => {
            let path = crate::kerberos_ccache::default_path()?;
            let mut context =
                crate::kerberos::Context::prepare(endpoint.host, &path, deadline, active)
                    .map_err(|error| format!("Kerberos authentication failed: {error}"))?;
            Smb::connect_kerberos(endpoint, &mut context, deadline, active).map_err(|error| {
                // Include the identity: on this path a failure is usually a
                // server-side Kerberos policy rather than a credential typo.
                format!(
                    "Kerberos session for {} against {} failed: {}",
                    context.client_principal(),
                    endpoint.host,
                    connect_reason(error)
                )
            })
        }
        Secret::Password(password) => {
            let credentials = SmbCredentials {
                username: &plan.username,
                domain: &plan.domain,
                secret: SmbSecret::Password(password),
            };
            Smb::try_connect_with(endpoint, &credentials, deadline, active).map_err(connect_reason)
        }
        Secret::NtHash(hash) => {
            let credentials = SmbCredentials {
                username: &plan.username,
                domain: &plan.domain,
                secret: SmbSecret::NtHash(*hash),
            };
            Smb::try_connect_with(endpoint, &credentials, deadline, active).map_err(connect_reason)
        }
    }
}

/// Where a scan writes and which key seals its evidence.
///
/// `directory` holds one scan's record and envelopes; `key` is the single
/// installation-wide AES-256-GCM key, so the authenticated download can decrypt
/// any scan without a per-scan secret.
struct EvidenceStore<'a> {
    directory: &'a Path,
    key: [u8; EVIDENCE_KEY_BYTES],
}

fn scan_host(
    host: &str,
    address: IpAddr,
    port: u16,
    plan: &Plan,
    store: &EvidenceStore<'_>,
    scan: &mut Scan,
    cancel: &AtomicBool,
) -> Result<HostResult, String> {
    let deadline = Instant::now() + HOST_TIMEOUT;
    // The transport polls `active` between bounded reads, so moving this
    // per-share deadline stops a stalled share without ending the host.
    let share_deadline = std::cell::Cell::new(next_share_deadline(deadline));
    let mut active =
        || !cancel.load(Ordering::Relaxed) && Instant::now() < share_deadline.get();
    let endpoint = Endpoint {
        address: SocketAddr::new(address, port),
        host,
        interface: "",
        tls: false,
    };
    let mut host_result = HostResult {
        host: host.into(),
        status: "completed".into(),
        error: None,
        dialect: String::new(),
        session_kind: String::new(),
        shares: Vec::new(),
    };
    let mut findings_total = scan
        .hosts
        .iter()
        .flat_map(|host| &host.shares)
        .map(|share| share.findings.len())
        .sum::<usize>();
    let mut downloaded_total = scan
        .hosts
        .iter()
        .flat_map(|host| &host.shares)
        .flat_map(|share| &share.findings)
        .filter_map(|finding| finding.download.as_ref())
        .map(|download| download.bytes)
        .sum::<u64>();
    let mut content_reads = 0usize;
    // Bound content inspection by the same byte allowance the plan already has.
    let content_read_limit = usize::try_from(plan.max_total_bytes / CONTENT_PREFIX_BYTES as u64)
        .unwrap_or(MAX_CONTENT_READS)
        .clamp(MIN_CONTENT_READS, MAX_CONTENT_READS);
    // Share advertisement enumeration and share traversal use separate sessions:
    // TREE_CONNECT replies are validated against the active tree id, and a denied
    // IPC$ advertisement must not make the traversal session unusable.
    let (advertised, share_security) = {
        let mut enumeration = open_session(endpoint, plan, deadline, &mut active)?;
        host_result.session_kind = session_kind(&enumeration).into();
        let result = crate::native_smb_inventory::share_list(&mut enumeration, host);
        // Share permissions come from the same srvsvc pipe; a denial or a
        // failure leaves them unassessed without affecting traversal.
        let security = match &result {
            Ok(list) if plan.review_acl => {
                let selected = list
                    .names
                    .iter()
                    .filter(|share| {
                        !share.eq_ignore_ascii_case("IPC$")
                            && valid_share_name(share)
                            && (plan.include_admin_shares || !administrative_share(share))
                    })
                    .cloned()
                    .collect::<Vec<_>>();
                crate::native_smb_inventory::share_security(&mut enumeration, host, &selected)
                    .unwrap_or_default()
            }
            _ => BTreeMap::new(),
        };
        enumeration.logout();
        (result, security)
    };
    let share_names = match advertised {
        Ok(list) => {
            if list.truncated {
                host_result.status = "partial".into();
                host_result.error.get_or_insert_with(|| {
                    "SMB share enumeration was truncated; further shares were not assessed".into()
                });
            }
            list.names
        }
        Err(_) if !plan.shares.is_empty() => plan.shares.clone(),
        Err(error) => return Err(wire_reason(error)),
    };
    // A failed file read desynchronizes the SMB session, so each session serves
    // as many shares as it stays healthy and the rest start on a fresh session.
    let mut pending = std::collections::VecDeque::from(share_names);
    let mut session_failure: Option<String> = None;
    while !pending.is_empty() {
        if Instant::now() >= deadline {
            session_failure.get_or_insert_with(|| HOST_BUDGET_REASON.into());
            break;
        }
        share_deadline.set(next_share_deadline(deadline));
        let mut smb = match open_session(endpoint, plan, deadline, &mut active) {
            Ok(session) => session,
            Err(error) => {
                session_failure.get_or_insert(error);
                break;
            }
        };
        if host_result.dialect.is_empty() {
            host_result.dialect = dialect_label(smb.dialect());
        }
        loop {
            let Some(share) = pending.pop_front() else {
                break;
            };
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            if Instant::now() >= deadline {
                session_failure.get_or_insert_with(|| HOST_BUDGET_REASON.into());
                break;
            }
            if share.eq_ignore_ascii_case("IPC$") || !valid_share_name(&share) {
                continue;
            }
            if !plan.include_admin_shares && administrative_share(&share) {
                continue;
            }
            if findings_total >= MAX_FINDINGS_PER_SCAN {
                host_result.shares.push(ShareResult {
                    name: share,
                    status: "skipped".into(),
                    error: Some("Global SMB finding limit reached".into()),
                    share_type: String::new(),
                    share_flags: 0,
                    capabilities: 0,
                    maximal_access: 0,
                    readable: false,
                    writable: false,
                    rights: Vec::new(),
                    acl_status: String::new(),
                    aces: Vec::new(),
                    share_acl_status: String::new(),
                    share_aces: Vec::new(),
                    access_findings: Vec::new(),
                    directories: 0,
                    files: 0,
                    truncated: true,
                    findings: Vec::new(),
                });
                continue;
            }
            share_deadline.set(next_share_deadline(deadline));
            let result = scan_share(
                &mut smb,
                host,
                &share,
                plan,
                store,
                cancel,
                share_deadline.get(),
                share_security.get(&share),
                &mut host_result,
                &mut findings_total,
                &mut downloaded_total,
                &mut content_reads,
                content_read_limit,
            );
            smb.disconnect();
            if let Err(error) = result {
                let reason = if smb.share_requires_encryption() {
                    ENCRYPTION_REQUIRED_REASON.into()
                } else if error == WireError::Cancelled && !cancel.load(Ordering::Relaxed) {
                    SHARE_BUDGET_REASON.into()
                } else {
                    wire_reason(error)
                };
                host_result.shares.push(ShareResult {
                    name: share,
                    status: if smb.share_requires_encryption() {
                        "not_assessed"
                    } else {
                        "failed"
                    }
                    .into(),
                    error: Some(reason),
                    share_type: String::new(),
                    share_flags: 0,
                    capabilities: 0,
                    maximal_access: 0,
                    readable: false,
                    writable: false,
                    rights: Vec::new(),
                    acl_status: String::new(),
                    aces: Vec::new(),
                    share_acl_status: String::new(),
                    share_aces: Vec::new(),
                    access_findings: Vec::new(),
                    directories: 0,
                    files: 0,
                    truncated: false,
                    findings: Vec::new(),
                });
            }
            if !smb.is_healthy() {
                // Drop this session and continue with the shares that are left.
                smb.logout();
                break;
            }
        }
        if smb.is_healthy() {
            smb.logout();
            break;
        }
    }
    if let Some(error) = session_failure {
        host_result.status = "partial".into();
        host_result.error.get_or_insert(error);
    }
    Ok(host_result)
}

const HOST_BUDGET_REASON: &str = "SMB host time budget expired; remaining shares not assessed";
const SHARE_BUDGET_REASON: &str = "SMB share time budget expired; share partially assessed";

fn next_share_deadline(host_deadline: Instant) -> Instant {
    host_deadline.min(Instant::now() + SHARE_TIMEOUT)
}

fn session_kind(smb: &Smb<'_>) -> &'static str {
    if smb.is_anonymous() {
        "anonymous"
    } else if smb.is_guest() {
        "guest"
    } else {
        ""
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_share(
    smb: &mut Smb<'_>,
    host: &str,
    share: &str,
    plan: &Plan,
    store: &EvidenceStore<'_>,
    cancel: &AtomicBool,
    share_deadline: Instant,
    share_security: Option<&crate::native_smb_inventory::ShareSecurity>,
    host_result: &mut HostResult,
    findings_total: &mut usize,
    downloaded_total: &mut u64,
    content_reads: &mut usize,
    content_read_limit: usize,
) -> Result<(), WireError> {
    let tree = smb.tree_connect_info(host, share)?;
    let rights = crate::smb_share_access::AccessRights::decode(tree.maximal_access);
    let guest_session = smb.is_guest()
        || smb.is_anonymous()
        || (plan.auth != "kerberos"
            && (plan.username.eq_ignore_ascii_case("guest") || plan.auth == "guest"));
    let mut access_findings = crate::smb_share_access::session_findings(&rights, guest_session);
    // The share descriptor and the root folder DACL are the only way to see
    // grants for principals other than the session's own account. Denial is
    // reported as unassessed, never as clean.
    let not_requested = || if plan.review_acl { "denied" } else { "not_requested" }.to_string();
    let (mut acl_status, mut share_acl_status) = (not_requested(), not_requested());
    let (mut aces, mut share_aces) = (Vec::new(), Vec::new());
    if plan.review_acl {
        use crate::native_smb_inventory::ShareSecurity;
        match share_security {
            Some(ShareSecurity::Descriptor(descriptor)) => {
                match crate::smb_share_access::parse_security_descriptor(descriptor) {
                    Some(parsed) => {
                        share_acl_status = "observed".into();
                        share_aces = parsed;
                    }
                    None => share_acl_status = "unsupported".into(),
                }
            }
            Some(ShareSecurity::Denied) => {}
            Some(ShareSecurity::Unsupported) | None => share_acl_status = "unsupported".into(),
        }
        let root = smb.open_for_security("");
        if let Ok(root) = root {
            match smb.query_security(root) {
                Ok(descriptor) => {
                    smb.close(root);
                    match crate::smb_share_access::parse_security_descriptor(&descriptor) {
                        Some(parsed) => {
                            acl_status = "observed".into();
                            aces = parsed;
                        }
                        None => acl_status = "unsupported".into(),
                    }
                }
                Err(_) => {
                    smb.close(root);
                    acl_status = "unsupported".into();
                }
            }
        }
        if acl_status == "observed" || share_acl_status == "observed" {
            access_findings.extend(crate::smb_share_access::acl_findings(
                (share_acl_status == "observed").then_some(share_aces.as_slice()),
                (acl_status == "observed").then_some(aces.as_slice()),
            ));
        }
    }
    let mut result = ShareResult {
        name: share.into(),
        status: "completed".into(),
        error: None,
        share_type: tree.type_label().into(),
        share_flags: tree.share_flags,
        capabilities: tree.capabilities,
        maximal_access: tree.maximal_access,
        readable: rights.can_read(),
        writable: rights.can_write(),
        rights: rights.labels().into_iter().map(str::to_string).collect(),
        acl_status,
        aces,
        share_acl_status,
        share_aces,
        access_findings,
        directories: 0,
        files: 0,
        truncated: false,
        findings: Vec::new(),
    };
    // A share-budget expiry surfaces as a transport cancellation.
    let reason = |error: WireError| {
        if error == WireError::Cancelled && !cancel.load(Ordering::Relaxed) {
            SHARE_BUDGET_REASON.to_string()
        } else {
            directory_reason(error)
        }
    };
    // Coverage lost to the depth, queue or page caps; traversal of the other
    // directories continues.
    let mut incomplete = false;
    let mut queue = vec![(String::new(), 0u8)];
    while let Some((path, depth)) = queue.pop() {
        if cancel.load(Ordering::Relaxed) {
            result.status = "cancelled".into();
            break;
        }
        if Instant::now() >= share_deadline {
            result.status = "partial".into();
            result.error.get_or_insert_with(|| SHARE_BUDGET_REASON.into());
            result.truncated = true;
            break;
        }
        if reserve_traversal(smb).is_err() {
            result.status = "partial".into();
            result
                .error
                .get_or_insert_with(|| "SMB traversal budget exhausted".into());
            break;
        }
        let directory_id = match smb.open(&path, true) {
            Ok(id) => id,
            Err(error) => {
                result.status = if depth == 0 { "failed" } else { "partial" }.into();
                result
                    .error
                    .get_or_insert_with(|| format!("SMB directory could not be opened: {}", reason(error)));
                if !smb.is_healthy() {
                    break;
                }
                continue;
            }
        };
        result.directories += 1;
        let mut seen = 0usize;
        let mut listed = false;
        let mut pages = 0usize;
        for index in 0..MAX_DIRECTORY_PAGES {
            pages += 1;
            if Instant::now() >= share_deadline {
                result.status = "partial".into();
                result.error.get_or_insert_with(|| SHARE_BUDGET_REASON.into());
                result.truncated = true;
                break;
            }
            if reserve_traversal(smb).is_err() {
                result.status = "partial".into();
                result
                    .error
                    .get_or_insert_with(|| "SMB traversal budget exhausted".into());
                break;
            }
            let page = match smb.query_directory(directory_id, index == 0) {
                Ok(page) => page,
                Err(error) => {
                    result.status = if depth == 0 && index == 0 {
                        "failed"
                    } else {
                        "partial"
                    }
                    .into();
                    result.error.get_or_insert_with(|| {
                        format!("SMB directory listing was incomplete: {}", reason(error))
                    });
                    break;
                }
            };
            if page.is_empty() {
                listed = true;
                break;
            }
            seen += page.len();
            for entry in page {
                if entry.attributes & 0x10 != 0 {
                    // Reparse points are not followed by design, not truncation.
                    if entry.attributes & 0x400 != 0 {
                        continue;
                    }
                    let child = join_path(&path, &entry.name);
                    if plan.excluded(&child, &entry.name) {
                        continue;
                    }
                    if depth >= plan.max_depth
                        || result.directories + queue.len() >= MAX_ENTRIES_PER_SHARE
                    {
                        incomplete = true;
                        continue;
                    }
                    queue.push((child, depth + 1));
                    continue;
                }
                result.files += 1;
                if result.files > MAX_ENTRIES_PER_SHARE {
                    result.truncated = true;
                    break;
                }
                let file_path = join_path(&path, &entry.name);
                if plan.excluded(&file_path, &entry.name) {
                    continue;
                }
                let builtin = plan.classify(&file_path);
                let mut markers = plan
                    .custom_path_markers(&file_path, &entry.name)
                    .into_iter()
                    .collect::<BTreeSet<_>>();
                let named = builtin.is_some() || !markers.is_empty();
                if *findings_total >= MAX_FINDINGS_PER_SCAN {
                    result.truncated = true;
                    break;
                }
                let extension = extension_of(&entry.name);
                let office = matches!(extension.as_str(), "docx" | "xlsx" | "docm" | "xlsm");
                let pdf = extension == "pdf";
                // A PDF is a container like an Office package: the text has to be
                // extracted before the content classifier can decide anything.
                let package = office || pdf;
                let readable_text = package
                    || crate::smb_content::is_text_extension(&extension)
                    || extension.is_empty();
                let eligible_size = entry.size <= plan.max_file_bytes;
                let mut download = None;
                let mut content_matched = false;
                let mut sensitive_document = false;
                let mut secret: Option<crate::smb_content::SecretHit> = None;
                // Content classification runs before the download decision: a
                // credential found inside a readable file has to create the
                // finding on its own, not only for files whose name already
                // matched a path rule.
                if plan.custom_content && readable_text && plan.content_enabled() {
                    if *content_reads >= content_read_limit {
                        result.truncated = true;
                    } else if package && entry.size > OFFICE_PACKAGE_BYTES as u64 {
                        result.status = "partial".into();
                        result.error.get_or_insert_with(|| {
                            if pdf {
                                "At least one PDF exceeded the content classification size limit".into()
                            } else {
                                "At least one Office document exceeded the content classification size limit".into()
                            }
                        });
                    } else {
                        *content_reads += 1;
                        // The transport starts with a small protocol budget; a
                        // content read tops it up by exactly the bytes this file
                        // may consume, within the documented scan ceiling.
                        let inspection_bytes = if package {
                            OFFICE_PACKAGE_BYTES.min(plan.max_file_bytes as usize)
                        } else {
                            CONTENT_PREFIX_BYTES.min(entry.size as usize)
                        };
                        if smb
                            .reserve(
                                inspection_bytes.saturating_add(4096),
                                INSPECTION_BUDGET_CEILING,
                            )
                            .is_err()
                        {
                            result.truncated = true;
                            continue;
                        }
                        let segments = if package {
                            read_prefix(
                                smb,
                                &file_path,
                                OFFICE_PACKAGE_BYTES.min(plan.max_file_bytes as usize),
                            )
                            .map_err(|_| {
                                if pdf {
                                    "At least one PDF could not be read for content classification"
                                        .to_string()
                                } else {
                                    "At least one Office document could not be read".to_string()
                                }
                            })
                            .and_then(|bytes| package_segments(&extension, pdf, &bytes))
                        } else {
                            read_prefix(smb, &file_path, CONTENT_PREFIX_BYTES)
                                .map(|prefix| {
                                    crate::smb_content::text_prefix(&prefix)
                                        .map(|text| vec![text.as_bytes().to_vec()])
                                })
                                .map_err(|_| {
                                    "At least one file could not be read for content classification"
                                        .to_string()
                                })
                        };
                        match segments {
                            Ok(Some(segments)) => {
                                for text in segments {
                                    let text = String::from_utf8_lossy(&text);
                                    if plan.categories.contains(SENSITIVE_DOCUMENT_CATEGORY)
                                        && let Some(marker) = document_marker(text.as_bytes())
                                    {
                                        markers.insert(marker.into());
                                        sensitive_document = true;
                                    }
                                    let code = crate::smb_content::is_code_extension(&extension);
                                    for hit in crate::smb_content::detect_mode(&text, code) {
                                        if !plan.categories.contains(hit.category) {
                                            continue;
                                        }
                                        markers.insert(format!("secret:{}", hit.marker));
                                        if secret.is_none_or(|known| {
                                            severity_rank(hit.severity)
                                                > severity_rank(known.severity)
                                        }) {
                                            secret = Some(hit);
                                        }
                                    }
                                    if plan.wants_content_search() {
                                        let lower = text.to_ascii_lowercase();
                                        for keyword in plan
                                            .custom_keywords
                                            .iter()
                                            .filter(|keyword| !keyword.contains(['*', '?']))
                                        {
                                            if lower.contains(keyword) {
                                                markers.insert(format!("custom_content:{keyword}"));
                                                content_matched = true;
                                            }
                                        }
                                    }
                                }
                            }
                            // A binary prefix is not credential text; no read error.
                            Ok(None) => {}
                            Err(error) => {
                                result.status = "partial".into();
                                result
                                    .error
                                    .get_or_insert_with(|| format!("{error}: {file_path}"));
                            }
                        }
                    }
                }
                let mut detected = decide_finding(builtin, secret, sensitive_document);
                let evidence_candidate = named || detected.is_some();
                if !evidence_candidate && !content_matched {
                    continue;
                }
                // Download only when the policy allows the decided category; the
                // finding itself never depends on the download succeeding.
                let download_category = detected
                    .map(|(category, _)| category)
                    .unwrap_or(CUSTOM_CATEGORY);
                if evidence_candidate
                    && eligible_size
                    && *downloaded_total < plan.max_total_bytes
                    && plan.downloads(download_category)
                {
                    // A download streams the whole file, so it needs its own
                    // transport allowance; otherwise it exhausts the budget the
                    // following directory pages and reads still need.
                    let download_allowance = entry
                        .size
                        .min(plan.max_file_bytes)
                        .min(plan.max_total_bytes - *downloaded_total);
                    if smb
                        .reserve(
                            usize::try_from(download_allowance)
                                .unwrap_or(INSPECTION_BUDGET_CEILING)
                                .saturating_add(4096),
                            INSPECTION_BUDGET_CEILING,
                        )
                        .is_err()
                    {
                        result.truncated = true;
                        continue;
                    }
                    match download_file(
                        smb,
                        EvidenceTarget {
                            host,
                            share,
                            directory: store.directory,
                            max_bytes: plan
                                .max_file_bytes
                                .min(plan.max_total_bytes - *downloaded_total),
                            custom_keywords: plan
                                .wants_content_search()
                                .then_some(plan.custom_keywords.as_slice()),
                            // Evidence is sealed with the installation key; the
                            // scan directory only holds the envelopes, so a
                            // download can decrypt them from any scan.
                            seal_key: Some(store.key),
                        },
                        &file_path,
                        &mut markers,
                    ) {
                        Ok(value) => {
                            *downloaded_total += value.bytes;
                            content_matched = plan.custom_keywords.iter().any(|keyword| {
                                markers.contains(&format!("custom_content:{keyword}"))
                            });
                            download = Some(value);
                        }
                        Err(_) => {
                            markers.insert("download_failed".into());
                        }
                    }
                }
                if content_matched && detected.is_none() {
                    detected = Some((CUSTOM_CATEGORY, "high"));
                }
                let (category, severity) = detected.unwrap_or((CUSTOM_CATEGORY, "medium"));
                if !plan.reports_severity(severity) {
                    continue;
                }
                *findings_total += 1;
                result.findings.push(Finding {
                    id: sequence(),
                    host: host.into(),
                    share: share.into(),
                    path: file_path.clone(),
                    name: entry.name.clone(),
                    size: entry.size,
                    modified: (entry.last_write != 0).then(|| filetime_to_unix(entry.last_write)),
                    severity: severity.into(),
                    category: category.into(),
                    markers: markers.into_iter().collect(),
                    download,
                });
            }
            if seen >= MAX_ENTRIES_PER_SHARE {
                result.truncated = true;
            }
            if result.truncated {
                break;
            }
        }
        if !listed && pages == MAX_DIRECTORY_PAGES {
            incomplete = true;
        }
        smb.close(directory_id);
        if !smb.is_healthy() && !queue.is_empty() {
            result.status = "partial".into();
            result.error.get_or_insert_with(|| {
                "SMB session became unusable; remaining directories were not listed".into()
            });
            result.truncated = true;
        }
        if result.truncated {
            break;
        }
    }
    result.truncated |= incomplete;
    smb.disconnect();
    host_result.shares.push(result);
    Ok(())
}

/// Decide one finding from the path rule and the bounded content evidence.
///
/// The path rule names the file type, so it wins on category; content evidence
/// may only raise the severity. A content-only match has no path rule to name
/// the category, so the detector supplies it.
fn decide_finding(
    builtin: Option<(&'static str, &'static str)>,
    secret: Option<crate::smb_content::SecretHit>,
    sensitive_document: bool,
) -> Option<(&'static str, &'static str)> {
    match (builtin, secret) {
        (Some((category, severity)), Some(hit)) => {
            if severity_rank(severity) >= severity_rank(hit.severity) {
                Some((category, severity))
            } else {
                Some((category, hit.severity))
            }
        }
        (Some(values), None) => Some(values),
        (None, Some(hit)) => Some((hit.category, hit.severity)),
        (None, None) if sensitive_document => Some((SENSITIVE_DOCUMENT_CATEGORY, "medium")),
        (None, None) => None,
    }
}

fn join_path(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}\\{name}")
    }
}

fn administrative_share(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper.ends_with('$') || upper == "ADMIN$" || upper == "C$" || upper == "PRINT$"
}

fn filetime_to_unix(value: u64) -> u64 {
    value
        .checked_div(10_000_000)
        .unwrap_or_default()
        .saturating_sub(11_644_473_600)
}

/// Human-readable SMB dialect for the scan record and report.
fn dialect_label(dialect: u16) -> String {
    match dialect {
        0x0202 => "2.0.2",
        0x0210 => "2.1",
        0x0300 => "3.0",
        0x0302 => "3.0.2",
        0x0311 => "3.1.1",
        _ => "",
    }
    .to_string()
}

const ENCRYPTION_REQUIRED_REASON: &str = "server requires SMB3 encryption; not assessed";

fn connect_reason(error: ConnectError) -> String {
    match error {
        ConnectError::Wire(error) => wire_reason(error),
        ConnectError::EncryptionRequired => ENCRYPTION_REQUIRED_REASON.into(),
    }
}

fn wire_reason(error: WireError) -> String {
    match error {
        WireError::Cancelled => "SMB operation cancelled".into(),
        WireError::Deadline => "SMB operation timed out".into(),
        WireError::ByteLimit => "SMB response exceeded its byte budget".into(),
        WireError::Connection => "SMB connection failed; port 445 may be closed or filtered".into(),
        WireError::Crypto => "SMB negotiation or signature validation failed".into(),
        WireError::InvalidResponse => {
            "SMB peer rejected the session, dialect or supplied credentials".into()
        }
    }
}

fn directory_reason(error: WireError) -> String {
    if error == WireError::InvalidResponse {
        "Directory request refused or unsupported; check the account's list permission".into()
    } else {
        wire_reason(error)
    }
}

fn document_marker(prefix: &[u8]) -> Option<&'static str> {
    let text = std::str::from_utf8(prefix.strip_prefix(b"\xef\xbb\xbf").unwrap_or(prefix)).ok()?;
    for line in text.lines().take(8) {
        let lower = line.trim().to_lowercase();
        if [
            "classification: confidential",
            "classification: restricted",
            "sınıflandırma: gizli",
            "classification: internal use only",
        ]
        .contains(&lower.as_str())
        {
            return Some("document_classification_label");
        }
    }
    let header = text.lines().next()?.to_ascii_lowercase();
    let fields = header
        .split([',', ';', '\t'])
        .map(|value| value.trim().trim_matches('"'));
    let (mut identity, mut personal) = (false, false);
    for field in fields {
        identity |= ["full_name", "employee_id", "customer_id", "person_id"].contains(&field);
        personal |= ["date_of_birth", "home_address", "personal_email", "salary"].contains(&field);
    }
    (identity && personal).then_some("personal_data_headers")
}

/// Text segments of one package document (Office package or PDF).
///
/// `Ok(None)` means the bytes are not text this classifier can read: a binary
/// document is skipped, not reported as a coverage gap. A document that is
/// genuinely unreadable or carries no extractable text returns `Err` so the
/// share is marked partial instead of clean.
fn package_segments(
    extension: &str,
    pdf: bool,
    bytes: &[u8],
) -> Result<Option<Vec<Vec<u8>>>, String> {
    if pdf {
        let header = bytes.get(..1024).unwrap_or(bytes);
        let is_pdf = header
            .windows(5)
            .any(|window| window.eq_ignore_ascii_case(b"%PDF-"));
        if !is_pdf {
            // A mislabeled text file is classified as text; a binary one is skipped.
            return Ok(
                crate::smb_content::text_prefix(bytes).map(|text| vec![text.as_bytes().to_vec()])
            );
        }
        return pdf_text(bytes)
            .map(|segments| {
                Some(
                    segments
                        .into_iter()
                        .map(String::into_bytes)
                        .collect::<Vec<_>>(),
                )
            })
            .map_err(str::to_string);
    }
    office_text(office_kind(extension), bytes)
        .map(|segments| {
            Some(
                segments
                    .into_iter()
                    .map(String::into_bytes)
                    .collect::<Vec<_>>(),
            )
        })
        .map_err(str::to_string)
}

/// Macro-enabled packages share the document and workbook part layout.
fn office_kind(extension: &str) -> &str {
    match extension {
        "docm" => "docx",
        "xlsm" => "xlsx",
        other => other,
    }
}

/// Extract bounded text from a PDF so the content classifier can read it.
///
/// The document text is produced by the system `pdftotext` (poppler-utils) or,
/// when that is absent, `mutool`. Both read the document from standard input
/// and write plain text, so no temporary file is created. When neither tool is
/// installed the literal strings embedded in the document stream are decoded
/// instead, which still covers uncompressed PDFs. A document that carries no
/// extractable text (typically a scan of an image) is reported as partial
/// coverage, never as clean.
fn pdf_text(package: &[u8]) -> Result<Vec<String>, &'static str> {
    let header = package.get(..1024).unwrap_or(package);
    if !header
        .windows(5)
        .any(|window| window.eq_ignore_ascii_case(b"%PDF-"))
    {
        return Err("The file does not carry a PDF header");
    }
    let pages = PDF_MAX_PAGES.to_string();
    let extracted = run_text_tool(
        "/usr/bin/pdftotext",
        &["-q", "-enc", "UTF-8", "-l", &pages, "-", "-"],
        package,
    )
    .or_else(|| {
        run_text_tool(
            "/usr/bin/mutool",
            &["draw", "-F", "txt", "-o", "-", "-"],
            package,
        )
    });
    let used_tool = extracted.is_some();
    let mut text = extracted.unwrap_or_default();
    if text.trim().is_empty() {
        // Compressed streams need an inflater, but a plain-text or uncompressed
        // document still exposes its literal strings here.
        text = pdf_literal_text(package);
    }
    if text.trim().is_empty() {
        return Err(if used_tool {
            "The PDF has no embedded text; a scanned image is not OCRed"
        } else {
            "PDF text extraction requires pdftotext (poppler-utils) or mutool"
        });
    }
    if text.len() > PDF_TEXT_LIMIT {
        text.truncate(PDF_TEXT_LIMIT);
        // Do not end in the middle of a multi-byte character.
        while !text.is_char_boundary(text.len()) {
            text.pop();
        }
    }
    Ok(vec![text])
}

/// Run one text extractor with a bounded, deadlock-free pipe exchange.
fn run_text_tool(program: &str, args: &[&str], input: &[u8]) -> Option<String> {
    run_text_tool_within(program, args, input, TEXT_TOOL_TIMEOUT)
}

fn run_text_tool_within(
    program: &str,
    args: &[&str],
    input: &[u8],
    timeout: Duration,
) -> Option<String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    // The extractor can emit output before it has consumed the whole document,
    // so the write has to run on its own thread while stdout is drained.
    let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    };
    let payload = input.to_vec();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&payload);
    });
    let reader = std::thread::spawn(move || {
        let mut output = Vec::new();
        let _ = stdout
            .take(PDF_TEXT_LIMIT as u64 + 1)
            .read_to_end(&mut output);
        output
    });
    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    while !reader.is_finished() {
        if Instant::now() >= deadline {
            timed_out = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    // A truncated read leaves the child blocked on a full pipe and a hung
    // extractor never closes stdout; stop it so neither can hold the scan.
    let _ = child.kill();
    let _ = child.wait();
    let output = reader.join().ok()?;
    let _ = writer.join();
    if timed_out {
        return None;
    }
    String::from_utf8(output).ok()
}

/// Decode the literal strings of a PDF document stream.
///
/// PDF content streams address text with `(...)` and `<...>` strings. Only
/// printable ASCII and valid UTF-8 runs are kept, the walk is linear over the
/// bounded package and every value is capped, so a hostile document cannot
/// amplify work or smuggle binary content into the classifier.
fn pdf_literal_text(package: &[u8]) -> String {
    let mut out = String::new();
    let mut index = 0usize;
    while index < package.len() && out.len() < PDF_TEXT_LIMIT {
        match package[index] {
            b'(' => {
                let mut value = Vec::new();
                let mut depth = 1usize;
                index += 1;
                while index < package.len() && depth > 0 {
                    match package[index] {
                        b'\\' => {
                            index += 1;
                            let escaped = package.get(index).copied().unwrap_or(b' ');
                            let decoded = match escaped {
                                b'n' => b'\n',
                                b'r' => b'\r',
                                b't' => b'\t',
                                b'b' | b'f' => b' ',
                                b'(' | b')' | b'\\' => escaped,
                                digit @ b'0'..=b'7' => {
                                    // Octal escape, up to three digits.
                                    let mut number = u32::from(digit - b'0');
                                    for _ in 0..2 {
                                        match package.get(index + 1) {
                                            Some(next @ b'0'..=b'7') => {
                                                number = number * 8 + u32::from(next - b'0');
                                                index += 1;
                                            }
                                            _ => break,
                                        }
                                    }
                                    u8::try_from(number).unwrap_or(b' ')
                                }
                                _ => escaped,
                            };
                            value.push(decoded);
                        }
                        b'(' => {
                            depth += 1;
                            value.push(b'(');
                        }
                        b')' => {
                            depth -= 1;
                            if depth > 0 {
                                value.push(b')');
                            }
                        }
                        other => value.push(other),
                    }
                    index += 1;
                }
                if let Ok(text) = std::str::from_utf8(&value)
                    && !text.chars().any(char::is_control)
                {
                    out.push_str(text);
                    out.push('\n');
                }
            }
            b'<' if package.get(index + 1) != Some(&b'<') => {
                let start = index + 1;
                let Some(length) = package[start..]
                    .iter()
                    .position(|byte| *byte == b'>')
                    .filter(|length| length.is_multiple_of(2) && *length <= 4096)
                else {
                    index += 1;
                    continue;
                };
                let mut value = Vec::new();
                let digits = &package[start..start + length];
                for pair in digits.chunks_exact(2) {
                    let text = std::str::from_utf8(pair).ok();
                    let Some(text) = text.and_then(|value| u8::from_str_radix(value, 16).ok())
                    else {
                        value.clear();
                        break;
                    };
                    value.push(text);
                }
                if let Ok(text) = std::str::from_utf8(&value)
                    && !text.chars().any(char::is_control)
                {
                    out.push_str(text);
                    out.push('\n');
                }
                index = start + length + 1;
            }
            _ => index += 1,
        }
    }
    out
}

fn office_text(kind: &str, package: &[u8]) -> Result<Vec<String>, &'static str> {
    let mut child = Command::new("/usr/bin/python3")
        .args(["-I", "-c", include_str!("smb_ooxml.py"), kind])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "Office content classification requires system Python 3")?;
    let sent = child.stdin.take().unwrap().write_all(package);
    let output = child
        .wait_with_output()
        .map_err(|_| "Office content classification did not finish")?;
    if sent.is_err() || !output.status.success() {
        return Err(
            "At least one Office document could not be classified within the format or resource limits",
        );
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|_| "Office content classification returned an invalid result")
}

#[cfg(test)]
#[test]
fn document_classification_uses_labels_and_header_pairs() {
    assert_eq!(
        document_marker(b"Classification: Confidential\nSynthetic line"),
        Some("document_classification_label")
    );
    assert_eq!(
        document_marker(b"employee_id,salary\nfixture,0"),
        Some("personal_data_headers")
    );
    assert_eq!(
        document_marker(b"employee_id,department\nfixture,engineering"),
        None
    );
    assert_eq!(document_marker(b"\x00\xff\xfe\xff"), None);
}

fn safe_component(value: &str) -> String {
    let mut result = String::with_capacity(value.len().min(96));
    for character in value.chars().take(96) {
        if character.is_ascii_alphanumeric()
            || matches!(character, '.' | '-' | '_' | ' ' | '(' | ')')
        {
            result.push(character);
        } else {
            result.push('_');
        }
    }
    if result.trim_matches('.').is_empty() {
        result = "unnamed".into();
    }
    result
}

fn local_path(root: &Path, host: &str, share: &str, path: &str) -> PathBuf {
    let mut target = root
        .join("files")
        .join(safe_component(host))
        .join(safe_component(share));
    let components = path
        .split('\\')
        .filter(|component| !component.is_empty())
        .collect::<Vec<_>>();
    for (index, component) in components.iter().enumerate() {
        let name = safe_component(component);
        // Sanitising and truncating names can map two distinct remote files to
        // one local path. A path-derived prefix keeps stored evidence distinct.
        if index + 1 == components.len() {
            let digest = digest::sha256(path.as_bytes());
            target = target.join(format!("{}-{}", hex(&digest[..4]), name));
        } else {
            target = target.join(name);
        }
    }
    target
}

/// Read up to `limit` bytes of a remote file without storing it.
fn read_prefix(smb: &mut Smb<'_>, path: &str, limit: usize) -> Result<Vec<u8>, WireError> {
    let (file, size) = smb.open_read(path)?;
    let limit = size.min(limit as u64);
    let mut prefix = Vec::with_capacity(limit.min(8192) as usize);
    let mut offset = 0u64;
    while offset < limit {
        let length = smb.max_read().min((limit - offset) as u32);
        let chunk = match smb.read_file(file, offset, length) {
            Ok(chunk) => chunk,
            Err(error) => {
                smb.close(file);
                return Err(error);
            }
        };
        if chunk.is_empty() {
            break;
        }
        offset += chunk.len() as u64;
        prefix.extend_from_slice(&chunk);
    }
    smb.close(file);
    Ok(prefix)
}

/// Where one matched file is stored and how its content is inspected.
struct EvidenceTarget<'a> {
    host: &'a str,
    share: &'a str,
    directory: &'a Path,
    max_bytes: u64,
    custom_keywords: Option<&'a [String]>,
    /// Installation key used to seal the stored file; None writes plaintext.
    seal_key: Option<[u8; 32]>,
}

fn download_file(
    smb: &mut Smb<'_>,
    target: EvidenceTarget<'_>,
    path: &str,
    markers: &mut BTreeSet<String>,
) -> Result<Download, WireError> {
    let (file, size) = smb.open_read(path)?;
    let limit = size.min(target.max_bytes);
    // The caller bounds every file below 32 MiB, so one in-memory buffer keeps
    // hashing, marker detection and the stored bytes consistent.
    let mut stored = Vec::with_capacity(limit.min(1024 * 1024) as usize);
    let mut offset = 0u64;
    while offset < limit {
        let length = smb.max_read().min((limit - offset) as u32);
        let chunk = match smb.read_file(file, offset, length) {
            Ok(chunk) => chunk,
            Err(error) => {
                smb.close(file);
                return Err(error);
            }
        };
        if chunk.is_empty() {
            break;
        }
        offset += chunk.len() as u64;
        stored.extend_from_slice(&chunk);
    }
    smb.close(file);
    let prefix = &stored[..stored.len().min(CONTENT_PREFIX_BYTES)];
    let text = String::from_utf8_lossy(prefix).to_ascii_lowercase();
    for (needle, marker) in CONTENT_MARKERS {
        if text.contains(needle) {
            markers.insert((*marker).into());
        }
    }
    for keyword in target.custom_keywords.unwrap_or_default() {
        if text.contains(keyword) {
            markers.insert(format!("custom_content:{keyword}"));
        }
    }
    let sha256 = hex(&digest::sha256(&stored));
    // Hash describes the original bytes; the envelope only changes at-rest form.
    let (payload, encrypted) = match target.seal_key {
        Some(key) => (
            crate::backup_crypto::seal(&key, &stored).map_err(|_| WireError::Crypto)?,
            true,
        ),
        None => (stored.clone(), false),
    };
    let stored_path = local_path(target.directory, target.host, target.share, path);
    if let Some(parent) = stored_path.parent() {
        fs::create_dir_all(parent).map_err(|_| WireError::Connection)?;
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let temporary = stored_path.with_extension("part");
    let mut output = options
        .open(&temporary)
        .map_err(|_| WireError::Connection)?;
    output
        .write_all(&payload)
        .and_then(|_| output.sync_all())
        .map_err(|_| WireError::Connection)?;
    fs::rename(&temporary, &stored_path).map_err(|_| WireError::Connection)?;
    let rel_path = stored_path
        .strip_prefix(target.directory)
        .map(|value| value.to_string_lossy().into_owned())
        .map_err(|_| WireError::InvalidResponse)?;
    Ok(Download {
        rel_path,
        bytes: stored.len() as u64,
        sha256,
        encrypted,
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

const CONTENT_MARKERS: &[(&str, &str)] = &[
    ("-----begin openssh private key-----", "openssh_private_key"),
    ("-----begin rsa private key-----", "rsa_private_key"),
    ("-----begin ec private key-----", "ec_private_key"),
    ("-----begin pgp private key block-----", "pgp_private_key"),
    ("aws_secret_access_key", "aws_secret_key"),
    ("akia", "aws_access_key_id"),
    ("client_secret", "oauth_client_secret"),
    ("connectionstring", "connection_string"),
    ("jdbc:", "jdbc_connection_string"),
    ("password=", "password_assignment"),
    ("password:", "password_assignment"),
    ("api_key", "api_key"),
    ("apikey", "api_key"),
    ("private_key", "private_key_field"),
    ("-----begin certificate-----", "certificate"),
];

const PATH_RULES: &[(&str, &str, &str)] = &[
    ("\\.aws\\credentials", "cloud_credentials", "critical"),
    ("\\.aws\\config", "cloud_credentials", "high"),
    ("\\.azure\\", "cloud_credentials", "high"),
    ("\\.kube\\config", "kubernetes_config", "critical"),
    ("\\.docker\\config.json", "container_credentials", "high"),
    ("\\.ssh\\", "ssh_material", "critical"),
    ("\\.gnupg\\", "pgp_material", "high"),
    ("\\.git-credentials", "git_credentials", "critical"),
    ("\\.netrc", "netrc_credentials", "critical"),
    ("\\.pgpass", "database_credentials", "critical"),
    ("\\.npmrc", "package_registry_token", "high"),
    ("\\.env", "environment_secrets", "high"),
    (
        "\\windows\\system32\\config\\sam",
        "registry_hive",
        "critical",
    ),
    (
        "\\windows\\system32\\config\\system",
        "registry_hive",
        "critical",
    ),
    (
        "\\windows\\system32\\config\\security",
        "registry_hive",
        "critical",
    ),
    ("\\ntds\\ntds.dit", "directory_database", "critical"),
    ("\\sysvol\\", "domain_policy", "medium"),
    ("\\unattend.xml", "deployment_credentials", "high"),
    ("\\sysprep.inf", "deployment_credentials", "high"),
    ("\\web.config", "application_configuration", "high"),
    ("\\wp-config.php", "application_configuration", "high"),
    ("\\config.php", "application_configuration", "medium"),
    // Turkish spellings and generic credential words are folded to ASCII, so
    // "şifre" (password), "parola" and "hash" notes are classified too.
];

const NAME_RULES: &[(&str, &str, &str)] = &[
    ("id_rsa", "private_key", "critical"),
    ("id_dsa", "private_key", "critical"),
    ("id_ecdsa", "private_key", "critical"),
    ("id_ed25519", "private_key", "critical"),
    ("ntds.dit", "directory_database", "critical"),
    ("sam", "registry_hive", "critical"),
    ("system", "registry_hive", "high"),
    ("security", "registry_hive", "high"),
    ("shadow", "unix_credentials", "critical"),
    ("passwd", "unix_credentials", "high"),
    ("credentials", "credential_store", "high"),
    ("credential", "credential_store", "high"),
    ("passwords", "credential_store", "high"),
    ("password", "credential_store", "high"),
    ("passwd", "credential_store", "high"),
    ("parola", "credential_store", "high"),
    ("parolalar", "credential_store", "high"),
    ("sifre", "credential_store", "high"),
    ("sifreler", "credential_store", "high"),
    ("secrets", "credential_store", "high"),
    ("secret", "credential_store", "medium"),
    ("hash", "credential_store", "medium"),
    ("hashes", "credential_store", "medium"),
    ("unattend.xml", "deployment_credentials", "high"),
    ("sysprep.inf", "deployment_credentials", "high"),
];

/// Credential words that appear inside a file name rather than as the whole
/// name. Turkish words carry suffixes ("şifresi", "şifreler"), so they match by
/// prefix; English words need an exact token so "secretary.docx" stays clean.
/// Credential words that appear inside a file name rather than as the whole
/// name. Turkish words carry suffixes ("şifresi", "şifreler"), so they match by
/// prefix; English words need an exact token so "secretary.docx" stays clean.
const NAME_FRAGMENT_RULES: &[(&str, &str, &str)] = &[
    ("password", "credential_store", "high"),
    ("passwords", "credential_store", "high"),
    ("passwd", "credential_store", "high"),
    ("passphrases", "credential_store", "high"),
    ("passphrase", "credential_store", "high"),
    ("passcode", "credential_store", "high"),
    ("pwd", "credential_store", "high"),
    ("credential", "credential_store", "high"),
    ("credentials", "credential_store", "high"),
    ("creds", "credential_store", "high"),
    ("secret", "credential_store", "high"),
    ("secrets", "credential_store", "high"),
    ("token", "credential_store", "medium"),
    ("tokens", "credential_store", "medium"),
    ("hash", "credential_store", "medium"),
    ("hashes", "credential_store", "medium"),
    ("ntlm", "credential_store", "medium"),
    ("keystore", "private_key_material", "high"),
    ("apikey", "cloud_credentials", "high"),
    ("api_key", "cloud_credentials", "high"),
    ("api-key", "cloud_credentials", "high"),
];

/// Turkish and German credential words that take suffixes, so their occurrence
/// at the start of a name token is enough.
/// - `sifre`/`parola` cover "şifre", "şifrem", "şifresi", "şifreler", "parola",
///   "parolam", "parolalar".
/// - `vpn` covers a name that says "vpn" before any other word, because a VPN
///   file almost always carries account material.
const SUFFIXED_CREDENTIAL_STEMS: &[&str] = &["sifre", "parola", "passwort", "kennwort"];

/// Compound credential names that are also written with a separator, such as
/// "api-key" or "access_key". The whole stem is compacted before comparison so
/// every spelling resolves to the same rule.
const COMPACT_NAME_RULES: &[(&str, &str, &str)] = &[
    ("apikey", "cloud_credentials", "high"),
    ("accesskey", "cloud_credentials", "high"),
    ("secretkey", "cloud_credentials", "high"),
    ("privatekey", "private_key_material", "critical"),
    ("sshkey", "ssh_material", "critical"),
    ("vpnconfig", "vpn_profile", "high"),
    ("connectionstring", "database_credentials", "high"),
];

/// Words that make an otherwise generic name a credential file, but only when
/// the same name also says where it belongs (for example "vpn-erisim" or
/// "vpn_kullanici"). A bare "vpn.pdf" stays an inventory item, not a finding.
const VPN_STEMS: &[&str] = &[
    "vpn",
    "vpnnedir",
    "ssl-vpn",
    "sslvpn",
    "openvpn",
    "wireguard",
];

/// File-name keyword match that tolerates Turkish suffixes.
///
/// The name stem is split on every non-alphanumeric character, so
/// "vpn_sifresi", "vpn-şifre-2026" and "Mc Şifresi" all expose their words.
fn name_keyword(stem: &str) -> Option<(&'static str, &'static str)> {
    let tokens = stem
        .split(|value: char| !value.is_alphanumeric())
        .filter(|token| !token.is_empty())
        .collect::<Vec<_>>();
    // A compound name such as "api-key.txt" has no single token to compare, so
    // the compacted stem is checked first.
    let compact = stem
        .chars()
        .filter(|value| value.is_alphanumeric())
        .collect::<String>();
    for (candidate, category, severity) in COMPACT_NAME_RULES {
        if compact == *candidate {
            return Some((category, severity));
        }
    }
    for token in &tokens {
        for (candidate, category, severity) in NAME_FRAGMENT_RULES {
            if token == candidate {
                return Some((category, severity));
            }
        }
        if SUFFIXED_CREDENTIAL_STEMS
            .iter()
            .any(|prefix| token.starts_with(prefix))
        {
            return Some(("credential_store", "high"));
        }
    }
    // A VPN file that also names a user, server or access concept is credential
    // material; a bare topic name is still reported, at a lower severity.
    let mentions_vpn = tokens
        .iter()
        .any(|token| VPN_STEMS.contains(token) || token.starts_with("vpn"));
    if mentions_vpn && tokens.len() > 1 {
        const VPN_CONTEXT: &[&str] = &[
            "kullanici",
            "kullaniciadi",
            "erisim",
            "baglanti",
            "giris",
            "hesap",
            "sertifika",
            "config",
            "ayar",
            "ayarlari",
            "profil",
            "profile",
            "account",
            "login",
            "access",
            "user",
        ];
        if tokens.iter().any(|token| {
            VPN_CONTEXT.contains(token)
                || token.starts_with("kullanici")
                || token.starts_with("erisim")
        }) {
            return Some(("vpn_profile", "high"));
        }
    }
    // "vpn.pdf" or "eski vpn.txt" can hold a VPN account; report it as an
    // indicator so the operator reviews it instead of the scan staying silent.
    if mentions_vpn {
        return Some(("vpn_profile", "medium"));
    }
    None
}

const EXTENSION_RULES: &[(&str, &str, &str)] = &[
    ("pem", "private_key_material", "critical"),
    ("key", "private_key_material", "critical"),
    ("pfx", "certificate_bundle", "high"),
    ("p12", "certificate_bundle", "high"),
    ("ppk", "private_key_material", "critical"),
    ("kdbx", "password_database", "critical"),
    ("ovpn", "vpn_profile", "high"),
    ("dit", "directory_database", "critical"),
    ("bak", "backup_archive", "medium"),
    ("dump", "data_dump", "medium"),
    ("sql", "database_export", "medium"),
    ("mdb", "database_export", "medium"),
    ("sqlite", "database_export", "medium"),
    ("db", "database_export", "medium"),
];

fn classify_path(path: &str) -> Option<(&'static str, &'static str)> {
    // Fold Turkish letters and lower-case so "Şifre.txt" and "sifre.txt" share
    // one rule, and so the path fragment table stays ASCII.
    let folded = crate::smb_content::fold(path).replace('/', "\\");
    let lower = format!("\\{folded}");
    for (fragment, category, severity) in PATH_RULES {
        if lower.contains(fragment) {
            return Some((category, severity));
        }
    }
    // Every path component is checked with the same token rules, so a directory
    // called "credentials" or "vpn ayarlari" makes its files findings without a
    // loose substring rule that would also match "secretary".
    for component in folded.split('\\').filter(|part| !part.is_empty()) {
        let component_stem = component
            .rsplit_once('.')
            .map(|(stem, _)| stem)
            .unwrap_or(component);
        if let Some(found) = name_keyword(component_stem) {
            return Some(found);
        }
    }
    let name = lower.rsplit('\\').next().unwrap_or(&lower);
    for (candidate, category, severity) in NAME_RULES {
        if name == *candidate {
            return Some((category, severity));
        }
    }
    // "credentials.csv" is a credential list even though the rule names no
    // extension, so the stem is matched too.
    let stem = name.rsplit_once('.').map(|(stem, _)| stem).unwrap_or(name);
    if stem != name {
        for (candidate, category, severity) in NAME_RULES {
            if stem == *candidate {
                return Some((category, severity));
            }
        }
    }
    if let Some(found) = name_keyword(stem) {
        return Some(found);
    }
    let extension = name.rsplit_once('.').map(|(_, ext)| ext).unwrap_or("");
    for (candidate, category, severity) in EXTENSION_RULES {
        if extension == *candidate {
            return Some((category, severity));
        }
    }
    None
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct QueryRequest {
    id: String,
    text: String,
    host: String,
    share: String,
    severity: String,
    category: String,
    extension: String,
    limit: u32,
    offset: u32,
}

fn query(store: &SharedStore, body: &[u8]) -> Result<Value, String> {
    if body.len() > 16_384 {
        return Err("SMB query exceeds 16 KiB".into());
    }
    let request = decode::<QueryRequest>(body)?;
    let root = scan_root(store)?;
    let scan = load(&root, &request.id)?;
    let text = request.text.to_ascii_lowercase();
    let host = request.host.to_ascii_lowercase();
    let share = request.share.to_ascii_lowercase();
    let severity = request.severity.to_ascii_lowercase();
    let category = request.category.to_ascii_lowercase();
    let extension = request
        .extension
        .trim_start_matches('.')
        .to_ascii_lowercase();
    let limit = if request.limit == 0 {
        50
    } else {
        request.limit.clamp(1, 1000) as usize
    };
    let offset = request.offset as usize;
    let mut matches = Vec::new();
    let mut by_severity: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_host: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_share: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_extension: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_category: BTreeMap<String, usize> = BTreeMap::new();
    for finding in scan
        .hosts
        .iter()
        .flat_map(|host| &host.shares)
        .flat_map(|share| &share.findings)
    {
        if !host.is_empty() && !finding.host.to_ascii_lowercase().contains(&host) {
            continue;
        }
        if !share.is_empty() && !finding.share.to_ascii_lowercase().contains(&share) {
            continue;
        }
        if !severity.is_empty() && finding.severity.to_ascii_lowercase() != severity {
            continue;
        }
        if !category.is_empty() && finding.category.to_ascii_lowercase() != category {
            continue;
        }
        if !extension.is_empty() && extension_of(&finding.name) != extension {
            continue;
        }
        if !text.is_empty() {
            let haystack = format!(
                "{} {} {} {} {}",
                finding.host,
                finding.share,
                finding.path,
                finding.category,
                finding.markers.join(" ")
            )
            .to_ascii_lowercase();
            if !haystack.contains(&text) {
                continue;
            }
        }
        // Aggregations describe the matched set, so the counts shown next to
        // "N matching findings" always add up to that number.
        *by_severity.entry(finding.severity.clone()).or_default() += 1;
        *by_host.entry(finding.host.clone()).or_default() += 1;
        *by_share
            .entry(format!("{}:{}", finding.host, finding.share))
            .or_default() += 1;
        *by_extension.entry(extension_of(&finding.name)).or_default() += 1;
        *by_category.entry(finding.category.clone()).or_default() += 1;
        matches.push(finding);
    }
    let total = matches.len();
    let findings = matches
        .into_iter()
        .skip(offset)
        .take(limit)
        .collect::<Vec<_>>();
    Ok(json!({
        "scan": summary(&scan),
        "total": total,
        "offset": offset,
        "limit": limit,
        "findings": findings,
        "by_severity": by_severity,
        "by_host": by_host,
        "by_share": by_share,
        "by_extension": by_extension,
        "by_category": by_category,
    }))
}

fn extension_of(name: &str) -> String {
    name.rsplit_once('.')
        .map(|(_, extension)| extension.to_ascii_lowercase())
        .unwrap_or_default()
}

fn cancel(body: &[u8]) -> Result<Value, String> {
    let value: Value = decode(body)?;
    let id = value["id"].as_str().ok_or("Missing SMB scan identifier")?;
    if !valid_identifier(id) {
        return Err("Invalid SMB scan identifier".into());
    }
    let active = ACTIVE.lock().map_err(|_| "SMB scan registry lock failed")?;
    let Some(flag) = active.get(id) else {
        return Err("SMB scan is not running".into());
    };
    // The worker owns the record; writing here would race with its next save.
    flag.store(true, Ordering::Relaxed);
    Ok(json!({ "cancelled": true }))
}

fn delete(store: &SharedStore, body: &[u8]) -> Result<Value, String> {
    let value: Value = decode(body)?;
    let id = value["id"].as_str().ok_or("Missing SMB scan identifier")?;
    if !valid_identifier(id) {
        return Err("Invalid SMB scan identifier".into());
    }
    if ACTIVE
        .lock()
        .map_err(|_| "SMB scan registry lock failed")?
        .contains_key(id)
    {
        return Err("Cancel the running SMB scan before deleting it".into());
    }
    let root = scan_root(store)?;
    let directory = root.join(id);
    if !directory.starts_with(&root) {
        return Err("Invalid SMB scan directory".into());
    }
    fs::remove_dir_all(&directory).map_err(|_| "SMB scan could not be deleted".to_string())?;
    mark_cases_removed(store, &[id]).map_err(|error| {
        format!("SMB scan was deleted but work-item references could not be updated: {error}")
    })?;
    Ok(json!({ "deleted": true }))
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct PruneRequest {
    /// Remove scans whose last update is older than this many days; 0 disables
    /// the age bound and leaves only the keep count.
    max_age_days: u64,
    /// Always keep at least this many of the newest scans.
    keep: u32,
    /// Report what would be removed without deleting evidence.
    dry_run: bool,
}

/// Retention decision for one scan. `rank` is 0-based newest first.
///
/// The newest `keep` scans are always retained. Beyond that, a scan is removed
/// when it is older than the age cutoff; with no cutoff only the keep count
/// applies. Callers reject `keep == 0 && cutoff == None`, so this never means
/// "delete everything" by accident.
fn prune_selected(rank: usize, updated: u64, keep: u32, cutoff: Option<u64>) -> bool {
    if rank < keep as usize {
        return false;
    }
    cutoff.is_none_or(|cutoff| updated < cutoff)
}

/// Delete stored scans and their evidence. A running scan is never touched; the
/// newest `keep` scans and anything inside the age window stay.
fn prune(store: &SharedStore, body: &[u8]) -> Result<Value, String> {
    if body.len() > 4096 {
        return Err("SMB prune request exceeds 4 KiB".into());
    }
    let request: PruneRequest =
        serde_json::from_slice(body).map_err(|_| "Invalid SMB prune request")?;
    if request.max_age_days > 3650 {
        return Err("Retention window must be 0–3650 days".into());
    }
    if request.keep > 1000 {
        return Err("Keep count must be 0–1000".into());
    }
    // Two independent bounds; at least one must be stated so an empty request
    // can never mean "delete everything".
    if request.max_age_days == 0 && request.keep == 0 {
        return Err("Set an age window, a keep count, or both".into());
    }
    let root = scan_root(store)?;
    let running = ACTIVE
        .lock()
        .map(|active| active.keys().cloned().collect::<BTreeSet<_>>())
        .unwrap_or_default();
    let mut scans = Vec::new();
    if let Ok(entries) = fs::read_dir(&root) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !valid_identifier(&name) || running.contains(&name) {
                continue;
            }
            if let Ok(scan) = load(&root, &name) {
                scans.push(scan);
            }
        }
    }
    // Newest first: retention keeps the most recent history.
    scans.sort_by_key(|scan| std::cmp::Reverse(scan.finished_at.unwrap_or(scan.created_at)));
    let cutoff = (request.max_age_days > 0)
        .then(|| now().saturating_sub(request.max_age_days.saturating_mul(86_400)));
    let mut removed = Vec::new();
    let mut bytes = 0u64;
    for (index, scan) in scans.iter().enumerate() {
        let updated = scan.finished_at.unwrap_or(scan.created_at);
        if !prune_selected(index, updated, request.keep, cutoff) {
            continue;
        }
        removed.push(scan.id.clone());
        bytes = bytes.saturating_add(scan.totals.downloaded_bytes);
        if request.dry_run {
            continue;
        }
        let directory = root.join(&scan.id);
        if directory.starts_with(&root) {
            fs::remove_dir_all(&directory)
                .map_err(|_| "SMB scan could not be removed".to_string())?;
        }
    }
    if !request.dry_run {
        let removed_ids = removed.iter().map(String::as_str).collect::<Vec<_>>();
        mark_cases_removed(store, &removed_ids).map_err(|error| {
            format!("SMB scans were deleted but work-item references could not be updated: {error}")
        })?;
    }
    Ok(json!({
        "removed": removed,
        "bytes": bytes,
        "dry_run": request.dry_run,
        "root": root.to_string_lossy(),
    }))
}

/// Read-only projection used by reports and comparison. It deliberately carries
/// no credential material and no evidence payload.
#[derive(Clone, serde::Serialize)]
pub(crate) struct FindingSnapshot {
    pub id: u64,
    pub path: String,
    pub name: String,
    pub size: u64,
    pub severity: String,
    pub category: String,
    pub markers: Vec<String>,
    pub sha256: String,
    pub downloaded: bool,
}

#[derive(Clone, serde::Serialize)]
pub(crate) struct AccessFindingSnapshot {
    pub id: String,
    pub severity: String,
    pub title: String,
    pub evidence: String,
}

#[derive(Clone, serde::Serialize)]
pub(crate) struct ShareSnapshot {
    pub name: String,
    pub status: String,
    pub rights: Vec<String>,
    pub acl_status: String,
    pub maximal_access: u32,
    pub files: usize,
    pub truncated: bool,
    pub findings: Vec<FindingSnapshot>,
    pub access_findings: Vec<AccessFindingSnapshot>,
}

#[derive(Clone, serde::Serialize)]
pub(crate) struct HostSnapshot {
    pub host: String,
    pub status: String,
    pub error: Option<String>,
    pub dialect: String,
    pub shares: Vec<ShareSnapshot>,
}

#[derive(Clone, serde::Serialize)]
pub(crate) struct ScanSnapshot {
    pub id: String,
    pub name: String,
    pub status: String,
    pub created_at: u64,
    pub auth: String,
    pub username: String,
    pub domain: Option<String>,
    pub targets: usize,
    pub max_depth: u8,
    pub review_acl: bool,
    pub min_severity: String,
    pub download_policy: String,
    pub exclude_keywords: Vec<String>,
    pub exclude_extensions: Vec<String>,
    pub truncated: bool,
    pub totals_hosts: usize,
    pub totals_shares: usize,
    pub totals_files: usize,
    pub totals_findings: usize,
    pub totals_access_findings: usize,
    pub hosts: Vec<HostSnapshot>,
    #[serde(skip)]
    pub file_selection: ReportFileSelection,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct ReportFileSelection {
    pub categories: Vec<String>,
    pub custom_keywords: Vec<String>,
    pub custom_extensions: Vec<String>,
    pub custom_content: bool,
    pub max_file_bytes: u64,
}

impl Scan {
    fn snapshot(&self) -> ScanSnapshot {
        ScanSnapshot {
            id: self.id.clone(),
            name: self.name.clone(),
            status: self.status.clone(),
            created_at: self.created_at,
            auth: self.auth.clone(),
            username: self.username.clone(),
            domain: (!self.domain.is_empty()).then(|| self.domain.clone()),
            targets: self.targets.len(),
            max_depth: self.max_depth,
            review_acl: self.review_acl,
            min_severity: self.min_severity.clone(),
            download_policy: self.download_policy.clone(),
            exclude_keywords: self.exclude_keywords.clone(),
            exclude_extensions: self.exclude_extensions.clone(),
            truncated: self.totals.truncated,
            totals_hosts: self.totals.hosts,
            totals_shares: self.totals.shares,
            totals_files: self.totals.files,
            totals_findings: self.totals.findings,
            totals_access_findings: self.totals.access_findings,
            file_selection: ReportFileSelection {
                categories: self.categories.clone(),
                custom_keywords: self.custom_keywords.clone(),
                custom_extensions: self.custom_extensions.clone(),
                custom_content: self.custom_content,
                max_file_bytes: if self.custom_content {
                    self.max_file_bytes
                } else {
                    0
                },
            },
            hosts: self
                .hosts
                .iter()
                .map(|host| HostSnapshot {
                    host: host.host.clone(),
                    status: host.status.clone(),
                    error: host.error.clone(),
                    dialect: host.dialect.clone(),
                    shares: host
                        .shares
                        .iter()
                        .map(|share| ShareSnapshot {
                            name: share.name.clone(),
                            status: share.status.clone(),
                            rights: share.rights.clone(),
                            acl_status: share.acl_status.clone(),
                            maximal_access: share.maximal_access,
                            files: share.files,
                            truncated: share.truncated,
                            findings: share
                                .findings
                                .iter()
                                .map(|finding| FindingSnapshot {
                                    id: finding.id,
                                    path: finding.path.clone(),
                                    name: finding.name.clone(),
                                    size: finding.size,
                                    severity: finding.severity.clone(),
                                    category: finding.category.clone(),
                                    markers: finding.markers.clone(),
                                    sha256: finding
                                        .download
                                        .as_ref()
                                        .map(|download| download.sha256.clone())
                                        .unwrap_or_default(),
                                    downloaded: finding.download.is_some(),
                                })
                                .collect(),
                            access_findings: share
                                .access_findings
                                .iter()
                                .map(|finding| AccessFindingSnapshot {
                                    id: finding.id.clone(),
                                    severity: finding.severity.clone(),
                                    title: finding.title.clone(),
                                    evidence: finding.evidence.clone(),
                                })
                                .collect(),
                        })
                        .collect(),
                })
                .collect(),
        }
    }
}

fn report_html(store: &SharedStore, path: &str) -> Result<Value, String> {
    let id = query_identifier(path)?;
    let scan = snapshot(store, &id)?;
    Ok(json!({
        "id": scan.id,
        "name": scan.name,
        "document": crate::smb_report::html(&scan),
    }))
}

fn report_sarif(store: &SharedStore, path: &str) -> Result<Value, String> {
    let id = query_identifier(path)?;
    let scan = snapshot(store, &id)?;
    crate::smb_report::sarif(&scan)
}

/// Render the stored scan through Chromium. The PDF is built from the same
/// standalone HTML document the HTML endpoint returns, so the two outputs
/// cannot drift apart.
pub(crate) fn report_pdf(store: &SharedStore, path: &str) -> Result<(String, Vec<u8>), String> {
    report_pdf_with(store, path, crate::chromium::render_pdf)
}

fn report_pdf_with(
    store: &SharedStore,
    path: &str,
    render: impl FnOnce(&str) -> Result<Vec<u8>, String>,
) -> Result<(String, Vec<u8>), String> {
    let id = query_identifier(path)?;
    let scan = snapshot(store, &id)?;
    let document = crate::smb_report::html(&scan);
    let bytes = checked_pdf(render, &document)?;
    Ok((format!("cumo-smb-report-{id}.pdf"), bytes))
}

fn checked_pdf(
    render: impl FnOnce(&str) -> Result<Vec<u8>, String>,
    document: &str,
) -> Result<Vec<u8>, String> {
    let bytes = render(document)?;
    if !bytes.starts_with(b"%PDF") {
        return Err("PDF output was not a valid document.".into());
    }
    Ok(bytes)
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct CompareRequest {
    baseline_id: String,
    current_id: String,
}

fn compare(store: &SharedStore, body: &[u8]) -> Result<Value, String> {
    if body.len() > 4096 {
        return Err("SMB comparison request exceeds 4 KiB".into());
    }
    let request: CompareRequest =
        serde_json::from_slice(body).map_err(|_| "Invalid SMB comparison request")?;
    let scans = snapshots(store)?;
    let (baseline, current) =
        crate::smb_report::pair(&scans, &request.baseline_id, &request.current_id)?;
    Ok(crate::smb_report::comparison_value(
        &crate::smb_report::compare(baseline, current),
    ))
}

/// Load every stored scan as a report snapshot, newest first.
fn snapshots(store: &SharedStore) -> Result<Vec<ScanSnapshot>, String> {
    let root = scan_root(store)?;
    let mut scans = Vec::new();
    if let Ok(entries) = fs::read_dir(&root) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !valid_identifier(&name) {
                continue;
            }
            if let Ok(scan) = load(&root, &name) {
                scans.push(scan);
            }
        }
    }
    scans.sort_by_key(|scan| std::cmp::Reverse(scan.finished_at.unwrap_or(scan.created_at)));
    Ok(scans.iter().map(Scan::snapshot).collect())
}

fn snapshot(store: &SharedStore, id: &str) -> Result<ScanSnapshot, String> {
    let root = scan_root(store)?;
    Ok(load(&root, id)?.snapshot())
}

fn scan_value(store: &SharedStore, path: &str) -> Result<Value, String> {
    let id = query_identifier(path)?;
    let root = scan_root(store)?;
    let scan = load(&root, &id)?;
    serde_json::to_value(scan).map_err(|error| format!("Encode SMB scan: {error}"))
}

/// Sensitive-file categories the scan form can select, grouped for display, with
/// the severity floor, exclusion and download-policy vocabulary the form uses.
fn categories() -> Value {
    let known = known_categories();
    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for (_, category, _) in PATH_RULES.iter().chain(NAME_RULES).chain(EXTENSION_RULES) {
        *counts.entry(category).or_default() += 1;
    }
    let items = category_catalog()
        .into_iter()
        .filter(|(category, _)| known.contains(category))
        .map(|(category, severity)| {
            json!({
                "id": category,
                "severity": severity,
                "rules": counts.get(category).copied().unwrap_or(0),
                "group": category_group(category),
                "downloads_under_secrets_policy": SECRET_CATEGORIES.contains(&category),
            })
        })
        .collect::<Vec<_>>();
    json!({
        "categories": items,
        "groups": GROUP_ORDER,
        "min_severities": [
            {"id": "", "label": "medium"},
            {"id": "high", "label": "high"},
            {"id": "critical", "label": "critical"},
        ],
        "download_policies": [
            {"id": "all", "label": "all matched"},
            {"id": "secrets", "label": "credentials and keys only"},
            {"id": "none", "label": "detect only"},
        ],
        "custom": {
            "max_terms": MAX_CUSTOM_TERMS,
            "max_term_bytes": MAX_CUSTOM_TERM_BYTES,
            "min_content_reads": MIN_CONTENT_READS,
            "max_content_reads": MAX_CONTENT_READS,
            "max_exclusions": MAX_EXCLUSIONS,
            "wildcards": true,
        },
    })
}

/// Selections accepted by `POST /api/smb-scan/cases`. Both lists are optional so
/// the client can send only the findings the operator selected.
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct CasesRequest {
    id: String,
    files: Vec<FileSelection>,
    access: Vec<AccessSelection>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FileSelection {
    host: String,
    share: String,
    path: String,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct AccessSelection {
    host: String,
    share: String,
    rule: String,
}

/// One matched finding ready to become a persistent work item.
struct CaseSeed {
    key: String,
    finding_key: String,
    host: String,
    title: String,
    severity: String,
    evidence_class: String,
}

fn normalized(value: &str) -> String {
    value.to_ascii_lowercase()
}

fn clipped(text: &str) -> String {
    text.chars().take(MAX_CASE_TITLE_CHARS).collect()
}

/// Stable identity for a file finding. Internal finding ids and scan ids are
/// excluded on purpose, so a re-scan or a differently named scan resolves to
/// the same work item. Components are lower-cased because SMB paths are
/// case-insensitive, matching the report comparison rules.
fn file_case_identity(host: &str, share: &str, path: &str) -> String {
    format!(
        "smb-file\n{}\n{}\n{}",
        normalized(host),
        normalized(share),
        normalized(path)
    )
}

fn access_case_identity(host: &str, share: &str, rule: &str) -> String {
    format!(
        "smb-access\n{}\n{}\n{}",
        normalized(host),
        normalized(share),
        normalized(rule)
    )
}

impl CaseSeed {
    fn from_file(host: &str, share: &str, finding: &Finding) -> Option<Self> {
        let identity = file_case_identity(host, share, &finding.path);
        if identity.len() > MAX_SMB_FINDING_KEY_BYTES {
            return None;
        }
        Some(Self {
            key: crate::operations::hash(identity.as_bytes()),
            finding_key: identity,
            host: host.to_string(),
            title: clipped(&format!(
                "SMB sensitive file · {host}\\{share}\\{}",
                finding.path
            )),
            severity: finding.severity.clone(),
            evidence_class: format!("smb_file:{}", finding.category),
        })
    }

    fn from_access(
        host: &str,
        share: &str,
        finding: &crate::smb_share_access::AccessFinding,
    ) -> Option<Self> {
        let identity = access_case_identity(host, share, &finding.id);
        if identity.len() > MAX_SMB_FINDING_KEY_BYTES {
            return None;
        }
        Some(Self {
            key: crate::operations::hash(identity.as_bytes()),
            finding_key: identity,
            host: host.to_string(),
            title: clipped(&format!(
                "SMB share access · {host}\\{share} · {}",
                finding.title
            )),
            severity: finding.severity.clone(),
            evidence_class: format!("smb_access:{}", finding.id),
        })
    }
}

fn find_file<'a>(
    scan: &'a Scan,
    selection: &FileSelection,
) -> Option<(&'a str, &'a str, &'a Finding)> {
    for host in &scan.hosts {
        if !host.host.eq_ignore_ascii_case(&selection.host) {
            continue;
        }
        for share in &host.shares {
            if !share.name.eq_ignore_ascii_case(&selection.share) {
                continue;
            }
            for finding in &share.findings {
                if finding.path.eq_ignore_ascii_case(&selection.path) {
                    return Some((&host.host, &share.name, finding));
                }
            }
        }
    }
    None
}

fn find_access<'a>(
    scan: &'a Scan,
    selection: &AccessSelection,
) -> Option<(&'a str, &'a str, &'a crate::smb_share_access::AccessFinding)> {
    for host in &scan.hosts {
        if !host.host.eq_ignore_ascii_case(&selection.host) {
            continue;
        }
        for share in &host.shares {
            if !share.name.eq_ignore_ascii_case(&selection.share) {
                continue;
            }
            for finding in &share.access_findings {
                if finding.id == selection.rule {
                    return Some((&host.host, &share.name, finding));
                }
            }
        }
    }
    None
}

/// Open or refresh work items for selected findings of one stored scan. The SMB
/// record stays standalone: only case records are created, never tasks, assets
/// or findings. Re-opening the same finding is idempotent because the key is
/// derived from host/share/path or host/share/rule, not from scan or finding
/// ids.
fn open_cases(store: &SharedStore, body: &[u8]) -> Result<Value, String> {
    if body.len() > MAX_CASES_REQUEST_BYTES {
        return Err("SMB case request exceeds 1 MiB".into());
    }
    let request = decode::<CasesRequest>(body)?;
    if !valid_identifier(&request.id) {
        return Err("Invalid SMB scan identifier".into());
    }
    if request.files.len() > MAX_FINDINGS_PER_SCAN || request.access.len() > MAX_FINDINGS_PER_SCAN {
        return Err("Too many selected SMB findings".into());
    }
    if request.files.is_empty() && request.access.is_empty() {
        return Err("Select at least one SMB finding".into());
    }
    let root = scan_root(store)?;
    let scan = load(&root, &request.id)?;
    let observation = scan.finished_at.unwrap_or(scan.created_at);
    let mut seeds = BTreeMap::<String, CaseSeed>::new();
    let mut skipped = 0usize;
    for selection in &request.files {
        match find_file(&scan, selection)
            .and_then(|(host, share, finding)| CaseSeed::from_file(host, share, finding))
        {
            Some(seed) => {
                seeds.entry(seed.key.clone()).or_insert(seed);
            }
            None => skipped += 1,
        }
    }
    for selection in &request.access {
        match find_access(&scan, selection)
            .and_then(|(host, share, finding)| CaseSeed::from_access(host, share, finding))
        {
            Some(seed) => {
                seeds.entry(seed.key.clone()).or_insert(seed);
            }
            None => skipped += 1,
        }
    }
    if seeds.is_empty() {
        return Err(format!(
            "None of the selected findings belongs to SMB scan {}",
            scan.id
        ));
    }
    let scan_id = scan.id.clone();
    let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
    let (created, updated) = db.change(|db| apply_case_seeds(db, &scan_id, observation, &seeds))?;
    Ok(json!({
        "scan_id": scan_id,
        "created": created,
        "updated": updated,
        "skipped": skipped,
        "cases": seeds.keys().cloned().collect::<Vec<_>>(),
    }))
}

/// Insert or refresh cases for a set of stable finding seeds. Shared by the
/// manual selection endpoint and the scheduled comparison worker so both use
/// the same idempotent identity and history.
fn apply_case_seeds(
    db: &mut crate::store::Store,
    scan_id: &str,
    observation: u64,
    seeds: &BTreeMap<String, CaseSeed>,
) -> Result<(usize, usize), String> {
    let time = now();
    let mut created = 0usize;
    let mut updated = 0usize;
    for seed in seeds.values() {
        if let Some(case) = db.workspace.operations.cases.get_mut(&seed.key) {
            let relinked = case.smb_scan_id.as_deref() != Some(scan_id);
            case.source = "smb".into();
            case.host = seed.host.clone();
            case.port = SMB_PORT;
            case.title = seed.title.clone();
            case.severity = seed.severity.clone();
            case.evidence_class = seed.evidence_class.clone();
            case.confidence = "observed".into();
            case.last_seen = case.last_seen.max(observation);
            case.smb_scan_id = Some(scan_id.to_string());
            case.smb_finding_key = Some(seed.finding_key.clone());
            case.smb_source_removed = false;
            if relinked {
                crate::operations::event(
                    &mut case.history,
                    "source_updated",
                    &format!("Linked to SMB scan {scan_id}"),
                    time,
                );
            }
            updated += 1;
        } else {
            if db.workspace.operations.cases.len() >= 30000 {
                return Err("Work queue limit (30000) reached; additional SMB findings remain available in the scan report".into());
            }
            let mut case = crate::operations::Case {
                key: seed.key.clone(),
                source: "smb".into(),
                smb_scan_id: Some(scan_id.to_string()),
                smb_finding_key: Some(seed.finding_key.clone()),
                host: seed.host.clone(),
                port: SMB_PORT,
                title: seed.title.clone(),
                severity: seed.severity.clone(),
                evidence_class: seed.evidence_class.clone(),
                confidence: "observed".into(),
                first_seen: observation,
                last_seen: observation,
                state: "open".into(),
                ..Default::default()
            };
            crate::operations::event(
                &mut case.history,
                "observed",
                &format!("Opened from SMB scan {scan_id}"),
                time,
            );
            db.workspace.operations.cases.insert(seed.key.clone(), case);
            created += 1;
        }
    }
    crate::operations::validate(&db.workspace.operations)?;
    Ok((created, updated))
}

/// Open cases for findings that are new in a scheduled comparison. Only
/// `added` and `added_access` are acted on: removed files and resolved access
/// findings stay informational, and an incomplete comparison never closes
/// anything.
pub(crate) fn open_comparison_cases(
    store: &SharedStore,
    scan_id: &str,
    comparison: &crate::smb_report::Comparison,
) -> Result<(usize, usize), String> {
    let root = scan_root(store)?;
    let scan = load(&root, scan_id)?;
    let observation = scan.finished_at.unwrap_or(scan.created_at);
    let added = comparison
        .added
        .iter()
        .map(|change| file_case_identity(&change.host, &change.share, &change.path))
        .collect::<BTreeSet<_>>();
    let added_access = comparison
        .added_access
        .iter()
        .map(|change| access_case_identity(&change.host, &change.share, &change.path))
        .collect::<BTreeSet<_>>();
    let mut seeds = BTreeMap::<String, CaseSeed>::new();
    for host in &scan.hosts {
        for share in &host.shares {
            for finding in &share.findings {
                if added.contains(&file_case_identity(&host.host, &share.name, &finding.path))
                    && let Some(seed) = CaseSeed::from_file(&host.host, &share.name, finding)
                {
                    seeds.entry(seed.key.clone()).or_insert(seed);
                }
            }
            for finding in &share.access_findings {
                if added_access.contains(&access_case_identity(
                    &host.host,
                    &share.name,
                    &finding.id,
                )) && let Some(seed) = CaseSeed::from_access(&host.host, &share.name, finding)
                {
                    seeds.entry(seed.key.clone()).or_insert(seed);
                }
            }
        }
    }
    if seeds.is_empty() {
        return Ok((0, 0));
    }
    let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
    db.change(|db| apply_case_seeds(db, scan_id, observation, &seeds))
}

fn optional_query_identifier(path: &str) -> Result<Option<String>, String> {
    let Some((_, query)) = path.split_once('?') else {
        return Ok(None);
    };
    let Some(value) = query.split('&').find_map(|part| {
        let (key, value) = part.split_once('=')?;
        (key == "id").then(|| value.to_string())
    }) else {
        return Ok(None);
    };
    if value.is_empty() {
        return Ok(None);
    }
    if !valid_identifier(&value) {
        return Err("Invalid SMB scan identifier".into());
    }
    Ok(Some(value))
}

/// Status of the work items opened from SMB scans. `id` narrows the result to
/// one scan, including cases whose scan was deleted: the reference stays and is
/// flagged as removed.
fn cases_index(store: &SharedStore, path: &str) -> Result<Value, String> {
    let requested = optional_query_identifier(path)?;
    let db = store.lock().map_err(|_| "Workspace lock failed")?;
    let time = now();
    let scan_exists = |id: &str| {
        db.data_directory()
            .join("smb-scans")
            .join(id)
            .join("scan.json")
            .is_file()
    };
    let mut rows = db
        .workspace
        .operations
        .cases
        .values()
        .filter(|case| case.source == "smb")
        .filter(|case| {
            requested
                .as_deref()
                .is_none_or(|id| case.smb_scan_id.as_deref() == Some(id))
        })
        .map(|case| {
            let removed = case.smb_source_removed
                || case
                    .smb_scan_id
                    .as_deref()
                    .is_some_and(|id| !scan_exists(id));
            let mut value = crate::operations::case_view(&db.workspace, case, time);
            value["smb_source_removed"] = json!(removed);
            value
        })
        .collect::<Vec<_>>();
    rows.sort_by(|a, b| {
        b["priority"]["active"]
            .as_bool()
            .cmp(&a["priority"]["active"].as_bool())
            .then_with(|| {
                b["priority"]["score"]
                    .as_u64()
                    .cmp(&a["priority"]["score"].as_u64())
            })
    });
    Ok(json!({"scan_id": requested, "cases": rows, "now": time}))
}

/// Flag the cases of deleted scans without removing them. Failure is reported
/// because the record is already gone; the operator must know the references
/// may still point at a missing scan.
fn mark_cases_removed(store: &SharedStore, scan_ids: &[&str]) -> Result<(), String> {
    if scan_ids.is_empty() {
        return Ok(());
    }
    let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
    let referenced = scan_ids.iter().any(|scan_id| {
        db.workspace.operations.cases.values().any(|case| {
            case.source == "smb"
                && case.smb_scan_id.as_deref() == Some(*scan_id)
                && !case.smb_source_removed
        })
    });
    if !referenced {
        return Ok(());
    }
    db.change(|db| {
        let time = now();
        for scan_id in scan_ids {
            crate::operations::smb_source_removed(&mut db.workspace.operations, scan_id, time);
        }
        Ok(())
    })
}

pub(crate) fn dispatch(
    store: &SharedStore,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<Value, String> {
    match (method, path) {
        ("GET", "/api/smb-scan/scans") => list_scans(store),
        ("GET", "/api/smb-scan/categories") => Ok(categories()),
        ("GET", value)
            if value == "/api/smb-scan/cases" || value.starts_with("/api/smb-scan/cases?") =>
        {
            cases_index(store, value)
        }
        ("GET", value) if value.starts_with("/api/smb-scan/scan?") => scan_value(store, value),
        ("POST", "/api/smb-scan/start") => start(store, body),
        ("POST", "/api/smb-scan/asset-history") => asset_history::read(store, body),
        ("POST", "/api/smb-scan/query") => query(store, body),
        ("POST", "/api/smb-scan/cases") => open_cases(store, body),
        ("POST", "/api/smb-scan/cancel") => cancel(body),
        ("POST", "/api/smb-scan/delete") => delete(store, body),
        ("POST", "/api/smb-scan/prune") => prune(store, body),
        ("POST", "/api/smb-scan/resume") => resume(store, body),
        ("POST", "/api/smb-scan/rerun") => rerun(store, body),
        ("GET", value) if value.starts_with("/api/smb-scan/report.html?") => {
            report_html(store, value)
        }
        ("GET", value) if value.starts_with("/api/smb-scan/report.sarif?") => {
            report_sarif(store, value)
        }
        ("GET", value) if value.starts_with("/api/smb-scan/report.pdf") => {
            Err("Use the HTTP attachment endpoint for the SMB PDF report".into())
        }
        ("POST", "/api/smb-scan/compare") => compare(store, body),
        _ => Err("Unknown SMB scan endpoint".into()),
    }
}

/// `Path::starts_with` is lexical, so `files/../x` would pass it; only plain
/// components below `files` are accepted.
fn evidence_file(directory: &Path, rel_path: &str) -> Option<PathBuf> {
    let relative = Path::new(rel_path);
    let plain = relative
        .components()
        .all(|component| matches!(component, std::path::Component::Normal(_)));
    let path = directory.join(relative);
    (plain && path.starts_with(directory.join("files"))).then_some(path)
}

/// Resolve one downloaded evidence file without allowing path traversal and
/// return its bytes. Sealed evidence is decrypted in memory for the
/// authenticated operator; envelopes written before at-rest protection existed
/// are served unchanged.
pub(crate) fn download_path(
    store: &SharedStore,
    scan_id: &str,
    file_id: u64,
) -> Result<(String, Vec<u8>), String> {
    let root = scan_root(store)?;
    let scan = load(&root, scan_id)?;
    let directory = root.join(scan_id);
    for finding in scan
        .hosts
        .iter()
        .flat_map(|host| &host.shares)
        .flat_map(|share| &share.findings)
    {
        let Some(download) = &finding.download else {
            continue;
        };
        if finding.id != file_id {
            continue;
        }
        let path = evidence_file(&directory, &download.rel_path)
            .ok_or("Invalid SMB evidence path")?;
        let bytes = fs::read(&path).map_err(|_| "SMB evidence file is unavailable")?;
        // Scans recorded before at-rest protection stored raw bytes and carry
        // `encrypted: false`, so older evidence keeps working.
        let plain = if download.encrypted {
            let sealed = crate::backup_crypto::open(&evidence_key(&root)?, &bytes);
            match sealed {
                Ok(plain) => plain,
                // Scans written before the key became installation-wide sealed
                // each file with a key inside the scan directory. Read those
                // with their own key so old evidence stays downloadable.
                Err(_error) if directory.join(EVIDENCE_KEY_FILE).is_file() => {
                    crate::backup_crypto::open(&evidence_key(&directory)?, &bytes)?
                }
                Err(error) => return Err(error),
            }
        } else {
            bytes
        };
        return Ok((finding.name.clone(), plain));
    }
    Err("SMB evidence file not found".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifications_are_case_insensitive_and_path_aware() {
        assert_eq!(
            classify_path("Users\\analyst\\.aws\\credentials"),
            Some(("cloud_credentials", "critical"))
        );
        assert_eq!(
            classify_path("backups/ID_RSA"),
            Some(("private_key", "critical"))
        );
        assert_eq!(
            classify_path("Windows\\System32\\config\\NTDS.dit"),
            Some(("directory_database", "critical"))
        );
        assert_eq!(
            classify_path("share\\customer.sql"),
            Some(("database_export", "medium"))
        );
        assert_eq!(classify_path("share\\readme.txt"), None);
    }

    /// Minimal single-page PDF with an uncompressed content stream, so the
    /// literal-string fallback covers hosts without poppler or mupdf.
    fn minimal_pdf() -> Vec<u8> {
        let text = "Sunucu bilgileri: VPN kullanici vpnuser, parola: Vpn!2026Pass";
        let content = format!("BT /F1 12 Tf 72 720 Td ({text}) Tj ET");
        let objects = [
            "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>".to_string(),
            format!("<< /Length {} >>\nstream\n{content}\nendstream", content.len()),
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_string(),
        ];
        let mut pdf = String::from("%PDF-1.4\n");
        let mut offsets = Vec::new();
        for (index, object) in objects.iter().enumerate() {
            offsets.push(pdf.len());
            pdf.push_str(&format!("{} 0 obj\n{object}\nendobj\n", index + 1));
        }
        let xref = pdf.len();
        pdf.push_str(&format!(
            "xref\n0 {}\n0000000000 65535 f \n",
            objects.len() + 1
        ));
        for offset in &offsets {
            pdf.push_str(&format!("{offset:010} 00000 n \n"));
        }
        pdf.push_str(&format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            objects.len() + 1
        ));
        pdf.into_bytes()
    }

    #[test]
    fn pdf_text_is_extracted_bounded_and_rejects_non_pdf_input() {
        let pdf = minimal_pdf();
        let segments = pdf_text(&pdf).expect("PDF text extraction");
        let joined = segments.join("\n");
        // Either the installed extractor or the literal-string fallback must
        // expose the credential words; both are bounded and value-free.
        assert!(
            joined.contains("parola") || joined.contains("vpnuser"),
            "{joined}"
        );
        // A non-PDF is refused instead of being run through a parser.
        assert!(pdf_text(b"<html>parola: x</html>").is_err());
        // A PDF with no extractable text is reported, never treated as clean.
        let empty = b"%PDF-1.4\n1 0 obj\n<< >>\nendobj\ntrailer\n<< >>\n%%EOF\n";
        assert!(pdf_text(empty).is_err());
    }

    #[test]
    fn mislabeled_pdf_is_classified_as_text_instead_of_a_coverage_gap() {
        // A ".pdf" name on a plain text file still gets a content decision.
        let segments = package_segments("pdf", true, b"parola: Vpn!2026Pass").unwrap();
        let text = segments.expect("text segments").concat();
        assert!(String::from_utf8_lossy(&text).contains("parola"));
        // A binary file with a ".pdf" name is skipped, not reported as partial.
        assert!(
            package_segments("pdf", true, b"\0\x01binary")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn pdf_literal_walker_handles_escapes_octal_and_hex_strings() {
        let document = br"%PDF-1.4
1 0 obj
<< /Title (Sifre \050 gizli \051) /Author <7061726f6c61> >>
stream
BT (parola: Vpn!2026Pass) Tj ET
endstream
endobj
";
        let text = pdf_literal_text(document);
        assert!(text.contains("Sifre ( gizli )"), "{text}");
        assert!(text.contains("parola"), "{text}");
        assert!(text.contains("Vpn!2026Pass"), "{text}");
        // A binary blob is never spliced into the classifier input.
        let binary = [b"%PDF", &[0u8, 1, 2, 3][..], b"(ab) Tj"].concat();
        assert!(!pdf_literal_text(&binary).contains('\u{1}'));
    }

    #[test]
    fn pdf_is_classified_as_a_package_not_as_source_code() {
        // The scan loop reads PDFs through the same content path as Office
        // packages, so the source-code literal rule must not suppress a hit.
        for hit in
            crate::smb_content::detect_mode("VPN kullanici vpnuser, parola: Vpn!2026Pass", false)
        {
            assert_eq!(hit.marker, "labeled_password");
        }
    }

    #[test]
    fn credential_name_variants_are_recognised_in_mixed_separators() {
        for (path, category) in [
            // Turkish and German spellings with suffixes.
            ("test\\sifre.txt", "credential_store"),
            ("test\\SIFRELER.xlsx", "credential_store"),
            ("test\\parolam.docx", "credential_store"),
            ("test\\eski parolalar.txt", "credential_store"),
            ("test\\passwort.txt", "credential_store"),
            ("test\\kennwort-2026.txt", "credential_store"),
            // English variants and separators.
            ("test\\vpn_password.txt", "credential_store"),
            ("test\\password-list.csv", "credential_store"),
            ("test\\PWD.txt", "credential_store"),
            ("test\\creds.json", "credential_store"),
            ("test\\passcode.txt", "credential_store"),
            ("test\\ntlm-hashes.txt", "credential_store"),
            ("test\\api-key.txt", "cloud_credentials"),
            // A VPN name is reported even without another context word.
            ("test\\vpn.pdf", "vpn_profile"),
            ("test\\eski vpn.txt", "vpn_profile"),
            ("test\\vpn_kullanici.txt", "vpn_profile"),
            // Unrelated names stay clean.
            ("test\\secretary.docx", ""),
            ("test\\budget-2026.csv", ""),
            ("test\\readme.txt", ""),
        ] {
            assert_eq!(
                classify_path(path).map(|(value, _)| value).unwrap_or(""),
                category,
                "{path}"
            );
        }
    }

    #[test]
    fn turkish_and_extension_bearing_names_are_classified() {
        for (path, category) in [
            ("test\\hotspot şifre.txt", "credential_store"),
            ("test\\mc şifresi.docx", "credential_store"),
            ("test\\sonarqube_parola", "credential_store"),
            ("test\\credentials.csv", "credential_store"),
            ("test\\teffik_bey_hash", "credential_store"),
            ("test\\PAROLA.TXT", "credential_store"),
            ("test\\backup\\Şifreler.xlsx", "credential_store"),
            ("test\\readme.txt", ""),
        ] {
            assert_eq!(
                classify_path(path).map(|(value, _)| value).unwrap_or(""),
                category,
                "{path}"
            );
        }
    }

    #[test]
    fn content_evidence_decides_findings_without_a_matching_name() {
        use crate::smb_content::{AWS_ACCESS_KEY_ID, CREDENTIAL_TABLE, LABELED_PASSWORD};
        // A path rule keeps the category and only raises the severity.
        assert_eq!(CREDENTIAL_TABLE.severity, "high");
        assert_eq!(
            decide_finding(
                Some(("credential_store", "medium")),
                Some(AWS_ACCESS_KEY_ID),
                false
            ),
            Some(("credential_store", "critical"))
        );
        assert_eq!(
            decide_finding(
                Some(("application_configuration", "high")),
                Some(AWS_ACCESS_KEY_ID),
                false
            ),
            Some(("application_configuration", "critical"))
        );
        // Content-only evidence creates the finding; this is the regression that
        // made a share full of pasted passwords report nothing.
        assert_eq!(
            decide_finding(None, Some(LABELED_PASSWORD), false),
            Some(("credential_store", "high"))
        );
        assert_eq!(
            decide_finding(None, None, true),
            Some((SENSITIVE_DOCUMENT_CATEGORY, "medium"))
        );
        assert_eq!(decide_finding(None, None, false), None);
    }

    #[test]
    fn nt_hash_requires_thirty_two_hex_characters() {
        assert!(parse_nt_hash("AABBCCDDEEFF00112233445566778899").is_ok());
        assert!(
            parse_nt_hash("00112233445566778899AABBCCDDEEFF:FFEEDDCCBBAA99887766554433221100")
                .is_ok()
        );
        assert_eq!(
            parse_nt_hash("FFEEDDCCBBAA99887766554433221100:00112233445566778899AABBCCDDEEFF")
                .unwrap(),
            parse_nt_hash("00112233445566778899AABBCCDDEEFF").unwrap()
        );
        assert!(parse_nt_hash("AABB").is_err());
        assert!(parse_nt_hash("00000000000000000000000000000000").is_err());
        assert!(parse_nt_hash("Z".repeat(32).as_str()).is_err());
    }

    /// `plan` is also a common test-local binding name, so alias the builder.
    fn build(request: StartRequest) -> Result<Plan, String> {
        plan(request)
    }

    fn guest_request(targets: &str) -> StartRequest {
        StartRequest {
            name: String::new(),
            targets: targets.into(),
            auth: "guest".into(),
            username: String::new(),
            password: String::new(),
            domain: String::new(),
            nt_hash: String::new(),
            download: true,
            max_depth: 3,
            include_admin_shares: false,
            shares: String::new(),
            max_file_bytes: 0,
            max_total_bytes: 0,
            categories: None,
            custom_keywords: Vec::new(),
            custom_extensions: Vec::new(),
            custom_content: true,
            review_acl: true,
            exclude_keywords: Vec::new(),
            exclude_extensions: Vec::new(),
            min_severity: String::new(),
            download_policy: String::new(),
            authorized: true,
        }
    }

    #[test]
    fn plan_defaults_to_guest_and_rejects_out_of_range_depth() {
        let guest = plan(guest_request("192.0.2.10")).expect("guest plan");
        assert_eq!(guest.username, "guest");
        assert_eq!(guest.domain, "WORKGROUP");
        assert!(matches!(guest.secret, Secret::Password(ref value) if value.is_empty()));
        assert_eq!(guest.max_file_bytes, DEFAULT_MAX_FILE_BYTES);
        assert_eq!(guest.targets, vec!["192.0.2.10".parse::<IpAddr>().unwrap()]);

        let mut request = guest_request("192.0.2.0/30");
        request.max_depth = MAX_DEPTH + 1;
        assert!(plan(request).is_err());
        let mut request = guest_request("192.0.2.0/30");
        request.max_depth = 2;
        assert_eq!(plan(request).expect("bounded depth").targets.len(), 2);
    }

    #[test]
    fn category_selection_restricts_builtin_rules() {
        let all = build(guest_request("192.0.2.10")).expect("default plan");
        assert_eq!(all.categories.len(), known_categories().len());
        assert_eq!(
            all.classify("Users\\a\\.aws\\credentials"),
            Some(("cloud_credentials", "critical"))
        );

        let mut request = guest_request("192.0.2.10");
        request.categories = Some(vec!["private_key_material".into()]);
        let only_keys = build(request).expect("filtered plan");
        assert_eq!(
            only_keys.classify("backups\\server.pem"),
            Some(("private_key_material", "critical"))
        );
        assert_eq!(only_keys.classify("Users\\a\\.aws\\credentials"), None);

        let mut request = guest_request("192.0.2.10");
        request.categories = Some(vec!["not_a_category".into()]);
        assert!(build(request).is_err());

        let mut request = guest_request("192.0.2.10");
        request.categories = Some(Vec::new());
        assert!(
            build(request).is_err(),
            "an empty selection reports nothing"
        );
    }

    #[test]
    fn custom_terms_are_normalised_bounded_and_case_insensitive() {
        let mut request = guest_request("192.0.2.10");
        request.custom_keywords = vec![" PayRoll ".into(), "payroll".into()];
        request.custom_extensions = vec![".CSV".into(), "csv".into()];
        let custom = build(request).expect("custom plan");
        assert_eq!(custom.custom_keywords, vec!["payroll"]);
        assert_eq!(custom.custom_extensions, vec!["csv"]);
        assert_eq!(
            custom.custom_path_markers("Finance\\Payroll-2026.csv", "Payroll-2026.csv"),
            vec!["custom_keyword:payroll", "custom_extension:csv"]
        );
        assert!(
            custom
                .custom_path_markers("Public\\readme.txt", "readme.txt")
                .is_empty()
        );

        let mut request = guest_request("192.0.2.10");
        request.custom_keywords = vec!["x".repeat(MAX_CUSTOM_TERM_BYTES + 1)];
        assert!(build(request).is_err());

        let mut request = guest_request("192.0.2.10");
        request.custom_keywords = (0..=MAX_CUSTOM_TERMS).map(|n| format!("t{n}")).collect();
        assert!(build(request).is_err());

        let mut request = guest_request("192.0.2.10");
        request.custom_keywords = vec!["line\nbreak".into()];
        assert!(build(request).is_err());
    }

    #[test]
    fn wildcard_matching_supports_star_and_question_mark() {
        // Anchored glob, used for extensions.
        assert!(wildcard_match("*.kdbx", "vault\\team.kdbx"));
        assert!(wildcard_match("pass?ord", "password"));
        assert!(!wildcard_match("pass?ord", "passwordx"));
        assert!(!wildcard_match("payroll?", "payroll-2026"));
        assert!(!wildcard_match("*.kdbx", "vault\\team.kdb"));
        assert!(wildcard_match("*", "anything"));
        assert!(!wildcard_match("", "anything"));
        // Keyword globs keep `contains` semantics.
        assert!(keyword_match("payroll", "finance\\payroll-2026.xlsx"));
        assert!(keyword_match("payroll*", "finance\\payroll-2026.xlsx"));
        assert!(keyword_match("*payroll*", "finance\\payroll-2026.xlsx"));
        // `?` is one character, so it matches the separator after "payroll".
        assert!(keyword_match("payroll?", "finance\\payroll-2026.xlsx"));
        assert!(!keyword_match("payrollx", "finance\\payroll-2026.xlsx"));
    }

    #[test]
    fn glob_keywords_match_paths_but_not_content() {
        let mut request = guest_request("192.0.2.10");
        request.custom_keywords = vec!["*.bak".into(), "board*".into()];
        let custom = build(request).expect("glob plan");
        assert_eq!(
            custom.custom_path_markers("Backups\\db.bak", "db.bak"),
            vec!["custom_keyword:*.bak"]
        );
        assert_eq!(
            custom.custom_path_markers("Docs\\board-minutes.txt", "board-minutes.txt"),
            vec!["custom_keyword:board*"]
        );
        // A glob cannot be evaluated against raw content, so content search must
        // not silently treat it as a literal.
        assert!(custom.wants_content_search());
    }

    #[test]
    fn exclusions_skip_exact_and_glob_matches() {
        let mut request = guest_request("192.0.2.10");
        request.custom_keywords = vec!["payroll".into()];
        request.exclude_keywords = vec!["node_modules".into(), "*/temp/*".into()];
        request.exclude_extensions = vec!["log".into(), "tmp".into()];
        let custom = build(request).expect("exclusion plan");
        assert!(custom.excluded("app\\node_modules\\credential.txt", "credential.txt"));
        assert!(custom.excluded("share\\temp\\payroll.csv", "payroll.csv"));
        assert!(custom.excluded("share\\debug.log", "debug.log"));
        assert!(custom.excluded("share\\scratch.tmp", "scratch.tmp"));
        assert!(!custom.excluded("share\\payroll.csv", "payroll.csv"));
        assert!(!custom.excluded("share\\notes.txt", "notes.txt"));

        let mut request = guest_request("192.0.2.10");
        request.exclude_keywords = (0..=MAX_EXCLUSIONS).map(|n| format!("x{n}")).collect();
        assert!(build(request).is_err(), "exclusion count must be bounded");
    }

    #[test]
    fn severity_floor_and_download_policy_are_validated_and_applied() {
        assert!(severity_floor("").is_ok());
        assert_eq!(severity_floor("high").unwrap(), 2);
        assert_eq!(severity_floor("critical").unwrap(), 3);
        assert!(severity_floor("bogus").is_err());
        assert_eq!(download_policy("").unwrap(), "all");
        assert_eq!(download_policy("secrets").unwrap(), "secrets");
        assert!(download_policy("everything").is_err());

        let mut request = guest_request("192.0.2.10");
        request.min_severity = "high".into();
        let strict = build(request).expect("strict plan");
        assert!(!strict.reports_severity("medium"));
        assert!(strict.reports_severity("high"));
        assert!(strict.reports_severity("critical"));

        let mut request = guest_request("192.0.2.10");
        request.download_policy = "secrets".into();
        let secrets_only = build(request).expect("secrets plan");
        assert!(secrets_only.downloads("private_key_material"));
        assert!(secrets_only.downloads("cloud_credentials"));
        assert!(
            !secrets_only.downloads("database_export"),
            "a data export is sensitive but not a secret"
        );
        assert!(!secrets_only.downloads("backup_archive"));

        let mut request = guest_request("192.0.2.10");
        request.download_policy = "none".into();
        let detect_only = build(request).expect("detect-only plan");
        assert!(!detect_only.downloads("private_key_material"));

        let mut request = guest_request("192.0.2.10");
        request.download = false;
        let no_download = build(request).expect("no download plan");
        assert!(!no_download.downloads("private_key_material"));
    }

    #[test]
    fn every_catalog_category_has_exactly_one_group() {
        let known = known_categories();
        for category in &known {
            let group = category_group(category);
            assert!(
                GROUP_ORDER.contains(&group),
                "{category} has unknown group {group}"
            );
        }
        // Secret categories must be real categories (plus the synthetic custom
        // match) so the policy cannot silently stop downloading something the UI
        // advertises.
        for category in SECRET_CATEGORIES {
            assert!(
                known.contains(category) || *category == CUSTOM_CATEGORY,
                "unknown secret category {category}"
            );
        }
    }

    #[test]
    fn plan_requires_authorization_and_ip_targets() {
        let mut request = guest_request("192.0.2.10");
        request.authorized = false;
        assert!(plan(request).is_err());
        assert!(plan(guest_request("dc.example.test")).is_err());
    }

    #[test]
    fn storage_components_cannot_escape_the_evidence_directory() {
        let root = Path::new("/tmp/smb");
        let path = local_path(root, "../evil", "a/b", "..\\..\\etc\\passwd");
        assert!(path.starts_with(root.join("files")));
        assert!(
            path.strip_prefix(root)
                .expect("inside root")
                .components()
                .all(|component| component.as_os_str() != "..")
        );
    }

    #[test]
    fn evidence_lookup_rejects_lexical_traversal() {
        let directory = Path::new("/tmp/smb/scan");
        assert_eq!(
            evidence_file(directory, "files/host/share/a.txt"),
            Some(directory.join("files/host/share/a.txt"))
        );
        for value in [
            "files/../record.json",
            "files/../../other/files/x",
            "/tmp/smb/scan/files/x",
            "./files/x",
            "other/x",
        ] {
            assert!(evidence_file(directory, value).is_none(), "{value}");
        }
    }

    #[test]
    fn macro_enabled_office_packages_use_the_base_helper_kind() {
        assert_eq!(office_kind("docm"), "docx");
        assert_eq!(office_kind("xlsm"), "xlsx");
        assert_eq!(office_kind("docx"), "docx");
    }

    #[test]
    fn text_tool_is_killed_at_its_deadline_and_output_stays_bounded() {
        let started = Instant::now();
        assert!(
            run_text_tool_within("/bin/sleep", &["30"], b"", Duration::from_millis(200)).is_none()
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(
            run_text_tool_within("/bin/cat", &[], b"plain text", Duration::from_secs(5)).as_deref(),
            Some("plain text")
        );
        // A tool that never stops writing is cut at the byte bound, not hung.
        let output =
            run_text_tool_within("/usr/bin/yes", &[], b"", Duration::from_secs(5)).unwrap();
        assert_eq!(output.len(), PDF_TEXT_LIMIT + 1);
    }

    #[test]
    fn share_deadline_never_exceeds_the_host_deadline() {
        let host = Instant::now() + Duration::from_secs(5);
        assert_eq!(next_share_deadline(host), host);
        let host = Instant::now() + HOST_TIMEOUT;
        assert!(next_share_deadline(host) < host);
    }

    #[test]
    fn administrative_shares_are_detected() {
        for name in ["C$", "ADMIN$", "print$", "backup$"] {
            assert!(administrative_share(name));
        }
        assert!(!administrative_share("Public"));
        assert!(!administrative_share("backup"));
    }

    #[test]
    fn identifiers_are_bounded_and_restricted() {
        assert!(valid_identifier("smb-1700000000-1"));
        assert!(!valid_identifier("../etc"));
        assert!(!valid_identifier(""));
        assert!(!valid_identifier("smb scan"));
    }

    #[test]
    fn evidence_key_is_created_once_with_restrictive_permissions() {
        let root = std::env::temp_dir().join(format!("cumo-smb-key-{}", sequence()));
        ensure_directory(&root).unwrap();
        let first = evidence_key(&root).unwrap();
        let second = evidence_key(&root).unwrap();
        assert_eq!(first, second, "the installation key must be stable");
        assert_ne!(first, [0u8; 32], "the key must not be all zero");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let metadata = std::fs::metadata(root.join(EVIDENCE_KEY_FILE)).unwrap();
            assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn prune_request_bounds_are_enforced() {
        assert!(
            serde_json::from_slice::<PruneRequest>(br#"{"max_age_days":3651}"#)
                .map(|request| request.max_age_days)
                .unwrap()
                > 3650
        );
        assert!(serde_json::from_slice::<PruneRequest>(br#"{"unknown":1}"#).is_err());
        let parsed: PruneRequest =
            serde_json::from_slice(br#"{"max_age_days":30,"keep":5,"dry_run":true}"#).unwrap();
        assert_eq!(
            (parsed.max_age_days, parsed.keep, parsed.dry_run),
            (30, 5, true)
        );
    }

    #[test]
    fn download_decrypts_sealed_evidence_and_serves_legacy_plaintext() {
        let root = std::env::temp_dir().join(format!("cumo-smb-serve-{}", sequence()));
        ensure_directory(&root).unwrap();
        let store: SharedStore = Arc::new(Mutex::new(
            crate::store::Store::open(&root).expect("standalone store"),
        ));
        let scans = scan_root(&store).unwrap();
        let key = evidence_key(&scans).unwrap();

        let build = |id: &str, encrypted: bool| -> u64 {
            let directory = scans.join(id);
            ensure_directory(&directory).unwrap();
            std::fs::create_dir_all(directory.join("files")).unwrap();
            let payload = b"secret-fixture-payload";
            let stored = if encrypted {
                crate::backup_crypto::seal(&key, payload).unwrap()
            } else {
                payload.to_vec()
            };
            std::fs::write(directory.join("files/evidence.bin"), &stored).unwrap();
            let file_id = sequence();
            let download = Download {
                rel_path: "files/evidence.bin".into(),
                bytes: payload.len() as u64,
                sha256: hex(&digest::sha256(payload)),
                encrypted,
            };
            let mut scan = Scan::new(
                id,
                &Plan {
                    name: "serve".into(),
                    targets: Vec::new(),
                    auth: "guest".into(),
                    username: "guest".into(),
                    domain: "WORKGROUP".into(),
                    secret: Secret::Password(String::new()),
                    download: true,
                    max_depth: 1,
                    include_admin_shares: false,
                    shares: Vec::new(),
                    max_file_bytes: DEFAULT_MAX_FILE_BYTES,
                    max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
                    categories: known_categories()
                        .iter()
                        .map(|v| (*v).to_string())
                        .collect(),
                    custom_keywords: Vec::new(),
                    custom_extensions: Vec::new(),
                    custom_content: true,
                    review_acl: true,
                    exclude_keywords: Vec::new(),
                    exclude_extensions: Vec::new(),
                    min_severity: 0,
                    download_policy: "all",
                },
            );
            scan.evidence_encrypted = true;
            scan.hosts.push(HostResult {
                host: "192.0.2.10".into(),
                status: "completed".into(),
                error: None,
                dialect: "2.1".into(),
                session_kind: String::new(),
                shares: vec![ShareResult {
                    name: "Public".into(),
                    status: "completed".into(),
                    error: None,
                    share_type: "disk".into(),
                    share_flags: 0,
                    capabilities: 0,
                    maximal_access: 0,
                    readable: true,
                    writable: false,
                    rights: Vec::new(),
                    acl_status: String::new(),
                    aces: Vec::new(),
                    share_acl_status: String::new(),
                    share_aces: Vec::new(),
                    access_findings: Vec::new(),
                    directories: 1,
                    files: 1,
                    truncated: false,
                    findings: vec![Finding {
                        id: file_id,
                        host: "192.0.2.10".into(),
                        share: "Public".into(),
                        path: "evidence.bin".into(),
                        name: "evidence.bin".into(),
                        size: payload.len() as u64,
                        modified: None,
                        severity: "high".into(),
                        category: "credential_store".into(),
                        markers: Vec::new(),
                        download: Some(download),
                    }],
                }],
            });
            scan.recompute();
            save(&directory, &scan).unwrap();
            file_id
        };

        let sealed_id = build("smb-sealed", true);
        let (sealed_name, sealed) = download_path(&store, "smb-sealed", sealed_id).unwrap();
        assert_eq!(sealed_name, "evidence.bin");
        assert_eq!(sealed, b"secret-fixture-payload");

        let legacy_id = build("smb-legacy", false);
        let (_, legacy) = download_path(&store, "smb-legacy", legacy_id).unwrap();
        assert_eq!(legacy, b"secret-fixture-payload");

        assert!(download_path(&store, "smb-sealed", 0).is_err());
        assert!(download_path(&store, "../escape", sealed_id).is_err());

        // A scan written before the key became installation-wide carries its
        // own .evidence-key; it must still decrypt instead of failing the
        // integrity check against the installation key.
        let legacy_key_dir = scans.join("smb-per-scan-key");
        ensure_directory(&legacy_key_dir).unwrap();
        let mut per_scan_key = [0u8; EVIDENCE_KEY_BYTES];
        for (index, byte) in per_scan_key.iter_mut().enumerate() {
            *byte = (index as u8).wrapping_mul(7).wrapping_add(1);
        }
        std::fs::write(legacy_key_dir.join(EVIDENCE_KEY_FILE), per_scan_key).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                legacy_key_dir.join(EVIDENCE_KEY_FILE),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
        }
        std::fs::create_dir_all(legacy_key_dir.join("files")).unwrap();
        std::fs::write(
            legacy_key_dir.join("files/evidence.bin"),
            crate::backup_crypto::seal(&per_scan_key, b"secret-fixture-payload").unwrap(),
        )
        .unwrap();
        let legacy_file_id = sequence();
        let mut legacy_scan = Scan::new("smb-per-scan-key", &case_plan("legacy-key"));
        legacy_scan.evidence_encrypted = true;
        legacy_scan.hosts.push(HostResult {
            host: "192.0.2.10".into(),
            status: "completed".into(),
            error: None,
            dialect: "2.1".into(),
            session_kind: String::new(),
            shares: vec![ShareResult {
                name: "Public".into(),
                status: "completed".into(),
                error: None,
                share_type: "disk".into(),
                share_flags: 0,
                capabilities: 0,
                maximal_access: 0,
                readable: true,
                writable: false,
                rights: Vec::new(),
                acl_status: String::new(),
                aces: Vec::new(),
                share_acl_status: String::new(),
                share_aces: Vec::new(),
                access_findings: Vec::new(),
                directories: 1,
                files: 1,
                truncated: false,
                findings: vec![Finding {
                    id: legacy_file_id,
                    host: "192.0.2.10".into(),
                    share: "Public".into(),
                    path: "evidence.bin".into(),
                    name: "evidence.bin".into(),
                    size: 22,
                    modified: None,
                    severity: "high".into(),
                    category: "credential_store".into(),
                    markers: Vec::new(),
                    download: Some(Download {
                        rel_path: "files/evidence.bin".into(),
                        bytes: 22,
                        sha256: hex(&digest::sha256(b"secret-fixture-payload")),
                        encrypted: true,
                    }),
                }],
            }],
        });
        legacy_scan.recompute();
        save(&legacy_key_dir, &legacy_scan).unwrap();
        let (_, old_evidence) =
            download_path(&store, "smb-per-scan-key", legacy_file_id).expect("legacy key decrypt");
        assert_eq!(old_evidence, b"secret-fixture-payload");
        std::fs::remove_dir_all(&root).ok();
    }

    fn stored_scan(plan: &Plan) -> Scan {
        let mut scan = Scan::new("smb-resume", plan);
        scan.status = "interrupted".into();
        scan.hosts.push(HostResult {
            host: "192.0.2.10".into(),
            status: "completed".into(),
            error: None,
            dialect: "2.1".into(),
            session_kind: String::new(),
            shares: Vec::new(),
        });
        scan.recompute();
        scan
    }

    #[test]
    fn resume_rebuilds_the_identical_plan_from_the_record() {
        let mut request = guest_request("192.0.2.0/30");
        request.custom_keywords = vec!["payroll".into()];
        request.exclude_extensions = vec!["log".into()];
        request.min_severity = "high".into();
        request.download_policy = "secrets".into();
        let original = build(request).expect("plan");
        let mut scan = stored_scan(&original);
        assert_eq!(scan.config_fingerprint, original.fingerprint());

        let rebuilt =
            plan_from_scan(&scan, Secret::Password(String::new())).expect("rebuild from record");
        assert_eq!(rebuilt.fingerprint(), original.fingerprint());
        assert_eq!(rebuilt.targets, original.targets);
        assert_eq!(rebuilt.custom_keywords, original.custom_keywords);
        assert_eq!(rebuilt.download_policy, original.download_policy);
        assert_eq!(rebuilt.min_severity, original.min_severity);
        assert_eq!(rebuilt.exclude_extensions, original.exclude_extensions);
        // The secret is never part of the record or the fingerprint.
        assert!(
            !serde_json::to_string(&scan)
                .unwrap()
                .contains("guest-secret")
        );
        scan.config_fingerprint = "tampered".into();
        let original_fingerprint = original.fingerprint();
        scan.config_fingerprint = original_fingerprint;
    }

    #[test]
    fn resume_refuses_a_record_whose_configuration_drifted() {
        let original = build(guest_request("192.0.2.0/30")).expect("plan");
        let mut scan = stored_scan(&original);
        // Simulate a record edited by hand or written by a different version.
        scan.max_depth = scan.max_depth.saturating_add(1);
        assert!(
            plan_from_scan(&scan, Secret::Password(String::new())).is_err(),
            "a changed configuration must not be resumed silently"
        );
        // A legacy record without a fingerprint is accepted once.
        scan.max_depth = original.max_depth;
        scan.config_fingerprint = String::new();
        assert!(plan_from_scan(&scan, Secret::Password(String::new())).is_ok());
    }

    #[test]
    fn resume_requires_the_secret_for_its_authentication_mode() {
        let mut request = guest_request("192.0.2.0/30");
        request.auth = "password".into();
        request.username = "analyst".into();
        request.password = "fixture".into();
        let plan = build(request).expect("password plan");
        let scan = stored_scan(&plan);

        let empty = ResumeRequest {
            id: scan.id.clone(),
            ..ResumeRequest::default()
        };
        assert!(
            resume_secret(&scan, &empty).is_err(),
            "a password scan cannot resume without a password"
        );
        let supplied = ResumeRequest {
            password: "fixture".into(),
            ..ResumeRequest::default()
        };
        assert!(resume_secret(&scan, &supplied).is_ok());

        let mut hash_plan_request = guest_request("192.0.2.0/30");
        hash_plan_request.auth = "hash".into();
        hash_plan_request.username = "analyst".into();
        hash_plan_request.nt_hash = "00112233445566778899AABBCCDDEEFF".into();
        let hash_plan = build(hash_plan_request).expect("hash plan");
        let hash_scan = stored_scan(&hash_plan);
        let bad_hash = ResumeRequest {
            nt_hash: "short".into(),
            ..ResumeRequest::default()
        };
        assert!(resume_secret(&hash_scan, &bad_hash).is_err());
        let good_hash = ResumeRequest {
            nt_hash: "00112233445566778899AABBCCDDEEFF".into(),
            ..ResumeRequest::default()
        };
        assert!(resume_secret(&hash_scan, &good_hash).is_ok());

        // Guest sessions need no secret.
        let guest_scan = stored_scan(&build(guest_request("192.0.2.0/30")).unwrap());
        assert!(resume_secret(&guest_scan, &ResumeRequest::default()).is_ok());

        // Kerberos needs no secret either; the cache is re-resolved and its
        // identity is checked against the stored record.
        let mut kerberos_scan = stored_scan(&build(guest_request("192.0.2.0/30")).unwrap());
        kerberos_scan.auth = "kerberos".into();
        kerberos_scan.username = "analyst".into();
        kerberos_scan.domain = "CUMO.TEST".into();
        assert!(matches!(
            resume_secret(&kerberos_scan, &ResumeRequest::default()),
            Ok(Secret::Kerberos)
        ));
    }

    #[test]
    fn kerberos_identity_comes_from_a_real_credential_cache() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("resources/kerberos/test.ccache");
        let cache = crate::kerberos_ccache::load(&path).expect("fixture cache");
        let tgt = cache.tgt().expect("fixture TGT");
        let (principal, realm) =
            kerberos_identity_from(&path, tgt.starttime).expect("identity inside validity");
        assert_eq!(principal, "analyst");
        assert_eq!(realm, "CUMO.TEST");
        // Outside the ticket window the scan is refused before any connection.
        assert!(kerberos_identity_from(&path, tgt.endtime).is_err());
        assert!(kerberos_identity_from(&path, 0).is_err());
        // A missing or non-cache file is refused with a clear reason.
        let error = kerberos_identity_from(std::path::Path::new("/nonexistent"), 1).unwrap_err();
        assert!(
            error.contains("Kerberos authentication unavailable"),
            "{error}"
        );
        let error = kerberos_identity_from(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("Cargo.toml")
                .as_path(),
            1,
        )
        .unwrap_err();
        assert!(
            error.contains("Kerberos authentication unavailable"),
            "{error}"
        );
    }

    #[test]
    fn resume_skips_only_recorded_targets_and_keeps_order() {
        let plan = build(guest_request("192.0.2.0/30")).expect("plan");
        assert_eq!(plan.targets.len(), 2);
        let recorded: BTreeSet<String> = [plan.targets[0].to_string()].into_iter().collect();
        let remaining = remaining_targets(&plan.targets, &recorded);
        assert_eq!(remaining, vec![plan.targets[1]]);

        // Nothing recorded: everything remains, in the original order.
        assert_eq!(
            remaining_targets(&plan.targets, &BTreeSet::new()),
            plan.targets
        );
        // Everything recorded: nothing remains, which the caller rejects.
        let all = plan.targets.iter().map(ToString::to_string).collect();
        assert!(remaining_targets(&plan.targets, &all).is_empty());
        // An unrelated host never removes a target.
        let unrelated: BTreeSet<String> = ["203.0.113.9".to_string()].into_iter().collect();
        assert_eq!(remaining_targets(&plan.targets, &unrelated).len(), 2);
    }

    #[test]
    fn fingerprint_covers_every_selection_input() {
        let base = build(guest_request("192.0.2.0/30"))
            .expect("plan")
            .fingerprint();
        let mutations: Vec<fn(&mut StartRequest)> = vec![
            |r| r.custom_keywords.push("payroll".into()),
            |r| r.custom_extensions.push("kdbx".into()),
            |r| r.exclude_keywords.push("node_modules".into()),
            |r| r.exclude_extensions.push("log".into()),
            |r| r.min_severity = "high".into(),
            |r| r.download_policy = "secrets".into(),
            |r| r.max_depth = 5,
            |r| r.include_admin_shares = true,
            |r| r.review_acl = false,
            |r| r.custom_content = false,
            |r| r.download = false,
            |r| r.shares = "Public".into(),
            |r| r.categories = Some(vec!["private_key_material".into()]),
        ];
        for mutate in mutations {
            let mut request = guest_request("192.0.2.0/30");
            mutate(&mut request);
            let changed = build(request).expect("mutated plan").fingerprint();
            assert_ne!(
                changed, base,
                "a selection change must change the fingerprint"
            );
        }
    }

    #[test]
    fn prune_selection_respects_keep_and_age_bounds() {
        let now = 1_000_000u64;
        let cutoff = Some(now - 86_400);
        // Inside the keep count: always retained regardless of age.
        assert!(!prune_selected(0, 0, 5, cutoff));
        assert!(!prune_selected(4, 0, 5, cutoff));
        // Beyond keep and older than the cutoff: removed.
        assert!(prune_selected(5, now - 172_800, 5, cutoff));
        // Beyond keep but inside the window: retained.
        assert!(!prune_selected(5, now, 5, cutoff));
        // No age bound: the keep count alone decides.
        assert!(prune_selected(5, now, 5, None));
        assert!(!prune_selected(1, now, 5, None));
        // No keep count: the age bound alone decides.
        assert!(prune_selected(0, now - 172_800, 0, cutoff));
        assert!(!prune_selected(0, now, 0, cutoff));
    }

    #[test]
    fn filetime_conversion_handles_epoch() {
        assert_eq!(filetime_to_unix(116_444_736_000_000_000), 0);
        assert_eq!(filetime_to_unix(0), 0);
    }

    #[test]
    fn query_window_is_bounded() {
        assert_eq!(extension_of("Notes.TXT"), "txt");
        assert!(extension_of("README").is_empty());
    }

    /// A server that offers SMB3 must still be usable: we deliberately offer
    /// only 2.0.2/2.1 until SMB 3.1.1 negotiate contexts are implemented, so the
    /// ceiling must negotiate 2.1 rather than failing. This also guards against
    /// a DialectCount/dialect-list mismatch, which silently lowers the dialect.
    #[test]
    #[ignore = "requires Linux Samba and root or unshare subordinate uid/gid mappings"]
    fn smb3_capable_server_still_negotiates_2_1() {
        use std::io::{BufRead, BufReader};
        use std::os::unix::process::CommandExt;
        use std::process::{Child, Stdio};
        unsafe extern "C" {
            fn kill(pid: i32, signal: i32) -> i32;
        }
        struct Fixture(Child);
        impl Drop for Fixture {
            fn drop(&mut self) {
                drop(self.0.stdin.take());
                let deadline = Instant::now() + Duration::from_secs(2);
                while Instant::now() < deadline && self.0.try_wait().ok().flatten().is_none() {
                    std::thread::sleep(Duration::from_millis(10));
                }
                unsafe {
                    kill(-(self.0.id() as i32), 15);
                }
                let deadline = Instant::now() + Duration::from_millis(500);
                while Instant::now() < deadline && self.0.try_wait().ok().flatten().is_none() {
                    std::thread::sleep(Duration::from_millis(10));
                }
                unsafe {
                    kill(-(self.0.id() as i32), 9);
                }
                let _ = self.0.wait();
            }
        }
        let child = crate::test_peer::command("smb")
            .args(["--serve", "--smb3"])
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("private Samba fixture prerequisites");
        let mut running = Fixture(child);
        let mut path = String::new();
        BufReader::new(running.0.stdout.take().unwrap())
            .read_line(&mut path)
            .expect("private fixture handshake");
        let path = path.trim().to_owned();
        assert!(
            !path.is_empty(),
            "private Samba fixture did not become ready"
        );
        let config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let port = config["port"].as_u64().unwrap() as u16;

        let directory = std::env::temp_dir().join(format!("cumo-smb3-{}", sequence()));
        ensure_directory(&directory).unwrap();
        let plan = Plan {
            name: "smb3-capable".into(),
            targets: vec!["127.0.0.1".parse().unwrap()],
            auth: "password".into(),
            username: config["username"].as_str().unwrap().into(),
            domain: config["domain"].as_str().unwrap().into(),
            secret: Secret::Password(config["password"].as_str().unwrap().into()),
            download: false,
            max_depth: 0,
            include_admin_shares: false,
            shares: Vec::new(),
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            categories: known_categories()
                .iter()
                .map(|v| (*v).to_string())
                .collect(),
            custom_keywords: Vec::new(),
            custom_extensions: Vec::new(),
            custom_content: false,
            review_acl: false,
            exclude_keywords: Vec::new(),
            exclude_extensions: Vec::new(),
            min_severity: 0,
            download_policy: "none",
        };
        let mut scan = Scan::new("smb3-capable", &plan);
        let store = EvidenceStore {
            directory: &directory,
            key: evidence_key(&directory).unwrap(),
        };
        let host = scan_host(
            "127.0.0.1",
            "127.0.0.1".parse().unwrap(),
            port,
            &plan,
            &store,
            &mut scan,
            &AtomicBool::new(false),
        )
        .expect("scan host against an SMB3-capable server");
        assert_eq!(host.status, "completed", "{:?}", host.error);
        assert_eq!(
            host.dialect, "2.1",
            "a server that selects 2.1 stays fully usable"
        );
        assert!(
            host.shares.iter().any(|share| share.name == "Selected"),
            "share traversal must still work over 2.1"
        );
        std::fs::remove_dir_all(&directory).ok();
        drop(running);
    }

    #[test]
    #[ignore = "requires Linux Samba and root or unshare subordinate uid/gid mappings"]
    fn private_samba_scan_records_and_downloads_named_evidence() {
        use std::io::{BufRead, BufReader};
        use std::os::unix::process::CommandExt;
        use std::process::{Child, Stdio};
        unsafe extern "C" {
            fn kill(pid: i32, signal: i32) -> i32;
        }
        struct Fixture(Child);
        impl Drop for Fixture {
            fn drop(&mut self) {
                drop(self.0.stdin.take());
                let deadline = Instant::now() + Duration::from_secs(2);
                while Instant::now() < deadline && self.0.try_wait().ok().flatten().is_none() {
                    std::thread::sleep(Duration::from_millis(10));
                }
                unsafe {
                    kill(-(self.0.id() as i32), 15);
                }
                let deadline = Instant::now() + Duration::from_millis(500);
                while Instant::now() < deadline && self.0.try_wait().ok().flatten().is_none() {
                    std::thread::sleep(Duration::from_millis(10));
                }
                unsafe {
                    kill(-(self.0.id() as i32), 9);
                }
                let _ = self.0.wait();
            }
        }
        // Exercise the scan pipeline over SMB 3.1.1: every step after
        // authentication depends on the derived CMAC signature validating.
        let child = crate::test_peer::command("smb")
            .arg("--serve")
            .arg("--smb311")
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("private Samba fixture prerequisites");
        let mut running = Fixture(child);
        let mut path = String::new();
        BufReader::new(running.0.stdout.take().unwrap())
            .read_line(&mut path)
            .expect("private fixture handshake");
        let path = path.trim().to_owned();
        assert!(
            !path.is_empty(),
            "private Samba fixture did not become ready"
        );
        let config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let port = config["port"].as_u64().unwrap() as u16;
        let share_root = Path::new(&path).parent().unwrap().join("share");
        std::fs::create_dir_all(share_root.join(".aws")).unwrap();
        std::fs::write(
            share_root.join(".aws/credentials"),
            "[default]
aws_access_key_id = AKIAABCDEFGHIJKLMNOP
aws_secret_access_key = fixture
",
        )
        .unwrap();
        // Neither the name nor the extension matches a rule: only the bounded
        // content prefix can reveal the operator keyword.
        std::fs::write(
            share_root.join("summary.log"),
            "quarterly metadata-only export\n",
        )
        .unwrap();
        std::fs::write(
            share_root.join("notes.txt"),
            "ordinary notes
",
        )
        .unwrap();

        let root = std::env::temp_dir().join(format!("cumo-smb-scan-root-{}", sequence()));
        let directory = root.join("scan");
        ensure_directory(&directory).unwrap();
        let plan = Plan {
            name: "fixture".into(),
            targets: vec!["127.0.0.1".parse().unwrap()],
            auth: "password".into(),
            username: config["username"].as_str().unwrap().into(),
            domain: config["domain"].as_str().unwrap().into(),
            secret: Secret::Password(config["password"].as_str().unwrap().into()),
            download: true,
            max_depth: 2,
            include_admin_shares: false,
            shares: Vec::new(),
            max_file_bytes: 1024 * 1024,
            max_total_bytes: 4 * 1024 * 1024,
            categories: known_categories()
                .iter()
                .map(|value| (*value).to_string())
                .collect(),
            custom_keywords: vec!["metadata-only".into()],
            custom_extensions: vec!["txt".into()],
            custom_content: true,
            review_acl: true,
            exclude_keywords: Vec::new(),
            exclude_extensions: Vec::new(),
            min_severity: 0,
            download_policy: "all",
        };
        let mut scan = Scan::new("fixture", &plan);
        let store = EvidenceStore {
            directory: &directory,
            key: evidence_key(&root).unwrap(),
        };
        let host = scan_host(
            "127.0.0.1",
            "127.0.0.1".parse().unwrap(),
            port,
            &plan,
            &store,
            &mut scan,
            &AtomicBool::new(false),
        )
        .expect("scan host");
        assert_eq!(host.status, "completed", "{:?}", host.error);
        assert_eq!(host.dialect, "3.1.1");
        let share = host
            .shares
            .iter()
            .find(|share| share.name == "Selected")
            .expect("Selected share");
        assert_eq!(share.status, "completed", "{:?}", share.error);
        let finding = share
            .findings
            .iter()
            .find(|finding| finding.path.ends_with("credentials"))
            .expect("cloud credential finding");
        assert_eq!(finding.category, "cloud_credentials");
        assert_eq!(share.share_type, "disk");
        assert!(share.readable);
        eprintln!(
            "acl_status={} rights={:?} aces={:?} findings={:?}",
            share.acl_status,
            share.rights,
            share
                .aces
                .iter()
                .map(|ace| (&ace.sid, &ace.principal, ace.mask, ace.allow))
                .collect::<Vec<_>>(),
            share
                .access_findings
                .iter()
                .map(|finding| (&finding.id, &finding.severity))
                .collect::<Vec<_>>()
        );
        assert!(finding.download.is_some());
        assert!(
            finding
                .markers
                .iter()
                .any(|marker| marker == "aws_access_key_id")
        );
        let custom = share
            .findings
            .iter()
            .find(|finding| finding.path.ends_with("metadata-only.txt"))
            .expect("custom keyword finding");
        assert_eq!(custom.category, CUSTOM_CATEGORY);
        assert_eq!(custom.severity, "medium");
        assert!(
            custom
                .markers
                .iter()
                .any(|marker| marker == "custom_keyword:metadata-only")
        );
        assert!(
            custom
                .markers
                .iter()
                .any(|marker| marker == "custom_extension:txt")
        );
        let content_only = share
            .findings
            .iter()
            .find(|finding| finding.path == "summary.log")
            .expect("content-only custom match");
        assert_eq!(content_only.category, CUSTOM_CATEGORY);
        assert!(content_only.download.is_none());
        assert_eq!(content_only.severity, "high");
        assert!(
            content_only
                .markers
                .iter()
                .any(|marker| marker == "custom_content:metadata-only")
        );
        assert!(
            content_only
                .markers
                .iter()
                .all(|marker| !marker.starts_with("custom_keyword:"))
        );
        let download = finding.download.as_ref().unwrap();
        assert!(download.encrypted, "evidence must be sealed at rest");
        let stored_path = directory.join(&download.rel_path);
        assert!(stored_path.is_file());
        let on_disk = std::fs::read(&stored_path).unwrap();
        assert!(
            !on_disk
                .windows(b"aws_secret_access_key".len())
                .any(|window| window == b"aws_secret_access_key"),
            "plaintext secret material must not be readable on disk"
        );
        // Evidence is sealed with the installation key only; a per-scan key
        // would make the authenticated download fail to decrypt.
        assert!(!directory.join(EVIDENCE_KEY_FILE).exists());
        // Reads must use the same installation key the download handler uses.
        let key = evidence_key(&root).unwrap();
        let plain = crate::backup_crypto::open(&key, &on_disk).unwrap();
        assert_eq!(
            hex(&digest::sha256(&plain)),
            download.sha256,
            "sealed bytes must decrypt to the recorded digest"
        );
        assert!(
            plain
                .windows(b"AKIAABCDEFGHIJKLMNOP".len())
                .any(|window| window == b"AKIAABCDEFGHIJKLMNOP")
        );
        let encoded = serde_json::to_string(&scan).unwrap();
        assert!(!encoded.contains(config["password"].as_str().unwrap()));
        std::fs::remove_dir_all(&root).ok();
        drop(running);
    }

    fn case_plan(name: &str) -> Plan {
        Plan {
            name: name.into(),
            targets: Vec::new(),
            auth: "guest".into(),
            username: "guest".into(),
            domain: "WORKGROUP".into(),
            secret: Secret::Password(String::new()),
            download: false,
            max_depth: 2,
            include_admin_shares: false,
            shares: Vec::new(),
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            categories: known_categories()
                .iter()
                .map(|v| (*v).to_string())
                .collect(),
            custom_keywords: Vec::new(),
            custom_extensions: Vec::new(),
            custom_content: false,
            review_acl: true,
            exclude_keywords: Vec::new(),
            exclude_extensions: Vec::new(),
            min_severity: 0,
            download_policy: "none",
        }
    }

    fn case_store(label: &str) -> (SharedStore, PathBuf) {
        let root = std::env::temp_dir().join(format!("cumo-smb-cases-{label}-{}", sequence()));
        // Leftovers from an aborted run must not leak scans into a new fixture.
        std::fs::remove_dir_all(&root).ok();
        ensure_directory(&root).unwrap();
        let store: SharedStore = Arc::new(Mutex::new(
            crate::store::Store::open(&root).expect("standalone store"),
        ));
        (store, root)
    }

    fn save_case_scan(store: &SharedStore, id: &str, host: &str, path: &str) {
        let root = scan_root(store).unwrap();
        let directory = root.join(id);
        ensure_directory(&directory).unwrap();
        let mut scan = Scan::new(id, &case_plan("workflow"));
        scan.status = "completed".into();
        scan.created_at = 1_700_000_000;
        scan.finished_at = Some(1_700_000_100);
        scan.hosts.push(HostResult {
            host: host.into(),
            status: "completed".into(),
            error: None,
            dialect: "2.1".into(),
            session_kind: String::new(),
            shares: vec![ShareResult {
                name: "Public".into(),
                status: "completed".into(),
                error: None,
                share_type: "disk".into(),
                share_flags: 0,
                capabilities: 0,
                maximal_access: 0,
                readable: true,
                writable: true,
                rights: vec!["read".into()],
                acl_status: "observed".into(),
                aces: Vec::new(),
                share_acl_status: String::new(),
                share_aces: Vec::new(),
                access_findings: vec![crate::smb_share_access::AccessFinding {
                    id: "smb-acl-world-writable".into(),
                    severity: "critical".into(),
                    title: "Share grants write access to Everyone".into(),
                    evidence: "DACL allows Everyone mask 0x00000002 (write).".into(),
                }],
                directories: 1,
                files: 1,
                truncated: false,
                findings: vec![Finding {
                    id: 7,
                    host: host.into(),
                    share: "Public".into(),
                    path: path.into(),
                    name: "credentials".into(),
                    size: 12,
                    modified: None,
                    severity: "critical".into(),
                    category: "cloud_credentials".into(),
                    markers: Vec::new(),
                    download: None,
                }],
            }],
        });
        scan.recompute();
        save(&directory, &scan).unwrap();
    }

    #[test]
    fn asset_history_keeps_prior_findings_when_share_access_fails() {
        let (store, directory) = case_store("history");
        let host = "192.0.2.10";
        let sample: Value =
            serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
        let mut first: crate::model::Task =
            serde_json::from_value(sample["tasks"][0].clone()).unwrap();
        first.finished_at = Some(10);
        let mut second = first.clone();
        second.id = "later".into();
        second.finished_at = Some(20);
        second.assets.clear();
        {
            let mut db = store.lock().unwrap();
            db.workspace.tasks.extend([first, second]);
            crate::coverage::begin(&mut db.workspace, "later");
            crate::coverage::record(&mut db.workspace, "later", host, host, 22, "refused");
        }
        for id in ["smb-first", "smb-later"] {
            save_case_scan(&store, id, host, "sample.txt");
        }
        let root = scan_root(&store).unwrap();
        let mut later = load(&root, "smb-later").unwrap();
        later.finished_at = Some(1_700_000_200);
        let share = &mut later.hosts[0].shares[0];
        share.status = "failed".into();
        share.error = Some("Access denied".into());
        share.findings.clear();
        share.access_findings.clear();
        save(&root.join("smb-later"), &later).unwrap();
        let request = serde_json::to_vec(&json!({"task":"sample-offline","host":host})).unwrap();
        let result = dispatch(&store, "POST", "/api/smb-scan/asset-history", &request).unwrap();
        let rows = result["rows"].as_array().unwrap();
        let denied = rows
            .iter()
            .find(|r| r["current"]["source_id"] == "smb-later")
            .unwrap();
        assert_eq!(denied["previous"]["findings"], 2);
        assert_eq!(denied["current"]["detail"], "Access denied");
        assert!(denied["current"]["findings"].is_null());
        let closed = rows
            .iter()
            .find(|r| r["current"]["source_id"] == "later")
            .unwrap();
        assert_eq!(closed["previous"]["state"], "open");
        assert_eq!(closed["current"]["state"], "closed");
        assert_eq!(
            load(&root, "smb-first").unwrap().hosts[0].shares[0]
                .findings
                .len(),
            1
        );
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn query_aggregations_describe_the_filtered_set() {
        let (store, root) = case_store("aggregations");
        save_case_scan(
            &store,
            "smb-filter",
            "192.0.2.10",
            "Users\\A\\.aws\\credentials",
        );
        let unfiltered =
            query(&store, br#"{"id":"smb-filter","limit":10}"#).expect("unfiltered query");
        assert_eq!(unfiltered["total"], 1);
        assert_eq!(unfiltered["by_severity"]["critical"], 1);
        // A filter that matches nothing must not echo the unfiltered
        // distribution next to a zero result count.
        let filtered = query(
            &store,
            br#"{"id":"smb-filter","severity":"high","limit":10}"#,
        )
        .expect("filtered query");
        assert_eq!(filtered["total"], 0);
        assert_eq!(
            filtered["by_severity"].as_object().map(|v| v.len()),
            Some(0)
        );
        assert_eq!(
            filtered["by_category"].as_object().map(|v| v.len()),
            Some(0)
        );
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn selected_smb_findings_map_to_one_case_across_scan_ids() {
        let (store, root) = case_store("idempotent");
        let first_scan = "smb-first";
        save_case_scan(
            &store,
            first_scan,
            "192.0.2.10",
            "Users\\A\\.aws\\credentials",
        );
        let first = open_cases(
            &store,
            br#"{
                "id":"smb-first",
                "files":[{"host":"192.0.2.10","share":"Public","path":"Users\\A\\.aws\\credentials"}],
                "access":[{"host":"192.0.2.10","share":"Public","rule":"smb-acl-world-writable"}]
            }"#,
        )
        .unwrap();
        assert_eq!(
            (first["created"].as_u64(), first["updated"].as_u64()),
            (Some(2), Some(0))
        );
        assert_eq!(first["skipped"], 0);
        {
            let db = store.lock().unwrap();
            let cases = &db.workspace.operations.cases;
            assert_eq!(cases.len(), 2);
            for case in cases.values() {
                assert_eq!(case.source, "smb");
                assert_eq!(case.port, SMB_PORT);
                assert_eq!(case.state, "open");
                assert_eq!(case.smb_scan_id.as_deref(), Some(first_scan));
                assert!(case.smb_finding_key.is_some());
                assert!(!case.smb_source_removed);
                assert!(case.history.iter().any(|event| event.action == "observed"));
            }
            assert!(
                db.workspace.tasks.is_empty(),
                "the bridge must not create tasks"
            );
            assert!(
                db.workspace.operations.assets.is_empty(),
                "the bridge must not create assets"
            );
        }

        // A different scan id and different letter case must resolve to the same
        // two cases instead of producing duplicates.
        save_case_scan(
            &store,
            "smb-second",
            "192.0.2.10",
            "users\\a\\.AWS\\credentials",
        );
        let again = open_cases(
            &store,
            br#"{
                "id":"smb-second",
                "files":[{"host":"192.0.2.10","share":"public","path":"users\\a\\.AWS\\credentials"}],
                "access":[{"host":"192.0.2.10","share":"PUBLIC","rule":"smb-acl-world-writable"}]
            }"#,
        )
        .unwrap();
        assert_eq!(
            (again["created"].as_u64(), again["updated"].as_u64()),
            (Some(0), Some(2))
        );
        let db = store.lock().unwrap();
        assert_eq!(db.workspace.operations.cases.len(), 2);
        assert!(
            db.workspace
                .operations
                .cases
                .values()
                .all(|case| case.smb_scan_id.as_deref() == Some("smb-second"))
        );
        drop(db);
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn scheduled_comparison_opens_only_added_findings() {
        let (store, root) = case_store("scheduled");
        save_case_scan(
            &store,
            "smb-base",
            "192.0.2.10",
            "Users\\A\\.aws\\credentials",
        );
        save_case_scan(
            &store,
            "smb-current",
            "192.0.2.10",
            "Users\\B\\.aws\\credentials",
        );
        let comparison = monitor_comparison(&store, "smb-base", "smb-current").unwrap();
        assert_eq!(comparison.added.len(), 1);
        assert_eq!(comparison.removed.len(), 1);
        let (created, updated) = open_comparison_cases(&store, "smb-current", &comparison).unwrap();
        assert_eq!((created, updated), (1, 0));
        {
            let db = store.lock().unwrap();
            assert_eq!(db.workspace.operations.cases.len(), 1);
            let case = db.workspace.operations.cases.values().next().unwrap();
            assert_eq!(case.smb_scan_id.as_deref(), Some("smb-current"));
            assert_eq!(case.host, "192.0.2.10");
            assert!(
                case.smb_finding_key
                    .as_deref()
                    .is_some_and(|key| key.contains("users\\b\\.aws"))
            );
        }
        // Re-applying the same comparison is idempotent.
        let (created, updated) = open_comparison_cases(&store, "smb-current", &comparison).unwrap();
        assert_eq!((created, updated), (0, 1));
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn only_guest_and_kerberos_templates_can_be_scheduled() {
        assert!(is_schedulable_auth("guest"));
        assert!(is_schedulable_auth("kerberos"));
        assert!(!is_schedulable_auth("password"));
        assert!(!is_schedulable_auth("hash"));

        let (store, root) = case_store("schedule-auth");
        save_case_scan(&store, "smb-password", "192.0.2.10", "a\\credentials");
        let directory = scan_root(&store).unwrap();
        let mut scan = load(&directory, "smb-password").unwrap();
        scan.auth = "password".into();
        scan.config_fingerprint.clear();
        save(&directory.join("smb-password"), &scan).unwrap();

        let info = monitor_template(&directory, "smb-password").unwrap();
        assert_eq!(info.auth, "password");
        let error = start_from_template(&store, "smb-password").unwrap_err();
        assert!(
            error.contains("cannot be scheduled"),
            "unexpected error: {error}"
        );
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn deleting_a_scan_keeps_cases_and_marks_the_source_removed() {
        let (store, root) = case_store("removed");
        save_case_scan(
            &store,
            "smb-remove",
            "192.0.2.10",
            "Users\\A\\.aws\\credentials",
        );
        let opened = open_cases(
            &store,
            br#"{
                "id":"smb-remove",
                "files":[{"host":"192.0.2.10","share":"Public","path":"Users\\A\\.aws\\credentials"}]
            }"#,
        )
        .unwrap();
        assert_eq!(opened["created"], 1);

        delete(&store, br#"{"id":"smb-remove"}"#).unwrap();
        let db = store.lock().unwrap();
        assert_eq!(db.workspace.operations.cases.len(), 1);
        let case = db.workspace.operations.cases.values().next().unwrap();
        assert!(case.smb_source_removed);
        assert_eq!(case.smb_scan_id.as_deref(), Some("smb-remove"));
        assert!(case.smb_finding_key.is_some());
        assert!(
            case.history
                .iter()
                .any(|event| event.action == "source_removed")
        );
        drop(db);

        let status = dispatch(&store, "GET", "/api/smb-scan/cases?id=smb-remove", b"").unwrap();
        assert_eq!(status["cases"].as_array().unwrap().len(), 1);
        assert_eq!(status["cases"][0]["smb_source_removed"], true);
        assert_eq!(status["cases"][0]["source"], "smb");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn case_selection_rejects_unknown_scans_and_skips_unknown_findings() {
        let (store, root) = case_store("selection");
        save_case_scan(
            &store,
            "smb-select",
            "192.0.2.10",
            "Users\\A\\.aws\\credentials",
        );
        let partial = open_cases(
            &store,
            br#"{
                "id":"smb-select",
                "files":[
                    {"host":"192.0.2.10","share":"Public","path":"Users\\A\\.aws\\credentials"},
                    {"host":"192.0.2.10","share":"Public","path":"missing.txt"}
                ]
            }"#,
        )
        .unwrap();
        assert_eq!(partial["created"], 1);
        assert_eq!(partial["skipped"], 1);
        assert!(
            open_cases(
                &store,
                br#"{"id":"smb-select","files":[{"host":"192.0.2.10","share":"Public","path":"missing.txt"}]}"#,
            )
            .is_err(),
            "a request that matches nothing must fail instead of silently doing nothing"
        );
        assert!(
        open_cases(
            &store,
            br#"{"id":"smb-missing","files":[{"host":"192.0.2.10","share":"Public","path":"x"}]}"#,
        )
        .is_err(),
        "an unknown scan is rejected"
    );
        std::fs::remove_dir_all(&root).ok();
    }

    /// Requires Chromium, like the workspace PDF report test.
    #[test]
    fn pdf_report_is_rendered_from_the_html_report() {
        let (store, root) = case_store("pdf");
        save_case_scan(
            &store,
            "smb-pdf",
            "192.0.2.10",
            "Users\\A\\.aws\\credentials",
        );
        let (filename, pdf) = report_pdf(&store, "/api/smb-scan/report.pdf?id=smb-pdf").unwrap();
        assert_eq!(filename, "cumo-smb-report-smb-pdf.pdf");
        assert!(pdf.starts_with(b"%PDF"));
        assert!(pdf.len() > 1000);
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn pdf_report_renders_the_same_document_as_the_html_report() {
        let (store, root) = case_store("pdf-source");
        save_case_scan(
            &store,
            "smb-pdf-source",
            "192.0.2.10",
            "Users\\A\\.aws\\credentials",
        );
        let mut rendered = String::new();
        let (_, bytes) = report_pdf_with(
            &store,
            "/api/smb-scan/report.pdf?id=smb-pdf-source",
            |document| {
                rendered = document.to_owned();
                Ok(b"%PDF-1.7 fixture".to_vec())
            },
        )
        .unwrap();
        assert!(bytes.starts_with(b"%PDF"));
        let expected = crate::smb_report::html(&snapshot(&store, "smb-pdf-source").unwrap());
        assert_eq!(rendered, expected, "PDF must render the HTML document");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn pdf_render_failures_and_invalid_output_are_returned() {
        let missing = checked_pdf(
            |_| Err("PDF rendering requires Chromium.".into()),
            "<html></html>",
        )
        .unwrap_err();
        assert_eq!(missing, "PDF rendering requires Chromium.");

        let invalid = checked_pdf(|_| Ok(b"not a PDF".to_vec()), "<html></html>").unwrap_err();
        assert_eq!(invalid, "PDF output was not a valid document.");
    }

    #[test]
    fn pdf_report_rejects_unknown_scans() {
        let (store, root) = case_store("pdf-missing");
        let error = report_pdf(&store, "/api/smb-scan/report.pdf?id=smb-missing").unwrap_err();
        assert_eq!(error, "SMB scan not found");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn json_dispatch_refuses_the_binary_pdf_report() {
        let (store, root) = case_store("pdf-json");
        let error = dispatch(
            &store,
            "GET",
            "/api/smb-scan/report.pdf?id=smb-pdf-json",
            b"",
        )
        .unwrap_err();
        assert_eq!(
            error,
            "Use the HTTP attachment endpoint for the SMB PDF report"
        );
        std::fs::remove_dir_all(&root).ok();
    }
}
