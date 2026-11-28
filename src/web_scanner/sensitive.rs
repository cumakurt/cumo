// SPDX-License-Identifier: AGPL-3.0-only
//! Sensitive file/backup/directory candidate generation for plan5.
//!
//! The generator is pure and deterministic: it reads no clock, environment or
//! randomness, deduplicates by exact path and returns the same corpus for the same
//! inputs regardless of input ordering. It only produces ordinary scoped paths;
//! scope, policy, robots, pacing and budget gates belong to the caller.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

use super::paths;
use super::scope;
use super::sensitive_evidence::Evidence;

/// Maximum number of observed directories considered in one generation pass.
const MAX_OBSERVED_DIRECTORIES: usize = 64;
/// Maximum finding rows retained in one sensitive-discovery report section.
pub const MAX_FINDINGS: usize = 512;
/// Maximum suppressed (soft-404) rows retained in one report section.
pub const MAX_SUPPRESSED: usize = 64;
/// Maximum length of a URL or remediation summary stored in a row.
pub const MAX_ROW_TEXT: usize = 1024;
/// Maximum length of one remediation step.
pub const MAX_REMEDIATION_STEP: usize = 512;
/// Maximum remediation steps per finding.
pub const MAX_REMEDIATION_STEPS: usize = 8;

/// Seed-derived backup and archive names that are not part of the shared suffix
/// matrix.
const SEED_NAMED_FILES: [&str; 4] = [
    "/config.php.bak",
    "/index.php.bak",
    "/backup.zip",
    "/www.zip",
];

/// Report section status. `complete` is only valid when neither the candidate
/// budget nor transport limits truncated collection and every tested directory
/// had stable soft-404 controls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportStatus {
    Complete,
    Partial,
}

/// How the existence of a candidate was established.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Detection {
    ContentSignature,
    Status,
    Redirect,
    AccessControl,
    HtmlCandidate,
    /// The response itself renders a browsable directory index. This is the
    /// disclosed behaviour; it never claims that a listed entry is sensitive.
    DirectoryListing,
}

/// Confidence of a finding. `confirmed` requires a plausible non-HTML content
/// signature or an explicit status semantic; soft-404 candidates are never
/// confirmed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Confirmed,
    Low,
    Inconclusive,
}

/// Static remediation guidance keyed by candidate class.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Remediation {
    pub summary: String,
    pub steps: Vec<String>,
}

/// One confirmed or low-confidence sensitive discovery row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub id: String,
    pub url: String,
    pub method: String,
    pub class: Class,
    pub detection: Detection,
    pub risk: String,
    pub confidence: Confidence,
    pub soft404: super::soft404::Verdict,
    pub evidence: Evidence,
    pub remediation: Remediation,
    /// Bounded candidate exchange. HEAD-only findings retain a null body prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_exchange: Option<crate::model::HttpExchange>,
}

/// One row explaining why a candidate was not reported as a finding.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Suppressed {
    pub url: String,
    pub reason: String,
    pub similarity: f32,
}

/// Bounded accounting for one sensitive-discovery section.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportLimits {
    pub candidates: usize,
    pub tested: usize,
    pub omitted: usize,
    pub soft404_controls: usize,
}

/// Plan5 sensitive-discovery report section.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub status: ReportStatus,
    pub limits: ReportLimits,
    pub findings: Vec<Finding>,
    pub suppressed: Vec<Suppressed>,
}

impl Report {
    /// Validate bounds, row shapes and redacted evidence before serialization.
    pub fn validate(&self) -> Result<(), String> {
        if self.findings.len() > MAX_FINDINGS || self.suppressed.len() > MAX_SUPPRESSED {
            return Err("Sensitive discovery report exceeds its row bounds".into());
        }
        if self.limits.candidates < self.limits.tested
            || self.limits.omitted > self.limits.candidates
            || self.limits.soft404_controls > 2 * Limits::MAX_PER_DIRECTORY_CEILING
        {
            return Err("Sensitive discovery report limits are inconsistent".into());
        }
        let mut ids = BTreeSet::new();
        for finding in &self.findings {
            if !valid_row_url(&finding.url)
                || !matches!(finding.method.as_str(), "GET" | "HEAD")
                || !finding.id.starts_with("sd-")
                || finding.id.len() != 19
                || !finding.id[3..].bytes().all(|byte| byte.is_ascii_hexdigit())
                || !ids.insert(&finding.id)
                || !["low", "medium", "high", "critical", "info"].contains(&finding.risk.as_str())
                || !valid_remediation(&finding.remediation)
                || (finding.method == "HEAD"
                    && finding
                        .http_exchange
                        .as_ref()
                        .is_some_and(|exchange| exchange.response_body_prefix.is_some()))
                || finding.http_exchange.as_ref().is_some_and(|exchange| {
                    exchange.method != finding.method || exchange.validate().is_err()
                })
            {
                return Err("Invalid sensitive discovery finding".into());
            }
            finding
                .evidence
                .validate()
                .map_err(|error| format!("{error} for {}", finding.url))?;
        }
        for row in &self.suppressed {
            if !valid_row_url(&row.url)
                || row.reason.is_empty()
                || row.reason.len() > 64
                || !row.similarity.is_finite()
                || !(0.0..=1.0).contains(&row.similarity)
            {
                return Err("Invalid suppressed sensitive discovery row".into());
            }
        }
        Ok(())
    }
}

fn valid_row_url(url: &str) -> bool {
    url.starts_with('/')
        && url.len() <= MAX_ROW_TEXT
        && url.is_ascii()
        && !url.contains(['?', '#', '\\', '%'])
        && !url
            .split('/')
            .any(|segment| segment == "." || segment == "..")
        && !url.chars().any(char::is_control)
}

fn valid_remediation(remediation: &Remediation) -> bool {
    !remediation.summary.is_empty()
        && remediation.summary.len() <= MAX_REMEDIATION_STEP
        && !remediation.steps.is_empty()
        && remediation.steps.len() <= MAX_REMEDIATION_STEPS
        && remediation
            .steps
            .iter()
            .all(|step| !step.is_empty() && step.len() <= MAX_REMEDIATION_STEP)
}

/// Static pattern class of a generated candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    Backup,
    Archive,
    Config,
    Database,
    Log,
    Vcs,
    Server,
    Directory,
}

impl Class {
    /// All classes in deterministic sort order.
    pub const ALL: [Class; 8] = [
        Class::Backup,
        Class::Archive,
        Class::Config,
        Class::Database,
        Class::Log,
        Class::Vcs,
        Class::Server,
        Class::Directory,
    ];

    /// Stable lowercase label used in finding titles and rule identifiers.
    pub fn label(self) -> &'static str {
        match self {
            Class::Backup => "backup",
            Class::Archive => "archive",
            Class::Config => "configuration",
            Class::Database => "database",
            Class::Log => "log",
            Class::Vcs => "version-control",
            Class::Server => "server",
            Class::Directory => "directory",
        }
    }
}

impl Detection {
    /// Human-readable detection method for finding evidence.
    pub fn label(self) -> &'static str {
        match self {
            Detection::ContentSignature => "content signature",
            Detection::Status => "status semantics",
            Detection::Redirect => "redirect target",
            Detection::AccessControl => "access-control response",
            Detection::HtmlCandidate => "HTML candidate",
            Detection::DirectoryListing => "directory listing",
        }
    }
}

impl Confidence {
    /// Human-readable confidence label for finding evidence.
    pub fn label(self) -> &'static str {
        match self {
            Confidence::Confirmed => "confirmed",
            Confidence::Low => "low",
            Confidence::Inconclusive => "inconclusive",
        }
    }
}

/// One bounded discovery candidate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    pub path: String,
    pub class: Class,
    pub directory: bool,
}

/// Generation bounds. Every field is clamped to the corresponding hard ceiling
/// before use; [`Limits::validate`] reports values an operator should correct.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_candidates: usize,
    pub max_per_directory: usize,
    pub max_suffixes_per_stem: usize,
    pub max_stems: usize,
    pub max_host_tokens: usize,
    pub max_path_len: usize,
}

/// Plan5 defaults: 512 candidates, 64 per directory, 16 suffixes per stem,
/// 8 stems, 4 host tokens and 128-byte paths.
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_candidates: 512,
            max_per_directory: 64,
            max_suffixes_per_stem: 16,
            max_stems: 8,
            max_host_tokens: 4,
            max_path_len: 128,
        }
    }
}

impl Limits {
    pub const MAX_CANDIDATES_CEILING: usize = paths::MAX_SENSITIVE_PATHS;
    pub const MAX_PER_DIRECTORY_CEILING: usize = 256;
    pub const MAX_SUFFIXES_PER_STEM_CEILING: usize = paths::MAX_SENSITIVE_SUFFIXES;
    pub const MAX_STEMS_CEILING: usize = 32;
    pub const MAX_HOST_TOKENS_CEILING: usize = 8;
    pub const MAX_PATH_LEN_CEILING: usize = paths::MAX_SENSITIVE_PATH_LEN;

    /// Check operator-supplied bounds before a scan starts.
    pub fn validate(&self) -> Result<(), String> {
        check_bound(
            "max_candidates",
            self.max_candidates,
            1,
            Self::MAX_CANDIDATES_CEILING,
        )?;
        check_bound(
            "max_per_directory",
            self.max_per_directory,
            1,
            Self::MAX_PER_DIRECTORY_CEILING,
        )?;
        check_bound(
            "max_suffixes_per_stem",
            self.max_suffixes_per_stem,
            0,
            Self::MAX_SUFFIXES_PER_STEM_CEILING,
        )?;
        check_bound("max_stems", self.max_stems, 0, Self::MAX_STEMS_CEILING)?;
        check_bound(
            "max_host_tokens",
            self.max_host_tokens,
            0,
            Self::MAX_HOST_TOKENS_CEILING,
        )?;
        check_bound(
            "max_path_len",
            self.max_path_len,
            1,
            Self::MAX_PATH_LEN_CEILING,
        )?;
        Ok(())
    }

    /// Clamp every bound into its accepted range so generation cannot exceed a ceiling.
    fn bounded(self) -> Self {
        Self {
            max_candidates: self.max_candidates.clamp(1, Self::MAX_CANDIDATES_CEILING),
            max_per_directory: self
                .max_per_directory
                .clamp(1, Self::MAX_PER_DIRECTORY_CEILING),
            max_suffixes_per_stem: self
                .max_suffixes_per_stem
                .min(Self::MAX_SUFFIXES_PER_STEM_CEILING),
            max_stems: self.max_stems.min(Self::MAX_STEMS_CEILING),
            max_host_tokens: self.max_host_tokens.min(Self::MAX_HOST_TOKENS_CEILING),
            max_path_len: self.max_path_len.clamp(1, Self::MAX_PATH_LEN_CEILING),
        }
    }
}

fn check_bound(name: &str, value: usize, min: usize, max: usize) -> Result<(), String> {
    if (min..=max).contains(&value) {
        Ok(())
    } else {
        Err(format!(
            "{name} must be between {min} and {max}, got {value}"
        ))
    }
}

/// Observable accounting for one generation pass.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationStats {
    /// Candidates returned after bounds and truncation.
    pub generated: usize,
    /// Unique valid candidates dropped by per-directory or global bounds.
    pub omitted: usize,
    /// Returned candidates per class; every class is present in the map.
    pub per_class: BTreeMap<Class, usize>,
}

impl GenerationStats {
    fn empty() -> Self {
        let mut per_class = BTreeMap::new();
        for class in Class::ALL {
            per_class.insert(class, 0);
        }
        Self {
            generated: 0,
            omitted: 0,
            per_class,
        }
    }
}

/// Maximum bytes of a response inspected for a directory index.
const LISTING_SCAN_BYTES: usize = 64 * 1024;
/// Maximum `href` values considered from one directory index.
const LISTING_MAX_ENTRIES: usize = 64;
/// Maximum accepted length of one `href` value.
const LISTING_MAX_HREF: usize = 512;

/// Detect a browsable directory index and return its same-origin `href` entries.
///
/// A response is only treated as an index when a known index marker is present
/// *and* at least three distinct same-origin entries are advertised, one of
/// which is a parent link. Ordinary error and soft-404 pages therefore never
/// match: they carry no index marker, and a lone "back" link is not enough.
/// The result is bounded and preserves document order; absolute cross-origin
/// links and scheme-bearing values are discarded. The caller still decides
/// scope, policy and budget for every returned reference.
pub fn directory_listing(body: &[u8]) -> Option<Vec<String>> {
    let scan = &body[..body.len().min(LISTING_SCAN_BYTES)];
    let text = match std::str::from_utf8(scan) {
        Ok(text) => text,
        // The scan window may split a trailing multibyte character; keep the whole prefix.
        Err(error) if error.error_len().is_none() => {
            std::str::from_utf8(&scan[..error.valid_up_to()]).ok()?
        }
        Err(_) => return None,
    };
    let folded = text.to_ascii_lowercase();
    if !["index of /", "listing directory", "directory listing for"]
        .iter()
        .any(|marker| folded.contains(marker))
    {
        return None;
    }
    let values = href_values(text, LISTING_MAX_ENTRIES)?;
    let mut unique = BTreeSet::new();
    let mut entries = Vec::new();
    let mut parent = false;
    for value in values {
        if !same_origin_reference(&value) || !unique.insert(value.clone()) {
            continue;
        }
        if value == "." || value == ".." || value.ends_with("/..") {
            parent = true;
        }
        entries.push(value);
    }
    (parent && entries.len() >= 3).then_some(entries)
}

/// A reference is same-origin when it is relative or root-relative. Scheme
/// values (`javascript:`, `mailto:`, protocol-relative URLs) are discarded.
fn same_origin_reference(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with("//")
        && !value.to_ascii_lowercase().starts_with("http:")
        && !value.to_ascii_lowercase().starts_with("https:")
        && value
            .split('/')
            .next()
            .is_none_or(|first| !first.contains(':'))
}

/// Extract quoted `href` attribute values with a bounded, non-recursive scan.
/// Only `href` followed by `=` in an attribute position is considered; the
/// detector never builds a full DOM or evaluates markup.
fn href_values(text: &str, max_entries: usize) -> Option<Vec<String>> {
    let lower = text.to_ascii_lowercase();
    let mut values = Vec::new();
    let mut at = 0usize;
    while values.len() < max_entries {
        let Some(offset) = lower[at..].find("href") else {
            break;
        };
        let start = at + offset;
        at = start + "href".len();
        // The bracket before the attribute name must be a tag or whitespace.
        if start > 0
            && !matches!(
                lower.as_bytes()[start - 1],
                b' ' | b'\t' | b'\r' | b'\n' | b'<'
            )
        {
            continue;
        }
        let mut cursor = at;
        while lower
            .as_bytes()
            .get(cursor)
            .is_some_and(u8::is_ascii_whitespace)
        {
            cursor += 1;
        }
        if lower.as_bytes().get(cursor) != Some(&b'=') {
            continue;
        }
        cursor += 1;
        while lower
            .as_bytes()
            .get(cursor)
            .is_some_and(u8::is_ascii_whitespace)
        {
            cursor += 1;
        }
        let Some(quote) = lower.as_bytes().get(cursor).copied() else {
            break;
        };
        if !matches!(quote, b'"' | b'\'') {
            continue;
        }
        cursor += 1;
        let Some(end) = lower[cursor..]
            .find(quote as char)
            .and_then(|offset| offset.checked_add(cursor))
        else {
            break;
        };
        let value = &text[cursor..end];
        if value.len() <= LISTING_MAX_HREF && value.bytes().all(|byte| byte.is_ascii_graphic()) {
            values.push(value.to_owned());
        }
        at = end + 1;
    }
    Some(values)
}

/// Generate a bounded, deduplicated and deterministic candidate corpus.
///
/// `directories`, `stems` and `host_tokens` are normalized, validated, sorted and
/// capped, so their input order never changes the result. The seed must be a
/// canonical absolute path; a query or fragment is stripped before validation.
/// Invalid or traversal-bearing inputs contribute no candidates.
pub fn generate(
    seed: &str,
    directories: &[String],
    stems: &[String],
    host_tokens: &[String],
    limits: Limits,
) -> (Vec<Candidate>, GenerationStats) {
    let limits = limits.bounded();
    let Some(route) = canonical_route(seed) else {
        return (Vec::new(), GenerationStats::empty());
    };
    let seed_dir = parent_directory(&route);

    let observed = observed_directories(&seed_dir, directories);
    let stems = allowed_stems(stems, limits.max_stems);
    let host_tokens = allowed_host_tokens(host_tokens, limits.max_host_tokens);

    let mut unique: BTreeMap<String, Candidate> = BTreeMap::new();

    for entry in paths::sensitive_corpus() {
        insert_candidate(&mut unique, entry, limits.max_path_len);
        if seed_dir != "/"
            && let Some(path) = join(&seed_dir, entry, limits.max_path_len)
        {
            insert_candidate(&mut unique, &path, limits.max_path_len);
        }
    }

    // Common source backups and archives are seed-derived because their
    // application-specific base names are not part of the shared suffix matrix.
    for name in SEED_NAMED_FILES {
        insert_candidate(&mut unique, name, limits.max_path_len);
        if let Some(path) = join(&seed_dir, name, limits.max_path_len) {
            insert_candidate(&mut unique, &path, limits.max_path_len);
        }
    }

    for directory in [seed_dir.as_str(), "/"] {
        for stem in &stems {
            for suffix in backup_and_archive_suffixes().take(limits.max_suffixes_per_stem) {
                let name = format!("{stem}{suffix}");
                if let Some(path) = join(directory, &name, limits.max_path_len) {
                    insert_candidate(&mut unique, &path, limits.max_path_len);
                }
            }
        }
    }

    for directory in &observed {
        for variant in paths::DIRECTORY_VARIANTS {
            if let Some(path) = join(directory, variant, limits.max_path_len) {
                insert_candidate(&mut unique, &path, limits.max_path_len);
            }
        }
    }

    for token in &host_tokens {
        for suffix in paths::HOST_TOKEN_SUFFIXES {
            let name = format!("{token}{suffix}");
            if let Some(path) = join(&seed_dir, &name, limits.max_path_len) {
                insert_candidate(&mut unique, &path, limits.max_path_len);
            }
        }
        let name = format!("{token}_old/");
        if let Some(path) = join(&seed_dir, &name, limits.max_path_len) {
            insert_candidate(&mut unique, &path, limits.max_path_len);
        }
    }

    let mut rows = unique.into_values().collect::<Vec<_>>();
    rows.sort_by(|left, right| {
        left.class
            .cmp(&right.class)
            .then_with(|| left.path.cmp(&right.path))
    });

    let mut per_directory: BTreeMap<String, usize> = BTreeMap::new();
    let mut selected = Vec::new();
    let mut omitted = 0usize;
    for candidate in rows {
        if selected.len() >= limits.max_candidates {
            omitted += 1;
            continue;
        }
        let directory = group_directory(&candidate.path);
        let count = per_directory.entry(directory).or_default();
        if *count >= limits.max_per_directory {
            omitted += 1;
            continue;
        }
        *count += 1;
        selected.push(candidate);
    }

    let mut stats = GenerationStats::empty();
    stats.generated = selected.len();
    stats.omitted = omitted;
    for candidate in &selected {
        *stats.per_class.entry(candidate.class).or_insert(0) += 1;
    }
    (selected, stats)
}

/// Classify a path by its shape and well-known names.
///
/// Classification is name-based and deliberately does not claim that a resource
/// exists; callers must still validate the response.
pub fn classify(path: &str) -> Class {
    if path.ends_with('/') {
        return Class::Directory;
    }
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or("");

    if lower.starts_with("/.git/")
        || lower.starts_with("/.svn/")
        || lower.starts_with("/.hg/")
        || matches!(name, ".ds_store" | "thumbs.db" | ".bash_history")
    {
        return Class::Vcs;
    }
    if paths::ARCHIVE_SUFFIXES.iter().any(|s| lower.ends_with(s)) {
        return Class::Archive;
    }
    if paths::BACKUP_SUFFIXES.iter().any(|s| lower.ends_with(s)) || name.ends_with('~') {
        return Class::Backup;
    }
    if name.ends_with(".sql")
        || name.ends_with(".sql.gz")
        || name.ends_with(".sqlite")
        || name.ends_with(".sqlite3")
        || name.ends_with(".db")
    {
        return Class::Database;
    }
    if name.ends_with(".log") {
        return Class::Log;
    }
    if paths::SERVER_NAMES
        .iter()
        .any(|p| p.trim_start_matches('/') == name)
    {
        return Class::Server;
    }
    if is_config_name(&lower, name) {
        return Class::Config;
    }
    Class::Server
}

fn is_config_name(lower: &str, name: &str) -> bool {
    name.starts_with(".env")
        || matches!(
            name,
            "config.json"
                | "config.yml"
                | "config.yaml"
                | "settings.py"
                | "settings.json"
                | "web.config"
                | "app.config"
                | "appsettings.json"
                | "application.properties"
                | "application.yml"
                | ".htaccess"
                | ".htpasswd"
                | "id_rsa"
        )
        || lower == "/.aws/credentials"
        || name.contains("config")
}

/// Map a class and exposure state to the plan5 risk label.
///
/// `access_controlled` means the candidate answered 401/403; `confirmed_content`
/// means the body signature confirmed real content rather than a soft-404.
pub fn risk(class: Class, access_controlled: bool, confirmed_content: bool) -> &'static str {
    match class {
        Class::Config | Class::Database => {
            if confirmed_content {
                "critical"
            } else if access_controlled {
                "medium"
            } else {
                "high"
            }
        }
        Class::Backup | Class::Archive => {
            if access_controlled {
                "medium"
            } else {
                "high"
            }
        }
        Class::Log | Class::Vcs => {
            if confirmed_content {
                "high"
            } else if access_controlled {
                "low"
            } else {
                "medium"
            }
        }
        Class::Server => {
            if access_controlled {
                "low"
            } else {
                "medium"
            }
        }
        Class::Directory => {
            if confirmed_content {
                "medium"
            } else if access_controlled {
                "low"
            } else {
                "info"
            }
        }
    }
}

/// Static remediation guidance for a class. It never claims the exposure was
/// exploited; rotating credentials is always phrased conditionally.
pub fn remediation(class: Class) -> Remediation {
    let (summary, steps): (&str, &[&str]) = match class {
        Class::Backup => (
            "Remove or block access to backup source files.",
            &[
                "Delete the backup file from the web root and store backups outside it.",
                "Block backup extensions at the reverse proxy or web server.",
                "If the file exposed credentials, rotate them and review access logs.",
            ],
        ),
        Class::Archive => (
            "Remove or block access to archive files.",
            &[
                "Delete the archive from the web root and store release artifacts outside it.",
                "Block archive extensions at the reverse proxy or web server.",
                "Rotate any credentials or keys contained in the archive.",
            ],
        ),
        Class::Config => (
            "Remove or block access to configuration and environment files.",
            &[
                "Delete the configuration file from the web root or deny it at the web server.",
                "Store secrets in an external secret manager rather than deployable files.",
                "Rotate every credential exposed in the file and review access logs.",
            ],
        ),
        Class::Database => (
            "Remove or block access to database files and dumps.",
            &[
                "Delete the dump from the web root and store database exports outside it.",
                "Deny database and dump extensions at the web server.",
                "Rotate database credentials and review access logs for the exposed data.",
            ],
        ),
        Class::Log => (
            "Remove or block access to log files.",
            &[
                "Delete log files from the web root and ship logs to an external sink.",
                "Deny log extensions at the web server.",
                "Rotate credentials or session material that appears in the logs.",
            ],
        ),
        Class::Vcs => (
            "Remove or block version-control metadata from the web root.",
            &[
                "Delete the metadata directory from the deployed web root.",
                "Block version-control paths at the reverse proxy or web server.",
                "Review repository remotes for embedded credentials and rotate them.",
            ],
        ),
        Class::Server => (
            "Remove or block diagnostic and deployment residue.",
            &[
                "Delete the exposed file or disable the diagnostic endpoint.",
                "Block the path at the reverse proxy or web server.",
                "Confirm that build and deployment files do not contain secrets.",
            ],
        ),
        Class::Directory => (
            "Review the exposed directory and restrict access.",
            &[
                "Confirm the directory is intended to be public.",
                "Require authentication or return 404 for restricted directories.",
                "Review the directory contents for additional exposed files.",
            ],
        ),
    };
    Remediation {
        summary: summary.to_owned(),
        steps: steps.iter().map(|step| (*step).to_owned()).collect(),
    }
}

fn insert_candidate(unique: &mut BTreeMap<String, Candidate>, path: &str, max_len: usize) {
    if !paths::valid_len(path, max_len) {
        return;
    }
    let class = classify(path);
    let directory = path.ends_with('/');
    match unique.get_mut(path) {
        Some(existing) => {
            // Keep the more specific class so insertion order never matters.
            if class < existing.class {
                existing.class = class;
            }
        }
        None => {
            unique.insert(
                path.to_owned(),
                Candidate {
                    path: path.to_owned(),
                    class,
                    directory,
                },
            );
        }
    }
}

/// Return the canonical absolute route for a seed, stripping any query/fragment.
fn canonical_route(seed: &str) -> Option<String> {
    let route = seed.split(['?', '#']).next()?;
    if !route.starts_with('/')
        || route.contains(['\\', '%'])
        || !route.is_ascii()
        || route.chars().any(char::is_control)
        || route
            .split('/')
            .any(|segment| segment == "." || segment == ".." || segment.contains(':'))
    {
        return None;
    }
    let canonical = scope::normalize(route)?;
    (canonical == route).then_some(canonical)
}

fn canonical_directory(directory: &str) -> Option<String> {
    let route = directory.split(['?', '#']).next()?;
    let mut canonical = canonical_route(route)?;
    if !canonical.ends_with('/') {
        canonical.push('/');
    }
    Some(canonical)
}

fn observed_directories(seed_dir: &str, directories: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    seen.insert(seed_dir.to_owned());
    for directory in directories {
        if let Some(canonical) = canonical_directory(directory) {
            seen.insert(canonical);
        }
    }
    seen.into_iter().take(MAX_OBSERVED_DIRECTORIES).collect()
}

fn allowed_stems(stems: &[String], max_stems: usize) -> Vec<String> {
    let mut seen = BTreeSet::new();
    for stem in stems {
        let normalized = stem.trim().to_ascii_lowercase();
        if normalized.len() > 32
            || normalized.is_empty()
            || !normalized
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            continue;
        }
        if paths::DYNAMIC_STEMS.contains(&normalized.as_str()) {
            seen.insert(normalized);
        }
    }
    seen.into_iter().take(max_stems).collect()
}

fn allowed_host_tokens(tokens: &[String], max_tokens: usize) -> Vec<String> {
    let mut seen = BTreeSet::new();
    for token in tokens {
        let normalized = token.trim().to_ascii_lowercase();
        if normalized.is_empty()
            || normalized.len() > 63
            || !normalized
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            continue;
        }
        seen.insert(normalized);
    }
    seen.into_iter().take(max_tokens).collect()
}

fn parent_directory(route: &str) -> String {
    if route.ends_with('/') {
        return route.to_owned();
    }
    match route.rsplit_once('/') {
        Some((parent, _)) if !parent.is_empty() => format!("{parent}/"),
        _ => "/".to_owned(),
    }
}

fn group_directory(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rsplit_once('/') {
        Some((parent, _)) if !parent.is_empty() => parent.to_owned(),
        _ => "/".to_owned(),
    }
}

fn backup_and_archive_suffixes() -> impl Iterator<Item = &'static str> {
    paths::BACKUP_SUFFIXES
        .iter()
        .chain(paths::ARCHIVE_SUFFIXES)
        .copied()
}

fn join(directory: &str, name: &str, max_len: usize) -> Option<String> {
    if !directory.starts_with('/')
        || !directory.ends_with('/')
        || directory.contains("//")
        || directory
            .split('/')
            .any(|segment| segment == "." || segment == "..")
    {
        return None;
    }
    let name = name.trim_start_matches('/');
    if name.is_empty() {
        return None;
    }
    let path = if directory == "/" {
        format!("/{name}")
    } else {
        format!("{directory}{name}")
    };
    paths::valid_len(&path, max_len).then_some(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    fn ample() -> Limits {
        Limits {
            max_candidates: Limits::MAX_CANDIDATES_CEILING,
            max_per_directory: Limits::MAX_PER_DIRECTORY_CEILING,
            ..Limits::default()
        }
    }

    fn paths_of(candidates: &[Candidate]) -> Vec<&str> {
        candidates
            .iter()
            .map(|candidate| candidate.path.as_str())
            .collect()
    }

    #[test]
    fn generation_is_deterministic_across_shuffled_inputs() {
        let directories = strings(&["/api/", "/app/", "/api/", "/admin/"]);
        let stems = strings(&["index", "config", "db", "api"]);
        let tokens = strings(&["example.com", "Example", "example_com"]);

        let (first, first_stats) = generate(
            "/app/index.php?debug=1",
            &directories,
            &stems,
            &tokens,
            Limits::default(),
        );

        let mut shuffled_directories = directories.clone();
        shuffled_directories.reverse();
        let mut shuffled_stems = stems.clone();
        shuffled_stems.reverse();
        let mut shuffled_tokens = tokens.clone();
        shuffled_tokens.reverse();

        let (second, second_stats) = generate(
            "/app/index.php",
            &shuffled_directories,
            &shuffled_stems,
            &shuffled_tokens,
            Limits::default(),
        );

        assert!(!first.is_empty());
        assert_eq!(first, second);
        assert_eq!(first_stats, second_stats);
    }

    #[test]
    fn generation_deduplicates_and_sorts_by_class_then_path() {
        let (candidates, stats) = generate(
            "/",
            &strings(&["/", "/", "/api/", "/api/"]),
            &strings(&["index", "INDEX", "index"]),
            &strings(&["example", "Example"]),
            ample(),
        );
        let paths = paths_of(&candidates);
        let unique = paths.iter().collect::<BTreeSet<_>>();
        assert_eq!(unique.len(), paths.len());
        let sorted = candidates.windows(2).all(|pair| {
            pair[0].class < pair[1].class
                || (pair[0].class == pair[1].class && pair[0].path <= pair[1].path)
        });
        assert!(sorted);
        assert_eq!(stats.generated, candidates.len());
        assert_eq!(
            stats.per_class.values().copied().sum::<usize>(),
            candidates.len()
        );
    }

    #[test]
    fn generation_respects_global_and_per_directory_bounds() {
        let limits = Limits {
            max_candidates: 5,
            max_per_directory: 2,
            ..Limits::default()
        };
        let (candidates, stats) = generate(
            "/app/index.php",
            &strings(&["/api/"]),
            &strings(&["index", "config"]),
            &strings(&["example"]),
            limits,
        );
        assert!(candidates.len() <= 5);
        let mut per_directory = BTreeMap::new();
        for candidate in &candidates {
            *per_directory
                .entry(group_directory(&candidate.path))
                .or_insert(0usize) += 1;
        }
        assert!(per_directory.values().all(|count| *count <= 2));
        assert_eq!(stats.generated, candidates.len());
        assert!(stats.omitted > 0);

        let tiny = Limits {
            max_path_len: 10,
            ..Limits::default()
        };
        let (short, _) = generate("/app/index.php", &[], &strings(&["index"]), &[], tiny);
        assert!(short.iter().all(|candidate| candidate.path.len() <= 10));
    }

    #[test]
    fn generation_joins_corpus_to_seed_directory_and_root() {
        let (candidates, _) = generate("/app/index.php", &[], &[], &[], ample());
        let paths = paths_of(&candidates);
        assert!(paths.contains(&"/app/.env"));
        assert!(paths.contains(&"/.env"));
        assert!(paths.contains(&"/app/.git/HEAD"));
        assert!(paths.contains(&"/.git/HEAD"));
        assert!(paths.contains(&"/app/backup/"));
    }

    #[test]
    fn generation_expands_allowed_stems_with_suffix_matrix() {
        let (candidates, _) = generate(
            "/app/index.php",
            &[],
            &strings(&["index", "config", "unknown", "../evil"]),
            &[],
            ample(),
        );
        let paths = paths_of(&candidates);
        for expected in [
            "/app/index.bak",
            "/app/index.old",
            "/app/index.zip",
            "/app/index.tar.gz",
            "/config.bak",
            "/config.tar.gz",
        ] {
            assert!(paths.contains(&expected), "missing suffix path: {expected}");
        }
        assert!(!paths.iter().any(|path| path.contains("unknown")));
        assert!(!paths.iter().any(|path| path.contains("evil")));
    }

    #[test]
    fn generation_adds_directory_variants_per_bounded_directory() {
        let (candidates, _) = generate(
            "/app/index.php",
            &strings(&["/api/", "/app/"]),
            &[],
            &[],
            ample(),
        );
        let paths = paths_of(&candidates);
        let directories = candidates
            .iter()
            .filter(|candidate| candidate.class == Class::Directory)
            .map(|candidate| candidate.path.as_str())
            .collect::<BTreeSet<_>>();
        for expected in [
            "/api/backup/",
            "/api/old/",
            "/api/bak/",
            "/api/admin/",
            "/app/backup/",
        ] {
            assert!(
                directories.contains(expected),
                "missing directory variant: {expected}"
            );
        }
        assert!(paths.contains(&"/api/backup/"));
    }

    #[test]
    fn generation_derives_host_token_names() {
        let (candidates, _) = generate("/", &[], &[], &strings(&["Example.COM"]), ample());
        let paths = paths_of(&candidates);
        for expected in [
            "/example.com.zip",
            "/example.com.tar.gz",
            "/example.com.bak",
            "/example.com.old",
            "/example.com_old/",
        ] {
            assert!(
                paths.contains(&expected),
                "missing host token path: {expected}"
            );
        }
        let by_path = candidates
            .iter()
            .map(|candidate| (candidate.path.as_str(), candidate.class))
            .collect::<BTreeMap<_, _>>();
        assert_eq!(by_path["/example.com.zip"], Class::Archive);
        assert_eq!(by_path["/example.com.bak"], Class::Backup);
        assert_eq!(by_path["/example.com_old/"], Class::Directory);
    }

    #[test]
    fn generation_rejects_invalid_seeds_and_inputs() {
        for seed in [
            "",
            "relative/path",
            "/app/../etc/passwd",
            "/app/./index",
            "//double/slash",
            "/app/index%2ephp",
            "http://example.test/app",
            "/app/in\0dex",
        ] {
            let (candidates, stats) = generate(seed, &[], &[], &[], Limits::default());
            assert!(candidates.is_empty(), "seed accepted: {seed}");
            assert_eq!(stats.generated, 0);
            assert_eq!(stats.omitted, 0);
        }

        let (candidates, _) = generate(
            "/app/index.php",
            &strings(&["/../etc/", "//evil/", "relative/"]),
            &strings(&["../evil", "index/../x", "in\0dex"]),
            &strings(&["../evil", "../../x", "a/b"]),
            ample(),
        );
        assert!(!candidates.is_empty());
        for candidate in candidates {
            assert!(
                paths::valid(&candidate.path),
                "invalid path: {}",
                candidate.path
            );
            assert!(!candidate.path.contains(".."));
            assert!(!candidate.path.contains(['?', '#', '%', '\\']));
            assert!(!candidate.path.chars().any(char::is_control));
        }
    }

    #[test]
    fn classification_and_risk_map_follow_the_corpus() {
        assert_eq!(classify("/.env"), Class::Config);
        assert_eq!(classify("/app/index.php.bak"), Class::Backup);
        assert_eq!(classify("/site.tar.gz"), Class::Archive);
        assert_eq!(classify("/dump.sql"), Class::Database);
        assert_eq!(classify("/users.db"), Class::Database);
        assert_eq!(classify("/error.log"), Class::Log);
        assert_eq!(classify("/.git/HEAD"), Class::Vcs);
        assert_eq!(classify("/server-status"), Class::Server);
        assert_eq!(classify("/backup/"), Class::Directory);

        assert_eq!(risk(Class::Config, false, true), "critical");
        assert_eq!(risk(Class::Config, false, false), "high");
        assert_eq!(risk(Class::Config, true, false), "medium");
        assert_eq!(risk(Class::Backup, false, false), "high");
        assert_eq!(risk(Class::Backup, true, false), "medium");
        assert_eq!(risk(Class::Log, false, true), "high");
        assert_eq!(risk(Class::Vcs, false, false), "medium");
        assert_eq!(risk(Class::Server, false, false), "medium");
        assert_eq!(risk(Class::Directory, true, false), "low");
        assert_eq!(risk(Class::Directory, false, false), "info");
    }

    #[test]
    fn candidate_and_stats_round_trip_through_json() {
        let candidate = Candidate {
            path: "/app/config.php.bak".to_owned(),
            class: Class::Backup,
            directory: false,
        };
        let encoded = serde_json::to_string(&candidate).unwrap();
        assert!(encoded.contains("\"class\":\"backup\""));
        assert_eq!(
            serde_json::from_str::<Candidate>(&encoded).unwrap(),
            candidate
        );
        let unknown = r#"{"path":"/x","class":"backup","directory":false,"extra":1}"#;
        assert!(serde_json::from_str::<Candidate>(unknown).is_err());

        let stats = GenerationStats {
            generated: 1,
            omitted: 2,
            per_class: BTreeMap::from([(Class::Backup, 1)]),
        };
        let encoded = serde_json::to_string(&stats).unwrap();
        assert_eq!(
            serde_json::from_str::<GenerationStats>(&encoded).unwrap(),
            stats
        );
    }

    #[test]
    fn directory_index_is_detected_with_a_parent_link_and_entries() {
        let listing = br#"<html><head><title>listing directory /ftp</title></head>
            <body><h1>listing directory /ftp</h1><ul>
            <li><a href=".">parent</a></li>
            <li><a href="ftp/package.json.bak">package</a></li>
            <li><a href="ftp/incident-support.kdbx">keepass</a></li>
            <li><a href="https://elsewhere.test/x">external</a></li>
            </ul></body></html>"#;
        let entries = directory_listing(listing).expect("directory index");
        assert_eq!(
            entries.len(),
            3,
            "external entries are discarded: {entries:?}"
        );
        assert!(entries.contains(&".".to_string()));
        assert!(entries.contains(&"ftp/package.json.bak".to_string()));
    }

    #[test]
    fn ordinary_error_and_spa_pages_never_match_the_listing_detector() {
        let error = br#"<html><head><title>Error: not found</title></head>
            <body><a href="/">home</a></body></html>"#;
        assert_eq!(directory_listing(error), None);
        // The index marker alone, without the required entries, is not enough.
        let marker_only = br#"<html><title>index of /</title><a href="/">home</a></html>"#;
        assert_eq!(directory_listing(marker_only), None);
        // Many links without an index marker are a normal page, not an index.
        let links_only = br#"<html><title>Welcome</title>
            <a href="/a">a</a><a href="/b">b</a><a href="/c">c</a>
            </html>"#;
        assert_eq!(directory_listing(links_only), None);
        // An index marker in an inline script is not a rendered index.
        let script = br#"<html><script>var x = "index of /";</script>
            <body><a href="/a">a</a><a href="/b">b</a><a href="/c">c</a></body></html>"#;
        assert_eq!(directory_listing(script), None);
    }

    #[test]
    fn listing_extraction_is_bounded_and_invalid_utf8_is_rejected() {
        let mut listing = String::from("<title>Index of /</title><a href='.'>up</a>");
        for index in 0..LISTING_MAX_ENTRIES + 10 {
            listing.push_str(&format!("<a href='file-{index}'>f</a>"));
        }
        let entries = directory_listing(listing.as_bytes()).expect("bounded index");
        assert_eq!(entries.len(), LISTING_MAX_ENTRIES);
        assert_eq!(directory_listing(&[0xff, 0xfe]), None);
    }

    #[test]
    fn listing_scan_window_splitting_a_multibyte_character_still_matches() {
        let mut listing = String::from(
            "<title>Index of /</title><a href='.'>up</a><a href='a'>a</a><a href='b'>b</a>",
        );
        while listing.len() < LISTING_SCAN_BYTES - 1 {
            listing.push('x');
        }
        listing.push_str("ééé");
        assert!(!listing.is_char_boundary(LISTING_SCAN_BYTES));
        let entries =
            directory_listing(listing.as_bytes()).expect("index before a split character");
        assert_eq!(entries, [".", "a", "b"]);
    }

    #[test]
    fn limits_validate_and_clamp_hard_ceilings() {
        Limits::default().validate().unwrap();
        let over = Limits {
            max_candidates: Limits::MAX_CANDIDATES_CEILING + 1,
            ..Limits::default()
        };
        assert!(over.validate().is_err());
        assert_eq!(
            over.bounded().max_candidates,
            Limits::MAX_CANDIDATES_CEILING
        );

        let (candidates, _) = generate(
            "/app/index.php",
            &[],
            &strings(&["index"]),
            &[],
            Limits {
                max_candidates: usize::MAX,
                max_per_directory: usize::MAX,
                max_suffixes_per_stem: usize::MAX,
                max_stems: usize::MAX,
                max_host_tokens: usize::MAX,
                max_path_len: usize::MAX,
            },
        );
        assert!(
            candidates.len() <= Limits::MAX_CANDIDATES_CEILING,
            "unbounded generation"
        );
        assert!(
            candidates
                .iter()
                .all(|candidate| candidate.path.len() <= Limits::MAX_PATH_LEN_CEILING)
        );
    }
}
