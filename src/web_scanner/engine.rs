// SPDX-License-Identifier: AGPL-3.0-only
mod browser;
use super::authentication::{Collection, Transport};
use super::command::{
    CandidateObservation as CommandCandidate, Command, Observation as CommandObservation,
};
use super::crlf::{CandidateObservation as CrlfCandidate, Crlf, Observation as CrlfObservation};
use super::encoding::{self, Encoding};
use super::input::{
    InputPoint, InputProbeConfidence, InputProbeFamily, InputProbeLocation, InputProbeOutcome,
    InputProbeRow, Location, Mutation, ValueType,
};
use super::ldap::{
    CandidateObservation as LdapCandidate, Ldap, Observation as LdapObservation, Round as LdapRound,
};
use super::markup::{
    CandidateObservation as MarkupCandidate, Context as MarkupContext, Markup,
    Observation as MarkupObservation,
};
use super::nosql::{
    self, CandidateObservation as NoSqlCandidate, NoSql, Observation as NoSqlObservation,
};
use super::redirect::{
    CandidateObservation as RedirectCandidate, Observation as RedirectObservation, Redirect,
};
use super::sensitive::{
    self, Confidence as SensitiveConfidence, Detection as SensitiveDetection,
    Finding as SensitiveFinding, MAX_FINDINGS, MAX_SUPPRESSED, Report as SensitiveReport,
    ReportLimits as SensitiveReportLimits, ReportStatus as SensitiveReportStatus,
    Suppressed as SensitiveSuppressed,
};
use super::sensitive_evidence::ContentSignature;
use super::soft404::{self, Verdict as Soft404Verdict};
use super::sql::{CandidateObservation as SqlCandidate, Observation as SqlObservation, Sql};
use super::sql_diff::{
    CandidateObservation as SqlDiffCandidate, Family as SqlDiffFamily,
    Observation as SqlDiffObservation, Round as SqlDiffRound,
};
use super::sql_oob::{OobOutcome, OobRow};
use super::sql_union::{
    self, CandidateObservation as UnionCandidate, Confidence as UnionConfidence,
    Observation as UnionObservation, Outcome as UnionOutcome,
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

/// Media types whose complete bodies may be analysed for static DOM hints. Unknown or ambiguous
/// content types are skipped so binary or mislabelled bodies never reach the text heuristic.
fn is_dom_document(media: &str) -> bool {
    matches!(
        media,
        "text/html"
            | "application/javascript"
            | "text/javascript"
            | "application/ecmascript"
            | "text/ecmascript"
    )
}

/// Attach bounded static source→sink hints. Only short labels are retained; script bodies are
/// dropped after analysis. Hints are informational and never confirm a vulnerability.
fn record_dom_hints(report: &mut Report, body: &[u8]) {
    let Ok(analysis) = super::dom_analysis::analyze_bytes_bounded(body) else {
        return;
    };
    if analysis.truncated {
        report.dom_analysis_truncated = true;
    }
    for hint in analysis.hints {
        if report.dom_hints.len() == super::dom_analysis::MAX_HINTS {
            report.dom_analysis_truncated = true;
            break;
        }
        if !report.dom_hints.contains(&hint) {
            report.dom_hints.push(hint);
        }
    }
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

const MAX_INPUT_PROBES: usize = super::input::MAX_INPUT_PROBES;
const MAX_INPUT_PROBE_POINTS: usize = super::input::MAX_INPUT_PROBES;
/// Union probing is bounded separately from the SQL error detector: at most
/// `min(max_sql_checks, 4)` inputs, each costing at most 16 discovery requests plus four
/// baseline/control/test probes.
const MAX_SQL_UNION_INPUTS: usize = 4;
/// Maximum JSON-body inputs probed with the MongoDB operator differential per scan. This
/// bounds the live cost to two rounds of baseline/control plus three operators per input.
const MAX_MONGO_INPUTS: usize = 4;
/// Maximum distinct candidate directories that receive two soft-404 controls.
const MAX_SENSITIVE_CONTROL_DIRECTORIES: usize = 8;
/// Two nonce controls are requested per directory.
const SENSITIVE_CONTROLS_PER_DIRECTORY: usize = 2;
/// Maximum observed directories folded into the one post-crawl reseed pass.
const MAX_RESEED_DIRECTORIES: usize = 32;
/// Maximum observed file stems folded into the one post-crawl reseed pass.
const MAX_RESEED_STEMS: usize = 8;
/// Maximum candidates admitted by the post-crawl reseed pass.
const MAX_RESEED_CANDIDATES: usize = 64;
/// Maximum robots `Disallow` paths seeded as sensitive candidates per scan.
const MAX_ROBOTS_DISALLOW_CANDIDATES: usize = 16;
/// Maximum directory-index links admitted as sensitive candidates per scan.
const MAX_LISTING_LINK_CANDIDATES: usize = 16;

/// Paths advertised by the target are probed even when the same robots policy
/// excludes them: the operator explicitly enabled sensitive discovery of this
/// target, and the advertised location is the evidence source. Ordinary crawl
/// jobs still honour robots.
fn robots_bypass_source(source: &str) -> bool {
    matches!(
        source,
        "robots-sensitive" | "listing" | "advertised-control"
    )
}

/// Mutable sensitive-discovery accounting carried through one engine run.
#[derive(Default)]
struct SensitiveState {
    /// Per-directory soft-404 control signatures, keyed by canonical directory.
    controls: std::collections::BTreeMap<String, soft404::Controls>,
    findings: Vec<SensitiveFinding>,
    suppressed: Vec<SensitiveSuppressed>,
    generated: usize,
    generation_omitted: usize,
    admitted: usize,
    tested: usize,
    control_failures: usize,
    control_samples: usize,
    unstable_controls: bool,
    incomplete: bool,
    suppressed_omitted: usize,
    /// Directories already used for candidate generation or controls.
    seeded_directories: std::collections::BTreeSet<String>,
    /// The observed-surface reseed pass runs at most once per scan.
    reseed_done: bool,
}

impl SensitiveState {
    fn push_suppressed(&mut self, url: String, reason: String, similarity: f32) {
        if self.suppressed.len() < MAX_SUPPRESSED {
            self.suppressed.push(SensitiveSuppressed {
                url,
                reason,
                similarity,
            });
        } else {
            self.suppressed_omitted += 1;
            self.incomplete = true;
        }
    }
}

/// Status-based classification of one sensitive candidate response.
pub(super) struct SensitiveDecision {
    pub(super) verdict: Soft404Verdict,
    pub(super) signature: soft404::Signature,
    pub(super) classification: Option<SensitiveClassification>,
}

pub(super) struct SensitiveClassification {
    pub(super) detection: SensitiveDetection,
    pub(super) confidence: SensitiveConfidence,
    pub(super) access_controlled: bool,
    pub(super) confirmed_content: bool,
    /// Same-origin links advertised by a detected directory index, used to
    /// seed further sensitive candidates.
    pub(super) listing_links: Option<Vec<String>>,
}

/// Apply the plan5 status, redirect and content-signature rules to one response.
pub(super) fn sensitive_decision(
    status: u16,
    media: &str,
    body: &[u8],
    body_complete: bool,
    location: Option<&str>,
    controls: &soft404::Controls,
) -> SensitiveDecision {
    let signature = soft404::signature(status, media, body, location);
    let verdict = soft404::classify(&signature, controls);
    if matches!(
        verdict,
        Soft404Verdict::Suppressed | Soft404Verdict::Candidate
    ) {
        return SensitiveDecision {
            verdict,
            signature,
            classification: None,
        };
    }
    let exists = matches!(status, 200..=299 | 301 | 302 | 307 | 308 | 401 | 403);
    if !exists || ((200..300).contains(&status) && !body_complete) {
        return SensitiveDecision {
            verdict,
            signature,
            classification: None,
        };
    }
    let sample = if (200..300).contains(&status) {
        body
    } else {
        &[]
    };
    let content = super::sensitive_evidence::extract(status, &[], sample).content_signature;
    // Trust the declared media type as well as the signature: catch-all SPA
    // responses often start with `<!--`/`<!doctype`, which the signature
    // detector may label XML. Any rendered HTML page is either a directory
    // index (handled below) or a catch-all, never a confirmed sensitive file.
    let is_html = content == ContentSignature::Html || media.eq_ignore_ascii_case("text/html");
    // A rendered directory index is a self-evident server behaviour, not a
    // sensitive-file signature. It is confirmed by the marker plus entry shape
    // and therefore does not depend on soft-404 controls.
    if (200..300).contains(&status)
        && media == "text/html"
        && let Some(links) = super::sensitive::directory_listing(body)
    {
        return SensitiveDecision {
            verdict,
            signature,
            classification: Some(SensitiveClassification {
                detection: SensitiveDetection::DirectoryListing,
                confidence: SensitiveConfidence::Confirmed,
                access_controlled: false,
                confirmed_content: true,
                listing_links: Some(links),
            }),
        };
    }
    // A rendered directory index was handled above. Every other HTML response
    // is indistinguishable from a catch-all SPA/404 page often enough that it
    // must stay unassessed instead of producing a sensitive-file false positive,
    // with or without stable controls.
    if (200..300).contains(&status) && body.is_empty() {
        return SensitiveDecision {
            verdict,
            signature,
            classification: None,
        };
    }
    if is_html && (200..300).contains(&status) {
        return SensitiveDecision {
            verdict,
            signature,
            classification: None,
        };
    }
    let plausible = matches!(
        content,
        ContentSignature::Zip
            | ContentSignature::Sqlite
            | ContentSignature::Pem
            | ContentSignature::Json
            | ContentSignature::Xml
            | ContentSignature::Sql
            | ContentSignature::Log
            | ContentSignature::PlainText
            | ContentSignature::Binary
    );
    if (200..300).contains(&status) && !is_html && !plausible {
        return SensitiveDecision {
            verdict,
            signature,
            classification: None,
        };
    }
    let access_controlled = matches!(status, 401 | 403);
    let redirect = matches!(status, 301 | 302 | 307 | 308);
    let explicit_status = access_controlled || redirect || matches!(status, 204 | 206);
    // An HTML body is never a confirmed sensitive file: it is the common
    // catch-all shape. A non-HTML signature or an explicit status confirms.
    let confirmed = if (200..300).contains(&status) {
        plausible && !is_html
    } else {
        explicit_status
    };
    let stable = soft404::controls_stable(controls);
    let confidence = if stable && confirmed {
        SensitiveConfidence::Confirmed
    } else if (200..300).contains(&status) {
        SensitiveConfidence::Low
    } else {
        SensitiveConfidence::Inconclusive
    };
    let detection = if access_controlled {
        SensitiveDetection::AccessControl
    } else if redirect {
        SensitiveDetection::Redirect
    } else if matches!(status, 204 | 206) {
        SensitiveDetection::Status
    } else if is_html {
        SensitiveDetection::HtmlCandidate
    } else {
        SensitiveDetection::ContentSignature
    };
    SensitiveDecision {
        verdict,
        signature,
        classification: Some(SensitiveClassification {
            detection,
            confidence,
            access_controlled,
            confirmed_content: confidence == SensitiveConfidence::Confirmed
                && plausible
                && !is_html,
            listing_links: None,
        }),
    }
}

fn sensitive_candidate_directory(path: &str) -> String {
    let route = path.split('?').next().unwrap_or(path);
    if route.ends_with('/') {
        return route.to_owned();
    }
    match route.rsplit_once('/') {
        Some((parent, _)) if !parent.is_empty() => format!("{parent}/"),
        _ => "/".to_owned(),
    }
}

fn sensitive_control_directory(path: &str) -> String {
    match path.rsplit_once("/.cumo-absent-") {
        Some((directory, _)) if !directory.is_empty() => format!("{directory}/"),
        _ => "/".to_owned(),
    }
}

fn sensitive_in_scope(directory: &str, root: &str) -> bool {
    if root == "/" {
        return directory.starts_with('/');
    }
    let prefix = format!("{root}/");
    directory == prefix || directory.starts_with(&prefix)
}

fn sensitive_file_stem(route: &str) -> Option<String> {
    let name = route.trim_end_matches('/').rsplit('/').next()?;
    let stem = name.split('.').next()?.to_ascii_lowercase();
    (!stem.is_empty()).then_some(stem)
}

fn sensitive_host_tokens(host: &str) -> Vec<String> {
    // Loopback and IP literals carry no registrable application name; deriving
    // tokens from them would only add noise to the bounded corpus.
    if host.eq_ignore_ascii_case("localhost")
        || host.parse::<std::net::IpAddr>().is_ok()
        || host
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'.' | b':'))
    {
        return Vec::new();
    }
    let mut tokens = Vec::new();
    if let Some(label) = host.split('.').next()
        && !label.is_empty()
        && !label.bytes().all(|byte| byte.is_ascii_digit())
    {
        tokens.push(label.to_ascii_lowercase());
    }
    let joined = host.replace('.', "_").to_ascii_lowercase();
    if joined != host && !tokens.contains(&joined) {
        tokens.push(joined);
    }
    tokens
}

fn sensitive_similarity(candidate: &soft404::Signature, controls: &soft404::Controls) -> f32 {
    if controls
        .signatures
        .iter()
        .any(|control| control == candidate)
    {
        1.0
    } else {
        0.98
    }
}

fn sensitive_id(path: &str) -> String {
    let digest = crate::digest::sha256(path.as_bytes());
    let encoded = digest[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("sd-{encoded}")
}

fn sensitive_report(state: SensitiveState, cancelled: bool) -> SensitiveReport {
    let untested = state.generated.saturating_sub(state.tested);
    let omitted = state.generation_omitted.saturating_add(untested);
    let partial = state.incomplete
        || omitted > 0
        || state.unstable_controls
        || state.control_failures > 0
        || cancelled;
    SensitiveReport {
        status: if partial {
            SensitiveReportStatus::Partial
        } else {
            SensitiveReportStatus::Complete
        },
        limits: SensitiveReportLimits {
            candidates: state.generated.saturating_add(state.generation_omitted),
            tested: state.tested,
            omitted,
            soft404_controls: state.control_samples,
        },
        findings: state.findings,
        suppressed: state.suppressed,
    }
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

/// Probe families whose query payloads may receive an opt-in WAF encoding variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProbeFamily {
    SqlError,
    XssReflection,
}

impl ProbeFamily {
    fn context(self) -> Option<&'static str> {
        match self {
            Self::SqlError => Some("sql"),
            Self::XssReflection => Some("html"),
        }
    }
}

/// Fixed, reproducible encoding chain per probe ordinal. Probe zero stays plain so
/// every family always exercises its documented unencoded shape; later ordinals add
/// exactly one whitelisted transform. The table is deterministic, so a rerun of the
/// same scan emits the same probe sequence. Existing probe counts bound how many
/// entries are ever selected (two for the current SQL/XSS families).
fn waf_chain(family: ProbeFamily, probe_index: usize) -> &'static [Encoding] {
    const SQL: [&[Encoding]; 4] = [
        &[Encoding::Plain],
        &[Encoding::Url],
        &[Encoding::UrlDouble],
        &[Encoding::CaseMix],
    ];
    const XSS: [&[Encoding]; 4] = [
        &[Encoding::Plain],
        &[Encoding::Url],
        &[Encoding::UrlDouble],
        &[Encoding::HtmlEntity],
    ];
    let chains = match family {
        ProbeFamily::SqlError => &SQL,
        ProbeFamily::XssReflection => &XSS,
    };
    chains[probe_index % chains.len()]
}

/// One probe payload ready for the wire, plus the form a once-decoding server sees.
struct ProbeVariant {
    wire: String,
    decoded: String,
}

/// Percent-encode a variant value while preserving the uppercase `%XX` escapes the
/// pipeline already produced. This keeps a `Url` transform at a single encoding; a
/// plain value is encoded exactly like the canonical query builder.
fn encode_variant_value(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = String::with_capacity(value.len());
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'%'
            && index + 3 <= bytes.len()
            && bytes[index + 1].is_ascii_hexdigit()
            && bytes[index + 2].is_ascii_hexdigit()
        {
            out.push('%');
            out.push(char::from(bytes[index + 1]));
            out.push(char::from(bytes[index + 2]));
            index += 3;
            continue;
        }
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
        index += 1;
    }
    out
}

/// Decode the `%XX` escapes a query parser consumes on the first pass. This is the
/// form a once-decoding server observes and the form marker detection must search for.
fn decode_once(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 3 <= bytes.len()
            && bytes[index + 1..index + 3].iter().all(u8::is_ascii_hexdigit)
        {
            let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or("");
            if let Ok(byte) = u8::from_str_radix(hex, 16) {
                out.push(byte);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Build the probe path for an already-encoded variant value. Route and input-name
/// validation deliberately reuse the canonical query builder.
fn encoded_probe_path(route: &str, name: &str, value: &str) -> Option<String> {
    verification::probe_path(route, name, "x")?;
    let path = format!("{route}?{name}={value}");
    (path.len() <= 1024).then_some(path)
}

/// Select the path builder for a probe value. With WAF encoding disabled this is the
/// canonical builder used before this feature existed, byte for byte.
fn variant_probe_path(route: &str, name: &str, value: &str, encoded: bool) -> Option<String> {
    if encoded {
        encoded_probe_path(route, name, value)
    } else {
        verification::probe_path(route, name, value)
    }
}

/// Apply the family's deterministic chain for one probe ordinal. A rejected chain
/// never fails the scan: the plain payload is used and a bounded limitation is
/// recorded instead.
fn waf_probe_variant(
    report: &mut Report,
    family: ProbeFamily,
    probe_index: usize,
    payload: &str,
) -> ProbeVariant {
    match encoding::apply_chain(
        waf_chain(family, probe_index),
        payload,
        Location::Query,
        family.context(),
    ) {
        Ok(encoded) => {
            let wire = encode_variant_value(&encoded);
            let decoded = decode_once(&wire);
            ProbeVariant { wire, decoded }
        }
        Err(_) => {
            limit(
                report,
                "A WAF encoding variant was rejected; the plain probe payload was used",
            );
            ProbeVariant {
                wire: verification::encode_query_value(payload),
                decoded: payload.to_owned(),
            }
        }
    }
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
    sensitive: Option<SensitiveState>,
    transport: Option<&'a mut dyn Transport>,
}

/// Only a marker-free, complete and identical baseline/control pair is worth an additional
/// renderer round; unstable controls can never confirm.
fn xss_controls_stable(candidate: &XssCandidate) -> bool {
    let (Some(baseline), Some(control)) = (&candidate.baseline, &candidate.control) else {
        return false;
    };
    baseline.complete
        && control.complete
        && baseline.status == control.status
        && baseline.body_hash == control.body_hash
}

/// The first executable position classified by the first round that has a dedicated
/// payload family. Non-executable positions and the generic attribute label are ignored.
fn targeted_xss_context(tests: &[XssObservation]) -> Option<MarkupContext> {
    tests
        .iter()
        .filter(|test| test.complete)
        .filter_map(|test| test.context)
        .find(|context| context.is_executable() && xss::has_targeted_family(*context))
}

/// Result of sending one bounded pair of inert XSS payloads through the renderer.
enum XssPair {
    /// Both payload documents were observed (complete or not) in order, with the bounded
    /// exchange for each navigated document.
    Observed(Vec<XssObservation>, Vec<Option<crate::model::HttpExchange>>),
    /// A budget or renderer gate ended the pair; recorded limitations already apply.
    Stopped,
    /// The scan was cancelled while the pair ran.
    Cancelled,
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
        self.verify_input_points(endpoint, deadline, active);
        self.verify_sql_union(endpoint, deadline, active);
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
                        super::http_evidence::record(&mut self.report, &path, response, self.config);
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
                super::http_evidence::record(&mut self.report, &job.path, &response, self.config);
            }
            Ok(response)
        } else {
            // Native path only: a sensitive candidate gets one HEAD probe first so
            // conclusive non-2xx/non-3xx statuses (404/410/401/403 and similar) are
            // classified without a GET. A 2xx/3xx HEAD is inconclusive about the
            // body, so the normal GET still decides content confirmation. A HEAD-only
            // 200 is never returned and therefore can never become a finding.
            // Prefetched and session (transport) responses keep the GET-only path.
            if job.kind == Kind::Sensitive {
                self.report.requests += 1;
                // A transport, deadline or cancellation failure still counts as a
                // request; the normal GET path is attempted either way.
                if let Ok(response) = crate::native_http::workflow_resource(
                    endpoint, &job.path, "HEAD", deadline, active,
                ) {
                    if (200..400).contains(&response.status) {
                        // A GET follows; account the HEAD bytes separately because
                        // only the returned GET response is accounted by the caller.
                        self.report.bytes += response.collected_bytes;
                    } else {
                        if self.config.retain_http_evidence {
                            super::http_evidence::record(&mut self.report, &job.path, &response, self.config);
                        }
                        return Ok(response);
                    }
                }
            }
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
        let limited_before = self.report.coverage.frontier_limited;
        self.frontier.offer(
            next,
            depth,
            source,
            kind,
            self.config,
            &mut self.report.coverage,
        );
        if self.config.full_site && self.report.coverage.frontier_limited > limited_before {
            // A rejected offer can drain into an otherwise empty frontier, so the
            // budget must be reported here rather than waiting for the loop check.
            let reason = if self.frontier.seen.len() >= self.config.budget.max_pages {
                "Process page budget reached; remaining work was omitted"
            } else {
                "Process frontier budget reached; remaining work was omitted"
            };
            limit(&mut self.report, reason);
        }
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

    /// Generate bounded sensitive candidates, seed them into the crawl frontier
    /// and queue per-directory soft-404 controls ahead of the candidates.
    fn seed_sensitive(&mut self, host: &str, prefix: &mut VecDeque<Job>) {
        let route = self.seed.split('?').next().unwrap_or("/");
        let seed_dir = sensitive_candidate_directory(route);
        let root_dir = if self.scope.root == "/" {
            "/".to_owned()
        } else {
            format!("{}/", self.scope.root)
        };

        let mut directories = Vec::new();
        for directory in [&seed_dir, &root_dir] {
            if sensitive_in_scope(directory, &self.scope.root) && !directories.contains(directory) {
                directories.push(directory.clone());
            }
        }

        let mut stems = Vec::new();
        if let Some(stem) = sensitive_file_stem(route) {
            stems.push(stem);
        }
        for path in self
            .config
            .api_get_paths
            .iter()
            .chain(self.config.allow_paths.iter())
        {
            let route = path.split('?').next().unwrap_or(path);
            let directory = sensitive_candidate_directory(route);
            if sensitive_in_scope(&directory, &self.scope.root) && !directories.contains(&directory)
            {
                directories.push(directory);
            }
            if let Some(stem) = sensitive_file_stem(route)
                && !stems.contains(&stem)
            {
                stems.push(stem);
            }
        }
        let host_tokens = sensitive_host_tokens(host);

        let defaults = sensitive::Limits::default();
        let (preview, _) = sensitive::generate(route, &directories, &stems, &host_tokens, defaults);
        // Controls are requested only for in-scope candidate directories, in a
        // deterministic order that always covers the seed directory first.
        let mut control_directories = directories.clone();
        for candidate in &preview {
            let directory = sensitive_candidate_directory(&candidate.path);
            if sensitive_in_scope(&directory, &self.scope.root)
                && !control_directories.contains(&directory)
            {
                control_directories.push(directory);
            }
        }
        control_directories.truncate(MAX_SENSITIVE_CONTROL_DIRECTORIES);
        let control_requests = control_directories.len() * SENSITIVE_CONTROLS_PER_DIRECTORY;
        // Every directory touched by this pass is recorded so the later observed-
        // surface reseed never regenerates the same candidates.
        let seeded_directories = directories
            .iter()
            .cloned()
            .chain(control_directories.iter().cloned())
            .collect();

        let budget_requests = if self.config.full_site {
            self.config.budget.max_requests
        } else {
            self.config.max_requests
        };
        let reserved = control_requests + 1;
        let available = budget_requests.saturating_sub(self.report.requests + reserved);
        let mut limits = defaults;
        limits.max_candidates = limits.max_candidates.min(available.max(1));
        // A clamped budget can never exceed a hard ceiling; this keeps the pure
        // generator contract explicit without failing an otherwise valid scan.
        if limits.validate().is_err() {
            limits = defaults;
        }

        let (candidates, stats) =
            sensitive::generate(route, &directories, &stems, &host_tokens, limits);
        let mut state = SensitiveState {
            generated: stats.generated,
            generation_omitted: stats.omitted,
            seeded_directories,
            ..Default::default()
        };
        if stats.omitted > 0 {
            state.incomplete = true;
            limit(
                &mut self.report,
                "Sensitive candidate budget truncated the generated corpus; see the sensitive section omission count",
            );
        }
        if preview
            .iter()
            .map(|candidate| sensitive_candidate_directory(&candidate.path))
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            > MAX_SENSITIVE_CONTROL_DIRECTORIES
        {
            state.incomplete = true;
            limit(
                &mut self.report,
                "Soft-404 control directory limit reached; remaining directories are classified without controls",
            );
        }
        let nonce = crate::operations::id("sensitive");
        for directory in control_directories {
            state
                .controls
                .insert(directory.clone(), soft404::Controls::default());
            for index in 0..SENSITIVE_CONTROLS_PER_DIRECTORY {
                let path = format!("{directory}.cumo-absent-{nonce}-{index}");
                match self.prefix(path, Kind::SensitiveControl) {
                    Some(job) => prefix.push_back(job),
                    None => {
                        state.control_failures += 1;
                        state.incomplete = true;
                    }
                }
            }
        }

        for candidate in candidates {
            let before = self.frontier.queue.len();
            self.frontier.offer(
                candidate.path,
                1,
                "sensitive",
                Kind::Sensitive,
                self.config,
                &mut self.report.coverage,
            );
            if self.frontier.queue.len() > before {
                state.admitted += 1;
            } else {
                state.incomplete = true;
            }
        }
        self.sensitive = Some(state);
    }

    fn sensitive_budget_remaining(&self) -> usize {
        let budget = if self.config.full_site {
            self.config.budget.max_requests
        } else {
            self.config.max_requests
        };
        budget.saturating_sub(self.report.requests)
    }

    /// Offer one job and move it to the front of the frontier. Front insertion
    /// keeps explicitly advertised paths (robots, directory indexes) ahead of the
    /// large generated corpus so a bounded scan still reaches the evidence.
    fn queue_front_job(&mut self, path: String, source: &'static str, kind: Kind) -> bool {
        let before = self.frontier.queue.len();
        self.frontier.offer(
            path,
            1,
            source,
            kind,
            self.config,
            &mut self.report.coverage,
        );
        if self.frontier.queue.len() > before {
            if let Some(job) = self.frontier.queue.pop_back() {
                self.frontier.queue.push_front(job);
            }
            true
        } else {
            false
        }
    }

    /// Seed robots `Disallow` paths as sensitive candidates when both robots and
    /// sensitive discovery are enabled. Only in-scope, policy-allowed paths are
    /// accepted; the candidate count is bounded and every directory gets up to
    /// two soft-404 controls first. Requests are reserved from the same scan
    /// budget, and a candidate that cannot fit marks the section partial.
    fn seed_robots_disallowed(&mut self, robots: &Robots) {
        let Some(mut state) = self.sensitive.take() else {
            return;
        };
        let mut paths = Vec::new();
        let mut seen = BTreeSet::new();
        for (allow, rule) in &robots.rules {
            if *allow {
                continue;
            }
            if paths.len() >= MAX_ROBOTS_DISALLOW_CANDIDATES {
                state.incomplete = true;
                limit(
                    &mut self.report,
                    "Robots disallow candidate limit reached; remaining advertised paths were not probed",
                );
                break;
            }
            let route = rule.split(['?', '#']).next().unwrap_or(rule);
            let Some(path) = self.scope.resolve("/", route) else {
                continue;
            };
            if path.contains('?')
                || !scope::navigable(&path)
                || !policy::allows(self.config, &path)
                || !seen.insert(path.clone())
            {
                continue;
            }
            paths.push(path);
        }
        if paths.is_empty() {
            self.sensitive = Some(state);
            return;
        }

        let available = self.sensitive_budget_remaining();
        let mut used = 0usize;
        let mut control_dirs: Vec<String> = Vec::new();
        let mut candidates: Vec<String> = Vec::new();
        for path in paths {
            let directory = sensitive_candidate_directory(&path);
            let control_cost = if state.controls.contains_key(&directory)
                || control_dirs.contains(&directory)
            {
                0
            } else if state.controls.len() + control_dirs.len() < MAX_SENSITIVE_CONTROL_DIRECTORIES
            {
                SENSITIVE_CONTROLS_PER_DIRECTORY
            } else {
                state.incomplete = true;
                0
            };
            // HEAD plus GET per candidate is the worst case; reserves are shared.
            if used + 2 + control_cost > available {
                state.incomplete = true;
                limit(
                    &mut self.report,
                    "Robots disallow candidates were truncated by the remaining request budget",
                );
                break;
            }
            used += 2 + control_cost;
            if control_cost > 0 {
                control_dirs.push(directory);
            }
            candidates.push(path);
        }
        if candidates.is_empty() {
            self.sensitive = Some(state);
            return;
        }

        let nonce = crate::operations::id("sensitive");
        let mut controls = Vec::new();
        for directory in &control_dirs {
            state
                .controls
                .insert(directory.clone(), soft404::Controls::default());
            for index in 0..SENSITIVE_CONTROLS_PER_DIRECTORY {
                controls.push(format!("{directory}.cumo-absent-{nonce}-{index}"));
            }
        }
        let mut desired = controls
            .into_iter()
            .map(|path| (path, "advertised-control", Kind::SensitiveControl))
            .collect::<Vec<_>>();
        desired.extend(
            candidates
                .into_iter()
                .map(|path| (path, "robots-sensitive", Kind::Sensitive)),
        );
        let mut admitted = 0usize;
        for (path, source, kind) in desired.into_iter().rev() {
            if self.queue_front_job(path, source, kind) {
                if kind == Kind::Sensitive {
                    admitted += 1;
                }
            } else {
                state.incomplete = true;
            }
        }
        state.generated += admitted;
        self.sensitive = Some(state);
    }

    /// Seed same-origin links advertised by a detected directory index. The base
    /// is the index route; links resolve against it exactly like crawl links,
    /// then pass the same scope and policy gates. Bound and budget accounting
    /// match robots-derived candidates, and new directories receive controls.
    fn seed_listing_candidates(&mut self, base: &str, links: &[String]) {
        let Some(mut state) = self.sensitive.take() else {
            return;
        };
        let available = self.sensitive_budget_remaining();
        let mut used = 0usize;
        let mut control_dirs: Vec<String> = Vec::new();
        let mut candidates: Vec<String> = Vec::new();
        let mut seen = BTreeSet::new();
        let mut truncated = links.len() > MAX_LISTING_LINK_CANDIDATES;
        for reference in links.iter().take(MAX_LISTING_LINK_CANDIDATES) {
            let Some(path) = self.scope.resolve(base, reference) else {
                continue;
            };
            let directory = sensitive_candidate_directory(&path);
            if path == base
                || path.contains('?')
                || !scope::navigable(&path)
                || !policy::allows(self.config, &path)
                || !sensitive_in_scope(&directory, &self.scope.root)
                || !seen.insert(path.clone())
            {
                continue;
            }
            let control_cost = if state.controls.contains_key(&directory)
                || control_dirs.contains(&directory)
            {
                0
            } else if state.controls.len() + control_dirs.len() < MAX_SENSITIVE_CONTROL_DIRECTORIES
            {
                SENSITIVE_CONTROLS_PER_DIRECTORY
            } else {
                truncated = true;
                0
            };
            if used + 2 + control_cost > available {
                truncated = true;
                break;
            }
            used += 2 + control_cost;
            if control_cost > 0 {
                control_dirs.push(directory);
            }
            candidates.push(path);
        }
        if candidates.is_empty() {
            self.sensitive = Some(state);
            return;
        }

        let nonce = crate::operations::id("sensitive");
        let mut controls = Vec::new();
        for directory in &control_dirs {
            state
                .controls
                .insert(directory.clone(), soft404::Controls::default());
            for index in 0..SENSITIVE_CONTROLS_PER_DIRECTORY {
                controls.push(format!("{directory}.cumo-absent-{nonce}-{index}"));
            }
        }
        let mut desired = controls
            .into_iter()
            .map(|path| (path, "advertised-control", Kind::SensitiveControl))
            .collect::<Vec<_>>();
        desired.extend(
            candidates
                .into_iter()
                .map(|path| (path, "listing", Kind::Sensitive)),
        );
        let mut admitted = 0usize;
        for (path, source, kind) in desired.into_iter().rev() {
            if self.queue_front_job(path, source, kind) {
                if kind == Kind::Sensitive {
                    admitted += 1;
                }
            } else {
                truncated = true;
            }
        }
        state.generated += admitted;
        if truncated {
            state.incomplete = true;
            limit(
                &mut self.report,
                "Directory-index candidates were truncated by the remaining request budget",
            );
        }
        self.sensitive = Some(state);
    }

    /// Fold directories and file stems observed by the crawl into one bounded
    /// second candidate pass. It runs at most once per scan, so an empty frontier
    /// cannot cause unbounded regeneration.
    fn reseed_sensitive_from_observed(&mut self, host: &str) -> bool {
        let Some(mut state) = self.sensitive.take() else {
            return false;
        };
        state.reseed_done = true;
        let admitted = self.reseed_sensitive_pass(&mut state, host);
        self.sensitive = Some(state);
        admitted
    }

    fn reseed_sensitive_pass(&mut self, state: &mut SensitiveState, host: &str) -> bool {
        let mut observed = BTreeSet::new();
        for path in self
            .report
            .pages
            .iter()
            .map(|page| page.path.as_str())
            .chain(
                self.report
                    .surfaces
                    .iter()
                    .map(|surface| surface.path.as_str()),
            )
        {
            if observed.len() >= MAX_RESEED_DIRECTORIES {
                break;
            }
            let route = path.split('?').next().unwrap_or(path);
            let directory = sensitive_candidate_directory(route);
            // Redacted identifiers are not real paths and must never be probed.
            if directory.contains(['{', '}']) || !sensitive_in_scope(&directory, &self.scope.root) {
                continue;
            }
            observed.insert(directory);
        }
        let new_directories = observed
            .difference(&state.seeded_directories)
            .take(MAX_RESEED_DIRECTORIES)
            .cloned()
            .collect::<Vec<_>>();
        if new_directories.is_empty() {
            return false;
        }

        let mut stems = Vec::new();
        for page in &self.report.pages {
            if stems.len() >= MAX_RESEED_STEMS {
                break;
            }
            let route = page.path.split('?').next().unwrap_or(&page.path);
            if route.contains(['{', '}']) {
                continue;
            }
            let name = route.trim_end_matches('/').rsplit('/').next().unwrap_or("");
            if !name.contains('.') {
                continue;
            }
            if let Some(stem) = sensitive_file_stem(route)
                && !stems.contains(&stem)
            {
                stems.push(stem);
            }
        }
        let host_tokens = sensitive_host_tokens(host);

        // Reserve a share of the remaining request budget for per-directory
        // controls, then clamp the candidate pass to the hard reseed ceiling.
        let budget_requests = if self.config.full_site {
            self.config.budget.max_requests
        } else {
            self.config.max_requests
        };
        let available = budget_requests.saturating_sub(self.report.requests);
        let control_capacity = MAX_SENSITIVE_CONTROL_DIRECTORIES
            .saturating_sub(state.controls.len())
            .min((available / 3) / SENSITIVE_CONTROLS_PER_DIRECTORY);
        let reserved_controls = control_capacity * SENSITIVE_CONTROLS_PER_DIRECTORY;
        let candidate_limit =
            MAX_RESEED_CANDIDATES.min(available.saturating_sub(reserved_controls));
        if candidate_limit == 0 {
            state.incomplete = true;
            limit(
                &mut self.report,
                "Observed-surface sensitive reseed skipped: request budget exhausted",
            );
            return false;
        }

        let defaults = sensitive::Limits::default();
        let mut selected = Vec::new();
        let mut seen_paths = BTreeSet::new();
        let mut generation_omitted = 0usize;
        let mut truncated = false;
        let directory_count = new_directories.len();
        for (index, directory) in new_directories.iter().enumerate() {
            let remaining = candidate_limit.saturating_sub(selected.len());
            if remaining == 0 {
                truncated = true;
                break;
            }
            // Split the pass budget across the remaining directories so the first
            // observed directory cannot starve the rest of the pass.
            let share = remaining.div_ceil(directory_count - index).max(1);
            let limits = sensitive::Limits {
                max_candidates: share,
                ..defaults
            };
            let (candidates, stats) =
                sensitive::generate(directory, &new_directories, &stems, &host_tokens, limits);
            generation_omitted += stats.omitted;
            if stats.omitted > 0 {
                truncated = true;
            }
            for candidate in candidates {
                // Each pass joins the shared corpus to its seed directory and
                // root; keep only candidates under the directory being seeded so
                // the earlier seed pass is never duplicated.
                if !candidate.path.starts_with(directory.as_str())
                    || !seen_paths.insert(candidate.path.clone())
                {
                    continue;
                }
                selected.push(candidate);
            }
        }
        if selected.is_empty() {
            return false;
        }
        if truncated {
            state.incomplete = true;
            limit(
                &mut self.report,
                "Observed-surface sensitive reseed was truncated by candidate or per-directory bounds",
            );
        }

        let mut control_directories = Vec::new();
        for candidate in &selected {
            let directory = sensitive_candidate_directory(&candidate.path);
            if directory.contains(['{', '}'])
                || !sensitive_in_scope(&directory, &self.scope.root)
                || state.controls.contains_key(&directory)
                || control_directories.contains(&directory)
            {
                continue;
            }
            if control_directories.len() >= control_capacity {
                state.incomplete = true;
                limit(
                    &mut self.report,
                    "Soft-404 control directory limit reached during observed-surface reseed; remaining directories are classified without controls",
                );
                break;
            }
            control_directories.push(directory);
        }

        let nonce = crate::operations::id("sensitive");
        for directory in &control_directories {
            state
                .controls
                .insert(directory.clone(), soft404::Controls::default());
            for index in 0..SENSITIVE_CONTROLS_PER_DIRECTORY {
                let path = format!("{directory}.cumo-absent-{nonce}-{index}");
                match self.prefix(path, Kind::SensitiveControl) {
                    Some(job) => self.frontier.queue.push_back(job),
                    None => {
                        state.control_failures += 1;
                        state.incomplete = true;
                    }
                }
            }
        }

        let admitted_before = state.admitted;
        state.generated += selected.len();
        state.generation_omitted += generation_omitted;
        state
            .seeded_directories
            .extend(new_directories.iter().cloned());
        for candidate in selected {
            let before = self.frontier.queue.len();
            self.frontier.offer(
                candidate.path,
                1,
                "sensitive",
                Kind::Sensitive,
                self.config,
                &mut self.report.coverage,
            );
            if self.frontier.queue.len() > before {
                state.admitted += 1;
            } else {
                state.incomplete = true;
            }
        }
        state.admitted > admitted_before
    }

    /// Classify one sensitive candidate response and append a finding or a
    /// suppression row. The full body is never retained.
    fn consume_sensitive(
        &mut self,
        job: &Job,
        response: &Response,
        media: &str,
        body_complete: bool,
    ) {
        let Some(mut state) = self.sensitive.take() else {
            return;
        };
        state.tested += 1;
        let directory = sensitive_candidate_directory(&job.path);
        let controls = state.controls.get(&directory).cloned().unwrap_or_default();
        let location = response.headers.get("location").map(String::as_str);
        let decision = sensitive_decision(
            response.status,
            media,
            &response.body,
            body_complete,
            location,
            &controls,
        );
        if !soft404::controls_stable(&controls) {
            state.unstable_controls = true;
        }
        match decision.verdict {
            Soft404Verdict::Suppressed => {
                state.push_suppressed(
                    job.path.clone(),
                    "soft404".to_owned(),
                    sensitive_similarity(&decision.signature, &controls),
                );
                self.sensitive = Some(state);
                return;
            }
            Soft404Verdict::Candidate => {
                state.push_suppressed(
                    job.path.clone(),
                    "soft404_partial".to_owned(),
                    sensitive_similarity(&decision.signature, &controls),
                );
                self.sensitive = Some(state);
                return;
            }
            Soft404Verdict::NotMatched | Soft404Verdict::Unknown => {}
        }
        let Some(classification) = decision.classification else {
            if (200..300).contains(&response.status) && !body_complete {
                state.incomplete = true;
            }
            self.sensitive = Some(state);
            return;
        };
        // A 401/403 on a generically generated path usually reflects a global
        // auth/middleware gate, not the existence of that file. Only advertised
        // paths (robots, directory listing) are reported as access-controlled.
        if classification.access_controlled
            && job.source == "sensitive"
            && !soft404::controls_stable(&controls)
        {
            state.push_suppressed(
                job.path.clone(),
                "access_controlled_unadvertised".into(),
                0.0,
            );
            self.sensitive = Some(state);
            return;
        }

        let evidence_body = if (200..300).contains(&response.status) && body_complete {
            response.body.as_slice()
        } else {
            &[]
        };
        let headers = response
            .headers
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect::<Vec<_>>();
        let evidence = super::sensitive_evidence::extract(response.status, &headers, evidence_body);
        let class = if classification.detection == SensitiveDetection::DirectoryListing {
            sensitive::Class::Directory
        } else {
            sensitive::classify(&job.path)
        };
        let risk = sensitive::risk(
            class,
            classification.access_controlled,
            classification.confirmed_content,
        );
        let method = if response.request_wire.starts_with(b"HEAD ") {
            "HEAD"
        } else {
            "GET"
        };
        let listing_links = classification.listing_links.clone();
        let http_exchange = super::evidence::build(method, &job.path, response);
        let finding = SensitiveFinding {
            id: sensitive_id(&job.path),
            url: job.path.clone(),
            method: method.into(),
            class,
            detection: classification.detection,
            risk: risk.to_owned(),
            confidence: classification.confidence,
            soft404: decision.verdict,
            evidence,
            remediation: sensitive::remediation(class),
            http_exchange: Some(http_exchange),
        };
        if state.findings.len() < MAX_FINDINGS {
            state.findings.push(finding);
        } else {
            state.suppressed_omitted += 1;
            state.incomplete = true;
        }
        self.sensitive = Some(state);
        if let Some(links) = listing_links {
            self.seed_listing_candidates(&job.path, &links);
        }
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
        // Static hints are gathered only from complete, in-scope HTML/JavaScript responses. The
        // analysis is pure and bounded, and the body is not retained beyond this call.
        if body_complete
            && (200..300).contains(&response.status)
            && !response.body.is_empty()
            && !catch_all
            && matches!(job.kind, Kind::Page | Kind::Asset)
            && is_dom_document(&media)
        {
            record_dom_hints(&mut self.report, &response.body);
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
            if let Some(session) = &self.report.session
                && session.state == "observed" && session.final_generation > 0 {
                checks.extend(super::field_policy::evaluate(&self.config.field_policies, &session.reference.role, &job.path, &response, body_complete));
            }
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
        if matches!(job.kind, Kind::Asset | Kind::Page) && !catch_all && body_complete
            && response.status == 200 && response.ambiguous.is_empty()
            && self.config.reviewed_build_sha256.contains(&signature.2) {
            checks.push(super::passive::row("reviewed-build-key","Served artifact matches a build reviewed for embedded private key material","high",
                &format!("Complete response matched operator-supplied SHA-256 {} for a reviewed build artifact.", signature.2),
                "Remove the affected build, rotate the exposed key and deploy the corrected artifact."));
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
        } else if job.kind == Kind::SensitiveControl {
            let directory = sensitive_control_directory(&job.path);
            if let Some(state) = &mut self.sensitive {
                if body_complete {
                    let location = response.headers.get("location").map(String::as_str);
                    let observed =
                        soft404::signature(response.status, &media, &response.body, location);
                    let controls = state.controls.entry(directory).or_default();
                    if controls.push(observed) {
                        state.control_samples += 1;
                    } else {
                        state.control_failures += 1;
                        state.incomplete = true;
                    }
                } else {
                    state.control_failures += 1;
                    state.incomplete = true;
                }
            }
        } else if job.kind == Kind::Sensitive {
            self.consume_sensitive(job, &response, &media, body_complete);
        } else if job.kind == Kind::Robots {
            if response.status == 200 && body_complete {
                if let Some(robots) = Robots::parse(&response.body) {
                    if self.config.sensitive_checks {
                        self.seed_robots_disallowed(&robots);
                    }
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
                    let base = document
                        .base
                        .as_deref()
                        .and_then(|href| {
                            self.scope
                                .document_base(&job.path, href, self.config.full_site)
                        })
                        .unwrap_or_else(|| job.path.clone());
                    for reference in document.script_sources {
                        let Some(path) = self.scope.resolve_for_coverage(
                            &base,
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
                            &base,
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
                            &base,
                            &reference,
                            job.depth.saturating_add(1),
                            "link",
                            Kind::Page,
                        );
                    }
                    for reference in document.pagination {
                        self.offer(
                            &base,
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
                            &base,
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
        // Discovery responses can yield passive, exposure and policy findings.
        // Retain one bounded exchange per page so every finding derived from the
        // page can quote the request/response that produced it.
        let http_exchange = if matches!(job.kind, Kind::Page | Kind::Asset) && !catch_all && !checks.is_empty() {
            // Discovery responses are not probe exchanges: retaining their body
            // prefix would copy page content (and reflected user values) into the
            // workspace. Keep the request line/headers, status, response headers
            // and digest; probe families keep their own bounded redacted prefix.
            Some(super::evidence::policy_page(&shown, &response))
        } else {
            None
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
            http_exchange,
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
            for name in super::checks::get_query_names(surface) {
                if policy::sensitive(name, self.config)
                    || !policy::allows(self.config, &surface.path)
                    || !in_scope(&self.scope.root, &surface.path)
                    || verification::probe_path(&surface.path, name, "x").is_none()
                {
                    continue;
                }
                eligible.insert((surface.path.clone(), name.to_owned()));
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
            if self
                .robots
                .as_ref()
                .is_some_and(|robots| !robots.allows(route))
            {
                omitted += 1;
                limit(
                    &mut self.report,
                    "Robots policy excluded some query verification requests",
                );
                continue;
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
                        "Robots policy excluded some query verification requests",
                    );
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
                    body_hash: complete.then(|| {
                        if kind < 2 {
                            verification::canonical_body_hash(&response.body, marker)
                        } else {
                            crate::operations::hash(&response.body)
                        }
                    }),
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
            Some(if self.config.full_site {
                "Scan lifetime limit reached; remaining work was omitted"
            } else {
                "Elapsed-time limit reached"
            })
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
            for name in super::checks::get_query_names(surface) {
                if policy::sensitive(name, self.config)
                    || !policy::allows(self.config, &surface.path)
                    || !in_scope(&self.scope.root, &surface.path)
                    || markup::probe_path(&surface.path, name, "x").is_none()
                {
                    continue;
                }
                eligible.insert((surface.path.clone(), name.to_owned()));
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
        let mut test_exchanges: Vec<Option<crate::model::HttpExchange>> = Vec::new();
        for (index, (route, name)) in selected.iter().enumerate() {
            test_exchanges.clear();
            if self
                .robots
                .as_ref()
                .is_some_and(|robots| !robots.allows(route))
            {
                omitted += 1;
                limit(
                    &mut self.report,
                    "Robots policy excluded some reflected-markup requests",
                );
                continue;
            }
            let (baseline_marker, control_marker, _) = verification::markers(&nonce, index);
            let (first_payload, second_payload) = markup::payloads(&nonce, index);
            let first_variant = self.config.waf_encoding.then(|| {
                waf_probe_variant(
                    &mut self.report,
                    ProbeFamily::XssReflection,
                    0,
                    &first_payload,
                )
            });
            let second_variant = self.config.waf_encoding.then(|| {
                waf_probe_variant(
                    &mut self.report,
                    ProbeFamily::XssReflection,
                    1,
                    &second_payload,
                )
            });
            // Baseline and control markers always stay plain; only the two independent
            // test probes take the deterministic encoding chain.
            let probe_values = [
                baseline_marker.as_str(),
                control_marker.as_str(),
                first_variant
                    .as_ref()
                    .map_or(first_payload.as_str(), |variant| variant.wire.as_str()),
                second_variant
                    .as_ref()
                    .map_or(second_payload.as_str(), |variant| variant.wire.as_str()),
            ];
            let decoded_values = [
                baseline_marker.as_str(),
                control_marker.as_str(),
                first_variant
                    .as_ref()
                    .map_or(first_payload.as_str(), |variant| variant.decoded.as_str()),
                second_variant
                    .as_ref()
                    .map_or(second_payload.as_str(), |variant| variant.decoded.as_str()),
            ];
            // Plain, wire and decoded forms all count as a probe echo when guarding the
            // baseline/control pair.
            let probe_markers = [
                first_payload.as_str(),
                second_payload.as_str(),
                decoded_values[2],
                decoded_values[3],
                probe_values[2],
                probe_values[3],
            ];
            let mut candidate = MarkupCandidate::default();
            let mut stopped = false;
            let mut cancelled = false;
            for (kind, value) in probe_values.into_iter().enumerate() {
                let path =
                    variant_probe_path(route, name, value, self.config.waf_encoding && kind >= 2);
                let Some(path) = path else {
                    break;
                };
                if self
                    .robots
                    .as_ref()
                    .is_some_and(|robots| !robots.allows(&path))
                {
                    limit(
                        &mut self.report,
                        "Robots policy excluded some reflected-markup requests",
                    );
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
                // Classify the decoded form a once-decoding server reflects. If only the
                // wire form appears, classify it too; an unparsed encoded form stays
                // `Other` and can never be confirmed.
                let context = if kind >= 2 && complete {
                    let decoded = decoded_values[kind];
                    markup::classify(&response.body, decoded).or_else(|| {
                        (decoded != value)
                            .then(|| markup::classify(&response.body, value))
                            .flatten()
                    })
                } else {
                    None
                };
                let payload_present = complete
                    && if kind >= 2 {
                        context.is_some()
                    } else {
                        probe_markers.iter().any(|payload| {
                            response
                                .body
                                .windows(payload.len())
                                .any(|window| window == payload.as_bytes())
                        })
                    };
                let observation = MarkupObservation {
                    status: response.status,
                    body_hash: complete.then(|| {
                        if kind < 2 {
                            verification::canonical_body_hash(&response.body, value)
                        } else {
                            crate::operations::hash(&response.body)
                        }
                    }),
                    length: response.body.len(),
                    complete,
                    payload_present,
                    context,
                };
                let exchange = (kind >= 2 && complete)
                    .then(|| super::evidence::build("GET", &path, &response));
                match kind {
                    0 => candidate.baseline = Some(observation),
                    1 => candidate.control = Some(observation),
                    _ => {
                        candidate.tests.push(observation);
                        test_exchanges.push(exchange);
                    }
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
                    let mut row = markup::Row::assess(route, name, &candidate);
                    row.http_exchange = test_exchanges.iter().flatten().next().cloned();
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
            for name in super::checks::get_query_names(surface) {
                if policy::sensitive(name, self.config)
                    || !policy::allows(self.config, &surface.path)
                    || !in_scope(&self.scope.root, &surface.path)
                    || sql::probe_path(&surface.path, name, "x").is_none()
                {
                    continue;
                }
                eligible.insert((surface.path.clone(), name.to_owned()));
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
        let mut test_exchanges: Vec<Option<crate::model::HttpExchange>> = Vec::new();
        for (index, (route, name)) in selected.iter().enumerate() {
            test_exchanges.clear();
            if self
                .robots
                .as_ref()
                .is_some_and(|robots| !robots.allows(route))
            {
                omitted += 1;
                limit(
                    &mut self.report,
                    "Robots policy excluded some SQL error-signature requests",
                );
                continue;
            }
            let (baseline_marker, control_marker, _) = verification::markers(&nonce, index);
            let (first_payload, second_payload) = sql::payloads(&nonce, index);
            let first_variant = self.config.waf_encoding.then(|| {
                waf_probe_variant(&mut self.report, ProbeFamily::SqlError, 0, &first_payload)
            });
            let second_variant = self.config.waf_encoding.then(|| {
                waf_probe_variant(&mut self.report, ProbeFamily::SqlError, 1, &second_payload)
            });
            // Baseline and control markers always stay plain; only the two independent
            // test probes take the deterministic encoding chain.
            let probe_values = [
                baseline_marker.as_str(),
                control_marker.as_str(),
                first_variant
                    .as_ref()
                    .map_or(first_payload.as_str(), |variant| variant.wire.as_str()),
                second_variant
                    .as_ref()
                    .map_or(second_payload.as_str(), |variant| variant.wire.as_str()),
            ];
            let probe_markers = [
                first_payload.as_str(),
                second_payload.as_str(),
                probe_values[2],
                probe_values[3],
            ];
            let mut candidate = SqlCandidate::default();
            let mut stopped = false;
            let mut cancelled = false;
            for (kind, value) in probe_values.into_iter().enumerate() {
                let path =
                    variant_probe_path(route, name, value, self.config.waf_encoding && kind >= 2);
                let Some(path) = path else {
                    break;
                };
                if self
                    .robots
                    .as_ref()
                    .is_some_and(|robots| !robots.allows(&path))
                {
                    limit(
                        &mut self.report,
                        "Robots policy excluded some SQL error-signature requests",
                    );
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
                    && probe_markers.iter().any(|payload| {
                        response
                            .body
                            .windows(payload.len())
                            .any(|window| window == payload.as_bytes())
                    });
                let error_class = complete.then(|| sql::error_class(&response.body)).flatten();
                let observation = SqlObservation {
                    status: response.status,
                    body_hash: complete.then(|| {
                        if kind < 2 {
                            verification::canonical_body_hash(&response.body, value)
                        } else {
                            crate::operations::hash(&response.body)
                        }
                    }),
                    length: response.body.len(),
                    complete,
                    payload_present,
                    error_class,
                };
                let exchange = (kind >= 2 && complete)
                    .then(|| super::evidence::build("GET", &path, &response));
                match kind {
                    0 => candidate.baseline = Some(observation),
                    1 => candidate.control = Some(observation),
                    _ => {
                        candidate.tests.push(observation);
                        test_exchanges.push(exchange);
                    }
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
                    let mut row = sql::Row::assess(route, name, &candidate);
                    row.http_exchange = if row.confidence == sql::Confidence::Confirmed {
                        test_exchanges.iter().flatten().next().cloned()
                    } else {
                        test_exchanges.iter().flatten().next_back().cloned()
                    };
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
        if self.config.oob.enabled {
            self.verify_sql_oob(endpoint, deadline, active);
        }
    }

    /// Bounded nonce-only UNION marker verification for eligible GET query inputs.
    ///
    /// This is a separate phase from the typed-input and SQL error detectors because it is
    /// gated only by `sql_union_checks`. For each selected input it:
    /// 1. fetches one matched benign baseline,
    /// 2. walks at most 16 deterministic `ORDER BY` candidates and asks
    ///    [`sql_union::choose_columns`] for the usable prefix boundary,
    /// 3. sends one matched control plus two independent nonce-marked `UNION SELECT` payloads
    ///    with the discovered column count, and
    /// 4. records a bounded [`InputProbeRow`] from [`sql_union::evaluate`].
    ///
    /// No payload is ever stacked and no data, table, column or metadata value is selected.
    /// The generic dialect is used because this diagnostic phase does not infer a DBMS; the
    /// payload therefore relies on `NULL` padding and the comment terminator only. Discovery
    /// that is truncated by the request budget or cannot establish a monotonic boundary
    /// records `inconclusive`/`unassessed` and sends no union test. At most
    /// `min(max_sql_checks, MAX_SQL_UNION_INPUTS)` inputs are selected, and each input uses at
    /// most 16 discovery requests plus four baseline/control/test probes.
    fn verify_sql_union(
        &mut self,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
    ) {
        if !self.config.sql_union_checks {
            return;
        }
        if !self.config.enabled
            || self.transport.is_some()
            || !self.config.sessions.is_empty()
            || self.config.resume.is_some()
        {
            limit(
                &mut self.report,
                "Union marker probing requires the enabled anonymous fresh native scan",
            );
            return;
        }
        let mut eligible = BTreeSet::new();
        for surface in &self.report.surfaces {
            for name in super::checks::get_query_names(surface) {
                if policy::sensitive(name, self.config)
                    || !policy::allows(self.config, &surface.path)
                    || !in_scope(&self.scope.root, &surface.path)
                    || sql::probe_path(&surface.path, name, "x").is_none()
                {
                    continue;
                }
                eligible.insert((surface.path.clone(), name.to_owned()));
            }
        }
        let eligible = if self.config.full_site {
            fresh_candidates(
                eligible,
                self.checked_inputs.entry("verify_sql_union").or_default(),
            )
        } else {
            eligible
        };
        let total = eligible.len();
        let max_inputs = self.config.max_sql_checks.min(MAX_SQL_UNION_INPUTS);
        let selected = eligible.into_iter().take(max_inputs).collect::<Vec<_>>();
        let mut omitted = total.saturating_sub(selected.len());
        let nonce = crate::operations::id("sql-union");
        let mut rows = Vec::new();
        let mut stopped = false;
        for (index, (route, name)) in selected.iter().enumerate() {
            if rows.len() >= MAX_INPUT_PROBES {
                omitted += selected.len() - index;
                break;
            }
            if self
                .robots
                .as_ref()
                .is_some_and(|robots| !robots.allows(route))
            {
                omitted += 1;
                limit(
                    &mut self.report,
                    "Robots policy excluded some union marker requests",
                );
                continue;
            }
            match self.verify_union_input(endpoint, deadline, active, route, name, index, &nonce) {
                Ok(Some(row)) => rows.push(row),
                Ok(None) | Err(ProbeFailure::Skipped) => omitted += 1,
                Err(ProbeFailure::Cancelled) => {
                    stopped = true;
                    omitted += selected.len() - index - 1;
                    break;
                }
                Err(ProbeFailure::Stopped) => {
                    stopped = true;
                    omitted += selected.len() - index - 1;
                    break;
                }
            }
        }
        self.report.sql_union.extend(rows);
        if stopped {
            limit(
                &mut self.report,
                "Union marker probing stopped at the request budget; remaining eligible inputs were omitted",
            );
        }
        if omitted > 0 {
            limit(
                &mut self.report,
                &format!(
                    "Union marker probing omitted {omitted} eligible or unrepresentable query input(s)"
                ),
            );
        }
        let note = "Union probes are nonce-only: they confirm a stable marker row and column count, never extract data. A confirmed row does not establish injection, exploitation or data access";
        if !self.report.limitations.iter().any(|text| text == note)
            && self.report.limitations.len() < 16
        {
            self.report.limitations.push(note.into());
        }
    }

    /// Probe one eligible query input. Returns `None` when the input cannot be represented as
    /// a bounded request. Cancellation and budget stops after at least one response are
    /// reported as `unassessed`/`inconclusive` rows instead of panicking or retrying.
    #[allow(clippy::too_many_arguments)]
    fn verify_union_input(
        &mut self,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
        route: &str,
        name: &str,
        index: usize,
        nonce: &str,
    ) -> Result<Option<InputProbeRow>, ProbeFailure> {
        let (baseline_value, control_value, _) = verification::markers(nonce, index);
        let baseline = match self.fetch_union_value(
            endpoint,
            deadline,
            active,
            route,
            name,
            &baseline_value,
        ) {
            Ok(probe) => (
                union_observation(&probe, baseline_value.as_bytes(), false),
                probe.exchange,
            ),
            Err(ProbeFailure::Cancelled) => return Err(ProbeFailure::Cancelled),
            Err(ProbeFailure::Stopped | ProbeFailure::Skipped) => {
                return Ok(Some(union_unassessed_row(route, name, None)));
            }
        };
        let (baseline, baseline_exchange) = baseline;
        let mut discovery = Vec::new();
        let mut discovery_stopped = false;
        for columns in sql_union::DISCOVERY_COLUMN_COUNTS {
            let payload = sql_union::discovery_payload(columns);
            let probe =
                match self.fetch_union_value(endpoint, deadline, active, route, name, &payload) {
                    Ok(probe) => probe,
                    Err(ProbeFailure::Cancelled) => return Err(ProbeFailure::Cancelled),
                    Err(ProbeFailure::Stopped | ProbeFailure::Skipped) => {
                        discovery_stopped = true;
                        break;
                    }
                };
            discovery.push(sql_union::DiscoveryObservation {
                columns,
                status: probe.status,
                complete: probe.complete,
                error: probe.complete && sql::error_class(&probe.body).is_some(),
            });
        }
        let columns = if discovery_stopped {
            sql_union::ColumnDiscovery::Inconclusive
        } else {
            sql_union::choose_columns(baseline.status, &discovery)
        };
        let columns = match columns {
            sql_union::ColumnDiscovery::Found(columns) => columns,
            sql_union::ColumnDiscovery::Inconclusive => {
                let candidate = UnionCandidate {
                    baseline: Some(baseline),
                    control: None,
                    tests: Vec::new(),
                };
                let row = sql_union::Row::assess(route, name, None, &candidate);
                let row = union_row(
                    route,
                    name,
                    InputProbeOutcome::Inconclusive,
                    InputProbeConfidence::Inconclusive,
                    row.evidence_hash,
                    baseline_exchange,
                );
                limit(
                    &mut self.report,
                    if discovery_stopped {
                        "Union column discovery stopped at the request budget; no union tests were sent"
                    } else {
                        "Union column discovery was inconclusive; no union tests were sent"
                    },
                );
                return Ok(Some(row));
            }
        };
        let (first, second) =
            sql_union::payloads(sql_diff::Dialect::Generic, nonce, index, columns);
        let mut candidate = UnionCandidate {
            baseline: Some(baseline),
            control: None,
            tests: Vec::new(),
        };
        let mut test_exchanges: Vec<Option<crate::model::HttpExchange>> = Vec::with_capacity(2);
        let control_exchange = match self.fetch_union_value(
            endpoint,
            deadline,
            active,
            route,
            name,
            &control_value,
        ) {
            Ok(probe) => {
                candidate.control = Some(union_observation(&probe, control_value.as_bytes(), true));
                probe.exchange
            }
            Err(ProbeFailure::Cancelled) => return Err(ProbeFailure::Cancelled),
            Err(ProbeFailure::Stopped | ProbeFailure::Skipped) => {
                let row = sql_union::Row::assess(route, name, Some(columns), &candidate);
                limit(
                    &mut self.report,
                    "Union marker probing stopped at the request budget; the matched control was not completed",
                );
                return Ok(Some(union_row(
                    route,
                    name,
                    union_probe_outcome(row.outcome),
                    union_probe_confidence(row.confidence),
                    row.evidence_hash,
                    baseline_exchange,
                )));
            }
        };
        let mut tests_stopped = false;
        for probe in [&first, &second] {
            match self.fetch_union_value(endpoint, deadline, active, route, name, &probe.payload) {
                Ok(response) => {
                    let observation = union_observation(&response, probe.marker.as_bytes(), false);
                    test_exchanges.push(response.exchange);
                    candidate.tests.push(observation);
                }
                Err(ProbeFailure::Cancelled) => return Err(ProbeFailure::Cancelled),
                Err(ProbeFailure::Stopped | ProbeFailure::Skipped) => {
                    tests_stopped = true;
                    break;
                }
            }
        }
        if tests_stopped {
            limit(
                &mut self.report,
                "Union marker probing stopped at the request budget; the nonce pair was not completed",
            );
        }
        let row = sql_union::Row::assess(route, name, Some(columns), &candidate);
        let http_exchange = test_exchanges
            .iter()
            .flatten()
            .next_back()
            .cloned()
            .or(control_exchange)
            .or(baseline_exchange);
        Ok(Some(union_row(
            route,
            name,
            union_probe_outcome(row.outcome),
            union_probe_confidence(row.confidence),
            row.evidence_hash,
            http_exchange,
        )))
    }

    /// Send one matched union-phase value through the pinned transport and shared gates.
    fn fetch_union_value(
        &mut self,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
        route: &str,
        name: &str,
        value: &str,
    ) -> Result<Probe, ProbeFailure> {
        let Some(path) = verification::probe_path(route, name, value) else {
            limit(
                &mut self.report,
                "Union probe path exceeded the bounded request shape and was omitted",
            );
            return Err(ProbeFailure::Stopped);
        };
        fetch_probe(
            &mut self.report,
            self.config,
            endpoint,
            self.robots.as_ref(),
            deadline,
            active,
            &path,
            "Robots policy excluded some union marker requests",
            "Union marker request failed; transport errors were not blindly retried",
        )
    }

    /// Opt-in expression-form OOB verification for eligible query inputs.
    ///
    /// One Oracle `UTL_HTTP.REQUEST` probe is sent per selected input through the same pinned
    /// endpoint, robots/policy, budget, pacing and cancellation gates as discovery. The engine
    /// then polls the built-in loopback HTTP collector for a bounded deadline. Only the exact
    /// per-probe marker on a loopback callback confirms; absent, late, wrong or externally
    /// managed callbacks stay inconclusive and never become a negative verdict. No payload,
    /// response body or query string is retained.
    fn verify_sql_oob(
        &mut self,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
    ) {
        let mut eligible = std::collections::BTreeSet::new();
        for surface in &self.report.surfaces {
            for name in super::checks::get_query_names(surface) {
                if policy::sensitive(name, self.config)
                    || !policy::allows(self.config, &surface.path)
                    || !in_scope(&self.scope.root, &surface.path)
                    || sql::probe_path(&surface.path, name, "x").is_none()
                {
                    continue;
                }
                eligible.insert((surface.path.clone(), name.to_owned()));
            }
        }
        let eligible = if self.config.full_site {
            fresh_candidates(
                eligible,
                self.checked_inputs.entry("verify_sql_oob").or_default(),
            )
        } else {
            eligible
        };
        let selected = eligible
            .into_iter()
            .take(
                self.config
                    .candidate_limit(self.config.max_sql_checks)
                    .min(sql_oob::MAX_LIVE_PROBES),
            )
            .collect::<Vec<_>>();
        if selected.is_empty() {
            return;
        }
        let nonce = crate::operations::id("sql_oob");
        let mut rows = Vec::new();
        let mut unsupported_reported = false;
        for (index, (route, name)) in selected.iter().enumerate() {
            if self
                .robots
                .as_ref()
                .is_some_and(|robots| !robots.allows(route))
            {
                limit(
                    &mut self.report,
                    "Robots policy excluded some OOB verification requests",
                );
                break;
            }
            let probe = match sql_oob::probes(
                &self.config.oob,
                super::sql_diff::Dialect::Oracle,
                &nonce,
                index,
            ) {
                Ok(probes) => probes.into_iter().next(),
                Err(error) => {
                    limit(
                        &mut self.report,
                        &format!("OOB probe configuration rejected: {error}"),
                    );
                    break;
                }
            };
            let Some(probe) = probe else {
                break;
            };
            if !probe.supported {
                if !unsupported_reported {
                    unsupported_reported = true;
                    if let Some(reason) = &probe.reason {
                        limit(
                            &mut self.report,
                            &format!("OOB dialect probe unavailable: {reason}"),
                        );
                    }
                }
                continue;
            }
            let Some(path) = sql::probe_path(route, name, &probe.payload) else {
                continue;
            };
            if self
                .robots
                .as_ref()
                .is_some_and(|robots| !robots.allows(&path))
            {
                limit(
                    &mut self.report,
                    "Robots policy excluded some OOB verification requests",
                );
                break;
            }
            if let Some(reason) = self.probe_budget(deadline) {
                limit(&mut self.report, reason);
                break;
            }
            if !active() {
                self.report.status = "cancelled".into();
                break;
            }
            self.report.requests += 1;
            self.report.coverage.maintenance_requests += 1;
            let since = Instant::now();
            let http_exchange = match fetch_probe_resource(
                &mut self.report,
                self.config,
                endpoint,
                &path,
                deadline,
                active,
            ) {
                Ok(response) => {
                    let collected = if self.report.version >= 4 {
                        response.collected_bytes
                    } else {
                        response.body.len()
                    };
                    self.report.bytes += collected;
                    self.report.coverage.maintenance_bytes += collected;
                    Some(super::evidence::build_with_body_policy(
                        "GET", &path, &response, false,
                    ))
                }
                Err(_) => {
                    self.report.coverage.unknown_body_reserve += if self.config.full_site {
                        1064960
                    } else {
                        32768
                    };
                    self.report.coverage.failures += 1;
                    if !active() {
                        self.report.status = "cancelled".into();
                        break;
                    }
                    limit(
                        &mut self.report,
                        "OOB verification request failed; transport errors were not blindly retried",
                    );
                    break;
                }
            };
            let outcome = self.await_oob_marker(&probe, since, deadline, active);
            let mut row = OobRow::new(route, name, &probe.marker, outcome);
            row.http_exchange = http_exchange;
            rows.push(row);
        }
        let note = "OOB verification uses a loopback-only HTTP collector and per-probe nonces; an absent callback is inconclusive and never a negative verdict";
        if !self.report.limitations.iter().any(|text| text == note)
            && self.report.limitations.len() < 16
        {
            self.report.limitations.push(note.into());
        }
        let available = sql_oob::MAX_REPORT_ROWS.saturating_sub(self.report.oob.len());
        self.report.oob.extend(rows.into_iter().take(available));
    }

    /// Poll the built-in collector for one exact marker within the bounded callback deadline.
    ///
    /// An explicit operator-managed callback origin is never observed by the built-in collector,
    /// so it returns inconclusive without waiting. Cancellation and the scan deadline shorten
    /// the wait.
    fn await_oob_marker(
        &self,
        probe: &sql_oob::OobProbe,
        since: Instant,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
    ) -> OobOutcome {
        if !self.config.oob.callback_origin.trim().is_empty() {
            return OobOutcome::Inconclusive;
        }
        let poll_deadline = (Instant::now() + sql_oob::CALLBACK_DEADLINE).min(deadline);
        loop {
            if sql_oob::correlate_since(probe, since, sql_oob::CALLBACK_DEADLINE)
                == OobOutcome::Confirmed
            {
                return OobOutcome::Confirmed;
            }
            if Instant::now() >= poll_deadline || !active() {
                return OobOutcome::Inconclusive;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Bounded differential SQL verification (boolean or time-based). Each eligible typed GET
    /// query input receives interleaved rounds of six probes in the documented order
    /// T, F, B, C, T', F' (boolean, two rounds) or D, N, B, C, D', N' (timing, three to four
    /// rounds), with independent hex markers and matched baseline/control markers. Timing
    /// confirmation additionally requires the statistical comparator to agree. Requests reuse
    /// the pinned endpoint and the same policy/robots/budget/cancellation gates as discovery;
    /// redirects are never followed. Confirmation is a differential ledger only and never
    /// establishes injection, exploitation or data extraction.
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
        let timing = family == SqlDiffFamily::Timing;
        // Boolean keeps its fixed two-round schedule. Timing needs at least three independent
        // rounds for the statistical comparator, with one optional extra round when the
        // per-candidate ceiling and request budget clearly leave room for it.
        let minimum_rounds = if timing {
            sql_diff::MIN_TIMING_ROUNDS
        } else {
            sql_diff::REQUIRED_ROUNDS
        };
        let maximum_rounds = if timing {
            sql_diff::MAX_TIMING_ROUNDS
        } else {
            sql_diff::REQUIRED_ROUNDS
        };
        let mut eligible = std::collections::BTreeSet::new();
        for surface in &self.report.surfaces {
            for name in super::checks::get_query_names(surface) {
                if policy::sensitive(name, self.config)
                    || !policy::allows(self.config, &surface.path)
                    || !in_scope(&self.scope.root, &surface.path)
                    || sql_diff::probe_path(&surface.path, name, "x").is_none()
                {
                    continue;
                }
                eligible.insert((surface.path.clone(), name.to_owned()));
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
            if self
                .robots
                .as_ref()
                .is_some_and(|robots| !robots.allows(route))
            {
                omitted += 1;
                limit(
                    &mut self.report,
                    "Robots policy excluded some SQL differential requests",
                );
                continue;
            }
            let candidate_start = Instant::now();
            let mut candidate = SqlDiffCandidate {
                family,
                rounds: Vec::new(),
            };
            let mut test_exchanges: Vec<Option<crate::model::HttpExchange>> = Vec::new();
            let mut stopped = false;
            let mut cancelled = false;
            let mut skipped = false;
            for round_index in 0..maximum_rounds {
                if timing {
                    let remaining_requests = self
                        .config
                        .max_requests
                        .saturating_sub(self.report.requests);
                    let can_complete_round = (self.config.full_site
                        || remaining_requests >= sql_diff::PROBES_PER_ROUND)
                        && self.probe_budget(deadline).is_none();
                    if !can_complete_round {
                        if round_index < minimum_rounds {
                            limit(
                                &mut self.report,
                                "SQL time-based differential budget allowed fewer than three independent rounds; timing confirmation was withheld",
                            );
                            stopped = true;
                        }
                        break;
                    }
                    if round_index >= minimum_rounds
                        && candidate_start.elapsed() >= sql_diff::PER_CANDIDATE_TIME_CEILING
                    {
                        // The extra round is optional; never spend its budget when the
                        // per-candidate ceiling is already at risk.
                        break;
                    }
                }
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
                            "Robots policy excluded some SQL differential requests",
                        );
                        skipped = true;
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
                                skipped = true;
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
                        body_hash: complete.then(|| {
                            if kind < 2 {
                                verification::canonical_body_hash(&response.body, value)
                            } else {
                                crate::operations::hash(&response.body)
                            }
                        }),
                        length: response.body.len(),
                        complete,
                        payload_present,
                        elapsed_ms: (family == SqlDiffFamily::Timing).then_some(elapsed_ms),
                    };
                    if matches!(kind, 0 | 1 | 4 | 5) {
                        test_exchanges.push(
                            complete.then(|| super::evidence::build("GET", &path, &response)),
                        );
                    }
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
                if stopped || cancelled || skipped {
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
                let required_complete_rounds = if timing {
                    sql_diff::MIN_TIMING_ROUNDS
                } else {
                    sql_diff::REQUIRED_ROUNDS
                };
                if candidate.rounds.len() >= required_complete_rounds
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
                    let mut row = sql_diff::Row::assess(route, name, &candidate);
                    row.http_exchange = if row.confidence == sql_diff::Confidence::Confirmed {
                        test_exchanges.iter().flatten().next().cloned()
                    } else {
                        test_exchanges.iter().flatten().next_back().cloned()
                    };
                    if row.confidence == sql_diff::Confidence::Confirmed {
                        confirmed += 1;
                    }
                    if timing
                        && row.confidence != sql_diff::Confidence::Confirmed
                        && sql_diff::timing_samples(&candidate.rounds).0.len()
                            < sql_diff::MIN_TIMING_SAMPLES
                    {
                        limit(
                            &mut self.report,
                            "SQL time-based differential collected fewer than three independent rounds; timing confirmation was withheld",
                        );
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
                "SQL time-based differential probes use bounded delay and no-delay values; a confirmed row means both delay pairs exceeded the baseline median while both no-delay pairs stayed within jitter on at least three independent rounds and the statistical comparator agreed; timing alone is never proof"
            }
        };
        if !self.report.limitations.iter().any(|text| text == note)
            && self.report.limitations.len() < 16
        {
            self.report.limitations.push(note.into());
        }
    }

    /// Eligible typed GET query insertion points for indicator families. POST and password forms,
    /// action-like names and out-of-scope routes are excluded exactly as in markup/sql.
    fn indicator_eligible(
        &self,
        probe_path: fn(&str, &str, &str) -> Option<String>,
    ) -> std::collections::BTreeSet<(String, String)> {
        let mut eligible = std::collections::BTreeSet::new();
        for surface in &self.report.surfaces {
            for name in super::checks::get_query_names(surface) {
                if policy::sensitive(name, self.config)
                    || !policy::allows(self.config, &surface.path)
                    || !in_scope(&self.scope.root, &surface.path)
                    || probe_path(&surface.path, name, "x").is_none()
                {
                    continue;
                }
                eligible.insert((surface.path.clone(), name.to_owned()));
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
            if self
                .robots
                .as_ref()
                .is_some_and(|robots| !robots.allows(route))
            {
                omitted += 1;
                limit(
                    &mut self.report,
                    "Robots policy excluded some traversal verification requests",
                );
                continue;
            }
            let payloads = traversal::payloads(&nonce, index);
            let mut candidate = TraversalCandidate::default();
            let mut test_exchanges: Vec<Option<crate::model::HttpExchange>> = Vec::new();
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
                            "Robots policy excluded some traversal verification requests",
                        );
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
                        body_hash: complete.then(|| {
                            if kind < 2 {
                                verification::canonical_body_hash(&response.body, value)
                            } else {
                                crate::operations::hash(&response.body)
                            }
                        }),
                        length: response.body.len(),
                        complete,
                        payload_present,
                        signature,
                    };
                    let exchange = (kind >= 2 && complete).then(|| {
                        super::evidence::build_with_body_policy("GET", &path, &response, false)
                    });
                    match kind {
                        0 => baseline = Some(observation),
                        1 => control = Some(observation),
                        _ => {
                            tests.push(observation);
                            test_exchanges.push(exchange);
                        }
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
                    let mut row = traversal::Row::assess(route, name, &candidate);
                    row.http_exchange = if row.confidence == traversal::Confidence::Confirmed {
                        test_exchanges.iter().flatten().next().cloned()
                    } else {
                        test_exchanges.iter().flatten().next_back().cloned()
                    };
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
            if self
                .robots
                .as_ref()
                .is_some_and(|robots| !robots.allows(route))
            {
                omitted += 1;
                limit(
                    &mut self.report,
                    "Robots policy excluded some template verification requests",
                );
                continue;
            }
            let payloads = template::payloads(&nonce, index);
            let mut candidate = TemplateCandidate::default();
            let mut test_exchanges: Vec<Option<crate::model::HttpExchange>> = Vec::new();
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
                            "Robots policy excluded some template verification requests",
                        );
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
                        body_hash: complete.then(|| {
                            if kind < 2 {
                                verification::canonical_body_hash(&response.body, value)
                            } else {
                                crate::operations::hash(&response.body)
                            }
                        }),
                        length: response.body.len(),
                        complete,
                        payload_present,
                        evaluated_present,
                    };
                    let exchange = (kind >= 2 && complete).then(|| {
                        super::evidence::build_with_body_policy("GET", &path, &response, false)
                    });
                    match kind {
                        0 => baseline = Some(observation),
                        1 => control = Some(observation),
                        _ => {
                            tests.push(observation);
                            test_exchanges.push(exchange);
                        }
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
                    let mut row = template::Row::assess(route, name, &candidate);
                    row.http_exchange = if row.confidence == template::Confidence::Confirmed {
                        test_exchanges.iter().flatten().next().cloned()
                    } else {
                        test_exchanges.iter().flatten().next_back().cloned()
                    };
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
            if self
                .robots
                .as_ref()
                .is_some_and(|robots| !robots.allows(route))
            {
                omitted += 1;
                limit(
                    &mut self.report,
                    "Robots policy excluded some NoSQL/XML verification requests",
                );
                continue;
            }
            let payloads = nosql::payloads(&nonce, index);
            let mut candidate = NoSqlCandidate::default();
            let mut test_exchanges: Vec<Option<crate::model::HttpExchange>> = Vec::new();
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
                            "Robots policy excluded some NoSQL/XML verification requests",
                        );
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
                        body_hash: complete.then(|| {
                            if kind < 2 {
                                verification::canonical_body_hash(&response.body, value)
                            } else {
                                crate::operations::hash(&response.body)
                            }
                        }),
                        length: response.body.len(),
                        complete,
                        payload_present,
                        error_class,
                    };
                    let exchange = (kind >= 2 && complete).then(|| {
                        super::evidence::build_with_body_policy("GET", &path, &response, false)
                    });
                    match kind {
                        0 => baseline = Some(observation),
                        1 => control = Some(observation),
                        _ => {
                            tests.push(observation);
                            test_exchanges.push(exchange);
                        }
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
                    let mut row = nosql::Row::assess(route, name, &candidate);
                    row.http_exchange = if row.confidence == nosql::Confidence::Confirmed {
                        test_exchanges.iter().flatten().next().cloned()
                    } else {
                        test_exchanges.iter().flatten().next_back().cloned()
                    };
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
            if self
                .robots
                .as_ref()
                .is_some_and(|robots| !robots.allows(route))
            {
                omitted += 1;
                limit(
                    &mut self.report,
                    "Robots policy excluded some SSRF verification requests",
                );
                continue;
            }
            let payloads = ssrf::payloads(&nonce, index);
            let mut candidate = SsrfCandidate::default();
            let mut test_exchanges: Vec<Option<crate::model::HttpExchange>> = Vec::new();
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
                            "Robots policy excluded some SSRF verification requests",
                        );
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
                        body_hash: complete.then(|| {
                            if kind < 2 {
                                verification::canonical_body_hash(&response.body, value)
                            } else {
                                crate::operations::hash(&response.body)
                            }
                        }),
                        length: response.body.len(),
                        complete,
                        payload_present,
                        fingerprint,
                    };
                    let exchange = (kind >= 2 && complete).then(|| {
                        super::evidence::build_with_body_policy("GET", &path, &response, false)
                    });
                    match kind {
                        0 => baseline = Some(observation),
                        1 => control = Some(observation),
                        _ => {
                            tests.push(observation);
                            test_exchanges.push(exchange);
                        }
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
                    let mut row = ssrf::Row::assess(route, name, &candidate);
                    row.http_exchange = if row.confidence == ssrf::Confidence::Confirmed {
                        test_exchanges.iter().flatten().next().cloned()
                    } else {
                        test_exchanges.iter().flatten().next_back().cloned()
                    };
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

    /// Send one independent pair of inert payloads through one isolated renderer each.
    ///
    /// The renderer loads only the scoped probe URL and the oracle records the exact marker,
    /// so reflection alone never confirms. Budget, deadline and cancellation gates match the
    /// legacy round; the caller keeps its per-candidate accounting unchanged.
    fn execute_xss_pair(
        &mut self,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
        route: &str,
        name: &str,
        payloads: [&xss::Payload; 2],
    ) -> XssPair {
        let mut observations = Vec::with_capacity(2);
        let mut exchanges = Vec::with_capacity(2);
        for payload in payloads {
            let Some(path) = xss::probe_path(route, name, &payload.text) else {
                return XssPair::Stopped;
            };
            if let Some(reason) = self.probe_budget(deadline) {
                limit(&mut self.report, reason);
                return XssPair::Stopped;
            }
            if !active() {
                self.report.status = "cancelled".into();
                return XssPair::Cancelled;
            }
            let requests_left = self
                .config
                .max_requests
                .saturating_sub(self.report.requests);
            let bytes_left = self
                .config
                .max_bytes
                .saturating_sub(self.report.bytes + self.report.coverage.unknown_body_reserve);
            if requests_left == 0 || bytes_left < 32768 {
                limit(
                    &mut self.report,
                    "XSS execution requires a fresh document and response-body budget",
                );
                return XssPair::Stopped;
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
                return XssPair::Cancelled;
            }
            if execution.usage.requests == 0 {
                limit(
                    &mut self.report,
                    "Isolated XSS execution renderer could not load the probe; the renderer, Chromium or remaining time was unavailable",
                );
                return XssPair::Stopped;
            }
            observations.push(execution.observation);
            exchanges.push(execution.http_exchange);
        }
        XssPair::Observed(observations, exchanges)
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
            for name in super::checks::get_query_names(surface) {
                if policy::sensitive(name, self.config)
                    || !policy::allows(self.config, &surface.path)
                    || !in_scope(&self.scope.root, &surface.path)
                    || verification::probe_path(&surface.path, name, "x").is_none()
                {
                    continue;
                }
                eligible.insert((surface.path.clone(), name.to_owned()));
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
        // Additional payloads for the context-targeted round, shared by the run.
        let mut targeted_remaining = self.config.max_xss_execution_checks;
        let mut rows = Vec::new();
        let mut evaluated = 0;
        let mut confirmed = 0;
        for (index, (route, name)) in selected.iter().enumerate() {
            if self
                .robots
                .as_ref()
                .is_some_and(|robots| !robots.allows(route))
            {
                omitted += 1;
                limit(
                    &mut self.report,
                    "Robots policy excluded some XSS execution probes",
                );
                continue;
            }
            let (baseline_marker, control_marker, _) = verification::markers(&nonce, index);
            let (first, second) = xss::payloads(&nonce, index);
            let mut candidate = XssCandidate::default();
            let mut test_exchanges: Vec<Option<crate::model::HttpExchange>> = Vec::new();
            let mut stopped = false;
            let mut cancelled = false;
            let mut skipped = false;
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
                            skipped = true;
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
            if !stopped && !cancelled && !skipped {
                // First reflection round: the legacy independent pair, retained whenever
                // the targeted round is disabled or cannot classify an executable position.
                match self.execute_xss_pair(
                    endpoint,
                    deadline,
                    &mut *active,
                    route,
                    name,
                    [&first, &second],
                ) {
                    XssPair::Observed(observations, exchanges) => {
                        candidate.tests = observations;
                        test_exchanges = exchanges;
                    }
                    XssPair::Stopped => stopped = true,
                    XssPair::Cancelled => cancelled = true,
                }
            }
            if !stopped
                && !cancelled
                && !skipped
                && self.config.xss_execution_checks
                && targeted_remaining >= 2
                && xss_controls_stable(&candidate)
            {
                if let Some(context) = targeted_xss_context(&candidate.tests) {
                    // The additional context-targeted budget is shared by the whole run so
                    // the extra renderer launches stay bounded.
                    targeted_remaining = targeted_remaining.saturating_sub(2);
                    let (first, second) = xss::payloads_for(Some(context), &nonce, index);
                    match self.execute_xss_pair(
                        endpoint,
                        deadline,
                        &mut *active,
                        route,
                        name,
                        [&first, &second],
                    ) {
                        XssPair::Observed(observations, exchanges)
                            if observations.len() == 2
                                && observations.iter().all(|observation| observation.complete)
                                && observations.iter().any(|observation| {
                                    observation.payload_present || observation.oracle_fired
                                }) =>
                        {
                            // Only replace the legacy pair when the targeted pair produced
                            // its own observable evidence; the first round still supplied
                            // the classified context.
                            candidate.tests = observations;
                            test_exchanges = exchanges;
                        }
                        XssPair::Observed(_, _) => limit(
                            &mut self.report,
                            "Context-targeted XSS payloads produced no complete execution evidence; first-round observations were retained",
                        ),
                        XssPair::Stopped => limit(
                            &mut self.report,
                            "Context-targeted XSS execution was unavailable; first-round observations were retained",
                        ),
                        XssPair::Cancelled => cancelled = true,
                    }
                } else if candidate.tests.iter().any(|test| {
                    test.complete
                        && test
                            .context
                            .is_some_and(|context| !xss::has_targeted_family(context))
                }) {
                    // Reflection was classified, but only in a position without a
                    // dedicated family (raw text, comment, CDATA or a generic attribute
                    // label). The legacy pair remains the complete evidence.
                    limit(
                        &mut self.report,
                        "XSS reflection was classified in a non-targetable context; the legacy payload pair was retained",
                    );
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
                    let mut row = xss::Row::assess(route, name, &candidate);
                    row.http_exchange = if row.confidence == xss::Confidence::Confirmed {
                        test_exchanges.iter().flatten().next().cloned()
                    } else {
                        test_exchanges.iter().flatten().next_back().cloned()
                    };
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
            let mut test_exchanges: Vec<Option<crate::model::HttpExchange>> = Vec::new();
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
                        "Robots policy excluded some command verification requests",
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
                    Err(ProbeFailure::Skipped) => break,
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
                    body_hash: probe
                        .complete
                        .then(|| verification::canonical_body_hash(&probe.body, value)),
                    length: probe.body.len(),
                    complete: probe.complete,
                    payload_present,
                    signature: probe
                        .complete
                        .then(|| super::command::signature(&probe.body))
                        .flatten(),
                };
                let exchange = (slot >= 2 && probe.complete)
                    .then(|| probe.exchange.clone())
                    .flatten();
                match slot {
                    0 => candidate.baseline = Some(observation),
                    1 => candidate.control = Some(observation),
                    _ => {
                        candidate.tests.push(observation);
                        test_exchanges.push(exchange);
                    }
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
                    let mut row = super::command::Row::assess(route, name, &candidate);
                    row.http_exchange = if row.confidence == super::command::Confidence::Confirmed {
                        test_exchanges.iter().flatten().next().cloned()
                    } else {
                        test_exchanges.iter().flatten().next_back().cloned()
                    };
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
            let mut test_exchanges: Vec<Option<crate::model::HttpExchange>> = Vec::new();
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
                        "Robots policy excluded some CRLF verification requests",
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
                    Err(ProbeFailure::Skipped) => break,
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
                    body_hash: probe
                        .complete
                        .then(|| verification::canonical_body_hash(&probe.body, value)),
                    length: probe.body.len(),
                    complete: probe.complete,
                    payload_present,
                    signature: probe
                        .complete
                        .then(|| super::crlf::header_signature(&probe.headers))
                        .flatten(),
                };
                let exchange = (slot >= 2 && probe.complete)
                    .then(|| probe.exchange.clone())
                    .flatten();
                match slot {
                    0 => candidate.baseline = Some(observation),
                    1 => candidate.control = Some(observation),
                    _ => {
                        candidate.tests.push(observation);
                        test_exchanges.push(exchange);
                    }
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
                    let mut row = super::crlf::Row::assess(route, name, &candidate);
                    row.http_exchange = if row.confidence == super::crlf::Confidence::Confirmed {
                        test_exchanges.iter().flatten().next().cloned()
                    } else {
                        test_exchanges.iter().flatten().next_back().cloned()
                    };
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
            let mut test_exchanges: Vec<Option<crate::model::HttpExchange>> = Vec::new();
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
                        "Robots policy excluded some open-redirect verification requests",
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
                    Err(ProbeFailure::Skipped) => break,
                };
                let observation = RedirectObservation {
                    status: probe.status,
                    body_hash: probe
                        .complete
                        .then(|| verification::canonical_body_hash(&probe.body, value)),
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
                let exchange = (slot >= 2 && probe.complete)
                    .then(|| {
                        // Redirect findings state that the Location value was discarded, so the
                        // exchange must not retain the probe host.
                        probe.exchange.clone().map(|mut exchange| {
                            redact_exchange_location(&mut exchange);
                            exchange
                        })
                    })
                    .flatten();
                match slot {
                    0 => candidate.baseline = Some(observation),
                    1 => candidate.control = Some(observation),
                    _ => {
                        candidate.tests.push(observation);
                        test_exchanges.push(exchange);
                    }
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
                    let mut row = super::redirect::Row::assess(route, name, &candidate);
                    row.http_exchange = if row.confidence == super::redirect::Confidence::Confirmed
                    {
                        test_exchanges.iter().flatten().next().cloned()
                    } else {
                        test_exchanges.iter().flatten().next_back().cloned()
                    };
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
            let mut test_exchanges: Vec<Option<crate::model::HttpExchange>> = Vec::new();
            let mut stopped = false;
            let mut cancelled = false;
            let mut skipped = false;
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
                            "Robots policy excluded some LDAP verification requests",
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
                        Err(ProbeFailure::Skipped) => {
                            skipped = true;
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
                        body_hash: probe
                            .complete
                            .then(|| verification::canonical_body_hash(&probe.body, value)),
                        length: probe.body.len(),
                        complete: probe.complete,
                        payload_present,
                        error_class: probe
                            .complete
                            .then(|| super::ldap::error_class(&probe.body))
                            .flatten(),
                    };
                    let exchange = (slot < 2 && probe.complete)
                        .then(|| probe.exchange.clone())
                        .flatten();
                    match slot {
                        0 => round.probe_a = Some(observation),
                        1 => round.probe_b = Some(observation),
                        2 => round.baseline = Some(observation),
                        _ => round.control = Some(observation),
                    }
                    if slot < 2 {
                        test_exchanges.push(exchange);
                    }
                }
                candidate.rounds.push(round);
                if stopped || cancelled || skipped {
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
                    let mut row = super::ldap::Row::assess(route, name, &candidate);
                    row.http_exchange = if row.confidence == super::ldap::Confidence::Confirmed {
                        test_exchanges.iter().flatten().next().cloned()
                    } else {
                        test_exchanges.iter().flatten().next_back().cloned()
                    };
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
            let mut test_exchanges: Vec<Option<crate::model::HttpExchange>> = Vec::new();
            let mut stopped = false;
            let mut cancelled = false;
            let mut skipped = false;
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
                            "Robots policy excluded some XPath verification requests",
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
                        Err(ProbeFailure::Skipped) => {
                            skipped = true;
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
                        body_hash: probe
                            .complete
                            .then(|| verification::canonical_body_hash(&probe.body, value)),
                        length: probe.body.len(),
                        complete: probe.complete,
                        payload_present,
                        error_class: probe
                            .complete
                            .then(|| super::xpath::error_class(&probe.body))
                            .flatten(),
                    };
                    let exchange = (slot < 2 && probe.complete)
                        .then(|| probe.exchange.clone())
                        .flatten();
                    match slot {
                        0 => round.probe_a = Some(observation),
                        1 => round.probe_b = Some(observation),
                        2 => round.baseline = Some(observation),
                        _ => round.control = Some(observation),
                    }
                    if slot < 2 {
                        test_exchanges.push(exchange);
                    }
                }
                candidate.rounds.push(round);
                if stopped || cancelled || skipped {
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
                    let mut row = super::xpath::Row::assess(route, name, &candidate);
                    row.http_exchange = if row.confidence == super::xpath::Confidence::Confirmed {
                        test_exchanges.iter().flatten().next().cloned()
                    } else {
                        test_exchanges.iter().flatten().next_back().cloned()
                    };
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

    /// Bounded live probing of typed JSON-body, header and path inputs declared by API
    /// catalogs. Discovery is pure and capped; probing reuses the existing SQL
    /// error-signature and reflected-markup payload/evaluation semantics through the same
    /// pinned transport, robots/policy, budget and cancellation gates. Rows are diagnostic
    /// indicators only and never establish injection or script execution.
    fn verify_input_points(
        &mut self,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
    ) {
        if !(self.config.json_body_checks
            || self.config.header_checks
            || self.config.path_checks
            || self.config.sql_checks)
        {
            return;
        }
        if !self.config.enabled
            || self.transport.is_some()
            || !self.config.sessions.is_empty()
            || self.config.resume.is_some()
        {
            limit(
                &mut self.report,
                "Typed input probing requires the enabled anonymous fresh native scan",
            );
            return;
        }
        let (points, mut omitted) = derive_input_probes(self.config, &self.scope);
        let total = points.len();
        let selected = points
            .into_iter()
            .take(self.config.candidate_limit(MAX_INPUT_PROBE_POINTS))
            .collect::<Vec<_>>();
        omitted += total.saturating_sub(selected.len());
        let mongo_budget = self.config.max_sql_checks.min(MAX_MONGO_INPUTS);
        let mut mongo_probed = 0usize;
        let mut mongo_omitted = 0usize;
        let mut stopped = false;
        for (index, probe) in selected.iter().enumerate() {
            if self.report.input_probes.len() >= MAX_INPUT_PROBES {
                omitted += selected.len() - index;
                break;
            }
            for family in [
                InputProbeFamily::SqlError,
                InputProbeFamily::Markup,
                InputProbeFamily::NoSqlMongo,
            ] {
                // Catalog query inputs feed the SQL error-signature family only;
                // other families mutate structured bodies and headers.
                if probe.point.location == Location::Query && family != InputProbeFamily::SqlError {
                    continue;
                }
                if family == InputProbeFamily::NoSqlMongo {
                    if !self.config.nosql_mongo_checks
                        || probe.point.location != Location::Json
                        || probe.body_field.is_none()
                    {
                        continue;
                    }
                    if mongo_probed >= mongo_budget {
                        mongo_omitted += 1;
                        continue;
                    }
                    mongo_probed += 1;
                }
                match self.verify_input_family(endpoint, deadline, active, probe, index, family) {
                    Ok(Some(row)) => {
                        if family == InputProbeFamily::NoSqlMongo {
                            if self.report.nosql_mongo.len() < mongo_budget {
                                self.report.nosql_mongo.push(row);
                            } else {
                                mongo_omitted += 1;
                            }
                        } else if self.report.input_probes.len() < MAX_INPUT_PROBES {
                            self.report.input_probes.push(row);
                        } else {
                            omitted += 1;
                        }
                    }
                    Ok(None) | Err(ProbeFailure::Skipped) => omitted += 1,
                    Err(ProbeFailure::Cancelled) => {
                        stopped = true;
                        break;
                    }
                    Err(ProbeFailure::Stopped) => {
                        stopped = true;
                        break;
                    }
                }
            }
            if stopped {
                omitted += selected.len() - index - 1;
                break;
            }
        }
        if omitted > 0 {
            limit(
                &mut self.report,
                &format!(
                    "Typed input probing omitted {omitted} declared or unrepresentable candidate(s)"
                ),
            );
        }
        if mongo_omitted > 0 {
            limit(
                &mut self.report,
                &format!(
                    "MongoDB differential probing omitted {mongo_omitted} JSON-body candidate(s) beyond the bounded per-scan input budget"
                ),
            );
        }
        if self.config.nosql_mongo_checks {
            let non_json = "MongoDB operator differential probes only run on declared application/json JSON-body inputs; other typed inputs and non-JSON catalog bodies were skipped";
            if !self.report.limitations.iter().any(|text| text == non_json)
                && self.report.limitations.len() < 16
            {
                self.report.limitations.push(non_json.into());
            }
        }
        let note = "Typed input probes use inert diagnostic values on declared API inputs; a confirmed row means the same stable SQL error signature or reflected element markup reproduced on two independent probes and controls did not. Injection, script execution, disclosure and data access are not established";
        if !self.report.limitations.iter().any(|text| text == note)
            && self.report.limitations.len() < 16
        {
            self.report.limitations.push(note.into());
        }
        let report_only = "Typed input-probe rows remain report-only: the diagnostic family label does not establish a vulnerability, and the query-input finding builders describe discovery-based surfaces";
        if !self
            .report
            .limitations
            .iter()
            .any(|text| text == report_only)
            && self.report.limitations.len() < 16
        {
            self.report.limitations.push(report_only.into());
        }
    }

    /// Send one typed input probe through the pinned transport and shared gates.
    fn send_input_probe(
        &mut self,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
        request: InputProbeRequest,
    ) -> Result<Probe, ProbeFailure> {
        if self
            .robots
            .as_ref()
            .is_some_and(|robots| !robots.allows(&request.path))
        {
            limit(
                &mut self.report,
                "Robots policy excluded some typed input-probe requests",
            );
            return Err(ProbeFailure::Skipped);
        }
        if let Some((name, value)) = request.header {
            header_probe(
                &mut self.report,
                self.config,
                endpoint,
                deadline,
                active,
                &request.path,
                &request.method,
                &name,
                &value,
                "Typed header probe failed; transport errors were not blindly retried",
            )
        } else if let Some((body, content_type)) = request.body {
            post_probe(
                &mut self.report,
                self.config,
                endpoint,
                deadline,
                active,
                &request.path,
                content_type,
                &body,
                "Typed body probe failed; transport errors were not blindly retried",
            )
        } else {
            fetch_probe(
                &mut self.report,
                self.config,
                endpoint,
                self.robots.as_ref(),
                deadline,
                active,
                &request.path,
                "Robots policy excluded some typed input-probe requests",
                "Typed path probe failed; transport errors were not blindly retried",
            )
        }
    }

    fn verify_input_family(
        &mut self,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
        probe: &DerivedInputProbe,
        index: usize,
        family: InputProbeFamily,
    ) -> Result<Option<InputProbeRow>, ProbeFailure> {
        if family == InputProbeFamily::NoSqlMongo {
            return self.verify_input_mongo(endpoint, deadline, active, probe, index);
        }
        let nonce = crate::operations::id(match family {
            InputProbeFamily::SqlError => "input-sql",
            InputProbeFamily::Markup => "input-markup",
            InputProbeFamily::SqlUnion => "input-union",
            InputProbeFamily::NoSqlMongo => unreachable!("MongoDB differential uses its own path"),
        });
        let (first_payload, second_payload) = match family {
            InputProbeFamily::SqlError => sql::payloads(&nonce, index),
            InputProbeFamily::Markup => markup::payloads(&nonce, index),
            InputProbeFamily::SqlUnion => return Ok(None),
            InputProbeFamily::NoSqlMongo => unreachable!("MongoDB differential uses its own path"),
        };
        let (baseline_marker, control_marker, _) = verification::markers(&nonce, index);
        let values = [
            baseline_marker,
            control_marker,
            first_payload.clone(),
            second_payload.clone(),
        ];
        let payloads = [&first_payload, &second_payload];
        let mut sql_candidate = SqlCandidate::default();
        let mut markup_candidate = MarkupCandidate::default();
        let mut evidence_parts = Vec::with_capacity(4);
        for (slot, value) in values.iter().enumerate() {
            let request = match input_probe_request(probe, value) {
                Ok(request) => request,
                Err(_) => return Ok(None),
            };
            let response = self.send_input_probe(endpoint, deadline, active, request)?;
            let payload_present = response.complete
                && payloads.iter().any(|payload| {
                    response
                        .body
                        .windows(payload.len())
                        .any(|window| window == payload.as_bytes())
                });
            let body_hash = response
                .complete
                .then(|| crate::operations::hash(&response.body));
            let observation_part = match family {
                InputProbeFamily::SqlError => {
                    let error_class = response
                        .complete
                        .then(|| sql::error_class(&response.body))
                        .flatten();
                    let observation = SqlObservation {
                        status: response.status,
                        body_hash: body_hash.clone(),
                        length: response.body.len(),
                        complete: response.complete,
                        payload_present,
                        error_class,
                    };
                    let label = error_class
                        .map(sql::error_class_label)
                        .unwrap_or("none")
                        .to_owned();
                    match slot {
                        0 => sql_candidate.baseline = Some(observation),
                        1 => sql_candidate.control = Some(observation),
                        _ => sql_candidate.tests.push(observation),
                    }
                    label
                }
                InputProbeFamily::Markup => {
                    let context = (response.complete && slot >= 2)
                        .then(|| markup::classify(&response.body, value))
                        .flatten();
                    let observation = MarkupObservation {
                        status: response.status,
                        body_hash: body_hash.clone(),
                        length: response.body.len(),
                        complete: response.complete,
                        payload_present,
                        context,
                    };
                    let label = context.map(|context| context.key()).unwrap_or("none");
                    match slot {
                        0 => markup_candidate.baseline = Some(observation),
                        1 => markup_candidate.control = Some(observation),
                        _ => markup_candidate.tests.push(observation),
                    }
                    label.to_owned()
                }
                InputProbeFamily::SqlUnion => "pending".to_owned(),
                InputProbeFamily::NoSqlMongo => {
                    unreachable!("MongoDB differential uses its own path")
                }
            };
            evidence_parts.push(format!(
                "{}:{}:{}:{}:{}:{}",
                response.status,
                body_hash.as_deref().unwrap_or(""),
                response.body.len(),
                u8::from(response.complete),
                u8::from(payload_present),
                observation_part
            ));
        }
        let (outcome, confidence) = match family {
            InputProbeFamily::SqlError => {
                let assessment = sql::evaluate(&sql_candidate);
                (
                    sql_probe_outcome(assessment.outcome),
                    sql_probe_confidence(assessment.confidence),
                )
            }
            InputProbeFamily::Markup => {
                let assessment = markup::evaluate(&markup_candidate);
                (
                    markup_probe_outcome(assessment.outcome),
                    markup_probe_confidence(assessment.confidence),
                )
            }
            InputProbeFamily::SqlUnion => (
                InputProbeOutcome::Unassessed,
                InputProbeConfidence::Unassessed,
            ),
            InputProbeFamily::NoSqlMongo => {
                unreachable!("MongoDB differential uses its own path")
            }
        };
        let evidence = crate::operations::hash(
            format!(
                "{}\0{}\0{:?}\0{}\0{:?}\0{:?}\0{}\0{:?}\0{:?}",
                probe.point.method,
                probe.base_path,
                probe.point.location,
                probe.point.name,
                family,
                outcome,
                evidence_parts.join(","),
                confidence,
                probe.point.value_type
            )
            .as_bytes(),
        );
        Ok(Some(InputProbeRow {
            location: input_probe_location(probe.point.location),
            name: probe.point.name.clone(),
            family,
            method: probe.point.method.clone(),
            path: probe.base_path.clone(),
            outcome,
            confidence,
            evidence,
            http_exchange: None,
        }))
    }

    /// Live MongoDB operator differential for one declared JSON-body field.
    ///
    /// Each round sends a matched baseline/control pair and one probe per inert operator
    /// (`$ne`, `$gt`, `$regex`). Two independent rounds are required for confirmation; when
    /// the remaining budget cannot fund the second round, the first round is reported as
    /// unconfirmed. The document keeps its declared shape and never carries `$where` or any
    /// other code-capable operator.
    fn verify_input_mongo(
        &mut self,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
        probe: &DerivedInputProbe,
        index: usize,
    ) -> Result<Option<InputProbeRow>, ProbeFailure> {
        let (Location::Json, Some(field), ValueType::String) = (
            probe.point.location,
            probe.body_field.as_deref(),
            probe.point.value_type,
        ) else {
            return Ok(None);
        };
        let nonce = crate::operations::id("input-mongo");
        let mut rounds: Vec<nosql::MongoAssessment> = Vec::with_capacity(2);
        let mut evidence_parts: Vec<String> = Vec::with_capacity(2);
        for round in 0..2usize {
            if round > 0
                && let Some(reason) = probe_budget_static(&self.report, self.config, deadline)
            {
                limit(&mut self.report, reason);
                limit(
                    &mut self.report,
                    "MongoDB differential probing stopped after one round; the second independent round exceeded the remaining request or byte budget",
                );
                break;
            }
            let payloads = nosql::mongo_payloads(&nonce, round);
            if payloads
                .iter()
                .any(|payload| !nosql::validate_fragment(payload))
            {
                limit(
                    &mut self.report,
                    "MongoDB differential refused a probe that failed inert-operator validation",
                );
                return Ok(None);
            }
            let candidate = self.send_mongo_round(
                endpoint, deadline, active, probe, field, index, &nonce, round, &payloads,
            )?;
            let assessment = nosql::evaluate_mongo(&candidate);
            evidence_parts.push(mongo_evidence_part(&candidate, assessment));
            rounds.push(assessment);
        }
        let assessment = nosql::combine_mongo_rounds(&rounds);
        let outcome = mongo_probe_outcome(assessment.outcome);
        let confidence = mongo_probe_confidence(assessment.confidence);
        let evidence = crate::operations::hash(
            format!(
                "{}\0{}\0{:?}\0{}\0{:?}\0{:?}\0{}\0{:?}\0{:?}",
                probe.point.method,
                probe.base_path,
                probe.point.location,
                probe.point.name,
                InputProbeFamily::NoSqlMongo,
                outcome,
                evidence_parts.join("|"),
                confidence,
                probe.point.value_type
            )
            .as_bytes(),
        );
        Ok(Some(InputProbeRow {
            location: InputProbeLocation::Body,
            name: probe.point.name.clone(),
            family: InputProbeFamily::NoSqlMongo,
            method: probe.point.method.clone(),
            path: probe.base_path.clone(),
            outcome,
            confidence,
            evidence,
            http_exchange: None,
        }))
    }

    /// Send the five requests of one MongoDB differential round through the pinned transport
    /// and shared policy, pacing, budget and cancellation gates.
    #[allow(clippy::too_many_arguments)]
    fn send_mongo_round(
        &mut self,
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
        probe: &DerivedInputProbe,
        field: &str,
        index: usize,
        nonce: &str,
        round: usize,
        payloads: &[nosql::MongoProbe; 3],
    ) -> Result<nosql::MongoCandidateObservation, ProbeFailure> {
        let (baseline_value, control_value, _) =
            verification::markers(&format!("{nonce}-r{round}"), index);
        let markers = payloads
            .iter()
            .map(|payload| payload.marker.as_str())
            .collect::<Vec<_>>();
        let baseline_request = mongo_plain_request(probe, field, &baseline_value)
            .map_err(|_| ProbeFailure::Stopped)?;
        let baseline_response =
            self.send_input_probe(endpoint, deadline, active, baseline_request)?;
        let control_request =
            mongo_plain_request(probe, field, &control_value).map_err(|_| ProbeFailure::Stopped)?;
        let control_response =
            self.send_input_probe(endpoint, deadline, active, control_request)?;
        let mut tests = Vec::with_capacity(payloads.len());
        for payload in payloads {
            let request = mongo_operator_request(probe, field, &payload.fragment)
                .map_err(|_| ProbeFailure::Stopped)?;
            let response = self.send_input_probe(endpoint, deadline, active, request)?;
            tests.push(nosql::MongoTest {
                operator: payload.operator,
                response: mongo_response(&response, &markers),
            });
        }
        Ok(nosql::MongoCandidateObservation {
            baseline: Some(mongo_response(&baseline_response, &markers)),
            control: Some(mongo_response(&control_response, &markers)),
            tests,
        })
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
            let mut test_exchanges: Vec<Option<crate::model::HttpExchange>> = Vec::new();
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
                    Err(ProbeFailure::Stopped | ProbeFailure::Skipped) => {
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
                let exchange = (slot >= 2 && probe.complete)
                    .then(|| probe.exchange.clone())
                    .flatten();
                match slot {
                    0 => candidate.baseline = Some(observation),
                    1 => candidate.control = Some(observation),
                    _ => {
                        candidate.tests.push(observation);
                        test_exchanges.push(exchange);
                    }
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
                    let mut row = super::xxe::Row::assess(&fixture.path, &fixture.part, &candidate);
                    row.http_exchange = if row.confidence == super::xxe::Confidence::Confirmed {
                        test_exchanges.iter().flatten().next().cloned()
                    } else {
                        test_exchanges.iter().flatten().next_back().cloned()
                    };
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
            let mut write_exchanges: Vec<Option<crate::model::HttpExchange>> = Vec::new();
            let mut read_exchanges: Vec<Option<crate::model::HttpExchange>> = Vec::new();
            let mut stopped = false;
            let mut cancelled = false;
            let mut wrote = 0usize;
            let read = |state: &mut Self,
                        active: &mut dyn FnMut() -> bool,
                        reason: &'static str|
             -> Result<Probe, ProbeFailure> {
                let report = &mut state.report;
                let robots = state.robots.as_ref();
                fetch_probe_within(
                    report,
                    state.config,
                    endpoint,
                    robots,
                    deadline,
                    active,
                    &fixture.read_path,
                    STORED_XSS_READ_LIMIT,
                    "Robots policy excluded some stored-XSS read-back requests",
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
                    Err(ProbeFailure::Stopped | ProbeFailure::Skipped) => {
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
                            write_exchanges.push(probe.exchange.map(without_body_prefixes));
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
                        Err(ProbeFailure::Stopped | ProbeFailure::Skipped) => {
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
                        Err(ProbeFailure::Stopped | ProbeFailure::Skipped) => {
                            stopped = true;
                            break;
                        }
                    };
                    let marker_present = read_back.complete
                        && super::stored_xss::contains_marker(&read_back.body, &payload.marker);
                    read_exchanges.push(read_back.exchange.clone().map(without_body_prefixes));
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
                    let mut row = super::stored_xss::Row::assess(
                        &fixture.read_path,
                        &fixture.permit.path,
                        &fixture.payload_field,
                        &candidate,
                    );
                    let preferred_write =
                        if row.confidence == super::stored_xss::Confidence::Confirmed {
                            write_exchanges.iter().flatten().next().cloned()
                        } else {
                            write_exchanges.iter().flatten().next_back().cloned()
                        };
                    row.http_exchange = preferred_write
                        .or_else(|| read_exchanges.iter().flatten().next_back().cloned());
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
                Err(ProbeFailure::Stopped | ProbeFailure::Skipped) => return Restoration::NotRun,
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
    /// Bounded, redacted exchange for this probe when it completed.
    exchange: Option<crate::model::HttpExchange>,
}

/// Drop retained body prefixes from an exchange.
///
/// Stored-XSS fixtures contain the raw inert payload in the write body and the read-back
/// document; only the envelope and digest may be persisted.
/// Drop the redirect target from a captured exchange.
///
/// Open-redirect findings deliberately discard the attacker-chosen `Location`
/// value, so the exchange must not reintroduce the reserved probe host through a
/// response header.
fn redact_exchange_location(exchange: &mut crate::model::HttpExchange) {
    for (name, value) in &mut exchange.response_headers {
        if name.eq_ignore_ascii_case("location") {
            *value = "<redacted>".into();
        }
    }
}

fn without_body_prefixes(mut exchange: crate::model::HttpExchange) -> crate::model::HttpExchange {
    exchange.request_body_prefix = None;
    exchange.response_body_prefix = None;
    exchange
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProbeFailure {
    /// Budget, deadline or an unrepresentable request stopped the probe family.
    Stopped,
    /// Robots policy or a transport error left only this candidate unassessed.
    Skipped,
    /// The run was cancelled; the report status is already set.
    Cancelled,
}

/// One declared typed input point derived from an API catalog. `base_path` is the
/// concrete route with every template segment filled by a benign value, so a path
/// mutation can only replace the selected segment.
struct DerivedInputProbe {
    point: InputPoint,
    base_path: String,
    path_segment: Option<usize>,
    body_field: Option<String>,
}

/// Request material for one typed input probe value.
struct InputProbeRequest {
    path: String,
    method: String,
    header: Option<(String, String)>,
    body: Option<(Vec<u8>, &'static str)>,
}

fn input_probe_location(location: Location) -> InputProbeLocation {
    match location {
        Location::Query => InputProbeLocation::Query,
        Location::Json => InputProbeLocation::Body,
        Location::Header => InputProbeLocation::Header,
        _ => InputProbeLocation::Path,
    }
}

fn input_probe_value_type(kind: &str) -> ValueType {
    match kind {
        "integer" | "number" => ValueType::Number,
        "boolean" => ValueType::Boolean,
        "array" => ValueType::Array,
        "object" => ValueType::Object,
        _ => ValueType::String,
    }
}

fn body_contains(body: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && needle.len() <= body.len()
        && body.windows(needle.len()).any(|window| window == needle)
}

/// Convert one probe response into the bounded union observation. Controls additionally treat
/// any `cumo-union-` marker as taint so an already-marked control can never confirm.
fn union_observation(probe: &Probe, value: &[u8], control: bool) -> UnionObservation {
    let marker_present = probe.complete
        && (body_contains(&probe.body, value)
            || (control && body_contains(&probe.body, b"cumo-union-")));
    UnionObservation {
        status: probe.status,
        body_hash: probe.complete.then(|| crate::operations::hash(&probe.body)),
        length: probe.body.len(),
        complete: probe.complete,
        marker_present,
    }
}

fn union_row(
    route: &str,
    name: &str,
    outcome: InputProbeOutcome,
    confidence: InputProbeConfidence,
    evidence: String,
    http_exchange: Option<crate::model::HttpExchange>,
) -> InputProbeRow {
    InputProbeRow {
        location: InputProbeLocation::Query,
        name: name.into(),
        family: InputProbeFamily::SqlUnion,
        method: "GET".into(),
        path: route.into(),
        outcome,
        confidence,
        evidence,
        http_exchange,
    }
}

fn union_unassessed_row(route: &str, name: &str, columns: Option<usize>) -> InputProbeRow {
    let candidate = UnionCandidate::default();
    let row = sql_union::Row::assess(route, name, columns, &candidate);
    union_row(
        route,
        name,
        InputProbeOutcome::Unassessed,
        InputProbeConfidence::Unassessed,
        row.evidence_hash,
        None,
    )
}

fn union_probe_outcome(outcome: UnionOutcome) -> InputProbeOutcome {
    match outcome {
        UnionOutcome::UnionMarker => InputProbeOutcome::UnionMarker,
        UnionOutcome::PartialMarker => InputProbeOutcome::UnionPartial,
        UnionOutcome::NoMarker => InputProbeOutcome::UnionNoMarker,
        UnionOutcome::Inconclusive => InputProbeOutcome::Inconclusive,
        UnionOutcome::Unstable => InputProbeOutcome::Unstable,
        UnionOutcome::Unassessed => InputProbeOutcome::Unassessed,
    }
}

fn union_probe_confidence(confidence: UnionConfidence) -> InputProbeConfidence {
    match confidence {
        UnionConfidence::Confirmed => InputProbeConfidence::Confirmed,
        UnionConfidence::Unconfirmed => InputProbeConfidence::Unconfirmed,
        UnionConfidence::Inconclusive => InputProbeConfidence::Inconclusive,
        UnionConfidence::Unassessed => InputProbeConfidence::Unassessed,
    }
}

fn sql_probe_outcome(outcome: sql::Outcome) -> InputProbeOutcome {
    match outcome {
        sql::Outcome::SqlErrorSignature => InputProbeOutcome::SqlErrorSignature,
        sql::Outcome::ErrorSignature => InputProbeOutcome::ErrorSignature,
        sql::Outcome::NoErrorSignature => InputProbeOutcome::NoErrorSignature,
        sql::Outcome::Inconclusive => InputProbeOutcome::Inconclusive,
        sql::Outcome::Unstable => InputProbeOutcome::Unstable,
        sql::Outcome::Unassessed => InputProbeOutcome::Unassessed,
    }
}

fn sql_probe_confidence(confidence: sql::Confidence) -> InputProbeConfidence {
    match confidence {
        sql::Confidence::Confirmed => InputProbeConfidence::Confirmed,
        sql::Confidence::Unconfirmed => InputProbeConfidence::Unconfirmed,
        sql::Confidence::Inconclusive => InputProbeConfidence::Inconclusive,
        sql::Confidence::Unassessed => InputProbeConfidence::Unassessed,
    }
}

fn markup_probe_outcome(outcome: markup::Outcome) -> InputProbeOutcome {
    match outcome {
        markup::Outcome::ReflectedMarkup => InputProbeOutcome::ReflectedMarkup,
        markup::Outcome::Reflected => InputProbeOutcome::Reflected,
        markup::Outcome::NotReflected => InputProbeOutcome::NotReflected,
        markup::Outcome::Inconclusive => InputProbeOutcome::Inconclusive,
        markup::Outcome::Unstable => InputProbeOutcome::Unstable,
        markup::Outcome::Unassessed => InputProbeOutcome::Unassessed,
    }
}

fn markup_probe_confidence(confidence: markup::Confidence) -> InputProbeConfidence {
    match confidence {
        markup::Confidence::Confirmed => InputProbeConfidence::Confirmed,
        markup::Confidence::Unconfirmed => InputProbeConfidence::Unconfirmed,
        markup::Confidence::Inconclusive => InputProbeConfidence::Inconclusive,
        markup::Confidence::Unassessed => InputProbeConfidence::Unassessed,
    }
}

fn mongo_probe_outcome(outcome: nosql::MongoOutcome) -> InputProbeOutcome {
    match outcome {
        nosql::MongoOutcome::OperatorDifferential => InputProbeOutcome::NoSqlDifferential,
        nosql::MongoOutcome::PartialDifferential => InputProbeOutcome::NoSqlPartial,
        nosql::MongoOutcome::NoDifferential => InputProbeOutcome::NoSqlNoDifferential,
        // Unstable, echoed and non-JSON contexts are all reportable only as inconclusive.
        nosql::MongoOutcome::EchoWithoutSeparation
        | nosql::MongoOutcome::UnsupportedContext
        | nosql::MongoOutcome::Inconclusive
        | nosql::MongoOutcome::Unstable => InputProbeOutcome::Inconclusive,
        nosql::MongoOutcome::Unassessed => InputProbeOutcome::Unassessed,
    }
}

fn mongo_probe_confidence(confidence: nosql::Confidence) -> InputProbeConfidence {
    match confidence {
        nosql::Confidence::Confirmed => InputProbeConfidence::Confirmed,
        nosql::Confidence::Unconfirmed => InputProbeConfidence::Unconfirmed,
        nosql::Confidence::Inconclusive => InputProbeConfidence::Inconclusive,
        nosql::Confidence::Unassessed => InputProbeConfidence::Unassessed,
    }
}

/// A JSON response context requires a declared JSON media type, an unambiguous complete body
/// and a body that actually parses as JSON. Anything else is unassessed for the differential.
fn mongo_json_response(response: &Probe) -> bool {
    if !response.complete {
        return false;
    }
    let Some(content_type) = response.headers.get("content-type") else {
        return false;
    };
    let media = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    (media == "application/json" || media.ends_with("+json"))
        && serde_json::from_slice::<serde_json::Value>(&response.body).is_ok()
}

fn body_contains_marker(body: &[u8], marker: &str) -> bool {
    !body.is_empty()
        && !marker.is_empty()
        && body
            .windows(marker.len())
            .any(|window| window == marker.as_bytes())
}

fn mongo_response(response: &Probe, markers: &[&str]) -> nosql::MongoResponse {
    nosql::MongoResponse {
        status: response.status,
        body_hash: response
            .complete
            .then(|| crate::operations::hash(&response.body)),
        length: response.body.len(),
        complete: response.complete,
        json: mongo_json_response(response),
        marker_present: response.complete
            && markers
                .iter()
                .any(|marker| body_contains_marker(&response.body, marker)),
    }
}

/// Build the plain baseline/control JSON body for a Mongo differential round. The declared
/// document shape is unchanged; only the observed field's value differs.
fn mongo_plain_request(
    probe: &DerivedInputProbe,
    field: &str,
    value: &str,
) -> Result<InputProbeRequest, String> {
    let document = input_probe_document(field, ValueType::String, value)?;
    Ok(InputProbeRequest {
        path: probe.base_path.clone(),
        method: "POST".into(),
        header: None,
        body: Some((document.into_bytes(), "application/json")),
    })
}

/// Build one operator probe body by replacing the observed field value with the validated
/// JSON operator object. The rest of the document keeps its original structure and the body
/// stays valid JSON.
fn mongo_operator_request(
    probe: &DerivedInputProbe,
    field: &str,
    fragment: &str,
) -> Result<InputProbeRequest, String> {
    let operator: serde_json::Value = serde_json::from_str(fragment)
        .map_err(|error| format!("MongoDB operator fragment is not JSON: {error}"))?;
    if !operator.is_object() {
        return Err("MongoDB operator fragment must be a JSON object".into());
    }
    let document = input_probe_document(field, ValueType::String, "")?;
    let mut root: serde_json::Value = serde_json::from_str(&document)
        .map_err(|error| format!("failed to parse JSON probe body: {error}"))?;
    match &mut root {
        serde_json::Value::Object(map) => {
            map.insert(field.to_owned(), operator);
        }
        _ => return Err("JSON probe document must be an object".into()),
    }
    let body = serde_json::to_vec(&root)
        .map_err(|error| format!("failed to serialize JSON probe body: {error}"))?;
    Ok(InputProbeRequest {
        path: probe.base_path.clone(),
        method: "POST".into(),
        header: None,
        body: Some((body, "application/json")),
    })
}

fn mongo_response_part(response: &nosql::MongoResponse) -> String {
    format!(
        "{}:{}:{}:{}:{}:{}",
        response.status,
        response.body_hash.as_deref().unwrap_or(""),
        response.length,
        u8::from(response.complete),
        u8::from(response.json),
        u8::from(response.marker_present)
    )
}

fn mongo_evidence_part(
    candidate: &nosql::MongoCandidateObservation,
    assessment: nosql::MongoAssessment,
) -> String {
    let baseline = candidate
        .baseline
        .as_ref()
        .map(mongo_response_part)
        .unwrap_or_else(|| "-".into());
    let control = candidate
        .control
        .as_ref()
        .map(mongo_response_part)
        .unwrap_or_else(|| "-".into());
    let tests = candidate
        .tests
        .iter()
        .map(|test| {
            format!(
                "{}:{}",
                test.operator.label(),
                mongo_response_part(&test.response)
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{baseline}\0{control}\0{tests}\0{:?}\0{:?}",
        assessment.outcome, assessment.confidence
    )
}

/// Build the concrete base route and the ordered placeholder names for one declared
/// operation path. Both `{name}` and `:name` placeholders are accepted. Any template
/// shape that cannot be resolved to a canonical path is rejected, never repaired.
fn concrete_route(template: &str) -> Option<(String, Vec<Option<String>>)> {
    if !template.starts_with('/')
        || template.starts_with("//")
        || template.len() > 900
        || template.contains(['?', '#', '\\'])
    {
        return None;
    }
    let mut segments = Vec::new();
    let mut names = Vec::new();
    for (index, segment) in template.split('/').enumerate() {
        if index == 0 {
            if !segment.is_empty() {
                return None;
            }
            segments.push(String::new());
            names.push(None);
            continue;
        }
        if segment.is_empty() {
            segments.push(String::new());
            names.push(None);
            continue;
        }
        let placeholder = segment
            .strip_prefix('{')
            .and_then(|inner| inner.strip_suffix('}'))
            .or_else(|| segment.strip_prefix(':'));
        if let Some(name) = placeholder {
            if !scope::valid_name(name) {
                return None;
            }
            segments.push("1".into());
            names.push(Some(name.to_owned()));
        } else {
            if segment.contains(['{', '}']) {
                return None;
            }
            segments.push(segment.to_owned());
            names.push(None);
        }
    }
    Some((segments.join("/"), names))
}

fn input_probe_id(method: &str, base_path: &str, location: Location, name: &str) -> String {
    let digest =
        crate::operations::hash(format!("{method}|{base_path}|{location:?}|{name}").as_bytes());
    format!("cumo-input-{}", &digest[..24])
}

/// Pure discovery of the three supported typed vectors. Cookie, multipart and XML
/// declarations are ignored in this phase. Every point must validate before it can
/// receive a request.
fn derive_input_probes(config: &Config, scope: &scope::Scope) -> (Vec<DerivedInputProbe>, usize) {
    let mut points = Vec::new();
    let mut omitted = 0usize;
    let mut seen = BTreeSet::new();
    'catalogs: for catalog in &config.api_catalogs {
        for operation in &catalog.operations {
            if operation.protocol != "openapi"
                || !operation.complete
                || operation.security == "protected"
                || !matches!(operation.method.as_str(), "GET" | "POST")
            {
                continue;
            }
            let Some((base_path, placeholders)) = concrete_route(&operation.path) else {
                continue;
            };
            if scope.resolve("/", &base_path).as_deref() != Some(base_path.as_str())
                || !policy::allows(config, &base_path)
                || !scope::navigable(&base_path)
            {
                continue;
            }
            let mut operation_points = Vec::new();
            if config.path_checks {
                for input in &operation.inputs {
                    if input.location != "path" {
                        continue;
                    }
                    // The credential transport only accepts canonical query-free paths;
                    // percent-encoded path payloads are therefore GET-only.
                    if operation.method != "GET" {
                        omitted += 1;
                        continue;
                    }
                    let Some(position) = placeholders
                        .iter()
                        .position(|name| name.as_deref() == Some(input.name.as_str()))
                    else {
                        omitted += 1;
                        continue;
                    };
                    let point = InputPoint {
                        id: input_probe_id(
                            &operation.method,
                            &base_path,
                            Location::Path,
                            &input.name,
                        ),
                        location: Location::Path,
                        name: input.name.clone(),
                        json_pointer: None,
                        value_type: ValueType::String,
                        writable: true,
                        method: operation.method.clone(),
                    };
                    let segment = position.checked_sub(1);
                    if point.validate().is_err()
                        || segment.is_none()
                        || Mutation::for_point(&point, segment).is_err()
                    {
                        omitted += 1;
                        continue;
                    }
                    operation_points.push(DerivedInputProbe {
                        point,
                        base_path: base_path.clone(),
                        path_segment: segment,
                        body_field: None,
                    });
                }
            }
            // Catalog query parameters feed the existing SQL error-signature
            // family through the same baseline/control and two-marker
            // confirmation as discovered query inputs. Only GET operations are
            // used because the query builder appends to the canonical route.
            if config.sql_checks {
                for input in &operation.inputs {
                    if input.location != "query" {
                        continue;
                    }
                    if operation.method != "GET" {
                        omitted += 1;
                        continue;
                    }
                    let point = InputPoint {
                        id: input_probe_id(
                            &operation.method,
                            &base_path,
                            Location::Query,
                            &input.name,
                        ),
                        location: Location::Query,
                        name: input.name.clone(),
                        json_pointer: None,
                        value_type: input_probe_value_type(&input.schema.kind),
                        writable: true,
                        method: operation.method.clone(),
                    };
                    if point.validate().is_err()
                        || verification::probe_path(&base_path, &input.name, "x").is_none()
                    {
                        omitted += 1;
                        continue;
                    }
                    operation_points.push(DerivedInputProbe {
                        point,
                        base_path: base_path.clone(),
                        path_segment: None,
                        body_field: None,
                    });
                }
            }
            if config.header_checks {
                for input in &operation.inputs {
                    if input.location != "header" {
                        continue;
                    }
                    let wire_name = input.name.to_ascii_lowercase();
                    let point = InputPoint {
                        id: input_probe_id(
                            &operation.method,
                            &base_path,
                            Location::Header,
                            &input.name,
                        ),
                        location: Location::Header,
                        name: input.name.clone(),
                        json_pointer: None,
                        value_type: ValueType::String,
                        writable: true,
                        method: operation.method.clone(),
                    };
                    if point.validate().is_err()
                        || !crate::native_http::credential_header_name(&wire_name)
                        || policy::sensitive(&input.name, config)
                    {
                        omitted += 1;
                        continue;
                    }
                    operation_points.push(DerivedInputProbe {
                        point,
                        base_path: base_path.clone(),
                        path_segment: None,
                        body_field: None,
                    });
                }
            }
            if config.json_body_checks {
                for input in &operation.inputs {
                    if input.location != "body" {
                        continue;
                    }
                    if operation.method != "POST"
                        || (!operation.content_types.is_empty()
                            && !operation.content_types.iter().any(|media| {
                                media == "application/json" || media.ends_with("+json")
                            }))
                    {
                        omitted += 1;
                        continue;
                    }
                    let value_type = input_probe_value_type(&input.schema.kind);
                    // Diagnostic payloads are string-valued; a declared number, boolean,
                    // array or object cannot carry them without changing the type shape.
                    if value_type != ValueType::String {
                        omitted += 1;
                        continue;
                    }
                    let point = InputPoint {
                        id: input_probe_id(
                            &operation.method,
                            &base_path,
                            Location::Json,
                            &input.name,
                        ),
                        location: Location::Json,
                        name: input.name.clone(),
                        json_pointer: Some(format!("/{}", input.name)),
                        value_type,
                        writable: true,
                        method: operation.method.clone(),
                    };
                    if point.validate().is_err() {
                        omitted += 1;
                        continue;
                    }
                    operation_points.push(DerivedInputProbe {
                        point,
                        base_path: base_path.clone(),
                        path_segment: None,
                        body_field: Some(input.name.clone()),
                    });
                }
            }
            for candidate in operation_points {
                let key = format!(
                    "{:?}|{}|{}|{}",
                    candidate.point.location,
                    candidate.point.method,
                    candidate.base_path,
                    candidate.point.name
                );
                if !seen.insert(key) {
                    continue;
                }
                if points.len() >= MAX_INPUT_PROBE_POINTS {
                    omitted += 1;
                    break 'catalogs;
                }
                points.push(candidate);
            }
        }
    }
    (points, omitted)
}

/// Build a JSON object containing only the declared field and the typed benign or
/// probe value. The document is then mutated through [`Mutation`] so the declared
/// type is preserved and the wire body is always valid JSON.
fn input_probe_document(field: &str, value_type: ValueType, value: &str) -> Result<String, String> {
    let value = match value_type {
        ValueType::String => serde_json::Value::String(value.to_owned()),
        _ => {
            return Err(
                "typed diagnostic payloads are string-valued; non-string JSON inputs are skipped"
                    .into(),
            );
        }
    };
    let mut object = serde_json::Map::new();
    object.insert(field.to_owned(), value);
    serde_json::to_string(&serde_json::Value::Object(object))
        .map_err(|error| format!("failed to serialize JSON probe body: {error}"))
}

fn input_probe_request(
    probe: &DerivedInputProbe,
    value: &str,
) -> Result<InputProbeRequest, String> {
    match probe.point.location {
        Location::Json => {
            let field = probe
                .body_field
                .as_deref()
                .ok_or_else(|| "JSON body probe is missing its field".to_owned())?;
            let mutation = Mutation::for_point(&probe.point, None)?;
            let document = input_probe_document(field, probe.point.value_type, value)?;
            let body = mutation.apply(&document, value)?;
            Ok(InputProbeRequest {
                path: probe.base_path.clone(),
                method: "POST".into(),
                header: None,
                body: Some((body.into_bytes(), "application/json")),
            })
        }
        Location::Header => {
            let mutation = Mutation::for_point(&probe.point, None)?;
            let value = mutation.apply("", value)?;
            let name = probe.point.name.to_ascii_lowercase();
            if !crate::native_http::credential_header_name(&name) {
                return Err("header is not writable by the pinning transport".into());
            }
            Ok(InputProbeRequest {
                path: probe.base_path.clone(),
                method: probe.point.method.clone(),
                header: Some((name, value)),
                body: None,
            })
        }
        Location::Query => {
            if probe.point.method != "GET" {
                return Err("catalog query inputs are GET-only".into());
            }
            let path = verification::probe_path(&probe.base_path, &probe.point.name, value)
                .ok_or_else(|| "query probe path is not canonical".to_owned())?;
            Ok(InputProbeRequest {
                path,
                method: "GET".into(),
                header: None,
                body: None,
            })
        }
        Location::Path => {
            let mutation = Mutation::for_point(&probe.point, probe.path_segment)?;
            let path = mutation.apply_path_encoded(&probe.base_path, value)?;
            if path.len() > 1024 {
                return Err("path probe exceeds the request path limit".into());
            }
            Ok(InputProbeRequest {
                path,
                method: probe.point.method.clone(),
                header: None,
                body: None,
            })
        }
        _ => Err("unsupported input location".into()),
    }
}

const PROBE_BODY_LIMIT: usize = 1024 * 1024;
/// Stored-XSS ledger observations are bounded to 32 KiB; read-backs keep that prefix.
const STORED_XSS_READ_LIMIT: usize = 32768;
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
/// Injected-probe fetch. Probes keep the strict parser: a probe response that is
/// short of its declared length or otherwise framed differently is
/// `not_assessed`, never analysed. A body beyond the byte allowance keeps its
/// bounded prefix so large pages remain assessable.
fn fetch_probe_resource(
    report: &mut Report,
    config: &Config,
    endpoint: Endpoint<'_>,
    path: &str,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<Response, crate::native_wire::Error> {
    fetch_probe_resource_within(report, config, endpoint, path, PROBE_BODY_LIMIT, deadline, active)
}
fn fetch_probe_resource_within(
    report: &mut Report,
    config: &Config,
    endpoint: Endpoint<'_>,
    path: &str,
    body_limit: usize,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<Response, crate::native_wire::Error> {
    let allowance = response_allowance(report, config).min(body_limit);
    if allowance < 1024 {
        return Err(crate::native_wire::Error::ByteLimit);
    }
    let response =
        crate::native_http::probe_resource(endpoint, path, allowance, deadline, active);
    if let Ok(response) = &response
        && config.retain_http_evidence
    {
        super::http_evidence::record(report, path, response, config);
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
        super::http_evidence::record(report, path, response, config);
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
    fetch_probe_within(
        report,
        config,
        endpoint,
        robots,
        deadline,
        active,
        path,
        PROBE_BODY_LIMIT,
        robots_reason,
        failure_reason,
    )
}
#[allow(clippy::too_many_arguments)]
fn fetch_probe_within(
    report: &mut Report,
    config: &Config,
    endpoint: Endpoint<'_>,
    robots: Option<&Robots>,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
    path: &str,
    body_limit: usize,
    robots_reason: &'static str,
    failure_reason: &'static str,
) -> Result<Probe, ProbeFailure> {
    if robots.is_some_and(|robots| !robots.allows(path)) {
        limit(report, robots_reason);
        return Err(ProbeFailure::Skipped);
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
    let response =
        fetch_probe_resource_within(report, config, endpoint, path, body_limit, deadline, active);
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
            return Err(ProbeFailure::Skipped);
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
    // Probes that echo the sent payload must not persist its body prefix; the
    // request/response envelope and digest are sufficient evidence.
    let exchange =
        complete.then(|| super::evidence::build_with_body_policy("GET", path, &response, false));
    Ok(Probe {
        status: response.status,
        headers: response.headers,
        body: response.body,
        complete,
        exchange,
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
    credential_probe(
        report,
        config,
        endpoint,
        deadline,
        active,
        path,
        "POST",
        &[],
        body,
        content_type,
        failure_reason,
    )
}

/// Send one header-mutated GET or POST probe. The only request difference from the
/// matched baseline/control is the allow-listed header value; `Host`, framing and
/// authentication headers never enter this helper. POST carries the minimal empty
/// JSON body so the pinned transport can frame the request.
#[allow(clippy::too_many_arguments)]
fn header_probe(
    report: &mut Report,
    config: &Config,
    endpoint: Endpoint<'_>,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
    path: &str,
    method: &str,
    name: &str,
    value: &str,
    failure_reason: &'static str,
) -> Result<Probe, ProbeFailure> {
    if !matches!(method, "GET" | "POST") {
        limit(
            report,
            "Typed header probing supports only GET and POST requests",
        );
        return Err(ProbeFailure::Stopped);
    }
    let headers = [(name.to_owned(), value.to_owned())];
    let empty_json = b"{}";
    let (body, content_type) = if method == "POST" {
        (&empty_json[..], "application/json")
    } else {
        (&[][..], "")
    };
    credential_probe(
        report,
        config,
        endpoint,
        deadline,
        active,
        path,
        method,
        &headers,
        body,
        content_type,
        failure_reason,
    )
}

#[allow(clippy::too_many_arguments)]
fn credential_probe(
    report: &mut Report,
    config: &Config,
    endpoint: Endpoint<'_>,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
    path: &str,
    method: &str,
    headers: &[(String, String)],
    body: &[u8],
    content_type: &str,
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
        method,
        headers,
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
        super::http_evidence::record(report, path, &response, config);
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
    let exchange = complete.then(|| super::evidence::build(method, path, &response));
    Ok(Probe {
        status: response.status,
        headers: response.headers,
        body: response.body,
        complete,
        exchange,
    })
}
fn probe_budget_static(
    report: &Report,
    config: &Config,
    deadline: Instant,
) -> Option<&'static str> {
    if Instant::now() >= deadline {
        Some(if config.full_site {
            "Scan lifetime limit reached; remaining work was omitted"
        } else {
            "Elapsed-time limit reached"
        })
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
    Report {exchanges:vec![],suggestions:vec![],full_site:config.full_site,version:if config.browser.enabled {4}else{3},assessed_at:crate::store::now(),origin:scope.as_ref().map(|s|s.origin.clone()).unwrap_or_else(||fallback.trim_end_matches('/').into()),root:scope.as_ref().map(|s|policy::display(&s.root,config,false)).unwrap_or_default(),status:"complete".into(),requests:0,bytes:0,blocked:0,pages:vec![],surfaces:vec![],limitations:vec!["Bounded unauthenticated GET discovery; no form submission, authenticated journey replay or injection verification".into()],coverage:Coverage{resource_budget:config.budget,..Default::default()},templates:Default::default(),checkpoint:None,api:Default::default(),browser:None,session:None,verification:None,markup:None,sql:None,sql_diff:None,traversal:None,template:None,nosql:None,ssrf:None,xss:None,authorization:None,bfla:None,stored_xss:None,command:None,ldap:None,xpath:None,xxe:None,crlf:None,redirect:None,sensitive:None,dom_hints:vec![],dom_analysis_truncated:false,oob:vec![],input_probes:vec![],sql_union:vec![],nosql_mongo:vec![]}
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
        sensitive: None,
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
    if config.sensitive_checks {
        state.seed_sensitive(endpoint.host, &mut prefix);
    }
    prefix.append(&mut state.frontier.queue);
    state.frontier.queue = prefix;
    let deadline = runtime.deadline;
    let mut cadence = Instant::now();
    let mut next_verification = 1;
    loop {
        let Some(mut job) = state.frontier.queue.pop_front() else {
            if !active() {
                state.report.status = "cancelled".into();
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
            // Run the observed-surface sensitive reseed exactly once, after the
            // crawl has had a chance to discover new directories.
            if config.sensitive_checks
                && state
                    .sensitive
                    .as_ref()
                    .is_some_and(|sensitive| !sensitive.reseed_done)
                && state.reseed_sensitive_from_observed(endpoint.host)
            {
                continue;
            }
            break;
        };
        if config.browser.enabled && !config.full_site && job.kind == Kind::Page {
            state.frontier.queue.push_front(job);
            break;
        }
        let budget = &config.budget;
        let reason = if state.robots_blocked {
            Some("Robots policy blocked the remaining frontier")
        } else if Instant::now() >= deadline {
            Some(if config.full_site {
                "Scan lifetime limit reached; remaining work was omitted"
            } else {
                "Elapsed-time limit reached"
            })
        } else if config.full_site && state.report.requests >= budget.max_requests {
            Some("Process request budget reached; remaining work was omitted")
        } else if config.full_site && state.report.pages.len() >= budget.max_pages {
            Some("Process page budget reached; remaining work was omitted")
        } else if config.full_site && state.report.surfaces.len() >= budget.max_surfaces {
            Some("Process surface budget reached; additional advertisements were omitted")
        } else if config.full_site && state.frontier.queue.len() >= budget.max_frontier {
            Some("Process frontier budget reached; remaining work was omitted")
        } else if config.full_site
            && state
                .report
                .bytes
                .saturating_add(state.report.coverage.unknown_body_reserve)
                .saturating_add(32768)
                > budget.max_bytes
        {
            Some("Process response-body budget reached")
        } else if state.report.requests >= super::HARD_MAX_REQUESTS
            || state.report.pages.len() >= super::HARD_MAX_PAGES
            || state.report.surfaces.len() >= super::HARD_MAX_SURFACES
            || state.frontier.queue.len() >= super::HARD_MAX_FRONTIER
            || state
                .report
                .bytes
                .saturating_add(state.report.coverage.unknown_body_reserve)
                .saturating_add(32768)
                > super::HARD_MAX_BYTES
        {
            Some("Process resource limit reached; remaining work was omitted")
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
            && !robots_bypass_source(&job.source)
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
            limit(
                &mut state.report,
                if config.full_site {
                    "Scan lifetime limit reached; remaining work was omitted"
                } else {
                    "Elapsed-time limit reached"
                },
            );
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
    if let Some(sensitive) = state.sensitive.take() {
        let cancelled = state.report.status == "cancelled";
        state.report.sensitive = Some(sensitive_report(sensitive, cancelled));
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
mod dom_hint_engine_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use std::thread;

    /// Serve one fixed HTML body for every request so the live engine's hint wiring is measured
    /// without depending on any external service.
    fn scan_fixed(body: &'static str) -> Report {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let stop = done.clone();
        let worker = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(10);
            while !stop.load(Ordering::Acquire) && Instant::now() < deadline {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                let mut bytes = Vec::new();
                while bytes.len() < 8192 && !bytes.ends_with(b"\r\n\r\n") {
                    let mut chunk = [0u8; 512];
                    let read = stream.read(&mut chunk).unwrap_or(0);
                    if read == 0 {
                        break;
                    }
                    bytes.extend_from_slice(&chunk[..read]);
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        let endpoint = Endpoint {
            address,
            host: "127.0.0.1",
            interface: "",
            tls: false,
        };
        let config = Config {
            enabled: true,
            max_pages: 1,
            max_requests: 8,
            max_bytes: 65536,
            ..Default::default()
        };
        let report = run(endpoint, "/", false, "", &config, &mut || true);
        done.store(true, Ordering::Release);
        let _ = worker.join();
        report
    }

    #[test]
    fn live_engine_attaches_location_hash_to_innerhtml_hint() {
        let report = scan_fixed(
            "<html><body><div id='out'></div><script>document.getElementById('out').innerHTML = location.hash.slice(1);</script></body></html>",
        );
        report.validate().expect("report contract");
        assert!(
            report.dom_hints.iter().any(|hint| {
                hint.source == "location.hash"
                    && hint.sink == "innerHTML"
                    && hint.confidence == super::super::dom_analysis::HINT_CONFIDENCE
            }),
            "live engine did not attach the static DOM hint: {:?}",
            report.dom_hints
        );
        assert!(!report.dom_analysis_truncated);
    }

    #[test]
    fn live_engine_attaches_no_hint_for_constant_sinks() {
        let report = scan_fixed(
            "<html><body><div id='out'></div><script>document.getElementById('out').innerHTML = '<b>static</b>';</script></body></html>",
        );
        report.validate().expect("report contract");
        assert!(
            report.dom_hints.is_empty(),
            "a constant assignment must not yield a hint: {:?}",
            report.dom_hints
        );
        assert!(!report.dom_analysis_truncated);
    }
}

#[cfg(test)]
mod waf_encoding_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };
    use std::thread;

    const STABLE_BODY: &str = "<html><body>stable page</body></html>";

    #[test]
    fn chains_are_fixed_deterministic_and_bounded() {
        assert_eq!(waf_chain(ProbeFamily::SqlError, 0), &[Encoding::Plain]);
        assert_eq!(waf_chain(ProbeFamily::SqlError, 1), &[Encoding::Url]);
        assert_eq!(waf_chain(ProbeFamily::SqlError, 2), &[Encoding::UrlDouble]);
        assert_eq!(waf_chain(ProbeFamily::SqlError, 3), &[Encoding::CaseMix]);
        // Fixed table: the same ordinal always selects the same chain.
        assert_eq!(
            waf_chain(ProbeFamily::SqlError, 4),
            waf_chain(ProbeFamily::SqlError, 0)
        );
        assert_eq!(waf_chain(ProbeFamily::XssReflection, 0), &[Encoding::Plain]);
        assert_eq!(waf_chain(ProbeFamily::XssReflection, 1), &[Encoding::Url]);
        assert!(
            waf_chain(ProbeFamily::SqlError, 3).len() <= encoding::MAX_CHAIN,
            "the fixed table must stay inside the chain bound"
        );
    }

    #[test]
    fn variant_encoding_preserves_single_percent_escapes() {
        let payload = "cumo-sql-abc'\"";
        assert_eq!(
            encode_variant_value(payload),
            verification::encode_query_value(payload)
        );

        let url = encoding::apply_chain(&[Encoding::Url], payload, Location::Query, None).unwrap();
        assert_eq!(url, "cumo-sql-abc%27%22");
        assert_eq!(encode_variant_value(&url), url);

        // A double URL transform must keep its `%25` prefix rather than re-encoding it.
        let double =
            encoding::apply_chain(&[Encoding::UrlDouble], payload, Location::Query, None).unwrap();
        assert!(double.contains("%2527"));
        assert_eq!(encode_variant_value(&double), double);
    }

    #[test]
    fn rejected_variant_falls_back_to_plain_and_records_a_limitation() {
        let config = Config::default();
        let endpoint = Endpoint {
            address: "127.0.0.1:8080".parse().unwrap(),
            host: "127.0.0.1",
            interface: "",
            tls: false,
        };
        let mut report = initial_report(endpoint, "/", false, &config);
        let oversized = "a".repeat(encoding::MAX_OUTPUT + 1);
        let variant = waf_probe_variant(&mut report, ProbeFamily::SqlError, 2, &oversized);
        assert_eq!(variant.decoded, oversized);
        assert_eq!(variant.wire, verification::encode_query_value(&oversized));
        assert!(
            report
                .limitations
                .iter()
                .any(|text| text.contains("WAF encoding variant was rejected")),
            "the fallback must leave a bounded limitation: {:?}",
            report.limitations
        );
        assert_eq!(report.status, "limited");
    }

    #[test]
    fn disabled_encoding_uses_the_canonical_query_builder() {
        let payload = "cumo-sql-abc123'\"";
        let canonical = sql::probe_path("/sql", "q", payload).expect("canonical path");
        assert_eq!(
            variant_probe_path("/sql", "q", payload, false).as_deref(),
            Some(canonical.as_str())
        );
        assert_eq!(
            variant_probe_path("/sql", "q", payload, false),
            markup::probe_path("/sql", "q", payload)
        );
        assert!(!canonical.contains("%25"));
    }

    #[test]
    fn loopback_once_decoding_route_confirms_sql_and_reflection_probes() {
        let fixture = Fixture::new();
        let config = Config {
            enabled: true,
            max_pages: 1,
            max_requests: 64,
            max_bytes: 262144,
            markup_checks: true,
            max_markup_checks: 1,
            sql_checks: true,
            max_sql_checks: 1,
            waf_encoding: true,
            ..Default::default()
        };
        config.validate().expect("WAF encoding test configuration");
        let report = run(
            fixture.endpoint(),
            "/sql?q=seed",
            false,
            "",
            &config,
            &mut || true,
        );
        report.validate().expect("report contract");

        let sql = report.sql.as_ref().expect("sql ledger");
        assert_eq!(sql.confirmed, 1);
        let sql_row = sql.rows.first().expect("one sql row");
        assert_eq!(sql_row.tests.len(), 2);
        assert!(
            sql_row
                .tests
                .iter()
                .all(|test| test.error_class == Some(sql::ErrorClass::Mysql))
        );

        let markup = report.markup.as_ref().expect("markup ledger");
        assert_eq!(markup.confirmed, 1, "markup ledger: {markup:?}");

        let paths = fixture.paths();
        assert!(
            paths.iter().any(|path| path.contains("%27")),
            "the encoded probe must reach the wire: {paths:?}"
        );
        assert!(
            !paths.iter().any(|path| path.contains("%25")),
            "the URL variant must not be double-encoded: {paths:?}"
        );

        // Disabling the feature must reproduce the pre-existing plain probe paths.
        let fixture = Fixture::new();
        let config = Config {
            waf_encoding: false,
            ..config
        };
        let report = run(
            fixture.endpoint(),
            "/sql?q=seed",
            false,
            "",
            &config,
            &mut || true,
        );
        report.validate().expect("report contract");
        assert_eq!(report.sql.as_ref().expect("sql ledger").confirmed, 1);
        assert_eq!(report.markup.as_ref().expect("markup ledger").confirmed, 1);
        let paths = fixture.paths();
        assert!(!paths.iter().any(|path| path.contains("%25")));
    }

    struct Fixture {
        address: SocketAddr,
        paths: Arc<Mutex<Vec<String>>>,
        done: Arc<AtomicBool>,
        worker: Option<thread::JoinHandle<()>>,
    }

    impl Fixture {
        fn new() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("loopback bind");
            listener
                .set_nonblocking(true)
                .expect("nonblocking listener");
            let address = listener.local_addr().expect("fixture address");
            let done = Arc::new(AtomicBool::new(false));
            let stop = done.clone();
            let paths = Arc::new(Mutex::new(Vec::new()));
            let recorded = paths.clone();
            let worker = thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(10);
                while !stop.load(Ordering::Acquire) && Instant::now() < deadline {
                    let Ok((mut stream, _)) = listener.accept() else {
                        thread::sleep(Duration::from_millis(2));
                        continue;
                    };
                    let Some(target) = read_target(&mut stream) else {
                        continue;
                    };
                    recorded.lock().expect("path log").push(target.clone());
                    let (status, body) = fixture_response(&target);
                    let reason = if status == 200 {
                        "OK"
                    } else {
                        "Internal Server Error"
                    };
                    let response = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes());
                }
            });
            Self {
                address,
                paths,
                done,
                worker: Some(worker),
            }
        }

        fn endpoint(&self) -> Endpoint<'static> {
            Endpoint {
                address: self.address,
                host: "127.0.0.1",
                interface: "",
                tls: false,
            }
        }

        fn paths(&self) -> Vec<String> {
            self.paths.lock().expect("path log").clone()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            self.done.store(true, Ordering::Release);
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }

    fn read_target(stream: &mut TcpStream) -> Option<String> {
        stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 512];
        while buffer.len() < 8192 && !buffer.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut chunk).ok()?;
            if read == 0 {
                break;
            }
            buffer.extend_from_slice(&chunk[..read]);
        }
        let head = String::from_utf8_lossy(&buffer);
        head.lines()
            .next()?
            .split_whitespace()
            .nth(1)
            .map(str::to_owned)
    }

    fn fixture_response(target: &str) -> (u16, String) {
        let (route, query) = target.split_once('?').unwrap_or((target, ""));
        if route != "/sql" {
            return (404, "not found".into());
        }
        let value = query_value(query, "q").unwrap_or_default();
        if value.starts_with("cumo-b-") || value.starts_with("cumo-c-") {
            (200, STABLE_BODY.into())
        } else if value.contains('\'') {
            (
                500,
                "<html>You have an error in your SQL syntax; mariadb fixture</html>".into(),
            )
        } else if value.starts_with("<cumo-probe-") {
            (200, format!("<html><div>{value}</div></html>"))
        } else {
            (200, "ok".into())
        }
    }

    fn query_value(query: &str, name: &str) -> Option<String> {
        query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .find(|(key, _)| *key == name)
            .map(|(_, value)| decode_component(value))
    }

    fn decode_component(value: &str) -> String {
        let bytes = value.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] == b'%'
                && index + 3 <= bytes.len()
                && bytes[index + 1..index + 3].iter().all(u8::is_ascii_hexdigit)
            {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or("");
                if let Ok(byte) = u8::from_str_radix(hex, 16) {
                    out.push(byte);
                    index += 3;
                    continue;
                }
            }
            out.push(bytes[index]);
            index += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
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
            sensitive: None,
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

#[cfg(test)]
mod probe_continuation_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };
    use std::thread;

    const SEED: &str = "<html><body><svg><path d='M0 0'/></svg><a href='/blocked?q=1'>b</a><a href='/broken?q=1'>x</a><a href='/large?q=1'>l</a><form action='/find'><input name='term'></form></body></html>";

    #[test]
    fn one_disallowed_or_failed_candidate_does_not_end_the_family_and_large_slow_pages_are_assessed() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback bind");
        let address = listener.local_addr().expect("fixture address");
        let paths = Arc::new(Mutex::new(Vec::new()));
        let recorded = paths.clone();
        let done = Arc::new(AtomicBool::new(false));
        let stop = done.clone();
        let worker = thread::spawn(move || {
            listener.set_nonblocking(true).expect("nonblocking listener");
            let deadline = Instant::now() + Duration::from_secs(15);
            while !stop.load(Ordering::Acquire) && Instant::now() < deadline {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                };
                stream.set_nonblocking(false).expect("blocking stream");
                stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
                let mut head = Vec::new();
                let mut byte = [0u8];
                while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
                    head.push(byte[0]);
                }
                let target = String::from_utf8_lossy(&head)
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_owned();
                recorded.lock().expect("path log").push(target.clone());
                let route = target.split('?').next().unwrap_or_default();
                let (media, body) = match route {
                    "/robots.txt" => ("text/plain", "User-agent: *\nDisallow: /blocked\n".into()),
                    "/" => ("text/html", SEED.into()),
                    "/broken" => continue,
                    "/large" => {
                        thread::sleep(Duration::from_millis(500));
                        ("text/html", format!("<html>{}</html>", "x".repeat(40_000)))
                    }
                    _ => ("text/html", "<html>stable</html>".into()),
                };
                let _ = stream.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {media}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            }
        });
        let report = run(
            Endpoint {
                address,
                host: "127.0.0.1",
                interface: "",
                tls: false,
            },
            "/",
            false,
            "",
            &Config {
                enabled: true,
                max_pages: 2,
                max_requests: 24,
                discover_robots: true,
                reflection_checks: true,
                max_reflection_checks: 4,
                ..Default::default()
            },
            &mut || true,
        );
        done.store(true, Ordering::Release);
        worker.join().expect("fixture worker");
        report.validate().expect("report contract");
        let verification = report.verification.as_ref().expect("verification ledger");
        let row = |path: &str, name: &str| {
            verification
                .rows
                .iter()
                .find(|row| row.path == path && row.name == name)
        };
        let large = row("/large", "q").expect("candidate after the disallowed and failed ones");
        assert!(large.test.as_ref().is_some_and(|test| test.complete && test.length > 32768));
        assert!(row("/find", "term").is_some(), "GET form field is a query insertion point");
        assert!(row("/blocked", "q").is_none());
        assert_eq!(verification.evaluated, 2);
        assert_eq!(verification.rows.len() + verification.omitted, verification.candidates);
        let requested = paths.lock().expect("path log").clone();
        assert!(!requested.iter().any(|path| path.starts_with("/blocked")));
        assert_eq!(requested.iter().filter(|path| path.starts_with("/broken")).count(), 1);
    }
}
