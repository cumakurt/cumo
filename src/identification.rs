// SPDX-License-Identifier: AGPL-3.0-only
//! Reproducible web feature IDs and explicitly attributed banner/header hints.
use crate::fingerprint::Fingerprint;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct EdgeSignal {
    pub kind: String,
    pub name: String,
    pub evidence: String,
    pub confidence: String,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct OsHint {
    pub family: String,
    pub evidence: String,
    pub confidence: String,
}
fn os_hint(result: &mut Fingerprint, family: &str, proof: &str) {
    let proof = proof
        .chars()
        .filter(|c| !c.is_control())
        .take(300)
        .collect::<String>();
    if !result
        .os_hints
        .iter()
        .any(|hint| hint.family == family && hint.evidence == proof)
    {
        result.os_hints.push(OsHint {
            family: family.into(),
            evidence: proof,
            confidence: "banner_hint_unverified".into(),
        });
    }
    let families = result
        .os_hints
        .iter()
        .map(|h| h.family.as_str())
        .collect::<BTreeSet<_>>();
    result.operating_system = if families.len() == 1 {
        Some(format!("{family} (unverified banner hint)"))
    } else {
        None
    };
}
pub fn banner(text: &str, result: &mut Fingerprint) {
    if !text.lines().any(|line| line.starts_with("SSH-")) {
        return;
    }
    let lower = text.to_ascii_lowercase();
    if lower.contains("openssh_for_windows") || lower.contains("cygwin") || lower.contains("mingw")
    {
        os_hint(
            result,
            "Windows",
            "SSH identification contains a Windows marker; service claim, not verified host OS",
        );
    }
    for distribution in [
        "Ubuntu", "Debian", "Alpine", "Fedora", "CentOS", "RedHat", "RHEL",
    ] {
        if lower.contains(&distribution.to_ascii_lowercase()) {
            os_hint(
                result,
                "Linux",
                &format!(
                    "SSH package advertises {distribution}; service claim, not verified host OS"
                ),
            );
        }
    }
    if lower.contains("android") {
        os_hint(
            result,
            "Android",
            "SSH identification contains Android; service claim, not verified host OS",
        );
    }
    if lower.contains("darwin") || lower.contains("macos") {
        os_hint(
            result,
            "macOS",
            "SSH identification contains Darwin/macOS; service claim, not verified host OS",
        );
    }
    if lower.contains("freebsd") {
        os_hint(result, "FreeBSD", "SSH package advertises FreeBSD");
    }
    if lower.contains("openbsd") {
        os_hint(result, "OpenBSD", "SSH package advertises OpenBSD");
    }
}
fn edge(result: &mut Fingerprint, kind: &str, name: &str, proof: &str) {
    if !result
        .edge_services
        .iter()
        .any(|signal| signal.kind == kind && signal.name == name)
    {
        result.edge_services.push(EdgeSignal {
            kind: kind.into(),
            name: name.into(),
            evidence: proof.into(),
            confidence: "observed_header_claim".into(),
        });
    }
}
pub fn http(header: &str, body: &str, result: &mut Fingerprint) {
    let headers = header
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_ascii_lowercase()))
        .collect::<BTreeMap<_, _>>();
    let value = |name: &str| headers.get(name).map(String::as_str).unwrap_or("");
    let server = value("server");
    if server.contains("microsoft-iis/")
        || server.contains("microsoft-httpapi/")
        || server.contains("win32")
        || !value("x-aspnet-version").is_empty()
    {
        os_hint(
            result,
            "Windows",
            "HTTP headers advertise a Microsoft Windows HTTP stack; backend OS unverified",
        );
    }
    if server.contains("ubuntu")
        || server.contains("debian")
        || server.contains("centos")
        || server.contains("fedora")
        || server.contains("redhat")
        || server.contains("alpine")
        || server.contains("linux/")
    {
        os_hint(
            result,
            "Linux",
            "HTTP Server advertises a Linux distribution/OS marker; backend OS unverified",
        );
    }
    if server.contains("darwin")
        || headers
            .keys()
            .any(|key| key == "x-apple" || key.starts_with("x-apple-"))
    {
        os_hint(
            result,
            "macOS",
            "HTTP headers advertise Darwin/Apple markers; backend OS unverified",
        );
    }
    if headers.contains_key("cf-ray") || server == "cloudflare" {
        edge(
            result,
            "cdn",
            "Cloudflare",
            "Observed CF-Ray or Server: cloudflare",
        );
    }
    if value("cf-mitigated") == "challenge" {
        edge(
            result,
            "waf",
            "Cloudflare challenge",
            "Observed CF-Mitigated: challenge; does not identify a bypass",
        );
    }
    if headers.contains_key("x-amz-cf-id") || value("x-cache").contains("cloudfront") {
        edge(
            result,
            "cdn",
            "Amazon CloudFront",
            "Observed X-Amz-Cf-Id or X-Cache CloudFront marker",
        );
    }
    if headers.contains_key("x-azure-ref") {
        edge(result, "cdn", "Azure Front Door", "Observed X-Azure-Ref");
    }
    if headers.contains_key("x-akamai-transformed") || server.contains("akamaighost") {
        edge(
            result,
            "cdn",
            "Akamai",
            "Observed Akamai-specific response marker",
        );
    }
    if headers.contains_key("x-fastly-request-id") || server == "fastly" {
        edge(
            result,
            "cdn",
            "Fastly",
            "Observed Fastly-specific response marker",
        );
    }
    if headers.contains_key("x-sucuri-id") || server.contains("sucuri/cloudproxy") {
        edge(
            result,
            "waf",
            "Sucuri",
            "Observed Sucuri-specific response marker",
        );
    }
    if headers.contains_key("x-iinfo") && value("x-cdn").contains("imperva") {
        edge(
            result,
            "waf",
            "Imperva",
            "Observed X-Iinfo and X-CDN: Imperva markers",
        );
    }
    let mut features = vec![
        "cumo-fid-v1".to_owned(),
        header
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" "),
    ];
    for key in ["server", "x-powered-by", "content-type"] {
        features.push(format!(
            "{key}:{}",
            value(key).split_whitespace().collect::<Vec<_>>().join(" ")
        ));
    }
    let lower = body.to_ascii_lowercase();
    if let Some(start) = lower.find("<title>")
        && let Some(end) = lower[start + 7..].find("</title>")
    {
        features.push(
            body[start + 7..start + 7 + end]
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .chars()
                .take(512)
                .collect(),
        );
    }
    let mut tags = String::new();
    for segment in body.split('<').skip(1).take(1024) {
        let token = segment
            .split(|c: char| c.is_whitespace() || c == '>')
            .next()
            .unwrap_or("");
        if token.len() <= 32
            && token
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-'))
        {
            tags.push_str(&token.to_ascii_lowercase());
            tags.push(';');
        }
    }
    features.push(tags);
    let digest = crate::digest::sha256(features.join("\n").as_bytes());
    result.fid = Some(format!(
        "cumo-fid-v1:{}",
        digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    ));
}
pub fn apply_options(result: &mut Fingerprint, options: &crate::advanced::Options) {
    if !options.os_fingerprinting {
        result.os_hints.clear();
        result.tcp_stack = None;
        result.operating_system = None;
        result.os_confidence.clear();
    }
    if !options.fid {
        result.fid = None;
        result.web_fids.clear();
    }
    if !options.cdn_waf {
        result.edge_services.clear();
    }
    fuse_identity(result);
}

/// Merge OS hints and product/vendor/service keywords into confidence + device class.
/// OUI registrant alone never sets operating_system.
pub fn fuse_identity(result: &mut Fingerprint) {
    let network = result
        .tcp_stack
        .as_ref()
        .and_then(|stack| crate::advanced::infer_os(std::slice::from_ref(stack)));
    let network_family = network.as_ref().and_then(|estimate| {
        if estimate.confidence == "conflicting" {
            None
        } else if estimate.family.starts_with("Linux") {
            Some("Linux")
        } else if estimate.family.starts_with("Windows") {
            Some("Windows")
        } else {
            None
        }
    });
    let families: BTreeSet<_> = result
        .os_hints
        .iter()
        .map(|hint| hint.family.as_str())
        .chain(network_family)
        .collect();
    if families.is_empty() {
        result.os_confidence.clear();
        if result.operating_system.is_some() {
            result.os_confidence = "unverified_hint".into();
        }
    } else if families.len() == 1 {
        result.os_confidence = if result.os_hints.is_empty() {
            "unverified_hint"
        } else {
            "consistent_hints"
        }
        .into();
        if result.operating_system.is_none() {
            let family = *families.iter().next().unwrap();
            result.operating_system = Some(format!("{family} (unverified OS evidence)"));
        }
    } else {
        result.os_confidence = "conflicting".into();
        result.operating_system = None;
    }

    let haystack = [
        result.product.as_deref(),
        result.vendor.as_deref(),
        result.service_name.as_deref(),
        result.hardware_vendor.as_deref(),
        result.hostname.as_deref(),
    ]
    .into_iter()
    .flatten()
    .chain(result.technologies.iter().map(|t| t.name.as_str()))
    .map(|s| s.to_ascii_lowercase())
    .collect::<Vec<_>>()
    .join(" ");

    result.device_class = classify_device(&haystack);

    // Unify product/version/package evidence with deterministic deduplication.
    // Independent disagreeing versions stay unknown rather than picking one.
    let inventory = unify_product_inventory(result);
    if let Some(product) = result.product.as_deref() {
        let has_version_claim = inventory
            .iter()
            .any(|record| record.product.eq_ignore_ascii_case(product) && record.version.is_some());
        if has_version_claim && resolved_product_version(&inventory, product).is_none() {
            result.version = None;
        }
    }
    result.product_inventory = inventory;
}

fn classify_device(text: &str) -> Option<String> {
    const RULES: &[(&str, &[&str])] = &[
        (
            "camera",
            &[
                "camera",
                "hikvision",
                "dahua",
                "onvif",
                "rtsp",
                "nvr",
                "dvr",
            ],
        ),
        (
            "printer",
            &[
                "printer",
                "laserjet",
                "deskjet",
                "cups",
                "jetdirect",
                "xerox",
                "brother",
            ],
        ),
        (
            "firewall",
            &["firewall", "fortigate", "palo alto", "sophos", "utm", "asa"],
        ),
        ("switch", &["switch", "catalyst", "prosafe", "unifi switch"]),
        (
            "router",
            &[
                "router",
                "routeros",
                "mikrotik",
                "openwrt",
                "gateway",
                "wireless router",
            ],
        ),
        (
            "nas",
            &["synology", "qnap", "truenas", "nas ", "diskstation"],
        ),
        ("phone", &["iphone", "android phone", "smartphone", "ipad"]),
        (
            "server",
            &[
                "esxi",
                "proxmox",
                "windows server",
                "domain controller",
                "hyper-v",
            ],
        ),
        ("modem", &["modem", "docsis", "ont ", "dsl modem"]),
    ];
    for (class, keywords) in RULES {
        if keywords.iter().any(|keyword| text.contains(keyword)) {
            return Some((*class).into());
        }
    }
    None
}

/// Bounded product inventory limits for deduplicated evidence rows.
pub const MAX_PRODUCT_RECORDS: usize = 32;
const MAX_PRODUCT_SOURCES: usize = 8;
const MAX_PRODUCT_EVIDENCE: usize = 500;
const MAX_PRODUCT_FIELD: usize = 120;

/// One product/version claim taken from a single evidence source.
///
/// Claims are inventory candidates only. They never represent exposure
/// observations, `applicability` conditions, `exact_version` CVE matching or a
/// verified vulnerability.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProductClaim {
    pub vendor: Option<String>,
    pub product: String,
    pub version: Option<String>,
    /// `package`, `cpe`, `identity`, `banner`, `http_header` or `web_feature`.
    pub source_family: String,
    /// Bounded source label such as `package:PyPI` or `banner:ssh`.
    pub source: String,
    pub evidence: String,
    /// Catch-all/soft-404 style claims never create a product on their own.
    pub catch_all: bool,
}

/// Deduplicated product/version inventory row.
///
/// `version` is a version candidate from advertisements or operator inventory.
/// It is deliberately separate from exposure observations and from vulnerability
/// records (`applicability` / `exact_version`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ProductRecord {
    pub vendor: Option<String>,
    pub product: String,
    pub version: Option<String>,
    /// Strongest contributing source family after merging.
    pub source_family: String,
    /// Strongest evidence class; header-only claims stay `observed_negotiation`.
    pub evidence_class: String,
    /// `inventory_record`, `advertisement`, `low` or `inconclusive`.
    pub confidence: String,
    /// `exact`, `absent` or `conflicting`.
    pub version_status: String,
    /// True only for package/CPE inventory, never for an HTTP header banner alone.
    pub verified: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub evidence: String,
}

fn evidence_class(source_family: &str) -> &'static str {
    match source_family {
        "package" | "cpe" => "package_inventory",
        "identity" => "protocol_identity",
        "banner" => "banner_observation",
        "http_header" => "observed_negotiation",
        _ => "web_feature",
    }
}

fn class_rank(class: &str) -> u8 {
    match class {
        "package_inventory" => 4,
        "protocol_identity" => 3,
        "banner_observation" => 2,
        "web_feature" => 1,
        "observed_negotiation" => 0,
        _ => 0,
    }
}

fn class_confidence(class: &str) -> &'static str {
    match class {
        "package_inventory" => "inventory_record",
        "observed_negotiation" => "low",
        _ => "advertisement",
    }
}

/// Catch-all / soft-404 style product claims never create a product record alone.
pub fn catch_all_claim(evidence: &str) -> bool {
    let lower = evidence.to_ascii_lowercase();
    [
        "catch-all",
        "catchall",
        "soft-404",
        "soft404",
        "missing-path control",
        "wildcard handler",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

fn technology_source_family(evidence: &str) -> &'static str {
    let lower = evidence.to_ascii_lowercase();
    if lower.starts_with("http server:") || lower.starts_with("http x-powered-by:") {
        "http_header"
    } else if lower.contains("ssh identification") || lower.contains("server banner") {
        "banner"
    } else {
        "web_feature"
    }
}

fn canonical(value: &str) -> String {
    value
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn bounded(value: &str, limit: usize) -> String {
    let mut out = String::new();
    for ch in value.chars().filter(|c| !c.is_control()) {
        if out.len() + ch.len_utf8() > limit {
            break;
        }
        out.push(ch);
    }
    out
}

const CREDENTIAL_KEYS: &[&str] = &[
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "session",
    "sessionid",
    "sid",
    "password",
    "passwd",
    "secret",
    "key",
    "api_key",
    "apikey",
    "authorization",
    "auth",
    "credential",
    "code",
    "csrf",
    "signature",
    "sig",
];

fn credential_key(segment: &str) -> bool {
    let key = segment.to_ascii_lowercase();
    let stem = key.split('.').next().unwrap_or(key.as_str());
    CREDENTIAL_KEYS.contains(&key.as_str()) || CREDENTIAL_KEYS.contains(&stem)
}

fn identifier_segment(segment: &str) -> bool {
    (!segment.is_empty() && segment.bytes().all(|b| b.is_ascii_digit()))
        || (segment.len() >= 16 && segment.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'))
        || (segment.len() >= 24
            && segment.bytes().any(|b| b.is_ascii_digit())
            && segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-=.".contains(&b)))
}

fn redact_path(path: &str) -> String {
    // Mirror policy-aware display rules: credential-key names stay visible and
    // the following path segment is masked; identifier-shaped segments are masked.
    let mut hide_next = false;
    path.split('/')
        .map(|segment| {
            let masked = if segment.is_empty() {
                String::new()
            } else if hide_next || identifier_segment(segment) {
                "[redacted]".into()
            } else {
                segment.to_owned()
            };
            hide_next = credential_key(segment);
            masked
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn redact_token(token: &str) -> String {
    if token.contains("://") {
        if let Some((prefix, query)) = token.split_once('?') {
            let pairs = query
                .split('&')
                .map(|part| {
                    if let Some((key, _)) = part.split_once('=')
                        && credential_key(key)
                    {
                        return format!("{key}=[redacted]");
                    }
                    part.to_owned()
                })
                .collect::<Vec<_>>()
                .join("&");
            return format!("{prefix}?{pairs}");
        }
        return token.to_owned();
    }
    if token.contains('/') {
        return redact_path(token);
    }
    if let Some((key, value)) = token.split_once(['=', ':']) {
        let key = key.trim();
        if credential_key(key) && !value.trim().is_empty() {
            return format!("{key}=[redacted]");
        }
    }
    if identifier_segment(token) {
        return "[redacted]".into();
    }
    token.to_owned()
}

/// Mask credential-key path values, identifier path segments and secret-shaped
/// query values. Document bodies and secret values are never retained.
pub fn redact_inventory_text(text: &str) -> String {
    let mut out = String::new();
    for line in text.lines().take(4) {
        if !out.is_empty() {
            out.push(' ');
        }
        let redacted = line
            .split_whitespace()
            .map(redact_token)
            .collect::<Vec<_>>()
            .join(" ");
        out.push_str(&redacted);
    }
    bounded(&out, MAX_PRODUCT_EVIDENCE)
}

struct Bucket {
    vendor: Option<String>,
    product: String,
    version: Option<String>,
    source_family: String,
    evidence_class: String,
    sources: BTreeSet<String>,
    evidence: BTreeSet<String>,
}

/// Deterministic pure merge of product/version claims for one service.
///
/// * Duplicate claims sharing a canonical (vendor, product, version, source-family)
///   tuple merge; identical (vendor, product, version) rows across source families
///   then merge keeping the strongest evidence class and a bounded source list.
/// * Different versions are never merged into one row and a missing version is
///   never invented from another source.
/// * Independent sources that disagree on a version stay separate candidates and
///   are marked inconclusive rather than picking one version.
/// * Catch-all/soft-404 claims never create a product record on their own.
/// * HTTP `Server` / `X-Powered-By` claims alone stay `observed_negotiation`/low
///   confidence and cannot become a verified product.
/// * Advertised hosts/URLs remain plain evidence strings and are never recorded
///   as follow-up targets.
pub fn dedup_product_evidence(claims: &[ProductClaim]) -> Vec<ProductRecord> {
    let mut primary: BTreeMap<(String, String, String, String), Bucket> = BTreeMap::new();
    let mut catch_all_sources: BTreeMap<(String, String, String), BTreeSet<String>> =
        BTreeMap::new();
    for claim in claims {
        let product = bounded(claim.product.trim(), MAX_PRODUCT_FIELD);
        if product.is_empty() {
            continue;
        }
        let vendor = claim
            .vendor
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty() && *value != "*")
            .map(|value| bounded(value, MAX_PRODUCT_FIELD));
        let version = claim
            .version
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty() && *value != "*" && *value != "-")
            .map(|value| bounded(value, MAX_PRODUCT_FIELD));
        let source_family = if claim.source_family.is_empty() {
            "web_feature".to_owned()
        } else {
            bounded(claim.source_family.trim(), MAX_PRODUCT_FIELD)
        };
        let source = if claim.source.is_empty() {
            source_family.clone()
        } else {
            bounded(claim.source.trim(), MAX_PRODUCT_FIELD)
        };
        let evidence = redact_inventory_text(&claim.evidence);
        let catch_all = claim.catch_all || catch_all_claim(&claim.evidence);
        let key = (
            canonical(vendor.as_deref().unwrap_or("")),
            canonical(&product),
            canonical(version.as_deref().unwrap_or("")),
            source_family.clone(),
        );
        if catch_all {
            catch_all_sources
                .entry((key.0.clone(), key.1.clone(), key.2.clone()))
                .or_default()
                .insert(source);
            continue;
        }
        let class = evidence_class(&source_family);
        let entry = primary.entry(key).or_insert_with(|| Bucket {
            vendor: vendor.clone(),
            product: product.clone(),
            version: version.clone(),
            source_family: source_family.clone(),
            evidence_class: class.to_owned(),
            sources: BTreeSet::new(),
            evidence: BTreeSet::new(),
        });
        if class_rank(class) > class_rank(&entry.evidence_class) {
            entry.evidence_class = class.to_owned();
            entry.source_family = source_family.clone();
            entry.vendor = vendor.clone();
            entry.version = version.clone();
        }
        entry.sources.insert(source);
        if !evidence.is_empty() {
            entry.evidence.insert(evidence);
        }
    }

    // Merge identical (vendor, product, version) rows across source families.
    let mut merged: BTreeMap<(String, String, String), Bucket> = BTreeMap::new();
    for ((vendor_key, product_key, version_key, _), bucket) in primary {
        let key = (vendor_key, product_key, version_key);
        let entry = merged.entry(key.clone()).or_insert_with(|| Bucket {
            vendor: bucket.vendor.clone(),
            product: bucket.product.clone(),
            version: bucket.version.clone(),
            source_family: bucket.source_family.clone(),
            evidence_class: bucket.evidence_class.clone(),
            sources: BTreeSet::new(),
            evidence: BTreeSet::new(),
        });
        if class_rank(&bucket.evidence_class) > class_rank(&entry.evidence_class) {
            entry.evidence_class = bucket.evidence_class.clone();
            entry.source_family = bucket.source_family.clone();
            entry.vendor = bucket.vendor.clone();
            entry.version = bucket.version.clone();
        }
        for source in &bucket.sources {
            entry.sources.insert(source.clone());
        }
        for evidence in &bucket.evidence {
            entry.evidence.insert(evidence.clone());
        }
        if let Some(catch_all) = catch_all_sources.get(&key) {
            for source in catch_all {
                entry.sources.insert(source.clone());
            }
        }
    }

    // Independent disagreeing versions stay separate and inconclusive.
    let mut versions_by_product: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    for ((vendor_key, product_key, version_key), bucket) in &merged {
        if bucket.version.is_some() {
            versions_by_product
                .entry((vendor_key.clone(), product_key.clone()))
                .or_default()
                .insert(version_key.clone());
        }
    }

    let mut records = Vec::new();
    for ((vendor_key, product_key, _), bucket) in merged {
        let conflict = versions_by_product
            .get(&(vendor_key, product_key))
            .is_some_and(|versions| versions.len() > 1);
        let (version_status, confidence) = if conflict {
            ("conflicting", "inconclusive")
        } else if bucket.version.is_none() {
            ("absent", class_confidence(&bucket.evidence_class))
        } else {
            ("exact", class_confidence(&bucket.evidence_class))
        };
        let mut sources: Vec<String> = bucket
            .sources
            .into_iter()
            .take(MAX_PRODUCT_SOURCES)
            .collect();
        sources.dedup();
        let evidence =
            redact_inventory_text(&bucket.evidence.into_iter().collect::<Vec<_>>().join("; "));
        let verified = !conflict && bucket.evidence_class == "package_inventory";
        records.push(ProductRecord {
            vendor: bucket.vendor,
            product: bucket.product,
            version: bucket.version,
            source_family: bucket.source_family,
            evidence_class: bucket.evidence_class,
            confidence: confidence.into(),
            version_status: version_status.into(),
            verified,
            sources,
            evidence,
        });
        if records.len() >= MAX_PRODUCT_RECORDS {
            break;
        }
    }
    records.sort_by(|a, b| {
        (
            canonical(&a.product),
            canonical(a.version.as_deref().unwrap_or("")),
            a.source_family.clone(),
            a.evidence_class.clone(),
        )
            .cmp(&(
                canonical(&b.product),
                canonical(b.version.as_deref().unwrap_or("")),
                b.source_family.clone(),
                b.evidence_class.clone(),
            ))
    });
    records
}

/// Collect product/version/package claims from one service fingerprint.
///
/// Catch-all web origins mark web-feature claims so they cannot alone create a
/// product record. No advertised URL or host is extracted as a target.
pub fn collect_product_claims(result: &Fingerprint) -> Vec<ProductClaim> {
    let mut claims = Vec::new();
    let web_catch_all = !result.web_scans.is_empty()
        && result
            .web_scans
            .iter()
            .flat_map(|report| report.pages.iter())
            .all(|page| page.catch_all);
    for identity in &result.identity_evidence {
        claims.push(ProductClaim {
            vendor: None,
            product: identity.product.clone(),
            version: identity.version.clone(),
            source_family: "identity".into(),
            source: format!("identity:{}", identity.source),
            evidence: format!(
                "Protocol {} identity advertisement: {}",
                identity.protocol, identity.product
            ),
            catch_all: false,
        });
    }
    for package in &result.packages {
        claims.push(ProductClaim {
            vendor: None,
            product: package.name.clone(),
            version: Some(package.version.clone()),
            source_family: "package".into(),
            source: format!("package:{}", package.ecosystem),
            evidence: package.evidence.clone(),
            catch_all: catch_all_claim(&package.evidence),
        });
    }
    for technology in &result.technologies {
        let family = technology_source_family(&technology.evidence);
        claims.push(ProductClaim {
            vendor: None,
            product: technology.name.clone(),
            version: technology.version.clone(),
            source_family: family.into(),
            source: format!("technology:{family}"),
            evidence: technology.evidence.clone(),
            catch_all: web_catch_all && family == "web_feature"
                || catch_all_claim(&technology.evidence),
        });
    }
    for cpe in &result.inventory_cpes {
        let parts: Vec<&str> = cpe.split(':').collect();
        if parts.len() < 6 {
            continue;
        }
        let unescape = |value: &str| value.replace("\\:", ":").replace("\\_", "_");
        let vendor = unescape(parts[3]);
        let product = unescape(parts[4]);
        let version = unescape(parts[5]);
        if product.is_empty() {
            continue;
        }
        claims.push(ProductClaim {
            vendor: (!vendor.is_empty() && vendor != "*").then_some(vendor),
            product,
            version: (!version.is_empty() && version != "*" && version != "-").then_some(version),
            source_family: "cpe".into(),
            source: "cpe:inventory".into(),
            evidence: format!("Operator CPE inventory: {cpe}"),
            catch_all: false,
        });
    }
    claims
}

/// Compute the deduplicated inventory for one fingerprint (pure, deterministic).
pub fn unify_product_inventory(result: &Fingerprint) -> Vec<ProductRecord> {
    dedup_product_evidence(&collect_product_claims(result))
}

/// Resolve a single product version only when independent sources agree.
/// Disagreeing or missing versions stay unknown and are never guessed.
pub fn resolved_product_version(records: &[ProductRecord], product: &str) -> Option<String> {
    let versions: BTreeSet<String> = records
        .iter()
        .filter(|record| record.product.eq_ignore_ascii_case(product))
        .filter_map(|record| record.version.clone())
        .collect();
    if versions.len() == 1 {
        versions.into_iter().next()
    } else {
        None
    }
}

pub(crate) fn valid_product_record(record: &ProductRecord) -> bool {
    record.product.len() <= MAX_PRODUCT_FIELD
        && record.vendor.as_ref().is_none_or(|value| {
            value.len() <= MAX_PRODUCT_FIELD && !value.chars().any(char::is_control)
        })
        && record.version.as_ref().is_none_or(|value| {
            value.len() <= MAX_PRODUCT_FIELD && !value.chars().any(char::is_control)
        })
        && record.source_family.len() <= MAX_PRODUCT_FIELD
        && !record.product.chars().any(char::is_control)
        && !record.source_family.chars().any(char::is_control)
        && [
            "package_inventory",
            "protocol_identity",
            "banner_observation",
            "web_feature",
            "observed_negotiation",
        ]
        .contains(&record.evidence_class.as_str())
        && ["inventory_record", "advertisement", "low", "inconclusive"]
            .contains(&record.confidence.as_str())
        && ["exact", "absent", "conflicting"].contains(&record.version_status.as_str())
        && record.sources.len() <= MAX_PRODUCT_SOURCES
        && record.sources.iter().all(|source| {
            source.len() <= MAX_PRODUCT_FIELD && !source.chars().any(char::is_control)
        })
        && record.evidence.len() <= MAX_PRODUCT_EVIDENCE
        && !record.evidence.chars().any(char::is_control)
        && !(record.verified && record.evidence_class != "package_inventory")
}

pub fn validate_fingerprint(result: &Fingerprint) -> Result<(), String> {
    if result.web_probe_exchanges.iter().any(|(scheme, exchange)| {
        !matches!(scheme.as_str(), "http" | "https")
            || !matches!(exchange.method.as_str(), "HEAD" | "GET")
            || exchange.request_body_prefix.is_some()
            || exchange.response_body_prefix.is_some()
            || exchange.validate().is_err()
    }) {
        return Err("Invalid HTTP discovery evidence".into());
    }
    if result.rule_evaluations.len() > 10000
        || result
            .rule_evaluations
            .iter()
            .any(|row| row.rule_id.len() > 256 || row.title.len() > 2048 || row.rule_id.is_empty())
    {
        return Err("Invalid rule evaluation ledger".into());
    }

    if result.web_scans.len() > 8 {
        return Err("Too many native web origin reports".into());
    }
    let mut origins = std::collections::BTreeSet::new();
    for report in &result.web_scans {
        report.validate()?;
        if !origins.insert((
            &report.origin,
            report
                .session
                .as_ref()
                .map(|session| &session.reference.role),
        )) {
            return Err("Duplicate native web origin report".into());
        }
    }
    if result
        .web_scans
        .iter()
        .filter(|report| report.session.is_none())
        .count()
        > 2
    {
        return Err("Too many anonymous web origin reports".into());
    }
    if result.identity_evidence.len() > 16 || result.identity_evidence.iter().any(|i| !i.valid()) {
        return Err("Invalid sourced identity metadata".into());
    }
    if result
        .certificate
        .as_ref()
        .is_some_and(|certificate| !certificate.valid_metadata())
    {
        return Err("Invalid certificate inventory metadata".into());
    }
    if result
        .service_detection
        .as_ref()
        .is_some_and(|value| !crate::service_probe::valid(value))
    {
        return Err("Invalid native service identification evidence".into());
    }
    if !crate::protocol_checks::validate(&result.protocol_checks) {
        return Err("Invalid native protocol check evidence".into());
    }
    if let Some(o) = &result.safe_observation
        && (o.protocol.len() > 100
            || o.method.len() > 1000
            || o.checks.len() > 64
            || o.checks.iter().any(|c| {
                c.evidence.len() > 4096
                    || c.id.len() > 100
                    || ![
                        "observed",
                        "not_assessed",
                        "risk_indicator",
                        "confirmed_misconfiguration",
                    ]
                    .contains(&c.status.as_str())
            }))
    {
        return Err("Invalid safe protocol observation".into());
    }
    if result.inventory_checks.len() > 12 || result.inventory_checks.iter().any(|c| !c.valid()) {
        return Err("Invalid authenticated configuration evidence".into());
    }
    if result.product_inventory.len() > MAX_PRODUCT_RECORDS
        || result
            .product_inventory
            .iter()
            .any(|record| !valid_product_record(record))
    {
        return Err("Invalid product inventory evidence".into());
    }
    if result.inventory_cpes.len() > crate::inventory::MAX_PACKAGES
        || result
            .inventory_cpes
            .iter()
            .any(|c| !crate::inventory::valid_cpe(c))
    {
        return Err("Invalid CPE inventory evidence".into());
    }
    let valid_id = |id: &str| {
        id.strip_prefix("cumo-fid-v1:")
            .is_some_and(|hash| hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    if result.fid.as_ref().is_some_and(|id| !valid_id(id))
        || result.web_fids.len() > 2
        || result
            .web_fids
            .iter()
            .any(|(url, id)| url.len() > 2048 || !valid_id(id))
        || result.os_hints.len() > 32
        || result
            .os_hints
            .iter()
            .any(|h| h.family.len() > 80 || h.evidence.len() > 1024 || h.confidence.len() > 80)
        || result.tcp_stack.as_ref().is_some_and(|stack| {
            stack.ttl == 0
                || stack.tcp_options.len() > 16
                || stack.tcp_options.iter().any(|option| option.len() > 40)
                || stack.window_scale.is_some_and(|scale| scale > 14)
                || stack.mss == Some(0)
        })
        || !["", "unverified_hint", "consistent_hints", "conflicting"]
            .contains(&result.os_confidence.as_str())
        || result.device_class.as_ref().is_some_and(|c| c.len() > 40)
        || result.edge_services.len() > 32
        || result.edge_services.iter().any(|e| {
            !["cdn", "waf"].contains(&e.kind.as_str())
                || e.name.len() > 120
                || e.evidence.len() > 1024
                || e.confidence.len() > 80
        })
    {
        return Err("Invalid advanced fingerprint evidence".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn headers_attribute_cdn_separately_from_waf_without_guessing_from_port() {
        let mut f = Fingerprint::default();
        http(
            "HTTP/1.1 200 OK\r\nServer: cloudflare\r\nCF-Ray: fixture\r\nSet-Cookie: secret=hidden",
            "<title>Fixture</title>",
            &mut f,
        );
        assert_eq!(f.edge_services.len(), 1);
        assert_eq!(f.edge_services[0].kind, "cdn");
        assert!(f.operating_system.is_none());
        http(
            "HTTP/1.1 403 Blocked\r\nCF-Mitigated: challenge",
            "",
            &mut f,
        );
        assert!(f.edge_services.iter().any(|e| e.kind == "waf"));
        assert!(!serde_json::to_string(&f).unwrap().contains("hidden"));
    }
    #[test]
    fn fid_ignores_cookie_values_and_dates_and_groups_matching_web_features() {
        let mut a = Fingerprint::default();
        let mut b = Fingerprint::default();
        http(
            "HTTP/1.1 200 OK\r\nServer: nginx\r\nDate: yesterday\r\nSet-Cookie: id=a",
            "<title>Page</title><body>changing 1</body>",
            &mut a,
        );
        http(
            "HTTP/1.1 200 OK\r\nServer: nginx\r\nDate: today\r\nSet-Cookie: id=b",
            "<title>Page</title><body>changing 2</body>",
            &mut b,
        );
        assert_eq!(a.fid, b.fid);
        http(
            "HTTP/1.1 200 OK\r\nServer: nginx",
            "<title>Different</title><body></body>",
            &mut b,
        );
        assert_ne!(a.fid, b.fid);
    }
    #[test]
    fn os_hints_are_explicit_and_conflicting_claims_stay_unknown() {
        let mut f = Fingerprint::default();
        banner("SSH-2.0-OpenSSH_9 Ubuntu-test", &mut f);
        assert!(f.operating_system.as_deref().unwrap().contains("Linux"));
        http("HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0", "", &mut f);
        assert!(f.operating_system.is_none());
        assert_eq!(f.os_hints.len(), 2);
        apply_options(
            &mut f,
            &crate::advanced::Options {
                os_fingerprinting: false,
                fid: false,
                cdn_waf: false,
                ..Default::default()
            },
        );
        assert!(f.os_hints.is_empty());
        assert!(f.fid.is_none());
    }
    #[test]
    fn fuse_identity_marks_conflict_and_device_class() {
        let mut f = Fingerprint {
            product: Some("UniFi Switch 24".into()),
            os_hints: vec![
                OsHint {
                    family: "Linux".into(),
                    evidence: "a".into(),
                    confidence: "banner_hint_unverified".into(),
                },
                OsHint {
                    family: "Windows".into(),
                    evidence: "b".into(),
                    confidence: "banner_hint_unverified".into(),
                },
            ],
            ..Fingerprint::default()
        };
        fuse_identity(&mut f);
        assert_eq!(f.os_confidence, "conflicting");
        assert!(f.operating_system.is_none());
        assert_eq!(f.device_class.as_deref(), Some("switch"));
    }

    #[test]
    fn banner_and_http_os_hints_cover_additional_families() {
        let mut ssh = Fingerprint::default();
        banner("SSH-2.0-OpenSSH_9.0 Darwin-arm64", &mut ssh);
        assert!(ssh.operating_system.as_deref().unwrap().contains("macOS"));
        let mut android = Fingerprint::default();
        banner("SSH-2.0-dropbear_android", &mut android);
        assert!(
            android
                .operating_system
                .as_deref()
                .unwrap()
                .contains("Android")
        );
        let mut http_os = Fingerprint::default();
        http(
            "HTTP/1.1 200 OK\r\nServer: nginx/1.24 (Alpine)\r\nX-Apple-Request-UUID: fixture",
            "",
            &mut http_os,
        );
        assert!(http_os.os_hints.iter().any(|h| h.family == "Linux"));
        assert!(http_os.os_hints.iter().any(|h| h.family == "macOS"));
        assert!(http_os.operating_system.is_none());
    }

    fn claim(
        family: &str,
        source: &str,
        product: &str,
        version: Option<&str>,
        evidence: &str,
    ) -> ProductClaim {
        ProductClaim {
            product: product.into(),
            version: version.map(str::to_owned),
            source_family: family.into(),
            source: source.into(),
            evidence: evidence.into(),
            ..Default::default()
        }
    }

    #[test]
    fn duplicate_banner_package_and_fid_claims_merge_into_one_record() {
        let records = dedup_product_evidence(&[
            claim(
                "banner",
                "banner:ssh",
                "OpenSSH",
                Some("9.0"),
                "Observed SSH identification: SSH-2.0-OpenSSH_9.0",
            ),
            claim(
                "package",
                "package:deb",
                "openssh",
                Some("9.0"),
                "Authenticated dpkg package openssh 9.0",
            ),
            claim(
                "web_feature",
                "fid:cumo-fid-v1",
                "OpenSSH",
                Some("9.0"),
                "Web feature signature matches OpenSSH 9.0",
            ),
        ]);
        assert_eq!(records.len(), 1, "agreement across sources merges once");
        assert_eq!(records[0].product.to_ascii_lowercase(), "openssh");
        assert_eq!(records[0].version.as_deref(), Some("9.0"));
        assert_eq!(records[0].evidence_class, "package_inventory");
        assert_eq!(records[0].version_status, "exact");
        assert!(records[0].verified);
        assert_eq!(records[0].sources.len(), 3);
    }

    #[test]
    fn disagreeing_versions_stay_inconclusive_and_are_not_merged() {
        let records = dedup_product_evidence(&[
            claim(
                "banner",
                "banner:http",
                "nginx",
                Some("1.22.0"),
                "Observed server banner: nginx/1.22.0",
            ),
            claim(
                "package",
                "package:deb",
                "nginx",
                Some("1.24.0"),
                "Authenticated dpkg package nginx 1.24.0",
            ),
        ]);
        assert_eq!(records.len(), 2, "different versions must not merge");
        assert!(
            records
                .iter()
                .all(|record| record.version_status == "conflicting")
        );
        assert!(
            records
                .iter()
                .all(|record| record.confidence == "inconclusive")
        );
        assert!(!records.iter().any(|record| record.verified));
        assert_eq!(resolved_product_version(&records, "nginx"), None);
    }

    #[test]
    fn missing_version_is_never_invented_from_a_sibling_source() {
        let records = dedup_product_evidence(&[
            claim(
                "banner",
                "banner:http",
                "nginx",
                None,
                "Observed server banner: nginx",
            ),
            claim(
                "package",
                "package:deb",
                "nginx",
                Some("1.24.0"),
                "Authenticated dpkg package nginx 1.24.0",
            ),
        ]);
        assert_eq!(records.len(), 2);
        let banner = records
            .iter()
            .find(|record| record.version.is_none())
            .expect("versionless banner claim");
        assert_eq!(banner.version_status, "absent");
        assert_eq!(banner.version, None);
        assert_eq!(
            resolved_product_version(&records, "nginx"),
            Some("1.24.0".into())
        );
    }

    #[test]
    fn catch_all_claims_never_create_a_product_on_their_own() {
        let records = dedup_product_evidence(&[claim(
            "web_feature",
            "web:soft404",
            "nginx",
            Some("1.24.0"),
            "Missing-path control matched; catch-all candidate claims nginx/1.24.0",
        )]);
        assert!(
            records.is_empty(),
            "catch-all alone must not create a product"
        );
        let corroborated = dedup_product_evidence(&[
            claim(
                "package",
                "package:deb",
                "nginx",
                Some("1.24.0"),
                "Authenticated dpkg package nginx 1.24.0",
            ),
            claim(
                "web_feature",
                "web:soft404",
                "nginx",
                Some("1.24.0"),
                "Missing-path control matched; catch-all candidate claims nginx/1.24.0",
            ),
        ]);
        assert_eq!(corroborated.len(), 1);
        assert!(
            corroborated[0]
                .sources
                .iter()
                .any(|source| source == "web:soft404")
        );
    }

    #[test]
    fn fabricated_header_banner_stays_low_confidence_and_unverified() {
        let records = dedup_product_evidence(&[claim(
            "http_header",
            "header:server",
            "nginx",
            Some("1.24.0"),
            "HTTP Server: nginx/1.24.0",
        )]);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].evidence_class, "observed_negotiation");
        assert_eq!(records[0].confidence, "low");
        assert!(!records[0].verified);
        assert_eq!(records[0].version_status, "exact");
    }

    #[test]
    fn credential_key_paths_and_identifier_segments_are_redacted() {
        let records = dedup_product_evidence(&[claim(
            "package",
            "package:sbom",
            "acme-agent",
            Some("2.1"),
            "Imported SBOM from /var/lib/secrets/api_key/0123456789abcdef0123456789abcdef.json",
        )]);
        assert_eq!(records.len(), 1);
        assert!(
            !records[0]
                .evidence
                .contains("0123456789abcdef0123456789abcdef")
        );
        assert!(records[0].evidence.contains("api_key"));
        assert!(records[0].evidence.contains("[redacted]"));
        let secret_value = redact_inventory_text("password=SuperSecretValue");
        assert!(!secret_value.contains("SuperSecretValue"));
        assert!(secret_value.contains("[redacted]"));
    }

    #[test]
    fn advertised_external_hosts_stay_strings_and_never_become_targets() {
        let records = dedup_product_evidence(&[claim(
            "web_feature",
            "fid:cumo-fid-v1",
            "jquery",
            Some("3.5.1"),
            "Script reference https://evil.example.com/jquery-3.5.1.min.js",
        )]);
        assert_eq!(records.len(), 1);
        let value = serde_json::to_value(&records[0]).unwrap();
        for key in ["targets", "hosts", "follow_up_hosts", "urls"] {
            assert!(
                value.get(key).is_none(),
                "inventory must not record advertised hosts as follow-up targets"
            );
        }
        assert!(records[0].evidence.contains("evil.example.com"));
    }

    #[test]
    fn product_inventory_serde_keeps_old_workspace_records_loadable() {
        let old = serde_json::json!({
            "product": "nginx",
            "version": "1.24.0",
            "packages": [{
                "ecosystem": "deb",
                "name": "nginx",
                "version": "1.24.0",
                "evidence": "operator inventory"
            }]
        });
        let restored: Fingerprint = serde_json::from_value(old).unwrap();
        assert!(restored.product_inventory.is_empty());
        assert!(crate::identification::validate_fingerprint(&restored).is_ok());
        let mut filled = restored.clone();
        filled.product_inventory = unify_product_inventory(&filled);
        assert_eq!(filled.product_inventory.len(), 1);
        assert!(crate::identification::validate_fingerprint(&filled).is_ok());
        let encoded = serde_json::to_value(&filled).unwrap();
        assert!(encoded.get("product_inventory").is_some());
        let empty: Fingerprint = Fingerprint::default();
        let empty_json = serde_json::to_value(&empty).unwrap();
        assert!(empty_json.get("product_inventory").is_none());
        let claim = ProductRecord {
            product: "nginx".into(),
            ..Default::default()
        };
        let partial: ProductRecord =
            serde_json::from_value(serde_json::json!({"product":"nginx"})).unwrap();
        assert_eq!(partial.product, claim.product);
        assert_eq!(partial.version_status, "");
    }
}
