// SPDX-License-Identifier: AGPL-3.0-only
//! Live, ignored integration coverage against a local OWASP Juice Shop.
//!
//! These tests only run when an instance listens on `http://localhost:80` and
//! are gated with `#[ignore]`. They use harmless GET/HEAD requests only: no
//! credentials, no mutation endpoints, no uploads and no exploit chaining.
//!
//! # Scoped pass matrix
//!
//! | Area | Expected evidence | Status |
//! | --- | --- | --- |
//! | Catalog query input | inline OpenAPI catalog declares `GET /rest/products/search?q`; the query-input SQL family reports a confirmed `sql_error_signature` row | covered |
//! | Robots `Disallow` | `discover_robots` + `sensitive_checks` seed `/ftp` as a sensitive candidate | covered |
//! | Directory listing | `/ftp` is reported as `directory_listing` (class directory, medium risk), never as a sensitive file | covered |
//! | Listing-derived files | `/ftp/package.json.bak` and peers are probed; at least one listing link is a finding with redacted evidence | covered |
//! | DOM hints | `main.js` is fetched as an asset and yields non-confirming source→sink hints | covered |
//! | Bounded evidence | every generated finding carries a bounded `HttpExchange` with digest and redacted prefixes | covered |
//!
//! # Out of scope (not tested here, with reasons)
//!
//! | Challenge family | Why it is out of scope |
//! | --- | --- |
//! | Authentication / login bypass | Requires credentials or a session; the scanner is configured for anonymous fresh scans. |
//! | JWT, key and secret handling | Requires decoding signed tokens or key material; no credential handling is allowed. |
//! | Business-logic abuse (basket, coupons, feedback) | Requires state-changing POST/PUT/DELETE requests against the origin. |
//! | Privacy and access-control rules (other users' data) | Requires authenticated identities and object-level authorization expectations. |
//! | File upload and archive extraction | Requires multipart writes to the origin. |
//! | Exploit chaining and data exfiltration | Confirmation here never establishes injection, disclosure or data access. |
//! | Client-side challenge solving (anti-bot, crypto) | Requires executing application JavaScript; the scanner only performs static analysis. |
//! | Score-board / hidden-route challenges | Requires challenge metadata or authenticated progress tracking. |

use super::input::{InputProbeConfidence, InputProbeFamily, InputProbeLocation, InputProbeOutcome};
use super::sensitive::{Class, Confidence, Detection, ReportStatus};
use super::sensitive_evidence;
use super::*;
use crate::native_wire::Endpoint;
use std::net::SocketAddr;

const HOST: &str = "localhost";
const PORT: u16 = 80;
/// A value that must never appear in report output. It is not a real secret; it
/// demonstrates that evidence is built from bounded, redacted fields only.
const SENTINEL: &str = "CUMO_SENTINEL_SECRET_DO_NOT_EMIT";

fn endpoint() -> Endpoint<'static> {
    Endpoint {
        address: SocketAddr::from(([127, 0, 0, 1], PORT)),
        host: HOST,
        interface: "",
        tls: false,
    }
}

fn run_config(config: &Config) -> Report {
    let report = run(endpoint(), "/", false, "", config, &mut || true);
    eprintln!(
        "juice_shop: requests={} pages={} status={}",
        report.requests,
        report.pages.len(),
        report.status
    );
    for page in &report.pages {
        eprintln!(
            "juice_shop: page {:?} {} -> {} {} bytes={}",
            page.kind, page.path, page.status, page.media_type, page.bytes
        );
    }
    report
}

/// Inline catalog for the only API input this matrix needs. It is not derived
/// from a fetched document: the scanner must derive the query input itself.
fn juice_catalog() -> contracts::Catalog {
    contracts::Catalog {
        version: 1,
        dialect: "openapi-3".into(),
        source_path: "/openapi.json".into(),
        operations: vec![contracts::Operation {
            protocol: "openapi".into(),
            kind: "http".into(),
            method: "GET".into(),
            path: "/rest/products/search".into(),
            name: "searchProducts".into(),
            security: "public".into(),
            inputs: vec![contracts::Input {
                name: "q".into(),
                location: "query".into(),
                required: true,
                schema: contracts::Schema {
                    kind: "string".into(),
                    complete: true,
                    ..Default::default()
                },
            }],
            content_types: vec!["application/json".into()],
            requires_body: false,
            server_kind: "relative".into(),
            server_origin_hash: String::new(),
            complete: true,
        }],
        blocked_refs: 0,
        omitted: 0,
        notes: vec![],
    }
}

#[test]
#[ignore = "requires local OWASP Juice Shop on http://localhost"]
fn juice_shop_catalog_query_sql_error_signature() {
    let config = Config {
        enabled: true,
        sql_checks: true,
        max_sql_checks: 4,
        api_catalogs: vec![juice_catalog()],
        max_pages: 40,
        max_requests: 80,
        max_depth: 3,
        max_bytes: 8 * 1024 * 1024,
        max_seconds: 90,
        ..Default::default()
    };
    config.validate().expect("scan configuration");
    let report = run_config(&config);
    report.validate().expect("report contract");

    let row = report
        .input_probes
        .iter()
        .find(|row| {
            row.path == "/rest/products/search"
                && row.name == "q"
                && row.family == InputProbeFamily::SqlError
        })
        .expect("catalog query SQL row");
    assert_eq!(row.location, InputProbeLocation::Query);
    assert_eq!(row.outcome, InputProbeOutcome::SqlErrorSignature);
    assert_eq!(row.confidence, InputProbeConfidence::Confirmed);

    // The raw database error token is never retained; only the stable outcome
    // label and an evidence hash leave the engine.
    let serialized = serde_json::to_string(&report).expect("serialize report");
    // Probe payloads and response bodies are bounded and redacted. The database
    // error text can remain inside a redacted HTTP-exchange prefix, but the
    // generated marker token itself never does.
    assert!(!serialized.contains("cumo-sql-"));
    assert!(!serialized.contains(SENTINEL));
    let row_evidence = row.evidence.clone();
    assert_eq!(row_evidence.len(), 64);
    assert!(row_evidence.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

#[test]
#[ignore = "requires local OWASP Juice Shop on http://localhost"]
fn juice_shop_sensitive_robots_listing_and_listing_files() {
    let config = Config {
        enabled: true,
        sensitive_checks: true,
        discover_robots: true,
        max_pages: 300,
        max_requests: 300,
        max_depth: 2,
        max_bytes: 16 * 1024 * 1024,
        max_seconds: 120,
        ..Default::default()
    };
    config.validate().expect("scan configuration");
    let report = run_config(&config);
    report.validate().expect("report contract");

    // The robots document itself and the advertised disallow path were fetched.
    assert!(
        report
            .pages
            .iter()
            .any(|page| page.path == "/robots.txt" && page.kind == Kind::Robots),
        "robots.txt was not fetched"
    );
    assert!(
        report
            .pages
            .iter()
            .any(|page| page.path == "/ftp" && page.kind == Kind::Sensitive && page.status == 200),
        "robots Disallow /ftp was not probed as a sensitive candidate"
    );

    let section = report.sensitive.as_ref().expect("sensitive section");
    assert_eq!(section.status, ReportStatus::Partial);

    let listing = section
        .findings
        .iter()
        .find(|finding| finding.url == "/ftp")
        .expect("/ftp directory listing finding");
    assert_eq!(listing.detection, Detection::DirectoryListing);
    assert_eq!(listing.class, Class::Directory);
    assert_eq!(listing.risk, "medium");
    assert_eq!(listing.confidence, Confidence::Confirmed);
    assert_eq!(listing.method, "GET");
    assert_eq!(listing.evidence.status, 200);
    assert_eq!(
        listing.evidence.content_signature,
        sensitive_evidence::ContentSignature::Html
    );
    let exchange = listing
        .http_exchange
        .as_ref()
        .expect("directory listing exchange");
    exchange.validate().expect("bounded listing exchange");
    assert_eq!(exchange.method, "GET");
    assert_eq!(exchange.path, "/ftp");
    assert_eq!(exchange.status, 200);
    assert!(!exchange.response_headers.is_empty());
    assert_eq!(exchange.response_sha256.len(), 64);

    // A listing-derived backup candidate is probed. Juice Shop answers `.bak`
    // with a stable 403, so the confirmed detection is access-control rather
    // than a content signature; either way the evidence must be redacted.
    let backup = section
        .findings
        .iter()
        .find(|finding| finding.url == "/ftp/package.json.bak")
        .expect("listing-derived backup candidate");
    assert_eq!(backup.class, Class::Backup);
    assert!(matches!(
        backup.detection,
        Detection::AccessControl | Detection::ContentSignature
    ));
    assert!(backup.evidence.body_prefix.is_none());
    let backup_exchange = backup.http_exchange.as_ref().expect("backup exchange");
    backup_exchange.validate().expect("bounded backup exchange");
    assert!(
        matches!(backup_exchange.method.as_str(), "HEAD" | "GET"),
        "unexpected backup method"
    );
    assert_eq!(backup_exchange.path, "/ftp/package.json.bak");
    assert_eq!(backup_exchange.status, 403);
    assert!(!backup_exchange.response_headers.is_empty());
    assert_eq!(backup_exchange.response_sha256.len(), 64);

    // At least one listing link other than the index itself was reported.
    assert!(
        section
            .findings
            .iter()
            .any(|finding| finding.url.starts_with("/ftp/") && finding.url != "/ftp/"),
        "no listing-derived file finding: {:?}",
        section
            .findings
            .iter()
            .map(|finding| finding.url.as_str())
            .collect::<Vec<_>>()
    );

    // Redacted evidence contract: every finding carries a bounded exchange
    // with a digest and headers, prefixes never carry an unredacted credential
    // assignment, and no sentinel value appears.
    assert!(!section.findings.is_empty());
    for finding in &section.findings {
        let exchange = finding
            .http_exchange
            .as_ref()
            .expect("every finding has an HTTP exchange");
        exchange.validate().expect("bounded finding exchange");
        assert!(matches!(exchange.method.as_str(), "GET" | "HEAD"));
        assert!(exchange.path.starts_with('/'));
        assert!((200..=599).contains(&exchange.status));
        assert!(!exchange.response_headers.is_empty());
        assert_eq!(exchange.response_sha256.len(), 64);
        if let Some(prefix) = &finding.evidence.body_prefix {
            assert!(!sensitive_evidence::contains_unredacted_secret(prefix));
        }
        if let Some(prefix) = &exchange.response_body_prefix {
            assert!(!sensitive_evidence::contains_unredacted_secret(prefix));
        }
    }
    let serialized = serde_json::to_string(&report).expect("serialize report");
    assert!(!serialized.contains(SENTINEL));
}

#[test]
#[ignore = "requires local OWASP Juice Shop on http://localhost"]
fn juice_shop_javascript_assets_yield_non_confirming_dom_hints() {
    let config = Config {
        enabled: true,
        max_pages: 40,
        max_requests: 80,
        max_depth: 3,
        max_bytes: 16 * 1024 * 1024,
        max_seconds: 90,
        ..Default::default()
    };
    config.validate().expect("scan configuration");
    let report = run_config(&config);
    report.validate().expect("report contract");

    assert!(
        report
            .pages
            .iter()
            .any(|page| page.path == "/main.js" && page.kind == Kind::Asset && page.status == 200),
        "main.js was not fetched as an asset"
    );
    assert!(
        !report.dom_hints.is_empty(),
        "no static DOM source→sink hint was produced"
    );
    for hint in &report.dom_hints {
        assert_eq!(hint.confidence, dom_analysis::HINT_CONFIDENCE);
        assert!(!hint.source.is_empty() && !hint.sink.is_empty());
    }
    assert!(
        report
            .dom_hints
            .iter()
            .any(|hint| matches!(hint.sink.as_str(), "innerHTML" | "outerHTML" | "eval")),
        "hints did not include a script sink: {:?}",
        report.dom_hints
    );
    // Hints are informational. They never confirm XSS or any other finding.
    assert!(
        report
            .xss
            .as_ref()
            .is_none_or(|section| section.rows.is_empty())
    );
}
