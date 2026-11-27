// SPDX-License-Identifier: AGPL-3.0-only
//! Passive response observations that need no additional traffic.
//!
//! These checks read only the response the crawler already collected. They never prove
//! exploitability: a stack trace is an information-disclosure indicator, an advertised
//! method is not an enabled method, and a wildcard CORS header is not a bypass. Each row
//! states its own boundary. No response body, header value or credential is retained.

use crate::native_http::WorkflowResponse;
use crate::protocol_checks::ResultRow;

/// Maximum body bytes inspected. The crawler's own body budget can be larger; this keeps
/// marker scanning bounded and independent of it.
const MAX_BODY: usize = 1_048_576;
const MAX_EVIDENCE: usize = 1024;

pub(super) fn row(
    id: &str,
    title: &str,
    severity: &str,
    evidence: &str,
    recommendation: &str,
) -> ResultRow {
    let mut evidence = evidence.to_string();
    if evidence.len() > MAX_EVIDENCE {
        evidence.truncate(MAX_EVIDENCE);
    }
    ResultRow {
        id: format!("native-web-{id}"),
        title: title.into(),
        severity: severity.into(),
        status: "risk_indicator".into(),
        evidence,
        recommendation: recommendation.into(),
        ..Default::default()
    }
}

fn observed(id: &str, title: &str, evidence: &str, recommendation: &str) -> ResultRow {
    let mut evidence = evidence.to_string();
    if evidence.len() > MAX_EVIDENCE {
        evidence.truncate(MAX_EVIDENCE);
    }
    ResultRow {
        id: format!("native-web-{id}"),
        title: title.into(),
        severity: "info".into(),
        status: "observed".into(),
        evidence,
        recommendation: recommendation.into(),
        ..Default::default()
    }
}

pub(super) fn media_type(response: &WorkflowResponse) -> String {
    response
        .headers
        .get("content-type")
        .map(String::as_str)
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

fn missing_content_type(response: &WorkflowResponse) -> Option<ResultRow> {
    if !(200..300).contains(&response.status)
        || response.body.is_empty()
        || response
            .headers
            .get("content-type")
            .is_some_and(|v| !v.trim().is_empty())
    {
        return None;
    }
    Some(observed(
        "content-type-missing",
        "Response body has no declared Content-Type",
        "A complete successful response contains a body but does not declare a nonempty Content-Type. The body is not retained in this observation. Browser interpretation and exploitability were not tested.",
        "Set an appropriate Content-Type for the response and use X-Content-Type-Options: nosniff where applicable.",
    ))
}

fn password_form_get(response: &WorkflowResponse) -> Option<ResultRow> {
    if !(200..300).contains(&response.status) || media_type(response) != "text/html" {
        return None;
    }
    let document = super::surface::parse_for_coverage(&response.body, false)?;
    let count = document
        .forms
        .iter()
        .filter(|form| form.method == "GET" && form.password)
        .count();
    if count == 0 {
        return None;
    }
    Some(row(
        "password-form-get",
        "Password form declares the GET method",
        "medium",
        &format!(
            "A complete HTML response contains {count} form(s) declaring GET or the default method and a password-type input. No form action, field name or value is retained. Scripts, submitter overrides, disabled controls and actual submissions were not assessed; credentials were not submitted."
        ),
        "Use POST over HTTPS for credential submission, and ensure credentials are not placed in URLs or logs.",
    ))
}

fn session_parameters_in_links(response: &WorkflowResponse) -> Option<ResultRow> {
    if !(200..300).contains(&response.status) || media_type(response) != "text/html" {
        return None;
    }
    let document = super::surface::parse_for_coverage(&response.body, false)?;
    let count = document
        .links
        .iter()
        .chain(&document.pagination)
        .filter(|link| {
            if super::scope::has_session_path_parameter(link) {
                return true;
            }
            let before_fragment = link.split('#').next().unwrap_or("");
            let Some((_, query)) = before_fragment.split_once('?') else {
                return false;
            };
            query.split('&').any(|pair| {
                let Some((name, value)) = pair.split_once('=') else {
                    return false;
                };
                if value.is_empty() {
                    return false;
                }
                let Some(name) = crate::native_http_context::decode(name) else {
                    return false;
                };
                ["phpsessid", "jsessionid", "asp.net_sessionid", "sessionid"]
                    .iter()
                    .any(|candidate| name.eq_ignore_ascii_case(candidate))
            })
        })
        .count();
    if count == 0 {
        return None;
    }
    Some(row(
        "session-parameter-in-link",
        "Links contain session-named URL parameters",
        "medium",
        &format!(
            "A complete HTML response contains {count} link(s) with a nonempty query or path parameter named like a common session identifier. Link targets and values are discarded. The value's purpose, validity, session binding and actual disclosure were not tested; links were not followed by this check."
        ),
        "Avoid placing session identifiers in URLs; use appropriately scoped secure cookies and invalidate identifiers that have been exposed.",
    ))
}

fn resource_integrity_inventory(response: &WorkflowResponse) -> Vec<ResultRow> {
    if !(200..300).contains(&response.status) || media_type(response) != "text/html" {
        return vec![];
    }
    let Some(document) = super::surface::parse_for_coverage(&response.body, false) else {
        return vec![];
    };
    let mut rows = Vec::new();
    let count = document.absolute_scripts_without_integrity;
    if count > 0 {
        rows.push(observed(
            "script-integrity-absent",
            "Absolute script references lack integrity metadata",
            &format!("A complete HTML document contains {count} script tag(s) with an absolute or scheme-relative HTTP source and no nonempty integrity attribute. Script URLs are not retained. The source may be same-origin; script execution, integrity enforcement and compromise were not tested."),
            "For externally hosted scripts, consider Subresource Integrity with an appropriate cross-origin policy and update hashes as part of the release process.",
        ));
    }
    let count = document.absolute_stylesheets_without_integrity;
    if count > 0 {
        rows.push(observed(
            "stylesheet-integrity-absent",
            "Absolute stylesheet references lack integrity metadata",
            &format!("A complete HTML document contains {count} stylesheet link(s) with an absolute or scheme-relative HTTP source and no nonempty integrity attribute. URLs are not retained. The source may be same-origin; stylesheet loading, integrity enforcement and compromise were not tested."),
            "For externally hosted stylesheets, consider Subresource Integrity with an appropriate cross-origin policy and update hashes as part of the release process.",
        ));
    }
    if document.meta_csp_frame_ancestors > 0 {
        rows.push(row(
            "csp-meta-frame-ancestors",
            "CSP meta tag declares an ineffective frame-ancestors directive",
            "low",
            &format!("A complete HTML response contains {} CSP meta tag(s) declaring frame-ancestors, a directive not enforced through meta delivery. Policy values are discarded. Response headers or other controls may independently restrict framing; actual browser behavior was not tested.", document.meta_csp_frame_ancestors),
            "Deliver frame-ancestors in a Content-Security-Policy HTTP response header and verify framing restrictions in a browser.",
        ));
    }
    rows
}

pub(super) fn mixed_content(
    response: &WorkflowResponse,
    complete: bool,
    https: bool,
) -> Option<ResultRow> {
    if !complete
        || !https
        || !response.ambiguous.is_empty()
        || !(200..300).contains(&response.status)
        || media_type(response) != "text/html"
    {
        return None;
    }
    let document = super::surface::parse_for_coverage(&response.body, false)?;
    let count = document
        .script_sources
        .iter()
        .filter(|source| {
            source
                .get(..7)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
        })
        .count();
    if count == 0 {
        return None;
    }
    Some(row(
        "mixed-content-script",
        "HTTPS page references an insecure script",
        "medium",
        &format!(
            "A complete HTTPS HTML response contains {count} distinct statically declared HTTP script source(s). Script URLs are discarded. Browser blocking, automatic upgrade, execution and tampering were not tested; script sources beyond the extraction limit are not counted."
        ),
        "Serve scripts over HTTPS and verify the deployed content security policy and browser behavior.",
    ))
}

pub(super) fn mixed_stylesheet(
    response: &WorkflowResponse,
    complete: bool,
    https: bool,
) -> Option<ResultRow> {
    if !complete
        || !https
        || !response.ambiguous.is_empty()
        || !(200..300).contains(&response.status)
        || media_type(response) != "text/html"
    {
        return None;
    }
    let count = super::surface::parse_for_coverage(&response.body, false)?.insecure_stylesheets;
    if count == 0 {
        return None;
    }
    Some(row(
        "mixed-content-stylesheet",
        "HTTPS page references an insecure stylesheet",
        "medium",
        &format!(
            "A complete HTTPS HTML response contains {count} stylesheet link(s) with an HTTP source. URLs are discarded. Browser blocking, automatic upgrade, loading and tampering were not tested."
        ),
        "Serve stylesheets over HTTPS and verify the deployed content security policy and browser behavior.",
    ))
}

/// One framework/error signature: the marker that starts the page plus a second marker that
/// must also appear, so a documentation paragraph that merely names a framework cannot match.
struct Signature {
    label: &'static str,
    first: &'static str,
    second: &'static str,
}

const SIGNATURES: &[Signature] = &[
    Signature {
        label: "Spring Boot Whitelabel error page",
        first: "Whitelabel Error Page",
        second: "There was an unexpected error",
    },
    Signature {
        label: "ASP.NET application error page",
        first: "Server Error in '/' Application",
        second: "Stack Trace:",
    },
    Signature {
        label: "ASP.NET exception type and stack frame",
        first: "System.NullReferenceException",
        second: "at System.",
    },
    Signature {
        label: "Python traceback",
        first: "Traceback (most recent call last)",
        second: "File \"",
    },
    Signature {
        label: "Django debug page",
        first: "Django Version:",
        second: "Exception Value:",
    },
    Signature {
        label: "Laravel debug page",
        first: "Whoops!",
        second: "Looks like something went wrong",
    },
    Signature {
        label: "Rails exception page",
        first: "ActionController::",
        second: "Extracted source",
    },
    Signature {
        label: "Ruby on Rails development error",
        first: "ActiveRecord::",
        second: "app/controllers",
    },
    Signature {
        label: "PHP fatal error",
        first: "Fatal error:",
        second: ".php on line",
    },
    Signature {
        label: "PHP warning output",
        first: "Warning:",
        second: ".php on line",
    },
    Signature {
        label: "Java stack trace",
        first: "java.lang.",
        second: "at java.",
    },
    Signature {
        label: "Node.js uncaught exception",
        first: "Uncaught Exception",
        second: "node_modules",
    },
];

/// Detect a framework debug/error page. Requires both markers on a complete body and either a
/// server-error status or an HTML/plain-text media type; JSON API errors are left to the
/// dedicated database-exception observation so a benign `{"error":...}` envelope cannot match.
fn debug_error_page(response: &WorkflowResponse) -> Option<ResultRow> {
    let media = media_type(response);
    let textual = media == "text/html" || media == "text/plain";
    if !textual || response.body.len() > MAX_BODY {
        return None;
    }
    let body = std::str::from_utf8(&response.body).ok()?;
    let matched = SIGNATURES
        .iter()
        .find(|signature| body.contains(signature.first) && body.contains(signature.second))?;
    Some(row(
        "debug-error-exposure",
        "Application exposes framework debug or error details",
        "medium",
        &format!(
            "HTTP {} {} response contains both markers of a {} page. Response values, paths, queries and identifiers are not retained. This is an information-disclosure indicator: the observed page does not by itself establish code execution, credential exposure or exploitable debug interfaces.",
            response.status, media, matched.label
        ),
        "Disable framework debug mode and detailed error pages in deployed environments, return a generic error body, and keep diagnostics in server-side logs.",
    ))
}

fn stack_frame(line: &str) -> bool {
    line.trim_start()
        .strip_prefix("at ")
        .is_some_and(|s| s.contains('(') && s.ends_with(')'))
}

fn json_error_trace(response: &WorkflowResponse) -> Option<ResultRow> {
    let media = media_type(response);
    if !matches!(response.status, 200 | 400..=599)
        || response.body.len() > 65_536
        || !(media == "application/json"
            || media.starts_with("application/") && media.ends_with("+json"))
    {
        return None;
    }
    let value = crate::native_metadata::json_with_limit::<512>(&response.body, 65536).ok()?;
    let graphql = value["errors"].as_array().is_some_and(|errors| {
        errors.iter().any(|error| {
            error["message"].is_string()
                && error
                    .pointer("/extensions/stacktrace")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|lines| {
                        lines
                            .iter()
                            .filter_map(serde_json::Value::as_str)
                            .filter(|s| stack_frame(s))
                            .take(2)
                            .count()
                            == 2
                    })
        })
    });
    if graphql {
        return Some(row(
            "graphql-error-trace",
            "GraphQL error exposes stack frames",
            "medium",
            "A JSON errors entry contains a message and at least two stack frames in extensions.stacktrace. Frame text is omitted.",
            "Disable client-facing GraphQL stack traces in production and retain diagnostic details in protected logs.",
        ));
    }
    let has_frames = response.status >= 400
        && [&value, &value["error"]].into_iter().any(|object| {
            ["trace", "stack", "stackTrace", "stacktrace"]
                .iter()
                .any(|key| {
                    let trace = &object[*key];
                    if let Some(lines) = trace.as_str() {
                        return lines.lines().filter(|s| stack_frame(s)).take(2).count() == 2;
                    }
                    trace.as_array().is_some_and(|frames| {
                        frames
                            .iter()
                            .filter(|frame| {
                                ["className", "methodName"].iter().all(|field| {
                                    frame[*field].as_str().is_some_and(|s| !s.trim().is_empty())
                                })
                            })
                            .take(2)
                            .count()
                            == 2
                    })
                })
        });
    has_frames.then(|| row(
        "json-error-trace", "JSON error response exposes stack frames", "medium",
        "An HTTP error response contains a structured JSON trace with at least two recognizable stack frames. Frame contents are omitted.",
        "Return a generic error and a correlation ID to clients. Keep stack traces in access-controlled application logs.",
    ))
}

/// Version-bearing headers are inventory, never a vulnerability claim.
fn version_disclosure(response: &WorkflowResponse) -> Option<ResultRow> {
    const HEADERS: [&str; 4] = ["server", "x-powered-by", "x-aspnet-version", "x-generator"];
    let mut observed_headers = Vec::new();
    for name in HEADERS {
        let Some(value) = response.headers.get(name) else {
            continue;
        };
        let value = value.trim();
        // A version needs a digit; a bare product name is not a version disclosure.
        let has_version = value
            .split(|c: char| c.is_whitespace() || c == '/' || c == ';')
            .any(|token| {
                token
                    .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.')
                    .chars()
                    .any(|c| c.is_ascii_digit())
            });
        if has_version && value.len() <= 120 {
            observed_headers.push(name);
        }
    }
    if observed_headers.is_empty() {
        return None;
    }
    Some(observed(
        "server-version-disclosure",
        "Response advertises a product version",
        &format!(
            "The response carries version-shaped values in {}; exact values are not retained. Version inventory supports later advisory correlation and is not proof that the advertised version is current, accurate or vulnerable.",
            observed_headers.join(", ")
        ),
        "Remove or minimise version-bearing response headers unless they are required for support, and keep patch-level inventory in the deployment system.",
    ))
}

/// `Access-Control-Allow-Origin: *` combined with credentials, or a wildcard granted on a
/// JSON API response. Browsers reject the credentialed combination, which is exactly why it is
/// a misconfiguration signal rather than a bypass claim.
fn cors_wildcard(response: &WorkflowResponse) -> Option<ResultRow> {
    let origin = response
        .headers
        .get("access-control-allow-origin")
        .map(|value| value.trim().to_ascii_lowercase())?;
    if origin != "*" {
        return None;
    }
    let credentials = response
        .headers
        .get("access-control-allow-credentials")
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("true"));
    let media = media_type(response);
    let json = media == "application/json" || media.ends_with("+json");
    if !credentials && !json {
        return None;
    }
    Some(row(
        "cors-wildcard",
        if credentials {
            "CORS grants a wildcard origin together with credentials"
        } else {
            "CORS grants a wildcard origin on a JSON response"
        },
        if credentials { "medium" } else { "low" },
        if credentials {
            "The response sets Access-Control-Allow-Origin: * and Access-Control-Allow-Credentials: true. Browsers do not honour that pair, so the header is a misconfiguration signal; no cross-origin read was attempted and no bypass is established."
        } else {
            "A JSON response sets Access-Control-Allow-Origin: * without credentials. Public read-only data may be intentional; whether the endpoint returns identity-scoped data was not tested and no cross-origin read was attempted."
        },
        "Return an explicit origin allowlist for identity-scoped endpoints, avoid combining a wildcard with credentials, and review which responses actually need cross-origin access.",
    ))
}

/// A null origin can arise from sandboxed documents and other opaque origins. The
/// response alone does not establish whether a browser can read sensitive data.
fn cors_null_credentials(response: &WorkflowResponse) -> Option<ResultRow> {
    let null_origin = response
        .headers
        .get("access-control-allow-origin")
        .is_some_and(|value| value.trim() == "null");
    let credentials = response
        .headers
        .get("access-control-allow-credentials")
        .is_some_and(|value| value.trim() == "true");
    if !null_origin || !credentials {
        return None;
    }
    Some(row(
        "cors-null-credentials",
        "CORS permits the null origin with credentials",
        "medium",
        "The response advertises Access-Control-Allow-Origin: null together with Access-Control-Allow-Credentials: true. Sandboxed documents can have an opaque null origin. No cross-origin request or read was attempted; cookie policy, sensitive data and exploitability remain unassessed.",
        "Use an explicit allowlist of trusted origins and avoid granting credentialed access to the null origin; verify behaviour with a controlled browser test.",
    ))
}

/// A shared cache may reuse the CORS header across requests when an origin-dependent
/// response does not vary by Origin. Whether the server actually varies is unknown.
fn cors_cache_without_vary(response: &WorkflowResponse) -> Option<ResultRow> {
    if !(200..300).contains(&response.status) || !super::modern::shared_cacheable(&response.headers)
    {
        return None;
    }
    let origin = response.headers.get("access-control-allow-origin")?.trim();
    let authority = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))?;
    if authority.is_empty()
        || authority.bytes().any(|byte| {
            byte.is_ascii_whitespace() || matches!(byte, b',' | b'/' | b'?' | b'#' | b'@')
        })
    {
        return None;
    }
    if response.headers.get("vary").is_some_and(|vary| {
        vary.split(',')
            .any(|field| field.trim() == "*" || field.trim().eq_ignore_ascii_case("origin"))
    }) {
        return None;
    }
    Some(row(
        "cors-cache-missing-vary-origin",
        "Cacheable CORS response does not vary by Origin",
        "low",
        "A response advertises a specific CORS origin and explicit shared cacheability without Vary: Origin or Vary: *. The origin value is discarded. Whether the response actually changes by request origin, a shared cache exists, or cached data can be read by another origin was not tested.",
        "For responses whose CORS policy varies by request origin, send Vary: Origin and verify the shared cache key and authorization boundaries.",
    ))
}

/// A server error page that also advertises dangerous methods. `Allow` is advisory: a listed
/// method is not proof that it is enabled for the path or that it performs a state change.
fn dangerous_methods(response: &WorkflowResponse) -> Option<ResultRow> {
    if response.status < 400 {
        return None;
    }
    let mut dangerous = Vec::new();
    for allow in ["allow", "access-control-allow-methods"]
        .iter()
        .filter_map(|name| response.headers.get(*name))
    {
        for method in allow.split(',') {
            let method = method.trim().to_ascii_uppercase();
            if matches!(
                method.as_str(),
                "PUT" | "DELETE" | "PATCH" | "TRACE" | "CONNECT"
            ) && !dangerous.contains(&method)
            {
                dangerous.push(method);
            }
        }
    }
    if dangerous.is_empty() {
        return None;
    }
    Some(observed(
        "advertised-dangerous-methods",
        "Error response advertises state-changing or diagnostic methods",
        &format!(
            "HTTP {} advertises {} in an Allow-style header. The header is advisory inventory: no listed method was sent, and enablement, authorization or state change is not established.",
            response.status,
            dangerous.join(", ")
        ),
        "Advertise only methods the endpoint actually supports, and confirm authorization for each state-changing method independently.",
    ))
}

/// A browsable directory index. The marker set covers the common Apache, nginx and
/// Express/serve-index renderings. Only the fact of indexing and a link count are
/// retained; listed names and contents are not.
fn directory_listing(response: &WorkflowResponse, anonymous: bool) -> Option<ResultRow> {
    if !anonymous || response.status != 200 || response.body.len() > MAX_BODY {
        return None;
    }
    if media_type(response) != "text/html" {
        return None;
    }
    let body = std::str::from_utf8(&response.body).ok()?;
    let folded = body.to_ascii_lowercase();
    let marker = ["index of /", "listing directory /", "directory listing for"]
        .into_iter()
        .find(|marker| folded.contains(marker))?;
    // A single link is a normal page; an index needs at least a parent and one entry.
    let links = body.matches("href=").count();
    if links < 2 {
        return None;
    }
    Some(row(
        "directory-listing",
        "Web server exposes a browsable directory index",
        "medium",
        &format!(
            "An anonymous GET returned HTTP 200 with the directory-index marker '{marker}' and {links} links. Listed names and contents are not retained. Directory indexing is the disclosed behaviour; whether any listed file is itself sensitive was not established here.",
        ),
        "Disable automatic directory indexing and keep only intended public assets in served directories.",
    ))
}

/// Artifacts whose identity is proven by a file signature or a stable format marker rather
/// than by a fixed path. The path suffix selects the expected format, so an application that
/// answers every path with HTML cannot match.
fn sensitive_binary(path: &str, response: &WorkflowResponse, anonymous: bool) -> Option<ResultRow> {
    if !anonymous || !(200..300).contains(&response.status) || response.body.len() > MAX_BODY {
        return None;
    }
    let route = path
        .split(['?', '#'])
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase();
    let body = response.body.as_slice();
    if body.is_empty() || media_type(response) == "text/html" {
        return None;
    }
    let text = std::str::from_utf8(body).ok();
    let extension = |suffix: &str| route.ends_with(suffix);
    let contains = |marker: &str| text.is_some_and(|text| text.contains(marker));

    // KeePass 2 database signatures (pre-release and release).
    if extension(".kdbx")
        && (body.starts_with(&[0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5])
            || body.starts_with(&[0x9A, 0xA2, 0xD9, 0x03, 0xB5, 0x4B, 0xFB, 0x67]))
    {
        return Some(row(
            "sensitive-kdbx-database",
            "Password-vault database is served from the web root",
            "high",
            "An anonymous GET returned a KeePass database signature for a .kdbx artifact. The database bytes, entries and credentials are not retained or decrypted. Serving the file is a disclosure indicator; its contents and password strength were not assessed.",
            "Remove the password-vault file from the web root, rotate every credential it protected and store vault backups offline.",
        ));
    }
    // Rotated and current web-server access logs.
    if (extension(".log") || route.contains(".log."))
        && contains("HTTP/1.")
        && (contains("GET /") || contains("POST /"))
    {
        return Some(row(
            "sensitive-access-log",
            "Web-server access log is readable without authentication",
            "high",
            "An anonymous GET returned a text artifact with a .log suffix containing HTTP request lines. Log entries, client addresses, paths and credentials are not retained. Readable logs disclose traffic metadata and may contain session material.",
            "Deny public access to log directories, move logs outside the document root and rotate any credential that may appear in them.",
        ));
    }
    if extension(".sql") && (contains("INSERT INTO") || contains("CREATE TABLE")) {
        return Some(row(
            "sensitive-sql-dump",
            "Database dump is served from the web root",
            "high",
            "An anonymous GET returned a .sql artifact containing SQL DDL/DML statements. Statement text and data values are not retained. The dump format is confirmed; whether the data is current or privileged was not tested.",
            "Remove database dumps from the web root, deny dump suffixes at the web server and rotate exposed credentials.",
        ));
    }
    if (extension(".zip") && body.starts_with(b"PK\x03\x04"))
        || ((extension(".tar.gz") || extension(".tgz")) && body.starts_with(&[0x1F, 0x8B]))
    {
        return Some(row(
            "sensitive-archive",
            "Archive file is served from the web root",
            "medium",
            "An anonymous GET returned an archive signature for a .zip/.tar.gz artifact. The archive and its members are not retained or opened. The file format is confirmed; its contents were not inspected.",
            "Remove deployment and backup archives from the web root and deny archive suffixes at the web server.",
        ));
    }
    if extension(".pem") || extension(".key") || extension(".crt") || extension(".pub") {
        if contains("-----BEGIN") && contains("PRIVATE KEY") {
            return Some(row(
                "sensitive-private-key",
                "Private key material is served from the web root",
                "high",
                "An anonymous GET returned a PEM private-key header. Key bytes are not retained. The key type is confirmed; whether it is trusted or still valid was not tested.",
                "Remove private keys from the web root, rotate the key pair and store key material outside the document root.",
            ));
        }
        if contains("-----BEGIN") && (contains("PUBLIC KEY") || contains("CERTIFICATE")) {
            return Some(observed(
                "served-public-key",
                "Public key or certificate material is served from the web root",
                "An anonymous GET returned PEM public-key or certificate text. Public keys are not secrets, but their presence can support token-forgery analysis. No token was forged or accepted.",
                "Serve public keys only from the intended well-known location and keep private material outside the document root.",
            ));
        }
        if extension(".key")
            && text.is_some_and(|text| {
                let text = text.trim();
                text.len() >= 16
                    && text
                        .bytes()
                        .all(|byte| byte.is_ascii_graphic() || byte == b'\n')
            })
        {
            return Some(row(
                "sensitive-key-artifact",
                "Key-like artifact is served from the web root",
                "medium",
                "An anonymous GET returned a non-HTML .key artifact containing printable text. The value is not retained. The path and format indicate key material; its purpose and validity were not established.",
                "Remove key artifacts from the web root and restrict access to the system that consumes them.",
            ));
        }
    }
    if (extension(".bak")
        || extension(".old")
        || extension(".save")
        || extension(".backup")
        || extension(".orig"))
        && (contains("\"dependencies\"")
            || contains("DB_PASSWORD")
            || contains("password")
            || contains("secret"))
    {
        return Some(row(
            "sensitive-backup-artifact",
            "Backup or editor copy of a configuration artifact is served",
            "medium",
            "An anonymous GET returned a .bak/.old/.save artifact containing configuration or credential-like field names. Values are not retained. The artifact format is confirmed; the validity of any value was not tested.",
            "Remove backup and editor copies from the web root, deny backup suffixes and rotate exposed configuration secrets.",
        ));
    }
    None
}

/// A response that serves the content of a file that should never be web-readable.
///
/// Two conditions must hold: the request path names a known sensitive artifact, and the body
/// carries at least one structural marker of that artifact's real format. The path allowlist is
/// deliberately narrow, and an HTML body is rejected for every artifact except key files, so a
/// single-page application that answers 200 with HTML for every path cannot match. Values are
/// never retained.
fn sensitive_file(path: &str, response: &WorkflowResponse, anonymous: bool) -> Option<ResultRow> {
    if !anonymous || !(200..300).contains(&response.status) || response.body.len() > MAX_BODY {
        return None;
    }
    let route = path.split(['?', '#']).next().unwrap_or(path);
    let lower = route.to_ascii_lowercase();
    let body = std::str::from_utf8(&response.body).ok()?;
    let media = media_type(response);
    // A generic HTML or JSON error envelope is not the artifact itself.
    if media == "text/html" && !lower.ends_with("id_rsa") && !lower.ends_with("id_dsa") {
        return None;
    }

    struct Candidate {
        label: &'static str,
        severity: &'static str,
        paths: &'static [&'static str],
        markers: &'static [&'static str],
        advice: &'static str,
    }
    const CANDIDATES: &[Candidate] = &[
        Candidate {
            label: "private key material",
            severity: "high",
            paths: &[
                "/id_rsa",
                "/id_dsa",
                "/id_ecdsa",
                "/id_ed25519",
                "/server.key",
                "/private.key",
            ],
            markers: &["-----BEGIN ", "PRIVATE KEY-----"],
            advice: "Remove key material from the web root, rotate the exposed key, and serve static content from a directory that never contains secrets.",
        },
        Candidate {
            label: "environment file",
            severity: "high",
            paths: &[
                "/.env",
                "/.env.local",
                "/.env.production",
                "/.env.backup",
                "/env.js",
            ],
            markers: &[
                "\nAPP_KEY=",
                "\nDB_PASSWORD=",
                "\nSECRET_KEY=",
                "\nAWS_SECRET_ACCESS_KEY=",
            ],
            advice: "Move environment files outside the document root, deny dot-files at the web server, and rotate any credential the file contained.",
        },
        Candidate {
            label: "Git repository metadata",
            severity: "medium",
            paths: &["/.git/config", "/.git/HEAD", "/.git/index"],
            markers: &["[core]", "repositoryformatversion"],
            advice: "Serve only the built application and deny access to version-control metadata directories such as /.git/.",
        },
        Candidate {
            label: "Subversion metadata",
            severity: "medium",
            paths: &["/.svn/entries", "/.svn/wc.db"],
            markers: &["dir\n", "svn://"],
            advice: "Deny access to /.svn/ and export a clean tree instead of a working copy.",
        },
        Candidate {
            label: "password file",
            severity: "high",
            paths: &["/.htpasswd", "/.htpasswd", "/passwd"],
            markers: &[":$apr1$", ":$2y$", ":$2a$", ":$6$"],
            advice: "Store password files outside the document root and deny access to them at the web server.",
        },
        Candidate {
            label: "cloud credential file",
            severity: "high",
            paths: &["/.aws/credentials", "/credentials"],
            markers: &["aws_access_key_id", "aws_secret_access_key"],
            advice: "Remove cloud credential files from the web root, rotate the key pair, and use instance roles instead of static keys.",
        },
        Candidate {
            label: "CMS configuration backup",
            severity: "high",
            paths: &[
                "/wp-config.php.bak",
                "/wp-config.php~",
                "/wp-config.php.old",
                "/wp-config.php.save",
                "/configuration.php.bak",
            ],
            markers: &["DB_PASSWORD", "DB_NAME"],
            advice: "Remove configuration backups from the web root, deny backup suffixes, and rotate the database credentials.",
        },
        Candidate {
            label: "Docker Compose secret",
            severity: "medium",
            paths: &["/docker-compose.yml", "/docker-compose.yaml"],
            markers: &["services:", "environment:"],
            advice: "Do not deploy compose files into the document root; keep secrets in a deployment-time secret store.",
        },
    ];

    let candidate = CANDIDATES
        .iter()
        .find(|candidate| candidate.paths.contains(&lower.as_str()))?;
    if !candidate.markers.iter().any(|marker| body.contains(marker)) {
        return None;
    }
    Some(row(
        "sensitive-file-exposure",
        &format!("Web root serves {} at a predictable path", candidate.label),
        candidate.severity,
        &format!(
            "An anonymous GET for this path returned HTTP {} with the structural markers of {}. Body content, values and identifiers are discarded, and only the artifact format was confirmed. Serving the file is a disclosure indicator; whether the values are still valid or privileged was not tested.",
            response.status, candidate.label
        ),
        candidate.advice,
    ))
}

/// Names that conventionally carry a synchronizer token in a rendered form. Matching folds
/// ASCII case and removes `_`/`-`, so `csrf-token` and `CSRF_TOKEN` are the same name.
pub(super) fn token_field(name: &str) -> bool {
    let folded: String = name
        .chars()
        .filter(|character| *character != '_' && *character != '-')
        .flat_map(char::to_lowercase)
        .collect();
    matches!(
        folded.as_str(),
        "csrf"
            | "csrftoken"
            | "xsrf"
            | "xsrftoken"
            | "token"
            | "authenticitytoken"
            | "requestverificationtoken"
            | "antiforgerytoken"
    ) || folded.ends_with("csrftoken")
}

/// Aggregate observation over the state-changing forms rendered on one page.
///
/// A missing token field is an observation, not a vulnerability: cookie-only defences,
/// SameSite policy, origin checks and framework middleware can all be present. The row reports
/// counts only and never names a form, field or value.
pub(super) fn form_token_absence(post_forms: usize, without_token: usize) -> Option<ResultRow> {
    if post_forms == 0 || without_token == 0 {
        return None;
    }
    Some(observed(
        "form-token-absence",
        "State-changing form renders without a recognized token field",
        &format!(
            "{without_token} of {post_forms} rendered POST forms on this page contain no field whose name matches a common synchronizer-token convention. Form actions, field names and values are not retained. Cookie-only protection, SameSite policy, origin checks and middleware are unassessed, so this is an inventory observation rather than a CSRF finding.",
        ),
        "Confirm how each state-changing form is protected: synchronizer token, double-submit cookie, SameSite cookie policy or origin validation. Add an explicit token where no other control exists.",
    ))
}

pub(super) fn evaluate(
    path: &str,
    response: &WorkflowResponse,
    complete: bool,
    anonymous: bool,
) -> Vec<ResultRow> {
    if !complete || !response.ambiguous.is_empty() {
        return vec![];
    }
    let mut rows = Vec::new();
    if response.status == 200
        && matches!(
            media_type(response).as_str(),
            "application/javascript" | "text/javascript"
        )
        && let Some(row) = crate::native_http_context::jsonp(path, &response.body)
    {
        rows.push(row);
    }
    if let Some(row) = missing_content_type(response) {
        rows.push(row);
    }
    if let Some(row) = password_form_get(response) {
        rows.push(row);
    }
    if let Some(row) = session_parameters_in_links(response) {
        rows.push(row);
    }
    rows.extend(resource_integrity_inventory(response));
    if let Some(row) = debug_error_page(response) {
        rows.push(row);
    }
    rows.extend(json_error_trace(response));
    if let Some(row) = version_disclosure(response) {
        rows.push(row);
    }
    if let Some(row) = cors_wildcard(response) {
        rows.push(row);
    }
    if let Some(row) = cors_null_credentials(response) {
        rows.push(row);
    }
    if let Some(row) = cors_cache_without_vary(response) {
        rows.push(row);
    }
    if let Some(row) = dangerous_methods(response) {
        rows.push(row);
    }
    if let Some(row) = directory_listing(response, anonymous) {
        rows.push(row);
    }
    if let Some(row) = sensitive_binary(path, response, anonymous) {
        rows.push(row);
    }
    if let Some(row) = sensitive_file(path, response, anonymous) {
        rows.push(row);
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn content_type_absence_is_bounded_inventory() {
        let mut r = response(200, "text/html", "fixture-secret");
        r.headers.remove("content-type");
        let rows = evaluate("/", &r, true, true);
        let found = rows
            .iter()
            .find(|row| row.id == "native-web-content-type-missing")
            .unwrap();
        assert_eq!(found.status, "observed");
        assert!(!found.evidence.contains("fixture-secret"));
        assert!(crate::protocol_checks::validate(&rows));
        assert!(!ids(&evaluate("/", &r, false, true)).contains(&"native-web-content-type-missing"));
        r.body.clear();
        assert!(!ids(&evaluate("/", &r, true, true)).contains(&"native-web-content-type-missing"));
        r.body = b"body".to_vec();
        r.status = 404;
        assert!(!ids(&evaluate("/", &r, true, true)).contains(&"native-web-content-type-missing"));
        r.status = 200;
        r.headers
            .insert("content-type".into(), "application/json".into());
        assert!(!ids(&evaluate("/", &r, true, true)).contains(&"native-web-content-type-missing"));
    }

    #[test]
    fn password_get_form_is_an_observation_without_submission() {
        let r = response(
            200,
            "text/html",
            "<form action='/private-action'><input type='password' name='private-field' value='private-value'></form>",
        );
        let rows = evaluate("/", &r, true, true);
        let found = rows
            .iter()
            .find(|row| row.id == "native-web-password-form-get")
            .unwrap();
        assert_eq!(found.status, "risk_indicator");
        assert!(!found.evidence.contains("private-"));
        assert!(crate::protocol_checks::validate(&rows));
        assert!(!ids(&evaluate("/", &r, false, true)).contains(&"native-web-password-form-get"));
        let post = response(
            200,
            "text/html",
            "<form method='post'><input type='password'></form>",
        );
        assert!(!ids(&evaluate("/", &post, true, true)).contains(&"native-web-password-form-get"));
        let text = response(200, "text/html", "<form><input type='text'></form>");
        assert!(!ids(&evaluate("/", &text, true, true)).contains(&"native-web-password-form-get"));
        let button = response(
            200,
            "text/html",
            "<form><button type='password'>go</button></form>",
        );
        assert!(
            !ids(&evaluate("/", &button, true, true)).contains(&"native-web-password-form-get")
        );
    }

    #[test]
    fn script_integrity_inventory_discards_urls_and_requires_complete_html() {
        let r = response(
            200,
            "text/html",
            "<script src='HTTPS://private.example/a.js'></script><script src='//private.example/b.js' integrity='sha384-value'></script><script src='/local.js'></script>",
        );
        let rows = evaluate("/", &r, true, true);
        let found = rows
            .iter()
            .find(|row| row.id == "native-web-script-integrity-absent")
            .unwrap();
        assert_eq!(found.status, "observed");
        assert!(found.evidence.contains("1 script"));
        assert!(!found.evidence.contains("private.example"));
        assert!(crate::protocol_checks::validate(&rows));
        assert!(
            !ids(&evaluate("/", &r, false, true)).contains(&"native-web-script-integrity-absent")
        );
        let protected = response(
            200,
            "text/html",
            "<script src='https://example.test/a.js' integrity='sha384-value'></script>",
        );
        assert!(
            !ids(&evaluate("/", &protected, true, true))
                .contains(&"native-web-script-integrity-absent")
        );
    }

    #[test]
    fn stylesheet_integrity_inventory_recognizes_rel_tokens() {
        let r = response(
            200,
            "text/html",
            "<link rel='alternate STYLESHEET' href='//private.example/a.css'><link rel='stylesheet' href='https://private.example/b.css' integrity='sha384-value'><link rel='preload' href='https://private.example/c.css'><link rel='stylesheet' href='/local.css'>",
        );
        let rows = evaluate("/", &r, true, true);
        let row = rows
            .iter()
            .find(|row| row.id == "native-web-stylesheet-integrity-absent")
            .unwrap();
        assert_eq!(row.status, "observed");
        assert!(row.evidence.contains("1 stylesheet"));
        assert!(!row.evidence.contains("private.example"));
        assert!(crate::protocol_checks::validate(&rows));
        assert!(
            !ids(&evaluate("/", &r, false, true))
                .contains(&"native-web-stylesheet-integrity-absent")
        );
    }

    #[test]
    fn meta_csp_frame_ancestors_is_independently_reported_without_policy_values() {
        let r = response(
            200,
            "text/html",
            "<meta http-equiv='Content-Security-Policy' content=\"default-src 'self'; FRAME-ANCESTORS https://private.example\">",
        );
        let rows = evaluate("/", &r, true, true);
        let found = rows
            .iter()
            .find(|row| row.id == "native-web-csp-meta-frame-ancestors")
            .unwrap();
        assert_eq!(found.status, "risk_indicator");
        assert!(!found.evidence.contains("private.example"));
        assert!(found.evidence.contains("headers or other controls"));
        assert!(crate::protocol_checks::validate(&rows));
        assert!(
            !ids(&evaluate("/", &r, false, true)).contains(&"native-web-csp-meta-frame-ancestors")
        );
        for body in [
            "<meta http-equiv='Content-Security-Policy' content=\"default-src 'self'; frame-ancestors-extra none\">",
            "<meta http-equiv='refresh' content='frame-ancestors none'>",
            "<meta http-equiv='Content-Security-Policy' content=\"script-src 'self'\">",
        ] {
            let benign = response(200, "text/html", body);
            assert!(
                !ids(&evaluate("/", &benign, true, true))
                    .contains(&"native-web-csp-meta-frame-ancestors")
            );
        }
    }

    #[test]
    fn mixed_content_requires_complete_https_html_and_discards_urls() {
        let mut r = response(
            200,
            "text/html",
            "<script src='HTTP://private.example/secret.js'></script><script src='https://safe.example/x.js'></script><script src='//safe.example/y.js'></script>",
        );
        let row = mixed_content(&r, true, true).unwrap();
        assert_eq!(row.status, "risk_indicator");
        assert!(row.evidence.contains("1 distinct"));
        assert!(!row.evidence.contains("private.example"));
        assert!(crate::protocol_checks::validate(&[row]));
        assert!(mixed_content(&r, true, false).is_none());
        assert!(mixed_content(&r, false, true).is_none());
        r.headers
            .insert("content-type".into(), "application/json".into());
        assert!(mixed_content(&r, true, true).is_none());
        let safe = response(
            200,
            "text/html",
            "<script src='https://safe.example/x.js'></script><script src='//safe.example/y.js'></script>",
        );
        assert!(mixed_content(&safe, true, true).is_none());
    }

    #[test]
    fn mixed_stylesheet_requires_https_and_a_stylesheet_link() {
        let mut r = response(
            200,
            "text/html",
            "<link rel='alternate STYLESHEET' href='HTTP://private.example/secret.css'><link rel='preload' href='http://other.example/x.css'><link rel='stylesheet' href='https://safe.example/x.css'>",
        );
        let row = mixed_stylesheet(&r, true, true).unwrap();
        assert_eq!(row.status, "risk_indicator");
        assert!(row.evidence.contains("1 stylesheet"));
        assert!(!row.evidence.contains("private.example"));
        assert!(crate::protocol_checks::validate(&[row]));
        assert!(mixed_stylesheet(&r, true, false).is_none());
        assert!(mixed_stylesheet(&r, false, true).is_none());
        r.headers
            .insert("content-type".into(), "application/json".into());
        assert!(mixed_stylesheet(&r, true, true).is_none());
    }

    #[test]
    fn jsonp_inventory_requires_exact_callback_and_complete_javascript() {
        let mut r = response(
            200,
            "application/javascript",
            "chosen({\"secret\":\"private-value\"});",
        );
        let rows = evaluate("/api?callback=chosen", &r, true, true);
        let row = rows
            .iter()
            .find(|row| row.id == "native-http-jsonp-wrapper")
            .unwrap();
        assert_eq!(row.status, "observed");
        let encoded = serde_json::to_string(&rows).unwrap();
        assert!(!encoded.contains("private-value"));
        assert!(!encoded.contains("chosen"));
        assert!(crate::protocol_checks::validate(&rows));
        assert!(
            !ids(&evaluate("/api?callback=other", &r, true, true))
                .contains(&"native-http-jsonp-wrapper")
        );
        assert!(
            !ids(&evaluate("/api?callback=chosen", &r, false, true))
                .contains(&"native-http-jsonp-wrapper")
        );
        r.headers.insert("content-type".into(), "text/html".into());
        assert!(
            !ids(&evaluate("/api?callback=chosen", &r, true, true))
                .contains(&"native-http-jsonp-wrapper")
        );
    }

    #[test]
    fn session_named_link_parameters_never_retain_values() {
        let r = response(
            200,
            "text/html",
            "<a href='/account?PHPSESSID=secret-fixture'>account</a><a href='/x?%6asessionid=other-secret#fragment'>x</a><a href='/x;JSESSIONID=path-secret/page'>path</a><a href='/x?sessionid='>empty</a><a href='/x#?sessionid=fragment'>fragment</a>",
        );
        let rows = evaluate("/", &r, true, true);
        let found = rows
            .iter()
            .find(|row| row.id == "native-web-session-parameter-in-link")
            .unwrap();
        assert_eq!(found.status, "risk_indicator");
        assert!(found.evidence.contains("3 link"));
        assert!(!serde_json::to_string(&rows).unwrap().contains("secret"));
        assert!(crate::protocol_checks::validate(&rows));
        assert!(
            !ids(&evaluate("/", &r, false, true)).contains(&"native-web-session-parameter-in-link")
        );
        let benign = response(
            200,
            "text/html",
            "<a href='/x?sid=123'>x</a><a href='/x?sessionid='>empty</a>",
        );
        assert!(
            !ids(&evaluate("/", &benign, true, true))
                .contains(&"native-web-session-parameter-in-link")
        );
    }

    fn response(status: u16, media: &str, body: &str) -> WorkflowResponse {
        WorkflowResponse {
            request_wire: Vec::new(),
            response_wire: Vec::new(),
            collected_bytes: body.len(),
            status,
            headers: BTreeMap::from([("content-type".into(), media.into())]),
            ambiguous: Default::default(),
            cookies: vec![],
            body: body.as_bytes().to_vec(),
        }
    }

    fn ids(rows: &[ResultRow]) -> Vec<&str> {
        rows.iter().map(|row| row.id.as_str()).collect()
    }

    #[test]
    fn graphql_success_status_requires_structured_frames() {
        let r = response(
            200,
            "application/graphql-response+json",
            r#"{"errors":[{"message":"error","extensions":{"stacktrace":["at Handler(a:1)","at Dispatch(b:2)"]}}]}"#,
        );
        assert_eq!(
            json_error_trace(&r).unwrap().id,
            "native-web-graphql-error-trace"
        );
        let r = response(
            200,
            "application/json",
            r#"{"errors":[{"message":"Unknown field"}]}"#,
        );
        assert!(json_error_trace(&r).is_none());
    }

    #[test]
    fn policy_uses_role_full_field_and_cache_directive() {
        let policies: Vec<super::super::field_policy::Policy> = serde_json::from_str(
            r#"[{"path":"/me","pointer":"/id","allowed_roles":["finance"],"digits":6}]"#,
        )
        .unwrap();
        let review = |role, body, cache| {
            let mut r = response(200, "application/json", body);
            r.headers
                .insert("cache-control".into(), String::from(cache));
            super::super::field_policy::evaluate(&policies, role, "/me", &r, true)
        };
        let rows = review("support", r#"{"id":"123456"}"#, "s-maxage=120");
        assert_eq!(
            ids(&rows),
            ["native-web-role-field", "native-web-personal-shared-cache"]
        );
        assert!(!serde_json::to_string(&rows).unwrap().contains("123456"));
        assert!(review("finance", r#"{"id":"123456"}"#, "private, public").is_empty());
        assert!(review("support", r#"{"id":"***456"}"#, "public").is_empty());
        assert_eq!(
            ids(&review("finance", r#"{"id":123456}"#, "public")),
            ["native-web-personal-shared-cache"]
        );
    }

    #[test]
    fn json_trace_requires_complete_error_and_multiple_frames() {
        let mut r = response(
            500,
            "application/problem+json",
            r#"{"error":{"stack":"Exception\n at internal_secret(a:1)\n at other(b:2)"}}"#,
        );
        let rows = evaluate("/", &r, true, true);
        let hit = rows
            .iter()
            .find(|r| r.id == "native-web-json-error-trace")
            .unwrap();
        assert!(
            !serde_json::to_string(hit)
                .unwrap()
                .contains("internal_secret")
        );
        assert!(json_error_trace(&response(400, "application/json", r#"{"trace":[{"className":"A","methodName":"x"},{"className":"B","methodName":"y"}]}"#)).is_some());
        assert!(
            json_error_trace(&response(
                500,
                "application/json",
                r#"{"trace":"at Single(x)"}"#
            ))
            .is_none()
        );
        assert!(!ids(&evaluate("/", &r, false, true)).contains(&"native-web-json-error-trace"));
        r.status = 200;
        assert!(json_error_trace(&r).is_none());
    }

    #[test]
    fn framework_debug_pages_require_both_markers_and_a_textual_response() {
        let spring = response(
            500,
            "text/html",
            "<html><h1>Whitelabel Error Page</h1><p>There was an unexpected error (type=Internal).</p></html>",
        );
        let rows = evaluate("/", &spring, true, true);
        assert!(ids(&rows).contains(&"native-web-debug-error-exposure"));
        assert!(crate::protocol_checks::validate(&rows));

        // One marker only: a documentation page naming the framework must not match.
        let docs = response(
            200,
            "text/html",
            "<html>Spring Boot serves a Whitelabel Error Page by default.</html>",
        );
        assert!(
            !ids(&evaluate("/", &docs, true, true)).contains(&"native-web-debug-error-exposure")
        );

        // JSON envelopes are deliberately excluded from this observation.
        let json = response(
            500,
            "application/json",
            r#"{"error":"Whitelabel Error Page","detail":"There was an unexpected error"}"#,
        );
        assert!(
            !ids(&evaluate("/", &json, true, true)).contains(&"native-web-debug-error-exposure")
        );

        // Incomplete or encoded bodies never report.
        assert!(evaluate("/", &spring, false, true).is_empty());
    }

    #[test]
    fn debug_rows_never_retain_body_values() {
        let page = response(
            500,
            "text/html",
            "<html>Server Error in '/' Application. Stack Trace: at System.Web.PrivateSecret()</html>",
        );
        let rows = evaluate("/", &page, true, true);
        let encoded = serde_json::to_string(&rows).unwrap();
        assert!(!encoded.contains("PrivateSecret"));
        assert!(!encoded.contains("Stack Trace"));
        assert!(encoded.contains("ASP.NET application error page"));
    }

    #[test]
    fn version_disclosure_requires_a_version_shaped_value() {
        let mut versioned = response(200, "text/html", "ok");
        versioned
            .headers
            .insert("server".into(), "nginx/1.25.3".into());
        let rows = evaluate("/", &versioned, true, true);
        assert!(ids(&rows).contains(&"native-web-server-version-disclosure"));
        assert!(!serde_json::to_string(&rows).unwrap().contains("1.25.3"));

        let mut bare = response(200, "text/html", "ok");
        bare.headers.insert("server".into(), "nginx".into());
        assert!(
            !ids(&evaluate("/", &bare, true, true))
                .contains(&"native-web-server-version-disclosure")
        );

        // A different header name is not treated as version inventory.
        let mut other = response(200, "text/html", "ok");
        other.headers.insert("x-custom".into(), "build/42".into());
        assert!(
            !ids(&evaluate("/", &other, true, true))
                .contains(&"native-web-server-version-disclosure")
        );
    }

    #[test]
    fn cors_wildcard_without_credentials_on_html_stays_silent() {
        let mut html = response(200, "text/html", "ok");
        html.headers
            .insert("access-control-allow-origin".into(), "*".into());
        assert!(!ids(&evaluate("/", &html, true, true)).contains(&"native-web-cors-wildcard"));

        let mut json = response(200, "application/json", "{}");
        json.headers
            .insert("access-control-allow-origin".into(), "*".into());
        let rows = evaluate("/", &json, true, true);
        assert!(ids(&rows).contains(&"native-web-cors-wildcard"));
        assert_eq!(rows[0].severity, "low");

        let mut credentialed = response(200, "application/json", "{}");
        credentialed
            .headers
            .insert("access-control-allow-origin".into(), "*".into());
        credentialed
            .headers
            .insert("access-control-allow-credentials".into(), "true".into());
        let rows = evaluate("/", &credentialed, true, true);
        assert_eq!(rows[0].severity, "medium");
        assert!(rows[0].evidence.contains("Browsers do not honour"));

        let mut explicit = response(200, "application/json", "{}");
        explicit.headers.insert(
            "access-control-allow-origin".into(),
            "https://app.example".into(),
        );
        assert!(!ids(&evaluate("/", &explicit, true, true)).contains(&"native-web-cors-wildcard"));
    }

    #[test]
    fn cors_null_credentials_is_a_bounded_passive_indicator() {
        let mut r = response(200, "application/json", "{}");
        r.headers
            .insert("access-control-allow-origin".into(), "null".into());
        r.headers
            .insert("access-control-allow-credentials".into(), "true".into());
        let rows = evaluate("/", &r, true, true);
        let finding = rows
            .iter()
            .find(|row| row.id == "native-web-cors-null-credentials")
            .unwrap();
        assert_eq!(finding.status, "risk_indicator");
        assert!(
            finding
                .evidence
                .contains("exploitability remain unassessed")
        );
        assert!(crate::protocol_checks::validate(&rows));
        assert!(
            !ids(&evaluate("/", &r, false, true)).contains(&"native-web-cors-null-credentials")
        );
        r.headers
            .insert("access-control-allow-credentials".into(), "false".into());
        assert!(!ids(&evaluate("/", &r, true, true)).contains(&"native-web-cors-null-credentials"));
        r.headers
            .insert("access-control-allow-credentials".into(), "true".into());
        r.headers.insert(
            "access-control-allow-origin".into(),
            "https://example.test".into(),
        );
        assert!(!ids(&evaluate("/", &r, true, true)).contains(&"native-web-cors-null-credentials"));
    }

    #[test]
    fn cors_shared_cache_requires_explicit_freshness_and_missing_vary_origin() {
        let mut r = response(200, "application/json", "{}");
        r.headers.insert(
            "access-control-allow-origin".into(),
            "https://private.example".into(),
        );
        r.headers
            .insert("cache-control".into(), "s-maxage=60".into());
        let rows = evaluate("/", &r, true, true);
        let found = rows
            .iter()
            .find(|row| row.id == "native-web-cors-cache-missing-vary-origin")
            .unwrap();
        assert_eq!(found.status, "risk_indicator");
        assert!(!found.evidence.contains("private.example"));
        assert!(crate::protocol_checks::validate(&rows));
        for vary in ["Origin", "Accept-Encoding, origin", "*"] {
            r.headers.insert("vary".into(), vary.into());
            assert!(
                !ids(&evaluate("/", &r, true, true))
                    .contains(&"native-web-cors-cache-missing-vary-origin")
            );
        }
        r.headers.remove("vary");
        for policy in ["private, max-age=60", "no-store", "max-age=0", ""] {
            r.headers.insert("cache-control".into(), policy.into());
            assert!(
                !ids(&evaluate("/", &r, true, true))
                    .contains(&"native-web-cors-cache-missing-vary-origin")
            );
        }
        r.headers.insert("cache-control".into(), "public".into());
        for origin in [
            "*",
            "https://",
            "https://example.test/path",
            "https://user@example.test",
        ] {
            r.headers
                .insert("access-control-allow-origin".into(), origin.into());
            assert!(
                !ids(&evaluate("/", &r, true, true))
                    .contains(&"native-web-cors-cache-missing-vary-origin")
            );
        }
        r.headers.insert(
            "access-control-allow-origin".into(),
            "https://private.example".into(),
        );
        assert!(
            !ids(&evaluate("/", &r, false, true))
                .contains(&"native-web-cors-cache-missing-vary-origin")
        );
    }

    #[test]
    fn advertised_methods_require_an_error_status_and_stay_observations() {
        let mut allowed = response(405, "text/plain", "method not allowed");
        allowed
            .headers
            .insert("allow".into(), "GET, HEAD, PUT, TRACE".into());
        let rows = evaluate("/", &allowed, true, true);
        let row = rows
            .iter()
            .find(|row| row.id == "native-web-advertised-dangerous-methods")
            .expect("observation");
        assert_eq!(row.status, "observed");
        assert_eq!(row.severity, "info");
        assert!(row.evidence.contains("no listed method was sent"));

        let mut ok = response(200, "text/plain", "ok");
        ok.headers.insert("allow".into(), "PUT".into());
        assert!(
            !ids(&evaluate("/", &ok, true, true))
                .contains(&"native-web-advertised-dangerous-methods")
        );

        let mut safe = response(405, "text/plain", "method not allowed");
        safe.headers.insert("allow".into(), "GET, HEAD".into());
        assert!(
            !ids(&evaluate("/", &safe, true, true))
                .contains(&"native-web-advertised-dangerous-methods")
        );
        safe.headers
            .insert("access-control-allow-methods".into(), "GET, PATCH".into());
        let rows = evaluate("/", &safe, true, true);
        let row = rows
            .iter()
            .find(|row| row.id == "native-web-advertised-dangerous-methods")
            .expect("CORS method advertisement must also be inspected");
        assert!(row.evidence.contains("PATCH"));
        assert_eq!(row.status, "observed");
    }

    #[test]
    fn form_token_names_fold_case_and_separators() {
        for name in [
            "csrf",
            "CSRF_TOKEN",
            "csrf-token",
            "_csrf",
            "XSRF-TOKEN",
            "_token",
            "authenticity_token",
            "__RequestVerificationToken",
        ] {
            assert!(token_field(name), "{name} must be recognized");
        }
        for name in [
            "username",
            "email",
            "submit",
            "next",
            "nonce_value",
            "captcha",
        ] {
            assert!(!token_field(name), "{name} must not be recognized");
        }
    }

    #[test]
    fn form_token_absence_counts_only_and_never_names_fields() {
        assert!(form_token_absence(0, 0).is_none());
        assert!(form_token_absence(2, 0).is_none());
        let row = form_token_absence(3, 2).expect("observation");
        assert_eq!(row.status, "observed");
        assert_eq!(row.severity, "info");
        assert!(row.evidence.contains("2 of 3"));
        assert!(row.evidence.contains("rather than a CSRF finding"));
        let page = response(200, "text/html", "ok");
        let rows = evaluate("/", &page, true, true);
        assert!(crate::protocol_checks::validate(&rows));
    }

    #[test]
    fn sensitive_files_require_both_a_known_path_and_real_format_markers() {
        let env = response(
            200,
            "text/plain",
            "APP_NAME=fixture\nAPP_KEY=base64:private-fixture-value\nDB_PASSWORD=hunter2\n",
        );
        let rows = evaluate("/.env", &env, true, true);
        let row = rows
            .iter()
            .find(|row| row.id == "native-web-sensitive-file-exposure")
            .expect("environment file");
        assert_eq!(row.severity, "high");
        let encoded = serde_json::to_string(&rows).unwrap();
        assert!(!encoded.contains("private-fixture-value"));
        assert!(!encoded.contains("hunter2"));
        assert!(crate::protocol_checks::validate(&rows));

        // A single-page application answering HTML for every path must not match.
        let spa = response(200, "text/html", "<html><div id=app></div></html>");
        assert!(
            evaluate("/.env", &spa, true, true)
                .iter()
                .all(|row| row.id != "native-web-sensitive-file-exposure")
        );

        // Known path with the wrong body format (a generic 200 page) must not match.
        let decoy = response(200, "text/plain", "Welcome to our site");
        assert!(
            evaluate("/.env", &decoy, true, true)
                .iter()
                .all(|row| row.id != "native-web-sensitive-file-exposure")
        );

        // Unknown path with real-looking content is out of scope.
        assert!(
            evaluate("/notes.txt", &env, true, true)
                .iter()
                .all(|row| row.id != "native-web-sensitive-file-exposure")
        );

        // Authenticated and incomplete responses never assert public exposure.
        assert!(
            evaluate("/.env", &env, true, false)
                .iter()
                .all(|row| row.id != "native-web-sensitive-file-exposure")
        );
        assert!(
            evaluate("/.env", &env, false, true)
                .iter()
                .all(|row| row.id != "native-web-sensitive-file-exposure")
        );

        let git = response(
            200,
            "text/plain",
            "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n",
        );
        let rows = evaluate("/.git/config", &git, true, true);
        assert!(
            rows.iter()
                .any(|row| row.id == "native-web-sensitive-file-exposure"
                    && row.severity == "medium")
        );

        let key = response(
            200,
            "application/octet-stream",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nfixture-body\n-----END OPENSSH PRIVATE KEY-----\n",
        );
        let rows = evaluate("/id_rsa", &key, true, true);
        let row = rows
            .iter()
            .find(|row| row.id == "native-web-sensitive-file-exposure")
            .expect("private key");
        assert_eq!(row.severity, "high");
        assert!(
            !serde_json::to_string(&rows)
                .unwrap()
                .contains("fixture-body")
        );
    }

    #[test]
    fn directory_indexes_require_a_listing_marker_and_entries() {
        for body in [
            "<html><head><title>Index of /files</title></head><body><a href=\"../\">..</a><a href=\"a.txt\">a</a></body></html>",
            "<html><head><title>listing directory /ftp/</title></head><body><a href=\".\">~</a><a href=\"x.bin\">x</a><a href=\"y.bin\">y</a></body></html>",
        ] {
            let rows = evaluate("/ftp/", &response(200, "text/html", body), true, true);
            let row = rows
                .iter()
                .find(|row| row.id == "native-web-directory-listing")
                .expect("directory listing");
            assert_eq!(row.severity, "medium");
        }
        let page = response(
            200,
            "text/html",
            "<html><title>Shop</title><a href=\"/a\">a</a><a href=\"/b\">b</a></html>",
        );
        assert!(
            evaluate("/", &page, true, true)
                .iter()
                .all(|row| row.id != "native-web-directory-listing")
        );
        assert!(
            evaluate("/ftp/", &page, false, true)
                .iter()
                .all(|row| row.id != "native-web-directory-listing")
        );
    }

    #[test]
    fn binary_artifacts_need_a_matching_signature_or_format() {
        let mut vault = response(200, "application/octet-stream", "");
        vault.body = vec![0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5, 0, 0];
        assert!(
            evaluate("/ftp/incident.kdbx", &vault, true, true)
                .iter()
                .any(|row| row.id == "native-web-sensitive-kdbx-database")
        );
        // The same bytes under an unrelated suffix are not claimed.
        assert!(
            evaluate("/ftp/incident.bin", &vault, true, true)
                .iter()
                .all(|row| row.id != "native-web-sensitive-kdbx-database")
        );

        let mut log = response(
            200,
            "text/plain",
            "127.0.0.1 - - [06/Nov/2026] \"GET /rest/products HTTP/1.1\" 200 10\n",
        );
        log.headers
            .insert("content-type".into(), "text/plain".into());
        assert!(
            evaluate("/support/logs/access.log", &log, true, true)
                .iter()
                .any(|row| row.id == "native-web-sensitive-access-log")
        );
        assert!(
            evaluate("/support/logs/access.log", &log, false, true)
                .iter()
                .all(|row| row.id != "native-web-sensitive-access-log")
        );

        let sql = response(200, "text/plain", "CREATE TABLE users (id INT);\n");
        assert!(
            evaluate("/backup/db.sql", &sql, true, true)
                .iter()
                .any(|row| row.id == "native-web-sensitive-sql-dump")
        );

        let key = response(200, "text/plain", "PRIVATE_FIXTURE_KEY_TEXT_0123456789\n");
        let rows = evaluate("/keys/premium.key", &key, true, true);
        let row = rows
            .iter()
            .find(|row| row.id == "native-web-sensitive-key-artifact")
            .expect("key artifact");
        assert_eq!(row.severity, "medium");
        assert!(
            !serde_json::to_string(&rows)
                .unwrap()
                .contains("PRIVATE_FIXTURE")
        );
    }

    #[test]
    fn every_row_respects_the_shared_result_bounds() {
        let mut combined = response(
            500,
            "text/html",
            "<html>Whitelabel Error Page There was an unexpected error Fatal error: x.php on line 3</html>",
        );
        combined
            .headers
            .insert("server".into(), "Apache/2.4.58".into());
        combined
            .headers
            .insert("access-control-allow-origin".into(), "*".into());
        combined
            .headers
            .insert("access-control-allow-credentials".into(), "true".into());
        combined
            .headers
            .insert("allow".into(), "GET, PUT, DELETE".into());
        let rows = evaluate("/", &combined, true, true);
        assert_eq!(rows.len(), 4);
        assert!(crate::protocol_checks::validate(&rows));
        let encoded = serde_json::to_string(&rows).unwrap();
        assert!(!encoded.contains("2.4.58"));
        assert!(!encoded.contains("x.php"));
    }
}
