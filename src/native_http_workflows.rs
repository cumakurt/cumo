// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded read-only HTTP discovery workflows; all responses remain pinned to one peer.
use crate::{
    native_http::WorkflowResponse as Response,
    native_wire::{Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

struct Probes<'a, 'b> {
    endpoint: Endpoint<'a>,
    deadline: Instant,
    requests: usize,
    bytes: usize,
    active: &'b mut dyn FnMut() -> bool,
}
impl Probes<'_, '_> {
    fn fetch(&mut self, path: &str, method: &str) -> Result<Response, Error> {
        if self.requests >= 48 || self.bytes >= 512 * 1024 {
            return Err(Error::ByteLimit);
        }
        self.requests += 1;
        let response = crate::native_http::workflow_resource(
            self.endpoint,
            path,
            method,
            self.deadline,
            self.active,
        )?;
        self.bytes += response.body.len();
        if self.bytes > 512 * 1024 {
            return Err(Error::ByteLimit);
        }
        Ok(response)
    }
}
fn row(id: &str, title: &str, evidence: &str) -> ResultRow {
    ResultRow {id:id.into(),title:title.into(),status:"not_assessed".into(),severity:"info".into(),evidence:evidence.into(),recommendation:"Verify observed response behavior against the intended application and access policy; no credential, write or external target was used".into(),..Default::default()}
}
fn note(row: &mut ResultRow, key: &str, value: String) {
    let values = row.details.entry(key.into()).or_default();
    if values.len() < 16 {
        let mut value = value;
        while value.len() > 500 {
            value.pop();
        }
        values.push(value);
    }
}
fn observed(row: &mut ResultRow, risk: bool) {
    if row.status != "risk_indicator" {
        row.status = if risk { "risk_indicator" } else { "observed" }.into();
    }
    if risk {
        row.severity = "low".into();
    }
}
fn header<'a>(response: &'a Response, name: &str) -> Option<&'a str> {
    if response.ambiguous.contains(name) {
        return None;
    }
    response.headers.get(name).map(String::as_str)
}
fn mime(response: &Response) -> Option<&str> {
    header(response, "content-type")?
        .split(';')
        .next()
        .map(str::trim)
}
fn differs(response: &Response, negative: &Response) -> bool {
    response.status == 200 && !response.body.is_empty() && response.body != negative.body
}
fn safe_path(path: &str) -> bool {
    super::validate_paths(&[path.into()]).is_ok()
}
fn relative(base: &str, href: &str) -> Option<String> {
    if href.is_empty() || href.contains(['?', '#', ':', '\\']) || href.starts_with("//") {
        return None;
    }
    let path = if href.starts_with('/') {
        href.into()
    } else {
        format!(
            "{}{href}",
            base.rsplit_once('/')
                .map_or("/", |(dir, _)| if dir.is_empty() {
                    "/"
                } else {
                    &base[..dir.len() + 1]
                })
        )
    };
    safe_path(&path).then_some(path)
}
fn redirect(endpoint: Endpoint<'_>, path: &str, location: &str) -> Option<String> {
    if location.starts_with("http://") || location.starts_with("https://") {
        let target = crate::targets::Target::parse(location).ok()?;
        let scheme = if endpoint.tls { "https" } else { "http" };
        if target.host != endpoint.host
            || target.scheme.as_deref() != Some(scheme)
            || target.port.unwrap_or(if endpoint.tls { 443 } else { 80 }) != endpoint.address.port()
        {
            return None;
        }
        safe_path(&target.path).then_some(target.path)
    } else {
        relative(path, location)
    }
}
fn title(body: &[u8]) -> Option<String> {
    let html = std::str::from_utf8(body).ok()?;
    if html.len() > 32768 {
        return None;
    }
    let lower = html.to_ascii_lowercase();
    let mut at = 0;
    let mut found = None;
    while let Some(next) = lower[at..].find('<') {
        at += next;
        if lower[at..].starts_with("<!--") {
            at += lower[at + 4..].find("-->")? + 7;
            continue;
        }
        let end = at + 1 + crate::native_html::end_tag(&html[at + 1..])?;
        let tag = lower[at + 1..end].split_ascii_whitespace().next()?;
        if matches!(
            tag,
            "script" | "style" | "textarea" | "template" | "noscript"
        ) {
            let marker = format!("</{tag}>");
            at = end + 1;
            at += lower[at..].find(&marker)? + marker.len();
            continue;
        }
        if tag == "title" {
            let close = end + 1 + lower[end + 1..].find("</title>")?;
            if found.is_some() || html[end + 1..close].contains('<') {
                return None;
            }
            let (_, headings) = crate::native_html::text_metadata(&html[at..close + 8])?;
            found = headings.first().cloned();
            at = close + 8;
        } else {
            at = end + 1;
        }
    }
    found
}
fn title_flow(
    p: &mut Probes<'_, '_>,
    seed: &str,
    initial: Option<Response>,
) -> (ResultRow, Option<Response>, String) {
    let mut row = row(
        "native-http-title-workflow",
        "HTTP document title and same-origin redirects",
        "A selected GET follows at most three same-origin same-scheme redirects on the original pinned peer. Loops, queries, ambiguous locations, cross-origin destinations and unsupported HTML remain unassessed; scripts and resource links are not executed. Only the title and redirect count are retained.",
    );
    let mut path = seed.to_owned();
    let mut seen = BTreeSet::new();
    let mut response = initial;
    for hops in 0..=3 {
        if !seen.insert(path.clone()) {
            break;
        }
        let current = match response
            .take()
            .map(Ok)
            .unwrap_or_else(|| p.fetch(&path, "GET"))
        {
            Ok(r) => r,
            Err(_) => break,
        };
        if current.status == 200 {
            observed(&mut row, false);
            if mime(&current).is_some_and(|m| m.eq_ignore_ascii_case("text/html")) {
                if let Some(title) = title(&current.body) {
                    note(&mut row, "Document title", title);
                } else {
                    note(
                        &mut row,
                        "Title assessment",
                        "No single supported nonempty title in the complete HTML response".into(),
                    );
                }
            } else {
                note(
                    &mut row,
                    "Title assessment",
                    "The response was not an unambiguous HTML document".into(),
                );
            }
            note(&mut row, "Same-origin redirects followed", hops.to_string());
            return (row, Some(current), path);
        }
        if !matches!(current.status, 301 | 302 | 303 | 307 | 308) || hops == 3 {
            break;
        }
        let Some(next) = header(&current, "location").and_then(|l| redirect(p.endpoint, &path, l))
        else {
            break;
        };
        path = next;
    }
    note(&mut row,"Title assessment","Stopped at a redirect boundary, incomplete response or unsupported status; no outside connection".into());
    (row, None, path)
}
fn cookies(response: &Response) -> ResultRow {
    let mut row = row(
        "native-http-cookie-policy",
        "Cookie protection attribute assessment",
        "Set-Cookie protection attributes are assessed individually on the selected unauthenticated response, without retaining names or values. Missing/invalid SameSite, duplicate protection attributes and SameSite=None without Secure are counted. Application sensitivity and authenticated cookie coverage require independent review.",
    );
    if response.cookies.is_empty() {
        observed(&mut row, false);
        note(
            &mut row,
            "Cookies",
            "No Set-Cookie on this response; authenticated coverage unassessed".into(),
        );
        return row;
    }
    let (mut secure, mut http, mut same, mut none, mut duplicates) = (0, 0, 0, 0, 0);
    for cookie in &response.cookies {
        let mut attrs = BTreeMap::<String, Vec<String>>::new();
        for part in cookie.split(';').skip(1) {
            let (k, v) = part.trim().split_once('=').unwrap_or((part.trim(), ""));
            attrs
                .entry(k.trim().to_ascii_lowercase())
                .or_default()
                .push(v.trim().into());
        }
        let flag = |name: &str| {
            attrs
                .get(name)
                .is_some_and(|v| v.len() == 1 && v[0].is_empty())
        };
        secure += usize::from(!flag("secure"));
        http += usize::from(!flag("httponly"));
        let valid = attrs
            .get("samesite")
            .filter(|v| v.len() == 1)
            .and_then(|v| v.first());
        same += usize::from(!valid.is_some_and(|v| {
            ["strict", "lax", "none"]
                .iter()
                .any(|x| v.eq_ignore_ascii_case(x))
        }));
        none +=
            usize::from(valid.is_some_and(|v| v.eq_ignore_ascii_case("none")) && !flag("secure"));
        duplicates += usize::from(
            ["secure", "httponly", "samesite"]
                .iter()
                .any(|k| attrs.get(*k).is_some_and(|v| v.len() > 1)),
        );
    }
    observed(&mut row, secure + http + same + none + duplicates > 0);
    note(
        &mut row,
        "Attribute counts",
        format!(
            "{} cookies; {secure} missing/invalid Secure; {http} missing/invalid HttpOnly; {same} missing/invalid SameSite; {none} insecure None; {duplicates} ambiguous protection attributes",
            response.cookies.len()
        ),
    );
    row
}
fn csp_nonce_or_hash(token: &str) -> bool {
    let Some(value) = token.strip_prefix("'").and_then(|v| v.strip_suffix("'")) else {
        return false;
    };
    let (encoded, required) = if let Some(v) = value.strip_prefix("nonce-") {
        (v, None)
    } else if let Some(v) = value.strip_prefix("sha256-") {
        (v, Some(32))
    } else if let Some(v) = value.strip_prefix("sha384-") {
        (v, Some(48))
    } else if let Some(v) = value.strip_prefix("sha512-") {
        (v, Some(64))
    } else {
        return false;
    };
    let raw = encoded.trim_end_matches('=');
    if raw.is_empty()
        || encoded.len() > 256
        || encoded.len() - raw.len() > 2
        || raw.len() % 4 == 1
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/-_".contains(&b))
        || (raw.len() != encoded.len() && encoded.len() % 4 != 0)
    {
        return false;
    }
    let normalized = raw.replace('-', "+").replace('_', "/");
    crate::digest::base64_decode(&normalized)
        .is_some_and(|bytes| required.map_or(!bytes.is_empty(), |length| bytes.len() == length))
}
fn policies(response: &Response, tls: bool) -> ResultRow {
    let mut row = row(
        "native-http-security-policy",
        "HTTP security policy semantics",
        "Bounded syntax and selected security semantics of HSTS, CSP, X-Frame-Options, nosniff, Referrer-Policy and Permissions-Policy are evaluated. Missing response headers are inventory gaps, not proof of vulnerability. CSP enforcement, browser behavior and whole-application coverage are not simulated.",
    );
    observed(&mut row, false);
    for name in [
        "strict-transport-security",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
    ] {
        if response.ambiguous.contains(name) {
            observed(&mut row, true);
            note(
                &mut row,
                "Policy assessment",
                format!("{name}: ambiguous repeated header; not validated"),
            );
            continue;
        }
        let Some(value) = header(response, name) else {
            note(
                &mut row,
                "Policy assessment",
                format!("{name}: not observed"),
            );
            continue;
        };
        let (valid, weak, summary) = match name {
            "strict-transport-security" => {
                let mut fields = BTreeMap::new();
                let mut duplicate = false;
                for part in value.split(';') {
                    let (k, v) = part.trim().split_once('=').unwrap_or((part.trim(), ""));
                    duplicate |= fields
                        .insert(k.to_ascii_lowercase(), v.trim_matches('"'))
                        .is_some();
                }
                let age = fields
                    .get("max-age")
                    .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
                    .and_then(|v| v.parse::<u64>().ok());
                (
                    !duplicate && age.is_some(),
                    tls && age == Some(0),
                    format!(
                        "max-age {}; includeSubDomains {}; HTTPS {}",
                        age.map_or("invalid".into(), |v| v.to_string()),
                        fields.contains_key("includesubdomains"),
                        tls
                    ),
                )
            }
            "content-security-policy" => {
                let mut directives = BTreeMap::new();
                let mut duplicate = false;
                for part in value.split(';').filter(|p| !p.trim().is_empty()) {
                    let mut tokens = part.split_ascii_whitespace();
                    let key = tokens.next().unwrap_or("");
                    duplicate |= directives
                        .insert(key.to_ascii_lowercase(), tokens.collect::<Vec<_>>())
                        .is_some();
                }
                let sources = directives
                    .get("script-src")
                    .or_else(|| directives.get("default-src"));
                let nonce_hash = sources.is_some_and(|v| v.iter().any(|s| csp_nonce_or_hash(s)));
                let strict_dynamic =
                    nonce_hash && sources.is_some_and(|v| v.contains(&"'strict-dynamic'"));
                let weak = sources.is_some_and(|v| {
                    v.iter().any(|x| match *x {
                        "'unsafe-eval'" => true,
                        "'unsafe-inline'" => !nonce_hash,
                        "*" | "data:" => !strict_dynamic,
                        _ => false,
                    })
                });
                (
                    !duplicate && !directives.is_empty(),
                    weak,
                    format!(
                        "{} directives; script fallback {}; frame-ancestors {}; object-src {}; unsafe script sources {}; nonce/hash gate {}; nonce/hash matching and additional script scopes unassessed",
                        directives.len(),
                        sources.is_some(),
                        directives.contains_key("frame-ancestors"),
                        directives.contains_key("object-src"),
                        weak,
                        nonce_hash
                    ),
                )
            }
            "x-frame-options" => (
                ["deny", "sameorigin"]
                    .iter()
                    .any(|v| value.eq_ignore_ascii_case(v)),
                false,
                "DENY/SAMEORIGIN validation".into(),
            ),
            "x-content-type-options" => (
                value.eq_ignore_ascii_case("nosniff"),
                false,
                "nosniff validation".into(),
            ),
            "referrer-policy" => {
                let last = value.rsplit(',').next().unwrap_or("").trim();
                (
                    [
                        "no-referrer",
                        "no-referrer-when-downgrade",
                        "origin",
                        "origin-when-cross-origin",
                        "same-origin",
                        "strict-origin",
                        "strict-origin-when-cross-origin",
                        "unsafe-url",
                    ]
                    .contains(&last),
                    last == "unsafe-url",
                    "last advertised policy token evaluated".into(),
                )
            }
            _ => {
                let fields = value.split(',').collect::<Vec<_>>();
                let valid = fields.len() <= 64
                    && fields.iter().all(|f| {
                        f.trim().split_once('=').is_some_and(|(k, v)| {
                            !k.is_empty()
                                && k.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
                                && (v.trim() == "*"
                                    || (v.trim().starts_with('(') && v.trim().ends_with(')')))
                        })
                    });
                (
                    valid,
                    value.split(',').any(|f| f.trim().ends_with("=*")),
                    format!(
                        "{} feature declarations; wildcard grants assessed",
                        fields.len()
                    ),
                )
            }
        };
        if !valid || weak {
            observed(&mut row, true);
        }
        note(
            &mut row,
            "Policy assessment",
            format!(
                "{name}: {}; {summary}",
                if !valid {
                    "invalid/unsupported"
                } else if weak {
                    "explicit broad/disabled policy"
                } else {
                    "supported selected semantics"
                }
            ),
        );
    }
    row
}
fn cors(p: &mut Probes<'_, '_>, path: &str) -> ResultRow {
    let mut row = row(
        "native-http-cors-policy",
        "Multi-origin CORS response policy",
        "Two distinct reserved diagnostic origins and one GET/metadata-header OPTIONS preflight are compared at the same path. Origin reflection, wildcard grants, credential compatibility and Vary: Origin are projected without retaining content or cookies. Browser access to authenticated private data is not established.",
    );
    let a = p.fetch(path, "GET-origin");
    let b = p.fetch(path, "GET-alternate-origin");
    if let Ok(preflight) = p.fetch(path, "OPTIONS-origin") {
        let methods = header(&preflight, "access-control-allow-methods")
            .is_some_and(|m| m.split(',').any(|m| m.trim() == "GET"));
        let metadata = header(&preflight, "access-control-allow-headers").is_some_and(|h| {
            h.split(',')
                .any(|h| h.trim().eq_ignore_ascii_case("x-cumo-metadata") || h.trim() == "*")
        });
        note(
            &mut row,
            "Read-only preflight",
            format!(
                "HTTP {}; GET grant {methods}; metadata-header grant {metadata}; no advertised method executed",
                preflight.status
            ),
        );
    }
    let (Ok(a), Ok(b)) = (a, b) else {
        return row;
    };
    observed(&mut row, false);
    let grant = |r: &Response, origin: &str| {
        header(r, "access-control-allow-origin").is_some_and(|v| v == origin || v == "*")
    };
    let reflected = header(&a, "access-control-allow-origin") == Some("https://cumo.invalid")
        && header(&b, "access-control-allow-origin") == Some("https://cumo-alternate.invalid");
    let credentials = [&a, &b]
        .iter()
        .any(|r| header(r, "access-control-allow-credentials") == Some("true"));
    let wildcard = [&a, &b]
        .iter()
        .any(|r| header(r, "access-control-allow-origin") == Some("*"));
    let vary = [&a, &b].iter().all(|r| {
        header(r, "vary").is_some_and(|v| {
            v.split(',')
                .any(|p| p.trim().eq_ignore_ascii_case("origin"))
        })
    });
    observed(&mut row, (reflected || wildcard) && credentials);
    note(
        &mut row,
        "CORS comparison",
        format!(
            "statuses {}/{}; grants {}/{}; arbitrary origin reflection {reflected}; credentials {credentials}; wildcard {wildcard}; Vary Origin both {vary}",
            a.status,
            b.status,
            grant(&a, "https://cumo.invalid"),
            grant(&b, "https://cumo-alternate.invalid")
        ),
    );
    row
}
fn policy_xml(body: &[u8]) -> Option<(usize, usize)> {
    if body.len() > 32768 {
        return None;
    }
    let root = crate::native_xml::parse(body)?;
    if !root.uri.is_empty() {
        return None;
    }
    let attr = |node: &crate::native_xml::Element, name: &str| {
        node.attributes.get(&(String::new(), name.into())).cloned()
    };
    let mut grants = 0;
    let mut broad = 0;
    if root.name == "cross-domain-policy" {
        for child in &root.children {
            if !child.uri.is_empty() {
                return None;
            }
            if matches!(
                child.name.as_str(),
                "allow-access-from" | "allow-http-request-headers-from"
            ) {
                let domain = attr(child, "domain")?;
                if domain.len() > 253 || domain.is_empty() {
                    return None;
                }
                grants += 1;
                broad += usize::from(
                    domain == "*"
                        || domain.starts_with("*.")
                        || attr(child, "secure").as_deref() == Some("false"),
                );
            }
        }
    } else if root.name == "access-policy" {
        for policy in root
            .children
            .iter()
            .filter(|n| n.name == "cross-domain-access")
            .flat_map(|n| &n.children)
            .filter(|n| n.name == "policy")
        {
            for allow in policy.children.iter().filter(|n| n.name == "allow-from") {
                for domain in allow.children.iter().filter(|n| n.name == "domain") {
                    let uri = attr(domain, "uri")?;
                    grants += 1;
                    broad += usize::from(uri == "*" || uri.contains("://*"));
                }
            }
        }
    } else {
        return None;
    }
    Some((grants, broad))
}
fn crossdomain(p: &mut Probes<'_, '_>) -> ResultRow {
    let mut row = row(
        "native-http-crossdomain-policy",
        "Legacy cross-domain policy semantics",
        "Complete XML at crossdomain.xml and clientaccesspolicy.xml is parsed without DTD/entity expansion. Only actual grant elements are assessed; comments and text mentioning wildcards do not count. Domain wildcard/insecure grants are indicators, not verified browser access.",
    );
    for path in ["/crossdomain.xml", "/clientaccesspolicy.xml"] {
        if let Ok(r) = p.fetch(path, "GET")
            && r.status == 200
            && let Some((grants, broad)) = policy_xml(&r.body)
        {
            observed(&mut row, broad > 0);
            note(
                &mut row,
                "Policy grants",
                format!("{path}: {grants} grants; {broad} broad/insecure"),
            );
        }
    }
    row
}
fn fingerprints(body: &[u8]) -> BTreeSet<&'static str> {
    let lower = String::from_utf8_lossy(body).to_ascii_lowercase();
    let mut found = BTreeSet::new();
    for (name, a, b) in [
        ("WordPress", "wp-submit", "user_login"),
        ("phpMyAdmin", "phpmyadmin", "pma_username"),
        ("Jenkins", "jenkins", "j_username"),
        ("Tomcat Manager", "tomcat", "manager application"),
    ] {
        if lower.contains(a) && lower.contains(b) {
            found.insert(name);
        }
    }
    found
}
fn enum_apps(p: &mut Probes<'_, '_>, negative: Option<&Response>) -> ResultRow {
    let mut row = row(
        "native-http-application-enum",
        "Controlled application directory enumeration",
        "Four generated application endpoints require two independent content markers and a distinct complete missing-path control. Catch-all content with the same application fingerprint is rejected. This is a bounded fingerprint subset, not exhaustive version or vulnerability detection.",
    );
    let Some(negative) = negative else {
        return row;
    };
    let control = fingerprints(&negative.body);
    for path in [
        "/wp-login.php",
        "/phpmyadmin/",
        "/jenkins/login",
        "/manager/html",
    ] {
        if let Ok(r) = p.fetch(path, "GET") {
            observed(&mut row, false);
            note(
                &mut row,
                "Application response outcomes",
                format!(
                    "{path}: HTTP {}; control HTTP {}",
                    r.status, negative.status
                ),
            );
            if !differs(&r, negative) {
                continue;
            }
            for name in fingerprints(&r.body).difference(&control) {
                observed(&mut row, false);
                note(
                    &mut row,
                    "Matched application endpoints",
                    format!("{path}: {name}; two content markers; negative control differs"),
                );
            }
        }
    }
    row
}
fn backups(
    p: &mut Probes<'_, '_>,
    seed: &str,
    source: Option<&Response>,
    nonce: &str,
) -> ResultRow {
    let mut row = row(
        "native-http-backup-discovery",
        "Linked-file backup discovery",
        "A selected HTML document supplies at most two same-origin inert file links. Source files and bounded .bak/~/.old variants are compared with a same-directory missing-backup control. A duplicate nontrivial source body or source/configuration format is required; HTTP 200 alone is insufficient. No archive extraction, recursion or secret content is retained.",
    );
    let Some(source) = source else {
        return row;
    };
    let mut sources = Vec::new();
    if seed.rsplit('/').next().is_some_and(|s| s.contains('.')) {
        sources.push(seed.into());
    }
    if mime(source).is_some_and(|m| m.eq_ignore_ascii_case("text/html"))
        && let Ok(html) = std::str::from_utf8(&source.body)
        && let Some((links, _)) = crate::native_html::link_advertisements(html)
    {
        for href in links {
            if sources.len() >= 2 {
                break;
            }
            if let Some(path) = relative(seed, &href)
                && path.rsplit('/').next().is_some_and(|s| s.contains('.'))
                && !sources.contains(&path)
            {
                sources.push(path);
            }
        }
    }
    for path in sources {
        let original = if path == seed {
            None
        } else {
            p.fetch(&path, "GET").ok()
        };
        let original = if path == seed {
            source
        } else if let Some(r) = original.as_ref() {
            r
        } else {
            continue;
        };
        if original.status != 200 || original.body.len() < 32 {
            continue;
        }
        let dir = path.rsplit_once('/').map_or("", |(d, _)| d);
        let Ok(control) = p.fetch(&format!("{dir}/.cumo-missing-{nonce}.bak"), "GET") else {
            continue;
        };
        let stem = path.rsplit_once('.').map_or(path.as_str(), |(s, _)| s);
        let variants = [
            format!("{stem}.bak"),
            format!("{path}~"),
            format!("{path}.old"),
        ];
        for candidate in variants {
            if !safe_path(&candidate) {
                continue;
            }
            if let Ok(r) = p.fetch(&candidate, "GET")
                && differs(&r, &control)
                && r.body.len() >= 32
            {
                let duplicate = r.body == original.body;
                let shape = |b: &[u8]| {
                    b.starts_with(b"<?php") || b.starts_with(b"<%@") || super::config(b).is_some()
                };
                let source_code = shape(&r.body) && !shape(&control.body);
                if duplicate || source_code {
                    observed(&mut row, true);
                    note(
                        &mut row,
                        "Source-related backup candidates",
                        format!(
                            "{candidate}: {}; selected/discovered source relation validated; content discarded",
                            if duplicate {
                                "exact source duplicate"
                            } else {
                                "source/configuration format"
                            }
                        ),
                    );
                }
            }
        }
    }
    row
}
fn userdirs(p: &mut Probes<'_, '_>, paths: &[String], nonce: &str) -> ResultRow {
    let mut row = row(
        "native-http-userdir-enumeration",
        "Controlled user-directory enumeration",
        "At most eight operator-selected /~name candidates, or four fixed common names, are compared with a generated nonexistent-user control using complete GET status, body and media type. Catch-all and matching login/error responses are suppressed. Distinct strict directory-listing responses are candidates, not proof of a system account; usernames and bodies are not persisted.",
    );
    let configured = paths
        .iter()
        .filter(|p| super::userdir(p))
        .take(8)
        .cloned()
        .collect::<Vec<_>>();
    let candidates = if configured.is_empty() {
        ["/~root/", "/~admin/", "/~test/", "/~guest/"]
            .map(String::from)
            .to_vec()
    } else {
        configured
    };
    let control_path = format!("/~cumo_absent_{nonce}/");
    let Ok(control) = p.fetch(&control_path, "GET") else {
        return row;
    };
    let control_lists = std::str::from_utf8(&control.body)
        .ok()
        .and_then(|h| crate::native_html::directory_links(h, &control_path))
        .is_some();
    for (i, path) in candidates.iter().enumerate() {
        if let Ok(r) = p.fetch(path, "GET") {
            observed(&mut row, false);
            let directory = if path.ends_with('/') {
                path.to_string()
            } else {
                format!("{path}/")
            };
            let listing = std::str::from_utf8(&r.body)
                .ok()
                .and_then(|h| crate::native_html::directory_links(h, &directory))
                .is_some();
            let positive =
                !control_lists && listing && differs(&r, &control) && mime(&r) == Some("text/html");
            note(
                &mut row,
                "Candidate comparisons",
                format!(
                    "Candidate {}: status {}; negative {}; distinct nonempty HTML {positive}; {}",
                    i + 1,
                    r.status,
                    control.status,
                    if positive {
                        "directory candidate; verify account attribution"
                    } else {
                        "no qualified directory evidence"
                    }
                ),
            );
        }
    }
    row
}
fn boot_ini(body: &[u8]) -> bool {
    if body.len() > 16384 {
        return false;
    }
    let Ok(text) = std::str::from_utf8(body) else {
        return false;
    };
    let lower = text.to_ascii_lowercase();
    lower.contains("[boot loader]")
        && lower.contains("[operating systems]")
        && lower.lines().any(|l| {
            l.trim_start().starts_with("default=multi(")
                || l.trim_start().starts_with("default=scsi(")
        })
        && lower
            .lines()
            .any(|l| l.starts_with("multi(") && l.contains("partition(") && l.contains('='))
}
fn traversal(
    p: &mut Probes<'_, '_>,
    negative: Option<&Response>,
    seed: Option<&Response>,
) -> ResultRow {
    let mut row = row(
        "native-http-traversal-files",
        "Controlled read-only filesystem traversal assessment",
        "Four bounded Unix/Windows raw, encoded and query traversal GETs require a complete response with multiple passwd records including UID/GID zero, or boot-loader and OS sections, distinct from the missing-path and selected-page controls. Only format/count evidence survives; account names, hashes, filesystem paths and boot content are discarded. No write, file execution, credential use or CVE attribution.",
    );
    let Some(negative) = negative else {
        return row;
    };
    if super::passwd(&negative.body).is_some()
        || boot_ini(&negative.body)
        || seed.is_some_and(|s| super::passwd(&s.body).is_some() || boot_ini(&s.body))
    {
        note(&mut row,"Traversal assessment","Selected/control content already has a filesystem-file format; attribution to traversal suppressed".into());
        return row;
    }
    for (index, path) in [
        "/../../../../etc/passwd",
        "/%2e%2e/%2e%2e/%2e%2e/etc/passwd",
        "/..%5c..%5c..%5cboot.ini",
        "/?../../../../etc/passwd",
    ]
    .iter()
    .enumerate()
    {
        if let Ok(r) = p.fetch(path, "GET") {
            observed(&mut row, false);
            note(
                &mut row,
                "Traversal response outcomes",
                format!(
                    "Payload {}: HTTP {}; control HTTP {}",
                    index + 1,
                    r.status,
                    negative.status
                ),
            );
            if !differs(&r, negative) || seed.is_some_and(|s| s.body == r.body) {
                continue;
            }
            if let Some(summary) = super::passwd(&r.body) {
                observed(&mut row, true);
                note(
                    &mut row,
                    "Qualified traversal responses",
                    format!("Payload {}: Unix account-file format; {summary}", index + 1),
                );
            } else if boot_ini(&r.body) {
                observed(&mut row, true);
                note(
                    &mut row,
                    "Qualified traversal responses",
                    format!(
                        "Payload {}: coherent Windows boot-loader/OS format; content discarded",
                        index + 1
                    ),
                );
            }
        }
    }
    row
}
fn method_flow(
    p: &mut Probes<'_, '_>,
    path: &str,
    baseline: Option<&Response>,
    negative: Option<&Response>,
) -> Vec<ResultRow> {
    let mut methods = row(
        "native-http-method-validation",
        "Safe HTTP method validation",
        "OPTIONS advertisements are compared with actual GET/HEAD/OPTIONS and an unknown read-only diagnostic method on one selected path. No POST, PUT, DELETE, PATCH, method override or write-capable request is sent. Destructive methods remain advertisements, never verified execution capabilities.",
    );
    let mut tamper = row(
        "native-http-method-tamper",
        "Protected GET method-policy assessment",
        "A complete unauthenticated GET 401/403 is required before HEAD and an unknown diagnostic method are compared. A nonempty diagnostic-method body must differ from denied GET and both GET/diagnostic-method missing-path controls. Generic denial/error bodies are suppressed; remaining route-specific content is a method-policy risk indicator, not a demonstrated authorization bypass. HEAD success alone cannot establish protected-content access; no credential, body replay, POST or write is used.",
    );
    let owned = if baseline.is_none() {
        p.fetch(path, "GET").ok()
    } else {
        None
    };
    let baseline = baseline.or(owned.as_ref());
    let Some(base) = baseline else {
        return vec![methods, tamper];
    };
    observed(&mut methods, false);
    let denied = matches!(base.status, 401 | 403);
    if denied {
        observed(&mut tamper, false);
    }
    note(
        &mut methods,
        "Executed safe methods",
        format!("GET: {}", base.status),
    );
    let diagnostic_control = if denied {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        p.fetch(
            &format!("/.cumo-method-missing-{nonce:032x}"),
            "CUMO-METADATA",
        )
        .ok()
    } else {
        None
    };
    for method in ["HEAD", "OPTIONS", "CUMO-METADATA"] {
        let Ok(r) = p.fetch(path, method) else {
            continue;
        };
        note(
            &mut methods,
            "Executed safe methods",
            format!(
                "{method}: HTTP {}; {} complete body bytes discarded",
                r.status,
                r.body.len()
            ),
        );
        if method == "OPTIONS"
            && let Some(allow) = header(&r, "allow")
        {
            let names = allow
                .split(',')
                .map(str::trim)
                .filter(|s| s.len() <= 32 && s.bytes().all(|b| b.is_ascii_uppercase() || b == b'-'))
                .take(16)
                .collect::<Vec<_>>();
            note(&mut methods, "Advertised methods", names.join(", "));
        }
        if denied && method != "OPTIONS" {
            let body_candidate = method != "HEAD"
                && r.status == 200
                && r.body.len() >= 32
                && r.body != base.body
                && negative.is_some_and(|n| r.body != n.body)
                && diagnostic_control
                    .as_ref()
                    .is_some_and(|n| r.body != n.body)
                && ![
                    "unsupported method",
                    "unknown method",
                    "method not allowed",
                    "unrecognized method",
                    "invalid method",
                    "access denied",
                    "forbidden",
                    "unauthorized",
                ]
                .iter()
                .any(|marker| {
                    String::from_utf8_lossy(&r.body)
                        .to_ascii_lowercase()
                        .contains(marker)
                });
            observed(&mut tamper, body_candidate);
            note(
                &mut tamper,
                "Protected GET comparisons",
                format!(
                    "GET {}; {method} {}; nonempty distinct content candidate {body_candidate}; private-content ownership unverified",
                    base.status, r.status
                ),
            );
        }
    }
    vec![methods, tamper]
}
fn git(p: &mut Probes<'_, '_>, negative: Option<&Response>) -> ResultRow {
    let mut row = row(
        "native-http-git-inventory",
        "Exposed Git repository metadata inventory",
        "A validated Git HEAD gates bounded config, refs, pack-list and index metadata GETs. Symbolic/detached HEAD, strict object-ID/ref framing, pack names and DIRC index header are assessed without object/pack download. Ref names, repository URLs, author names, paths, credentials and file contents are discarded; full repository reconstructability is not claimed.",
    );
    let Ok(head) = p.fetch("/.git/HEAD", "GET") else {
        return row;
    };
    if head.status != 200 || negative.is_some_and(|n| n.body == head.body) {
        return row;
    }
    let Ok(text) = std::str::from_utf8(&head.body) else {
        return row;
    };
    let text = text.trim_end_matches(['\r', '\n']);
    let hex = |s: &str| matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit());
    let reference = text.strip_prefix("ref: ").filter(|s| {
        s.starts_with("refs/")
            && s.len() <= 256
            && !s.contains("..")
            && !s.bytes().any(|b| {
                b.is_ascii_control() || b.is_ascii_whitespace() || b"~^:?*[\\".contains(&b)
            })
    });
    if reference.is_none() && !hex(text) {
        return row;
    }
    observed(&mut row, true);
    note(
        &mut row,
        "Git metadata",
        format!(
            "HEAD: {} framing",
            if reference.is_some() {
                "symbolic ref"
            } else {
                "detached object ID"
            }
        ),
    );
    for path in [
        "/.git/config",
        "/.git/info/refs",
        "/.git/objects/info/packs",
        "/.git/index",
    ] {
        let Ok(r) = p.fetch(path, "GET") else {
            continue;
        };
        if r.status != 200 || negative.is_some_and(|n| n.body == r.body) {
            continue;
        }
        let summary = match path {
            "/.git/config" => std::str::from_utf8(&r.body)
                .ok()
                .filter(|s| {
                    s.len() <= 16384
                        && s.lines().any(|l| l.trim() == "[core]")
                        && s.lines().any(|l| {
                            l.trim().starts_with("repositoryformatversion") && l.contains('=')
                        })
                })
                .map(|s| {
                    format!(
                        "Git config: {} section declarations; values/remote URLs discarded",
                        s.lines()
                            .filter(|l| l.trim().starts_with('[') && l.trim().ends_with(']'))
                            .count()
                    )
                }),
            "/.git/info/refs" => std::str::from_utf8(&r.body).ok().and_then(|s| {
                let lines = s.lines().collect::<Vec<_>>();
                (!lines.is_empty()
                    && lines.len() <= 128
                    && lines.iter().all(|l| {
                        l.split_once('\t').is_some_and(|(id, name)| {
                            hex(id) && name.starts_with("refs/") && name.len() <= 256
                        })
                    }))
                .then(|| {
                    format!(
                        "Git refs: {} framed references; IDs/names discarded",
                        lines.len()
                    )
                })
            }),
            "/.git/objects/info/packs" => std::str::from_utf8(&r.body).ok().and_then(|s| {
                let lines = s.lines().filter(|l| !l.is_empty()).collect::<Vec<_>>();
                (!lines.is_empty()
                    && lines.len() <= 128
                    && lines.iter().all(|l| {
                        l.strip_prefix("P pack-")
                            .and_then(|s| s.strip_suffix(".pack"))
                            .is_some_and(hex)
                    }))
                .then(|| {
                    format!(
                        "Git pack inventory: {} pack advertisements; no pack retrieved",
                        lines.len()
                    )
                })
            }),
            _ => {
                if r.body.len() >= 12 && r.body.starts_with(b"DIRC") {
                    let version = u32::from_be_bytes(r.body[4..8].try_into().unwrap());
                    let count = u32::from_be_bytes(r.body[8..12].try_into().unwrap());
                    (matches!(version,2..=4)&&count<=1_000_000).then(||format!("Git index header: version {version}; {count} advertised entries; entry paths not parsed or retained"))
                } else {
                    None
                }
            }
        };
        if let Some(summary) = summary {
            note(&mut row, "Git metadata", summary);
        }
    }
    row
}
/// Single production entrypoint for the extended read-only HTTP workflows.
/// The request cap and deadline are shared; no completed negative stage means no finding.
pub fn complete(
    endpoint: Endpoint<'_>,
    paths: &[String],
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !endpoint.is_unicast() || super::validate_paths(paths).is_err() {
        return vec![crate::native_wire::failed(
            "native-http-workflows",
            "Extended HTTP discovery workflows",
            Error::InvalidResponse,
        )];
    }
    if !active() {
        return vec![crate::native_wire::failed(
            "native-http-workflows",
            "Extended HTTP discovery workflows",
            Error::Cancelled,
        )];
    }
    let deadline = crate::native_wire::deadline(timeout);
    let nonce = format!(
        "{:016x}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64
    );
    let mut p = Probes {
        endpoint,
        deadline,
        requests: 0,
        bytes: 0,
        active,
    };
    let seed = paths.first().map(String::as_str).unwrap_or("/");
    let initial = p.fetch(seed, "GET").ok();
    let (title, source, final_path) = title_flow(&mut p, seed, initial);
    let mut rows = vec![title];
    if let Some(source) = source.as_ref() {
        rows.push(cookies(source));
        rows.push(policies(source, endpoint.tls));
    }
    rows.push(cors(&mut p, seed));
    let negative = p.fetch(&format!("/.cumo-missing-{nonce}"), "GET").ok();
    rows.extend(method_flow(
        &mut p,
        seed,
        if final_path == seed {
            source.as_ref()
        } else {
            None
        },
        negative.as_ref(),
    ));
    rows.push(enum_apps(&mut p, negative.as_ref()));
    rows.push(backups(&mut p, &final_path, source.as_ref(), &nonce));
    rows.push(userdirs(&mut p, paths, &nonce));
    rows.push(traversal(&mut p, negative.as_ref(), source.as_ref()));
    rows.push(git(&mut p, negative.as_ref()));
    rows.push(crossdomain(&mut p));
    // SAP/Trane use the same remaining deadline, cancellation and pinned endpoint.
    if p.requests <= 45 && p.bytes <= 416 * 1024 {
        if Instant::now() < deadline && (p.active)() {
            rows.extend(crate::native_sap_navigation::complete(
                endpoint, deadline, p.active,
            ));
        }
        if Instant::now() < deadline && (p.active)() {
            rows.extend(crate::native_obix_about::complete(
                endpoint, deadline, p.active,
            ));
        }
    }
    rows.sort_by_key(|r| match r.status.as_str() {
        "risk_indicator" => 0,
        "observed" => 1,
        _ => 2,
    });
    crate::protocol_checks::bound_details(&mut rows);
    rows
}
#[cfg(test)]
#[path = "native_http_workflows_tests.rs"]
mod tests;
