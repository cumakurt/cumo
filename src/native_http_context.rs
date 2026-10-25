// SPDX-License-Identifier: AGPL-3.0-only
//! Selected-response context only. Ads are not installed-product or access proof.
use crate::protocol_checks::ResultRow;
use std::collections::{BTreeMap, BTreeSet};
fn row(id: &str, title: &str, details: BTreeMap<String, Vec<String>>, evidence: &str) -> ResultRow {
    ResultRow{id:id.into(),title:title.into(),status:"observed".into(),severity:"info".into(),details,evidence:evidence.into(),recommendation:"Review selected advertisements using trusted application inventory; no installed-version, access-control or vulnerability conclusion follows from metadata alone".into()}
}
fn release(value: &str) -> Option<&str> {
    let value = value.strip_prefix('v').unwrap_or(value);
    let fields = value.split('.').collect::<Vec<_>>();
    (value.len() <= 40
        && (2..=4).contains(&fields.len())
        && fields.iter().all(|part| {
            !part.is_empty() && part.len() <= 6 && part.bytes().all(|b| b.is_ascii_digit())
        }))
    .then_some(value)
}
fn cake(value: &str) -> Option<String> {
    let value = value
        .strip_prefix("CakePHP/")
        .or_else(|| value.strip_prefix("CakePHP "))?;
    Some(release(value)?.into())
}
pub fn headers(
    status: u16,
    fields: &[(String, String)],
    ambiguous: &BTreeSet<String>,
) -> Vec<ResultRow> {
    let mut rows = Vec::new();
    if let Some(row) = crate::native_waf_advertisements::assess(status, fields, ambiguous) {
        rows.push(row);
    }
    let mut ads = BTreeSet::new();
    let mut cake_versions = BTreeSet::new();
    let mut invalid = false;
    for name in [
        "x-powered-by",
        "x-aspnet-version",
        "x-aspnetmvc-version",
        "x-generator",
    ] {
        let values = fields
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .collect::<Vec<_>>();
        if values.len() != 1 || ambiguous.contains(name) {
            continue;
        }
        let value = values[0].1.trim();
        let ad = match name {
            "x-aspnet-version" => release(value).map(|v| format!("ASP.NET {v}")),
            "x-aspnetmvc-version" => release(value).map(|v| format!("ASP.NET MVC {v}")),
            _ => {
                if value == "Express" {
                    Some("Express (no release supplied)".into())
                } else if value == "Next.js" {
                    Some("Next.js (no release supplied)".into())
                } else if let Some(version) = cake(value) {
                    cake_versions.insert(version.clone());
                    Some(format!("CakePHP {version}"))
                } else if value == "Drupal" {
                    Some("Drupal (no release supplied)".into())
                } else {
                    None
                }
            }
        };
        if let Some(ad) = ad {
            ads.insert(ad);
        }
        if value.starts_with("CakePHP") && cake(value).is_none() {
            invalid = true;
        }
    }
    if !ads.is_empty() {
        rows.push(row("native-http-framework-ads","Explicit web framework advertisements",BTreeMap::from([("Framework advertisements".into(),ads.into_iter().collect()),("Selected response status".into(),vec![status.to_string()])]),"Exact allowlisted framework header advertisements from the current selected response only. Repeated/ambiguous sources are excluded; unrelated header bodies and cookies are discarded. Headers can be set by applications or proxies and do not prove an installed framework, server-side version, OS, effective configuration or a vulnerability. No request, code execution, asset hash, cookie inference or crawl was added"));
    }
    if !cake_versions.is_empty() || invalid {
        let mut row = row(
            "native-http-cakephp-release",
            "Explicit CakePHP release advertisement",
            BTreeMap::new(),
            "Only an exact attributed CakePHP release header or generator advertisement is accepted; numeric components are not inferred from cookies, logo hashes, debug pages or generic PHP markers. Advertisements are not installed software, effective version, patched state, OS or CVE proof. No magic query, debug/error-page trigger, resource fetch or extra request occurred",
        );
        if invalid || cake_versions.len() != 1 {
            row.status = "not_assessed".into();
        } else {
            row.details.insert(
                "Release advertisement".into(),
                cake_versions.into_iter().collect(),
            );
        }
        rows.push(row);
    }
    if let Some(auth) = crate::native_http_metadata::authentication_scope(status, fields) {
        rows.push(auth);
    }
    rows
}
pub fn generator(body: &str) -> Option<ResultRow> {
    let generator = crate::native_html::generator(body)?;
    let version = cake(&generator)?;
    Some(row(
        "native-http-cakephp-release",
        "Explicit CakePHP release advertisement",
        BTreeMap::from([
            ("Release advertisement".into(), vec![version]),
            (
                "Attribution source".into(),
                vec!["Exact selected HTML generator advertisement".into()],
            ),
        ]),
        "Exact CakePHP numeric release advertisement from the existing complete selected HTML generator tag. A generator tag is unverified text, not installed software, runtime version, patch state, OS or CVE proof. No cookie/image hash inference, debug page, magic query, script, returned link or additional request occurred",
    ))
}
pub(crate) fn decode(value: &str) -> Option<String> {
    if value.len() > 512 {
        return None;
    }
    let mut bytes = Vec::new();
    let mut at = 0;
    while at < value.len() {
        let b = value.as_bytes()[at];
        if b == b'%' {
            let pair = value.get(at + 1..at + 3)?;
            if !pair.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            bytes.push(u8::from_str_radix(pair, 16).ok()?);
            at += 3;
        } else {
            bytes.push(b);
            at += 1;
        }
    }
    let value = String::from_utf8(bytes).ok()?;
    (!value.chars().any(char::is_control)).then_some(value)
}
pub fn html(path: &str, host: &str, port: u16, scheme: &str, body: &str) -> Vec<ResultRow> {
    let Some((links, project_table)) = crate::native_html::link_advertisements(body) else {
        return vec![];
    };
    let mut paths = BTreeSet::new();
    let mut projects = BTreeSet::new();
    let mut excluded = 0;
    let base = path.split('?').next().unwrap_or("/");
    let parent = base.rsplit_once('/').map_or("/", |(parent, _)| parent);
    for href in &links {
        let target = if href.starts_with("http://") || href.starts_with("https://") {
            crate::targets::Target::parse(href)
                .ok()
                .filter(|target| {
                    target.host.eq_ignore_ascii_case(host)
                        && target.scheme.as_deref() == Some(scheme)
                        && target
                            .port
                            .unwrap_or(if scheme == "https" { 443 } else { 80 })
                            == port
                })
                .map(|target| target.path)
        } else if href.starts_with('/') && !href.starts_with("//") {
            Some(href.clone())
        } else if !href.contains([':', '\\']) && !href.starts_with(['?', '#']) {
            Some(format!("{parent}/{href}"))
        } else {
            None
        };
        let project_local = href.starts_with('?') || target.is_some();
        if let Some(target) = target {
            let clean = target.split(['?', '#']).next().unwrap_or("");
            if clean.len() <= 512
                && clean.starts_with('/')
                && clean.is_ascii()
                && clean.bytes().all(|b| b.is_ascii_graphic())
                && clean.split('/').all(|part| {
                    decode(part).is_some_and(|part| {
                        !matches!(part.as_str(), "." | "..")
                            && !part.contains(['\\', '/', '?', '#', '%'])
                    })
                })
            {
                paths.insert(clean.to_owned());
            } else {
                excluded += 1;
            }
        } else {
            excluded += 1;
        }
        if project_table
            && project_local
            && let Some((_, query)) = href.split_once('?')
        {
            let pairs = query
                .split(['&', ';'])
                .filter_map(|pair| pair.split_once('='))
                .collect::<Vec<_>>();
            let names = pairs
                .iter()
                .filter(|(key, _)| *key == "p")
                .collect::<Vec<_>>();
            if names.len() == 1
                && pairs
                    .iter()
                    .any(|(key, value)| *key == "a" && *value == "summary")
                && let Some(name) = decode(names[0].1)
                && !name.is_empty()
                && name.len() <= 160
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/._- ".contains(&b))
                && !name.split('/').any(|part| part == ".." || part == ".")
            {
                projects.insert(name);
            }
        }
    }
    let mut rows = Vec::new();
    if !links.is_empty() {
        rows.push(row("native-http-selected-link-map","Selected-page same-origin link map",BTreeMap::from([("Advertised same-origin paths".into(),paths.iter().take(32).cloned().collect()),("Scope and limits".into(),vec![format!("{} distinct accepted paths; {excluded} excluded links; first 32 displayed; selected document only, no site-wide completeness claim",paths.len())])]),"Immediate anchor advertisements from an existing complete selected HTML response, with conservative same-origin scheme/host/port and lexical path checks. Queries/fragments, foreign destinations, userinfo, dot/delimiter/double-encoding profiles and base/foreign/template contexts are excluded. No link is followed, resolved in DNS, crawled or added as a scan target. Paths are advertisements, not reachable resources, actual application routes, access policy or vulnerabilities"));
    }
    if project_table {
        rows.push(row("native-http-gitweb-projects","Selected Git web project advertisements",BTreeMap::from([("Advertised project names".into(),projects.iter().take(16).cloned().collect()),("Scope and limits".into(),vec![format!("{} distinct project advertisements; first 16 displayed; only selected project-list table context",projects.len())])]),"Existing selected HTML contains a project_list table and bounded p/a=summary link metadata. Only conservative decoded project-name advertisements are retained; unrelated query fields, descriptions, authors and link bodies are discarded. This does not verify a Git service, repository existence, readability, branch history, source contents or a vulnerability. No repository/file, returned link, query, crawl, credential or additional request occurred"));
    }
    if let Some(cake) = generator(body) {
        rows.push(cake);
    }
    rows
}
pub fn jsonp(path: &str, body: &[u8]) -> Option<ResultRow> {
    let (_, query) = path.split_once('?')?;
    let parameters = query
        .split('&')
        .filter_map(|part| part.split_once('='))
        .filter(|(key, _)| matches!(*key, "callback" | "jsonp"))
        .collect::<Vec<_>>();
    if parameters.len() != 1 {
        return None;
    }
    let expected = decode(parameters[0].1)?;
    if expected.is_empty()
        || expected.len() > 64
        || !expected.bytes().enumerate().all(|(index, b)| {
            b.is_ascii_alphabetic() || b"_$".contains(&b) || (index > 0 && b.is_ascii_digit())
        })
    {
        return None;
    }
    let text = std::str::from_utf8(body).ok()?.trim();
    let text = text.strip_suffix(';').unwrap_or(text).trim_end();
    let (callback, payload) = text.split_once('(')?;
    if callback.trim_end() != expected {
        return None;
    }
    let payload = payload.strip_suffix(')')?.trim();
    let value = crate::native_json::parse(payload.as_bytes())?;
    let kind = match value {
        serde_json::Value::Object(_) => "object",
        serde_json::Value::Array(_) => "array",
        _ => return None,
    };
    Some(row(
        "native-http-jsonp-wrapper",
        "Selected JSONP wrapper metadata",
        BTreeMap::from([
            ("Payload root type".into(), vec![kind.into()]),
            ("Payload byte count".into(), vec![payload.len().to_string()]),
        ]),
        "A complete selected JavaScript response matched the one explicit callback/jsonp query parameter and a simple identifier wrapper around strict bounded duplicate-free JSON object/array data. Callback identifier, query, JSON keys/values and all data contents are discarded. No callback/script executes, and no extra request, payload, origin change or credential is sent. Wrapper presence alone does not prove cross-origin readability, access control, sensitive disclosure or a vulnerability; other JavaScript/wrapper formats remain unassessed",
    ))
}
pub fn comparison(agent: bool, baseline: Option<u16>, status: Option<u16>) -> ResultRow {
    let mut result = row(
        if agent {
            "native-http-agent-context"
        } else {
            "native-http-referrer-context"
        },
        if agent {
            "Selected diagnostic user-agent comparison"
        } else {
            "Selected diagnostic Referer comparison"
        },
        BTreeMap::new(),
        "One fixed diagnostic HEAD profile follows an initial successful selected HEAD only when Vary explicitly advertises this request-header dimension. Scheme, pinned address, port and exact URI/query stay identical; no redirect, credentials or body are used. Only response status relation is retained, without cookie/header/body contents. A difference can reflect caching, dynamic state or routing and does not prove causality, protection bypass, protected content, mobile compatibility, installed product or a vulnerability. No crawl or returned-target access occurs",
    );
    match (baseline, status) {
        (Some(baseline), Some(status)) => {
            result.details.insert(
                "Baseline response status".into(),
                vec![baseline.to_string()],
            );
            result.details.insert(
                "Diagnostic response status".into(),
                vec![status.to_string()],
            );
            result.details.insert(
                "Observed relation".into(),
                vec![
                    if baseline == status {
                        "Same status; content/enforcement equivalence unassessed"
                    } else {
                        "Different status; cause and content/enforcement unassessed"
                    }
                    .into(),
                ],
            );
        }
        _ => result.status = "not_assessed".into(),
    }
    result
}
#[cfg(test)]
#[path = "native_http_context_tests.rs"]
mod tests;
