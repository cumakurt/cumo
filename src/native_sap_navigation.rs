// SPDX-License-Identifier: AGPL-3.0-only
//! Inert KM navigation-link advertisements from an explicit operator-selected route.
use crate::{
    native_wire::{Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};
const PATH: &str = "/irj/go/km/navigation";
fn selected(path: &str) -> bool {
    path == PATH || path == "/irj/go/km/navigation/"
}
fn uri(value: &str) -> Result<String, Error> {
    if value.len() > 1024 || value.contains('+') {
        return Err(Error::InvalidResponse);
    }
    let decoded = crate::native_http_context::decode(value).ok_or(Error::InvalidResponse)?;
    if !decoded.starts_with('/')
        || decoded.starts_with("//")
        || decoded.contains(['\\', '?', '#'])
        || decoded.split('/').any(|part| matches!(part, "." | ".."))
    {
        return Err(Error::InvalidResponse);
    }
    Ok(decoded)
}
fn navigation_uri(href: &str) -> Result<Option<String>, Error> {
    let query = href
        .strip_prefix("/irj/go/km/navigation?")
        .or_else(|| href.strip_prefix("/irj/go/km/navigation/?"))
        .or_else(|| href.strip_prefix('?'));
    let Some(query) = query else {
        return Ok(None);
    };
    if query.is_empty() || query.len() > 2048 {
        return Err(Error::InvalidResponse);
    }
    let mut names = BTreeSet::new();
    let mut target = None;
    for (index, pair) in query.split('&').enumerate() {
        if index >= 8 {
            return Err(Error::ByteLimit);
        }
        let (name, value) = pair.split_once('=').ok_or(Error::InvalidResponse)?;
        if name.is_empty()
            || name.len() > 32
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || !names.insert(name.to_ascii_lowercase())
        {
            return Err(Error::InvalidResponse);
        }
        if name == "Uri" {
            target = Some(uri(value)?);
        } else if name == "StartUri" {
            uri(value)?;
        }
    }
    Ok(target)
}
#[derive(Debug, PartialEq)]
struct Counts {
    anchors: usize,
    matched: usize,
    distinct: usize,
    roots: usize,
}
fn parse(body: &[u8]) -> Result<Counts, Error> {
    let html = std::str::from_utf8(body).map_err(|_| Error::InvalidResponse)?;
    let (links, _) = crate::native_html::link_advertisements(html).ok_or(Error::InvalidResponse)?;
    let mut unique = BTreeSet::new();
    let mut matched = 0;
    let mut roots = 0;
    for href in &links {
        if let Some(path) = navigation_uri(href)? {
            if path == "/" {
                roots += 1;
                continue;
            }
            matched += 1;
            unique.insert(path);
        }
    }
    if unique.len() < 2 {
        return Err(Error::InvalidResponse);
    }
    Ok(Counts {
        anchors: links.len(),
        matched,
        distinct: unique.len(),
        roots,
    })
}
pub fn run(
    endpoint: Endpoint<'_>,
    paths: &[String],
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !paths.iter().any(|path| selected(path)) {
        return vec![];
    }
    let mut row=ResultRow{id:"native-http-sap-km-navigation-context".into(),title:"Selected SAP KM navigation-link disclosure context".into(),status:"not_assessed".into(),severity:"info".into(),evidence:"Only the explicitly supplied SAP KM navigation route receives HEAD and, after HTTP 200, one bounded unauthenticated GET at the same pinned endpoint with existing TLS. Complete selected HTML must advertise at least two distinct non-root Uri-shaped links to that route. Only inert anchor href attributes are parsed; comments/raw-text elements are excluded and scripted menus remain unassessed. Counts alone are retained; link targets, parameters, file/folder labels, LDAP names, people and raw HTML are discarded. Public/sample/login shells can advertise the same links; this is neither verified SAP installation, private repository enumeration, effective directory authorization nor vulnerability/CVE proof. No path/query guessing or mutation, returned link, document/user lookup, credential, cookie, script execution, redirect or write occurs".into(),recommendation:"Review the selected route and intended anonymous KM visibility against actual repository authorization; inspect authorized content separately before asserting sensitive disclosure".into(),details:BTreeMap::new()};
    if crate::native_http_resources::validate_paths(paths).is_err() {
        return vec![crate::native_wire::failed(
            &row.id,
            &row.title,
            Error::InvalidResponse,
        )];
    }
    let deadline =
        crate::native_wire::deadline(timeout).min(Instant::now() + Duration::from_secs(2));
    for path in paths {
        if !selected(path) {
            continue;
        }
        let outcome=(||{
            let head=crate::native_http::selected_resource(endpoint,path,false,deadline,&mut *active)?;
            if head.status!=200{return Ok(format!("{path}: HEAD HTTP {}; GET suppressed",head.status));}
            let response=crate::native_http::selected_resource(endpoint,path,true,deadline,&mut *active)?;
            if response.status!=200{return Ok(format!("{path}: GET HTTP {}; link assessment unassessed",response.status));}
            let mime=response.mime.as_deref().and_then(|m|m.split(';').next()).map(|m|m.trim().to_ascii_lowercase());
            if mime.as_deref()!=Some("text/html"){return Err(Error::InvalidResponse);}
            let counts=parse(&response.body)?;row.status="observed".into();
            row.details.entry("Selected navigation response counts".into()).or_default().push(format!("{path}: {} inert anchors; {} non-root Uri advertisements; {} distinct decoded targets; {} root links; not a repository/file/user count",counts.anchors,counts.matched,counts.distinct,counts.roots));
            Ok::<String,Error>(format!("{path}: complete selected unauthenticated navigation-link advertisement profile"))
        })().unwrap_or_else(|error|format!("{path}: not assessed: {}; earlier observations retained",error.reason()));
        row.details
            .entry("Selected resource outcomes".into())
            .or_default()
            .push(outcome);
    }
    vec![row]
}
#[cfg(test)]
#[path = "native_sap_navigation_tests.rs"]
mod tests;
