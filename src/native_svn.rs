// SPDX-License-Identifier: AGPL-3.0-only
//! Selected Subversion resource properties; no repository traversal or content retrieval.
use crate::{
    native_wire::Error,
    native_xml::{self, Element},
    protocol_checks::ResultRow,
};
use std::collections::{BTreeMap, BTreeSet};
const DAV: &str = "DAV:";
const SVN: &str = "http://subversion.tigris.org/xmlns/dav/";
pub const BODY: &str = "<d:propfind xmlns:d=\"DAV:\" xmlns:v=\"http://subversion.tigris.org/xmlns/dav/\"><d:prop><v:repository-uuid/><d:version-name/><d:resourcetype/><d:getlastmodified/></d:prop></d:propfind>";
pub struct Scope<'a> {
    pub host: &'a str,
    pub scheme: &'a str,
    pub port: u16,
    pub path: &'a str,
    pub time: u64,
}
fn uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}
pub fn advertised(name: &str, value: &str) -> bool {
    match name {
        "svn-repository-uuid" => uuid(value),
        "dav" => value
            .split(',')
            .map(|part| part.trim().trim_start_matches('<').trim_end_matches('>'))
            .any(|part| {
                matches!(
                    part,
                    "http://subversion.tigris.org/xmlns/dav/svn/depth"
                        | "http://subversion.tigris.org/xmlns/dav/svn/mergeinfo"
                )
            }),
        "server" => value.split_ascii_whitespace().any(|part| {
            part.strip_prefix("SVN/").is_some_and(|v| {
                !v.is_empty()
                    && v.len() <= 32
                    && v.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                    && v.bytes().any(|b| b.is_ascii_digit())
            })
        }),
        _ => false,
    }
}
fn one<'a>(node: &'a Element, uri: &str, name: &str) -> Result<&'a Element, Error> {
    node.child(uri, name).ok_or(Error::InvalidResponse)
}
fn text(node: &Element) -> Result<&str, Error> {
    node.scalar()
        .filter(|value| value.len() <= 2048 && !value.chars().any(char::is_control))
        .ok_or(Error::InvalidResponse)
}
fn status(value: &str) -> Result<u16, Error> {
    let mut parts = value.split_ascii_whitespace();
    if !matches!(parts.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
        return Err(Error::InvalidResponse);
    }
    let code = parts.next().ok_or(Error::InvalidResponse)?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidResponse);
    }
    code.parse::<u16>()
        .ok()
        .filter(|code| (200..=599).contains(code))
        .ok_or(Error::InvalidResponse)
}
fn selected(href: &str, scope: &Scope<'_>) -> bool {
    let expected = scope.path.split('?').next().unwrap_or(scope.path);
    if href.starts_with('/') {
        return href == expected || href == scope.path;
    }
    crate::targets::Target::parse(href).is_ok_and(|target| {
        target.scheme.as_deref() == Some(scope.scheme)
            && target.host == scope.host
            && target.port == Some(scope.port)
            && (target.path == expected || target.path == scope.path)
    })
}
fn property_key(node: &Element) -> Option<&'static str> {
    match (node.uri.as_str(), node.name.as_str()) {
        (SVN, "repository-uuid") => Some("Repository identifier assessment"),
        (DAV, "version-name") => Some("Selected resource revision advertisement"),
        (DAV, "resourcetype") => Some("Selected resource type advertisement"),
        (DAV, "getlastmodified") => Some("Selected resource modification advertisement"),
        _ => None,
    }
}
fn property(node: &Element, scope: &Scope<'_>) -> Result<String, Error> {
    match (node.uri.as_str(), node.name.as_str()) {
        (SVN, "repository-uuid") if uuid(text(node)?) => Ok(
            "Supported UUID-shaped repository identifier advertised; identifier discarded".into(),
        ),
        (DAV, "version-name") => {
            let value = text(node)?;
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::InvalidResponse);
            }
            value
                .parse::<u64>()
                .ok()
                .filter(|value| *value <= i64::MAX as u64)
                .map(|value| value.to_string())
                .ok_or(Error::InvalidResponse)
        }
        (DAV, "resourcetype") if node.text.trim().is_empty() => {
            if node.children.is_empty() {
                Ok("Non-collection resource; file kind not inferred".into())
            } else if node.children.len() == 1
                && node.children[0].uri == DAV
                && node.children[0].name == "collection"
                && node.children[0].children.is_empty()
                && node.children[0].text.trim().is_empty()
            {
                Ok("Collection advertisement".into())
            } else {
                Err(Error::InvalidResponse)
            }
        }
        (DAV, "getlastmodified") => crate::time_format::http_date(text(node)?, scope.time)
            .map(|time| format!("{} UTC", crate::time_format::unix_utc(time)))
            .ok_or(Error::InvalidResponse),
        _ => Err(Error::InvalidResponse),
    }
}
fn decode(bytes: &[u8], scope: &Scope<'_>) -> Result<(BTreeMap<String, Vec<String>>, bool), Error> {
    let root = native_xml::parse(bytes).ok_or(Error::InvalidResponse)?;
    if root.uri != DAV
        || root.name != "multistatus"
        || !root.text.trim().is_empty()
        || root.children.len() != 1
    {
        return Err(Error::InvalidResponse);
    }
    let response = one(&root, DAV, "response")?;
    if !response.text.trim().is_empty() || !selected(text(one(response, DAV, "href")?)?, scope) {
        return Err(Error::InvalidResponse);
    }
    let mut details = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut statuses = BTreeMap::<u16, usize>::new();
    let mut identified = false;
    let mut blocks = 0;
    for block in &response.children {
        if block.uri == DAV && block.name == "href" {
            continue;
        }
        if block.uri == DAV && block.name == "responsedescription" {
            continue;
        }
        if block.uri != DAV
            || block.name != "propstat"
            || !block.text.trim().is_empty()
            || block.children.len() < 2
            || block.children.len() > 3
        {
            return Err(Error::InvalidResponse);
        }
        blocks += 1;
        if blocks > 16 {
            return Err(Error::ByteLimit);
        }
        let code = status(text(one(block, DAV, "status")?)?)?;
        let props = one(block, DAV, "prop")?;
        if !props.text.trim().is_empty() || props.children.len() > 64 {
            return Err(Error::InvalidResponse);
        }
        for prop in &props.children {
            let Some(key) = property_key(prop) else {
                continue;
            };
            if !seen.insert(key) {
                return Err(Error::InvalidResponse);
            }
            *statuses.entry(code).or_default() += 1;
            if code != 200 {
                details.insert(
                    key.into(),
                    vec![format!(
                        "Not assessed: property HTTP status {code}; value discarded"
                    )],
                );
                continue;
            }
            match property(prop, scope) {
                Ok(value) => {
                    if prop.uri == SVN && prop.name == "repository-uuid" {
                        identified = true;
                    }
                    details.insert(key.into(), vec![value]);
                }
                Err(error) => {
                    details.insert(
                        key.into(),
                        vec![format!(
                            "Not assessed: {}; other selected properties retained",
                            error.reason()
                        )],
                    );
                }
            }
        }
    }
    if blocks == 0 {
        return Err(Error::InvalidResponse);
    }
    details.insert(
        "Requested property HTTP statuses".into(),
        statuses
            .into_iter()
            .map(|(code, count)| format!("{code}: {count} requested properties"))
            .collect(),
    );
    details.insert(
        "Unreturned requested property count".into(),
        vec![(4 - seen.len()).to_string()],
    );
    details.insert("Coverage".into(), vec!["One selected Depth: 0 resource only; absent/denied/unsupported properties remain unassessed. A resource revision is not the repository's youngest revision. Returned roots, version resources, authors, UUIDs and unrequested properties are discarded".into()]);
    Ok((details, identified))
}
fn row(details: BTreeMap<String, Vec<String>>, observed: bool) -> ResultRow {
    ResultRow { id: "native-http-svn-info".into(), title: "Selected Subversion resource advertisements".into(), status: if observed { "observed" } else { "not_assessed" }.into(), severity: "info".into(), details,
        evidence: "One pinned PROPFIND on the exact selected path/query is gated by a current successful HEAD/OPTIONS Subversion advertisement. Depth: 0 and four explicit property names prohibit traversal/allprop inventory. A complete bounded namespace-correct 207 XML response must contain one resource whose href matches the selected path and, for absolute hrefs, the same scheme/host/port. Per-property HTTP statuses, duplicates, revision integers, resource-type shapes and modification dates are validated. A UUID-shaped repository property is required for this profile's observed status; identifier contents, authors, roots and all unrequested data are discarded. Denied or malformed individual properties do not erase independently valid properties. No redirect, returned-resource lookup, repository traversal, content, history, credentials or write request occurs. Advertisements do not establish effective access, installed server version, whole-repository state, OS or vulnerability status".into(),
        recommendation: "Review intended public metadata access and independently verify repository authorization and server patch state".into() }
}
pub fn unavailable() -> ResultRow {
    row(
        BTreeMap::from([(
            "Assessment".into(),
            vec![
                "Not assessed: no complete supported selected Subversion property response".into(),
            ],
        )]),
        false,
    )
}
pub fn assess(status: u16, mime: Option<&str>, body: &[u8], scope: Scope<'_>) -> ResultRow {
    let parsed = if status == 207
        && mime.is_some_and(|mime| {
            matches!(
                mime.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase()
                    .as_str(),
                "text/xml" | "application/xml"
            )
        }) {
        decode(body, &scope).ok()
    } else {
        None
    };
    let mut result = parsed
        .map(|(details, observed)| row(details, observed))
        .unwrap_or_else(unavailable);
    result
        .details
        .insert("Property HTTP status".into(), vec![status.to_string()]);
    result
}
#[cfg(test)]
#[path = "native_svn_tests.rs"]
mod tests;

/// Depth-1 names/types only, gated by the preceding supported selected SVN response.
pub fn collection(
    status: u16,
    mime: Option<&str>,
    body: &[u8],
    scope: crate::native_webdav::Scope<'_>,
) -> ResultRow {
    let mut row = crate::native_webdav::assess(status, mime, body, scope);
    row.id = "native-http-svn-enum".into();
    row.title = "Selected Subversion collection advertisements".into();
    row.evidence = "A supported current selected SVN property response gates one same-peer Depth-1 resourcetype PROPFIND. Only the selected path and immediate same-origin children are summarized; namespace, status, identity and URI-scope checks use the shared DAV decoder. Partial property coverage remains explicit. No repository traversal, revision fetch, file contents, returned-resource request, checkout, credentials or write operation occurs. Names/types remain advertisements, not successful content access or a vulnerability".into();
    row
}
