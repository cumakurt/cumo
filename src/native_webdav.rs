// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded Depth-1 resource advertisements; never retrieve content or execute advertised methods.
use crate::{
    native_wire::Error,
    native_xml::{self, Element},
    protocol_checks::ResultRow,
};
use std::collections::{BTreeMap, BTreeSet};
const DAV: &str = "DAV:";
pub const BODY: &str =
    "<d:propfind xmlns:d=\"DAV:\"><d:prop><d:resourcetype/></d:prop></d:propfind>";
pub struct Scope<'a> {
    pub host: &'a str,
    pub scheme: &'a str,
    pub port: u16,
    pub path: &'a str,
}
pub fn classes(values: impl IntoIterator<Item = impl AsRef<str>>) -> Vec<String> {
    let classes = values
        .into_iter()
        .flat_map(|value| {
            value
                .as_ref()
                .split(',')
                .map(str::trim)
                .filter(|part| matches!(*part, "1" | "2" | "3"))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect::<BTreeSet<_>>();
    if !classes.contains("1") {
        return Vec::new();
    }
    classes.into_iter().collect()
}
fn one<'a>(node: &'a Element, name: &str) -> Result<&'a Element, Error> {
    node.child(DAV, name).ok_or(Error::InvalidResponse)
}
fn text(node: &Element) -> Result<&str, Error> {
    node.scalar()
        .filter(|value| value.len() <= 2048 && !value.chars().any(char::is_control))
        .ok_or(Error::InvalidResponse)
}
fn status(node: &Element) -> Result<u16, Error> {
    let value = text(node)?;
    let mut words = value.split_ascii_whitespace();
    if !matches!(words.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
        return Err(Error::InvalidResponse);
    }
    let value = words.next().ok_or(Error::InvalidResponse)?;
    if value.len() != 3 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidResponse);
    }
    value
        .parse::<u16>()
        .ok()
        .filter(|code| (200..=599).contains(code))
        .ok_or(Error::InvalidResponse)
}
fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
// Decode only for scope comparisons. Encoded separators/control/percent and dot segments are
// unsupported rather than normalized into a different resource identity.
fn path_key(path: &str) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    let mut index = 0;
    let bytes = path.as_bytes();
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'%' {
            let high = hex(*bytes.get(index + 1).ok_or(Error::InvalidResponse)?)
                .ok_or(Error::InvalidResponse)?;
            let low = hex(*bytes.get(index + 2).ok_or(Error::InvalidResponse)?)
                .ok_or(Error::InvalidResponse)?;
            let decoded = high * 16 + low;
            if matches!(decoded, b'/' | b'\\' | b'%' | 0..=31 | 127) {
                return Err(Error::InvalidResponse);
            }
            out.push(decoded);
            index += 3;
        } else {
            out.push(byte);
            index += 1;
        }
    }
    if !out.starts_with(b"/")
        || out.windows(2).any(|pair| pair == b"//")
        || out
            .split(|b| *b == b'/')
            .any(|part| matches!(part, b"." | b".."))
    {
        return Err(Error::InvalidResponse);
    }
    while out.len() > 1 && out.last() == Some(&b'/') {
        out.pop();
    }
    Ok(out)
}
fn local_path(href: &str, scope: &Scope<'_>) -> Result<Option<String>, Error> {
    if href.starts_with("//") || (!href.starts_with('/') && !href.contains("://")) {
        return Err(Error::InvalidResponse);
    }
    let parsed = crate::targets::Target::parse(&if href.starts_with('/') {
        crate::targets::http_url(scope.scheme, scope.host, scope.port, href)
    } else {
        href.into()
    })
    .map_err(|_| Error::InvalidResponse)?;
    if parsed.scheme.as_deref() != Some(scope.scheme)
        || parsed.host != scope.host
        || parsed.port != Some(scope.port)
    {
        return Ok(None);
    }
    let path = parsed.path.split('?').next().unwrap_or(&parsed.path);
    let key = path_key(path)?;
    let base = path_key(scope.path.split('?').next().unwrap_or(scope.path))?;
    let child = if base == b"/" {
        key.strip_prefix(b"/")
    } else {
        key.strip_prefix(base.as_slice())
            .and_then(|tail| tail.strip_prefix(b"/"))
    };
    if key != base && !child.is_some_and(|tail| !tail.is_empty() && !tail.contains(&b'/')) {
        return Ok(None);
    }
    Ok(Some(path.into()))
}
fn resource_type(response: &Element) -> Result<String, Error> {
    let direct = response
        .children
        .iter()
        .filter(|child| child.uri == DAV && child.name == "status")
        .collect::<Vec<_>>();
    if direct.len() > 1 {
        return Err(Error::InvalidResponse);
    }
    if let Some(code) = direct.first() {
        if response
            .children
            .iter()
            .any(|child| child.uri == DAV && child.name == "propstat")
        {
            return Err(Error::InvalidResponse);
        }
        return Ok(format!(
            "Resource status {}; authorization/content unassessed",
            status(code)?
        ));
    }
    let mut kind = None;
    let mut blocks = 0;
    for block in response
        .children
        .iter()
        .filter(|child| child.uri == DAV && child.name == "propstat")
    {
        blocks += 1;
        if blocks > 16 {
            return Err(Error::ByteLimit);
        }
        if !block.text.trim().is_empty() {
            return Err(Error::InvalidResponse);
        }
        let code = status(one(block, "status")?)?;
        let prop = one(block, "prop")?;
        if !prop.text.trim().is_empty() {
            return Err(Error::InvalidResponse);
        }
        for node in prop
            .children
            .iter()
            .filter(|node| node.uri == DAV && node.name == "resourcetype")
        {
            if kind.is_some() {
                return Err(Error::InvalidResponse);
            }
            kind = Some(if code != 200 {
                format!("Resource type not assessed: property status {code}")
            } else if node.children.is_empty() && node.text.trim().is_empty() {
                "Non-collection advertisement; file kind not inferred".into()
            } else if node.text.trim().is_empty()
                && node.children.len() == 1
                && node.children[0].uri == DAV
                && node.children[0].name == "collection"
                && node.children[0].children.is_empty()
                && node.children[0].text.trim().is_empty()
            {
                "Collection advertisement".into()
            } else {
                return Err(Error::InvalidResponse);
            });
        }
    }
    if blocks == 0 {
        return Err(Error::InvalidResponse);
    }
    Ok(kind.unwrap_or_else(|| "Resource type not assessed: property not returned".into()))
}
fn decode(body: &[u8], scope: &Scope<'_>) -> Result<BTreeMap<String, Vec<String>>, Error> {
    let root = native_xml::parse(body).ok_or(Error::InvalidResponse)?;
    if root.uri != DAV || root.name != "multistatus" || !root.text.trim().is_empty() {
        return Err(Error::InvalidResponse);
    }
    let mut seen = BTreeSet::new();
    let mut resources = Vec::new();
    let mut excluded = 0;
    let mut selected = false;
    let mut complete = true;
    let base = path_key(scope.path.split('?').next().unwrap_or(scope.path))?;
    let mut failure = None;
    for (index, response) in root.children.iter().enumerate() {
        let result: Result<(), Error> = (|| {
            if index >= 64 {
                return Err(Error::ByteLimit);
            }
            if response.uri != DAV
                || response.name != "response"
                || !response.text.trim().is_empty()
            {
                return Err(Error::InvalidResponse);
            }
            let Some(path) = local_path(text(one(response, "href")?)?, scope)? else {
                excluded += 1;
                return Ok(());
            };
            let key = path_key(&path)?;
            if !seen.insert(key.clone()) {
                return Err(Error::InvalidResponse);
            }
            let kind = resource_type(response)?;
            selected |= key == base;
            resources.push(if path.len() <= 380 {
                format!("{path}: {kind}")
            } else {
                format!("Path omitted ({} bytes): {kind}", path.len())
            });
            Ok(())
        })();
        if let Err(error) = result {
            complete = false;
            failure = Some(error.reason());
            break;
        }
    }
    if !selected {
        return Err(Error::InvalidResponse);
    }
    let mut details = BTreeMap::from([
        (
            "Selected-scope advertised URI count".into(),
            vec![resources.len().to_string()],
        ),
        (
            "Selected resource and immediate-child advertisements".into(),
            resources.into_iter().take(16).collect(),
        ),
        (
            "Discarded out-of-scope response count".into(),
            vec![excluded.to_string()],
        ),
        (
            "Coverage".into(),
            vec![format!(
                "{} selected Depth-1 reply; at most 64 responses, first 16 in-scope resource advertisements displayed. Query values and out-of-scope URIs discarded; returned resources never requested; incomplete/denied properties are not empty inventory or authorization proof",
                if complete { "Complete" } else { "Incomplete" }
            )],
        ),
    ]);
    if let Some(reason) = failure {
        details.insert(
            "Remaining response assessment".into(),
            vec![format!(
                "Not assessed: {reason}; completed selected-scope observations retained"
            )],
        );
    }
    Ok(details)
}
fn row(details: BTreeMap<String, Vec<String>>, observed: bool) -> ResultRow {
    ResultRow { id: "native-http-webdav-info".into(), title: "Selected WebDAV resource advertisements".into(), status: if observed { "observed" } else { "not_assessed" }.into(), severity: "info".into(), details,
        evidence: "A current successful selected OPTIONS response advertising DAV class 1 gates one pinned Depth: 1 PROPFIND for resourcetype only. Complete bounded namespace-correct 207 XML, unique hrefs and property statuses are required; the selected resource must be present. Only the selected path and immediate children on the same scheme/host/port are retained. Encoded separators/control/percent, dot segments, duplicate identities and unsupported shapes do not expand scope. Completed selected-scope observations survive a later malformed/oversized response. Query values, out-of-scope URIs, authors, locks and unrequested properties are discarded. No redirect, returned-resource fetch, recursive traversal, file content, credential, PUT/COPY/MOVE/DELETE/LOCK or other write operation occurs. Compliance classes and resource types remain advertisements, not effective method permissions, successful content access, authorization bypass, server/OS identity or vulnerability proof".into(),
        recommendation: "Review intended collection metadata exposure and verify effective resource/method authorization separately".into() }
}
pub fn unavailable() -> ResultRow {
    row(
        BTreeMap::from([(
            "Assessment".into(),
            vec!["Not assessed: no complete supported selected WebDAV property response".into()],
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
        .map(|details| row(details, true))
        .unwrap_or_else(unavailable);
    result
        .details
        .insert("Property HTTP status".into(), vec![status.to_string()]);
    result
}
#[cfg(all(test, target_os = "linux"))]
#[path = "native_webdav_real_tests.rs"]
mod real_tests;
#[cfg(test)]
#[path = "native_webdav_tests.rs"]
mod tests;
