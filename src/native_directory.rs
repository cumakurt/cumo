// SPDX-License-Identifier: AGPL-3.0-only
//! Offline selected-response directory advertisements; never follows entries.
use crate::protocol_checks::ResultRow;
use std::collections::{BTreeMap, BTreeSet};

fn entry(href: &str) -> Option<(String, bool)> {
    let directory = href.ends_with('/');
    let segment = href.strip_suffix('/').unwrap_or(href);
    if segment.is_empty() || segment.len() > 160 || !segment.is_ascii() {
        return None;
    }
    let mut decoded = Vec::new();
    let bytes = segment.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        if byte == b'%' {
            let pair = segment.get(at + 1..at + 3)?;
            if !pair.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            decoded.push(u8::from_str_radix(pair, 16).ok()?);
            at += 3;
        } else {
            if !(byte.is_ascii_alphanumeric() || b"-._~!$&'()+,;=@".contains(&byte)) {
                return None;
            }
            decoded.push(byte);
            at += 1;
        }
    }
    let text = std::str::from_utf8(&decoded).ok()?;
    if matches!(text, "." | "..")
        || text
            .chars()
            .any(|c| c.is_control() || "/\\:?#%".contains(c))
    {
        return None;
    }
    // Preserve the advertised URL segment instead of guessing filesystem encoding.
    Some((href.to_owned(), directory))
}
pub fn assess(path: &str, body: &str) -> Option<ResultRow> {
    let selected = path.split('?').next()?;
    let links = crate::native_html::directory_links(body, selected)?;
    let mut files = BTreeSet::new();
    let mut directories = BTreeSet::new();
    let mut excluded = 0;
    for href in links {
        if let Some((name, directory)) = entry(&href) {
            if directory {
                directories.insert(name);
            } else {
                files.insert(name);
            }
        } else {
            excluded += 1;
        }
    }
    // A supported empty listing is an advertisement, not proof the directory is empty.
    let mut details = BTreeMap::from([
        (
            "Advertised file segments".into(),
            files.iter().take(16).cloned().collect(),
        ),
        (
            "Advertised directory segments".into(),
            directories.iter().take(16).cloned().collect(),
        ),
        (
            "Scope and limits".into(),
            vec![format!(
                "{} distinct file advertisements; {} distinct directory advertisements; {excluded} excluded link advertisements; at most 16 segments per kind displayed; no filesystem counts inferred",
                files.len(),
                directories.len()
            )],
        ),
    ]);
    details.retain(|_, values: &mut Vec<String>| !values.is_empty());
    Some(ResultRow {
        id: "native-http-directory-listing".into(), title: "Selected directory index advertisements".into(),
        status: "observed".into(), severity: "info".into(), details,
        evidence: "A complete bounded HTTP 200 HTML response already collected at the selected path matched equal Index of title/heading and a balanced listing container. Only immediate relative URL segments are summarized; parent, absolute, recursive, query, fragment, encoded delimiter and unsupported links are excluded. Names remain encoded advertisements and do not verify filesystem existence, readability, file contents, effective authorization, server product, OS or a vulnerability. No extra request, returned link, sorting link, directory traversal, file download or script execution occurred. Unsupported, large, truncated, customized and non-HTML indexes remain unassessed; absence is not a clean result".into(),
        recommendation: "Review whether these directory advertisements are intended for this endpoint and independently verify access policy".into(),
    })
}
#[cfg(test)]
#[path = "native_directory_tests.rs"]
mod tests;
