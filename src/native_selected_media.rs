// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded selected-resource metadata. Never request tracks, files or sessions.
use crate::protocol_checks::ResultRow;
use std::collections::{BTreeMap, BTreeSet};
fn row(id: &str, title: &str) -> ResultRow {
    ResultRow{id:id.into(),title:title.into(),status:"not_assessed".into(),severity:"info".into(),evidence:"No complete supported selected-resource metadata response; authentication, availability, complete inventory and effective access remain unassessed".into(),..Default::default()}
}
pub fn daap_selected(path: &str) -> bool {
    matches!(path, "/server-info" | "/databases")
}
pub fn vlc_selected(path: &str) -> bool {
    let Some(query) = path.strip_prefix("/secure?") else {
        return false;
    };
    let fields = query
        .split('&')
        .filter_map(|p| p.split_once('='))
        .collect::<Vec<_>>();
    fields.len() == 2
        && fields
            .iter()
            .filter(|(k, v)| *k == "command" && *v == "browse")
            .count()
            == 1
        && fields
            .iter()
            .filter(|(k, v)| *k == "dir" && !v.is_empty())
            .count()
            == 1
        && query.split('&').count() == 2
}
fn text(bytes: &[u8]) -> Option<String> {
    let value = std::str::from_utf8(bytes).ok()?;
    (value.len() <= 160 && !value.is_empty() && !value.chars().any(char::is_control))
        .then(|| value.into())
}
fn blocks(bytes: &[u8]) -> Option<BTreeMap<[u8; 4], &[u8]>> {
    let mut at = 0;
    let mut out = BTreeMap::new();
    let mut count = 0;
    while at < bytes.len() {
        count += 1;
        if count > 128 {
            return None;
        }
        let tag: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
        if !tag.iter().all(u8::is_ascii_alphanumeric) {
            return None;
        }
        let size = u32::from_be_bytes(bytes.get(at + 4..at + 8)?.try_into().ok()?) as usize;
        at += 8;
        let end = at.checked_add(size)?;
        let body = bytes.get(at..end)?;
        if out.insert(tag, body).is_some() {
            return None;
        }
        at = end;
    }
    Some(out)
}
fn number(bytes: &&[u8]) -> Option<u32> {
    Some(u32::from_be_bytes((*bytes).try_into().ok()?))
}
fn daap_details(path: &str, body: &[u8]) -> Option<BTreeMap<String, Vec<String>>> {
    let root = blocks(body)?;
    let container = if path == "/server-info" {
        b"msrv"
    } else {
        b"avdb"
    };
    if root.len() != 1 {
        return None;
    }
    let fields = blocks(root.get(container)?)?;
    if fields.get(b"mstt").and_then(number) != Some(200) {
        return None;
    }
    let mut details = BTreeMap::new();
    if path == "/server-info" {
        details.insert(
            "Server name advertisement".into(),
            vec![text(fields.get(b"minm")?)?],
        );
        for (tag, label) in [
            (b"mpro", "DMAP protocol version advertisement"),
            (b"apro", "DAAP protocol version advertisement"),
        ] {
            if let Some(value) = fields.get(tag).and_then(number) {
                details.insert(
                    label.into(),
                    vec![format!("{}.{}", value >> 16, value & 65535)],
                );
            }
        }
    } else {
        let listing = *fields.get(b"mlcl")?;
        let mut at = 0;
        let mut libraries = Vec::new();
        let mut total = 0;
        while at < listing.len() {
            if total >= 128 || listing.get(at..at + 4)? != b"mlit" {
                return None;
            }
            let size = u32::from_be_bytes(listing.get(at + 4..at + 8)?.try_into().ok()?) as usize;
            at += 8;
            let end = at.checked_add(size)?;
            let item = blocks(listing.get(at..end)?)?;
            total += 1;
            let name = text(item.get(b"minm")?)?;
            if libraries.len() < 16 {
                libraries.push(name);
            }
            at = end;
        }
        if let Some(returned) = fields.get(b"mrco").and_then(number)
            && returned as usize != total
        {
            return None;
        }
        details.insert("Library name advertisements".into(), libraries);
        details.insert("Returned metadata count".into(),vec![format!("{total} returned entries; first 16 names displayed; no complete library or track inventory claim")]);
    }
    Some(details)
}
pub fn daap(path: &str, status: u16, mime: Option<&str>, body: &[u8]) -> ResultRow {
    let mut result = row(
        "native-daap-library",
        "Selected DAAP server/library advertisements",
    );
    if daap_selected(path)
        && status == 200
        && body.len() <= 32768
        && mime.is_some_and(|m| {
            m.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/x-dmap-tagged")
        })
        && let Some(details) = daap_details(path, body)
    {
        result.status = "observed".into();
        result.details = details;
        result.evidence="Complete bounded selected server-info or databases DMAP response with typed status, length-delimited tags and bounded names. Session IDs, persistent identifiers, track metadata and unknown fields are discarded. Only the explicitly selected URI was requested; no login, session creation, media list, playback, file, returned URI or stored credential use. Names and versions are advertisements, not effective access, installed release or vulnerability proof".into();
    }
    result
}
pub fn vlc(path: &str, status: u16, mime: Option<&str>, body: &[u8]) -> ResultRow {
    let mut result = row(
        "native-http-vlc-browse",
        "Explicit selected browse-response metadata",
    );
    if !vlc_selected(path)
        || status != 200
        || !mime.is_some_and(|m| {
            m.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/json")
        })
    {
        return result;
    }
    let parsed = (|| {
        let value = crate::native_json::parse(body)?;
        let object = value.as_object()?;
        if object.contains_key("errorMessage") {
            return None;
        }
        let files = object.get("files")?.as_array()?;
        if files.len() > 128 {
            return None;
        }
        let mut names = Vec::new();
        let mut seen = BTreeSet::new();
        for file in files {
            let file = file.as_object()?;
            let path = file.get("path")?.as_str()?;
            if path.len() > 1024 || path.chars().any(char::is_control) {
                return None;
            }
            let name = path
                .trim_end_matches(['/', '\\'])
                .rsplit(['/', '\\'])
                .next()?;
            if name.is_empty() || name.len() > 160 || matches!(name, "." | "..") {
                return None;
            }
            if !seen.insert(name) {
                return None;
            }
            let kind = match file.get("isDirectory") {
                Some(v) => {
                    if v.as_bool()? {
                        "directory advertisement"
                    } else {
                        "non-directory advertisement"
                    }
                }
                None => "type not advertised",
            };
            if names.len() < 16 {
                names.push(format!("{name}: {kind}"));
            }
        }
        Some((names, files.len()))
    })();
    if let Some((names, count)) = parsed {
        result.status = "observed".into();
        result.details = BTreeMap::from([
            ("Selected entry-name advertisements".into(), names),
            (
                "Returned metadata count".into(),
                vec![format!(
                    "{count} entries; first 16 displayed; paths discarded"
                )],
            ),
        ]);
        result.evidence="Complete bounded JSON metadata from an explicitly selected /secure?command=browse&dir=... URI. Query, full paths, raw errors and unrelated fields are discarded; only final entry names and optional boolean directory advertisements are retained. This response shape alone does not prove a specific product or effective file access. No directory guess, recursion, returned path request, file retrieval, playback or credential replay occurred".into();
    }
    result
}
#[cfg(test)]
#[path = "native_selected_media_tests.rs"]
mod tests;
