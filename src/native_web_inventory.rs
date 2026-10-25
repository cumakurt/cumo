// SPDX-License-Identifier: AGPL-3.0-only
//! Selected public web metadata; no crawler, asset fetch or account authentication.
use crate::protocol_checks::ResultRow;
use std::collections::{BTreeMap, BTreeSet};
fn row(id: &str, title: &str, details: BTreeMap<String, Vec<String>>, evidence: &str) -> ResultRow {
    ResultRow {
        id: id.into(),
        title: title.into(),
        status: "observed".into(),
        severity: "info".into(),
        details,
        evidence: evidence.into(),
        ..Default::default()
    }
}
fn ascii_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"_-".contains(&b)
}
fn tracking(body: &str) -> Option<ResultRow> {
    let mut ads = BTreeSet::new();
    let bytes = body.as_bytes();
    for (marker, label) in [
        ("UA-", "Legacy Analytics identifier"),
        ("G-", "Analytics measurement identifier"),
        ("pub-", "AdSense publisher identifier"),
    ] {
        for (at, _) in body.match_indices(marker).take(128) {
            if at > 0 && ascii_token(bytes[at - 1]) {
                continue;
            }
            let end = bytes[at..]
                .iter()
                .position(|b| !ascii_token(*b))
                .map_or(bytes.len(), |n| at + n);
            let value = &body[at..end];
            let suffix = &value[marker.len()..];
            let valid = match marker {
                "UA-" => suffix.split_once('-').is_some_and(|(account, index)| {
                    (4..=12).contains(&account.len())
                        && (1..=3).contains(&index.len())
                        && account
                            .bytes()
                            .chain(index.bytes())
                            .all(|b| b.is_ascii_digit())
                }),
                "G-" => {
                    (4..=20).contains(&suffix.len())
                        && suffix
                            .bytes()
                            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                }
                _ => suffix.len() == 16 && suffix.bytes().all(|b| b.is_ascii_digit()),
            };
            if valid && ads.len() < 32 {
                ads.insert(format!("{label}: {value}"));
            }
        }
    }
    if ads.is_empty() {
        return None;
    }
    Some(row(
        "native-http-affiliate-identifiers",
        "Selected analytics/publisher identifier advertisements",
        BTreeMap::from([(
            "Identifier-shaped advertisements".into(),
            ads.into_iter().take(16).collect(),
        )]),
        "Bounded typed Analytics/AdSense identifier-shaped literals in the existing complete selected HTML only. Identifiers may appear in inert examples/comments and do not prove script execution, active tracking, ownership, affiliation, identity equivalence, privacy compliance or a vulnerability. At most128 candidate occurrences per prefix and first16 distinct advertisements are displayed. No script, third-party endpoint, shortened URL, returned link, account or correlation-network request is made; arbitrary content, cookies, tokens and URL queries are discarded",
    ))
}
fn grep(body: &str) -> Option<ResultRow> {
    let (fragments, _) = crate::native_html::text_metadata(body)?;
    let mut emails = BTreeSet::new();
    let mut addresses = BTreeSet::new();
    let mut capped = false;
    for fragment in &fragments {
        for part in fragment
            .split(|c: char| c.is_whitespace() || "<>\"'(){};,=".contains(c))
            .take(2048)
        {
            let value = part.trim_matches(|c: char| "[]!.?".contains(c));
            if let Ok(address) = value.parse::<std::net::IpAddr>() {
                if addresses.len() < 128 {
                    addresses.insert(address);
                } else {
                    capped = true;
                }
            }
            let value = value.trim_end_matches(['.', ':']);
            if let Some((local, domain)) = value.split_once('@') {
                let valid = local.len() <= 64
                    && !local.is_empty()
                    && !local.starts_with('.')
                    && !local.ends_with('.')
                    && !local.contains("..")
                    && local
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b".!#$%&*+-/=?^_`{|}~".contains(&b))
                    && domain.len() <= 253
                    && domain.contains('.')
                    && domain.split('.').all(|label| {
                        !label.is_empty()
                            && label.len() <= 63
                            && !label.starts_with('-')
                            && !label.ends_with('-')
                            && label
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    });
                if valid {
                    if emails.len() < 128 {
                        emails.insert(value.to_ascii_lowercase());
                    } else {
                        capped = true;
                    }
                }
            }
        }
    }
    Some(row(
        "native-http-grep",
        "Selected visible-text contact/address candidate counts",
        BTreeMap::from([(
            "Redacted candidate counts".into(),
            vec![format!(
                "{} distinct email-shaped candidates; {} distinct IP-literal candidates; identity retention cap reached: {capped}",
                emails.len(),
                addresses.len()
            )],
        )]),
        "Built-in bounded email-shape/IP-literal matching on visible-text fragments from the existing complete selected HTML. Raw-text containers, comments and attributes are excluded; candidates are not validated mailboxes, hosts, secrets or vulnerability evidence. Values, snippets, full response contents and user identifiers are discarded. The counts describe this supported selected fragment only, not global absence or exposure severity. No arbitrary regular expression, crawler, resource fetch, lookup, third-party query, recipient contact or returned-target operation occurs",
    ))
}
fn resource_links(body: &str) -> Option<Vec<String>> {
    if body.len() > 32768 {
        return None;
    }
    let lower = body.to_ascii_lowercase();
    let mut at = 0;
    let mut tags = 0;
    let mut out = Vec::new();
    while let Some(offset) = lower[at..].find('<') {
        at += offset;
        tags += 1;
        if tags > 2048 {
            return None;
        }
        if lower[at..].starts_with("<!--") {
            at = lower[at + 4..].find("-->")? + at + 7;
            continue;
        }
        let end = crate::native_html::end_tag(&body[at + 1..])? + at + 1;
        let raw = &body[at + 1..end];
        let closing = raw.starts_with('/');
        let raw = raw.trim_start_matches('/');
        let length = raw
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-')
            .count();
        if length == 0 {
            at = end + 1;
            continue;
        }
        let name = raw[..length].to_ascii_lowercase();
        if !closing
            && matches!(
                name.as_str(),
                "base" | "template" | "svg" | "math" | "noscript" | "plaintext"
            )
        {
            return None;
        }
        if !closing && matches!(name.as_str(), "script" | "link" | "img" | "a") {
            let attributes = crate::native_html::attributes(&raw[length..])?;
            let attribute = if matches!(name.as_str(), "script" | "img") {
                "src"
            } else {
                "href"
            };
            if let Some(value) = attributes.get(attribute) {
                if out.len() >= 128 {
                    return None;
                }
                out.push(value.clone());
            }
        }
        at = end + 1;
        if !closing
            && matches!(
                name.as_str(),
                "script"
                    | "style"
                    | "textarea"
                    | "title"
                    | "xmp"
                    | "iframe"
                    | "noembed"
                    | "noframes"
            )
        {
            let close = format!("</{name}");
            let offset = lower[at..].find(&close)? + at;
            let next = lower.as_bytes().get(offset + close.len())?;
            if *next != b'>' && !next.is_ascii_whitespace() {
                return None;
            }
            at = crate::native_html::end_tag(&body[offset + 2..])? + offset + 3;
        }
    }
    Some(out)
}
fn wordpress(host: &str, port: u16, scheme: &str, body: &str) -> Option<ResultRow> {
    let links = resource_links(body)?;
    let mut plugins = BTreeSet::new();
    let mut themes = BTreeSet::new();
    for href in links {
        let path = if href.starts_with("http://") || href.starts_with("https://") {
            let Ok(target) = crate::targets::Target::parse(&href) else {
                continue;
            };
            if !target.host.eq_ignore_ascii_case(host)
                || target.scheme.as_deref() != Some(scheme)
                || target
                    .port
                    .unwrap_or(if scheme == "https" { 443 } else { 80 })
                    != port
            {
                continue;
            }
            target.path
        } else {
            if !href.starts_with('/') || href.starts_with("//") {
                continue;
            }
            href
        };
        let path = path.split(['?', '#']).next()?;
        if path.contains(['%', '\\']) || path.split('/').any(|p| matches!(p, "." | "..")) {
            continue;
        }
        let Some((_, suffix)) = path.split_once("/wp-content/") else {
            continue;
        };
        let mut pieces = suffix.split('/');
        let kind = pieces.next()?;
        let slug = pieces.next()?;
        if slug.is_empty()
            || slug.len() > 80
            || !slug
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        {
            continue;
        }
        match kind {
            "plugins" if plugins.len() < 32 => {
                plugins.insert(slug.to_string());
            }
            "themes" if themes.len() < 32 => {
                themes.insert(slug.to_string());
            }
            _ => {}
        }
    }
    if plugins.is_empty() && themes.is_empty() {
        return None;
    }
    Some(row(
        "native-http-wordpress-components",
        "Selected WordPress component-path advertisements",
        BTreeMap::from([
            (
                "Plugin path advertisements".into(),
                plugins.into_iter().take(16).collect(),
            ),
            (
                "Theme path advertisements".into(),
                themes.into_iter().take(16).collect(),
            ),
        ]),
        "Bounded plugin/theme slug advertisements from real resource/link attributes in the existing complete selected HTML only. Same-origin absolute/root-relative URLs are required; comments/raw-text lookalikes, foreign/template/base contexts, encoded separators, dot segments and query values do not become inventory. First16 slugs per kind are displayed; no wordlist, asset fetch, module probe, installed/enabled component, version, patched state, access or vulnerability claim. Returned resources are never requested and identifiers are not converted to targets",
    ))
}
pub fn html(host: &str, port: u16, scheme: &str, body: &str) -> Vec<ResultRow> {
    if body.len() > 32768 {
        return vec![];
    }
    [
        tracking(body),
        grep(body),
        wordpress(host, port, scheme, body),
    ]
    .into_iter()
    .flatten()
    .collect()
}
#[cfg(test)]
#[path = "native_web_inventory_tests.rs"]
mod tests;
