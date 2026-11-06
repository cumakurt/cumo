// SPDX-License-Identifier: AGPL-3.0-only
use std::collections::BTreeSet;
#[derive(Default)]
pub struct Document {
    pub links: Vec<String>,
    pub pagination: Vec<String>,
    pub forms: Vec<Form>,
    pub scripts: usize,
    pub script_sources: Vec<String>,
    pub omitted_script_sources: usize,
    pub absolute_scripts_without_integrity: usize,
    pub absolute_stylesheets_without_integrity: usize,
    pub insecure_stylesheets: usize,
    pub meta_csp_frame_ancestors: usize,
    pub websocket_hints: usize,
}
pub struct Form {
    pub action: String,
    pub method: String,
    pub fields: Vec<String>,
    pub password: bool,
}
fn absolute_http_reference(source: &str) -> bool {
    source
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
        || source
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
        || source.starts_with("//")
}
/// Conservative bounded HTML extraction. Ambiguous containers suppress traversal.
#[cfg(test)]
pub fn parse(body: &[u8]) -> Option<Document> {
    parse_for_coverage(body, false)
}
pub fn parse_for_coverage(body: &[u8], full_site: bool) -> Option<Document> {
    if !full_site && body.len() > 32768 {
        return None;
    }
    let body = std::str::from_utf8(body).ok()?;
    let lower = body.to_ascii_lowercase();
    let mut at = 0;
    let mut count = 0;
    let mut document = Document::default();
    let mut current: Option<Form> = None;
    while let Some(offset) = lower[at..].find('<') {
        at += offset;
        count += 1;
        if !full_site && count > 2048 {
            return None;
        }
        if lower[at..].starts_with("<!--") {
            at += lower[at + 4..].find("-->")? + 7;
            continue;
        }
        let end = at + 1 + crate::native_html::end_tag(&body[at + 1..])?;
        if !full_site && end - at > 8192 {
            return None;
        }
        let raw = body[at + 1..end].trim();
        at = end + 1;
        if raw.starts_with('!') {
            if raw.to_ascii_lowercase().starts_with("!doctype html") {
                continue;
            }
            return None;
        }
        if raw.starts_with('/') {
            if raw.eq_ignore_ascii_case("/form") {
                document.forms.push(current.take()?);
            }
            continue;
        }
        let size = raw.bytes().take_while(u8::is_ascii_alphanumeric).count();
        if size == 0 {
            return None;
        }
        let tag = raw[..size].to_ascii_lowercase();
        let attributes = crate::native_html::attributes_for_coverage(&raw[size..], full_site)?;
        if tag == "meta"
            && attributes
                .get("http-equiv")
                .is_some_and(|value| value.trim().eq_ignore_ascii_case("content-security-policy"))
            && attributes.get("content").is_some_and(|value| {
                value.split(';').any(|directive| {
                    directive
                        .split_ascii_whitespace()
                        .next()
                        .is_some_and(|name| name.eq_ignore_ascii_case("frame-ancestors"))
                })
            })
        {
            document.meta_csp_frame_ancestors += 1;
        }
        if !full_site
            && matches!(
                tag.as_str(),
                "base" | "template" | "svg" | "math" | "plaintext" | "xmp" | "iframe"
            )
        {
            return None;
        }
        if matches!(tag.as_str(), "a" | "link")
            && let Some(href) = attributes.get("href")
        {
            let pagination = attributes.get("rel").is_some_and(|rel| {
                rel.split_ascii_whitespace().any(|token| {
                    token.eq_ignore_ascii_case("next") || token.eq_ignore_ascii_case("prev")
                })
            });
            if !full_site && document.links.len() + document.pagination.len() >= 128 {
                return None;
            }
            if pagination {
                document.pagination.push(href.clone());
            } else if tag == "a" {
                document.links.push(href.clone());
            }
        }
        if full_site
            && tag == "iframe"
            && let Some(source) = attributes.get("src")
        {
            document.links.push(source.clone());
        }
        if tag == "script"
            && let Some(source) = attributes.get("src")
            && absolute_http_reference(source)
            && attributes
                .get("integrity")
                .is_none_or(|value| value.trim().is_empty())
        {
            document.absolute_scripts_without_integrity += 1;
        }
        if tag == "link"
            && attributes.get("rel").is_some_and(|rel| {
                rel.split_ascii_whitespace()
                    .any(|token| token.eq_ignore_ascii_case("stylesheet"))
            })
            && attributes
                .get("href")
                .is_some_and(|href| absolute_http_reference(href))
            && attributes
                .get("integrity")
                .is_none_or(|value| value.trim().is_empty())
        {
            document.absolute_stylesheets_without_integrity += 1;
        }
        if tag == "link"
            && attributes.get("rel").is_some_and(|rel| {
                rel.split_ascii_whitespace()
                    .any(|token| token.eq_ignore_ascii_case("stylesheet"))
            })
            && attributes.get("href").is_some_and(|href| {
                href.get(..7)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
            })
        {
            document.insecure_stylesheets += 1;
        }
        if tag == "script"
            && let Some(source) = attributes.get("src").filter(|value| !value.is_empty())
            && !document.script_sources.contains(source)
        {
            if document.script_sources.len() < super::javascript::MAX_SCRIPT_ASSETS {
                document.script_sources.push(source.clone());
            } else {
                document.omitted_script_sources += 1;
            }
        }
        if tag == "form" {
            if current.is_some() || (!full_site && document.forms.len() >= 16) {
                return None;
            }
            current = Some(Form {
                action: attributes.get("action").cloned().unwrap_or_default(),
                method: attributes
                    .get("method")
                    .map(|s| s.to_ascii_uppercase())
                    .unwrap_or_else(|| "GET".into()),
                fields: vec![],
                password: false,
            });
        }
        if matches!(tag.as_str(), "input" | "select" | "textarea" | "button")
            && let Some(form) = current.as_mut()
        {
            if let Some(name) = attributes.get("name")
                && super::scope::valid_name(name)
                && !form.fields.contains(name)
            {
                if !full_site && form.fields.len() >= 64 {
                    return None;
                }
                form.fields.push(name.clone());
            }
            form.password |= tag == "input"
                && attributes
                    .get("type")
                    .is_some_and(|s| s.eq_ignore_ascii_case("password"));
        }
        if matches!(
            tag.as_str(),
            "script" | "style" | "textarea" | "title" | "noscript" | "noembed" | "noframes"
        ) {
            let marker = format!("</{tag}");
            let start = at;
            loop {
                at += lower[at..].find(&marker)?;
                let after = at + marker.len();
                if lower
                    .as_bytes()
                    .get(after)
                    .is_some_and(|b| b.is_ascii_whitespace() || *b == b'>')
                {
                    let end = after + crate::native_html::end_tag(&body[after..])? + 1;
                    if tag == "script" {
                        document.scripts += 1;
                        document.websocket_hints +=
                            usize::from(body[start..at].contains("WebSocket("));
                    }
                    at = end;
                    break;
                }
                at = after;
            }
        }
    }
    if current.is_some() {
        return None;
    }
    let mut seen = BTreeSet::new();
    document.links.retain(|link| seen.insert(link.clone()));
    Some(document)
}

#[cfg(test)]
mod coverage_tests {
    #[test]
    fn script_sources_are_deduplicated_and_bounded_without_executing_inline_code() {
        let scripts = (0..super::super::javascript::MAX_SCRIPT_ASSETS + 3)
            .map(|index| format!("<script src='/bundle-{index}.js'></script>"))
            .collect::<String>();
        let body = format!(
            "<!-- <script src='/comment.js'></script> --><script>fetch('/inline')</script>{scripts}<script src='/bundle-0.js'></script>"
        );
        let document = super::parse_for_coverage(body.as_bytes(), false).unwrap();
        assert_eq!(
            document.script_sources.len(),
            super::super::javascript::MAX_SCRIPT_ASSETS
        );
        assert_eq!(document.omitted_script_sources, 3);
        assert!(
            !document
                .script_sources
                .iter()
                .any(|source| source.contains("comment"))
        );
    }
    #[test]
    fn whole_site_html_keeps_links_after_large_svg_and_many_elements() {
        let vector = "M 1 2 ".repeat(2500);
        let links = (0..200)
            .map(|index| format!("<a href='/catalog/item-{index}'>Item</a>"))
            .collect::<String>();
        let html = format!(
            "<!doctype html><html><body><svg><path d='{vector}'/></svg>{links}</body></html>"
        );
        assert!(super::parse_for_coverage(html.as_bytes(), false).is_none());
        let document = super::parse_for_coverage(html.as_bytes(), true)
            .expect("Inline vector graphics must not hide the site's links");
        assert_eq!(document.links.len(), 200);
        assert!(
            document
                .links
                .iter()
                .any(|path| path == "/catalog/item-199")
        );
    }
}
