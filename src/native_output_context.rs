// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit inert HTML probe correspondence; no injection, script or extra request.
use crate::protocol_checks::ResultRow;
use std::collections::{BTreeMap, BTreeSet};
const OPEN: &str = "<cumo-escape-probe>";
const CLOSE: &str = "</cumo-escape-probe>";
fn markers(path: &str) -> Option<Vec<(String, String)>> {
    let query = path.split_once('?')?.1;
    if query.len() > 2048 {
        return None;
    }
    let pairs: Vec<_> = query.split('&').collect();
    if pairs.len() > 16 {
        return None;
    }
    let mut seen = BTreeSet::new();
    let mut markers = Vec::new();
    for pair in pairs {
        let (key, value) = pair.split_once('=')?;
        let key = crate::native_http_context::decode(key)?;
        if key.is_empty()
            || key.len() > 64
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            || !seen.insert(key.to_ascii_lowercase())
        {
            return None;
        }
        let value = crate::native_http_context::decode(value)?;
        let Some(nonce) = value.strip_prefix(OPEN).and_then(|s| s.strip_suffix(CLOSE)) else {
            continue;
        };
        if !(8..=32).contains(&nonce.len()) || !nonce.bytes().all(|b| b.is_ascii_alphanumeric()) {
            continue;
        }
        markers.push((key, value));
    }
    (!markers.is_empty()).then_some(markers)
}
fn matches_markup(body: &str, markers: &[(String, String)]) -> Option<Vec<String>> {
    if body.len() > 32768 || body.contains('\0') {
        return None;
    }
    let lower = body.to_ascii_lowercase();
    let mut at = 0;
    let mut count = 0;
    let mut matched = BTreeSet::new();
    while let Some(offset) = lower[at..].find('<') {
        at += offset;
        count += 1;
        if count > 2048 {
            return None;
        }
        if lower[at..].starts_with("<!--") {
            at = lower[at + 4..].find("-->")? + at + 7;
            continue;
        }
        let end = crate::native_html::end_tag(&body[at + 1..])? + at + 1;
        let raw = &body[at + 1..end];
        if raw.to_ascii_lowercase().starts_with("!doctype html") && !raw.contains(['[', ']', '<']) {
            at = end + 1;
            continue;
        }
        let closing = raw.starts_with('/');
        let tag = raw.strip_prefix('/').unwrap_or(raw);
        let length = tag
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-')
            .count();
        if length == 0 {
            return None;
        }
        let name = tag[..length].to_ascii_lowercase();
        let rest = &tag[length..];
        if !rest.is_empty() && !rest.as_bytes()[0].is_ascii_whitespace() && rest != "/" {
            return None;
        }
        if !closing
            && matches!(
                name.as_str(),
                "template" | "svg" | "math" | "noscript" | "plaintext" | "base"
            )
        {
            return None;
        }
        if !closing {
            crate::native_html::attributes(rest)?;
        }
        if !closing && name == "cumo-escape-probe" {
            for (key, value) in markers {
                if body[at..].starts_with(value) {
                    matched.insert(key.clone());
                }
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
            let marker = format!("</{name}");
            let start = lower[at..].find(&marker)? + at;
            let tail = start + marker.len();
            if !lower
                .as_bytes()
                .get(tail)
                .is_some_and(|b| b.is_ascii_whitespace() || *b == b'>')
            {
                return None;
            }
            at = tail + crate::native_html::end_tag(&body[tail..])? + 1;
        }
    }
    Some(matched.into_iter().collect())
}
pub fn assess(path: &str, body: &str) -> Option<ResultRow> {
    let markers = markers(path)?;
    let matched = matches_markup(body, &markers)?;
    if matched.is_empty() {
        return None;
    }
    Some(ResultRow{id:"native-http-inert-output-context".into(),title:"Selected inert input rendered as HTML markup".into(),status:"risk_indicator".into(),severity:"low".into(),details:BTreeMap::from([("Selected parameter names with inert markup correspondence".into(),matched)]),evidence:"An explicitly supplied query value using the inert cumo-escape-probe tag and bounded alphanumeric nonce appears as markup in the existing complete selected HTML. Comments, quoted-attribute lookalikes and raw-text/foreign/template contexts are excluded. Only parameter names are saved; nonce, query values and response snippets are discarded. No probe was generated or injected, and no extra request, script, browser execution or crawl occurred. Intentional rich-text handling may behave similarly; this is output-context evidence, not proof of executable XSS, arbitrary injection or a vulnerability".into(),recommendation:"Review the selected parameter's intended HTML handling and apply context-appropriate output encoding or a suitable markup allowlist.".into()})
}
#[cfg(test)]
mod tests {
    use super::*;
    const PATH: &str = "/selected?q=%3Ccumo-escape-probe%3EAbc12345%3C%2Fcumo-escape-probe%3E";
    const PROBE: &str = "<cumo-escape-probe>Abc12345</cumo-escape-probe>";
    #[test]
    fn only_explicit_inert_markup_is_correlated_and_its_content_is_not_saved() {
        let row = assess(PATH, &format!("<html><body>{PROBE}</body></html>")).unwrap();
        assert_eq!(row.status, "risk_indicator");
        assert_eq!(
            row.details["Selected parameter names with inert markup correspondence"],
            ["q"]
        );
        assert!(!serde_json::to_string(&row).unwrap().contains("Abc12345"));
        assert!(crate::protocol_checks::validate(&[row]));
        assert!(assess("/selected?q=other", PROBE).is_none());
        assert!(assess(&format!("{PATH}&q=other"), PROBE).is_none());
    }
    #[test]
    fn comments_attributes_raw_text_escaped_values_and_unsupported_contexts_are_not_positive() {
        for body in [
            format!("<!--{PROBE}-->"),
            format!("<div title='{PROBE}'>value</div>"),
            format!("<script>const x='{PROBE}'</script>"),
            format!("<textarea>{PROBE}</textarea>"),
            format!("<title>{PROBE}</title>"),
            format!("<svg>{PROBE}</svg>"),
            format!("<template>{PROBE}</template>"),
            "&lt;cumo-escape-probe&gt;Abc12345&lt;/cumo-escape-probe&gt;".into(),
        ] {
            assert!(assess(PATH, &body).is_none(), "{body}");
        }
    }
}
