// SPDX-License-Identifier: AGPL-3.0-only
//! Comment exposure measurements without retaining arbitrary source or secrets.
use crate::protocol_checks::ResultRow;
use std::collections::BTreeMap;
pub fn assess(body: &str) -> Option<ResultRow> {
    if body.len() > 32768 || body.contains('\0') {
        return None;
    }
    let lower = body.to_ascii_lowercase();
    let (mut at, mut tags, mut comments, mut bytes) = (0, 0, 0, 0);
    let mut conditional = 0;
    let mut malformed = false;
    while at < body.len() {
        let Some(offset) = lower[at..].find('<') else {
            break;
        };
        at += offset;
        tags += 1;
        if tags > 2048 {
            return None;
        }
        if lower[at..].starts_with("<!--") {
            let Some(end) = lower[at + 4..].find("-->").map(|n| n + at + 4) else {
                malformed = true;
                break;
            };
            let content = &body[at + 4..end];
            if content.contains("--")
                || content.starts_with('>')
                || content.starts_with("->")
                || content.ends_with('-')
            {
                malformed = true;
                break;
            }
            comments += 1;
            bytes += content.len();
            if comments > 128 {
                return None;
            }
            if content
                .trim_start()
                .to_ascii_lowercase()
                .starts_with("[if ")
            {
                conditional += 1;
            }
            at = end + 3;
            continue;
        }
        let end = crate::native_html::end_tag(&body[at + 1..])? + at + 1;
        let tag = &lower[at + 1..end];
        let name = tag
            .split(|c: char| c.is_ascii_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        // Template/foreign/legacy text modes need browser parsing context we do not emulate.
        if matches!(name, "template" | "svg" | "math" | "plaintext" | "noscript") {
            return None;
        }
        at = end + 1;
        if matches!(
            name,
            "script" | "style" | "textarea" | "title" | "xmp" | "iframe" | "noembed" | "noframes"
        ) {
            let close = format!("</{name}");
            let offset = lower[at..].find(&close)? + at;
            let after = lower.as_bytes().get(offset + close.len())?;
            if !after.is_ascii_whitespace() && *after != b'>' {
                return None;
            }
            at = crate::native_html::end_tag(&body[offset + 2..])? + offset + 3;
        }
    }
    if comments == 0 && !malformed {
        return None;
    }
    Some(ResultRow {id:"native-http-comments".into(),title:"Selected HTML comment exposure inventory".into(),status:if malformed {"not_assessed"} else {"observed"}.into(),severity:"info".into(),details:if malformed {BTreeMap::new()} else {BTreeMap::from([("Comment measurements".into(),vec![format!("{comments} complete comments; {bytes} UTF-8 content bytes; {conditional} conditional-comment advertisements")])])},evidence:if malformed {"Ambiguous or incomplete HTML comment syntax; measurements discarded"} else {"Bounded comment measurements from an existing complete selected HTML response. Comment contents, source code, paths, tokens and secrets are discarded. Raw-text and quoted-attribute lookalikes are excluded. Comments alone do not establish sensitive data disclosure or a vulnerability; no extra request, evaluation or crawl occurred"}.into(),..Default::default()})
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn measures_real_comments_without_retaining_content_or_raw_text_lookalikes() {
        let row=assess("<html><div title='<!-- fake -->'></div><script><!-- script token --></script><textarea><!-- inert --></textarea><!-- private_key=SECRET path=/srv/private --><!--[if IE]>legacy<![endif]--></html>").unwrap();
        assert_eq!(row.status, "observed");
        assert!(row.details["Comment measurements"][0].starts_with("2 complete"));
        let json = serde_json::to_string(&row).unwrap();
        assert!(!json.contains("SECRET"));
        assert!(!json.contains("/srv/private"));
        assert!(crate::protocol_checks::validate(&[row]));
    }
    #[test]
    fn incomplete_ambiguous_and_unsupported_contexts_do_not_create_clean_results() {
        for body in [
            "<!-- unclosed",
            "<!-- illegal -- token -->",
            "<!-->bad-->",
            "<!--bad--->",
        ] {
            assert_eq!(assess(body).unwrap().status, "not_assessed");
        }
        for body in [
            "<template><!-- inert --></template>",
            "<script><!-- fake -->",
            "<svg><!-- foreign --></svg>",
        ] {
            assert!(assess(body).is_none());
        }
        assert!(assess("<html>no comments</html>").is_none());
    }
}
