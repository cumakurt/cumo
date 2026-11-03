// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded positive HTML metadata. No scripts, resource fetches or DOM execution.
use std::collections::BTreeMap;
fn entities(value: &str) -> String {
    let mut out = String::new();
    let mut rest = value;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at + 1..];
        let end = rest.find(';').filter(|end| *end <= 16);
        let decoded = end.and_then(|end| {
            let name = &rest[..end];
            match name {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some('\u{a0}'),
                _ => {
                    let value = if let Some(number) =
                        name.strip_prefix("#x").or_else(|| name.strip_prefix("#X"))
                    {
                        (!number.is_empty() && number.bytes().all(|b| b.is_ascii_hexdigit()))
                            .then(|| u32::from_str_radix(number, 16).ok())
                            .flatten()
                    } else {
                        name.strip_prefix('#')
                            .filter(|number| {
                                !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit())
                            })
                            .and_then(|number| number.parse::<u32>().ok())
                    };
                    value.and_then(char::from_u32).filter(|c| *c != '\0')
                }
            }
        });
        if let (Some(end), Some(c)) = (end, decoded) {
            out.push(c);
            rest = &rest[end + 1..];
        } else {
            out.push('&');
        }
    }
    out.push_str(rest);
    out
}
pub(crate) fn attributes(tag: &str) -> Option<BTreeMap<String, String>> {
    attributes_for_coverage(tag, false)
}
pub(crate) fn attributes_for_coverage(
    tag: &str,
    full_site: bool,
) -> Option<BTreeMap<String, String>> {
    let bytes = tag.as_bytes();
    let mut at = 0;
    let mut attributes = BTreeMap::new();
    let mut count = 0;
    while at < bytes.len() {
        while bytes.get(at).is_some_and(u8::is_ascii_whitespace) {
            at += 1;
        }
        if at == bytes.len() || (bytes[at] == b'/' && tag[at + 1..].trim().is_empty()) {
            break;
        }
        let start = at;
        while bytes
            .get(at)
            .is_some_and(|b| !b.is_ascii_whitespace() && !b"=/>".contains(b))
        {
            at += 1;
        }
        if at == start || at - start > 100 {
            return None;
        }
        let name = tag[start..at].to_ascii_lowercase();
        while bytes.get(at).is_some_and(u8::is_ascii_whitespace) {
            at += 1;
        }
        let value = if bytes.get(at) == Some(&b'=') {
            at += 1;
            while bytes.get(at).is_some_and(u8::is_ascii_whitespace) {
                at += 1;
            }
            let first = *bytes.get(at)?;
            if matches!(first, b'\'' | b'"') {
                at += 1;
                let start = at;
                let end = tag[at..].find(char::from(first))? + at;
                at = end + 1;
                entities(&tag[start..end])
            } else {
                let start = at;
                while bytes.get(at).is_some_and(|b| !b.is_ascii_whitespace()) {
                    at += 1;
                }
                let value = &tag[start..at];
                if value.is_empty() || value.contains(['"', '\'', '<', '=', '`']) {
                    return None;
                }
                entities(value)
            }
        } else {
            String::new()
        };
        count += 1;
        if !full_site && (count > 64 || value.len() > 4096) {
            return None;
        }
        if attributes.insert(name, value).is_some() {
            return None;
        }
    }
    Some(attributes)
}
pub(crate) fn end_tag(text: &str) -> Option<usize> {
    let mut quote = None;
    for (at, byte) in text.bytes().enumerate() {
        if let Some(expected) = quote {
            if byte == expected {
                quote = None;
            }
        } else if matches!(byte, b'\'' | b'"') {
            quote = Some(byte);
        } else if byte == b'>' {
            return Some(at);
        }
    }
    None
}
/// Extract bounded visible text for legacy metadata pages, excluding raw-text containers.
pub fn text_metadata(body: &str) -> Option<(Vec<String>, Vec<String>)> {
    if body.len() > 32768 {
        return None;
    }
    let lower = body.to_ascii_lowercase();
    let (mut text, mut headings) = (Vec::new(), Vec::new());
    let mut at = 0;
    let mut heading: Option<(String, String)> = None;
    let mut count = 0;
    while at < body.len() {
        let end = lower[at..].find('<').map_or(body.len(), |end| at + end);
        let decoded = entities(&body[at..end]);
        if decoded
            .chars()
            .any(|c| c.is_control() && !c.is_whitespace())
        {
            return None;
        }
        let visible = decoded.split_whitespace().collect::<Vec<_>>().join(" ");
        if !visible.is_empty() {
            if visible.len() > 512 || text.len() >= 256 {
                return None;
            }
            if let Some((_, value)) = &mut heading {
                if !value.is_empty() {
                    value.push(' ');
                }
                value.push_str(&visible);
                if value.len() > 512 {
                    return None;
                }
            }
            text.push(visible);
        }
        at = end;
        if at == body.len() {
            break;
        }
        count += 1;
        if count > 2048 {
            return None;
        }
        if lower[at..].starts_with("<!--") {
            at += lower[at + 4..].find("-->")? + 7;
            continue;
        }
        let end = at + 1 + end_tag(&body[at + 1..])?;
        if end - at > 8192 {
            return None;
        }
        let raw = body[at + 1..end].trim();
        let closing = raw.starts_with('/');
        let raw = raw.strip_prefix('/').unwrap_or(raw);
        let size = raw
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b':'))
            .count();
        let name = raw[..size].to_ascii_lowercase();
        let remainder = &raw[size..];
        at = end + 1;
        if size == 0
            || (!remainder.is_empty()
                && !remainder.starts_with('/')
                && !remainder.as_bytes()[0].is_ascii_whitespace())
        {
            continue;
        }
        if closing {
            if let Some((tag, value)) = &heading
                && tag == &name
            {
                if !value.is_empty() {
                    headings.push(value.clone());
                }
                heading = None;
            }
            continue;
        }
        if matches!(name.as_str(), "template" | "svg" | "math" | "plaintext") {
            return None;
        }
        if matches!(
            name.as_str(),
            "script"
                | "style"
                | "textarea"
                | "xmp"
                | "iframe"
                | "noembed"
                | "noframes"
                | "noscript"
        ) {
            let marker = format!("</{name}");
            loop {
                at += lower[at..].find(&marker)?;
                let after = at + marker.len();
                if lower
                    .as_bytes()
                    .get(after)
                    .is_some_and(|b| b.is_ascii_whitespace() || matches!(b, b'>' | b'/'))
                {
                    at = after + end_tag(&body[after..])? + 1;
                    break;
                }
                at = after;
            }
            continue;
        }
        if matches!(name.as_str(), "title" | "h1" | "h2" | "h3") {
            if heading.is_some() {
                return None;
            }
            heading = Some((name, String::new()));
        }
    }
    if heading.is_some() {
        return None;
    }
    Some((text, headings))
}
pub fn generator(body: &str) -> Option<String> {
    if body.len() > 65536 {
        return None;
    }
    let lower = body.to_ascii_lowercase();
    let mut at = 0;
    let mut count = 0;
    while let Some(found) = lower[at..].find('<') {
        at += found;
        count += 1;
        if count > 2048 {
            return None;
        }
        if lower[at..].starts_with("<!--") {
            at += lower[at + 4..].find("-->")? + 7;
            continue;
        }
        let end = at + 1 + end_tag(&body[at + 1..])?;
        if end - at > 8192 {
            return None;
        }
        let content = &body[at + 1..end];
        let name_end = content
            .bytes()
            .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'-' || *byte == b':')
            .count();
        let name = content[..name_end].to_ascii_lowercase();
        let remainder = &content[name_end..];
        at = end + 1;
        if name_end == 0 {
            continue;
        }
        if !remainder.is_empty()
            && !remainder.as_bytes()[0].is_ascii_whitespace()
            && !remainder.starts_with('/')
        {
            continue;
        }
        if matches!(name.as_str(), "template" | "svg" | "math" | "plaintext") {
            return None;
        }
        if matches!(
            name.as_str(),
            "script"
                | "style"
                | "title"
                | "textarea"
                | "xmp"
                | "iframe"
                | "noembed"
                | "noframes"
                | "noscript"
        ) {
            let marker = format!("</{name}");
            loop {
                at += lower[at..].find(&marker)?;
                let after = at + marker.len();
                if lower
                    .as_bytes()
                    .get(after)
                    .is_some_and(|b| b.is_ascii_whitespace() || matches!(b, b'>' | b'/'))
                {
                    at = after + end_tag(&body[after..])? + 1;
                    break;
                }
                at = after;
            }
            continue;
        }
        if name != "meta" {
            continue;
        }
        let attributes = attributes(remainder)?;
        if !attributes
            .get("name")
            .is_some_and(|value| value.eq_ignore_ascii_case("generator"))
        {
            continue;
        }
        let Some(value) = attributes.get("content") else {
            continue;
        };
        if value.chars().any(|c| c.is_control() && !c.is_whitespace()) {
            return None;
        }
        let value = value.split_whitespace().collect::<Vec<_>>().join(" ");
        if value.is_empty() {
            continue;
        }
        if value.len() <= 400 {
            return Some(value);
        }
        let mut end = 400;
        while !value.is_char_boundary(end) {
            end -= 1;
        }
        return Some(format!("{} [truncated]", &value[..end]));
    }
    None
}
/// Conservative complete autoindex profile: exact selected title and heading,
/// balanced markup, and bounded anchors inside a listing container.
pub(crate) fn directory_links(body: &str, path: &str) -> Option<Vec<String>> {
    if body.len() > 32768 || !path.starts_with('/') || !path.ends_with('/') {
        return None;
    }
    let expected = format!("Index of {path}");
    let mut stack = Vec::<String>::new();
    let mut captions = BTreeMap::<String, String>::new();
    let mut links = Vec::new();
    let mut at = 0;
    let mut tags = 0;
    let mut containers = 0;
    while at < body.len() {
        let next = body[at..].find('<').map_or(body.len(), |n| at + n);
        if let Some(name) = stack
            .last()
            .filter(|name| matches!(name.as_str(), "title" | "h1"))
        {
            let text = entities(&body[at..next]);
            let caption = captions.get_mut(name)?;
            caption.push_str(&text);
            if caption.len() > 2048 {
                return None;
            }
        }
        at = next;
        if at == body.len() {
            break;
        }
        tags += 1;
        if tags > 2048 {
            return None;
        }
        if body[at..].starts_with("<!--") {
            at += body[at + 4..].find("-->")? + 7;
            continue;
        }
        let end = at + 1 + end_tag(&body[at + 1..])?;
        if end - at > 8192 {
            return None;
        }
        let raw = body[at + 1..end].trim();
        at = end + 1;
        if raw.to_ascii_lowercase().starts_with("!doctype html") {
            let tail = &raw[13..];
            if raw.len() > 512
                || raw.contains(['[', ']', '<'])
                || (!tail.is_empty() && !tail.as_bytes()[0].is_ascii_whitespace())
                || !stack.is_empty()
            {
                return None;
            }
            continue;
        }
        let closing = raw.starts_with('/');
        let raw = raw.strip_prefix('/').unwrap_or(raw);
        let size = raw.bytes().take_while(u8::is_ascii_alphanumeric).count();
        if size == 0 {
            return None;
        }
        let name = raw[..size].to_ascii_lowercase();
        let rest = &raw[size..];
        if !rest.is_empty() && !rest.as_bytes()[0].is_ascii_whitespace() && rest != "/" {
            return None;
        }
        if closing {
            if !rest.trim().is_empty() || stack.pop().as_deref() != Some(name.as_str()) {
                return None;
            }
            continue;
        }
        // Base URLs and executable/foreign/raw-text content defeat this narrow profile.
        if matches!(
            name.as_str(),
            "base"
                | "script"
                | "style"
                | "template"
                | "svg"
                | "math"
                | "textarea"
                | "plaintext"
                | "iframe"
                | "xmp"
                | "noscript"
        ) {
            return None;
        }
        let attrs = attributes(rest)?;
        if stack
            .last()
            .is_some_and(|n| matches!(n.as_str(), "title" | "h1"))
        {
            return None;
        }
        if matches!(name.as_str(), "title" | "h1")
            && captions.insert(name.clone(), String::new()).is_some()
        {
            return None;
        }
        if matches!(name.as_str(), "pre" | "table" | "ul") {
            containers += 1;
        }
        if name == "a"
            && stack
                .iter()
                .any(|n| matches!(n.as_str(), "pre" | "table" | "ul"))
        {
            if stack.iter().any(|n| n == "a") {
                return None;
            }
            if let Some(href) = attrs.get("href") {
                if href.len() > 512 || links.len() >= 128 {
                    return None;
                }
                links.push(href.clone());
            }
        }
        if !matches!(
            name.as_str(),
            "hr" | "br"
                | "img"
                | "meta"
                | "link"
                | "input"
                | "wbr"
                | "area"
                | "col"
                | "embed"
                | "param"
                | "source"
                | "track"
        ) {
            if rest.trim_end().ends_with('/') || stack.len() >= 64 {
                return None;
            }
            stack.push(name);
        }
    }
    (stack.is_empty()
        && containers > 0
        && captions.get("title").is_some_and(|s| s.trim() == expected)
        && captions.get("h1").is_some_and(|s| s.trim() == expected))
    .then_some(links)
}

/// Collect inert immediate anchor advertisements, never resource bodies or DOM state.
pub(crate) fn link_advertisements(body: &str) -> Option<(Vec<String>, bool)> {
    if body.len() > 32768 {
        return None;
    }
    let lower = body.to_ascii_lowercase();
    let mut at = 0;
    let mut tags = 0;
    let mut links = Vec::new();
    let mut projects = false;
    while let Some(found) = lower[at..].find('<') {
        at += found;
        tags += 1;
        if tags > 2048 {
            return None;
        }
        if lower[at..].starts_with("<!--") {
            at += lower[at + 4..].find("-->")? + 7;
            continue;
        }
        let end = at + 1 + end_tag(&body[at + 1..])?;
        if end - at > 8192 {
            return None;
        }
        let raw = body[at + 1..end].trim();
        at = end + 1;
        if raw.to_ascii_lowercase().starts_with("!doctype html") && !raw.contains(['[', ']', '<']) {
            continue;
        }
        if raw.starts_with('/') {
            continue;
        }
        let size = raw.bytes().take_while(u8::is_ascii_alphanumeric).count();
        if size == 0 {
            return None;
        }
        let name = raw[..size].to_ascii_lowercase();
        let rest = &raw[size..];
        if !rest.is_empty() && !rest.as_bytes()[0].is_ascii_whitespace() && rest != "/" {
            return None;
        }
        let attrs = attributes(rest)?;
        if matches!(
            name.as_str(),
            "base" | "template" | "svg" | "math" | "plaintext" | "iframe" | "xmp"
        ) {
            return None;
        }
        if matches!(
            name.as_str(),
            "script" | "style" | "textarea" | "title" | "noscript" | "noembed" | "noframes"
        ) {
            let marker = format!("</{name}");
            loop {
                at += lower[at..].find(&marker)?;
                let after = at + marker.len();
                if lower
                    .as_bytes()
                    .get(after)
                    .is_some_and(|b| b.is_ascii_whitespace() || *b == b'>')
                {
                    at = after + end_tag(&body[after..])? + 1;
                    break;
                }
                at = after;
            }
            continue;
        }
        if name == "table"
            && attrs
                .get("class")
                .is_some_and(|v| v.split_ascii_whitespace().any(|v| v == "project_list"))
        {
            projects = true;
        }
        if name == "a"
            && let Some(href) = attrs.get("href")
        {
            if links.len() >= 128 || href.len() > 2048 {
                return None;
            }
            links.push(href.clone());
        }
    }
    Some((links, projects))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn generator_parses_exact_names_attributes_and_entities_without_executing_content() {
        for (html, expected) in [
            (
                "<META CONTENT='WordPress 6.8' NAME = generator>",
                "WordPress 6.8",
            ),
            (
                "<meta name=&#103;enerator content=\"Cumo &amp; Co &#x31;&#50;\">",
                "Cumo & Co 12",
            ),
            ("<meta content='one > two' name=generator />", "one > two"),
            (
                "<meta name='generator' content='  Cumo\n  test  '>",
                "Cumo test",
            ),
        ] {
            assert_eq!(generator(html).as_deref(), Some(expected), "{html}");
        }
        let long = format!("<meta name=generator content='{}'>", "中".repeat(200));
        let value = generator(&long).unwrap();
        assert!(value.len() <= 412 && value.ends_with("[truncated]"));
    }
    #[test]
    fn generator_ignores_comments_raw_text_quoted_attributes_and_non_generator_fields() {
        for html in [
            "<!-- <meta name=generator content=FAKE> -->",
            "<script>const x='<meta name=generator content=FAKE>';</script>",
            "<textarea><meta name=generator content=FAKE></textarea>",
            "<meta name=not-generator content='fake generator'>",
            "<metadata name=generator content=FAKE>",
            "<div title=\"<meta name=generator content=FAKE>\"></div>",
            "<meta name=generator name=other content=FAKE>",
            "<meta name=generator content='truncated>",
            "<template><meta name=generator content=FAKE></template>",
        ] {
            assert_eq!(generator(html), None, "{html}");
        }
        assert_eq!(generator("<script>x</scripture><meta name=generator content=FAKE></script><meta name=generator content=REAL>").as_deref(),Some("REAL"));
        assert_eq!(
            generator("<!-- ignored --><meta name=generator content=Cumo>").as_deref(),
            Some("Cumo")
        );
    }
}
