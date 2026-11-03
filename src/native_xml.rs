// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded UTF-8 metadata XML; no DTD, external entities, resource access or execution.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
#[derive(Debug)]
pub struct Element {
    namespaces: Arc<BTreeMap<String, String>>,
    pub uri: String,
    pub name: String,
    pub attributes: BTreeMap<(String, String), String>,
    pub text: String,
    pub children: Vec<Element>,
}
impl Element {
    /// Resolve QName-valued metadata in this element's own namespace scope.
    pub fn expanded_name<'a>(&'a self, value: &'a str) -> Option<(&'a str, &'a str)> {
        let (prefix, local) = qname(value)?;
        let uri = if prefix.is_empty() {
            self.namespaces.get("").map(String::as_str).unwrap_or("")
        } else {
            self.namespaces.get(prefix)?.as_str()
        };
        Some((uri, local))
    }
    pub fn child(&self, uri: &str, name: &str) -> Option<&Self> {
        let mut values = self
            .children
            .iter()
            .filter(|child| child.uri == uri && child.name == name);
        let first = values.next()?;
        values.next().is_none().then_some(first)
    }
    pub fn scalar(&self) -> Option<&str> {
        self.children.is_empty().then(|| self.text.trim())
    }
}
fn character(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r') || (c >= ' ' && c != '\u{fffe}' && c != '\u{ffff}')
}
fn decode(value: &str) -> Option<String> {
    let mut out = String::new();
    let mut rest = value;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at + 1..];
        let end = rest.find(';').filter(|end| *end <= 12)?;
        let entity = &rest[..end];
        let decoded = match entity {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let (radix, digits) = if let Some(digits) = entity.strip_prefix("#x") {
                    (16, digits)
                } else {
                    (10, entity.strip_prefix('#')?)
                };
                if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
                    return None;
                }
                char::from_u32(u32::from_str_radix(digits, radix).ok()?)?
            }
        };
        if !character(decoded) {
            return None;
        }
        out.push(decoded);
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    out.chars().all(character).then_some(out)
}
fn qname(name: &str) -> Option<(&str, &str)> {
    let (prefix, local) = name.split_once(':').unwrap_or(("", name));
    for part in [prefix, local] {
        if part.is_empty() {
            continue;
        }
        if !part.as_bytes()[0].is_ascii_alphabetic() && !part.starts_with('_') {
            return None;
        }
        if !part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return None;
        }
    }
    if local.is_empty() || (prefix.is_empty() && name.contains(':')) || name.len() > 100 {
        return None;
    }
    Some((prefix, local))
}
fn name_at<'a>(text: &'a str, at: &mut usize) -> Option<&'a str> {
    let start = *at;
    while text
        .as_bytes()
        .get(*at)
        .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
    {
        *at += 1;
    }
    let name = &text[start..*at];
    qname(name)?;
    Some(name)
}
fn attributes(tag: &str) -> Option<(&str, BTreeMap<String, String>)> {
    let mut at = 0;
    let name = name_at(tag, &mut at)?;
    let mut attributes = BTreeMap::new();
    while at < tag.len() {
        let start = at;
        while tag.as_bytes().get(at).is_some_and(u8::is_ascii_whitespace) {
            at += 1;
        }
        if at == tag.len() {
            break;
        }
        if at == start || attributes.len() >= 32 {
            return None;
        }
        let name = name_at(tag, &mut at)?;
        while tag.as_bytes().get(at).is_some_and(u8::is_ascii_whitespace) {
            at += 1;
        }
        if tag.as_bytes().get(at) != Some(&b'=') {
            return None;
        }
        at += 1;
        while tag.as_bytes().get(at).is_some_and(u8::is_ascii_whitespace) {
            at += 1;
        }
        let quote = *tag.as_bytes().get(at)?;
        if !matches!(quote, b'\'' | b'"') {
            return None;
        }
        at += 1;
        let end = at + tag[at..].find(char::from(quote))?;
        let raw = &tag[at..end];
        if raw.len() > 1024 || raw.contains('<') {
            return None;
        }
        let value = decode(raw)?;
        if attributes.insert(name.into(), value).is_some() {
            return None;
        }
        at = end + 1;
    }
    Some((name, attributes))
}
struct Frame {
    raw: String,
    node: Element,
    namespaces: Arc<BTreeMap<String, String>>,
}
fn attach(node: Element, stack: &mut [Frame], root: &mut Option<Element>) -> Option<()> {
    if let Some(parent) = stack.last_mut() {
        parent.node.children.push(node);
    } else if root.replace(node).is_some() {
        return None;
    }
    Some(())
}
pub fn parse(bytes: &[u8]) -> Option<Element> {
    parse_for_coverage(bytes, false)
}
pub(crate) fn parse_for_coverage(bytes: &[u8], full_site: bool) -> Option<Element> {
    if !full_site && bytes.len() > 32768 {
        return None;
    }
    let text = std::str::from_utf8(bytes)
        .ok()?
        .trim_start_matches('\u{feff}');
    if !text.chars().all(character) {
        return None;
    }
    let mut stack: Vec<Frame> = Vec::new();
    let mut root = None;
    let mut at = 0;
    let mut count = 0;
    let mut declaration = false;
    while at < text.len() {
        if text.as_bytes()[at] != b'<' {
            let end = text[at..].find('<').map_or(text.len(), |end| at + end);
            let raw = &text[at..end];
            if raw.contains("]]>") {
                return None;
            }
            let value = decode(raw)?;
            if let Some(frame) = stack.last_mut() {
                frame.node.text.push_str(&value);
            } else if !value.trim().is_empty() {
                return None;
            }
            at = end;
            continue;
        }
        let rest = &text[at..];
        if let Some(body) = rest.strip_prefix("<!--") {
            let end = body.find("-->")?;
            if body[..end].contains("--") {
                return None;
            }
            at += end + 7;
            continue;
        }
        if let Some(body) = rest.strip_prefix("<![CDATA[") {
            let end = body.find("]]>")?;
            let value = &body[..end];
            if !value.chars().all(character) {
                return None;
            }
            stack.last_mut()?.node.text.push_str(value);
            at += end + 12;
            continue;
        }
        if rest.starts_with("<?") {
            if declaration || !stack.is_empty() || root.is_some() {
                return None;
            }
            let end = rest.find("?>")?;
            let (name, fields) = attributes(rest.get(2..end)?)?;
            if name != "xml"
                || fields.get("version").map(String::as_str) != Some("1.0")
                || fields
                    .keys()
                    .any(|key| !matches!(key.as_str(), "version" | "encoding" | "standalone"))
                || fields
                    .get("encoding")
                    .is_some_and(|v| !v.eq_ignore_ascii_case("UTF-8"))
            {
                return None;
            }
            declaration = true;
            at += end + 2;
            continue;
        }
        if rest.starts_with("<!") {
            return None;
        }
        let mut quote = None;
        let mut end = None;
        for (index, byte) in rest.bytes().enumerate().skip(1) {
            if let Some(expected) = quote {
                if byte == expected {
                    quote = None;
                }
            } else if matches!(byte, b'\'' | b'"') {
                quote = Some(byte);
            } else if byte == b'>' {
                end = Some(index);
                break;
            } else if byte == b'<' {
                return None;
            }
        }
        let end = end?;
        if end > 8192 {
            return None;
        }
        let raw = &rest[1..end];
        let tag = raw.trim_end();
        if tag.ends_with('/') && !raw.ends_with('/') {
            return None;
        }
        at += end + 1;
        if let Some(closing) = tag.strip_prefix('/') {
            qname(closing)?;
            let frame = stack.pop()?;
            if frame.raw != closing {
                return None;
            }
            attach(frame.node, &mut stack, &mut root)?;
            continue;
        }
        let empty = tag.ends_with('/');
        let tag = if empty {
            tag[..tag.len() - 1].trim_end()
        } else {
            tag
        };
        let (name, fields) = attributes(tag)?;
        count += 1;
        if (!full_site && count > 512) || stack.len() >= 16 {
            return None;
        }
        let mut namespaces = stack
            .last()
            .map(|frame| frame.namespaces.clone())
            .unwrap_or_else(|| {
                Arc::new(BTreeMap::from([(
                    "xml".into(),
                    "http://www.w3.org/XML/1998/namespace".into(),
                )]))
            });
        for (key, value) in &fields {
            if key == "xmlns" {
                Arc::make_mut(&mut namespaces).insert(String::new(), value.clone());
            } else if let Some(prefix) = key.strip_prefix("xmlns:") {
                if prefix == "xmlns"
                    || value.is_empty()
                    || (prefix == "xml" && value != "http://www.w3.org/XML/1998/namespace")
                {
                    return None;
                }
                Arc::make_mut(&mut namespaces).insert(prefix.into(), value.clone());
            }
        }
        if namespaces.len() > 32 {
            return None;
        }
        let (prefix, local) = qname(name)?;
        if prefix == "xmlns" {
            return None;
        }
        let uri = if prefix.is_empty() {
            namespaces.get("").cloned().unwrap_or_default()
        } else {
            namespaces.get(prefix)?.clone()
        };
        let mut attributes = BTreeMap::new();
        let mut seen = BTreeSet::new();
        for (key, value) in fields {
            if key == "xmlns" || key.starts_with("xmlns:") {
                continue;
            }
            let (prefix, local) = qname(&key)?;
            let uri = if prefix.is_empty() {
                String::new()
            } else {
                namespaces.get(prefix)?.clone()
            };
            let key = (uri, local.into());
            if !seen.insert(key.clone()) {
                return None;
            }
            attributes.insert(key, value);
        }
        let node = Element {
            namespaces: namespaces.clone(),
            uri,
            name: local.into(),
            attributes,
            text: String::new(),
            children: Vec::new(),
        };
        if empty {
            attach(node, &mut stack, &mut root)?;
        } else {
            stack.push(Frame {
                raw: name.into(),
                node,
                namespaces,
            });
        }
    }
    stack.is_empty().then_some(root).flatten()
}
#[cfg(test)]
#[path = "native_xml_tests.rs"]
mod tests;
