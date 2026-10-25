// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded link-format resource inventory. URI references are data, never destinations.
use crate::{advanced::Record, native_wire::Error};
fn split(value: &str, delimiter: char) -> Result<Vec<&str>, Error> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    let mut escaped = false;
    let mut angle = false;
    for (index, c) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if quoted && c == '\\' {
            escaped = true;
            continue;
        }
        if c == '"' {
            quoted = !quoted;
            continue;
        }
        if !quoted {
            if c == '<' {
                if angle {
                    return Err(Error::InvalidResponse);
                }
                angle = true;
            } else if c == '>' {
                if !angle {
                    return Err(Error::InvalidResponse);
                }
                angle = false;
            } else if c == delimiter && !angle {
                parts.push(&value[start..index]);
                start = index + c.len_utf8();
            }
        }
    }
    if quoted || escaped || angle {
        return Err(Error::InvalidResponse);
    }
    parts.push(&value[start..]);
    Ok(parts)
}
fn attribute(value: &str) -> Result<String, Error> {
    let value = value.trim();
    let (name, raw) = value.split_once('=').map_or((value, None), |(key, value)| {
        (key.trim(), Some(value.trim()))
    });
    if name.is_empty()
        || name.len() > 80
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(Error::InvalidResponse);
    }
    let Some(raw) = raw else {
        return Ok(name.into());
    };
    let decoded = if raw.starts_with('"') {
        if raw.len() < 2 || !raw.ends_with('"') {
            return Err(Error::InvalidResponse);
        }
        let mut decoded = String::new();
        let mut escaped = false;
        for c in raw[1..raw.len() - 1].chars() {
            if escaped {
                decoded.push(c);
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' || c.is_control() {
                return Err(Error::InvalidResponse);
            } else {
                decoded.push(c);
            }
        }
        if escaped {
            return Err(Error::InvalidResponse);
        }
        decoded
    } else {
        if raw.is_empty()
            || raw
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '<' | '>'))
        {
            return Err(Error::InvalidResponse);
        }
        raw.into()
    };
    if decoded.len() > 512 || decoded.chars().any(char::is_control) {
        return Err(Error::ByteLimit);
    }
    Ok(format!("{name} = {decoded}"))
}
pub fn parse(bytes: &[u8]) -> Result<Vec<Record>, Error> {
    if bytes.len() > 32768 {
        return Err(Error::ByteLimit);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Error::InvalidResponse)?;
    if text.trim().is_empty() {
        return Ok(vec![]);
    }
    let links = split(text, ',')?;
    if links.len() > 48 {
        return Err(Error::ByteLimit);
    }
    let mut records = Vec::new();
    for link in links {
        let fields = split(link, ';')?;
        let head = fields.first().ok_or(Error::InvalidResponse)?.trim();
        let uri = head
            .strip_prefix('<')
            .and_then(|value| value.strip_suffix('>'))
            .ok_or(Error::InvalidResponse)?;
        if uri.len() > 512
            || uri
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | '"'))
            || fields.len() > 33
        {
            return Err(Error::InvalidResponse);
        }
        let mut attributes = Vec::new();
        for field in fields.iter().skip(1) {
            attributes.push(attribute(field)?);
        }
        let mut shown = attributes.join("; ");
        if shown.len() > 1000 {
            let mut end = 1000;
            while !shown.is_char_boundary(end) {
                end -= 1;
            }
            shown = format!("{} [truncated]", &shown[..end]);
        }
        records.push(Record {
            kind: "CoAP resource".into(),
            name: if uri.is_empty() {
                "<>".into()
            } else {
                uri.into()
            },
            value: shown,
        });
    }
    Ok(records)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn links_preserve_quoted_commas_escapes_flags_and_absolute_uris_without_following() {
        let records=parse(br#"</sensors/temp>;rt="temperature";title="Room, \"west\"";obs,<coap://192.0.2.99/remote>;ct=0"#).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].name, "/sensors/temp");
        assert!(records[0].value.contains("Room, \"west\""));
        assert!(records[0].value.ends_with("obs"));
        assert_eq!(records[1].name, "coap://192.0.2.99/remote");
        for bad in [
            "</a>;title=\"unfinished",
            "</a>,",
            "</a b>",
            "</a>;title=not quoted",
            "</a><bad>",
        ] {
            assert!(parse(bad.as_bytes()).is_err(), "accepted {bad}");
        }
    }
    #[test]
    fn link_resource_and_display_limits_are_explicit() {
        let many = (0..49)
            .map(|i| format!("</{i}>"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(parse(many.as_bytes()).is_err());
        let text = format!(
            "</a>;title=\"{}\";rt=\"{}\";if=\"{}\"",
            "a".repeat(500),
            "b".repeat(500),
            "c".repeat(500)
        );
        let records = parse(text.as_bytes()).unwrap();
        assert!(records[0].value.ends_with("[truncated]"));
        assert!(records[0].value.len() <= 1024);
    }
}
