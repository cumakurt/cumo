// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit extension manifest metadata, without a component dictionary or installation inference.
use crate::{
    native_wire::{Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Format {
    Yaml,
    Legacy,
}
fn selected(path: &str) -> Option<Format> {
    let leaf = path.rsplit('/').next()?;
    let (name, format) = if let Some(name) = leaf.strip_suffix(".info.yml") {
        (name, Format::Yaml)
    } else {
        (leaf.strip_suffix(".info")?, Format::Legacy)
    };
    if name.is_empty()
        || name.len() > 64
        || !name.as_bytes()[0].is_ascii_alphabetic() && !name.starts_with('_')
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    Some(format)
}
fn field(key: &str) -> bool {
    matches!(
        key,
        "name" | "type" | "core" | "core_version_requirement" | "version" | "project"
    )
}
fn scalar(raw: &str, comment: char, yaml: bool) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Some(String::new());
    }
    let quote = raw.chars().next()?;
    if matches!(quote, '\'' | '"') {
        let mut output = String::new();
        let mut chars = raw[1..].char_indices().peekable();
        while let Some((at, c)) = chars.next() {
            if c == quote {
                if quote == '\'' && yaml && chars.peek().is_some_and(|(_, next)| *next == '\'') {
                    chars.next();
                    output.push('\'');
                    continue;
                }
                let rest = raw[at + 2..].trim();
                return (rest.is_empty() || rest.starts_with(comment)).then_some(output);
            }
            if c == '\\' && quote == '"' {
                let (_, escaped) = chars.next()?;
                if !matches!(escaped, '"' | '\\') {
                    return None;
                }
                output.push(escaped);
            } else {
                output.push(c);
            }
        }
        return None;
    }
    if yaml && matches!(quote, '&' | '*' | '!' | '[' | '{' | '|' | '>') {
        return None;
    }
    let end = raw
        .char_indices()
        .find(|(at, c)| *c == comment && (*at == 0 || raw.as_bytes()[at - 1].is_ascii_whitespace()))
        .map_or(raw.len(), |(at, _)| at);
    let value = raw[..end].trim_end();
    // Selected values remain scalar text, not YAML directives, aliases, mappings
    // or executable configuration. General YAML typing/constraint evaluation is absent.
    if yaml && value.contains(": ") {
        return None;
    }
    Some(value.into())
}
fn key(raw: &str, yaml: bool) -> Option<&str> {
    let raw = raw.trim_end();
    if raw.is_empty()
        || raw.len() > 96
        || raw.starts_with(' ')
        || !raw.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || b"_ -".contains(&b)
                || !yaml && b"[]".contains(&b)
        })
    {
        return None;
    }
    Some(raw)
}
fn parse(body: &[u8], format: Format) -> Option<BTreeMap<String, String>> {
    if body.is_empty() || body.len() > 16384 {
        return None;
    }
    let text = std::str::from_utf8(body).ok()?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\r' | '\n'))
    {
        return None;
    }
    let yaml = format == Format::Yaml;
    let mut values = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut nested = false;
    for (index, line) in text.lines().enumerate() {
        if index >= 128 || line.len() > 1024 {
            return None;
        }
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() || line.trim_start().starts_with(if yaml { '#' } else { ';' }) {
            continue;
        }
        if line.starts_with(' ') {
            if !yaml || !nested || line.len() - line.trim_start_matches(' ').len() > 32 {
                return None;
            }
            continue;
        }
        let (raw_key, raw) = line.split_once(if yaml { ':' } else { '=' })?;
        let name = key(raw_key, yaml)?;
        if yaml && !raw.is_empty() && !raw.starts_with(' ') {
            return None;
        }
        let array = !yaml && name.ends_with("[]");
        if !yaml && name.split_once('[').is_some_and(|(base, _)| field(base)) {
            return None;
        }
        if !array && !seen.insert(name.to_owned()) || seen.len() > 64 {
            return None;
        }
        let raw = raw.trim();
        nested = yaml
            && !field(name)
            && (raw.is_empty() || matches!(raw, "|" | "|-" | "|+" | ">" | ">-" | ">+"));
        if nested {
            continue;
        }
        // Unknown nested/flow values are opaque and discarded. Only selected
        // root scalars affect the projection; no nested metadata is traversed.
        if !field(name) && yaml && (raw.starts_with('[') || raw.starts_with('{')) {
            continue;
        }
        let value = scalar(raw, if yaml { '#' } else { ';' }, yaml)?;
        if !field(name) {
            continue;
        }
        if value.is_empty() || value.len() > 128 {
            return None;
        }
        values.insert(name.to_owned(), value);
    }
    let name = values.get("name")?;
    if name.trim() != name {
        return None;
    }
    if yaml {
        if !matches!(values.get("type")?.as_str(), "module" | "theme" | "profile") {
            return None;
        }
        if let Some(core) = values.get("core")
            && core != "8.x"
        {
            return None;
        }
        if !values.contains_key("core_version_requirement") && !values.contains_key("core") {
            return None;
        }
    } else {
        if !matches!(values.get("core")?.as_str(), "6.x" | "7.x") {
            return None;
        }
        // Drupal 6/7 .info names/core alone do not distinguish modules and themes.
        values.remove("type");
        values.remove("core_version_requirement");
    }
    for name in ["core_version_requirement", "version", "project"] {
        if let Some(value) = values.get(name) {
            let allowed = if name == "core_version_requirement" {
                b"._-^~<>=!|*(),+ " as &[u8]
            } else {
                b"._-+" as &[u8]
            };
            if value.len() > 96
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || allowed.contains(&b))
            {
                return None;
            }
            if name != "project" && !value.bytes().any(|b| b.is_ascii_digit()) {
                return None;
            }
        }
    }
    values.insert(
        "format".into(),
        if yaml {
            "Root scalar .info.yml text profile"
        } else {
            "Legacy .info extension; module/theme distinction unassessed"
        }
        .into(),
    );
    Some(values)
}
pub fn run(
    endpoint: Endpoint<'_>,
    paths: &[String],
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !paths.iter().any(|path| selected(path).is_some()) {
        return vec![];
    }
    let mut row=ResultRow{id:"native-http-drupal-manifest".into(),title:"Selected Drupal extension manifest advertisements".into(),status:"not_assessed".into(),severity:"info".into(),evidence:"Only explicitly supplied .info.yml/.info paths receive HEAD and, after complete HTTP 200, one bounded GET at the same pinned endpoint with existing TLS. Selected root scalar metadata is projected from a bounded text profile; this is not a general YAML/INI validator or Composer constraint evaluator. Duplicate keys, unsupported selected syntax, incomplete records and non-text content remain unassessed. Descriptions, dependencies, update URLs, links and other values are discarded. Manifest shape/version/core compatibility do not prove Drupal installation, enabled components, actual installed releases, effective compatibility, ownership or a CVE. No component dictionary, path guessing, crawl, redirect, credential, external update lookup, code load or configuration write occurs".into(),recommendation:"Compare manifest advertisements with trusted deployment and enabled-component inventory before making version, compatibility or vulnerability decisions".into(),..Default::default()};
    if crate::native_http_resources::validate_paths(paths).is_err() {
        return vec![crate::native_wire::failed(
            &row.id,
            &row.title,
            Error::InvalidResponse,
        )];
    }
    let deadline =
        crate::native_wire::deadline(timeout).min(Instant::now() + Duration::from_secs(2));
    let mut manifests = 0;
    for path in paths {
        let Some(format) = selected(path) else {
            continue;
        };
        let outcome=(||{
            let head=crate::native_http::selected_resource(endpoint,path,false,deadline,&mut *active)?;
            if head.status!=200 {return Ok(format!("{path}: HEAD HTTP {}; GET suppressed",head.status));}
            let response=crate::native_http::selected_resource(endpoint,path,true,deadline,&mut *active)?;
            if response.status!=200 {return Ok(format!("{path}: HEAD HTTP 200; GET HTTP {}; metadata unassessed",response.status));}
            let mime=response.mime.as_deref().and_then(|m|m.split(';').next()).map(|m|m.trim().to_ascii_lowercase());
            let Some(metadata)=matches!(mime.as_deref(),Some("text/plain"|"application/octet-stream"|"text/yaml"|"text/x-yaml"|"application/yaml"|"application/x-yaml")).then(||parse(&response.body,format)).flatten() else {
                return Ok(format!("{path}: complete HTTP 200; unsupported/ambiguous manifest text profile; raw response discarded"));
            };
            manifests+=1;row.status="observed".into();
            row.details.entry("Selected manifest paths".into()).or_default().push(format!("Manifest {manifests}: {path}"));
            for (name,value) in metadata {row.details.entry("Component metadata advertisements".into()).or_default().push(format!("Manifest {manifests}; {name}: {value}"));}
            Ok::<String,Error>(format!("{path}: HEAD/GET HTTP 200; complete bounded selected metadata profile"))
        })().unwrap_or_else(|error|format!("{path}: not assessed: {}; earlier manifests retained",error.reason()));
        row.details
            .entry("Selected resource outcomes".into())
            .or_default()
            .push(outcome);
    }
    vec![row]
}
#[cfg(test)]
#[path = "native_drupal_manifest_tests.rs"]
mod tests;
