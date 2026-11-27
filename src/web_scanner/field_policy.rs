// SPDX-License-Identifier: AGPL-3.0-only
//! Evaluate declared fields in an already-collected, authenticated GET response.
use super::{Config, passive};
use crate::{native_http::WorkflowResponse, protocol_checks::ResultRow};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    path: String,
    pointer: String,
    allowed_roles: Vec<String>,
    /// A complete ASCII numeric identifier of exactly this length.
    #[serde(default)]
    digits: Option<usize>,
    #[serde(default)]
    uuid: bool,
}

impl Policy {
    pub(super) fn covers(&self, path: &str) -> bool {
        self.path == path.split('?').next().unwrap_or(path)
    }
}

pub(super) fn validate(config: &Config) -> Result<(), String> {
    let mut paths = BTreeSet::new();
    if config.field_policies.len() > 16 {
        return Err("At most 16 JSON field policies are supported".into());
    }
    for p in &config.field_policies {
        if !config.enabled
            || !crate::web_sessions::valid_path(&p.path)
            || !paths.insert((&p.path, &p.pointer))
            || !(matches!(p.digits, Some(1..=64)) && !p.uuid || p.digits.is_none() && p.uuid)
            || p.pointer.len() > 160
            || !p.pointer.strip_prefix('/').is_some_and(|path| {
                path.split('/').all(|part| {
                    !part.is_empty()
                        && part
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
                })
            })
            || p.allowed_roles.len() > 16
            || p.allowed_roles.iter().any(|r| {
                r.is_empty()
                    || r.len() > 64
                    || !r
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
            })
        {
            return Err("Invalid JSON field policy. Use live sessions, one exact GET path per rule, a simple JSON pointer, digits or uuid, and allowed role names.".into());
        }
    }
    Ok(())
}

fn shared_directive(value: &str) -> Option<&'static str> {
    // Quoted extension arguments can contain commas. Skip ambiguous policies.
    if value.contains('"') {
        return None;
    }
    let mut shared = None;
    for item in value.split(',') {
        let item = item.trim();
        let (name, arg) = item
            .split_once('=')
            .map_or((item, None), |(n, a)| (n.trim(), Some(a.trim())));
        if ["private", "no-store", "no-cache"]
            .iter()
            .any(|n| name.eq_ignore_ascii_case(n))
        {
            return None;
        }
        if name.eq_ignore_ascii_case("public") && arg.is_none() {
            shared = Some("public");
        }
        if name.eq_ignore_ascii_case("s-maxage")
            && arg.is_some_and(|a| {
                !a.is_empty()
                    && a.bytes().all(|b| b.is_ascii_digit())
                    && a.parse::<u64>().is_ok_and(|v| v > 0)
            })
        {
            shared = Some("positive s-maxage");
        }
    }
    shared
}

pub(super) fn evaluate(
    policies: &[Policy],
    role: &str,
    path: &str,
    response: &WorkflowResponse,
    complete: bool,
) -> Vec<ResultRow> {
    let mut rules = policies.iter().filter(|p| p.covers(path)).peekable();
    if rules.peek().is_none() {
        return vec![];
    }
    let media = passive::media_type(response);
    if !complete
        || !response.ambiguous.is_empty()
        || !(200..300).contains(&response.status)
        || !(media == "application/json"
            || media.starts_with("application/") && media.ends_with("+json"))
    {
        return vec![];
    }
    let Some(body) = crate::native_json::parse(&response.body) else {
        return vec![];
    };
    let mut exposed = Vec::new();
    let mut personal = Vec::new();
    for p in rules {
        let Some(raw) = body.pointer(&p.pointer) else {
            continue;
        };
        let matches = if let Some(digits) = p.digits {
            raw.as_str()
                .is_some_and(|s| s.len() == digits && s.bytes().all(|b| b.is_ascii_digit()))
                || raw.as_u64().is_some_and(|n| n.to_string().len() == digits)
        } else {
            p.uuid
                && raw.as_str().is_some_and(|s| {
                    s.len() == 36
                        && s.bytes().enumerate().all(|(i, b)| {
                            if matches!(i, 8 | 13 | 18 | 23) {
                                b == b'-'
                            } else {
                                b.is_ascii_hexdigit()
                            }
                        })
                })
        };
        if matches {
            personal.push(p.pointer.clone());
            if !p.allowed_roles.iter().any(|allowed| allowed == role) {
                exposed.push(p.pointer.clone());
            }
        }
    }
    let mut rows = vec![];
    if !exposed.is_empty() {
        let mut r = passive::row(
            "role-field",
            "Restricted role received a policy-defined unmasked field",
            "high",
            &format!(
                "Role {role} received {} field(s) in the declared full identifier format: {}",
                exposed.len(),
                exposed.join(", ")
            ),
            "Apply field-level authorization in the server-side serializer.",
        );
        r.details.insert("JSON pointers".into(), exposed);
        rows.push(r);
    }
    if !personal.is_empty()
        && let Some(directive) = response
            .headers
            .get("cache-control")
            .and_then(|s| shared_directive(s))
    {
        let mut r = passive::row(
            "personal-shared-cache",
            "Personal field in a response advertised for shared caching",
            "medium",
            &format!(
                "Cache-Control advertises {directive}. Authenticated JSON contains {} declared personal field(s): {}. Cache reuse was not observed.",
                personal.len(),
                personal.join(", ")
            ),
            "Apply private or no-store caching to personal responses.",
        );
        r.details.insert("JSON pointers".into(), personal);
        rows.push(r);
    }
    rows
}
