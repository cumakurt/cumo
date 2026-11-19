// SPDX-License-Identifier: AGPL-3.0-only
use super::{Config, scope};

pub fn validate(config: &Config) -> Result<(), String> {
    if config.allow_paths.len() > 16
        || config.deny_paths.len() > 16
        || config.redact_path_keys.len() > 16
        || config.max_query_variants > 8
        || !(1..=16).contains(&config.max_template_variants)
        || config.max_retries > 2
    {
        return Err("Native web discovery limits: 16 path rules/keys, 0..8 query variants, 1..16 template variants and 0..2 retries".into());
    }
    for path in config.allow_paths.iter().chain(&config.deny_paths) {
        if path.len() > 256 || scope::normalize(path).as_deref() != Some(path) || path.contains('?')
        {
            return Err(
                "Discovery path rules require canonical absolute path prefixes without queries"
                    .into(),
            );
        }
    }
    if config
        .redact_path_keys
        .iter()
        .any(|key| !scope::valid_name(key))
    {
        return Err("Redacted path keys require bounded ASCII names".into());
    }
    Ok(())
}
fn prefix(path: &str, rule: &str) -> bool {
    rule == "/"
        || path == rule.trim_end_matches('/')
        || path.starts_with(&format!("{}/", rule.trim_end_matches('/')))
}

/// Deny rules fail closed: a case-insensitive backend resolves `/PRIVATE` to the
/// same excluded resource as `/private`. ASCII folding only, so no non-ASCII
/// case mapping can widen or narrow the rule.
fn prefix_folded(path: &str, rule: &str) -> bool {
    if matches!(rule, "/" | "") {
        return true;
    }
    let rule = rule.trim_end_matches('/').to_ascii_lowercase();
    let lowered = path.to_ascii_lowercase();
    lowered == rule || lowered.starts_with(&format!("{rule}/"))
}

pub fn allows(config: &Config, path: &str) -> bool {
    let path = path.split('?').next().unwrap_or(path);
    let denied = |path: &str| {
        config
            .deny_paths
            .iter()
            .any(|rule| prefix(path, rule) || prefix_folded(path, rule))
    };
    let admitted = |path: &str| {
        !denied(path)
            && (config.allow_paths.is_empty()
                || config.allow_paths.iter().any(|rule| prefix(path, rule)))
    };
    if !admitted(path) {
        return false;
    }
    if config.allow_paths.is_empty() && config.deny_paths.is_empty() {
        return true;
    }
    // Keep the original wire target, but never let an encoded alias widen policy.
    comparison_path(path).is_some_and(|canonical| admitted(&canonical))
}

fn comparison_path(path: &str) -> Option<String> {
    if path.len() > 1024 || !path.starts_with('/') {
        return None;
    }
    let mut decoded = path.to_owned();
    for _ in 0..3 {
        if !decoded.contains('%') {
            break;
        }
        decoded = decoded
            .split('/')
            .map(|part| {
                if part.contains('%') {
                    crate::native_http_context::decode(part)
                } else {
                    Some(part.to_owned())
                }
            })
            .collect::<Option<Vec<_>>>()?
            .join("/");
    }
    if decoded.contains(['%', '\\', '?', '#']) || decoded.chars().any(char::is_control) {
        return None;
    }
    let mut parts = Vec::new();
    for part in decoded.split('/') {
        // Matrix parameters can be removed by the server before route matching.
        let part = part.split(';').next()?;
        // Dot segments must be resolved before alias folding: `..` is a real traversal
        // and must not be mistaken for a dot-suffixed file name.
        match part {
            "" | "." => continue,
            ".." => {
                parts.pop()?;
                continue;
            }
            _ => {}
        }
        // Windows/IIS aliases resolve to the same resource: a trailing dot or space is
        // ignored by the filesystem, and `::$DATA` names the unnamed data stream of the
        // file itself. Fold them here so a deny prefix cannot be escaped by aliasing
        // (AUD-0020), exactly as case variants are folded for the deny check (AUD-0014).
        parts.push(windows_alias(part));
    }
    Some(format!("/{}", parts.join("/")))
}

/// Reduce a path segment to the resource a Windows/IIS backend would serve.
fn windows_alias(part: &str) -> String {
    // `name::$DATA` and `name:$DATA` both address the default data stream of `name`.
    let part = match part.find(':') {
        Some(index) if part[index..].eq_ignore_ascii_case("::$DATA") => &part[..index],
        Some(index) if part[index..].eq_ignore_ascii_case(":$DATA") => &part[..index],
        _ => part,
    };
    // A trailing dot or space is stripped by the Win32 path layer; repeat because
    // `name. . ` collapses fully.
    let trimmed = part.trim_end_matches(['.', ' ']);
    if trimmed.is_empty() {
        // The whole segment was dots/spaces: treat it as the dot segment rather than
        // inventing an empty resource.
        return ".".to_owned();
    }
    trimmed.to_owned()
}
pub fn sensitive(name: &str, config: &Config) -> bool {
    let key = name.to_ascii_lowercase();
    [
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "session",
        "sessionid",
        "sid",
        "password",
        "passwd",
        "secret",
        "key",
        "api_key",
        "apikey",
        "authorization",
        "auth",
        "credential",
        "code",
        "csrf",
        "signature",
        "sig",
    ]
    .contains(&key.as_str())
        || config
            .redact_path_keys
            .iter()
            .any(|name| name.eq_ignore_ascii_case(&key))
}
fn identifier(segment: &str) -> bool {
    (!segment.is_empty() && segment.bytes().all(|b| b.is_ascii_digit()))
        || (segment.len() >= 16 && segment.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'))
        || (segment.len() >= 24
            && segment.bytes().any(|b| b.is_ascii_digit())
            && segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-=.".contains(&b)))
}
pub fn display(path: &str, config: &Config, template: bool) -> String {
    let route = scope::location(path);
    let mut hide_next = false;
    route
        .split('/')
        .map(|segment| {
            let hidden =
                hide_next || ((template || config.redact_identifiers) && identifier(segment));
            hide_next = sensitive(segment, config);
            if hidden && !segment.is_empty() {
                "{id}".into()
            } else {
                segment.to_owned()
            }
        })
        .collect::<Vec<String>>()
        .join("/")
}
pub fn query_allowed(path: &str, config: &Config) -> bool {
    let Some((_, query)) = path.split_once('?') else {
        return true;
    };
    !query.is_empty()
        && query.len() <= 512
        && (config.full_site || query.split('&').count() <= 8)
        && query.split('&').all(|part| {
            let (key, value) = part.split_once('=').unwrap_or((part, ""));
            scope::valid_name(key)
                && !sensitive(key, config)
                && ![
                    "action",
                    "do",
                    "cmd",
                    "command",
                    "method",
                    "operation",
                    "op",
                ]
                .iter()
                .any(|name| key.eq_ignore_ascii_case(name))
                && (config.full_site || value.len() <= 128)
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-.~".contains(&b))
        })
}
pub fn query_key(path: &str) -> String {
    let names = path
        .split_once('?')
        .map(|(_, query)| scope::names(query))
        .unwrap_or_default();
    crate::operations::hash(format!("{}|{}", scope::location(path), names.join(",")).as_bytes())
}
pub fn fingerprint(config: &Config) -> String {
    let mut policy = serde_json::json!({"allow":config.allow_paths,"deny":config.deny_paths,"redact":config.redact_path_keys,"identifiers":config.redact_identifiers,"queries":config.max_query_variants,"templates":config.max_template_variants,"depth":config.max_depth,"robots":config.discover_robots,"sitemap":config.discover_sitemap,"soft404":config.soft404_checks});
    if config.full_site {
        policy["full_site"] = serde_json::json!(true);
    }
    if config.api_get_discovery
        || !config.api_catalogs.is_empty()
        || !config.api_get_paths.is_empty()
    {
        policy["api"] = serde_json::json!({"get":config.api_get_discovery,"catalogs":config.api_catalogs,"paths":config.api_get_paths,"limit":config.max_api_operations});
    }
    if config.browser.enabled {
        policy["browser"] = serde_json::json!(config.browser);
    }
    if config.reflection_checks {
        policy["reflection"] = serde_json::json!(config.max_reflection_checks);
    }
    if config.markup_checks {
        policy["markup"] = serde_json::json!(config.max_markup_checks);
    }
    if config.sql_checks {
        policy["sql"] = serde_json::json!(config.max_sql_checks);
    }
    if config.sql_diff_checks {
        policy["sql_diff"] = serde_json::json!(config.max_sql_diff_checks);
    }
    if config.sql_timing_checks {
        policy["sql_timing"] = serde_json::json!(config.max_sql_timing_checks);
    }
    if config.traversal_checks {
        policy["traversal"] = serde_json::json!(config.max_traversal_checks);
    }
    if config.template_checks {
        policy["template"] = serde_json::json!(config.max_template_checks);
    }
    if config.nosql_checks {
        policy["nosql"] = serde_json::json!(config.max_nosql_checks);
    }
    if config.ssrf_checks {
        policy["ssrf"] = serde_json::json!(config.max_ssrf_checks);
    }
    if config.xss_execution_checks {
        policy["xss"] = serde_json::json!(config.max_xss_execution_checks);
    }
    if config.bfla_checks {
        policy["bfla"] = serde_json::json!({
            "limit": config.max_bfla_checks,
            "expectations": config.bfla_expectations,
        });
    }
    if config.authorization_checks {
        policy["authorization"] = serde_json::json!({
            "limit": config.max_authorization_checks,
            "expectations": config.authorization_expectations,
        });
    }
    for (enabled, key, limit) in [
        (
            config.stored_xss_checks,
            "stored_xss",
            config.max_stored_xss_checks,
        ),
        (config.command_checks, "command", config.max_command_checks),
        (config.ldap_checks, "ldap", config.max_ldap_checks),
        (config.xpath_checks, "xpath", config.max_xpath_checks),
        (config.xxe_checks, "xxe", config.max_xxe_checks),
        (config.crlf_checks, "crlf", config.max_crlf_checks),
    ] {
        if enabled {
            policy[key] = serde_json::json!(limit);
        }
    }
    crate::operations::hash(policy.to_string().as_bytes())
}
pub fn identity(path: &str, config: &Config) -> String {
    if display(path, config, false) != path {
        crate::operations::hash(path.as_bytes())
    } else {
        String::new()
    }
}

#[cfg(test)]
mod audit_tests;
