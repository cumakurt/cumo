// SPDX-License-Identifier: AGPL-3.0-only
//! User-managed declarative rules. Imported documents never execute requests or code.
use crate::vulnerability::{ExposureRule, Matcher};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_CUSTOM_RULES: usize = 128;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDocument {
    pub version: u32,
    pub rules: Vec<ExposureRule>,
}

pub fn export(rules: &[ExposureRule]) -> RuleDocument {
    RuleDocument {
        version: 1,
        rules: rules.to_vec(),
    }
}

/// Imports replace the custom library atomically; bundled rules remain separate.
pub fn import(bytes: &[u8]) -> Result<Vec<ExposureRule>, String> {
    if bytes.len() > 1024 * 1024 {
        return Err("Custom rule document exceeds 1 MiB".into());
    }
    let document: RuleDocument =
        serde_json::from_slice(bytes).map_err(|error| format!("Invalid rule document: {error}"))?;
    if document.version != 1 {
        return Err("Rule document requires version 1".into());
    }
    validate(&document.rules)?;
    Ok(document.rules)
}

fn text(value: &str, maximum: usize, label: &str) -> Result<(), String> {
    if value.trim().is_empty() || value.len() > maximum || value.chars().any(char::is_control) {
        return Err(format!(
            "{label} must contain 1 to {maximum} bytes without control characters"
        ));
    }
    Ok(())
}
fn values<T: Ord>(values: &[T], maximum: usize, label: &str) -> Result<(), String> {
    if values.is_empty()
        || values.len() > maximum
        || values.iter().collect::<BTreeSet<_>>().len() != values.len()
    {
        return Err(format!("{label} must contain 1 to {maximum} unique values"));
    }
    Ok(())
}
fn header(name: &str) -> Result<(), String> {
    text(name, 80, "Header")?;
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err("Header names must use lowercase ASCII letters, digits and hyphens".into());
    }
    Ok(())
}

pub fn validate(rules: &[ExposureRule]) -> Result<(), String> {
    if rules.len() > MAX_CUSTOM_RULES {
        return Err(format!(
            "At most {MAX_CUSTOM_RULES} custom rules are allowed"
        ));
    }
    let mut ids = BTreeSet::new();
    for rule in rules {
        validate_rule(rule)?;
        if !ids.insert(&rule.id) {
            return Err(format!("Duplicate custom rule identifier: {}", rule.id));
        }
    }
    Ok(())
}

pub fn validate_rule(rule: &ExposureRule) -> Result<(), String> {
    if !rule.id.starts_with("custom-")
        || rule.id.len() <= 7
        || rule.id.len() > 80
        || !rule
            .id
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err("Custom rule IDs must start with custom- and contain 8 to 80 lowercase ASCII letters, digits or hyphens".into());
    }
    text(&rule.name, 200, "Rule name")?;
    text(&rule.category, 100, "Category")?;
    text(&rule.description, 2000, "Description")?;
    text(&rule.recommendation, 2000, "Recommendation")?;
    text(&rule.evidence_basis, 1000, "Evidence basis")?;
    if !["info", "low", "medium", "high", "critical"].contains(&rule.severity.as_str()) {
        return Err("Unsupported rule severity".into());
    }
    match &rule.matcher {
        Matcher::Port { ports } => {
            values(ports, 128, "Ports")?;
            if ports.contains(&0) {
                return Err("Port zero is not supported".into());
            }
        }
        Matcher::VerifiedService { service } => text(service, 100, "Service name")?,
        Matcher::HeaderPresent { header: name } | Matcher::HeaderMissing { header: name, .. } => {
            header(name)?
        }
        Matcher::HeaderEquals {
            header: name,
            value,
        } => {
            header(name)?;
            text(value, 300, "Header value")?;
        }
        Matcher::HeaderTokens {
            header: name,
            tokens,
        } => {
            header(name)?;
            values(tokens, 32, "Header tokens")?;
            for token in tokens {
                text(token, 100, "Header token")?;
            }
        }
        Matcher::CookieMissing { attribute, .. } => {
            if !["secure", "httponly", "samesite"].contains(&attribute.as_str()) {
                return Err("Cookie attribute must be secure, httponly or samesite".into());
            }
        }
        Matcher::HttpStatus { statuses } => {
            values(statuses, 32, "HTTP statuses")?;
            if statuses.iter().any(|status| !(100..=599).contains(status)) {
                return Err("HTTP statuses must be between 100 and 599".into());
            }
        }
        Matcher::EvidencePrefix { prefix } => text(prefix, 300, "Evidence prefix")?,
        Matcher::HttpExposure { .. } | Matcher::TcpExposure { .. } => {
            return Err("Custom rules support passive evidence matchers only; active probes require a reviewed bundled rule".into());
        }
        Matcher::VersionHeader
        | Matcher::FramingMissing
        | Matcher::CookieNoneInsecure
        | Matcher::BasicCleartext
        | Matcher::CleartextWeb
        | Matcher::SshLegacy
        | Matcher::SmtpNoStarttls
        | Matcher::LegacyTls
        | Matcher::TlsCertificateExpired
        | Matcher::TlsHostnameMismatch
        | Matcher::RdpNonNla => {}
        Matcher::TlsCertificateExpiring { within_days } => {
            if !(1..=365).contains(within_days) {
                return Err("TLS certificate expiring window must be 1–365 days".into());
            }
        }
    }
    Ok(())
}

/// Select IDs from both libraries, preserving None=defaults and Some([])=disabled.
pub fn validate_selection(ids: Option<&[String]>, custom: &[ExposureRule]) -> Result<(), String> {
    if let Some(ids) = ids {
        if ids.len() > crate::vulnerability::catalog().len() + custom.len() {
            return Err("Excessive rule selection".into());
        }
        let mut unique = BTreeSet::new();
        for id in ids {
            if !unique.insert(id) {
                return Err("Duplicate rule selection".into());
            }
            if !crate::vulnerability::catalog()
                .iter()
                .chain(custom)
                .any(|rule| &rule.id == id)
            {
                return Err(format!("Unknown rule identifier: {id}"));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rule() -> ExposureRule {
        ExposureRule {
            id: "custom-http-auth".into(),
            name: "Authentication inventory".into(),
            severity: "info".into(),
            category: "Local inventory".into(),
            description: "Root response requires authentication".into(),
            recommendation: "Review authentication coverage".into(),
            matcher: Matcher::HttpStatus {
                statuses: vec![401],
            },
            evidence_basis: "Observed response status only".into(),
            default_enabled: false,
        }
    }
    #[test]
    fn custom_rules_round_trip_and_empty_import_clears_library() {
        let rules = vec![rule()];
        let bytes = serde_json::to_vec(&export(&rules)).unwrap();
        assert_eq!(import(&bytes).unwrap()[0].id, rules[0].id);
        assert!(import(br#"{"version":1,"rules":[]}"#).unwrap().is_empty());
        assert!(import(br#"{"version":2,"rules":[]}"#).is_err());
        assert!(import(br#"{"version":1,"rules":[],"command":"run"}"#).is_err());
    }
    #[test]
    fn rejects_shadowing_duplicates_and_active_matchers() {
        let mut candidate = rule();
        candidate.id = "web-hsts-missing".into();
        assert!(validate_rule(&candidate).is_err());
        candidate = rule();
        assert!(validate(&[candidate.clone(), candidate.clone()]).is_err());
        candidate.matcher = Matcher::TcpExposure {
            probe: "redis_info".into(),
        };
        assert!(validate_rule(&candidate).is_err());
        candidate.matcher = Matcher::HttpExposure {
            alternatives: vec![],
        };
        assert!(validate_rule(&candidate).is_err());
    }
    #[test]
    fn rejects_bad_headers_statuses_ports_and_control_characters() {
        let mut candidate = rule();
        for matcher in [
            Matcher::HeaderPresent {
                header: "Server".into(),
            },
            Matcher::HeaderPresent {
                header: "x-header\r\nInjected".into(),
            },
            Matcher::HttpStatus {
                statuses: vec![600],
            },
            Matcher::HttpStatus {
                statuses: vec![200, 200],
            },
            Matcher::Port { ports: vec![0] },
            Matcher::CookieMissing {
                attribute: "unknown".into(),
                https_only: true,
            },
        ] {
            candidate.matcher = matcher;
            assert!(validate_rule(&candidate).is_err());
        }
        candidate = rule();
        candidate.name = "name\nsecond line".into();
        assert!(validate_rule(&candidate).is_err());
        assert!(validate(&vec![rule(); MAX_CUSTOM_RULES + 1]).is_err());
    }
    #[test]
    fn selection_is_exact_across_bundled_and_custom_libraries() {
        let custom = vec![rule()];
        assert!(validate_selection(None, &custom).is_ok());
        assert!(validate_selection(Some(&[]), &custom).is_ok());
        assert!(
            validate_selection(
                Some(&["custom-http-auth".into(), "web-hsts-missing".into()]),
                &custom
            )
            .is_ok()
        );
        assert!(validate_selection(Some(&["missing".into()]), &custom).is_err());
        assert!(
            validate_selection(
                Some(&["custom-http-auth".into(), "custom-http-auth".into()]),
                &custom
            )
            .is_err()
        );
    }
    #[test]
    fn shipped_custom_examples_are_valid_and_round_trip() {
        let examples = import(include_bytes!("../resources/custom-rule-example.json")).unwrap();
        assert_eq!(examples.len(), 2);
        let serialized = serde_json::to_vec(&export(&examples)).unwrap();
        assert_eq!(import(&serialized).unwrap().len(), 2);
    }
}
