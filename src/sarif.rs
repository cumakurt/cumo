// SPDX-License-Identifier: AGPL-3.0-only
//! Deterministic SARIF 2.1.0 export for recorded task findings.
//!
//! The export is read-only and never contacts a target. Output ordering, rule
//! identifiers and content are derived only from workspace data so repeated
//! exports are byte-identical.
use crate::model::{Finding, Task, Workspace};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub const SARIF_VERSION: &str = "2.1.0";
pub const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
/// Maximum number of finding results in one export.
pub const MAX_RESULTS: usize = 10_000;
/// Maximum bytes retained from one text field; longer values are truncated.
pub const MAX_FIELD_BYTES: usize = 8 * 1024;
/// Maximum combined bytes across all retained text fields.
pub const MAX_TEXT_BYTES: usize = 8 * 1024 * 1024;
/// Maximum bytes retained from a rule identifier.
const MAX_RULE_ID_BYTES: usize = 256;

const REDACTED: &str = "[redacted]";
/// Keys whose assigned value is never exported. Longer keys come first so
/// `access_token` wins over `token`.
const SENSITIVE_KEYS: &[&str] = &[
    "set-cookie",
    "x-amz-security-token",
    "aws_session_token",
    "client_secret",
    "access_token",
    "refresh_token",
    "authorization",
    "jsessionid",
    "session_id",
    "sessionid",
    "api-key",
    "x-api-key",
    "password",
    "passwd",
    "apikey",
    "api_key",
    "secret",
    "cookie",
    "session",
    "token",
    "pwd",
];

/// Export every task in the workspace.
///
/// `task_id` scopes the document to one task. An unknown identifier is an
/// error so the caller cannot silently receive an empty document.
pub fn export(workspace: &Workspace, task_id: Option<&str>) -> Result<Value, String> {
    let tasks: Vec<&Task> = match task_id {
        Some(id) => vec![
            workspace
                .tasks
                .iter()
                .find(|task| task.id == id)
                .ok_or("Task not found")?,
        ],
        None => workspace.tasks.iter().collect(),
    };
    build(&tasks)
}

/// Build a SARIF 2.1.0 document from tasks. Pure: no clock, randomness or I/O.
pub fn build(tasks: &[&Task]) -> Result<Value, String> {
    let mut ordered_tasks = tasks.to_vec();
    ordered_tasks.sort_by(|left, right| left.id.cmp(&right.id));

    let total: usize = ordered_tasks.iter().map(|task| task.findings.len()).sum();
    if total > MAX_RESULTS {
        return Err(format!(
            "SARIF export exceeds the {MAX_RESULTS} finding limit"
        ));
    }

    let mut budget = 0usize;
    let mut rules: BTreeMap<String, RuleMeta> = BTreeMap::new();
    let mut results = Vec::with_capacity(total);

    for task in ordered_tasks {
        let mut findings: Vec<&Finding> = task.findings.iter().collect();
        findings.sort_by(|left, right| left.id.cmp(&right.id));
        for finding in findings {
            let rule_id = rule_id(finding);
            let title = clean_text(&finding.title, &mut budget)?;
            let evidence = clean_text(&finding.evidence, &mut budget)?;
            let host = clean_text(&finding.host, &mut budget)?;
            let finding_type = clean_text(&finding.finding_type, &mut budget)?;
            let confidence = clean_text(&finding.confidence, &mut budget)?;
            let vulnerability_id = finding
                .vulnerability_id
                .as_deref()
                .map(|value| clean_text(value, &mut budget))
                .transpose()?
                .filter(|value| !value.is_empty());

            let message = if !title.is_empty() && !evidence.is_empty() {
                format!("{title}: {evidence}")
            } else if !title.is_empty() {
                title.clone()
            } else if !evidence.is_empty() {
                evidence
            } else {
                clean_text(&finding.id, &mut budget)?
            };

            let mut properties = Map::new();
            if !host.is_empty() {
                properties.insert("host".into(), json!(host));
            }
            properties.insert("port".into(), json!(finding.port));
            if !finding.status.trim().is_empty() {
                properties.insert("status".into(), json!(finding.status.trim()));
            }
            properties.insert("task_id".into(), json!(task.id));
            if !finding_type.is_empty() {
                properties.insert("finding_type".into(), json!(finding_type));
            }
            if !confidence.is_empty() {
                properties.insert("confidence".into(), json!(confidence));
            }
            if let Some(vulnerability_id) = &vulnerability_id {
                properties.insert("vulnerability_id".into(), json!(vulnerability_id));
            }
            let cwe = finding.references.iter().cloned().collect::<BTreeSet<_>>();
            let cwe = cwe_ids(&cwe);
            if !cwe.is_empty() {
                properties.insert("cwe".into(), json!(cwe));
            }

            let mut result = json!({
                "ruleId": rule_id,
                "level": level(&finding.severity),
                "message": {"text": message},
                "properties": properties,
                "partialFingerprints": {
                    // Stable across runs because it is derived from recorded data only.
                    "cumoFindingId/v1": finding.id,
                },
            });
            let status = finding.status.trim();
            if !status.is_empty() && !status.eq_ignore_ascii_case("open") {
                result["suppressions"] = json!([{
                    "kind": "external",
                    "status": "accepted",
                    "justification": status,
                }]);
            }
            if !host.is_empty() {
                result["locations"] = json!([{
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": format!("tcp://{}:{}", uri_host(&host), finding.port),
                        }
                    },
                    "logicalLocations": [{
                        "fullyQualifiedName": host,
                        "kind": "host",
                    }]
                }]);
            }
            results.push(result);

            if !rules.contains_key(&rule_id) {
                let recommendation = clean_text(&finding.recommendation, &mut budget)?;
                let mut references = BTreeSet::new();
                for reference in &finding.references {
                    let reference = clean_text(reference, &mut budget)?;
                    if !reference.is_empty() {
                        references.insert(reference);
                    }
                }
                rules.insert(
                    rule_id.clone(),
                    RuleMeta {
                        title,
                        help: recommendation,
                        references,
                    },
                );
            }
        }
    }

    let rule_descriptors = rules
        .into_iter()
        .map(|(id, meta)| {
            let mut descriptor = Map::new();
            descriptor.insert("id".into(), json!(id));
            if !meta.title.is_empty() {
                descriptor.insert("shortDescription".into(), json!({"text": meta.title}));
            }
            if !meta.help.is_empty() {
                descriptor.insert("help".into(), json!({"text": meta.help}));
            }
            if let Some(uri) = meta.references.iter().find(|reference| {
                reference.starts_with("https://") || reference.starts_with("http://")
            }) {
                descriptor.insert("helpUri".into(), json!(uri));
            }
            if !meta.references.is_empty() {
                let cwe = cwe_ids(&meta.references);
                let mut tags = vec!["security".to_string()];
                tags.extend(cwe.iter().map(|id| format!("CWE-{id}")));
                descriptor.insert(
                    "properties".into(),
                    json!({
                        "references": meta.references.into_iter().collect::<Vec<_>>(),
                        "tags": tags,
                    }),
                );
            }
            Value::Object(descriptor)
        })
        .collect::<Vec<_>>();

    Ok(json!({
        "version": SARIF_VERSION,
        "$schema": SARIF_SCHEMA,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Cumo",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rule_descriptors,
                }
            },
            "results": results,
        }],
    }))
}

struct RuleMeta {
    title: String,
    help: String,
    references: BTreeSet<String>,
}

/// Map severity to SARIF levels conservatively. Unknown values are `none` so
/// they never raise an alert.
fn level(severity: &str) -> &'static str {
    match severity.trim().to_ascii_lowercase().as_str() {
        "critical" | "high" => "error",
        "medium" => "warning",
        _ => "note",
    }
}

/// Render a host as an RFC 3986 authority host: IPv6 literals are bracketed and
/// other names are percent-encoded so they cannot alter the URI structure.
pub(crate) fn uri_host(host: &str) -> String {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.parse::<std::net::Ipv6Addr>().is_ok() {
        return format!("[{bare}]");
    }
    percent_encode_segment(host)
}

/// Percent-encode text as one RFC 3986 path segment, keeping only unreserved bytes.
pub(crate) fn percent_encode_segment(text: &str) -> String {
    let mut encoded = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

/// Stable rule identifier derived from recorded data only.
/// Extract CWE identifiers from the existing reference list. Only exact
/// `cwe.mitre.org/data/definitions/<id>.html` links are recognised; nothing is inferred.
fn cwe_ids(references: &BTreeSet<String>) -> Vec<u64> {
    let mut ids = references
        .iter()
        .filter_map(|reference| {
            let rest = reference
                .strip_prefix("https://cwe.mitre.org/data/definitions/")
                .or_else(|| reference.strip_prefix("http://cwe.mitre.org/data/definitions/"))?
                .strip_suffix(".html")?;
            rest.parse::<u64>().ok()
        })
        .collect::<Vec<_>>();
    ids.sort_unstable();
    ids.dedup();
    ids
}

fn rule_id(finding: &Finding) -> String {
    let base = if !finding.rule_id.trim().is_empty() {
        finding.rule_id.trim()
    } else if !finding.finding_type.trim().is_empty() {
        finding.finding_type.trim()
    } else {
        "finding"
    };
    let mut identifier = String::with_capacity(base.len());
    for character in base.chars() {
        if character.is_control() || character.is_whitespace() {
            identifier.push('-');
        } else {
            identifier.push(character);
        }
    }
    if identifier.is_empty() {
        return "finding".into();
    }
    if identifier.len() > MAX_RULE_ID_BYTES {
        let mut end = MAX_RULE_ID_BYTES;
        while end > 0 && !identifier.is_char_boundary(end) {
            end -= 1;
        }
        identifier.truncate(end);
    }
    identifier
}

/// Redact and bound one text field. Control characters are replaced with a
/// space because SARIF messages are single text values.
fn clean_text(value: &str, budget: &mut usize) -> Result<String, String> {
    let redacted = redact_text(value);
    let mut cleaned = String::with_capacity(redacted.len().min(MAX_FIELD_BYTES));
    for character in redacted.chars() {
        if character.is_control() {
            cleaned.push(' ');
        } else {
            cleaned.push(character);
        }
        if cleaned.len() >= MAX_FIELD_BYTES {
            break;
        }
    }
    if cleaned.len() > MAX_FIELD_BYTES {
        let mut end = MAX_FIELD_BYTES;
        while end > 0 && !cleaned.is_char_boundary(end) {
            end -= 1;
        }
        cleaned.truncate(end);
    }
    *budget = budget.saturating_add(cleaned.len());
    if *budget > MAX_TEXT_BYTES {
        return Err(format!(
            "SARIF export exceeds the {MAX_TEXT_BYTES} byte text limit"
        ));
    }
    Ok(cleaned)
}

fn redact_text(value: &str) -> String {
    redact_sensitive_values(&redact_url_userinfo(value))
}

/// Replace URL userinfo (`scheme://user:secret@host`) with `***`.
fn redact_url_userinfo(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    let mut index = 0usize;
    while index < value.len() {
        let Some(relative) = value[index..].find("://") else {
            output.push_str(&value[index..]);
            break;
        };
        let scheme_end = index + relative;
        let mut start = scheme_end;
        while start > index {
            let previous = value[..start].chars().next_back().unwrap_or(' ');
            if previous.is_ascii_alphanumeric() || matches!(previous, '+' | '-' | '.') {
                start -= previous.len_utf8();
            } else {
                break;
            }
        }
        output.push_str(&value[index..start]);
        let after_scheme = scheme_end + 3;
        let end = value[after_scheme..]
            .char_indices()
            .find(|(_, c)| {
                c.is_whitespace()
                    || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']' | '}' | ',' | ';')
            })
            .map_or(value.len(), |(offset, _)| after_scheme + offset);
        let candidate = &value[start..end];
        if candidate.contains('@') {
            output.push_str(&crate::net_policy::redact_http_proxy(candidate));
        } else {
            output.push_str(candidate);
        }
        index = end;
    }
    output
}

/// Replace values assigned to sensitive keys. Header-style directives
/// (`Authorization:`, `Cookie:`, `Set-Cookie:`) redact to the end of the line.
fn redact_sensitive_values(value: &str) -> String {
    let lower = value.to_ascii_lowercase();
    let bytes = value.as_bytes();
    let mut output = String::with_capacity(value.len());
    let mut copied = 0usize;
    let mut index = 0usize;
    while index < bytes.len() {
        let Some(key) = match_sensitive_key(&lower, index) else {
            index += value[index..].chars().next().map_or(1, char::len_utf8);
            continue;
        };
        let key_end = index + key.len();
        let Some((delimiter, delimiter_character)) = value[key_end..]
            .char_indices()
            .find(|(_, character)| !character.is_whitespace())
        else {
            break;
        };
        let delimiter = key_end + delimiter;
        if !matches!(delimiter_character, '=' | ':') {
            index += value[index..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        output.push_str(&value[copied..=delimiter]);
        let line_scoped = matches!(key, "authorization" | "cookie" | "set-cookie");
        let value_end = sensitive_value_end(value, delimiter + 1, line_scoped);
        output.push_str(REDACTED);
        copied = value_end;
        index = value_end;
    }
    output.push_str(&value[copied..]);
    output
}

fn match_sensitive_key(lower: &str, index: usize) -> Option<&'static str> {
    if index > 0 {
        let previous = lower.as_bytes()[index - 1];
        // `_` and `-` are key separators (`AWS_SESSION_TOKEN`, `X-Api-Key`), not
        // identifier characters, so a match after them is still a boundary.
        if previous.is_ascii_alphanumeric() {
            return None;
        }
    }
    for key in SENSITIVE_KEYS {
        if !lower[index..].starts_with(key) {
            continue;
        }
        let end = index + key.len();
        if end < lower.len() {
            let next = lower.as_bytes()[end];
            if next.is_ascii_alphanumeric() || next == b'_' {
                continue;
            }
        }
        return Some(key);
    }
    None
}

fn sensitive_value_end(value: &str, start: usize, line_scoped: bool) -> usize {
    if line_scoped {
        return value[start..]
            .find(['\n', '\r'])
            .map_or(value.len(), |offset| start + offset);
    }
    let remainder = value[start..]
        .char_indices()
        .find(|(_, character)| !character.is_whitespace())
        .map_or(value.len(), |(offset, _)| start + offset);
    if remainder >= value.len() {
        return value.len();
    }
    let first = value[remainder..].chars().next().unwrap_or(' ');
    if matches!(first, '"' | '\'') {
        let body_start = remainder + first.len_utf8();
        return value[body_start..]
            .find(first)
            .map_or(value.len(), |offset| body_start + offset + first.len_utf8());
    }
    let mut end = remainder;
    for (offset, character) in value[remainder..].char_indices() {
        if matches!(
            character,
            ' ' | '\t' | '\r' | '\n' | '&' | ';' | ',' | '}' | ']' | ')' | '>' | '"' | '\''
        ) {
            break;
        }
        end = remainder + offset + character.len_utf8();
    }
    end
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(id: &str, rule: &str, severity: &str) -> Finding {
        Finding {
            id: id.into(),
            host: "192.0.2.1".into(),
            port: 443,
            title: format!("Title {id}"),
            severity: severity.into(),
            evidence: format!("evidence {id}"),
            recommendation: "Apply the vendor update".into(),
            rule_id: rule.into(),
            status: "open".into(),
            history: vec![],
            finding_type: "exposure_observation".into(),
            confidence: "observed".into(),
            vulnerability_id: None,
            cvss_score: None,
            known_exploited: false,
            epss_score: None,
            epss_percentile: None,
            description: None,
            http_exchange: None,
            references: Vec::new(),
        }
    }

    fn task(id: &str, findings: Vec<Finding>) -> Task {
        serde_json::from_value(json!({
            "id": id,
            "name": id,
            "targets": "192.0.2.1",
            "exclusions": "",
            "ports": "443",
            "status": "finished",
            "created_at": 0,
            "scheduled_at": 0,
            "finished_at": null,
            "checked": 1,
            "total": 1,
            "assets": [],
            "findings": findings,
            "error": null,
        }))
        .unwrap()
    }

    fn messages(document: &Value) -> Vec<String> {
        document["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|result| result["message"]["text"].as_str().unwrap().to_owned())
            .collect()
    }

    #[test]
    fn sarif_empty_workspace_builds_a_valid_envelope() {
        let document = build(&[]).unwrap();
        assert_eq!(document["version"], SARIF_VERSION);
        assert_eq!(document["$schema"], SARIF_SCHEMA);
        let runs = document["runs"].as_array().unwrap();
        assert_eq!(runs.len(), 1);
        assert!(
            runs[0]["tool"]["driver"]["rules"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert!(runs[0]["results"].as_array().unwrap().is_empty());
    }

    #[test]
    fn sarif_results_order_by_task_then_finding_and_are_repeatable() {
        let first = task(
            "task-b",
            vec![
                finding("f2", "rule-b", "low"),
                finding("f1", "rule-b", "low"),
            ],
        );
        let second = task("task-a", vec![finding("f1", "rule-a", "low")]);
        let document = build(&[&first, &second]).unwrap();
        assert_eq!(
            messages(&document),
            vec![
                "Title f1: evidence f1".to_owned(),
                "Title f1: evidence f1".to_owned(),
                "Title f2: evidence f2".to_owned(),
            ]
        );
        let rule_ids = document["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|result| result["ruleId"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(rule_ids, vec!["rule-a", "rule-b", "rule-b"]);
        assert_eq!(document, build(&[&first, &second]).unwrap());
    }

    #[test]
    fn result_carries_triage_state_location_and_stable_fingerprint() {
        let mut resolved = finding("f1", "rule-a", "high");
        resolved.status = "resolved".into();
        let current = task("task-a", vec![resolved]);
        let document = build(&[&current]).unwrap();
        let result = &document["runs"][0]["results"][0];
        assert_eq!(result["properties"]["task_id"], "task-a");
        assert_eq!(result["properties"]["status"], "resolved");
        assert_eq!(
            result["locations"][0]["logicalLocations"][0]["fullyQualifiedName"],
            "192.0.2.1"
        );
        assert_eq!(result["partialFingerprints"]["cumoFindingId/v1"], "f1");
        // Triage state is metadata; it must not silently downgrade the severity.
        assert_eq!(result["level"], "error");
    }

    #[test]
    fn cwe_links_are_recognised_over_http_and_https() {
        let mut insecure = finding("f1", "rule-a", "medium");
        insecure.references = vec!["http://cwe.mitre.org/data/definitions/79.html".into()];
        let document = build(&[&task("task-a", vec![insecure])]).unwrap();
        assert_eq!(
            document["runs"][0]["results"][0]["properties"]["cwe"],
            json!([79])
        );
        assert_eq!(
            document["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["tags"],
            json!(["security", "CWE-79"])
        );
    }

    #[test]
    fn sarif_levels_are_mapped_conservatively() {
        let findings = vec![
            finding("a", "r", "critical"),
            finding("b", "r", "HIGH"),
            finding("c", "r", "medium"),
            finding("d", "r", "low"),
            finding("e", "r", "info"),
            finding("f", "r", "unexpected"),
        ];
        let document = build(&[&task("task", findings)]).unwrap();
        let levels = document["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|result| result["level"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(
            levels,
            vec!["error", "error", "warning", "note", "note", "note"]
        );
    }

    #[test]
    fn sarif_rules_are_deduplicated_with_help_and_references() {
        let mut first = finding("f1", "cumo-xss", "high");
        first.references = vec!["https://cwe.mitre.org/data/definitions/79.html".into()];
        let mut second = finding("f2", "cumo-xss", "medium");
        second.references = vec!["https://cwe.mitre.org/data/definitions/79.html".into()];
        let document = build(&[&task("task", vec![first, second])]).unwrap();
        let rules = document["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["id"], "cumo-xss");
        assert_eq!(rules[0]["shortDescription"]["text"], "Title f1");
        assert_eq!(rules[0]["help"]["text"], "Apply the vendor update");
        assert_eq!(
            rules[0]["helpUri"],
            "https://cwe.mitre.org/data/definitions/79.html"
        );
        assert_eq!(
            rules[0]["properties"]["references"][0],
            "https://cwe.mitre.org/data/definitions/79.html"
        );
    }

    #[test]
    fn sarif_never_exports_secret_markers() {
        let mut entry = finding("f1", "cumo-secret", "high");
        entry.title = "Credential exposure".into();
        entry.evidence =
            "password=synthetic-password-marker access_token=synthetic-token-marker http://user:synthetic-proxy-marker@127.0.0.1/login JSESSIONID=synthetic-jsession-marker AWS_SESSION_TOKEN=synthetic-aws-session-marker X-Api-Key: synthetic-api-key-header-marker"
                .into();
        entry.references = vec!["https://example.test/?api_key=synthetic-key-marker".into()];
        let document = build(&[&task("task", vec![entry])]).unwrap();
        let serialized = document.to_string();
        for marker in [
            "synthetic-password-marker",
            "synthetic-token-marker",
            "synthetic-proxy-marker",
            "synthetic-key-marker",
            "synthetic-jsession-marker",
            "synthetic-aws-session-marker",
            "synthetic-api-key-header-marker",
        ] {
            assert!(!serialized.contains(marker), "{marker} leaked");
        }
        assert!(serialized.contains(REDACTED));
        assert!(serialized.contains("http://***@127.0.0.1/login"));
    }

    #[test]
    fn sarif_sanitizes_control_characters_and_caps_fields() {
        let mut entry = finding("f1", "cumo-control", "low");
        entry.evidence = format!("safe\u{0}text\u{7}{}", "x".repeat(MAX_FIELD_BYTES));
        let document = build(&[&task("task", vec![entry])]).unwrap();
        let text = document["runs"][0]["results"][0]["message"]["text"]
            .as_str()
            .unwrap();
        assert!(!text.chars().any(char::is_control));
        assert!(text.len() <= MAX_FIELD_BYTES + 64, "{}", text.len());
    }

    #[test]
    fn sarif_suppresses_non_open_findings_and_records_endpoint_uri() {
        let open = finding("a", "r", "high");
        let mut fixed = finding("b", "r", "high");
        fixed.status = "Fixed".into();
        let mut ipv6 = finding("c", "r", "low");
        ipv6.host = "2001:db8::1".into();
        let document = build(&[&task("task", vec![open, fixed, ipv6])]).unwrap();
        let results = document["runs"][0]["results"].as_array().unwrap();
        assert!(results[0].get("suppressions").is_none());
        assert_eq!(results[1]["suppressions"][0]["kind"], "external");
        assert_eq!(results[1]["suppressions"][0]["status"], "accepted");
        assert_eq!(results[1]["suppressions"][0]["justification"], "Fixed");
        let uri = |index: usize| {
            results[index]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].clone()
        };
        assert_eq!(uri(0), "tcp://192.0.2.1:443");
        assert_eq!(uri(2), "tcp://[2001:db8::1]:443");
        assert_eq!(
            results[0]["locations"][0]["logicalLocations"][0]["kind"],
            "host"
        );
    }

    #[test]
    fn sarif_uri_helpers_encode_structural_characters() {
        assert_eq!(uri_host("[::1]"), "[::1]");
        assert_eq!(uri_host("host.example"), "host.example");
        assert_eq!(uri_host("a/b@c"), "a%2Fb%40c");
        assert_eq!(
            percent_encode_segment("Share Name/#?ü"),
            "Share%20Name%2F%23%3F%C3%BC"
        );
    }

    #[test]
    fn sarif_rejects_documents_over_the_result_limit() {
        let findings = (0..=MAX_RESULTS)
            .map(|index| finding(&format!("f{index:05}"), "rule", "low"))
            .collect();
        let error = build(&[&task("task", findings)]).unwrap_err();
        assert!(error.contains("finding limit"));
    }
}
