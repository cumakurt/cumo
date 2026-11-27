// SPDX-License-Identifier: AGPL-3.0-only
//! Native diagnostic checks with bounded negotiations and explicit evidence strength.
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};
pub const DETAIL_BUDGET: usize = 65536;
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ResultRow {
    pub id: String,
    pub title: String,
    pub status: String,
    pub severity: String,
    pub evidence: String,
    pub recommendation: String,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub details: std::collections::BTreeMap<String, Vec<String>>,
}
pub fn validate(rows: &[ResultRow]) -> bool {
    rows.len() <= 64
        && rows
            .iter()
            .flat_map(|row| row.details.iter())
            .map(|(key, values)| key.len() + values.iter().map(String::len).sum::<usize>())
            .sum::<usize>()
            <= DETAIL_BUDGET
        && rows.iter().all(|r| {
            r.id.len() <= 100
                && r.title.len() <= 160
                && ["observed", "risk_indicator", "not_assessed"].contains(&r.status.as_str())
                && ["info", "low", "medium", "high"].contains(&r.severity.as_str())
                && r.evidence.len() <= 1024
                && r.recommendation.len() <= 500
                && r.details.len() <= 16
                && r.details.iter().all(|(key, values)| {
                    key.len() <= 100
                        && values.len() <= 128
                        && values
                            .iter()
                            .all(|value| value.len() <= 512 && !value.contains('\0'))
                })
        })
}
pub(crate) fn bound_details(rows: &mut [ResultRow]) {
    let total: usize = rows
        .iter()
        .flat_map(|row| &row.details)
        .map(|(key, values)| key.len() + values.iter().map(String::len).sum::<usize>())
        .sum();
    if total <= DETAIL_BUDGET {
        return;
    }
    let share = DETAIL_BUDGET / rows.len();
    for row in rows {
        let mut remaining = share.saturating_sub(256);
        let mut omitted = 0;
        let mut kept = std::collections::BTreeMap::new();
        for (key, values) in std::mem::take(&mut row.details) {
            let count = values.len();
            if key.len() > remaining {
                omitted += count;
                continue;
            }
            let mut available = remaining - key.len();
            let mut displayed = Vec::new();
            for value in values {
                if value.len() <= available {
                    available -= value.len();
                    displayed.push(value);
                } else {
                    omitted += 1;
                }
            }
            if !displayed.is_empty() || count == 0 {
                remaining = available;
                kept.insert(key, displayed);
            }
        }
        if omitted > 0 {
            while kept.len() >= 16 {
                if let Some((_, values)) = kept.pop_last() {
                    omitted += values.len();
                }
            }
            kept.insert("Display limit".into(),vec![format!("{omitted} metadata values omitted to fit saved evidence limits; displayed details are not a complete inventory")]);
        }
        row.details = kept;
    }
}
fn retention_rank(row: &ResultRow) -> (u8, u8) {
    let status = match row.status.as_str() {
        "risk_indicator" => 0,
        "observed" => 1,
        _ => 2,
    };
    let severity = match row.severity.as_str() {
        "high" => 0,
        "medium" => 1,
        "low" => 2,
        _ => 3,
    };
    (status, severity)
}
/// Bound the aggregate at persistence boundaries. Positive diagnostics cannot be
/// silently displaced by earlier unassessed rows when new adapters add results.
pub(crate) fn bound(rows: &mut Vec<ResultRow>) {
    const NOTICE: &str = "native-assessment-storage-limits";
    let mut omitted = 0usize;
    let mut duplicates = 0usize;
    let mut invalid = 0usize;
    let mut prior_notice = false;
    let mut unique = Vec::<ResultRow>::new();
    let mut index = std::collections::BTreeMap::<String, usize>::new();
    for mut row in rows.drain(..) {
        if row.id == NOTICE {
            prior_notice = true;
            let count = |key: &str| {
                row.details
                    .get(key)
                    .and_then(|v| v.first())
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(0)
            };
            omitted = omitted.saturating_add(count("Omitted assessment rows"));
            duplicates = duplicates.saturating_add(count("Duplicate assessment IDs"));
            invalid = invalid.saturating_add(count("Rejected malformed scalar rows"));
            continue;
        }
        let details = std::mem::take(&mut row.details);
        if row.id.is_empty() || !validate(std::slice::from_ref(&row)) {
            invalid = invalid.saturating_add(1);
            continue;
        }
        row.details = details;
        if let Some(position) = index.get(&row.id).copied() {
            duplicates = duplicates.saturating_add(1);
            if retention_rank(&row) < retention_rank(&unique[position]) {
                unique[position] = row;
            }
        } else {
            index.insert(row.id.clone(), unique.len());
            unique.push(row);
        }
    }
    unique.sort_by_key(retention_rank);
    let notice = prior_notice || omitted > 0 || duplicates > 0 || invalid > 0 || unique.len() > 64;
    if notice {
        omitted = omitted.saturating_add(unique.len().saturating_sub(63));
        unique.truncate(63);
        let retained = unique.len() + 1;
        unique.push(ResultRow{id:NOTICE.into(),title:"Native assessment storage limits".into(),status:"observed".into(),severity:"info".into(),details:std::collections::BTreeMap::from([("Retained assessment rows".into(),vec![retained.to_string()]),("Omitted assessment rows".into(),vec![omitted.to_string()]),("Duplicate assessment IDs".into(),vec![duplicates.to_string()]),("Rejected malformed scalar rows".into(),vec![invalid.to_string()])]),evidence:"Aggregate native diagnostics were bounded for storage/import compatibility. Risk indicators precede observations and unassessed results, with severity priority and stable order within each class. Duplicate IDs retain the stronger outcome. Omitted rows or details do not establish absence, complete inventory or secure configuration. Scalar-malformed rows are explicitly counted; original live findings are evaluated before persistence limits".into(),..Default::default()});
    }
    for row in &mut unique {
        let mut removed = 0;
        let mut details = std::collections::BTreeMap::new();
        for (key, values) in std::mem::take(&mut row.details) {
            if key.len() > 100 {
                removed += values.len().max(1);
                continue;
            }
            let mut retained = Vec::new();
            for value in values {
                if retained.len() < 128 && value.len() <= 512 && !value.contains('\0') {
                    retained.push(value);
                } else {
                    removed += 1;
                }
            }
            if details.len() < 16 {
                details.insert(key, retained);
            } else {
                removed += retained.len().max(1);
            }
        }
        if removed > 0 {
            while details.len() >= 16 {
                if let Some((_, values)) = details.pop_last() {
                    removed += values.len().max(1);
                }
            }
            details.insert("Storage projection limit".into(),vec![format!("{removed} unsupported or excess metadata values omitted; displayed details are not complete")]);
        }
        row.details = details;
    }
    bound_details(&mut unique);
    *rows = unique;
}

pub fn tls(
    address: SocketAddr,
    host: &str,
    interface: &str,
    timeout: Duration,
    mut active: impl FnMut() -> bool,
) -> Vec<ResultRow> {
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut rows = Vec::new();
    let profiles = [
        ("tls10", 0x0301, None),
        ("tls11", 0x0302, None),
        ("tls12", 0x0303, None),
        ("tls13", 0x0304, None),
        ("tls12_rsa_aes128", 0x0303, Some("AES128-SHA:@SECLEVEL=0")),
        ("tls12_rsa_aes256", 0x0303, Some("AES256-SHA:@SECLEVEL=0")),
        (
            "tls12_ecdhe_aes128",
            0x0303,
            Some("ECDHE-RSA-AES128-GCM-SHA256"),
        ),
        ("tls13_aes128", 0x0304, Some("TLS_AES_128_GCM_SHA256")),
        (
            "tls13_chacha20",
            0x0304,
            Some("TLS_CHACHA20_POLY1305_SHA256"),
        ),
    ];
    for (id, version, cipher) in profiles {
        if !active() || Instant::now() >= deadline {
            break;
        }
        let budget = timeout
            .min(Duration::from_millis(500))
            .min(deadline.saturating_duration_since(Instant::now()));
        let accepted = (|| {
            let socket = crate::net_policy::tcp_connect(address, budget, interface).ok()?;
            socket.set_read_timeout(Some(budget)).ok()?;
            socket.set_write_timeout(Some(budget)).ok()?;
            crate::tls::TlsStream::wrap_socket_profile(socket, host, version, cipher)
                .ok()
                .map(|tls| tls.description())
        })();
        let legacy = version < 0x0303;
        let static_rsa = cipher.is_some_and(|cipher| cipher.starts_with("AES"));
        let (status, severity, evidence) = if let Some((protocol, cipher)) = accepted {
            (
                if legacy || static_rsa {
                    "risk_indicator"
                } else {
                    "observed"
                },
                if legacy {
                    "medium"
                } else if static_rsa {
                    "low"
                } else {
                    "info"
                },
                format!(
                    "Completed explicit diagnostic handshake: {protocol}, {cipher}; certificate trust was not evaluated by this check"
                ),
            )
        } else {
            ("not_assessed","info","Diagnostic handshake did not complete; local crypto policy, connectivity, server policy or cipher incompatibility may be responsible. Rejection is not proof of secure configuration".into())
        };
        rows.push(ResultRow {
            id: format!("native-{id}"),
            title: format!("TLS capability: {id}"),
            status: status.into(),
            severity: severity.into(),
            evidence,
            recommendation: if legacy {
                "Disable TLS 1.0/1.1 after validating client compatibility"
            } else if static_rsa {
                "Prefer forward-secret AEAD cipher suites and TLS 1.3"
            } else {
                "Review the effective TLS policy and certificate trust separately"
            }
            .into(),
            details: Default::default(),
        });
    }
    rows
}
pub fn findings(host: &str, service: &crate::model::Service) -> Vec<crate::model::Finding> {
    service
        .fingerprint
        .protocol_checks
        .iter()
        .filter(|row| row.status == "risk_indicator")
        .map(|row| crate::model::Finding {
            id: format!("{host}:{}:{}", service.port, row.id),
            host: host.into(),
            port: service.port,
            title: row.title.clone(),
            severity: row.severity.clone(),
            evidence: row.evidence.clone(),
            recommendation: row.recommendation.clone(),
            rule_id: row.id.clone(),
            status: "open".into(),
            history: vec![],
            finding_type: "risk_indicator".into(),
            confidence: if row.id == "native-rsa-roca" {
                "public_key_fingerprint"
            } else {
                "observed_negotiation"
            }
            .into(),
            vulnerability_id: match row.id.as_str() {
                "native-rsa-roca" => Some("CVE-2017-15361".into()),
                "native-vnc-unoffered-none" => Some("CVE-2006-2369".into()),
                _ => None,
            },
            cvss_score: None,
            known_exploited: false,
            epss_score: None,
            epss_percentile: None,
            description: None,
            http_exchange: None,
            references: match row.id.as_str() {
                "native-web-reviewed-build-key" => {
                    vec!["https://cwe.mitre.org/data/definitions/321.html".into()]
                }
                "native-web-role-field" => {
                    vec!["https://cwe.mitre.org/data/definitions/201.html".into()]
                }
                "native-web-personal-shared-cache" => {
                    vec!["https://cwe.mitre.org/data/definitions/525.html".into()]
                }
                "native-web-graphql-error-trace"
                | "native-web-json-error-trace"
                | "native-web-debug-error-exposure" => {
                    vec!["https://cwe.mitre.org/data/definitions/209.html".into()]
                }
                "native-web-password-form-get" => {
                    vec!["https://cwe.mitre.org/data/definitions/598.html".into()]
                }
                "native-web-cors-null-credentials" => {
                    vec!["https://cwe.mitre.org/data/definitions/942.html".into()]
                }
                "native-rsa-roca" => {
                    vec!["https://crocs.fi.muni.cz/public/papers/rsa_ccs17".into()]
                }
                "native-vnc-unoffered-none" => vec![
                    "https://www.cve.org/CVERecord?id=CVE-2006-2369".into(),
                    "https://www.rfc-editor.org/rfc/rfc6143.html".into(),
                ],
                _ => vec![],
            },
        })
        .collect()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn structured_inventory_is_additive_and_bounded() {
        let legacy: ResultRow = serde_json::from_str(
            r#"{"id":"native-example","status":"observed","severity":"info"}"#,
        )
        .unwrap();
        assert!(legacy.details.is_empty());
        let mut row = legacy;
        row.details
            .insert("Algorithms".into(), vec!["curve25519-sha256".into()]);
        assert!(validate(&[row.clone()]));
        let restored: ResultRow =
            serde_json::from_value(serde_json::to_value(&row).unwrap()).unwrap();
        assert_eq!(restored.details, row.details);
        row.details
            .insert("Algorithms".into(), vec!["x".repeat(513)]);
        assert!(!validate(&[row.clone()]));
        row.details
            .insert("Algorithms".into(), vec!["x".into(); 129]);
        assert!(!validate(&[row.clone()]));
        row.details
            .insert("Algorithms".into(), vec!["x".repeat(512); 128]);
        assert!(!validate(&[row]));
    }
    #[test]
    fn cancelled_check_never_connects() {
        assert!(
            tls(
                "127.0.0.1:1".parse().unwrap(),
                "localhost",
                "",
                Duration::from_millis(20),
                || false
            )
            .is_empty()
        );
    }
    #[test]
    fn unknown_result_is_never_a_vulnerability() {
        let service = crate::model::Service {
            port: 443,
            protocol: "TCP".into(),
            name: "HTTPS".into(),
            evidence: String::new(),
            basis: String::new(),
            web_pages: vec![],
            web_probe_error: None,
            desktop_captures: Vec::new(),
            fingerprint: crate::fingerprint::Fingerprint {
                protocol_checks: vec![ResultRow {
                    id: "tls10".into(),
                    title: "TLS test".into(),
                    status: "not_assessed".into(),
                    severity: "info".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            audit: Default::default(),
            exposure_observations: vec![],
        };
        assert!(findings("localhost", &service).is_empty());
    }
}

#[cfg(test)]
mod retention_tests {
    use super::*;
    fn diagnostic(id: &str, status: &str) -> ResultRow {
        ResultRow {
            id: id.into(),
            title: "Fixture diagnostic".into(),
            status: status.into(),
            severity: if status == "risk_indicator" {
                "medium"
            } else {
                "info"
            }
            .into(),
            ..Default::default()
        }
    }
    #[test]
    fn aggregate_rows_prioritize_new_risk_evidence_and_report_omitted_rows_idempotently() {
        let mut rows: Vec<ResultRow> = (0..80)
            .map(|i| diagnostic(&format!("native-fixture-{i}"), "not_assessed"))
            .collect();
        rows.push(diagnostic("native-late-risk", "risk_indicator"));
        bound(&mut rows);
        assert!(validate(&rows));
        assert_eq!(rows.len(), 64);
        assert_eq!(rows[0].id, "native-late-risk");
        let notice = rows
            .iter()
            .find(|r| r.id == "native-assessment-storage-limits")
            .unwrap();
        assert_eq!(notice.details["Omitted assessment rows"], ["18"]);
        let saved = serde_json::to_value(&rows).unwrap();
        bound(&mut rows);
        assert_eq!(serde_json::to_value(&rows).unwrap(), saved);
        let mut urgent = diagnostic("native-new-risk", "risk_indicator");
        urgent.severity = "high".into();
        rows.push(urgent);
        bound(&mut rows);
        assert_eq!(rows[0].id, "native-new-risk");
        assert!(rows.iter().any(|r| r.id == "native-late-risk"));
        assert!(validate(&rows));
        assert_eq!(
            rows.last().unwrap().details["Omitted assessment rows"],
            ["19"]
        );
    }
    #[test]
    fn duplicate_outcomes_and_invalid_scalar_rows_have_explicit_counts_without_opaque_data() {
        let mut malformed = diagnostic("native-malformed", "invalid-status");
        malformed.evidence = "PRIVATE_DATA".into();
        let mut rows = vec![
            diagnostic("native-same", "not_assessed"),
            diagnostic("native-same", "observed"),
            diagnostic("native-same", "risk_indicator"),
            malformed,
        ];
        bound(&mut rows);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].status, "risk_indicator");
        assert_eq!(rows[1].details["Duplicate assessment IDs"], ["2"]);
        assert_eq!(rows[1].details["Rejected malformed scalar rows"], ["1"]);
        assert!(
            !serde_json::to_string(&rows)
                .unwrap()
                .contains("PRIVATE_DATA")
        );
        assert!(validate(&rows));
    }
    #[test]
    fn aggregate_details_preserve_fair_projection_and_invalid_values_have_explicit_omission_notes()
    {
        let mut rows: Vec<_> = (0..32)
            .map(|i| {
                let mut row = diagnostic(&format!("native-fixture-{i}"), "observed");
                row.details
                    .insert("Values".into(), vec!["x".repeat(512); 128]);
                row
            })
            .collect();
        bound(&mut rows);
        assert!(validate(&rows));
        assert!(rows.iter().all(|r|r.details.contains_key("Display limit")&&!r.details["Values"].is_empty()));
        let mut row = diagnostic("native-bad-details", "observed");
        row.details.insert(
            "Values".into(),
            vec!["PRIVATE\0DATA".into(), "x".repeat(513), "safe".into()],
        );
        let mut rows = vec![row];
        bound(&mut rows);
        assert_eq!(rows[0].details["Values"], ["safe"]);
        assert!(rows[0].details.contains_key("Storage projection limit"));
        assert!(validate(&rows));
    }
}
