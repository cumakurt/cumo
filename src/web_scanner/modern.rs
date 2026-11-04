// SPDX-License-Identifier: AGPL-3.0-only
//! Evidence from modern application responses; never retain secrets or infer exploitation.
use crate::{native_http::WorkflowResponse, protocol_checks::ResultRow};
use serde_json::Value;
use std::collections::BTreeMap;

fn row(id: &str, title: &str, severity: &str, evidence: &str, recommendation: &str) -> ResultRow {
    ResultRow {
        id: format!("native-web-{id}"),
        title: title.into(),
        severity: severity.into(),
        status: "risk_indicator".into(),
        evidence: evidence.into(),
        recommendation: recommendation.into(),
        ..Default::default()
    }
}
fn credential_records(value: &Value, depth: usize) -> usize {
    if depth > 32 {
        return 0;
    }
    match value {
        Value::Object(fields) => {
            let identity = ["email", "username"].iter().any(|key| {
                fields
                    .get(*key)
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty())
            });
            let secret = ["password", "passwordHash", "password_hash", "totpSecret"]
                .iter()
                .any(|key| {
                    fields.get(*key).and_then(Value::as_str).is_some_and(|s| {
                        !s.is_empty() && !s.chars().all(|c| matches!(c, '*' | '•'))
                    })
                });
            usize::from(identity && secret)
                + fields
                    .values()
                    .map(|v| credential_records(v, depth + 1))
                    .sum::<usize>()
        }
        Value::Array(values) => values
            .iter()
            .map(|v| credential_records(v, depth + 1))
            .sum(),
        _ => 0,
    }
}
pub(super) fn evaluate(
    response: &WorkflowResponse,
    complete: bool,
    anonymous: bool,
) -> Vec<ResultRow> {
    if !complete || !response.ambiguous.is_empty() {
        return vec![];
    }
    let media = response
        .headers
        .get("content-type")
        .map(String::as_str)
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    let mut rows = Vec::new();
    if anonymous
        && (200..300).contains(&response.status)
        && (media == "application/json" || media.ends_with("+json"))
        && let Ok(value) = serde_json::from_slice::<Value>(&response.body)
    {
        let count = credential_records(&value, 0);
        if count > 0 {
            rows.push(row("api-credential-fields", "Anonymous API returns identity and credential fields", "high",
                &format!("Complete anonymous JSON response contains {count} identity records with nonempty credential fields; values discarded. Authorization intent requires review."),
                "Exclude password hashes and authentication secrets from API serializers and enforce object and role authorization."));
        }
    }
    if response.status >= 500
        && let Ok(body) = std::str::from_utf8(&response.body)
    {
        let markers = [
            "SQLITE_ERROR:",
            "SequelizeDatabaseError",
            "SequelizeValidationError",
            "MongoServerError:",
        ];
        if markers.iter().any(|marker| body.contains(marker)) {
            rows.push(row("api-internal-error", "Application exposes database exception details", "low",
                "An HTTP server-error response contains a recognized database exception marker; response values discarded. This does not establish injection.",
                "Return generic API errors and keep database exception details in server logs."));
        }
    }
    if (200..300).contains(&response.status)
        && media == "text/html"
        && let Some(document) = super::surface::parse_for_coverage(&response.body, false)
    {
        let mut implicit = false;
        let mut unprotected_code = false;
        for link in document.links {
            let Some((_, query)) = link.split_once('?') else {
                continue;
            };
            let query = query.split('#').next().unwrap_or(query);
            let parameters: BTreeMap<_, _> = query
                .split('&')
                .filter_map(|pair| {
                    let (name, value) = pair.split_once('=')?;
                    Some((
                        crate::native_http_context::decode(name)?,
                        crate::native_http_context::decode(value)?,
                    ))
                })
                .collect();
            if !parameters.contains_key("client_id") || !parameters.contains_key("redirect_uri") {
                continue;
            }
            let types = parameters
                .get("response_type")
                .map(String::as_str)
                .unwrap_or("");
            implicit |= types.split_whitespace().any(|kind| kind == "token");
            unprotected_code |= types == "code"
                && (parameters
                    .get("code_challenge")
                    .is_none_or(|s| s.is_empty())
                    || parameters.get("code_challenge_method").map(String::as_str) != Some("S256"));
        }
        if implicit {
            rows.push(row("oauth-implicit", "OAuth link advertises implicit token flow", "medium",
            "An observed authorization link requests response_type=token; no authorization request sent and no token collected.",
            "Use authorization code flow with S256 PKCE and verify redirect URI and state binding."));
        }
        if unprotected_code {
            rows.push(row("oauth-pkce", "OAuth code link does not advertise S256 PKCE", "low",
            "An observed authorization-code link lacks a nonempty S256 challenge; later client modifications and server enforcement are unassessed.",
            "Use per-request S256 PKCE and verify server-side enforcement with a controlled OAuth test client."));
        }
    }
    rows
}
#[cfg(test)]
mod tests {
    use super::*;
    fn response(media: &str, body: &str) -> WorkflowResponse {
        WorkflowResponse {
            collected_bytes: body.len(),
            status: 200,
            headers: BTreeMap::from([("content-type".into(), media.into())]),
            ambiguous: Default::default(),
            cookies: vec![],
            body: body.as_bytes().to_vec(),
        }
    }
    #[test]
    fn api_credentials_require_complete_anonymous_json_identity_records() {
        let r = response(
            "application/json",
            r#"{"data":[{"email":"fixture@example.test","password":"private-fixture-hash"}]}"#,
        );
        let rows = evaluate(&r, true, true);
        assert_eq!(rows.len(), 1);
        assert!(crate::protocol_checks::validate(&rows));
        assert!(
            !serde_json::to_string(&rows)
                .unwrap()
                .contains("private-fixture-hash")
        );
        assert!(evaluate(&r, false, true).is_empty());
        assert!(evaluate(&r, true, false).is_empty());
        for body in [
            r#"{"access_token":"expected-login-result"}"#,
            r#"{"email":"x","password":"***"}"#,
            r#"{"password":"without-identity"}"#,
        ] {
            assert!(evaluate(&response("application/json", body), true, true).is_empty());
        }
    }
    #[test]
    fn database_error_requires_server_error_and_discards_response_values() {
        let mut r = response(
            "application/json",
            r#"{"error":{"name":"SequelizeDatabaseError","sql":"private-query"}}"#,
        );
        assert!(evaluate(&r, true, true).is_empty());
        r.status = 500;
        let rows = evaluate(&r, true, true);
        assert_eq!(rows.len(), 1);
        assert!(
            !serde_json::to_string(&rows)
                .unwrap()
                .contains("private-query")
        );
        assert!(evaluate(&r, false, true).is_empty());
    }

    #[test]
    fn oauth_links_report_advertised_risks_without_contacting_provider() {
        let link = "<a href='https://id.example/authorize?client_id=fixture&amp;redirect_uri=https%3A%2F%2Fapp.example%2Fcallback&amp;response_type=token'>Login</a>";
        assert!(
            evaluate(&response("text/html", link), true, true)
                .iter()
                .any(|r| r.id.ends_with("oauth-implicit"))
        );
        let code = link.replace(
            "response_type=token",
            "response_type=code&amp;code_challenge=fixture&amp;code_challenge_method=S256",
        );
        assert!(evaluate(&response("text/html", &code), true, true).is_empty());
        assert!(
            evaluate(
                &response("text/html", "<!-- response_type=token -->"),
                true,
                true
            )
            .is_empty()
        );
    }
}
