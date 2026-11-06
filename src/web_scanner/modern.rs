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
// JWTs are inspected only as observed response metadata. No token is replayed,
// signature forged, key guessed or claim value retained in the report.
fn jwt_json(segment: &str, limit: usize) -> Option<Value> {
    if segment.is_empty()
        || segment.len() > limit
        || !segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
    {
        return None;
    }
    let standard = segment.replace('-', "+").replace('_', "/");
    let bytes = crate::digest::base64_decode(&standard)?;
    let canonical = crate::digest::base64_encode(&bytes)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_");
    if canonical != segment {
        return None;
    }
    crate::native_json::parse(&bytes)
}
fn unsigned_jwt(token: &str) -> bool {
    if token.len() > 8192 {
        return false;
    }
    let mut parts = token.split('.');
    let (Some(header), Some(claims), Some(signature)) = (parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    parts.next().is_none()
        && signature.is_empty()
        && jwt_json(header, 1024)
            .is_some_and(|header| header.is_object() && header["alg"] == "none")
        && jwt_json(claims, 8192).is_some_and(|claims| claims.is_object())
}
fn json_unsigned_jwt(value: &Value, depth: usize, remaining: &mut usize) -> bool {
    if depth > 16 || *remaining == 0 {
        return false;
    }
    *remaining -= 1;
    match value {
        Value::Object(fields) => fields.iter().any(|(key, value)| {
            (matches!(
                key.as_str(),
                "token" | "access_token" | "id_token" | "jwt" | "auth_token"
            ) && value.as_str().is_some_and(unsigned_jwt))
                || (value.is_object() || value.is_array())
                    && json_unsigned_jwt(value, depth + 1, remaining)
        }),
        Value::Array(values) => values
            .iter()
            .any(|value| json_unsigned_jwt(value, depth + 1, remaining)),
        _ => false,
    }
}
fn observed_unsigned_jwt(response: &WorkflowResponse, media: &str) -> bool {
    if response.cookies.iter().take(64).any(|cookie| {
        cookie
            .split(';')
            .next()
            .and_then(|pair| pair.split_once('='))
            .is_some_and(|(name, value)| {
                !name.trim().is_empty() && unsigned_jwt(value.trim().trim_matches('"'))
            })
    }) {
        return true;
    }
    if response.headers.get("authorization").is_some_and(|value| {
        value.split_once(' ').is_some_and(|(kind, token)| {
            kind.eq_ignore_ascii_case("Bearer") && unsigned_jwt(token.trim())
        })
    }) {
        return true;
    }
    if (media == "application/json" || media.ends_with("+json"))
        && let Some(body) = crate::native_json::parse(&response.body)
    {
        return json_unsigned_jwt(&body, 0, &mut 512);
    }
    false
}

/// True when a response that carries session state is also explicitly cacheable by shared
/// caches. Only explicit `Cache-Control` tokens are interpreted; a missing header and
/// heuristic freshness are not treated as proof of exposure.
pub(super) fn shared_cacheable(headers: &BTreeMap<String, String>) -> bool {
    fn delta_seconds(value: &str) -> Option<u64> {
        let value = if value.starts_with('"') || value.ends_with('"') {
            value.strip_prefix('"')?.strip_suffix('"')?
        } else {
            value
        };
        if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        value.parse().ok()
    }
    let Some(value) = headers.get("cache-control") else {
        return false;
    };
    let value = value.to_ascii_lowercase();
    let mut max_age = None;
    let mut shared_max_age = None;
    let mut seen_max_age = false;
    let mut seen_shared_max_age = false;
    let mut public = false;
    for directive in value.split(',') {
        let directive = directive.trim();
        let (name, argument) = directive
            .split_once('=')
            .map_or((directive, ""), |(name, argument)| {
                (name.trim(), argument.trim())
            });
        match name {
            "no-store" | "private" => return false,
            "public" => public = true,
            "max-age" => {
                if seen_max_age {
                    return false;
                }
                seen_max_age = true;
                max_age = delta_seconds(argument);
                if max_age.is_none() {
                    return false;
                }
            }
            "s-maxage" => {
                if seen_shared_max_age {
                    return false;
                }
                seen_shared_max_age = true;
                shared_max_age = delta_seconds(argument);
                if shared_max_age.is_none() {
                    return false;
                }
            }
            _ => {}
        }
    }
    public || shared_max_age.or(max_age).is_some_and(|age| age > 0)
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
        .trim()
        .to_ascii_lowercase();
    let mut rows = Vec::new();
    if (200..300).contains(&response.status) && observed_unsigned_jwt(response, &media) {
        rows.push(row("jwt-unsigned", "Response advertises an unsigned JWT", "medium",
            "An observed cookie, bearer header or JSON token field contains alg=none with an empty signature and JSON claims. Server acceptance and signature enforcement were not tested; token and claim values were discarded.",
            "Use signed tokens for security decisions and enforce an explicit algorithm allowlist and signature, issuer and audience validation on the server."));
    }

    if anonymous
        && (200..300).contains(&response.status)
        && !response.cookies.is_empty()
        && shared_cacheable(&response.headers)
    {
        rows.push(row(
            "cacheable-session-response",
            "Response sets cookies and is explicitly cacheable by shared caches",
            "medium",
            "A complete anonymous response carries at least one Set-Cookie header together with an explicit Cache-Control public or positive shared freshness directive and no no-store/private. Cookie values and header values are discarded. Actual cache deployment, cache-key behaviour and whether another client can retrieve this response were not tested.",
            "Send Cache-Control: no-store (or a private, per-user cache policy) on responses that set or refresh session state, and verify shared-cache behaviour with a controlled intermediary.",
        ));
    }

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
            request_wire: Vec::new(),
            response_wire: Vec::new(),
            collected_bytes: body.len(),
            status: 200,
            headers: BTreeMap::from([("content-type".into(), media.into())]),
            ambiguous: Default::default(),
            cookies: vec![],
            body: body.as_bytes().to_vec(),
        }
    }
    fn encoded_segment(value: &str) -> String {
        crate::digest::base64_encode(value.as_bytes())
            .trim_end_matches('=')
            .replace('+', "-")
            .replace('/', "_")
    }
    fn unsigned_fixture() -> String {
        format!(
            "{}.{}.",
            encoded_segment(r#"{"alg":"none","typ":"JWT"}"#),
            encoded_segment(r#"{"sub":"private-fixture-claim"}"#)
        )
    }
    #[test]
    fn unsigned_jwt_observations_cover_cookies_headers_and_json_without_retaining_tokens() {
        let token = unsigned_fixture();
        let mut json = response(
            "application/json",
            &serde_json::json!({"authentication":{"token":token}}).to_string(),
        );
        let mut cookie = response("text/html", "public page");
        cookie
            .cookies
            .push(format!("session={token}; HttpOnly; Path=/"));
        let mut bearer = response("text/plain", "public response");
        bearer
            .headers
            .insert("authorization".into(), format!("Bearer {token}"));
        for response in [&json, &cookie, &bearer] {
            let rows = evaluate(response, true, true);
            assert!(rows.iter().any(|row| row.id == "native-web-jwt-unsigned"));
            assert!(crate::protocol_checks::validate(&rows));
            let encoded = serde_json::to_string(&rows).unwrap();
            assert!(!encoded.contains(&token));
            assert!(!encoded.contains("private-fixture-claim"));
            assert!(evaluate(response, false, true).is_empty());
        }
        json.ambiguous.insert("content-type".into());
        assert!(evaluate(&json, true, true).is_empty());
    }
    #[test]
    fn jwt_inspection_rejects_signed_malformed_ambiguous_and_oversized_values() {
        let claims = encoded_segment(r#"{"sub":"fixture"}"#);
        for header in [
            r#"{"alg":"HS256"}"#,
            r#"{"alg":"NONE"}"#,
            r#"{"alg":"HS256","alg":"none"}"#,
            r#"[]"#,
        ] {
            assert!(!unsigned_jwt(&format!(
                "{}.{claims}.",
                encoded_segment(header)
            )));
        }
        assert!(!unsigned_jwt(&(unsigned_fixture() + "signature")));
        assert!(!unsigned_jwt(&(unsigned_fixture() + ".extra")));
        assert!(!unsigned_jwt(&"A".repeat(8193)));
        assert!(!unsigned_jwt(&format!(
            "{}.invalid.",
            encoded_segment(r#"{"alg":"none"}"#)
        )));
        assert!(!unsigned_jwt(&format!(
            "{}=.{}.",
            encoded_segment(r#"{"alg":"none"}"#),
            claims
        )));
        assert!(!unsigned_jwt(&format!(
            "{}.{}.",
            encoded_segment(r#"{"alg":"none"}"#),
            encoded_segment("[]")
        )));
    }
    #[test]
    fn jwt_strings_outside_token_fields_do_not_become_authentication_findings() {
        let token = unsigned_fixture();
        let r = response(
            "application/json",
            &serde_json::json!({"documentation":token}).to_string(),
        );
        assert!(evaluate(&r, true, true).is_empty());
    }
    #[test]
    fn local_engine_records_unsigned_jwt_metadata_without_replaying_it() {
        use crate::web_scanner::m2_tests::{Reply, Site, config};
        let token = unsigned_fixture();
        let body = serde_json::json!({"access_token":token}).to_string();
        let site = Site::new(move |_, _| Reply {
            status: 200,
            headers: "Content-Type: application/json\r\n".into(),
            body: body.clone(),
        });
        let mut settings = config();
        settings.discover_robots = false;
        settings.discover_sitemap = false;
        settings.soft404_checks = false;
        let report = site.run("/", &settings);
        report.validate().unwrap();
        assert!(
            report
                .pages
                .iter()
                .flat_map(|page| &page.checks)
                .any(|row| row.id == "native-web-jwt-unsigned")
        );
        assert_eq!(site.finish(), vec!["/"]);
        let encoded = serde_json::to_string(&report).unwrap();
        assert!(!encoded.contains(&token));
        assert!(!encoded.contains("private-fixture-claim"));
    }

    #[test]
    fn cacheable_session_responses_require_an_explicit_shared_cache_directive() {
        let mut cacheable = response("text/html", "body");
        cacheable.cookies.push("session=fixture; Path=/".into());
        cacheable
            .headers
            .insert("cache-control".into(), "public, max-age=600".into());
        let rows = evaluate(&cacheable, true, true);
        assert!(
            rows.iter()
                .any(|row| row.id == "native-web-cacheable-session-response")
        );
        assert!(crate::protocol_checks::validate(&rows));
        let encoded = serde_json::to_string(&rows).unwrap();
        assert!(!encoded.contains("max-age=600"));
        assert!(!encoded.contains("session=fixture"));

        cacheable
            .headers
            .insert("cache-control".into(), "s-maxage=120".into());
        assert!(
            evaluate(&cacheable, true, true)
                .iter()
                .any(|row| row.id == "native-web-cacheable-session-response")
        );

        for directive in [
            "no-store",
            "private, max-age=600",
            "max-age=0",
            "max-age=600, s-maxage=0",
            "max-age=600, s-maxage=invalid",
            "s-maxage=100, s-maxage=0",
            "s-maxage=\"100",
            "s-maxage=+100",
            "max-age=100, max-age=0",
            "",
        ] {
            let mut safe = response("text/html", "body");
            safe.cookies.push("session=fixture; Path=/".into());
            safe.headers
                .insert("cache-control".into(), directive.into());
            assert!(
                evaluate(&safe, true, true)
                    .iter()
                    .all(|row| row.id != "native-web-cacheable-session-response"),
                "{directive} must not be reported"
            );
        }

        let mut extension = response("text/html", "body");
        extension.cookies.push("session=fixture".into());
        extension
            .headers
            .insert("cache-control".into(), "public, example=private".into());
        assert!(
            evaluate(&extension, true, true)
                .iter()
                .any(|row| row.id == "native-web-cacheable-session-response")
        );

        // No cookie, no report; incomplete or ambiguous responses never report.
        let mut no_cookie = response("text/html", "body");
        no_cookie
            .headers
            .insert("cache-control".into(), "public".into());
        assert!(
            evaluate(&no_cookie, true, true)
                .iter()
                .all(|row| row.id != "native-web-cacheable-session-response")
        );
        assert!(
            evaluate(&cacheable, false, true)
                .iter()
                .all(|row| row.id != "native-web-cacheable-session-response")
        );
        assert!(
            evaluate(&cacheable, true, false)
                .iter()
                .all(|row| row.id != "native-web-cacheable-session-response")
        );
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
