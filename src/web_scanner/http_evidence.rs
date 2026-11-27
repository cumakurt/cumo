// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded wire evidence. Headers carrying credentials are redacted before persistence.
use super::Report;
use serde::{Deserialize, Serialize};

const MAX_EXCHANGES: usize = 64;
const MAX_PART: usize = 16_384;
const MAX_TOTAL: usize = 1_048_576;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exchange {
    pub path: String,
    pub status: u16,
    pub request: String,
    pub response_headers: String,
    pub response_body: String,
    pub request_sha256: String,
    pub response_sha256: String,
    pub truncated: bool,
    pub body_note: String,
}
fn bounded(value: &str) -> String {
    let mut end = value.len().min(MAX_PART);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].into()
}
fn split_wire(bytes: &[u8]) -> (&[u8], &[u8]) {
    bytes
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .map_or((bytes, &[]), |at| (&bytes[..at], &bytes[at + 4..]))
}
fn credential_header(name: &str) -> bool {
    let name = name.to_ascii_lowercase().replace('_', "-");
    [
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
    ]
    .contains(&name.as_str())
        || name.contains("token")
        || name.contains("api-key")
        || name.contains("secret")
}

// Request targets and URL headers can carry credentials even without an
// Authorization header. Retain their route, but never their query or fragment.
fn redacted_url(value: &str) -> String {
    match value.find(['?', '#']) {
        Some(at) => format!("{}?[redacted]", &value[..at]),
        None => value.to_owned(),
    }
}
fn redacted_head(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .split("\r\n")
        .enumerate()
        .map(|(index, line)| {
            if index == 0 && !line.starts_with("HTTP/") {
                let parts: Vec<_> = line.split_whitespace().collect();
                if let [method, target, version] = parts.as_slice() {
                    return format!("{method} {} {version}", redacted_url(target));
                }
            }
            if let Some((name, value)) = line.split_once(':')
                && ["location", "content-location", "referer"]
                    .iter()
                    .any(|header| name.eq_ignore_ascii_case(header))
            {
                return format!("{name}: {}", redacted_url(value.trim()));
            }
            if line
                .split_once(':')
                .is_some_and(|(name, _)| credential_header(name))
            {
                format!("{}: [redacted]", line.split_once(':').unwrap().0)
            } else {
                super::sensitive_evidence::redact_secrets(line)
            }
        })
        .collect::<Vec<_>>()
        .join("\r\n")
}
fn size(exchange: &Exchange) -> usize {
    exchange.request.len() + exchange.response_headers.len() + exchange.response_body.len()
}
pub(super) fn record(
    report: &mut Report,
    path: &str,
    response: &crate::native_http::WorkflowResponse,
    config: &super::Config,
) {
    if response.request_wire.is_empty() || response.response_wire.is_empty() {
        return;
    }
    if report.exchanges.len() >= MAX_EXCHANGES
        || report.exchanges.iter().map(size).sum::<usize>() >= MAX_TOTAL - 3 * MAX_PART
    {
        super::limit(
            report,
            "HTTP evidence retention limit reached (64 exchanges / 1 MiB); remaining exchanges were not retained",
        );
        return;
    }
    let (request_head, request_body) = split_wire(&response.request_wire);
    let (response_head, _) = split_wire(&response.response_wire);
    let authenticated = report.session.is_some()
        || String::from_utf8_lossy(request_head).lines().any(|line| {
            line.split_once(':')
                .is_some_and(|(name, _)| credential_header(name))
        });
    let media = response
        .headers
        .get("content-type")
        .map(String::as_str)
        .unwrap_or("");
    let text = media.starts_with("text/")
        || ["json", "xml", "javascript"]
            .iter()
            .any(|kind| media.contains(kind));
    let encoded = response
        .headers
        .get("content-encoding")
        .is_some_and(|encoding| !encoding.eq_ignore_ascii_case("identity"));
    let protected_path = config.field_policies.iter().any(|p| p.covers(path));
    let reviewed = &config.reviewed_build_sha256;
    let reviewed_build =
        !reviewed.is_empty() && reviewed.contains(&crate::operations::hash(&response.body));
    let body_note = if reviewed_build {
        "Reviewed build artifact body omitted."
    } else if protected_path {
        "Response body omitted for a path with a personal field policy."
    } else if encoded {
        "Content-encoded body omitted; decoding was not performed. The wire response hash remains available."
    } else if authenticated {
        "Authenticated body omitted; session credentials and private body values are not persisted."
    } else if !text {
        "Binary or unspecified media body omitted; the wire response hash remains available."
    } else if std::str::from_utf8(&response.body).is_err() {
        "Non-UTF-8 body omitted; the wire response hash remains available."
    } else {
        "Text body retained after transfer decoding and credential redaction; JSON/form fields may be normalized and incomplete JSON omitted. Credential headers are redacted."
    };
    let body = super::sensitive_evidence::redact_secrets(
        if !protected_path && !reviewed_build && !authenticated && !encoded && text {
            std::str::from_utf8(&response.body).unwrap_or("")
        } else {
            ""
        },
    );
    let request = redacted_head(request_head)
        + "\r\n\r\n"
        + &if authenticated || protected_path {
            "[body omitted]".to_owned()
        } else {
            super::sensitive_evidence::redact_secrets(
                std::str::from_utf8(request_body).unwrap_or("[binary body omitted]"),
            )
        };
    let headers = redacted_head(response_head);
    let exchange = Exchange {
        path: super::scope::location(path),
        status: response.status,
        truncated: request.len() > MAX_PART || headers.len() > MAX_PART || body.len() > MAX_PART,
        request: bounded(&request),
        response_headers: bounded(&headers),
        response_body: bounded(&body),
        request_sha256: crate::operations::hash(&response.request_wire),
        response_sha256: crate::operations::hash(&response.response_wire),
        body_note: body_note.into(),
    };
    report.exchanges.push(exchange);
}
pub(super) fn validate(exchanges: &[Exchange]) -> Result<(), String> {
    if exchanges.len() > MAX_EXCHANGES
        || exchanges.iter().map(size).sum::<usize>() > MAX_TOTAL
        || exchanges.iter().any(|e| {
            e.path.len() > 4096
                || !e.path.starts_with('/')
                || e.request.len() > MAX_PART
                || e.response_headers.len() > MAX_PART
                || e.response_body.len() > MAX_PART
                || e.body_note.len() > 300
                || !(100..=599).contains(&e.status)
                || [&e.request_sha256, &e.response_sha256]
                    .iter()
                    .any(|hash| hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()))
        })
    {
        return Err("Invalid retained HTTP evidence".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn credential_headers_are_redacted_and_unicode_bounds_are_valid() {
        let head=redacted_head(b"HTTP/1.1 200 OK\r\nSet-Cookie: private\r\nX-Api-Key: private\r\nContent-Type: text/html");
        assert!(!head.contains("private"));
        assert!(head.contains("Content-Type: text/html"));
        assert!(bounded(&"ğ".repeat(MAX_PART)).len() <= MAX_PART);
    }
    #[test]
    fn retained_request_and_redirect_queries_do_not_expose_secrets() {
        let request = redacted_head(
            b"GET /callback?code=fixture-private-code&state=fixture-private-state HTTP/1.1\r\nHost: localhost\r\nReferer: http://localhost/?token=fixture-private-token",
        );
        let response = redacted_head(
            b"HTTP/1.1 302 Found\r\nLocation: /callback?code=fixture-private-code#fixture-private-fragment\r\nContent-Location: /resource?key=fixture-private-key",
        );
        for secret in [
            "fixture-private-code",
            "fixture-private-state",
            "fixture-private-token",
            "fixture-private-fragment",
            "fixture-private-key",
        ] {
            assert!(!request.contains(secret), "request retained a query secret");
            assert!(!response.contains(secret), "response retained a URL secret");
        }
        assert!(request.starts_with("GET /callback?[redacted] HTTP/1.1"));
        assert!(response.contains("Location: /callback?[redacted]"));
    }
    #[test]
    fn anonymous_wire_bodies_redact_assignments_without_losing_ordinary_evidence() {
        let endpoint = crate::native_wire::Endpoint {
            address: "127.0.0.1:80".parse().unwrap(),
            host: "fixture.test",
            interface: "",
            tls: false,
        };
        for body in [
            r#"{"password":"AUDIT_CANARY_VALUE","visible":"ordinary evidence"}"#,
            "api_key=AUDIT_CANARY_VALUE&visible=ordinary evidence",
            "token: AUDIT_CANARY_VALUE\nvisible: ordinary evidence",
            r#"{"pass\u0077ord":"AUDIT_CANARY_VALUE","visible":"ordinary evidence"}"#,
            r#"{"password":"prefix\"AUDIT_CANARY_VALUE","visible":"ordinary evidence"}"#,
            "pass%77ord=AUDIT_CANARY_VALUE&visible=ordinary evidence",
        ] {
            let mut report = super::super::engine::initial_report(
                endpoint,
                "/",
                false,
                &super::super::Config::default(),
            );
            let response = crate::native_http::WorkflowResponse {
                request_wire: format!("POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{body}").into_bytes(),
                response_wire: format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Debug: password=AUDIT_CANARY_VALUE\r\n\r\n{body}").into_bytes(),
                status: 200,
                collected_bytes: body.len(),
                headers: std::collections::BTreeMap::from([("content-type".into(), "application/json".into())]),
                body: body.as_bytes().to_vec(),
                ambiguous: Default::default(),
                cookies: vec![],
            };
            record(&mut report, "/", &response, &Default::default());
            record(
                &mut report,
                "/reviewed",
                &response,
                &super::super::Config {
                    reviewed_build_sha256: vec![crate::operations::hash(&response.body)],
                    ..Default::default()
                },
            );
            assert!(report.exchanges.last().unwrap().response_body.is_empty());
            let serialized = serde_json::to_string(&report.exchanges).unwrap();
            assert!(!serialized.contains("AUDIT_CANARY_VALUE"));
            assert!(report.exchanges[0].request.contains("ordinary evidence"));
            assert!(
                report.exchanges[0]
                    .response_body
                    .contains("ordinary evidence")
            );
            assert_eq!(
                report.exchanges[0].response_sha256,
                crate::operations::hash(&response.response_wire)
            );
            validate(&report.exchanges).unwrap();
        }
    }
    #[test]
    fn wire_sections_remain_separate() {
        let (head, body) = split_wire(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
        assert!(head.starts_with(b"HTTP/1.1"));
        assert_eq!(body, b"hello");
    }
    #[test]
    fn authentication_bodies_are_omitted_and_retention_is_bounded() {
        let endpoint = crate::native_wire::Endpoint {
            address: "127.0.0.1:80".parse().unwrap(),
            host: "fixture.test",
            interface: "",
            tls: false,
        };
        let mut report = super::super::engine::initial_report(
            endpoint,
            "/",
            false,
            &super::super::Config::default(),
        );
        let response = crate::native_http::WorkflowResponse {
            request_wire:
                b"POST / HTTP/1.1\r\nAuthorization: Bearer private-token\r\n\r\nprivate-password"
                    .to_vec(),
            response_wire:
                b"HTTP/1.1 200 OK\r\nSet-Cookie: private-session\r\n\r\nprivate-response".to_vec(),
            status: 200,
            collected_bytes: 16,
            headers: std::collections::BTreeMap::from([(
                "content-type".into(),
                "text/html".into(),
            )]),
            body: b"private-response".to_vec(),
            ambiguous: Default::default(),
            cookies: vec![],
        };
        record(&mut report, "/", &response, &Default::default());
        let mut response = response;
        response.request_wire =
            b"POST /?code=private-query-code HTTP/1.1\r\nX-Api_Key: private-api-key\r\n\r\nprivate-password".to_vec();
        for _ in 0..MAX_EXCHANGES + 1 {
            record(&mut report, "/", &response, &Default::default());
        }
        assert!(report.exchanges.len() <= MAX_EXCHANGES);
        let persisted = serde_json::to_string(&report.exchanges).unwrap();
        for secret in [
            "private-token",
            "private-api-key",
            "private-query-code",
            "private-password",
            "private-session",
            "private-response",
        ] {
            assert!(!persisted.contains(secret));
        }
        assert!(
            report
                .limitations
                .iter()
                .any(|text| text.contains("retention limit"))
        );
        validate(&report.exchanges).unwrap();
        report.exchanges[0].request_sha256 = "invalid".into();
        assert!(validate(&report.exchanges).is_err());
    }
}
