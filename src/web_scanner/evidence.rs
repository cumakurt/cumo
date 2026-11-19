// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded, redacted per-finding HTTP exchange capture.
//!
//! Only allow-listed request headers are copied. Query values, credential-like
//! headers and assigned secrets are redacted before an exchange leaves memory.
//! Binary or non-text responses retain a digest and length only.

use super::sensitive_evidence;
use crate::model::HttpExchange;

const MAX_HEADERS: usize = crate::model::MAX_EXCHANGE_HEADERS;
const MAX_HEADER_VALUE: usize = crate::model::MAX_EXCHANGE_HEADER_VALUE;
const MAX_PREFIX: usize = crate::model::MAX_EXCHANGE_PREFIX;
const MAX_PATH: usize = crate::model::MAX_EXCHANGE_PATH;

/// Request headers that may be quoted as proof of what was sent. Framing,
/// authentication and cookie headers are never copied.
const REQUEST_ALLOWED_HEADERS: [&str; 6] = [
    "user-agent",
    "accept",
    "accept-language",
    "content-type",
    "referer",
    "x-forwarded-for",
];

const RESPONSE_ALLOWED_HEADERS: [&str; 7] = [
    "content-type",
    "content-length",
    "last-modified",
    "etag",
    "location",
    "server",
    "www-authenticate",
];

fn split_wire(bytes: &[u8]) -> (&[u8], &[u8]) {
    bytes
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .map_or((bytes, &[]), |at| (&bytes[..at], &bytes[at + 4..]))
}

fn request_head_lines(head: &[u8]) -> impl Iterator<Item = &str> {
    // The request line and header lines are ASCII by construction; lossy
    // decoding keeps a malformed byte from aborting evidence capture.
    std::str::from_utf8(head)
        .unwrap_or_default()
        .split("\r\n")
        .skip(1)
}

fn parse_request_headers(head: &[u8]) -> (Vec<(String, String)>, bool) {
    let mut headers = Vec::new();
    let mut truncated = false;
    for line in request_head_lines(head) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if !REQUEST_ALLOWED_HEADERS.contains(&name.to_ascii_lowercase().as_str()) {
            continue;
        }
        if name.len() > crate::model::MAX_EXCHANGE_HEADER_NAME
            || value.chars().any(char::is_control)
        {
            continue;
        }
        if headers.len() >= MAX_HEADERS {
            truncated = true;
            break;
        }
        let value = if name.eq_ignore_ascii_case("referer") {
            sensitive_evidence::redact_location(value)
        } else {
            sensitive_evidence::truncate_utf8(value, MAX_HEADER_VALUE).to_string()
        };
        if value.len() > MAX_HEADER_VALUE {
            truncated = true;
        }
        headers.push((name.to_string(), value));
    }
    (headers, truncated)
}

fn request_has_credentials(head: &[u8]) -> bool {
    request_head_lines(head).any(|line| {
        line.split_once(':').is_some_and(|(name, _)| {
            matches!(
                name.trim().to_ascii_lowercase().as_str(),
                "authorization" | "proxy-authorization" | "cookie"
            )
        })
    })
}

fn is_text_media(media: &str) -> bool {
    let media = media.to_ascii_lowercase();
    media.starts_with("text/")
        || media.contains("json")
        || media.contains("xml")
        || media.contains("javascript")
}

fn response_headers(
    headers: &std::collections::BTreeMap<String, String>,
) -> (Vec<(String, String)>, bool) {
    let mut truncated = headers.iter().any(|(name, value)| {
        RESPONSE_ALLOWED_HEADERS.contains(&name.to_ascii_lowercase().as_str())
            && value.trim().len() > MAX_HEADER_VALUE
    });
    let pairs = headers
        .iter()
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect::<Vec<_>>();
    let mut redacted = sensitive_evidence::sanitize_headers(&pairs);
    if redacted.len() > MAX_HEADERS {
        truncated = true;
        redacted.truncate(MAX_HEADERS);
    }
    (redacted, truncated)
}

/// Discovery captures response headers only. Include policy headers relevant
/// to defensive configuration findings, along with the configured request fields.
pub(crate) fn discovery(method: &str, path: &str, status: u16, head: &str) -> Option<HttpExchange> {
    let headers = head.lines().skip(1).filter_map(|line| line.split_once(':'));
    let mut exchange = build_from_parts(method, path, status, &[], &[]);
    exchange.response_body_prefix = None;
    exchange.response_sha256 = crate::operations::hash(head.as_bytes());
    exchange.response_length = head.len();
    if method == "GET" {
        exchange
            .request_headers
            .push(("Range".into(), "bytes=0-0".into()));
    }
    append_policy_headers(&mut exchange, headers);
    exchange.validate().ok()?;
    Some(exchange)
}

pub(super) fn policy_page(
    path: &str,
    response: &crate::native_http::WorkflowResponse,
) -> HttpExchange {
    let mut exchange = build_with_body_policy("GET", path, response, false);
    exchange
        .response_headers
        .retain(|(name, _)| name != "www-authenticate");
    append_policy_headers(
        &mut exchange,
        response
            .headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str())),
    );
    exchange
}

fn append_policy_headers<'a>(
    exchange: &mut HttpExchange,
    headers: impl Iterator<Item = (&'a str, &'a str)>,
) {
    for (name, value) in headers {
        let name = name.to_ascii_lowercase();
        let value = value.trim();
        if !matches!(
            name.as_str(),
            "content-type"
                | "content-length"
                | "server"
                | "x-powered-by"
                | "allow"
                | "strict-transport-security"
                | "content-security-policy"
                | "x-frame-options"
                | "x-content-type-options"
                | "referrer-policy"
                | "permissions-policy"
                | "access-control-allow-origin"
                | "access-control-allow-credentials"
                | "vary"
                | "www-authenticate"
        ) {
            continue;
        }
        // CSP nonces and authentication challenges may be request-specific.
        let value = match name.as_str() {
            "content-security-policy" => value
                .split_whitespace()
                .map(|part| {
                    if part.trim_start_matches('\'').starts_with("nonce-") {
                        if part.ends_with(';') {
                            "'nonce-<redacted>';"
                        } else {
                            "'nonce-<redacted>'"
                        }
                    } else {
                        part
                    }
                })
                .collect::<Vec<_>>()
                .join(" "),
            "www-authenticate" => value.split_whitespace().next().unwrap_or_default().into(),
            _ => value.into(),
        };
        if crate::model::contains_unredacted_secret(&value) || value.chars().any(char::is_control) {
            exchange.truncated = true;
            continue;
        }
        if exchange
            .response_headers
            .iter()
            .any(|(present, part)| present == &name && part == &value)
        {
            continue;
        }
        if exchange.response_headers.len() >= MAX_HEADERS {
            exchange.truncated = true;
            break;
        }
        exchange.truncated |= value.len() > MAX_HEADER_VALUE;
        exchange.response_headers.push((
            name,
            sensitive_evidence::truncate_utf8(&value, MAX_HEADER_VALUE).into(),
        ));
    }
}

/// Redact every query value while keeping parameter names and the route.
pub(crate) fn redact_query(path: &str) -> String {
    let path = path.split('#').next().unwrap_or(path);
    let Some((route, query)) = path.split_once('?') else {
        return sensitive_evidence::truncate_utf8(path, MAX_PATH).to_string();
    };
    let names = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .filter_map(|pair| {
            let name = pair.split('=').next().unwrap_or(pair);
            (!name.is_empty()).then(|| format!("{name}=<redacted>"))
        })
        .collect::<Vec<_>>();
    let redacted = if names.is_empty() {
        route.to_string()
    } else {
        format!("{route}?{}", names.join("&"))
    };
    sensitive_evidence::truncate_utf8(&redacted, MAX_PATH).to_string()
}

/// Replace Cumo probe markers with a stable placeholder.
///
/// Probe payloads are inert, but retaining their exact bytes in a prefix would
/// publish the sent marker. Only the marker token is replaced; surrounding page
/// text stays available as evidence.
fn redact_probe_markers(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut output = String::with_capacity(text.len());
    let mut index = 0usize;
    while index < text.len() {
        if text[index..].starts_with("cumo-") {
            let mut end = index + "cumo-".len();
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'-') {
                end += 1;
            }
            let token = &text[index..end];
            let marker = token.rsplit('-').next().is_some_and(|tail| {
                tail.len() >= 8 && tail.bytes().all(|byte| byte.is_ascii_hexdigit())
            });
            if marker {
                output.push_str("cumo-<redacted>");
                index = end;
                continue;
            }
        }
        let character = text[index..].chars().next().unwrap_or_default();
        output.push(character);
        index += character.len_utf8();
    }
    output
}

/// Replace the authority of absolute URLs embedded in a retained prefix.
///
/// Out-of-scope destinations are never persisted elsewhere in a report, so a
/// body prefix must not reintroduce them. The scheme and path remain useful
/// context; only the host is discarded.
fn redact_url_authorities(text: &str) -> String {
    const SCHEMES: [&str; 4] = ["http://", "https://", "ws://", "wss://"];
    let bytes = text.as_bytes();
    let mut output = String::with_capacity(text.len());
    let mut index = 0usize;
    while index < text.len() {
        let next = SCHEMES
            .iter()
            .filter_map(|scheme| {
                text[index..]
                    .find(scheme)
                    .map(|at| (index + at, scheme.len()))
            })
            .min_by_key(|(at, _)| *at);
        let Some((start, scheme_len)) = next else {
            output.push_str(&text[index..]);
            break;
        };
        let authority_start = start + scheme_len;
        output.push_str(&text[index..authority_start]);
        let mut end = authority_start;
        while end < bytes.len()
            && !matches!(
                bytes[end],
                b'/' | b'?'
                    | b'#'
                    | b'\''
                    | b'"'
                    | b' '
                    | b'\t'
                    | b'\r'
                    | b'\n'
                    | b'<'
                    | b'>'
                    | b')'
                    | b']'
            )
        {
            end += 1;
        }
        if end > authority_start {
            output.push_str("<redacted>");
        }
        index = end;
    }
    output
}

/// Extract an escaped, redacted prefix and whether the cap cut the input.
fn body_prefix(body: &[u8]) -> (Option<String>, bool) {
    if body.is_empty() {
        return (None, false);
    }
    let mut end = body.len().min(MAX_PREFIX);
    loop {
        if let Ok(text) = std::str::from_utf8(&body[..end]) {
            let redacted = redact_url_authorities(&redact_probe_markers(
                &sensitive_evidence::redact_secrets(text),
            ));
            let escaped = sensitive_evidence::escape_controls(&redacted);
            let cut = escaped.len() > MAX_PREFIX;
            let escaped = if cut {
                let mut end = MAX_PREFIX;
                while end > 0 && !escaped.is_char_boundary(end) {
                    end -= 1;
                }
                escaped[..end].to_string()
            } else {
                escaped
            };
            return (Some(escaped), body.len() > MAX_PREFIX || cut);
        }
        if end == 0 {
            return (None, false);
        }
        end -= 1;
    }
}

/// Build a bounded exchange from the known request and a workflow response.
///
/// `method` is the method that was actually sent. `path` is the request target
/// before redaction; query values are always replaced.
pub(crate) fn build(
    method: &str,
    path: &str,
    response: &crate::native_http::WorkflowResponse,
) -> HttpExchange {
    build_with_body_policy(method, path, response, true)
}

/// Build a bounded exchange and let the caller decide whether body prefixes are
/// retained.
///
/// Discovery responses may be incomplete or non-2xx; those still carry a valid
/// status, header and digest envelope, but a body prefix is only retained when
/// the caller confirmed a complete text-like 2xx response.
/// Build a bounded exchange from already-parsed request/response material.
///
/// Used by non-crawler probes (exposure checks) that do not produce a full
/// `WorkflowResponse`. Request headers are the scanner's fixed set; response
/// headers and the redacted text prefix come from the sensitive-evidence
/// sanitizer, so the same allow-list and secret rules apply.
pub(crate) fn build_from_parts(
    method: &str,
    path: &str,
    status: u16,
    response_headers: &[(String, String)],
    body: &[u8],
) -> HttpExchange {
    let evidence = sensitive_evidence::extract(status, response_headers, body);
    HttpExchange {
        method: method.to_owned(),
        path: redact_query(path),
        request_headers: vec![
            ("User-Agent".to_owned(), "Cumo/0.1".to_owned()),
            ("Accept".to_owned(), "*/*".to_owned()),
        ],
        request_body_prefix: None,
        status,
        response_headers: evidence.response_headers,
        response_body_prefix: evidence.body_prefix,
        response_sha256: evidence.body_sha256,
        response_length: evidence.content_length,
        truncated: evidence.truncated,
    }
}

pub(crate) fn build_with_body_policy(
    method: &str,
    path: &str,
    response: &crate::native_http::WorkflowResponse,
    retain_body_prefix: bool,
) -> HttpExchange {
    let (request_head, request_body) = split_wire(&response.request_wire);
    let (request_headers, mut truncated) = parse_request_headers(request_head);
    let (response_headers, response_headers_truncated) = response_headers(&response.headers);
    truncated |= response_headers_truncated;

    let response_media = response
        .headers
        .get("content-type")
        .map(String::as_str)
        .unwrap_or("");
    let response_encoded = response
        .headers
        .get("content-encoding")
        .is_some_and(|encoding| !encoding.eq_ignore_ascii_case("identity"));
    let (response_body_prefix, response_prefix_cut) = if !retain_body_prefix
        || method == "HEAD"
        || response_encoded
        || !is_text_media(response_media)
    {
        (None, false)
    } else {
        body_prefix(&response.body)
    };
    truncated |= response_prefix_cut;

    let request_media = request_headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value.as_str())
        .unwrap_or("");
    let (request_body_prefix, request_prefix_cut) =
        if !retain_body_prefix || request_body.is_empty() || !is_text_media(request_media) {
            (None, false)
        } else {
            let authenticated = request_has_credentials(request_head);
            if authenticated {
                (None, false)
            } else {
                body_prefix(request_body)
            }
        };
    truncated |= request_prefix_cut;

    let path = redact_query(path);
    if path.len() >= MAX_PATH {
        truncated = true;
    }

    HttpExchange {
        method: method.to_string(),
        path,
        request_headers,
        request_body_prefix,
        status: response.status,
        response_headers,
        response_body_prefix,
        response_sha256: crate::operations::hash(&response.body),
        response_length: response.body.len(),
        truncated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    fn response(
        request_wire: &[u8],
        response_wire: &[u8],
        headers: BTreeMap<String, String>,
        body: &[u8],
    ) -> crate::native_http::WorkflowResponse {
        crate::native_http::WorkflowResponse {
            request_wire: request_wire.to_vec(),
            response_wire: response_wire.to_vec(),
            collected_bytes: body.len(),
            status: 200,
            headers,
            ambiguous: BTreeSet::new(),
            cookies: vec![],
            body: body.to_vec(),
        }
    }

    #[test]
    fn embedded_url_authorities_are_redacted_in_prefixes() {
        assert_eq!(
            redact_url_authorities("<script src='http://outside.invalid/a.js'></script>"),
            "<script src='http://<redacted>/a.js'></script>"
        );
        assert_eq!(
            redact_url_authorities("wss://outside.invalid:8443/socket"),
            "wss://<redacted>/socket"
        );
        assert_eq!(redact_url_authorities("plain text"), "plain text");
    }

    #[test]
    fn probe_markers_are_redacted_in_prefixes() {
        assert_eq!(
            redact_probe_markers("<b>cumo-probe-0123456789abcdef</b>"),
            "<b>cumo-<redacted></b>"
        );
        assert_eq!(
            redact_probe_markers("cumo-sql-0123456789abcdef'\""),
            "cumo-<redacted>'\""
        );
        assert_eq!(
            redact_probe_markers("ordinary cumo text"),
            "ordinary cumo text"
        );
    }

    #[test]
    fn query_values_are_redacted_and_route_is_kept() {
        assert_eq!(
            redact_query("/search?q=cumo-sql-abc&page=2"),
            "/search?q=<redacted>&page=<redacted>"
        );
        assert_eq!(redact_query("/plain"), "/plain");
        assert_eq!(redact_query("/x?a=1#frag"), "/x?a=<redacted>");
    }

    #[test]
    fn credential_headers_and_bodies_are_redacted() {
        let request = b"GET /search?q=secret HTTP/1.1\r\nUser-Agent: Cumo/0.1\r\nAccept: */*\r\nAuthorization: Bearer sentinel-token\r\nCookie: sid=sentinel-cookie\r\nReferer: https://example.test/page?token=sentinel\r\n\r\n";
        let mut headers = BTreeMap::new();
        headers.insert("content-type".into(), "text/html".into());
        headers.insert("set-cookie".into(), "sid=sentinel-cookie".into());
        headers.insert("server".into(), "fixture".into());
        let response = response(
            request,
            b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=sentinel-cookie\r\n\r\n",
            headers,
            b"<html>password=sentinel-password token: sentinel-token</html>",
        );
        let exchange = build("GET", "/search?q=secret", &response);
        exchange.validate().expect("bounded exchange");
        assert_eq!(exchange.path, "/search?q=<redacted>");
        assert_eq!(
            exchange.request_headers,
            vec![
                ("User-Agent".to_string(), "Cumo/0.1".to_string()),
                ("Accept".to_string(), "*/*".to_string()),
                (
                    "Referer".to_string(),
                    "https://example.test/page".to_string()
                ),
            ]
        );
        let serialized = serde_json::to_string(&exchange).unwrap();
        for secret in [
            "sentinel-token",
            "sentinel-cookie",
            "sentinel-password",
            "Bearer",
        ] {
            assert!(!serialized.contains(secret), "{secret}");
        }
        assert_eq!(exchange.response_sha256.len(), 64);
        assert_eq!(exchange.response_length, 61);
    }

    #[test]
    fn binary_bodies_are_digest_only() {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".into(), "application/octet-stream".into());
        let body = [0x00, 0x01, 0x02, 0xff];
        let response = response(
            b"GET /f HTTP/1.1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\n\r\n",
            headers,
            &body,
        );
        let exchange = build("GET", "/f", &response);
        exchange.validate().expect("binary exchange");
        assert_eq!(exchange.response_body_prefix, None);
        assert_eq!(exchange.response_sha256, crate::operations::hash(&body));
    }

    #[test]
    fn head_never_retains_a_body_prefix() {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".into(), "text/html".into());
        let response = response(
            b"HEAD /f HTTP/1.1\r\nUser-Agent: Cumo/0.1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\n\r\n",
            headers,
            b"<html>body</html>",
        );
        let exchange = build("HEAD", "/f", &response);
        assert_eq!(exchange.method, "HEAD");
        assert_eq!(exchange.response_body_prefix, None);
    }
}
