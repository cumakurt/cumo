// SPDX-License-Identifier: AGPL-3.0-only
//! HTTP metadata inventories retain advertisements, not authentication or CVE proof.
use crate::protocol_checks::ResultRow;
use std::collections::{BTreeMap, BTreeSet};
fn bounded(value: &str) -> String {
    if value.len() <= 380 {
        return value.into();
    }
    let mut end = 380;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{} [truncated]", &value[..end])
}
fn row(id: &str, title: &str, evidence: &str, details: BTreeMap<String, Vec<String>>) -> ResultRow {
    ResultRow {id:format!("native-{id}"),title:title.into(),status:"observed".into(),severity:"info".into(), evidence:evidence.into(),details,recommendation:"Review observed metadata and independently verify effective policy; advertisements alone do not establish a vulnerability".into()}
}
fn sensitive(name: &str) -> bool {
    name.starts_with("svn-")
        || [
            "cookie",
            "authorization",
            "token",
            "api-key",
            "apikey",
            "secret",
            "session",
        ]
        .iter()
        .any(|marker| name.contains(marker))
        || matches!(
            name,
            "www-authenticate"
                | "proxy-authenticate"
                | "location"
                | "content-location"
                | "alternates"
        )
}
fn token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}
/// Split challenges only at commas outside quoted strings. A parameter is never a new scheme.
fn parameter(
    value: &str,
    scheme: &str,
    details: &mut BTreeMap<String, Vec<String>>,
) -> Result<(), ()> {
    let Some((name, value)) = value.split_once('=') else {
        return Ok(());
    };
    let key = match name.trim().to_ascii_lowercase().as_str() {
        "realm" => "Realms",
        "algorithm" => "Algorithms",
        "qop" => "Quality of protection",
        "charset" => "Character sets",
        _ => return Ok(()),
    };
    let value = value.trim();
    let decoded = if value.starts_with('"') {
        if !value.ends_with('"') || value.len() < 2 {
            return Err(());
        }
        let mut escaped = false;
        let mut decoded = String::new();
        for c in value[1..value.len() - 1].chars() {
            if escaped {
                decoded.push(c);
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' || c.is_control() {
                return Err(());
            } else {
                decoded.push(c);
            }
        }
        if escaped {
            return Err(());
        }
        decoded
    } else {
        if value.is_empty() || !value.bytes().all(token) {
            return Err(());
        }
        value.into()
    };
    let entries = details.entry(key.into()).or_default();
    if entries.len() >= 128 {
        return Err(());
    }
    entries.push(format!("{scheme}: {}", bounded(&decoded)));
    Ok(())
}
struct ChallengeInventory {
    methods: Vec<String>,
    parameters: BTreeMap<String, Vec<String>>,
}
fn schemes(values: &[&str]) -> Result<ChallengeInventory, ()> {
    let mut result = Vec::new();
    let mut details = BTreeMap::new();
    for value in values {
        let mut start = 0;
        let mut quoted = false;
        let mut escaped = false;
        let mut parts = Vec::new();
        for (index, byte) in value.bytes().enumerate() {
            if escaped {
                escaped = false;
                continue;
            }
            if quoted && byte == b'\\' {
                escaped = true;
                continue;
            }
            if byte == b'"' {
                quoted = !quoted;
            }
            if byte == b',' && !quoted {
                parts.push(&value[start..index]);
                start = index + 1;
            }
        }
        if quoted || escaped {
            return Err(());
        }
        parts.push(&value[start..]);
        let mut current_scheme = None;
        for part in parts {
            let part = part.trim();
            let length = part.bytes().take_while(|byte| token(*byte)).count();
            if length == 0 || length > 80 {
                return Err(());
            }
            let remaining = part[length..].trim_start();
            if remaining.starts_with('=') {
                parameter(part, current_scheme.ok_or(())?, &mut details)?;
                continue;
            }
            if part
                .as_bytes()
                .get(length)
                .is_some_and(|b| !b.is_ascii_whitespace())
            {
                return Err(());
            }
            let scheme = &part[..length];
            current_scheme = Some(scheme);
            parameter(remaining, scheme, &mut details)?;
            if !result
                .iter()
                .any(|value: &String| value.eq_ignore_ascii_case(scheme))
            {
                result.push(scheme.into());
            }
            if result.len() > 32 {
                return Err(());
            }
        }
    }
    Ok(ChallengeInventory {
        methods: result,
        parameters: details,
    })
}
pub fn headers(
    status: u16,
    fields: &[(String, String)],
    ambiguous: &BTreeSet<String>,
    request_time: u64,
    transport: &str,
) -> Vec<ResultRow> {
    let inventory = fields
        .iter()
        .map(|(key, value)| {
            format!(
                "{key}: {}",
                if sensitive(key) {
                    "[redacted]".into()
                } else {
                    bounded(value)
                }
            )
        })
        .collect();
    let mut rows = vec![row(
        "http-headers",
        "HTTP response header inventory",
        "Repeated fields are preserved in wire order; sensitive fields are redacted and long values explicitly truncated. Header advertisements do not prove product versions or policy effectiveness",
        BTreeMap::from([
            ("Response status".into(), vec![status.to_string()]),
            ("Headers".into(), inventory),
        ]),
    )];
    if !ambiguous.is_empty() {
        let mut diagnostic = row(
            "http-ambiguous-headers",
            "Ambiguous singleton HTTP headers",
            "Repeated singleton policy fields were excluded from policy decisions; effective behavior cannot be inferred from conflicting values",
            BTreeMap::from([(
                "Excluded fields".into(),
                ambiguous.iter().cloned().collect(),
            )]),
        );
        diagnostic.status = "not_assessed".into();
        rows.push(diagnostic);
    }
    let servers: Vec<_> = fields
        .iter()
        .filter(|(name, _)| name == "server")
        .map(|(_, value)| bounded(value))
        .collect();
    if !servers.is_empty() {
        rows.push(row("http-server-header", "HTTP server advertisements", "Retained Server fields from the pinned response; self-reported banners are not independent product or vulnerability verification", BTreeMap::from([("Server advertisements".into(),servers)])));
    }
    let challenges: Vec<_> = fields
        .iter()
        .filter(|(name, _)| name == "www-authenticate")
        .map(|(_, value)| value.as_str())
        .collect();
    if !challenges.is_empty() {
        let mut auth = row(
            "http-auth-schemes",
            "Advertised HTTP authentication",
            "Parsed challenge schemes, realms and selected policy parameters without sending credentials; realm text is not interpreted as a scheme. Nonces, opaque values and authentication tokens were discarded",
            BTreeMap::new(),
        );
        match schemes(&challenges) {
            Ok(ChallengeInventory {
                methods,
                parameters,
            }) => {
                if transport == "http"
                    && methods
                        .iter()
                        .any(|method| method.eq_ignore_ascii_case("Basic"))
                {
                    auth.status = "risk_indicator".into();
                    auth.severity = "low".into();
                    auth.recommendation = "Require trusted TLS for authentication and review accepted schemes separately".into();
                }
                auth.details.insert("Schemes".into(), methods);
                auth.details.extend(parameters);
            }
            Err(()) => {
                auth.status = "not_assessed".into();
                auth.evidence = "Authentication challenges were malformed or exceeded parser bounds; no authentication policy conclusion was made".into();
            }
        }
        rows.push(auth);
    }
    let dates: Vec<_> = fields.iter().filter(|(name, _)| name == "date").collect();
    if !dates.is_empty() {
        let mut clock = row(
            "http-date",
            "HTTP server clock advertisement",
            "Server Date is unverified; clock difference includes network delay, caching and request timing, and is not an independent clock or vulnerability assessment",
            BTreeMap::new(),
        );
        if dates.len() == 1
            && let Some(timestamp) = crate::time_format::http_date(&dates[0].1, request_time)
        {
            clock.details.insert(
                "Reported UTC".into(),
                vec![crate::time_format::unix_utc(timestamp)],
            );
            if request_time != 0 {
                clock.details.insert(
                    "Difference from request start seconds".into(),
                    vec![(i128::from(timestamp) - i128::from(request_time)).to_string()],
                );
            }
        } else {
            clock.status = "not_assessed".into();
            clock.evidence = "Date was repeated or did not match a supported complete HTTP date; clock difference was not inferred".into();
        }
        rows.push(clock);
    }
    rows
}
/// Record only the selected response status; error bodies may contain secrets.
pub fn errors(path: &str, response: &[u8]) -> Option<ResultRow> {
    let end = response.windows(4).position(|part| part == b"\r\n\r\n")? + 4;
    let bytes = &response[..end];
    if bytes.iter().enumerate().any(|(index, byte)| match byte {
        b'\n' => index == 0 || bytes[index - 1] != b'\r',
        b'\r' => bytes.get(index + 1) != Some(&b'\n'),
        b'\t' => false,
        _ => byte.is_ascii_control(),
    }) {
        return None;
    }
    let status_line = bytes.split(|byte| *byte == b'\r').next()?;
    if !status_line.get(9..12)?.iter().all(u8::is_ascii_digit)
        || status_line.get(12).is_some_and(|byte| *byte != b' ')
    {
        return None;
    }
    let head = crate::native_http::response_head(bytes)?;
    if head.ambiguous.contains("content-length")
        || head.ambiguous.contains("transfer-encoding")
        || (head.headers.contains_key("content-length")
            && head.headers.contains_key("transfer-encoding"))
    {
        return None;
    }
    if let Some(length) = head.headers.get("content-length")
        && (length.is_empty()
            || !length.bytes().all(|b| b.is_ascii_digit())
            || length.parse::<u64>().is_err())
    {
        return None;
    }
    if !(400..=599).contains(&head.status) {
        return None;
    }
    let selected = path.split('?').next()?;
    if !selected.starts_with('/') || selected.len() > 2048 || selected.chars().any(char::is_control)
    {
        return None;
    }
    let mut result = row(
        "http-errors",
        "Selected HTTP error response",
        "A complete supported HTTP response head on the existing selected GET reported a 4xx or 5xx status. Only the status class and bounded selected path are retained; query, reason text, response headers and body are discarded. A 4xx may reflect expected access or request handling; a 5xx may reflect transient server/upstream failure. Neither proves a vulnerability, authentication success, endpoint absence, product identity or current availability. Body completion is not required for this header-only observation and is not claimed. No extra request, retry, error-page crawling, returned URL or authentication attempt occurred; errors outside the selected response remain unassessed",
        BTreeMap::from([
            ("Response status".into(), vec![head.status.to_string()]),
            (
                "Status class".into(),
                vec![
                    if head.status < 500 {
                        "Client/request handling"
                    } else {
                        "Server/upstream handling"
                    }
                    .into(),
                ],
            ),
            ("Selected resource path".into(), vec![bounded(selected)]),
        ]),
    );
    result.recommendation = "Review the recorded response in its request/access context and correlate server logs before treating it as an operational fault or security issue".into();
    Some(result)
}
pub fn authentication_scope(status: u16, fields: &[(String, String)]) -> Option<ResultRow> {
    let mut details = BTreeMap::new();
    let mut invalid = false;
    let mut seen = false;
    for (field, label) in [
        ("www-authenticate", "Origin challenge schemes"),
        ("proxy-authenticate", "Proxy challenge schemes"),
    ] {
        let values = fields
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case(field))
            .map(|(_, value)| value.as_str())
            .collect::<Vec<_>>();
        if values.is_empty() {
            continue;
        }
        seen = true;
        match schemes(&values) {
            Ok(inventory) => {
                details.insert(label.into(), inventory.methods);
            }
            Err(()) => invalid = true,
        }
    }
    if !seen {
        return None;
    }
    details.insert("Selected response status".into(), vec![status.to_string()]);
    let mut result = row(
        "http-auth-scope",
        "Selected authentication challenge scope",
        "Authentication-scheme advertisements from the existing selected response only, with origin and proxy contexts kept separate. Realm/nonce/token parameters, raw challenge values, cookies and unrelated contents are discarded. A challenge, status 401/407 or absence outside this selected resource does not establish effective enforcement, credential acceptance, protected endpoint inventory or a vulnerability. No credential, follow-up request, crawl, returned URL or authentication exchange was added",
        details,
    );
    if invalid {
        result.status = "not_assessed".into();
        result
            .details
            .retain(|key, _| key == "Selected response status");
    }
    Some(result)
}
#[cfg(test)]
mod tests {
    #[test]
    fn error_inventory_retains_status_and_path_without_body_headers_or_query() {
        for status in [400, 401, 403, 404, 429, 500, 502, 503, 599] {
            let message = format!(
                "HTTP/1.1 {status} PRIVATE reason\r\nSet-Cookie: secret=PRIVATE\r\nLocation: https://private.invalid/\r\nContent-Length: 999\r\n\r\nPRIVATE truncated body"
            );
            let row = super::errors("/selected?secret=PRIVATE", message.as_bytes()).unwrap();
            assert_eq!(row.details["Response status"], [status.to_string()]);
            assert_eq!(row.details["Selected resource path"], ["/selected"]);
            assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
            let serialized = serde_json::to_string(&row).unwrap();
            assert!(!serialized.contains("PRIVATE") && !serialized.contains("private.invalid"));
        }
        for bytes in [
            b"HTTP/1.1 200 OK\r\n\r\n".as_slice(),
            b"HTTP/1.1 302 Found\r\n\r\n",
            b"HTTP/1.1 404 Missing\r\n",
            b"HTTP/1.1 unknown PRIVATE\r\n\r\n",
            b"HTTP/1.1 +404 Missing\r\n\r\n",
            b"HTTP/1.1 0404 Missing\r\n\r\n",
            b"HTTP/1.1 404 Missing\nServer: fake\r\n\r\n",
            b"HTTP/1.1 503 Unavailable\r\nContent-Length: -1\r\n\r\n",
            b"HTTP/1.1 503 Unavailable\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"HTTP/1.1 503 Unavailable\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
        ] {
            assert!(super::errors("/selected", bytes).is_none());
        }
        assert!(super::errors("/bad\npath", b"HTTP/1.1 404 Missing\r\n\r\n").is_none());
    }

    use super::*;
    #[test]
    fn auth_tokens_are_distinct_from_quoted_realms_and_repeated_challenges() {
        assert_eq!(
            schemes(&[
                "Digest realm=\"Basic, NTLM\", nonce=\"x\\\"y\", qop=\"auth,auth-int\"",
                "Negotiate, Basic realm=\"site\", Bearer"
            ])
            .unwrap()
            .methods,
            ["Digest", "Negotiate", "Basic", "Bearer"]
        );
        assert!(schemes(&["Digest realm=\"unfinished"]).is_err());
        assert!(schemes(&["realm=x"]).is_err());
        let fields = vec![("www-authenticate".into(), "Digest realm=\"Basic\"".into())];
        let rows = headers(401, &fields, &BTreeSet::new(), 0, "http");
        assert!(rows.iter().all(|row| row.status != "risk_indicator"));
    }
    #[test]
    fn header_inventory_preserves_repeats_and_redacts_sensitive_values() {
        let fields = vec![
            ("server".into(), "Example/1".into()),
            ("server".into(), "Proxy/2".into()),
            ("set-cookie".into(), "session=PRIVATE".into()),
            ("location".into(), "/auth?token=PRIVATE".into()),
            ("x-token".into(), "PRIVATE".into()),
            ("x-large".into(), "a".repeat(2000)),
        ];
        let rows = headers(200, &fields, &BTreeSet::new(), 0, "https");
        assert_eq!(rows[0].details["Headers"].len(), 6);
        assert_eq!(
            rows.iter()
                .find(|row| row.id == "native-http-server-header")
                .unwrap()
                .details["Server advertisements"],
            ["Example/1", "Proxy/2"]
        );
        assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
        assert!(
            rows[0].details["Headers"]
                .last()
                .unwrap()
                .ends_with("[truncated]")
        );
        assert!(crate::protocol_checks::validate(&rows));
    }
}
