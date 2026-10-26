// SPDX-License-Identifier: AGPL-3.0-only
//! Selected redirect correspondence and one pinned reserved-canary verification.
use crate::{
    native_wire::{Endpoint, Error},
    protocol_checks::ResultRow,
    targets::Target,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    time::Duration,
};

const ID: &str = "native-http-open-redirect";
const TITLE: &str = "Selected HTTP arbitrary-destination redirect verification";
const MAX_URI: usize = 2048;
const MAX_QUERY_FIELDS: usize = 16;

fn redirect_parameter(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "next"
            | "url"
            | "redirect"
            | "return"
            | "return_to"
            | "returnurl"
            | "redirect_uri"
            | "continue"
            | "dest"
            | "destination"
            | "redirect_url"
    )
}

struct SelectedQuery<'a> {
    path: &'a str,
    fields: Vec<&'a str>,
    redirect_index: usize,
    redirect_key: String,
}

fn selected_query(uri: &str) -> Option<SelectedQuery<'_>> {
    if uri.len() > MAX_URI
        || !uri.starts_with('/')
        || uri.starts_with("//")
        || !uri.bytes().all(|byte| byte.is_ascii_graphic())
        || uri.contains(['#', '\\'])
    {
        return None;
    }
    let (path, query) = uri.split_once('?')?;
    let decoded_path = crate::native_http_context::decode(path)?;
    if decoded_path.starts_with("//")
        || decoded_path.contains(['?', '#', '\\'])
        || decoded_path
            .split('/')
            .any(|part| matches!(part, "." | ".."))
        || query.is_empty()
        || query.contains(['+', ';'])
    {
        return None;
    }
    let fields: Vec<_> = query.split('&').collect();
    if fields.len() > MAX_QUERY_FIELDS {
        return None;
    }
    let mut keys = BTreeSet::new();
    let mut redirect = None;
    for (index, field) in fields.iter().enumerate() {
        let (key, value) = field.split_once('=')?;
        let key = crate::native_http_context::decode(key)?.to_ascii_lowercase();
        if key.is_empty()
            || key.len() > 64
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
            || !keys.insert(key.clone())
            || crate::native_http_context::decode(value)?.contains(';')
        {
            return None;
        }
        if redirect_parameter(&key) && redirect.replace((index, key)).is_some() {
            return None;
        }
    }
    let (redirect_index, redirect_key) = redirect?;
    Some(SelectedQuery {
        path,
        fields,
        redirect_index,
        redirect_key,
    })
}

fn canary() -> Result<String, Error> {
    let mut random = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut random))
        .map_err(|_| Error::Crypto)?;
    let nonce: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    // RFC 2606 reserves .invalid. This URL is request input only: neither the
    // hostname nor a returned Location is ever resolved or connected to.
    Ok(format!("https://cumo-redirect-{nonce}.invalid/"))
}

fn request_uri(selected: &SelectedQuery<'_>, destination: &str) -> Option<String> {
    let encoded: String = destination
        .bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                char::from(byte).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect();
    let mut fields = selected.fields.clone();
    let key = fields[selected.redirect_index].split_once('=')?.0;
    let replacement = format!("{key}={encoded}");
    fields[selected.redirect_index] = &replacement;
    let uri = format!("{}?{}", selected.path, fields.join("&"));
    (uri.len() <= MAX_URI).then_some(uri)
}

/// Verify only an explicitly selected URL query; the caller gates URL scope and
/// extended checks. One candidate parameter is changed, with no crawl or retry.
pub fn run(
    endpoint: Endpoint<'_>,
    selected_uri: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let Some(selected) = selected_query(selected_uri) else {
        return Vec::new();
    };
    let result = (|| {
        if !endpoint.is_unicast()
            || endpoint.address.port() == 0
            || crate::targets::valid_host(endpoint.host).is_err()
        {
            return Err(Error::InvalidResponse);
        }
        if !active() {
            return Err(Error::Cancelled);
        }
        let destination = canary()?;
        let uri = request_uri(&selected, &destination).ok_or(Error::ByteLimit)?;
        let deadline = crate::native_wire::deadline(timeout);
        let response =
            crate::native_http::selected_resource(endpoint, &uri, true, deadline, active)?;
        let redirect = matches!(response.status, 301 | 302 | 303 | 307 | 308);
        if response.status < 200 || (redirect && response.location.is_none()) {
            return Err(Error::InvalidResponse);
        }
        let accepted = redirect && response.location.as_ref() == Some(&destination);
        Ok(ResultRow {
            id: ID.into(),
            title: TITLE.into(),
            status: if accepted { "risk_indicator" } else { "observed" }.into(),
            severity: if accepted { "low" } else { "info" }.into(),
            details: BTreeMap::from([
                ("Selected parameter".into(), vec![selected.redirect_key]),
                ("Observed HTTP status".into(), vec![response.status.to_string()]),
                (
                    "Independent destination outcome".into(),
                    vec![if accepted {
                        "A unique redirect Location exactly echoed the fresh reserved destination"
                    } else {
                        "No exact fresh-destination redirect was observed in this one exchange; other inputs and routes remain unassessed"
                    }.into()],
                ),
            ]),
            evidence: "One explicit selected URL with exactly one allowlisted redirect parameter received one GET at the original pinned IP, TCP port and interface, preserving TLS and its selected SNI/Host. Only that parameter value changed to a fresh 128-bit random HTTPS URL under reserved .invalid; path, remaining query fields and ordering stayed unchanged. A qualified indicator requires a complete bounded HTTP response header, a redirect status and exactly one Location equal to the entire fresh destination. Only parameter name, status and the comparison result are retained; query values, canary, destination, headers, cookies and body are discarded. No Location or hostname is followed or resolved; no authentication, retry, crawl or secondary target is used. A match verifies acceptance of this one independent destination, not browser execution, arbitrary payload coverage, exploitability, impact or a CVE. A non-match is not proof of an effective allowlist or absence elsewhere".into(),
            recommendation: "Review whether this route intentionally permits independent destinations and enforce an appropriate destination allowlist for protected redirect flows".into(),
        })
    })();
    vec![result.unwrap_or_else(|error| crate::native_wire::failed(ID, TITLE, error))]
}
pub fn assess(
    path: &str,
    host: &str,
    port: u16,
    scheme: &str,
    status: u16,
    location: Option<&str>,
    ambiguous: bool,
) -> Option<ResultRow> {
    if !matches!(status, 301 | 302 | 303 | 307 | 308) || ambiguous {
        return None;
    }
    let location = Target::parse(location?).ok()?;
    location.scheme.as_ref()?;
    if location.host.eq_ignore_ascii_case(host)
        && location.port == Some(port)
        && location.scheme.as_deref() == Some(scheme)
    {
        return None;
    }
    let query = path.split_once('?')?.1;
    if query.len() > 2048 {
        return None;
    }
    let pairs: Vec<_> = query.split('&').collect();
    if pairs.len() > 16 {
        return None;
    }
    let mut seen = BTreeSet::new();
    let mut matched = Vec::new();
    for pair in pairs {
        let (key, value) = pair.split_once('=')?;
        if key.contains('+') || value.contains('+') {
            return None;
        }
        let key = crate::native_http_context::decode(key)?;
        if key.is_empty()
            || key.len() > 64
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            || !seen.insert(key.to_ascii_lowercase())
        {
            return None;
        }
        if !redirect_parameter(&key) {
            continue;
        }
        let value = crate::native_http_context::decode(value)?;
        let Ok(input) = Target::parse(&value) else {
            continue;
        };
        if input.scheme.is_some() && input.key() == location.key() {
            matched.push(key);
        }
    }
    if matched.is_empty() {
        return None;
    }
    Some(ResultRow{id:"native-http-redirect-input-context".into(),title:"Selected external redirect-input correspondence".into(),status:"risk_indicator".into(),severity:"low".into(),details:BTreeMap::from([("Matched selected parameter names".into(),matched),("Observed HTTP status".into(),vec![status.to_string()])]),evidence:"A unique absolute HTTP(S) Location on the selected response matches an explicitly supplied redirect-like query value and points outside the selected origin. Only parameter names and status are saved; destination host/path/query, credentials and tokens are discarded. No query was added or modified, and no Location, third-party host or additional request was followed. This correspondence is a review indicator: a legitimate registered/allowlisted destination can behave identically, so arbitrary redirect acceptance, exploitability and a vulnerability are not established".into(),recommendation:"Review whether the matched parameter intentionally permits this destination and whether an effective destination allowlist is enforced.".into()})
}
#[cfg(test)]
#[path = "native_redirect_query_tests.rs"]
mod active_tests;
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selected_external_query_matches_canonical_origin_without_saving_destinations() {
        let row = assess(
            "/return?next=https%3A%2F%2Foutside.example%2Fprivate%3Ftoken%3DPRIVATE",
            "inside.example",
            443,
            "https",
            302,
            Some("https://outside.example/private?token=PRIVATE"),
            false,
        )
        .unwrap();
        assert_eq!(row.status, "risk_indicator");
        assert_eq!(row.details["Matched selected parameter names"], ["next"]);
        let text = serde_json::to_string(&row).unwrap();
        assert!(!text.contains("outside.example"));
        assert!(!text.contains("PRIVATE"));
        assert!(crate::protocol_checks::validate(&[row]));
    }
    #[test]
    fn duplicate_ambiguous_relative_same_origin_unmatched_and_nonredirect_results_are_not_positive()
    {
        for (path, status, location, ambiguous) in [
            (
                "/?next=https://outside.example/",
                200,
                "https://outside.example/",
                false,
            ),
            (
                "/?next=https://outside.example/",
                302,
                "https://outside.example/",
                true,
            ),
            ("/?next=https://outside.example/", 302, "/relative", false),
            (
                "/?next=https://inside.example/",
                302,
                "https://inside.example/",
                false,
            ),
            (
                "/?next=https://different.example/",
                302,
                "https://outside.example/",
                false,
            ),
            (
                "/?next=https://outside.example/&next=https://outside.example/",
                302,
                "https://outside.example/",
                false,
            ),
            (
                "/?next=https%3A%2F%2Foutside.example%2F%00",
                302,
                "https://outside.example/",
                false,
            ),
            (
                "/?next=https://user:pass@outside.example/",
                302,
                "https://user:pass@outside.example/",
                false,
            ),
        ] {
            assert!(
                assess(
                    path,
                    "inside.example",
                    443,
                    "https",
                    status,
                    Some(location),
                    ambiguous
                )
                .is_none()
            );
        }
    }
}
