// SPDX-License-Identifier: AGPL-3.0-only
//! Selected redirect-input correspondence without mutation, redirects or extra requests.
use crate::{protocol_checks::ResultRow, targets::Target};
use std::collections::{BTreeMap, BTreeSet};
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
        if !matches!(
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
        ) {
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
