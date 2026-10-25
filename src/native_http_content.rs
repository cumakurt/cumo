// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded text metadata. Advertised paths are never followed.
use crate::protocol_checks::ResultRow;
use std::collections::BTreeMap;
pub fn selected(path: &str) -> bool {
    path.split('?').next() == Some("/robots.txt")
}
pub fn unavailable(path: &str) -> Option<ResultRow> {
    selected(path).then(||ResultRow {
        id:"native-http-robots".into(),title:"Crawler policy metadata".into(),status:"not_assessed".into(),severity:"info".into(),
        evidence:"A complete supported crawler policy response was not obtained; no empty policy or access-control conclusion was inferred".into(),
        recommendation:"Review the selected endpoint and response format. Crawler directives do not provide access control".into(),details:BTreeMap::new(),
    })
}
fn parse_robots(body: &[u8]) -> Option<BTreeMap<String, Vec<String>>> {
    if body.len() > 32768 {
        return None;
    }
    let text = std::str::from_utf8(body)
        .ok()?
        .trim_start_matches('\u{feff}');
    let mut details = BTreeMap::<String, Vec<String>>::new();
    let mut has_agent = false;
    let mut count = 0;
    for line in text.split(['\r', '\n']) {
        let line = line.split('#').next()?.trim();
        if line.is_empty() {
            continue;
        }
        if line.len() > 512 || line.chars().any(|c| c.is_control() && c != '\t') {
            return None;
        }
        let (name, value) = line.split_once(':')?;
        let value = value.trim();
        let field = match name.trim().to_ascii_lowercase().as_str() {
            "user-agent" => {
                if value.is_empty() || value.chars().any(char::is_whitespace) {
                    return None;
                }
                has_agent = true;
                "User agents"
            }
            "allow" | "disallow" if !has_agent => return None,
            "allow" => "Allowed paths",
            "disallow" => "Disallowed paths",
            "sitemap" => "Sitemap advertisements",
            _ => continue,
        };
        if value.is_empty() {
            continue;
        }
        count += 1;
        if count > 128 {
            return None;
        }
        details
            .entry(field.into())
            .or_default()
            .push(value.to_owned());
    }
    has_agent.then_some(details)
}
pub fn assess(path: &str, status: u16, body: &[u8]) -> Option<ResultRow> {
    let mut row = unavailable(path)?;
    if status == 200 {
        if let Some(details) = parse_robots(body) {
            let count = details.get("Disallowed paths").map_or(0, Vec::len);
            row.status = "observed".into();
            row.evidence = format!(
                "Complete bounded UTF-8 crawler policy: {count} nonempty Disallow directives. Empty directives grant no inferred protection; groups and wildcard matching were not applied. No advertised path or sitemap was contacted"
            );
            row.details = details;
        }
    } else if matches!(status, 401 | 403 | 404 | 410) {
        row.status = "observed".into();
        row.evidence = format!(
            "Crawler policy GET returned HTTP {status}; no policy contents or empty directive set were inferred"
        );
    } else {
        row.evidence = format!(
            "Crawler policy not assessed: HTTP {status}. Redirects and returned URLs were not followed"
        );
    }
    Some(row)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn robots_metadata_preserves_directives_and_discards_comments_and_extensions() {
        let row = assess("/robots.txt",200,b"\xef\xbb\xbfUser-agent: *\r\nDisallow: /private # comment\nAllow: /public\rDisallow:\nUser-agent: crawler\nDISALLOW: /second\nSitemap: https://outside.invalid/map.xml\nX-extension: ignored\n").unwrap();
        assert_eq!(row.status, "observed");
        assert_eq!(row.details["Disallowed paths"], ["/private", "/second"]);
        assert_eq!(row.details["User agents"], ["*", "crawler"]);
        assert!(row.evidence.contains("2 nonempty"));
        assert!(crate::protocol_checks::validate(&[row]));
        let empty = assess("/robots.txt", 200, b"User-agent: *\nDisallow:\n").unwrap();
        assert_eq!(empty.status, "observed");
        assert!(empty.evidence.contains("0 nonempty"));
    }
    #[test]
    fn robots_invalid_partial_or_denied_policies_never_become_empty_policy_results() {
        for body in [
            b"<html>not a robots file</html>".as_slice(),
            b"Disallow: /ungrouped",
            b"User-agent: *\nDisallow: /bad\0path",
            b"User-agent: *\nDisallow: /bad\xff",
        ] {
            let row = assess("/robots.txt", 200, body).unwrap();
            assert_eq!(row.status, "not_assessed");
            assert!(row.details.is_empty());
        }
        let long = format!("User-agent: *\nDisallow: /{}", "x".repeat(512));
        assert_eq!(
            assess("/robots.txt", 200, long.as_bytes()).unwrap().status,
            "not_assessed"
        );
        let many = format!("User-agent: *\n{}", "Disallow: /one\n".repeat(128));
        assert_eq!(
            assess("/robots.txt", 200, many.as_bytes()).unwrap().status,
            "not_assessed"
        );
        for code in [401, 403, 404, 410] {
            let row = assess("/robots.txt", code, b"private body").unwrap();
            assert_eq!(row.status, "observed");
            assert!(row.details.is_empty());
        }
        assert_eq!(
            assess("/robots.txt", 302, b"").unwrap().status,
            "not_assessed"
        );
        assert!(assess("/other", 200, b"User-agent: *").is_none());
    }
}
