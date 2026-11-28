// SPDX-License-Identifier: AGPL-3.0-only
use crate::targets::Target;

/// Reject discovered path-embedded session identifiers before persisting or following them.
pub(super) fn has_session_path_parameter(reference: &str) -> bool {
    let path = reference.split(['?', '#']).next().unwrap_or("");
    let decoded = crate::native_http_context::decode(path).unwrap_or_else(|| path.to_owned());
    decoded.split(';').skip(1).any(|part| {
        let part = part.split('/').next().unwrap_or("");
        let Some((name, value)) = part.split_once('=') else {
            return false;
        };
        !value.is_empty()
            && crate::native_http_context::decode(name)
                .is_some_and(|name| name.eq_ignore_ascii_case("jsessionid"))
    })
}

#[derive(Clone, Debug)]
pub struct Scope {
    pub origin: String,
    pub root: String,
    host: String,
    scheme: String,
    port: u16,
}
impl Scope {
    pub fn new(host: &str, port: u16, tls: bool, seed: &str, restricted: bool) -> Option<Self> {
        let scheme = if tls { "https" } else { "http" };
        let host = Target::parse(host).ok()?.host.to_ascii_lowercase();
        let seed = normalize(seed)?;
        let root = if restricted {
            let route = seed.split('?').next()?;
            let root = route.trim_end_matches('/');
            // A seed that names a single resource (`/app/index.php`) would otherwise
            // scope the crawl to that exact path, so every sibling link would be
            // rejected and the scan could never follow the page's own navigation.
            // Widen the subtree to the containing directory; the file seed itself
            // remains in scope and path discovery stays disabled for it.
            match root.rsplit_once('/') {
                Some((parent, last))
                    if !parent.is_empty() && !last.is_empty() && last.contains('.') =>
                {
                    parent.to_owned()
                }
                _ => root.to_owned(),
            }
        } else {
            String::new()
        };
        Some(Self {
            origin: crate::targets::http_url(scheme, &host, port, "/")
                .trim_end_matches('/')
                .into(),
            root,
            host,
            scheme: scheme.into(),
            port,
        })
    }
    pub fn resolve(&self, base: &str, reference: &str) -> Option<String> {
        self.resolve_for_coverage(base, reference, false)
    }
    pub fn resolve_for_coverage(
        &self,
        base: &str,
        reference: &str,
        full_site: bool,
    ) -> Option<String> {
        let path = self.resolve_same_origin(base, reference, full_site)?;
        let route = path.split('?').next()?;
        if !self.root.is_empty()
            && route != self.root
            && !route.starts_with(&format!("{}/", self.root))
        {
            return None;
        }
        Some(path)
    }
    /// Effective base path declared by a document `<base href>`. Only same-origin bases are
    /// honoured; the base may sit outside the scan root because every reference resolved
    /// against it is still scope-checked by [`Self::resolve_for_coverage`].
    pub fn document_base(&self, page: &str, href: &str, full_site: bool) -> Option<String> {
        self.resolve_same_origin(page, href, full_site)
    }
    fn resolve_same_origin(&self, base: &str, reference: &str, full_site: bool) -> Option<String> {
        if has_session_path_parameter(reference) {
            return None;
        }
        let reference = reference.split('#').next()?.trim();
        let encoded = if full_site {
            let mut value = String::new();
            for byte in reference.bytes() {
                if byte.is_ascii() {
                    value.push(byte as char);
                } else {
                    value.push_str(&format!("%{byte:02X}"));
                }
            }
            if value.starts_with("//") {
                format!("{}:{value}", self.scheme)
            } else {
                value
            }
        } else {
            reference.to_string()
        };
        let reference = encoded.as_str();
        if reference.len() > 1024
            || reference.starts_with("//")
            || reference.contains(['\\', '\0'])
            || !reference.bytes().all(|b| b.is_ascii_graphic())
        {
            return None;
        }
        let path = if reference.starts_with("http://") || reference.starts_with("https://") {
            let target = Target::parse(reference).ok()?;
            if target.host.to_ascii_lowercase() != self.host
                || target.scheme.as_deref() != Some(&self.scheme)
                || target
                    .port
                    .unwrap_or(if self.scheme == "https" { 443 } else { 80 })
                    != self.port
            {
                return None;
            }
            target.path
        } else if !reference.starts_with('/')
            && !reference.starts_with('?')
            && reference.contains(':')
        {
            // A relative reference with a colon can be a scheme (`javascript:`,
            // `mailto:`). An absolute path or query value may legally contain a
            // colon, including a nested URL in `?next=http://...`.
            return None;
        } else if reference.is_empty() {
            base.into()
        } else if reference.starts_with('/') {
            reference.into()
        } else if reference.starts_with('?') {
            format!("{}{reference}", base.split('?').next()?)
        } else {
            format!(
                "{}/{reference}",
                base.split('?').next()?.rsplit_once('/')?.0
            )
        };
        normalize_for_coverage(&path, full_site)
    }
}
pub fn normalize(path: &str) -> Option<String> {
    normalize_for_coverage(path, false)
}
pub fn normalize_for_coverage(path: &str, _full_site: bool) -> Option<String> {
    let bytes = path.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' {
            if at + 2 >= bytes.len()
                || !bytes[at + 1].is_ascii_hexdigit()
                || !bytes[at + 2].is_ascii_hexdigit()
            {
                return None;
            }
            at += 3;
        } else {
            at += 1;
        }
    }
    if path.len() > 1024
        || !path.starts_with('/')
        || path.starts_with("//")
        || path.contains(['\\', '#'])
        || !path.bytes().all(|b| b.is_ascii_graphic())
    {
        return None;
    }
    let (route, query) = path
        .split_once('?')
        .map_or((path, None), |(a, b)| (a, Some(b)));
    // Servers decode the route before resolving it, so encoded separators or dot
    // segments would escape the scope root that the literal checks below enforce.
    if route.contains("//") || route.split('/').any(encoded_separator_or_dot_segment) {
        return None;
    }
    let mut parts = Vec::new();
    for part in route.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            _ => parts.push(part),
        }
    }
    let mut result = format!("/{}", parts.join("/"));
    if (route.ends_with('/') || route.ends_with("/.") || route.ends_with("/..")) && result != "/" {
        result.push('/');
    }
    if let Some(query) = query {
        result.push('?');
        result.push_str(query);
    }
    Some(result)
}
fn encoded_separator_or_dot_segment(segment: &str) -> bool {
    if !segment.contains('%') {
        return false;
    }
    let lower = segment.to_ascii_lowercase();
    lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
        || matches!(lower.replace("%2e", ".").as_str(), "." | "..")
}
pub fn location(path: &str) -> String {
    path.split('?').next().unwrap_or("/").into()
}
pub fn names(query: &str) -> Vec<String> {
    let mut names = std::collections::BTreeSet::new();
    for part in query.split('&').take(64) {
        let name = part.split('=').next().unwrap_or("");
        if valid_name(name) {
            names.insert(name.to_owned());
        }
    }
    names.into_iter().collect()
}
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.[]$".contains(&b))
}
pub fn navigable(path: &str) -> bool {
    if path.contains('?') {
        return false;
    }
    // Decode only for the mutation guard; the original request target is preserved.
    let mut decoded = path.to_owned();
    for _ in 0..3 {
        if !decoded.contains('%') {
            break;
        }
        let bytes = decoded.as_bytes();
        let mut out = Vec::new();
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] == b'%' && index + 3 <= bytes.len() {
                let Some(value) = std::str::from_utf8(&bytes[index + 1..index + 3])
                    .ok()
                    .filter(|value| value.bytes().all(|byte| byte.is_ascii_hexdigit()))
                    .and_then(|value| u8::from_str_radix(value, 16).ok())
                else {
                    return false;
                };
                out.push(value);
                index += 3;
            } else {
                out.push(bytes[index]);
                index += 1;
            }
        }
        decoded = String::from_utf8_lossy(&out).into_owned();
    }
    if decoded.contains(['%', '?', '#', '\\']) || decoded.chars().any(char::is_control) {
        return false;
    }
    !decoded
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|segment| {
            [
                "logout",
                "logoff",
                "signout",
                "delete",
                "remove",
                "destroy",
                "unsubscribe",
                "checkout",
                "purchase",
                "pay",
                "reset",
                "revoke",
            ]
            .iter()
            .any(|word| segment.eq_ignore_ascii_case(word))
        })
}

#[cfg(test)]
mod encoded_navigation_tests {
    #[test]
    fn discovered_session_paths_are_rejected_without_rejecting_queries() {
        let scope = super::Scope::new("example.test", 80, false, "/", false).unwrap();
        for path in [
            "/a;jsessionid=secret",
            "/a%3bJSESSIONID%3dsecret/b",
            "/a;%6asessionid=secret",
        ] {
            assert!(super::has_session_path_parameter(path));
            assert!(scope.resolve_for_coverage("/", path, true).is_none());
        }
        for path in [
            "/a;jsessionid=",
            "/a?x=;jsessionid=secret",
            "/a#;jsessionid=secret",
            "/a;other=secret",
        ] {
            assert!(!super::has_session_path_parameter(path));
        }
    }
    #[test]
    fn encoded_mutations_cannot_bypass_navigation_guards() {
        for path in [
            "/account/%64elete",
            "/%256Cogout",
            "/%72eset",
            "/x%00",
            "/logou%74",
            "/a%+1",
        ] {
            assert!(!super::navigable(path), "{path}");
        }
        assert!(super::navigable("/urun/%C3%A7elik"));
        assert!(super::navigable("/urun/%C3%A7"));
    }
    #[test]
    fn default_mode_accepts_well_formed_escapes_but_not_encoded_scope_escapes() {
        let scope = super::Scope::new("example.test", 80, false, "/app/", true).unwrap();
        for full_site in [false, true] {
            assert_eq!(
                scope.resolve_for_coverage("/app/", "/app/urun/%C3%A7elik?q=a%20b", full_site),
                Some("/app/urun/%C3%A7elik?q=a%20b".into())
            );
            for path in [
                "/app/%zz",
                "/app/x%4",
                "/app/%2e%2e/secret",
                "/app/%2E./secret",
                "/app/a%2Fb",
                "/app/a%5cb",
                "/app/a%00",
            ] {
                assert!(
                    scope
                        .resolve_for_coverage("/app/", path, full_site)
                        .is_none(),
                    "{path}"
                );
            }
        }
        assert_eq!(super::normalize("/a%20b"), Some("/a%20b".into()));
    }
    #[test]
    fn same_origin_document_base_anchors_relative_references_and_stays_scope_checked() {
        let scope = super::Scope::new("example.test", 80, false, "/app/", true).unwrap();
        for full_site in [false, true] {
            let base = scope
                .document_base("/app/a/page", "/app/docs/", full_site)
                .unwrap();
            assert_eq!(
                scope.resolve_for_coverage(&base, "guide?x=1", full_site),
                Some("/app/docs/guide?x=1".into())
            );
            let outside = scope.document_base("/app/page", "/", full_site).unwrap();
            assert_eq!(
                scope.resolve_for_coverage(&outside, "app/x", full_site),
                Some("/app/x".into())
            );
            assert!(
                scope
                    .resolve_for_coverage(&outside, "other", full_site)
                    .is_none()
            );
            assert!(
                scope
                    .document_base("/app/page", "https://evil.test/app/", full_site)
                    .is_none()
            );
        }
    }
}
