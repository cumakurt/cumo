// SPDX-License-Identifier: AGPL-3.0-only
use crate::targets::Target;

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
            seed.split('?').next()?.trim_end_matches('/').to_owned()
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
        let reference = reference.split('#').next()?.trim();
        if reference.len() > 1024
            || reference.starts_with("//")
            || reference.contains(['\\', '%', '\0'])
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
        } else if reference.contains(':') {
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
        let path = normalize(&path)?;
        let route = path.split('?').next()?;
        if !self.root.is_empty()
            && route != self.root
            && !route.starts_with(&format!("{}/", self.root))
        {
            return None;
        }
        Some(path)
    }
}
pub fn normalize(path: &str) -> Option<String> {
    if path.len() > 1024
        || !path.starts_with('/')
        || path.starts_with("//")
        || path.contains(['\\', '%', '#'])
        || !path.bytes().all(|b| b.is_ascii_graphic())
    {
        return None;
    }
    let (route, query) = path
        .split_once('?')
        .map_or((path, None), |(a, b)| (a, Some(b)));
    if route.contains("//") {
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
    !path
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
