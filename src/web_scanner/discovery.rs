// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded crawler metadata. No DTD, external entities, implicit redirects or foreign fetches.
#[derive(Clone, Default)]
pub struct Robots {
    pub rules: Vec<(bool, String)>,
    pub sitemaps: Vec<String>,
}
impl Robots {
    pub fn parse(body: &[u8]) -> Option<Self> {
        if body.len() > 32768 {
            return None;
        }
        let text = std::str::from_utf8(body)
            .ok()?
            .trim_start_matches('\u{feff}');
        let mut groups = Vec::<(Vec<String>, Vec<(bool, String)>)>::new();
        let mut agents = Vec::new();
        let mut rules = Vec::new();
        let mut maps = Vec::new();
        let mut rules_started = false;
        for line in text.lines().take(513) {
            if line.len() > 1024 || line.chars().any(|c| c.is_control() && c != '\t') {
                return None;
            }
            let line = line.split('#').next()?.trim();
            if line.is_empty() {
                continue;
            }
            let (name, value) = line.split_once(':')?;
            let value = value.trim();
            match name.trim().to_ascii_lowercase().as_str() {
                "user-agent" => {
                    if rules_started {
                        groups.push((std::mem::take(&mut agents), std::mem::take(&mut rules)));
                        rules_started = false;
                    }
                    if value.is_empty() || value.len() > 80 || agents.len() >= 32 {
                        return None;
                    }
                    agents.push(value.to_ascii_lowercase());
                }
                "allow" | "disallow" => {
                    if agents.is_empty() {
                        continue;
                    }
                    rules_started = true;
                    if value.is_empty() {
                        continue;
                    }
                    // Supported ASCII wildcard grammar; encoded paths are never navigated by this crawler.
                    if !value.starts_with('/')
                        || value.len() > 512
                        || value.contains(['%', '\\'])
                        || !value.bytes().all(|b| b.is_ascii_graphic())
                        || value[..value.len().saturating_sub(1)].contains('$')
                    {
                        return None;
                    }
                    rules.push((name.trim().eq_ignore_ascii_case("allow"), value.into()));
                }
                "sitemap" => {
                    if maps.len() >= 16 || value.len() > 1024 {
                        return None;
                    }
                    maps.push(value.into());
                }
                _ => {}
            }
            if groups.len() > 32 || rules.len() > 128 {
                return None;
            }
        }
        if text.lines().count() > 512 {
            return None;
        }
        groups.push((agents, rules));
        let specific = groups
            .iter()
            .any(|(agents, _)| agents.iter().any(|agent| agent == "cumo"));
        let rules = groups
            .into_iter()
            .filter(|(agents, _)| {
                agents
                    .iter()
                    .any(|agent| agent == if specific { "cumo" } else { "*" })
            })
            .flat_map(|(_, rules)| rules)
            .collect::<Vec<_>>();
        if rules.len() > 128 {
            return None;
        }
        Some(Self {
            rules,
            sitemaps: maps,
        })
    }
    pub fn allows(&self, path: &str) -> bool {
        if path == "/robots.txt" {
            return true;
        }
        self.rules
            .iter()
            .filter(|(_, rule)| wildcard(rule, path))
            .max_by_key(|(allow, rule)| {
                (rule.bytes().filter(|b| !b"*$".contains(b)).count(), *allow)
            })
            .is_none_or(|(allow, _)| *allow)
    }
}
fn wildcard(pattern: &str, path: &str) -> bool {
    let exact = pattern.ends_with('$');
    let pattern = pattern.trim_end_matches('$').as_bytes();
    let bytes = path.as_bytes();
    let (mut i, mut j, mut star, mut saved) = (0, 0, None, 0);
    while j < bytes.len() {
        if i == pattern.len() && !exact {
            return true;
        }
        if i < pattern.len() && pattern[i] == b'*' {
            star = Some(i);
            i += 1;
            saved = j;
        } else if i < pattern.len() && pattern[i] == bytes[j] {
            i += 1;
            j += 1;
        } else if let Some(index) = star {
            saved += 1;
            j = saved;
            i = index + 1;
        } else {
            return false;
        }
    }
    while i < pattern.len() && pattern[i] == b'*' {
        i += 1;
    }
    i == pattern.len()
}
pub struct Sitemap {
    pub index: bool,
    pub locations: Vec<String>,
}
#[cfg(test)]
pub fn sitemap(body: &[u8]) -> Option<Sitemap> {
    sitemap_for_coverage(body, false)
}
pub fn sitemap_for_coverage(body: &[u8], full_site: bool) -> Option<Sitemap> {
    let root = crate::native_xml::parse_for_coverage(body, full_site)?;
    if !["", "http://www.sitemaps.org/schemas/sitemap/0.9"].contains(&root.uri.as_str())
        || !root.text.trim().is_empty()
    {
        return None;
    }
    let index = match root.name.as_str() {
        "urlset" => false,
        "sitemapindex" => true,
        _ => return None,
    };
    if !full_site && root.children.len() > 128 {
        return None;
    }
    let mut locations = Vec::new();
    for node in &root.children {
        if node.uri != root.uri || node.name != if index { "sitemap" } else { "url" } {
            return None;
        }
        let value = node.child(&root.uri, "loc")?.scalar()?;
        if value.is_empty() || value.len() > 1024 || !value.bytes().all(|b| b.is_ascii_graphic()) {
            return None;
        }
        locations.push(value.into());
    }
    Some(Sitemap { index, locations })
}
