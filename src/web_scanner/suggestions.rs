// SPDX-License-Identifier: AGPL-3.0-only
//! Passive scope suggestions. Recording an address never probes or queues that address.
use super::*;
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Suggestion {
    pub origin: String,
    pub kind: String,
    pub source_path: String,
    pub source: String,
    pub observations: usize,
}
pub(super) fn record(
    report: &mut Report,
    config: &Config,
    base: &str,
    reference: &str,
    source: &str,
) {
    let reference = reference.split('#').next().unwrap_or("").trim();
    let Ok(current) = crate::targets::Target::parse(&report.origin) else {
        return;
    };
    let reference = if reference.starts_with("//") {
        format!(
            "{}:{reference}",
            current.scheme.as_deref().unwrap_or("https")
        )
    } else {
        reference.to_string()
    };
    if !reference.starts_with("http://") && !reference.starts_with("https://") {
        return;
    }
    let Ok(target) = crate::targets::Target::parse(&reference) else {
        return;
    };
    let scheme = target.scheme.as_deref().unwrap_or("https");
    let port = target
        .port
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    let current_scheme = current.scheme.as_deref().unwrap_or("https");
    let current_port = current
        .port
        .unwrap_or(if current_scheme == "https" { 443 } else { 80 });
    if target.host == current.host && scheme == current_scheme && port == current_port {
        return;
    }
    let origin = crate::targets::http_origin(scheme, &target.host, port);
    if let Some(old) = report
        .suggestions
        .iter_mut()
        .find(|row| row.origin == origin)
    {
        old.observations = old.observations.saturating_add(1);
        return;
    }
    let parent = current.host.strip_prefix("www.").unwrap_or(&current.host);
    let subdomain = target.host != parent && target.host.ends_with(&format!(".{parent}"));
    report.suggestions.push(Suggestion {
        origin,
        kind: if subdomain {
            "subdomain"
        } else {
            "linked_address"
        }
        .into(),
        source_path: policy::display(base, config, false),
        source: source.into(),
        observations: 1,
    });
}
pub(super) fn validate(rows: &[Suggestion], full_site: bool) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for row in rows {
        let target = crate::targets::Target::parse(&row.origin)?;
        if target.scheme.is_none()
            || target.path != "/"
            || row.origin.len() > 320
            || !["subdomain", "linked_address"].contains(&row.kind.as_str())
            || scope::normalize_for_coverage(&row.source_path, full_site).as_deref()
                != Some(row.source_path.as_str())
            || row.source.len() > 32
            || !row
                .source
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            || row.observations == 0
            || !seen.insert(&row.origin)
        {
            return Err("Invalid passive web target suggestion".into());
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn suggestions_are_passive_deduplicated_and_discard_queries_and_credentials() {
        let config = Config::default();
        let endpoint = Endpoint {
            address: "127.0.0.1:443".parse().unwrap(),
            host: "example.test",
            interface: "",
            tls: true,
        };
        let mut report = super::super::engine::initial_report(endpoint, "/", false, &config);
        for link in [
            "https://app.example.test/login?token=PRIVATE",
            "//app.example.test/home",
            "https://other.test/",
            "https://user:PRIVATE@bad.test/",
            "javascript:alert(1)",
            "https://example.test/",
        ] {
            record(&mut report, &config, "/source?token=PRIVATE", link, "link");
        }
        assert_eq!(report.suggestions.len(), 2);
        assert_eq!(report.suggestions[0].kind, "subdomain");
        assert_eq!(report.suggestions[0].observations, 2);
        assert_eq!(report.requests, 0);
        assert!(
            !serde_json::to_string(&report.suggestions)
                .unwrap()
                .contains("PRIVATE")
        );
        validate(&report.suggestions, false).unwrap();
    }
}
