// SPDX-License-Identifier: AGPL-3.0-only
//! Reproducible web feature IDs and explicitly attributed banner/header hints.
use crate::fingerprint::Fingerprint;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct EdgeSignal {
    pub kind: String,
    pub name: String,
    pub evidence: String,
    pub confidence: String,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct OsHint {
    pub family: String,
    pub evidence: String,
    pub confidence: String,
}
fn os_hint(result: &mut Fingerprint, family: &str, proof: &str) {
    let proof = proof
        .chars()
        .filter(|c| !c.is_control())
        .take(300)
        .collect::<String>();
    if !result
        .os_hints
        .iter()
        .any(|hint| hint.family == family && hint.evidence == proof)
    {
        result.os_hints.push(OsHint {
            family: family.into(),
            evidence: proof,
            confidence: "banner_hint_unverified".into(),
        });
    }
    let families = result
        .os_hints
        .iter()
        .map(|h| h.family.as_str())
        .collect::<BTreeSet<_>>();
    result.operating_system = if families.len() == 1 {
        Some(format!("{family} (unverified banner hint)"))
    } else {
        None
    };
}
pub fn banner(text: &str, result: &mut Fingerprint) {
    if !text.lines().any(|line| line.starts_with("SSH-")) {
        return;
    }
    let lower = text.to_ascii_lowercase();
    if lower.contains("openssh_for_windows") {
        os_hint(
            result,
            "Windows",
            "SSH identification contains OpenSSH_for_Windows",
        );
    }
    for distribution in ["Ubuntu", "Debian"] {
        if lower.contains(&distribution.to_ascii_lowercase()) {
            os_hint(
                result,
                "Linux",
                &format!(
                    "SSH package advertises {distribution}; service claim, not verified host OS"
                ),
            );
        }
    }
    if lower.contains("freebsd") {
        os_hint(result, "FreeBSD", "SSH package advertises FreeBSD");
    }
    if lower.contains("openbsd") {
        os_hint(result, "OpenBSD", "SSH package advertises OpenBSD");
    }
}
fn edge(result: &mut Fingerprint, kind: &str, name: &str, proof: &str) {
    if !result
        .edge_services
        .iter()
        .any(|signal| signal.kind == kind && signal.name == name)
    {
        result.edge_services.push(EdgeSignal {
            kind: kind.into(),
            name: name.into(),
            evidence: proof.into(),
            confidence: "observed_header_claim".into(),
        });
    }
}
pub fn http(header: &str, body: &str, result: &mut Fingerprint) {
    let headers = header
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_ascii_lowercase()))
        .collect::<BTreeMap<_, _>>();
    let value = |name: &str| headers.get(name).map(String::as_str).unwrap_or("");
    let server = value("server");
    if server.contains("microsoft-iis/") || server.contains("microsoft-httpapi/") {
        os_hint(
            result,
            "Windows",
            "HTTP Server advertises a Microsoft Windows HTTP stack; backend OS unverified",
        );
    }
    if server.contains("ubuntu") || server.contains("debian") || server.contains("linux/") {
        os_hint(
            result,
            "Linux",
            "HTTP Server advertises a Linux distribution/OS marker; backend OS unverified",
        );
    }
    if headers.contains_key("cf-ray") || server == "cloudflare" {
        edge(
            result,
            "cdn",
            "Cloudflare",
            "Observed CF-Ray or Server: cloudflare",
        );
    }
    if value("cf-mitigated") == "challenge" {
        edge(
            result,
            "waf",
            "Cloudflare challenge",
            "Observed CF-Mitigated: challenge; does not identify a bypass",
        );
    }
    if headers.contains_key("x-amz-cf-id") || value("x-cache").contains("cloudfront") {
        edge(
            result,
            "cdn",
            "Amazon CloudFront",
            "Observed X-Amz-Cf-Id or X-Cache CloudFront marker",
        );
    }
    if headers.contains_key("x-azure-ref") {
        edge(result, "cdn", "Azure Front Door", "Observed X-Azure-Ref");
    }
    if headers.contains_key("x-akamai-transformed") || server.contains("akamaighost") {
        edge(
            result,
            "cdn",
            "Akamai",
            "Observed Akamai-specific response marker",
        );
    }
    if headers.contains_key("x-fastly-request-id") || server == "fastly" {
        edge(
            result,
            "cdn",
            "Fastly",
            "Observed Fastly-specific response marker",
        );
    }
    if headers.contains_key("x-sucuri-id") || server.contains("sucuri/cloudproxy") {
        edge(
            result,
            "waf",
            "Sucuri",
            "Observed Sucuri-specific response marker",
        );
    }
    if headers.contains_key("x-iinfo") && value("x-cdn").contains("imperva") {
        edge(
            result,
            "waf",
            "Imperva",
            "Observed X-Iinfo and X-CDN: Imperva markers",
        );
    }
    let mut features = vec![
        "cumo-fid-v1".to_owned(),
        header
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" "),
    ];
    for key in ["server", "x-powered-by", "content-type"] {
        features.push(format!(
            "{key}:{}",
            value(key).split_whitespace().collect::<Vec<_>>().join(" ")
        ));
    }
    let lower = body.to_ascii_lowercase();
    if let Some(start) = lower.find("<title>")
        && let Some(end) = lower[start + 7..].find("</title>")
    {
        features.push(
            body[start + 7..start + 7 + end]
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .chars()
                .take(512)
                .collect(),
        );
    }
    let mut tags = String::new();
    for segment in body.split('<').skip(1).take(1024) {
        let token = segment
            .split(|c: char| c.is_whitespace() || c == '>')
            .next()
            .unwrap_or("");
        if token.len() <= 32
            && token
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-'))
        {
            tags.push_str(&token.to_ascii_lowercase());
            tags.push(';');
        }
    }
    features.push(tags);
    let digest = crate::digest::sha256(features.join("\n").as_bytes());
    result.fid = Some(format!(
        "cumo-fid-v1:{}",
        digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    ));
}
pub fn apply_options(result: &mut Fingerprint, options: &crate::advanced::Options) {
    if !options.os_fingerprinting {
        result.os_hints.clear();
        result.operating_system = None;
    }
    if !options.fid {
        result.fid = None;
        result.web_fids.clear();
    }
    if !options.cdn_waf {
        result.edge_services.clear();
    }
}

pub fn validate_fingerprint(result: &Fingerprint) -> Result<(), String> {
    let valid_id = |id: &str| {
        id.strip_prefix("cumo-fid-v1:")
            .is_some_and(|hash| hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    if result.fid.as_ref().is_some_and(|id| !valid_id(id))
        || result.web_fids.len() > 2
        || result
            .web_fids
            .iter()
            .any(|(url, id)| url.len() > 2048 || !valid_id(id))
        || result.os_hints.len() > 32
        || result
            .os_hints
            .iter()
            .any(|h| h.family.len() > 80 || h.evidence.len() > 1024 || h.confidence.len() > 80)
        || result.edge_services.len() > 32
        || result.edge_services.iter().any(|e| {
            !["cdn", "waf"].contains(&e.kind.as_str())
                || e.name.len() > 120
                || e.evidence.len() > 1024
                || e.confidence.len() > 80
        })
    {
        return Err("Invalid advanced fingerprint evidence".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn headers_attribute_cdn_separately_from_waf_without_guessing_from_port() {
        let mut f = Fingerprint::default();
        http(
            "HTTP/1.1 200 OK\r\nServer: cloudflare\r\nCF-Ray: fixture\r\nSet-Cookie: secret=hidden",
            "<title>Fixture</title>",
            &mut f,
        );
        assert_eq!(f.edge_services.len(), 1);
        assert_eq!(f.edge_services[0].kind, "cdn");
        assert!(f.operating_system.is_none());
        http(
            "HTTP/1.1 403 Blocked\r\nCF-Mitigated: challenge",
            "",
            &mut f,
        );
        assert!(f.edge_services.iter().any(|e| e.kind == "waf"));
        assert!(!serde_json::to_string(&f).unwrap().contains("hidden"));
    }
    #[test]
    fn fid_ignores_cookie_values_and_dates_and_groups_matching_web_features() {
        let mut a = Fingerprint::default();
        let mut b = Fingerprint::default();
        http(
            "HTTP/1.1 200 OK\r\nServer: nginx\r\nDate: yesterday\r\nSet-Cookie: id=a",
            "<title>Page</title><body>changing 1</body>",
            &mut a,
        );
        http(
            "HTTP/1.1 200 OK\r\nServer: nginx\r\nDate: today\r\nSet-Cookie: id=b",
            "<title>Page</title><body>changing 2</body>",
            &mut b,
        );
        assert_eq!(a.fid, b.fid);
        http(
            "HTTP/1.1 200 OK\r\nServer: nginx",
            "<title>Different</title><body></body>",
            &mut b,
        );
        assert_ne!(a.fid, b.fid);
    }
    #[test]
    fn os_hints_are_explicit_and_conflicting_claims_stay_unknown() {
        let mut f = Fingerprint::default();
        banner("SSH-2.0-OpenSSH_9 Ubuntu-test", &mut f);
        assert!(f.operating_system.as_deref().unwrap().contains("Linux"));
        http("HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0", "", &mut f);
        assert!(f.operating_system.is_none());
        assert_eq!(f.os_hints.len(), 2);
        apply_options(
            &mut f,
            &crate::advanced::Options {
                os_fingerprinting: false,
                fid: false,
                cdn_waf: false,
                ..Default::default()
            },
        );
        assert!(f.os_hints.is_empty());
        assert!(f.fid.is_none());
    }
}
