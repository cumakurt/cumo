// SPDX-License-Identifier: AGPL-3.0-only
//! Passive attributed edge-security advertisements, never active blocking/enforcement proof.
use crate::protocol_checks::ResultRow;
use std::collections::{BTreeMap, BTreeSet};
pub fn assess(
    status: u16,
    fields: &[(String, String)],
    ambiguous: &BTreeSet<String>,
) -> Option<ResultRow> {
    let mut ads = BTreeSet::new();
    for name in ["server", "x-sucuri-id", "x-cdn", "x-amzn-waf-action"] {
        let values = fields
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .collect::<Vec<_>>();
        if values.len() != 1 || ambiguous.contains(name) {
            continue;
        }
        let value = values[0].1.trim();
        let ad = match name {
            "server" => match value.to_ascii_lowercase().as_str() {
                "sucuri/cloudproxy" => Some("Sucuri proxy advertisement"),
                "fortiweb" => Some("FortiWeb advertisement"),
                "nginx-wallarm" => Some("Wallarm proxy advertisement"),
                _ => None,
            },
            "x-sucuri-id"
                if !value.is_empty()
                    && value.len() <= 12
                    && value.bytes().all(|b| b.is_ascii_digit()) =>
            {
                Some("Sucuri identifier-shaped advertisement; identifier discarded")
            }
            "x-cdn" if value.eq_ignore_ascii_case("Imperva") => {
                Some("Imperva CDN advertisement; WAF enforcement unassessed")
            }
            "x-amzn-waf-action" if matches!(value, "captcha" | "challenge") => {
                Some("AWS WAF challenge-action advertisement; execution/enforcement unassessed")
            }
            _ => None,
        };
        if let Some(ad) = ad {
            ads.insert(format!("{name}: {ad}"));
        }
    }
    if ads.is_empty() {
        return None;
    }
    Some(ResultRow{id:"native-http-waf-advertisements".into(),title:"Selected edge-security product advertisements".into(),status:"observed".into(),severity:"info".into(),details:BTreeMap::from([("Attributed advertisements".into(),ads.into_iter().collect()),("Selected response status".into(),vec![status.to_string()])]),evidence:"Exact allowlisted vendor/header advertisements from the existing selected HTTP response. Duplicate or ambiguous sources are excluded, identifiers/challenge contents discarded and generic CDN headers are not treated as proof of a WAF. Headers can be spoofed or originate at intermediaries; installed products, enabled rules, blocking, bypass resistance, effective policy, topology, trust and vulnerability status remain unassessed. No attack-pattern request, payload, challenge execution, cookie replay, fingerprint database fetch or additional network operation occurred".into(),..Default::default()})
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn attributed_headers_are_distinct_from_generic_cdn_and_raw_identifiers() {
        let fields = vec![
            ("x-sucuri-id".into(), "15021".into()),
            ("x-amzn-waf-action".into(), "challenge".into()),
            ("x-cdn".into(), "Imperva".into()),
        ];
        let row = assess(403, &fields, &BTreeSet::new()).unwrap();
        assert_eq!(row.details["Attributed advertisements"].len(), 3);
        assert!(!serde_json::to_string(&row).unwrap().contains("15021"));
        assert!(crate::protocol_checks::validate(&[row]));
        assert!(
            assess(
                200,
                &[
                    ("server".into(), "cloudflare".into()),
                    ("cf-ray".into(), "PRIVATE".into())
                ],
                &BTreeSet::new()
            )
            .is_none()
        );
    }
    #[test]
    fn duplicate_and_malformed_vendor_sources_are_excluded() {
        for fields in [
            vec![("x-sucuri-id".into(), "PRIVATE".into())],
            vec![("x-sucuri-id".into(), "123".into()); 2],
            vec![("x-amzn-waf-action".into(), "allow".into())],
        ] {
            assert!(assess(200, &fields, &BTreeSet::new()).is_none());
        }
        assert!(
            assess(
                403,
                &[("x-cdn".into(), "Imperva".into())],
                &BTreeSet::from(["x-cdn".into()])
            )
            .is_none()
        );
    }
}
