// SPDX-License-Identifier: AGPL-3.0-only
//! Selected-response PHP release advertisements, without legacy image/credits probes.
use crate::protocol_checks::ResultRow;
use std::collections::{BTreeMap, BTreeSet};
fn release(value: &str) -> Option<String> {
    if value.is_empty()
        || value.len() > 96
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-+~".contains(&b))
    {
        return None;
    }
    let end = value
        .bytes()
        .take_while(|b| b.is_ascii_digit() || *b == b'.')
        .count();
    let numeric = &value[..end];
    let parts = numeric.split('.').collect::<Vec<_>>();
    if parts.len() != 3
        || parts.iter().any(|part| {
            part.is_empty()
                || part.len() > 5
                || !part.bytes().all(|b| b.is_ascii_digit())
                || (part.len() > 1 && part.starts_with('0'))
        })
    {
        return None;
    }
    let suffix = &value[end..];
    if suffix.is_empty() || suffix == "-dev" {
        return Some(value.into());
    }
    for channel in ["alpha", "beta", "RC", "pl"] {
        if let Some(sequence) = suffix.strip_prefix(channel)
            && !sequence.is_empty()
            && sequence.len() <= 4
            && sequence.bytes().all(|b| b.is_ascii_digit())
        {
            return Some(value.into());
        }
    }
    // Distribution build identifiers are not an upstream release or a patch-state assessment.
    (suffix.len() > 1
        && (suffix.starts_with('+')
            || (suffix.starts_with('-') && suffix.as_bytes()[1].is_ascii_digit())))
    .then(|| numeric.into())
}
pub fn assess(fields: &[(String, String)], ambiguous: &BTreeSet<String>) -> Option<ResultRow> {
    let mut versions = BTreeSet::new();
    let mut sources = BTreeSet::new();
    let mut invalid = false;
    let mut seen = false;
    for key in ["server", "x-powered-by"] {
        let headers = fields
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case(key))
            .collect::<Vec<_>>();
        let mut candidates = 0;
        for (_, header) in &headers {
            for token in header
                .split_ascii_whitespace()
                .filter_map(|token| token.strip_prefix("PHP/"))
            {
                seen = true;
                candidates += 1;
                sources.insert(key.to_owned());
                match release(token) {
                    Some(version) => {
                        versions.insert(version);
                    }
                    None => invalid = true,
                }
            }
        }
        if candidates > 0 && (headers.len() != 1 || candidates != 1 || ambiguous.contains(key)) {
            invalid = true;
        }
    }
    if !seen {
        return None;
    }
    invalid |= fields.len() > 128 || versions.len() != 1;
    let mut details = BTreeMap::from([("Header sources".into(), sources.into_iter().collect())]);
    if invalid {
        details.insert("Release assessment".into(),vec!["Not assessed: duplicate/conflicting fields or unsupported release text; candidate contents discarded".into()]);
    } else {
        details.insert(
            "Upstream release advertisement".into(),
            versions.into_iter().collect(),
        );
    }
    Some(ResultRow {id:"native-http-php-version".into(),title:"PHP release header advertisement".into(),status:if invalid {"not_assessed"}else{"observed"}.into(),severity:"info".into(),details,
        evidence:"Offline interpretation of one existing selected HEAD response; no additional request. Only an exact PHP/ release token in Server or X-Powered-By is considered, with a complete numeric upstream release and supported prerelease suffix. Duplicate/conflicting header sources remain unassessed; distribution build suffixes and unrelated header contents are discarded. Headers can be changed by applications/proxies and do not verify an installed runtime, exact distribution build, backported patch, OS, effective access or CVE. An absent advertisement does not prove PHP absence or secure configuration. Legacy logo/credits magic queries, hash/version database inference, phpinfo, file/path enumeration and code execution are not performed".into(),
        recommendation:"Review intended version-header disclosure and verify runtime maintenance and distribution patch status from trusted inventory".into()})
}
#[cfg(test)]
#[path = "native_php_tests.rs"]
mod tests;
