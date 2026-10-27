// SPDX-License-Identifier: AGPL-3.0-only
//! Exact observed-certificate/SPKI comparisons against an operator-supplied database.
use crate::{protocol_checks::ResultRow, tls::CertificateInfo};
use std::collections::{BTreeMap, BTreeSet};

fn entry(value: &str) -> Option<(&str, String)> {
    if value.len() > 108 {
        return None;
    }
    let (kind, digest) = value.split_once(':')?;
    let bytes = match kind {
        "cert-sha1" => 20,
        "cert-sha256" | "spki-sha256" => 32,
        _ => return None,
    };
    let normalized = digest.replace(':', "").to_ascii_lowercase();
    if normalized.len() != bytes * 2 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    // Accept only compact or correctly octet-separated encodings.
    if digest.contains(':')
        && (digest.split(':').count() != bytes || digest.split(':').any(|part| part.len() != 2))
    {
        return None;
    }
    Some((kind, normalized))
}
pub fn validate(values: &[String]) -> Result<(), String> {
    if values.len() > 128 {
        return Err("Known TLS fingerprints accept at most 128 explicit entries".into());
    }
    let mut seen = BTreeSet::new();
    for value in values {
        let (kind, fingerprint) = entry(value).ok_or("Known TLS fingerprints require cert-sha256:<64 hex>, spki-sha256:<64 hex> or cert-sha1:<40 hex>")?;
        if !seen.insert((kind, fingerprint)) {
            return Err("Known TLS fingerprints must be distinct".into());
        }
    }
    Ok(())
}
/// This does not make a connection, fetch a list, or infer compromise from reuse.
pub fn assess(certificate: &CertificateInfo, configured: &[String]) -> ResultRow {
    let mut row = ResultRow {
        id: "native-ssl-known-key".into(), title: "Configured known certificate and public-key fingerprint matches".into(),
        status: "not_assessed".into(), severity: "info".into(),
        evidence: "Exact offline comparisons against the operator-supplied fingerprint list, using only the already observed certificate. No bundled threat database, external lookup, additional handshake or private-key material. A configured match inherits the operator's list semantics and does not prove private-key possession, compromise, malware, attribution or a vulnerability. No match is limited to the supplied list and is not evidence of a secure key. SHA-1 certificate matches are legacy indicators requiring stronger independent verification".into(),
        recommendation: "Verify the provenance and intended meaning of the configured list and investigate matched key/certificate reuse independently".into(), ..Default::default()
    };
    if configured.is_empty() || validate(configured).is_err() || !certificate.valid_metadata() {
        row.details.insert("Assessment".into(),vec!["Valid observed certificate metadata and a nonempty valid explicit fingerprint list are required".into()]);
        return row;
    }
    let mut matches = Vec::new();
    let mut compared = 0;
    let mut unavailable = 0;
    for value in configured {
        let Some((kind, expected)) = entry(value) else {
            continue;
        };
        let actual = match kind {
            "cert-sha256" => &certificate.sha256,
            "spki-sha256" => &certificate.public_key_sha256,
            _ => &certificate.sha1,
        };
        let length = if kind == "cert-sha1" { 40 } else { 64 };
        let actual = actual.replace(':', "").to_ascii_lowercase();
        if actual.len() != length || !actual.bytes().all(|b| b.is_ascii_hexdigit()) {
            unavailable += 1;
            continue;
        }
        compared += 1;
        if actual == expected {
            matches.push(format!("{kind}:{expected}"));
        }
    }
    row.details = BTreeMap::from([(
        "Comparison coverage".into(),
        vec![format!(
            "{} configured; {compared} compared; {unavailable} unavailable observed digests",
            configured.len()
        )],
    )]);
    if compared > 0 {
        row.status = "observed".into();
    }
    if !matches.is_empty() {
        row.status = "risk_indicator".into();
        row.severity = "medium".into();
        row.details.insert("Operator-list matches".into(), matches);
    }
    row
}
#[cfg(test)]
#[path = "native_known_keys_tests.rs"]
mod tests;
