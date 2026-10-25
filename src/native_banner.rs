// SPDX-License-Identifier: AGPL-3.0-only
//! Redacted measurements from an existing unauthenticated greeting fragment.
use crate::protocol_checks::ResultRow;
use std::collections::{BTreeMap, BTreeSet};
pub fn assess(bytes: &[u8]) -> Vec<ResultRow> {
    if bytes.is_empty() || bytes.len() > 4096 {
        return vec![];
    }
    let text = std::str::from_utf8(bytes).ok().filter(|s| {
        !s.chars()
            .any(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t'))
    });
    let mut details = BTreeMap::from([(
        "Captured greeting length".into(),
        vec![format!(
            "{} bytes; one existing read, completeness unknown",
            bytes.len()
        )],
    )]);
    // An allowlist avoids turning arbitrary banner text into a second secret store.
    if let Some(text) = text {
        let lines = text.lines().count();
        details.insert(
            "Text framing".into(),
            vec![format!(
                "Valid UTF-8; {lines} line fragments; arbitrary text discarded"
            )],
        );
    } else {
        details.insert(
            "Text framing".into(),
            vec!["Binary or unsupported text; raw bytes and challenges discarded".into()],
        );
    }
    let banner=ResultRow{id:"native-banner".into(),title:"Observed greeting-fragment inventory".into(),status:"observed".into(),severity:"info".into(),details,evidence:"Measurements of a fragment already received before authentication on the selected TCP connection. No additional connection, request or delay is introduced. Empty reads produce no result; a fragment does not prove complete framing, service identity, current availability, OS, version, trust or a vulnerability. Arbitrary text, binary challenges, secrets and raw bytes are not copied into this assessment; existing separately attributed service evidence remains independent".into(),..Default::default()};
    let mut tokens = BTreeSet::new();
    let mut runs = 0;
    let mut longest = 0;
    let mut size = 0;
    for byte in bytes.iter().copied().chain([0]) {
        if (32..=126).contains(&byte) {
            size += 1;
        } else {
            if size >= 4 {
                runs += 1;
                longest = longest.max(size);
            }
            size = 0;
        }
    }
    for run in bytes
        .split(|b| !(32..=126).contains(b))
        .filter(|run| run.len() >= 4)
    {
        let text = std::str::from_utf8(run).unwrap();
        for token in text.split(|c: char| !c.is_ascii_alphanumeric()) {
            let known = match token.to_ascii_lowercase().as_str() {
                "ssh" => Some("SSH"),
                "ftp" => Some("FTP"),
                "smtp" => Some("SMTP"),
                "esmtp" => Some("ESMTP"),
                "imap" => Some("IMAP"),
                "pop3" => Some("POP3"),
                "http" => Some("HTTP"),
                "openssh" => Some("OpenSSH"),
                "postfix" => Some("Postfix"),
                "exim" => Some("Exim"),
                "dovecot" => Some("Dovecot"),
                "mysql" => Some("MySQL"),
                "mariadb" => Some("MariaDB"),
                "redis" => Some("Redis"),
                _ => None,
            };
            if let Some(known) = known {
                tokens.insert(known.to_string());
            }
        }
    }
    let strings=ResultRow{id:"native-fingerprint-strings".into(),title:"Redacted greeting-string measurements".into(),status:"observed".into(),severity:"info".into(),details:BTreeMap::from([("Printable ASCII run measurements".into(),vec![format!("{runs} runs of at least four bytes; longest {longest} bytes; binary boundaries preserved")]),("Allowlisted literal advertisements".into(),tokens.into_iter().collect())]),evidence:"Bounded printable-run measurements from the same existing unauthenticated greeting fragment, including binary-delimited runs. Only exact allowlisted protocol/product tokens are retained; arbitrary strings, versions, paths, identifiers, challenges and secrets are discarded. Tokens can be spoofed and never establish protocol identity, installed software, OS, patched state or a vulnerability; no additional probe, query or target is introduced".into(),..Default::default()};
    vec![banner, strings]
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn printable_run_boundaries_and_exact_tokens_do_not_leak_arbitrary_text() {
        let rows = assess(b"\0SSH-2.0\0OpenSSH_9.6\0FTP\0Postfix SECRET path=/private\0notmysql\0");
        assert_eq!(rows.len(), 2);
        assert!(crate::protocol_checks::validate(&rows));
        let serialized = serde_json::to_string(&rows).unwrap();
        for secret in ["SECRET", "/private", "notmysql", "9.6"] {
            assert!(!serialized.contains(secret));
        }
        assert_eq!(
            rows[1].details["Allowlisted literal advertisements"],
            ["OpenSSH", "Postfix", "SSH"]
        );
        assert!(rows[0].details["Text framing"][0].contains("Binary"));
    }
    #[test]
    fn silence_and_oversized_fragments_never_create_results() {
        assert!(assess(&[]).is_empty());
        assert!(assess(&vec![b'a'; 4097]).is_empty());
        let rows = assess(b"220 SMTP ready\r\n");
        assert_eq!(
            rows[1].details["Allowlisted literal advertisements"],
            ["SMTP"]
        );
        assert!(rows[0].details["Text framing"][0].contains("UTF-8"));
    }
}
