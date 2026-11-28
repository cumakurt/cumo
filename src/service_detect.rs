// SPDX-License-Identifier: AGPL-3.0-only
//! Port-independent greeting recognition; no credentials or session data retained.
use crate::fingerprint::Fingerprint;

fn token(value: &str) -> Option<String> {
    let result: String = value
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || ".+_-".contains(*c))
        .take(80)
        .collect();
    (!result.is_empty()).then_some(result)
}
pub(crate) fn rsync_protocol_version(line: &str) -> Option<&str> {
    let version = line.strip_prefix("@RSYNCD: ")?.split_whitespace().next()?;
    if version.len() > 16 {
        return None;
    }
    let (major, minor) = version.split_once('.')?;
    if major.is_empty()
        || minor.is_empty()
        || !major.bytes().all(|b| b.is_ascii_digit())
        || !minor.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    major.parse::<u16>().ok()?;
    minor.parse::<u16>().ok()?;
    Some(version)
}
pub fn greeting(bytes: &[u8]) -> Fingerprint {
    let mut result = Fingerprint::default();
    let text = String::from_utf8_lossy(bytes);
    let first = text.lines().next().unwrap_or("");
    let line = if first.starts_with("HTTP/") {
        first
    } else {
        text.lines()
            .take(10)
            .find(|line| line.starts_with("SSH-"))
            .unwrap_or(first)
    };
    let lower = line.to_ascii_lowercase();
    let protocol = if line.len() <= 255
        && (line.starts_with("SSH-2.0-") || line.starts_with("SSH-1.99-"))
        && bytes.contains(&b'\n')
    {
        let software = line.splitn(3, '-').nth(2).unwrap_or("");
        let (package, comment) = software
            .split_once(|c: char| c.is_whitespace())
            .map_or((software, ""), |(package, comment)| (package, comment));
        if let Some((product, version)) = package.rsplit_once('_') {
            result.product = token(product);
            // Keep a `+ubuntu`/`+debian`/`+el` marker so distro-packaged demotion
            // fires; compare_versions strips the `+…` suffix for range checks.
            let lower = comment.to_ascii_lowercase();
            let marker = if lower.contains("ubuntu") {
                "+ubuntu"
            } else if lower.contains("debian") {
                "+debian"
            } else if lower.contains("el")
                && lower.as_bytes().windows(3).any(|w| {
                    w[0] == b'e' && w[1] == b'l' && w[2].is_ascii_digit()
                })
            {
                "+el"
            } else {
                ""
            };
            result.version = token(&format!("{version}{marker}"));
        }
        Some("SSH")
    } else if bytes.len() >= 12
        && bytes.starts_with(b"RFB ")
        && bytes[7] == b'.'
        && bytes[11] == b'\n'
        && bytes[4..7].iter().all(u8::is_ascii_digit)
        && bytes[8..11].iter().all(u8::is_ascii_digit)
        && &bytes[4..7] == b"003"
        && std::str::from_utf8(&bytes[8..11])
            .ok()
            .and_then(|minor| minor.parse::<u16>().ok())
            .is_some_and(|minor| minor >= 3)
    {
        Some("VNC")
    } else if bytes.windows(4).any(|part| part == b"\r\n\r\n")
        && (line.starts_with("HTTP/1.0 ") || line.starts_with("HTTP/1.1 "))
        && line
            .split_whitespace()
            .nth(1)
            .and_then(|value| value.parse::<u16>().ok())
            .is_some_and(|status| (100..=599).contains(&status))
    {
        Some("HTTP")
    } else if bytes.contains(&b'\n') && crate::native_dict::greeting(line) {
        Some("DICT")
    } else if line.starts_with("220 ") && (lower.contains("smtp") || lower.contains("esmtp")) {
        Some("SMTP")
    } else if line.starts_with("220 ") && lower.contains("ftp") {
        Some("FTP")
    } else if lower.starts_with("+ok ") && lower.contains("pop") {
        Some("POP3")
    } else if (lower.starts_with("* ok ") || lower == "* ok" || lower.starts_with("* preauth "))
        && lower.contains("imap")
    {
        Some("IMAP")
    } else if bytes.contains(&b'\n') && rsync_protocol_version(line).is_some() {
        Some("Rsync")
    } else if bytes.len() >= 8 && bytes.starts_with(b"AMQP\0") {
        Some("AMQP")
    } else if bytes.len() >= 6 && bytes[3] == 0 && bytes[4] == 10 {
        let declared =
            usize::from(bytes[0]) | usize::from(bytes[1]) << 8 | usize::from(bytes[2]) << 16;
        if !(20..=16384).contains(&declared) || declared + 4 > bytes.len() {
            None
        } else if let Some(end) = bytes[5..declared + 4].iter().position(|b| *b == 0) {
            let version = std::str::from_utf8(&bytes[5..5 + end]).ok().and_then(token);
            result.product = Some(
                if version
                    .as_ref()
                    .is_some_and(|v| v.to_ascii_lowercase().contains("mariadb"))
                {
                    "MariaDB"
                } else {
                    "MySQL"
                }
                .into(),
            );
            result.version = version;
            Some("MySQL")
        } else {
            None
        }
    } else {
        crate::native_passive::identify(bytes)
    };
    if let Some(protocol) = protocol {
        result.service_name = Some(protocol.into());
        result.evidence.push(format!(
            "Validated {protocol} server greeting; raw challenge/session bytes discarded"
        ));
    }
    if result.service_name.as_deref() == Some("SSH") {
        crate::identification::banner(line, &mut result);
    }
    result
}
pub fn merge(result: &mut Fingerprint, detected: Fingerprint) {
    if detected.service_name.is_some() {
        result.service_name = detected.service_name;
    }
    if result.product.is_none() {
        result.product = detected.product;
        result.version = detected.version;
    }
    if detected.service_detection.is_some() {
        result.service_detection = detected.service_detection;
    }
    if result.certificate.is_none() {
        result.certificate = detected.certificate;
    }
    for evidence in detected.evidence {
        if !result.evidence.contains(&evidence) {
            result.evidence.push(evidence);
        }
    }
}
pub fn assessment_hint(name: &str) -> Option<crate::safe_scan::Protocol> {
    use crate::safe_scan::Protocol;
    match name.to_ascii_uppercase().as_str() {
        "SSH" => Some(Protocol::Ssh),
        "FTP" => Some(Protocol::Ftp),
        "VNC" => Some(Protocol::Vnc),
        "SMB" => Some(Protocol::Smb),
        "RDP" => Some(Protocol::Rdp),
        "LDAP" => Some(Protocol::Ldap),
        "LDAPS" => Some(Protocol::Ldaps),
        "MSSQL" => Some(Protocol::Mssql),
        _ => None,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rsync_greetings_require_two_complete_numeric_protocol_components() {
        assert_eq!(
            rsync_protocol_version("@RSYNCD: 31.0 sha512 sha256"),
            Some("31.0")
        );
        for invalid in [
            "@RSYNCD: ...",
            "@RSYNCD: 31.",
            "@RSYNCD: .0",
            "@RSYNCD: 31.0.0",
            "@RSYNCD: 999999.0",
        ] {
            assert!(rsync_protocol_version(invalid).is_none());
            assert!(
                greeting(format!("{invalid}\n").as_bytes())
                    .service_name
                    .is_none()
            );
        }
        assert_eq!(
            greeting(b"* ok IMAP4rev1 ready\r\n")
                .service_name
                .as_deref(),
            Some("IMAP")
        );
    }
    #[test]
    fn port_independent_greetings_require_framing_and_discard_challenges() {
        assert_eq!(
            greeting(b"SSH-2.0-OpenSSH_9.9\r\n").service_name.as_deref(),
            Some("SSH")
        );
        let ubuntu = greeting(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n");
        assert_eq!(ubuntu.product.as_deref(), Some("OpenSSH"));
        assert_eq!(ubuntu.version.as_deref(), Some("8.9p1+ubuntu"));
        assert!(crate::vuln_intel::version_looks_distro_packaged(
            ubuntu.version.as_deref().unwrap()
        ));
        assert_eq!(
            greeting(b"RFB 003.008\n").service_name.as_deref(),
            Some("VNC")
        );
        assert!(greeting(b"220 welcome").service_name.is_none());
        assert!(greeting(b"RFB arbitrary").service_name.is_none());
        let mut mysql = vec![28, 0, 0, 0, 10];
        mysql.extend(b"8.0.36\0secret-challenge");
        mysql.resize(32, 0);
        let f = greeting(&mysql);
        assert_eq!(f.product.as_deref(), Some("MySQL"));
        assert_eq!(f.version.as_deref(), Some("8.0.36"));
        assert!(
            !serde_json::to_string(&f)
                .unwrap()
                .contains("secret-challenge")
        );
    }
}
