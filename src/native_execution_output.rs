// SPDX-License-Identifier: AGPL-3.0-only
//! Shared truncation and secret-shaped redaction for execution_checks output.
use crate::auth::AuditConfig;

pub const MAX_CAPTURE: usize = 4096;
pub const REDACTED: &str = "[redacted]";
const MAX_LINES: usize = 64;

/// True when a line looks like it may contain a secret value.
pub fn looks_like_secret(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    const MARKERS: [&str; 14] = [
        "password",
        "passwd",
        "secret",
        "private key",
        "begin rsa",
        "begin openssh",
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "authorization:",
        "bearer ",
        "connectionstring",
        "aws_secret",
    ];
    MARKERS.iter().any(|marker| lower.contains(marker))
}

/// Truncate to ≤4 KiB, split into bounded lines, redact secret-shaped lines and audit secrets.
pub fn project_output(raw: &str, audit: Option<&AuditConfig>) -> Vec<String> {
    let truncated = if raw.len() > MAX_CAPTURE {
        let mut end = MAX_CAPTURE;
        while end > 0 && !raw.is_char_boundary(end) {
            end -= 1;
        }
        &raw[..end]
    } else {
        raw
    };
    let mut lines = Vec::new();
    for piece in truncated.split(['\r', '\n']) {
        if piece.is_empty() {
            continue;
        }
        let mut line: String = piece
            .chars()
            .filter(|c| !c.is_control() || *c == '\t')
            .take(512)
            .collect();
        if let Some(audit) = audit {
            for secret in audit
                .passwords
                .iter()
                .chain(audit.usernames.iter())
                .filter(|s| !s.is_empty())
            {
                if line.contains(secret.as_str()) {
                    line = line.replace(secret.as_str(), REDACTED);
                }
            }
        }
        if looks_like_secret(&line) {
            lines.push(REDACTED.into());
        } else {
            lines.push(line);
        }
        if lines.len() >= MAX_LINES {
            break;
        }
    }
    lines
}

/// Require one enabled custom audit pair with factory defaults disabled.
pub fn require_audit_account(audit: &AuditConfig, label: &str) -> Result<(), String> {
    if !audit.enabled
        || audit.factory_defaults
        || audit.usernames.len() != 1
        || audit.passwords.len() != 1
        || audit.usernames[0].is_empty()
        || [&audit.usernames[0], &audit.passwords[0]]
            .iter()
            .any(|value| value.len() > 256 || value.chars().any(char::is_control))
    {
        return Err(format!(
            "{label} requires an enabled audit with exactly one username/password pair and factory defaults disabled"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncates_and_redacts_secret_shaped_lines() {
        let mut big = "ok-line\n".repeat(10);
        big.push_str("password=hunter2\n");
        big.push_str(&"x".repeat(5000));
        let lines = project_output(&big, None);
        assert!(lines.iter().any(|l| l == REDACTED));
        assert!(lines.iter().all(|l| l.len() <= 512));
        let joined = lines.join("\n");
        assert!(joined.len() <= MAX_CAPTURE + 64);
        assert!(!joined.contains("hunter2"));
    }

    #[test]
    fn redacts_audit_password_echo() {
        let audit = AuditConfig {
            enabled: true,
            factory_defaults: false,
            usernames: vec!["alice".into()],
            passwords: vec!["s3cret-value".into()],
            ..Default::default()
        };
        let lines = project_output("user=alice token=s3cret-value", Some(&audit));
        assert_eq!(lines, vec![format!("user={REDACTED} token={REDACTED}")]);
    }
}
