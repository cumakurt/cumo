// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded, offline classification of readable file content.
//!
//! The SMB scanner used to classify files only from their path and name, so a
//! share full of `şifre.txt`, `credentials.csv` or pasted console output was
//! reported as clean. This module decides whether a readable text prefix or an
//! Office document body contains credential material. It never retains the
//! matched value: only a stable marker, category and severity leave this module.
use std::collections::BTreeSet;

/// One detected content pattern. `marker` is stable and safe to store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SecretHit {
    pub marker: &'static str,
    pub category: &'static str,
    pub severity: &'static str,
}

pub(crate) const LABELED_PASSWORD: SecretHit = SecretHit {
    marker: "labeled_password",
    category: "credential_store",
    severity: "high",
};
pub(crate) const CREDENTIAL_TABLE: SecretHit = SecretHit {
    marker: "credential_table",
    category: "credential_store",
    severity: "high",
};
const PRIVATE_KEY_BLOCK: SecretHit = SecretHit {
    marker: "private_key_block",
    category: "private_key_material",
    severity: "critical",
};
pub(crate) const AWS_ACCESS_KEY_ID: SecretHit = SecretHit {
    marker: "aws_access_key_id",
    category: "cloud_credentials",
    severity: "critical",
};
const CLOUD_TOKEN: SecretHit = SecretHit {
    marker: "cloud_token",
    category: "cloud_credentials",
    severity: "critical",
};
const PASSWORD_HASH: SecretHit = SecretHit {
    marker: "password_hash",
    category: "credential_store",
    severity: "critical",
};
const ITUNES_HASH: SecretHit = SecretHit {
    marker: "itunes_backup_hash",
    category: "credential_store",
    severity: "critical",
};
const JWT: SecretHit = SecretHit {
    marker: "json_web_token",
    category: "credential_store",
    severity: "high",
};
const URL_CREDENTIALS: SecretHit = SecretHit {
    marker: "url_credentials",
    category: "credential_store",
    severity: "high",
};
const CONNECTION_STRING: SecretHit = SecretHit {
    marker: "connection_string",
    category: "database_credentials",
    severity: "high",
};
const UNLABELED_PASSWORD: SecretHit = SecretHit {
    marker: "unlabeled_password",
    category: "credential_store",
    severity: "medium",
};

/// Extensions whose content is text enough to classify. Files without an
/// extension are also read on the share because console captures and pasted
/// notes are commonly saved that way.
const TEXT_EXTENSIONS: &[&str] = &[
    "txt",
    "text",
    "log",
    "csv",
    "tsv",
    "md",
    "markdown",
    "json",
    "jsonl",
    "xml",
    "yml",
    "yaml",
    "ini",
    "cfg",
    "conf",
    "config",
    "env",
    "properties",
    "toml",
    "sql",
    "ps1",
    "psm1",
    "bat",
    "cmd",
    "sh",
    "bash",
    "zsh",
    "py",
    "rb",
    "pl",
    "php",
    "js",
    "ts",
    "html",
    "htm",
    "rtf",
    "reg",
    "inf",
    "kdbx",
    "ppk",
    "pem",
    "key",
    "crt",
    "cer",
    "ovpn",
    "netrc",
    "htpasswd",
];

/// Credential labels matched against folded (ASCII, lower-case) text. The list
/// intentionally covers the Turkish spellings that appear in real shares.
const LABELS: &[&str] = &[
    "password",
    "passwd",
    "passwort",
    "passphrase",
    "mot de passe",
    "kennwort",
    "parola",
    "parolasi",
    "parolam",
    "parolalar",
    "parolayi",
    "parolanin",
    "sifre",
    "sifrem",
    "sifresi",
    "sifresini",
    "sifreler",
    "sifreleri",
    "sifreyi",
    "sifrenin",
    "pwd",
    "secret",
    "client secret",
    "api key",
    "apikey",
    "api_key",
    "access key",
    "accesskey",
    "private key",
    "token",
];

/// Header fields that make a line a credential table.
const TABLE_FIELDS: &[&str] = &[
    "user name",
    "username",
    "user",
    "login",
    "account",
    "password",
    "pass",
    "passwd",
    "pwd",
    "secret",
    "secret access key",
    "access key id",
    "access key",
    "api key",
    "apikey",
    "token",
    "parola",
    "sifre",
];

pub(crate) fn is_text_extension(extension: &str) -> bool {
    TEXT_EXTENSIONS.contains(&extension)
}

/// Source-code extensions. Code mentions `token`, `secret` and `password` as
/// identifiers, so a label hit needs a quoted literal and a bare token line is
/// never a pasted password.
const CODE_EXTENSIONS: &[&str] = &[
    "js", "mjs", "cjs", "ts", "tsx", "jsx", "py", "rb", "pl", "php", "go", "rs", "java", "cs", "c",
    "h", "cpp", "hpp", "kt", "swift", "scala", "lua", "sh", "bash", "zsh", "ps1", "psm1", "bat",
    "cmd", "sql", "html", "htm", "css", "xml", "json", "yml", "yaml", "toml",
];

pub(crate) fn is_code_extension(extension: &str) -> bool {
    CODE_EXTENSIONS.contains(&extension)
}

/// A quoted string literal, which is how a hardcoded secret appears in code.
fn quoted_literal(original: &[char], folded: &[char], end: usize) -> Option<String> {
    let mut start = end;
    while start < folded.len() && (folded[start].is_whitespace() || ":=->".contains(folded[start]))
    {
        start += 1;
    }
    let quote = *folded.get(start)?;
    if !matches!(quote, '"' | '\'' | '`') {
        return None;
    }
    start += 1;
    let stop = folded[start..].iter().position(|value| *value == quote)? + start;
    (stop > start).then(|| original[start..stop].iter().collect())
}

/// Fold one character to a lower-case ASCII stand-in. The mapping is one
/// character to one character so folded and original text stay index-aligned.
fn fold_char(value: char) -> char {
    match value {
        'ş' | 'Ş' => 's',
        'ı' | 'İ' | 'I' => 'i',
        'ğ' | 'Ğ' => 'g',
        'ü' | 'Ü' => 'u',
        'ö' | 'Ö' => 'o',
        'ç' | 'Ç' => 'c',
        other => other.to_lowercase().next().unwrap_or(other),
    }
}

pub(crate) fn fold(value: &str) -> String {
    value.chars().map(fold_char).collect()
}

/// Accept a prefix only when it decodes as UTF-8 and has no NUL bytes, so binary
/// payloads are never classified as credential text.
pub(crate) fn text_prefix(bytes: &[u8]) -> Option<&str> {
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    if bytes.is_empty() || bytes.contains(&0) {
        return None;
    }
    std::str::from_utf8(bytes).ok()
}

/// Symbols that are rare in identifiers but common in passwords.
const PASSWORD_SYMBOLS: &str = "!@#$%^&*()+=|~<>?;:";

/// True when a token looks like a password rather than a word, path or address.
fn secretish(token: &str, strict: bool) -> bool {
    let length = token.chars().count();
    if !(6..=128).contains(&length) {
        return false;
    }
    if token.chars().any(char::is_whitespace)
        || token.contains("://")
        || token.contains('\\')
        || token.contains('<')
        || token.contains('>')
    {
        return false;
    }
    if token.parse::<std::net::IpAddr>().is_ok() || token.contains('@') {
        return false;
    }
    if looks_like_uuid(token) {
        return false;
    }
    let digits = token.chars().any(|value| value.is_ascii_digit());
    let letters = token.chars().any(char::is_alphabetic);
    if !digits || !letters {
        // A long random base64 or hex blob is still password material.
        return is_random_blob(token);
    }
    // Only symbols that are unusual in identifiers, paths and Markdown count.
    // Dashes, dots, slashes and backticks appear in ticket ids, hostnames and
    // formatting, so they never make a token look like a password.
    let symbols = token
        .chars()
        .filter(|value| PASSWORD_SYMBOLS.contains(*value))
        .collect::<BTreeSet<_>>();
    let mixed_case = token.chars().any(char::is_uppercase) && token.chars().any(char::is_lowercase);
    if strict {
        symbols.len() >= 2
    } else {
        // A value that directly follows a credential label only needs one
        // unusual signal; "Tb1234" after "şifresi:" is a password.
        !symbols.is_empty() || mixed_case || is_random_blob(token)
    }
}

/// Strip prose and code punctuation that wraps a token, so "(AUD-0004)" or
/// `` `value`, `` are judged on their inner text rather than formatting.
fn trim_wrapping(token: &str) -> &str {
    const WRAPPERS: &str = "`\"'*_()[]{}<>.,;:!?";
    token.trim_matches(|value: char| WRAPPERS.contains(value))
}

fn looks_like_uuid(token: &str) -> bool {
    let groups = token
        .split('-')
        .map(|group| group.chars().count())
        .collect::<Vec<_>>();
    groups == [8, 4, 4, 4, 12]
        && token
            .chars()
            .all(|value| value.is_ascii_hexdigit() || value == '-')
}

/// A 32+ character base64/hex blob that is not a plain hex digest of a common
/// length, which is more likely a key than prose.
fn is_random_blob(token: &str) -> bool {
    let length = token.chars().count();
    if length < 32
        || !token
            .chars()
            .all(|value| value.is_ascii_alphanumeric() || "+/=".contains(value))
    {
        return false;
    }
    let distinct = token.chars().collect::<BTreeSet<_>>().len();
    distinct >= 12
}

/// Split a line into the ASCII runs that can hold a token.
fn tokens(value: &str) -> impl Iterator<Item = &str> {
    value.split(|character: char| {
        character.is_whitespace()
            || matches!(
                character,
                ',' | ';' | '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']' | '{' | '}'
            )
    })
}

fn find_label(folded: &[char]) -> Option<(usize, usize)> {
    for label in LABELS {
        let needle = label.chars().collect::<Vec<_>>();
        let span = needle.len();
        if folded.len() < span {
            continue;
        }
        for start in 0..=folded.len() - span {
            if folded[start..start + span] != needle[..] {
                continue;
            }
            let before = start.checked_sub(1).and_then(|index| folded.get(index));
            let after = folded.get(start + span);
            let boundary =
                |value: Option<&char>| value.is_none_or(|character| !character.is_alphanumeric());
            if boundary(before) && boundary(after) {
                return Some((start, start + span));
            }
        }
    }
    None
}

/// Value that follows a credential label on the same line, if any.
fn value_after(folded: &[char], original: &[char], end: usize) -> Option<String> {
    let mut start = end;
    let is_separator = |value: char| {
        value.is_whitespace() || matches!(value, ':' | '=' | '-' | '>' | '"' | '\'' | ',' | ';')
    };
    while start < folded.len() && is_separator(folded[start]) {
        start += 1;
    }
    let mut stop = start;
    while stop < folded.len() && !is_separator(folded[stop]) {
        stop += 1;
    }
    if start == stop {
        return None;
    }
    Some(original[start..stop].iter().collect())
}

/// True when a PEM body follows the header line: a long base64 line within the
/// next few lines. This separates a real key from prose that names the marker.
fn key_body_follows(lines: &[&str], index: usize) -> bool {
    lines
        .iter()
        .skip(index + 1)
        .take(5)
        .map(|line| line.trim())
        .filter(|line| !line.is_empty())
        .any(|line| {
            line.len() >= 32
                && line
                    .chars()
                    .all(|value| value.is_ascii_alphanumeric() || "+/=".contains(value))
        })
}

fn credential_table(folded: &str) -> bool {
    for line in folded.lines().take(8) {
        let fields = line
            .split([',', ';', '\t', '|'])
            .map(|field| field.trim().trim_matches('"').trim())
            .filter(|field| !field.is_empty())
            .collect::<Vec<_>>();
        if fields.len() < 2 {
            continue;
        }
        let matches = fields
            .iter()
            .filter(|field| TABLE_FIELDS.contains(field))
            .count();
        if matches >= 2 {
            return true;
        }
    }
    false
}

fn has_identity_context(folded: &str) -> bool {
    folded.contains('@')
        || folded.contains("://")
        || LABELS.iter().any(|label| folded.contains(label))
        || folded.contains("kullanici")
}

fn has_url_credentials(line: &str) -> bool {
    let Some((_, rest)) = line.split_once("://") else {
        return false;
    };
    let authority = rest
        .split(|value: char| value.is_whitespace() || matches!(value, '/' | '?' | '#'))
        .next()
        .unwrap_or_default();
    let Some((userinfo, _)) = authority.rsplit_once('@') else {
        return false;
    };
    let Some((user, password)) = userinfo.split_once(':') else {
        return false;
    };
    !user.is_empty() && password.chars().count() >= 3
}

fn is_hex32(value: &str) -> bool {
    value.len() == 32 && value.chars().all(|character| character.is_ascii_hexdigit())
}

/// NTLM challenge/response dumps and secretsdump output use `lm:nt` pairs.
fn is_hash_pair(token: &str) -> bool {
    let fields = token.split(':').collect::<Vec<_>>();
    fields
        .windows(2)
        .any(|pair| is_hex32(pair[0]) && is_hex32(pair[1]))
}

fn is_crypt_hash(token: &str) -> bool {
    [
        "$1$", "$2a$", "$2b$", "$2y$", "$5$", "$6$", "$argon2", "$y$", "$pbkdf2",
    ]
    .iter()
    .any(|prefix| token.starts_with(prefix))
}

fn is_cloud_token(token: &str) -> bool {
    [
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "sk_live_",
        "rk_live_",
        "sk-ant-",
    ]
    .iter()
    .any(|prefix| token.starts_with(prefix))
}

/// Detect credential material in one text segment. Best-effort and bounded:
/// at most `max_lines` lines, no unbounded backtracking and no retained values.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn detect(text: &str) -> Vec<SecretHit> {
    detect_mode(text, false)
}

/// Detect credential material, optionally for a source-code file.
pub(crate) fn detect_mode(text: &str, code: bool) -> Vec<SecretHit> {
    const MAX_LINES: usize = 8192;
    let mut hits: Vec<SecretHit> = Vec::new();
    let mut push = |hit: SecretHit| {
        if !hits.iter().any(|known| known.marker == hit.marker) {
            hits.push(hit);
        }
    };
    let folded_all = fold(text);
    let table = credential_table(&folded_all);
    if table {
        push(CREDENTIAL_TABLE);
    }
    let context = has_identity_context(&folded_all);
    let lines = text.lines().take(MAX_LINES).collect::<Vec<_>>();
    // A short note file is a typical place to paste a single password, while a
    // large file needs an identity context before a bare token is reported.
    let short_note = lines.iter().filter(|line| !line.trim().is_empty()).count() <= 4;
    for (index, line) in lines.iter().enumerate() {
        let original = line.chars().collect::<Vec<_>>();
        let folded = original
            .iter()
            .map(|value| fold_char(*value))
            .collect::<Vec<_>>();
        let folded_line = folded.iter().collect::<String>();
        let table_row = table && line.contains(',');
        let trimmed_start = folded_line
            .find(|value: char| !value.is_whitespace())
            .unwrap_or(folded_line.len());
        // A private key body is unambiguous; a documentation mention such as
        // "`-----BEGIN … PRIVATE KEY-----`" still needs an actual key body.
        if folded_line.contains("-----begin")
            && folded_line.contains("private key-----")
            && !folded_line.contains('\u{2026}')
            && !folded_line.contains("...")
            && key_body_follows(&lines, index)
        {
            push(PRIVATE_KEY_BLOCK);
        }
        if has_url_credentials(line) {
            push(URL_CREDENTIALS);
        }
        if (folded_line.contains("connectionstring") || folded_line.contains("jdbc:"))
            && folded_line.contains('=')
        {
            push(CONNECTION_STRING);
        }
        if let Some((_, end)) = find_label(&folded) {
            if code {
                // In code only a quoted literal counts; `token = getToken()`
                // is an expression, not a secret.
                if quoted_literal(&original, &folded, end)
                    .is_some_and(|value| secretish(&value, false))
                {
                    push(LABELED_PASSWORD);
                }
            } else {
                let value = value_after(&folded, &original, end);
                if value
                    .as_deref()
                    .is_some_and(|value| secretish(value, false))
                {
                    push(LABELED_PASSWORD);
                } else {
                    // A label often introduces the value on the next line, for
                    // example "domain şifrem" then the credentials. Only a
                    // short value-like line counts, so a sentence that merely
                    // mentions a label does not borrow a secret from the code
                    // below it.
                    let following = lines
                        .iter()
                        .skip(index + 1)
                        .take(6)
                        .map(|value| value.trim())
                        .filter(|value| !value.is_empty())
                        .take(3);
                    for next in following {
                        let tokens = next.split_whitespace().collect::<Vec<_>>();
                        if tokens.len() <= 4
                            && tokens
                                .iter()
                                .any(|token| secretish(trim_wrapping(token), false))
                        {
                            push(LABELED_PASSWORD);
                            break;
                        }
                    }
                }
            }
        }
        for token in tokens(line) {
            if token.is_empty() {
                continue;
            }
            let folded_token = fold(token);
            if token.starts_with("-----BEGIN") || folded_token.contains("-----begin") {
                continue;
            }
            if is_hash_pair(token) {
                push(PASSWORD_HASH);
            }
            if is_crypt_hash(&folded_token) {
                push(PASSWORD_HASH);
            }
            if folded_token.starts_with("$itunes_backup$")
                || folded_token.starts_with("itunes_backup$")
            {
                push(ITUNES_HASH);
            }
            if matches!(token.get(..4), Some("AKIA" | "ASIA" | "AGPA" | "AIDA"))
                && token.len() == 20
                && token[4..]
                    .chars()
                    .all(|value| value.is_ascii_alphanumeric())
            {
                push(AWS_ACCESS_KEY_ID);
            }
            if table_row
                && token.len() == 20
                && token
                    .chars()
                    .all(|value| value.is_ascii_uppercase() || value.is_ascii_digit())
                && token.chars().any(|value| value.is_ascii_digit())
            {
                push(AWS_ACCESS_KEY_ID);
            }
            if is_cloud_token(&folded_token)
                || (folded_token.starts_with("sk-") && token.len() > 24)
            {
                push(CLOUD_TOKEN);
            }
            if folded_token.starts_with("eyj")
                && folded_token.matches('.').count() == 2
                && token.len() >= 40
            {
                push(JWT);
            }
        }
        // A pasted password is often one token on its own line or the last
        // token of a note. Require a long, high-symbol value plus an identity
        // context in the file so ordinary prose is not reported.
        let trimmed = line.trim();
        if !code && trimmed_start < folded_line.len() {
            let whole_line = !trimmed.chars().any(char::is_whitespace) && (context || short_note);
            let candidate = if whole_line {
                Some(trimmed)
            } else if context {
                trimmed.split_whitespace().last()
            } else {
                None
            };
            if let Some(candidate) = candidate.map(trim_wrapping)
                && candidate.chars().count() >= 10
                && secretish(candidate, true)
            {
                push(UNLABELED_PASSWORD);
            }
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    fn markers(text: &str) -> Vec<&'static str> {
        detect(text).into_iter().map(|hit| hit.marker).collect()
    }

    #[test]
    fn english_labeled_password_is_detected_without_retaining_the_value() {
        let hits = detect("username mustafa\npassword  lw6mUXs+{a9do(x-}&;V)'+2pBb[P--");
        assert!(hits.iter().any(|hit| hit.marker == "labeled_password"));
        assert!(hits.iter().any(|hit| hit.category == "credential_store"));
        assert!(hits.iter().all(|hit| !hit.marker.contains("lw6m")));
    }

    #[test]
    fn turkish_filenames_and_labels_are_folded() {
        assert_eq!(fold("Şifre"), "sifre");
        assert_eq!(fold("PAROLA"), "parola");
        assert!(markers("hotspot şifresi: Tb1234").contains(&"labeled_password"));
        assert!(
            markers("domain şifrem kullanıcı adım\n\nyon.tayfun.bas\nT4yfn**2025736267.")
                .contains(&"labeled_password")
        );
    }

    #[test]
    fn credential_table_headers_are_detected() {
        let hits = detect(
            "User Name,Access Key Id,Secret Access Key\n\"hwc18513573\",9TGM9HFNE0UUBZENWSPU,aizjbrG6d269uLDH9d2YsoinGVYbIc6wIyJ2neZU",
        );
        assert!(hits.iter().any(|hit| hit.marker == "credential_table"));
        assert!(hits.iter().any(|hit| hit.marker == "aws_access_key_id"));
    }

    #[test]
    fn hashes_tokens_and_private_keys_have_stable_markers() {
        assert!(markers("$itunes_backup$*10*CAE0CDC879C08321E5F9A6B4318F6B5B3CB64766AC8C70E2D7C734E6F2BEC110E03501C79B1E99B3").contains(&"itunes_backup_hash"));
        assert!(markers("Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::").contains(&"password_hash"));
        assert!(markers(
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234567890abcdefghijklmnopqrstuvwxyz\n-----END RSA PRIVATE KEY-----"
        )
        .contains(&"private_key_block"));
        // A documentation mention of the marker is not a key.
        assert!(
            !markers("`-----BEGIN … PRIVATE KEY-----` blocks are redacted")
                .contains(&"private_key_block")
        );
        assert!(!markers("-----BEGIN RSA PRIVATE KEY-----").contains(&"private_key_block"));
        assert!(markers("token: ghp_0123456789abcdefghijklmnopqrstuvwx").contains(&"cloud_token"));
        assert!(markers("url: https://admin:s3cr3t@example.test/api").contains(&"url_credentials"));
        assert!(
            markers("Server=tcp:db;User Id=app;Password=S3cr3t!Pass").contains(&"labeled_password")
        );
    }

    #[test]
    fn ordinary_prose_and_binary_prefixes_are_not_reported() {
        assert!(
            markers(
                "Meeting notes for the release train.\nSee the password policy page for details."
            )
            .is_empty()
        );
        assert!(markers("server 10.100.100.141\nhttps://example.test/docs").is_empty());
        assert!(text_prefix(b"\x00\x01binary").is_none());
        assert_eq!(text_prefix(b"plain text").unwrap(), "plain text");
    }

    #[test]
    fn standalone_password_is_bounded_by_context_or_a_short_note() {
        // A one line note holding only the secret is a pasted password.
        assert!(markers("]zh)Kc1g$.iszn$w1").contains(&"unlabeled_password"));
        assert!(markers("admin@example.test\n]zh)Kc1g$.iszn$w1").contains(&"unlabeled_password"));
        // A larger file needs an identity context before a bare token counts.
        let prose = (0..20)
            .map(|index| format!("line {index} of the runbook"))
            .chain(["^-\\d{2,4}-\\w+$".to_string()])
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!markers(&prose).contains(&"unlabeled_password"));
    }

    #[test]
    fn detection_is_bounded_and_duplicate_free() {
        let text = "password=Abcd1234!\n".repeat(20_000);
        let hits = detect(&text);
        assert_eq!(
            hits.iter()
                .filter(|hit| hit.marker == "labeled_password")
                .count(),
            1
        );
    }
}

#[cfg(test)]
mod code_tests {
    use super::*;

    #[test]
    fn source_code_mentions_are_not_credentials_but_literals_are() {
        // Identifier use in code is not a secret.
        assert!(
            !detect_mode("const token = getToken();", true)
                .iter()
                .any(|hit| hit.marker == "labeled_password")
        );
        assert!(
            !detect_mode("// rotate the secret scan policy", true)
                .iter()
                .any(|hit| hit.marker == "labeled_password")
        );
        // A hardcoded literal is a real finding.
        assert!(
            detect_mode("const password = \"Sup3r!Passw0rd\";", true)
                .iter()
                .any(|hit| hit.marker == "labeled_password")
        );
        // A bare token line in code is never a pasted password.
        assert!(detect_mode("let x = 1;\nT4yfn**2025736267.", true).is_empty());
    }

    #[test]
    fn a_label_followed_by_prose_does_not_borrow_the_next_code_line() {
        assert!(
            !detect("skip \"secret scan (gitleaks)\" \"not installed\"\ngitleaks --version")
                .iter()
                .any(|hit| hit.marker == "labeled_password")
        );
    }
}
