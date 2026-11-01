// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit read-only resource paths. No guess list, login, redirects or extraction.
use crate::{
    native_wire::{Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};
pub fn validate_paths(paths: &[String]) -> Result<(), String> {
    if paths.len() > 8 {
        return Err("Select at most eight explicit HTTP metadata paths".into());
    }
    let mut seen = BTreeSet::new();
    for path in paths {
        let decoded = crate::native_http_context::decode(path)
            .ok_or("HTTP metadata path has invalid encoding")?;
        if path.len() > 256
            || !path.starts_with('/')
            || path.starts_with("//")
            || !path.bytes().all(|b| b.is_ascii_graphic())
            || path.contains(['?', '#', '\\'])
            || decoded.starts_with("//")
            || decoded.contains(['?', '#', '\\'])
            || decoded.split('/').any(|s| matches!(s, "." | ".."))
            || !seen.insert(path)
        {
            return Err("HTTP metadata paths must be unique relative ASCII paths within 256 bytes, without queries, fragments, traversal or backslashes".into());
        }
    }
    Ok(())
}
fn userdir(path: &str) -> bool {
    let Some(user) = path.strip_prefix("/~").map(|s| s.trim_end_matches('/')) else {
        return false;
    };
    !user.is_empty()
        && user.len() <= 32
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}
fn passwd_path(path: &str) -> bool {
    matches!(
        path.rsplit('/').next(),
        Some("passwd" | "passwd.txt" | ".passwd")
    )
}
fn passwd(body: &[u8]) -> Option<String> {
    if body.len() > 16384 {
        return None;
    }
    let body = std::str::from_utf8(body).ok()?;
    let mut users = BTreeSet::new();
    let mut root = false;
    let mut hashes = 0;
    for (index, line) in body.lines().enumerate() {
        let line = line.trim_end_matches('\r');
        if index >= 128 || line.chars().any(char::is_control) {
            return None;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<_> = line.split(':').collect();
        if fields.len() != 7
            || fields[0].is_empty()
            || fields[0].len() > 32
            || !fields[0]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            || !users.insert(fields[0])
            || fields[1].len() > 256
        {
            return None;
        }
        let uid = fields[2];
        let gid = fields[3];
        if uid.is_empty()
            || gid.is_empty()
            || !uid.bytes().chain(gid.bytes()).all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let uid = uid.parse::<u32>().ok()?;
        let gid = gid.parse::<u32>().ok()?;
        if !matches!(fields[1], "" | "x" | "*" | "!" | "!!") {
            if !["$1$", "$5$", "$6$", "$y$"]
                .iter()
                .any(|p| fields[1].starts_with(p))
                || !fields[1]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"$./".contains(&b))
            {
                return None;
            }
            hashes += 1;
        }
        if fields[4].len() > 512
            || fields[5].len() > 512
            || !fields[5].starts_with('/')
            || fields[6].len() > 512
            || (!fields[6].is_empty() && !fields[6].starts_with('/'))
        {
            return None;
        }
        root |= uid == 0 && gid == 0;
    }
    if users.len() < 2 || !root {
        return None;
    }
    Some(format!(
        "{} complete passwd-shaped records; UID/GID zero advertisement present; {hashes} password/hash-shaped fields. Usernames, credential fields, IDs, people, home paths and shells discarded",
        users.len()
    ))
}
fn config_path(path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    let leaf = path.rsplit('/').next().unwrap_or("");
    (leaf.contains("config") || leaf.contains("settings"))
        && [".bak", ".old", ".backup", "~"]
            .iter()
            .any(|suffix| leaf.ends_with(suffix))
}
fn secret_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    [
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "private_key",
        "credential",
    ]
    .iter()
    .any(|name| key.contains(name))
}
fn config(body: &[u8]) -> Option<String> {
    if body.len() > 16384 {
        return None;
    }
    if let Some(serde_json::Value::Object(values)) = crate::native_json::parse(body) {
        if values.len() < 2 || values.len() > 128 {
            return None;
        }
        let secret = values.keys().filter(|key| secret_key(key)).count();
        return Some(format!(
            "JSON object; {} root keys; {secret} credential-related root key names; all names and values discarded",
            values.len()
        ));
    }
    let body = std::str::from_utf8(body).ok()?;
    if body
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
    {
        return None;
    }
    let mut sections = 0;
    let mut fields = 0;
    let mut secret = 0;
    let mut section = String::new();
    let mut seen = BTreeSet::new();
    for (index, line) in body.lines().enumerate() {
        if index >= 256 {
            return None;
        }
        if fields + sections > 128 {
            return None;
        }
        let line = line.trim();
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if name.is_empty()
                || name.len() > 64
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._- ".contains(&b))
            {
                return None;
            }
            sections += 1;
            section = name.to_owned();
            continue;
        }
        let (key, _value) = line.split_once('=')?;
        let key = key.trim();
        if key.is_empty()
            || key.len() > 64
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            || !seen.insert((section.clone(), key.to_owned()))
        {
            return None;
        }
        fields += 1;
        secret += usize::from(secret_key(key));
    }
    if fields + sections > 128 || fields < 2 || (sections == 0 && fields < 3) {
        return None;
    }
    Some(format!(
        "INI-shaped text; {sections} section headers; {fields} key/value records; {secret} credential-related key names; section/key names and all values discarded"
    ))
}
fn word(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}
fn number(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}
fn zip(body: &[u8]) -> Option<String> {
    if body.len() < 22 || body.len() > 32768 || !body.starts_with(b"PK\x03\x04") {
        return None;
    }
    let matches: Vec<_> = (0..=body.len() - 22)
        .filter(|at| {
            body[*at..].starts_with(b"PK\x05\x06")
                && word(body, *at + 20).is_some_and(|size| *at + 22 + size as usize == body.len())
        })
        .collect();
    if matches.len() != 1 {
        return None;
    }
    let end = matches[0];
    if word(body, end + 4)? != 0 || word(body, end + 6)? != 0 {
        return None;
    }
    let count = word(body, end + 10)? as usize;
    if !(1..=128).contains(&count) || word(body, end + 8)? as usize != count {
        return None;
    }
    let start = number(body, end + 16)? as usize;
    let size = number(body, end + 12)? as usize;
    if start.checked_add(size)? != end {
        return None;
    }
    let mut at = start;
    let mut encrypted = 0;
    let mut methods = BTreeSet::new();
    let mut names = BTreeSet::new();
    for _ in 0..count {
        if body.get(at..at + 4)? != b"PK\x01\x02" {
            return None;
        }
        let flags = word(body, at + 8)?;
        let method = word(body, at + 10)?;
        let name = word(body, at + 28)? as usize;
        let extra = word(body, at + 30)? as usize;
        let comment = word(body, at + 32)? as usize;
        if name == 0
            || name > 256
            || extra > 1024
            || comment > 1024
            || word(body, at + 34)? != 0
            || number(body, at + 20)? == u32::MAX
            || number(body, at + 24)? == u32::MAX
        {
            return None;
        }
        let local = number(body, at + 42)? as usize;
        if local.checked_add(30)? > start || body.get(local..local + 4)? != b"PK\x03\x04" {
            return None;
        }
        let local_name = word(body, local + 26)? as usize;
        let local_extra = word(body, local + 28)? as usize;
        if local_name != name
            || local_extra > 1024
            || word(body, local + 6)? != flags
            || word(body, local + 8)? != method
            || body.get(local + 30..local + 30 + local_name)?
                != body.get(at + 46..at + 46 + name)?
        {
            return None;
        }
        let payload = local.checked_add(30 + local_name + local_extra)?;
        if payload.checked_add(number(body, at + 20)? as usize)? > start {
            return None;
        }
        let next = at.checked_add(46 + name + extra + comment)?;
        if next > end || !names.insert(body.get(at + 46..at + 46 + name)?.to_vec()) {
            return None;
        }
        at = next;
        encrypted += usize::from(flags & 1 != 0);
        methods.insert(method);
        if methods.len() > 8 {
            return None;
        }
    }
    if at != end {
        return None;
    }
    Some(format!(
        "Bounded single-disk ZIP central-directory framing; {count} entries; {encrypted} encryption flags; compression method numbers {methods:?}. Names, comments and contents discarded; no decompression, CRC validation, extraction or payload validity claim"
    ))
}
fn base_row(id: &str, title: &str) -> ResultRow {
    ResultRow{id:id.into(),title:title.into(),status:"not_assessed".into(),severity:"info".into(),evidence:"No complete supported selected resource metadata within the configured endpoint budget. Response status alone does not prove file presence, account existence, effective access or a vulnerability".into(),..Default::default()}
}
fn outcome(path: &str, status: Option<u16>) -> String {
    format!(
        "HEAD {path}: {}",
        status
            .map(|s| format!("HTTP {s}"))
            .unwrap_or_else(|| "unavailable/incomplete".into())
    )
}
pub fn run(
    endpoint: Endpoint<'_>,
    paths: &[String],
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if paths.is_empty() {
        return vec![];
    }
    if validate_paths(paths).is_err() {
        return vec![crate::native_wire::failed(
            "native-http-selected-paths",
            "Explicit selected HTTP path response inventory",
            Error::InvalidResponse,
        )];
    }
    let deadline =
        (Instant::now() + Duration::from_secs(2)).min(crate::native_wire::deadline(timeout));
    let mut inventory = base_row(
        "native-http-selected-paths",
        "Explicit selected HTTP path response inventory",
    );
    let mut users = base_row(
        "native-http-userdir-context",
        "Explicit selected user-directory path response context",
    );
    let mut configs = base_row(
        "native-http-config-backup-metadata",
        "Selected backup-suffixed configuration shape",
    );
    let mut backups = base_row(
        "native-http-backup-container-metadata",
        "Selected backup archive container metadata",
    );
    let mut accounts = base_row(
        "native-http-passwd-record-shape",
        "Selected passwd-shaped account metadata exposure",
    );
    let mut methods = base_row(
        "native-http-selected-method-policy",
        "Selected HTTP method response-policy comparison",
    );
    let mut have_methods = false;
    let mut have_accounts = false;
    let mut have_users = false;
    let mut have_configs = false;
    let mut have_backups = false;
    for path in paths {
        let response =
            crate::native_http::selected_resource(endpoint, path, false, deadline, active);
        let status = response.as_ref().ok().map(|r| r.status);
        inventory
            .details
            .entry("Selected response outcomes".into())
            .or_default()
            .push(outcome(path, status));
        if status.is_some() {
            inventory.status = "observed".into();
        }
        if userdir(path) {
            have_users = true;
            users
                .details
                .entry("Configured user-directory response outcomes".into())
                .or_default()
                .push(outcome(path, status));
            if status.is_some() {
                users.status = "observed".into();
            }
        }
        let is_passwd = passwd_path(path);
        have_accounts |= is_passwd;
        if is_passwd {
            accounts
                .details
                .entry("Selected HEAD outcomes".into())
                .or_default()
                .push(outcome(path, status));
        }
        let is_config = config_path(path);
        let is_archive = path.to_ascii_lowercase().ends_with(".zip");
        have_configs |= is_config;
        have_backups |= is_archive;
        if is_config {
            configs
                .details
                .entry("Selected HEAD outcomes".into())
                .or_default()
                .push(outcome(path, status));
        }
        if is_archive {
            backups
                .details
                .entry("Selected HEAD outcomes".into())
                .or_default()
                .push(outcome(path, status));
        }
        if matches!(status, Some(401 | 403)) {
            have_methods = true;
            let response =
                crate::native_http::selected_resource(endpoint, path, true, deadline, active);
            let description = match response {
                Ok(response) => {
                    methods.status = "observed".into();
                    format!(
                        "{path}: HEAD {}; GET {}; {} complete response bytes discarded; {}",
                        status.unwrap(),
                        response.status,
                        response.body.len(),
                        if response.status == 200 && !response.body.is_empty() {
                            "method-dependent response candidate; intended routing or a public error page can behave identically"
                        } else {
                            "no nonempty successful GET counterpart observed in this exchange"
                        }
                    )
                }
                Err(error) => format!(
                    "{path}: HEAD {}; GET not assessed: {}",
                    status.unwrap(),
                    error.reason()
                ),
            };
            methods
                .details
                .entry("Same-path response comparisons".into())
                .or_default()
                .push(description);
            continue;
        }
        if status != Some(200) || (!is_config && !is_archive && !is_passwd) {
            continue;
        }
        let Ok(response) =
            crate::native_http::selected_resource(endpoint, path, true, deadline, active)
        else {
            continue;
        };
        if response.status != 200 {
            continue;
        }
        let mime = response
            .mime
            .as_deref()
            .and_then(|s| s.split(';').next())
            .map(str::trim);
        if is_passwd
            && matches!(mime, Some("text/plain" | "application/octet-stream"))
            && let Some(summary) = passwd(&response.body)
        {
            accounts.status = "risk_indicator".into();
            accounts.severity = "low".into();
            accounts
                .details
                .entry("Selected account metadata paths".into())
                .or_default()
                .push(path.clone());
            accounts
                .details
                .entry("Qualified account-record shape advertisements".into())
                .or_default()
                .push(summary);
        }
        if is_config
            && matches!(
                mime,
                Some("text/plain" | "application/json" | "application/octet-stream")
            )
            && let Some(summary) = config(&response.body)
        {
            configs.status = "risk_indicator".into();
            configs.severity = "low".into();
            configs
                .details
                .entry("Selected configuration paths".into())
                .or_default()
                .push(path.clone());
            configs
                .details
                .entry("Qualified configuration shape advertisements".into())
                .or_default()
                .push(summary);
        }
        if is_archive
            && matches!(
                mime,
                Some(
                    "application/zip" | "application/x-zip-compressed" | "application/octet-stream"
                )
            )
            && let Some(summary) = zip(&response.body)
        {
            backups.status = "risk_indicator".into();
            backups.severity = "low".into();
            backups
                .details
                .entry("Selected archive paths".into())
                .or_default()
                .push(path.clone());
            backups
                .details
                .entry("Qualified archive container advertisements".into())
                .or_default()
                .push(summary);
        }
    }
    inventory.evidence="At most eight explicitly configured relative HTTP paths receive HEAD on the selected pinned endpoint, without a guess list, path mutation, credentials or redirect follow-up. Statuses are response advertisements only; wildcard/catch-all handlers, custom errors, authorization and request semantics can mimic resource presence. No directory crawl, link expansion, user guessing or new target connection".into();
    users.evidence="Only explicitly supplied /~name paths receive HEAD. The response status is retained without a username guess list, login, directory read or returned-location request. A 200, 301, 403 or other status does not establish that a local account or home directory exists; wildcard/catch-all routes and policy responses can behave identically".into();
    configs.evidence="Only explicitly supplied config/settings backup-suffixed paths with complete successful HEAD receive one bounded GET. Strict selected JSON-object/INI structure is summarized as field counts; all section/key names and values are discarded, including credential values. Intended samples/configuration documents can behave identically; filesystem origin, live deployment, usable secrets and a vulnerability are not proved. No filename guessing, path traversal, extraction, write or login".into();
    backups.evidence="Only an explicitly supplied .zip path with a complete successful HEAD receives one bounded GET. Qualified bounded ZIP central-directory metadata is retained without names, comments, contents, decompression, CRC validation or extraction. A publicly intended archive can behave identically; backup ownership, filesystem contents, secret disclosure, valid compressed payloads and exploitability are not established. No filename guessing, crawling, path mutation, write or returned-target fetch".into();
    accounts.evidence="Only explicitly selected passwd/passwd.txt/.passwd paths with successful complete HEAD receive one bounded GET. At least two complete seven-field account-record shapes and a UID/GID zero advertisement are required. Only record and password/hash-shaped field counts are retained; usernames, credential fields, people, IDs, home paths, shells and raw content are discarded. Intended examples can behave identically; current OS account identity, real filesystem origin, usable credentials, access and a vulnerability are not established. No traversal, filename guessing, hash storage/cracking, login or write".into();
    methods.evidence="Only an explicitly selected relative metadata path whose complete unauthenticated HEAD returned 401/403 receives one bounded unauthenticated GET comparison at the same path and pinned endpoint. Both requests use no credentials or cookies and never follow a redirect. Complete response status and byte count are retained; body, headers, cookies, challenges and raw messages are discarded. HEAD 401/403 with a nonempty GET 200 is a method-dependent response candidate, not demonstrated authorization bypass, private-content access or a CVE. Intended method routing, gateway policy, status-only restrictions and public error/catch-all pages may produce the same result. No method override, POST, write, traversal, guessed path, credential retry or returned-target request is sent".into();
    methods.recommendation="Review method policy for the selected route and compare the response with the intended authorization rules and known protected content".into();
    let mut rows = vec![inventory];
    if have_users {
        rows.push(users);
    }
    if have_configs {
        rows.push(configs);
    }
    if have_backups {
        rows.push(backups);
    }
    if have_accounts {
        rows.push(accounts);
    }
    if have_methods {
        rows.push(methods);
    }
    rows
}
#[cfg(test)]
#[path = "native_http_resources_tests.rs"]
mod tests;

#[path = "native_http_workflows.rs"]
mod workflows;
pub use workflows::complete_with_vhosts;
pub(crate) use workflows::passive_checks;
