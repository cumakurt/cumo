// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit single-account management inventory. Returned addresses are display data only.
use crate::{
    auth::AuditConfig,
    native_wire::{Endpoint, Error, Session},
    native_xml::{self, Element},
    protocol_checks::ResultRow,
};
use std::time::{Duration, Instant};
const ID: &str = "native-omp2-enum-targets";
const TITLE: &str = "Management configured target advertisements";

pub fn selected(port: u16, service: &str) -> bool {
    port == 9390
        || matches!(
            service.trim().to_ascii_lowercase().as_str(),
            "omp" | "omp2" | "gmp" | "openvas" | "openvas-manager"
        )
}
/// The advanced inventory switch selects this protocol independently of generic audit protocols.
pub fn validate_audit(audit: &AuditConfig) -> Result<(), String> {
    if !audit.enabled
        || audit.factory_defaults
        || audit.dictionary_source != "custom"
        || audit.max_attempts == 0
        || audit.usernames.len() != 1
        || audit.passwords.len() != 1
    {
        return Err("Management target inventory requires an enabled custom audit with factory defaults disabled and exactly one explicit username/password pair".into());
    }
    if audit.omp_ca_certificates.len() > 65536
        || (!audit.omp_ca_certificates.is_empty()
            && crate::tls::validate_ca_certificates(&audit.omp_ca_certificates).is_err())
    {
        return Err("Invalid management inventory public TLS roots".into());
    }
    if audit.usernames[0].is_empty()
        || [&audit.usernames[0], &audit.passwords[0]]
            .iter()
            .any(|value| value.len() > 256 || value.chars().any(char::is_control))
    {
        return Err("Management inventory credentials must have a nonempty username, at most 256 bytes per field and no control characters".into());
    }
    Ok(())
}
fn credentials(audit: &AuditConfig) -> Option<(&str, &str)> {
    validate_audit(audit).ok()?;
    Some((&audit.usernames[0], &audit.passwords[0]))
}
fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
/// XML has no length prefix. Stop at the root end, respecting quoted tag delimiters;
/// the shared parser then validates names, hierarchy, entities and resource limits.
fn response(session: &mut Session<'_>) -> Result<Element, Error> {
    let mut bytes = Vec::new();
    let mut depth = 0usize;
    let mut started = false;
    loop {
        let byte = session.exact(1)?[0];
        bytes.push(byte);
        if bytes.len() > 32768 {
            return Err(Error::ByteLimit);
        }
        if byte != b'<' {
            continue;
        }
        let start = bytes.len() - 1;
        let mut quote = None;
        loop {
            let byte = session.exact(1)?[0];
            bytes.push(byte);
            if bytes.len() > 32768 || bytes.len() - start > 4096 {
                return Err(Error::ByteLimit);
            }
            if let Some(delimiter) = quote {
                if byte == delimiter {
                    quote = None;
                }
            } else if byte == b'\'' || byte == b'"' {
                quote = Some(byte);
            } else if byte == b'>' {
                break;
            }
        }
        let tag = &bytes[start..];
        if tag.starts_with(b"<!") {
            return Err(Error::InvalidResponse);
        }
        if tag.starts_with(b"<?") {
            if started {
                return Err(Error::InvalidResponse);
            }
            continue;
        }
        if tag.starts_with(b"</") {
            depth = depth.checked_sub(1).ok_or(Error::InvalidResponse)?;
        } else {
            started = true;
            if !tag.ends_with(b"/>") {
                depth += 1;
            }
            if depth > 32 {
                return Err(Error::InvalidResponse);
            }
        }
        if started && depth == 0 {
            let root = native_xml::parse(&bytes).ok_or(Error::InvalidResponse)?;
            session.expect_quiet(Duration::from_millis(10))?;
            return Ok(root);
        }
    }
}
fn status(root: &Element, name: &str) -> Result<u16, Error> {
    if !root.uri.is_empty() || root.name != name || !root.text.trim().is_empty() {
        return Err(Error::InvalidResponse);
    }
    let value = root
        .attributes
        .get(&(String::new(), "status".into()))
        .ok_or(Error::InvalidResponse)?;
    if value.len() != 3 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidResponse);
    }
    value.parse().map_err(|_| Error::InvalidResponse)
}
fn advertisement(node: &Element, name: &str, secrets: (&str, &str)) -> Result<String, Error> {
    let raw = node
        .child("", name)
        .and_then(Element::scalar)
        .ok_or(Error::InvalidResponse)?;
    if raw.len() > 512 || raw.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    let mut value = raw.to_owned();
    for secret in [secrets.0, secrets.1] {
        if !secret.is_empty() {
            value = value.replace(secret, "[redacted]");
        }
    }
    if value.len() > 512 {
        return Err(Error::ByteLimit);
    }
    Ok(value)
}
fn inventory(
    session: &mut Session<'_>,
    secrets: (&str, &str),
    row: &mut ResultRow,
) -> Result<(), Error> {
    let mut request = format!(
        "<authenticate><credentials><username>{}</username><password>{}</password></credentials></authenticate>",
        escape(secrets.0),
        escape(secrets.1)
    );
    let sent = session.send(request.as_bytes());
    request.clear();
    sent?;
    let authenticated = response(session)?;
    let code = status(&authenticated, "authenticate_response")?;
    row.details.insert(
        "Authentication response status".into(),
        vec![code.to_string()],
    );
    if code != 200 {
        return Ok(());
    }
    session.send(b"<get_targets/>")?;
    let root = response(session)?;
    let code = status(&root, "get_targets_response")?;
    row.details
        .insert("Target response status".into(), vec![code.to_string()]);
    if code != 200 {
        return Ok(());
    }
    let targets: Vec<_> = root
        .children
        .iter()
        .filter(|n| n.uri.is_empty() && n.name == "target")
        .collect();
    if targets.len() > 128 {
        return Err(Error::ByteLimit);
    }
    let mut names = Vec::new();
    let mut hosts = Vec::new();
    for target in &targets {
        names.push(advertisement(target, "name", secrets)?);
        hosts.push(advertisement(target, "hosts", secrets)?);
    }
    row.details
        .insert("Configured target name advertisements".into(), names);
    row.details
        .insert("Configured target host advertisements".into(), hosts);
    row.details.insert(
        "Returned target count".into(),
        vec![targets.len().to_string()],
    );
    row.status = "observed".into();
    Ok(())
}
pub fn run(
    endpoint: Endpoint<'_>,
    audit: &AuditConfig,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let mut row = crate::native_wire::failed(ID, TITLE, Error::InvalidResponse);
    row.evidence = "One explicit account and one read-only get_targets command on the same pinned TLS session after a validated status-200 authentication response. Configured names/hosts are unverified advertisements only; no returned address is resolved, contacted or enqueued. Response/XML/display bounds apply; UUIDs, credential references, credentials and raw XML are discarded. TLS certificate chain and selected host identity are verified using system or explicitly supplied public roots before credentials are sent. Visible targets are account-scoped; pagination/completeness, host existence, scan authorization and vulnerability are not established".into();
    row.recommendation = "Verify the manager identity and account scope independently; review intentional configured-target metadata exposure".into();
    row.details.insert(
        "Coverage".into(),
        vec!["One bounded visible response; no pagination or target follow-up".into()],
    );
    if !endpoint.tls || !endpoint.is_unicast() {
        row.details.insert(
            "Assessment".into(),
            vec![
                "A selected unicast TLS endpoint is required; no plaintext credential fallback"
                    .into(),
            ],
        );
        return vec![row];
    }
    let Some(secrets) = credentials(audit) else {
        row.details.insert(
            "Assessment".into(),
            vec!["One explicitly configured custom OMP/GMP account is required".into()],
        );
        return vec![row];
    };
    let result = Session::connect_verified(
        endpoint,
        &audit.omp_ca_certificates,
        Instant::now() + timeout.min(Duration::from_secs(15)),
        active,
    )
    .and_then(|mut session| inventory(&mut session, secrets, &mut row));
    if let Err(error) = result {
        row.status = "not_assessed".into();
        row.details
            .insert("Assessment".into(), vec![error.reason().into()]);
    }
    vec![row]
}
#[cfg(test)]
#[path = "native_omp_targets_tests.rs"]
mod tests;
