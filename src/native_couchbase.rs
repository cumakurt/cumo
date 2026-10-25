// SPDX-License-Identifier: AGPL-3.0-only
//! Selected cluster/node advertisements; never buckets, data, credentials or returned endpoints.
use crate::{native_wire::Error, protocol_checks::ResultRow};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
type Details = BTreeMap<String, Vec<String>>;
pub fn selected(path: &str) -> bool {
    matches!(
        path.split('?').next().unwrap_or(path),
        "/pools" | "/pools/default"
    )
}
pub fn advertised(server: &str) -> bool {
    ["Couchbase Server", "Membase Server"]
        .into_iter()
        .any(|prefix| {
            server
                .strip_prefix(prefix)
                .is_some_and(|tail| tail.is_empty() || tail.starts_with(['/', ' ']))
        })
}
fn string(value: &Value, limit: usize) -> Result<&str, Error> {
    value
        .as_str()
        .filter(|value| {
            !value.is_empty() && value.len() <= limit && !value.chars().any(char::is_control)
        })
        .ok_or(Error::InvalidResponse)
}
fn version(value: &Value) -> Result<&str, Error> {
    let value = string(value, 128)?;
    if !value.as_bytes()[0].is_ascii_digit()
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'+' | b'_'))
    {
        return Err(Error::InvalidResponse);
    }
    Ok(value)
}
fn number(value: &Value) -> Result<u64, Error> {
    if let Some(number) = value.as_u64() {
        return Ok(number);
    }
    let value = string(value, 20)?;
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Error::InvalidResponse);
    }
    value.parse().map_err(|_| Error::InvalidResponse)
}
fn pools(value: &Value) -> Result<Details, Error> {
    let root = value.as_object().ok_or(Error::InvalidResponse)?;
    let implementation = version(
        root.get("implementationVersion")
            .ok_or(Error::InvalidResponse)?,
    )?;
    let components = root
        .get("componentsVersion")
        .and_then(Value::as_object)
        .ok_or(Error::InvalidResponse)?;
    version(components.get("ns_server").ok_or(Error::InvalidResponse)?)?;
    let pools = root
        .get("pools")
        .and_then(Value::as_array)
        .filter(|values| values.len() <= 32)
        .ok_or(Error::InvalidResponse)?;
    let mut seen = BTreeSet::new();
    for pool in pools {
        let name = string(pool.get("name").ok_or(Error::InvalidResponse)?, 128)?;
        if !seen.insert(name) {
            return Err(Error::InvalidResponse);
        }
    }
    let mut versions = Vec::new();
    for name in ["ns_server", "kernel", "mnesia", "stdlib", "os_mon", "sasl"] {
        if let Some(value) = components.get(name) {
            versions.push(format!("{name}: {}", version(value)?));
        }
    }
    Ok(Details::from([
        (
            "Implementation version advertisement".into(),
            vec![implementation.into()],
        ),
        ("Selected component version advertisements".into(), versions),
        (
            "Advertised visible pool count".into(),
            vec![pools.len().to_string()],
        ),
        (
            "Default pool advertised".into(),
            vec![seen.contains("default").to_string()],
        ),
    ]))
}
fn nodes(value: &Value) -> Result<Details, Error> {
    let nodes = value
        .get("nodes")
        .and_then(Value::as_array)
        .ok_or(Error::InvalidResponse)?;
    let mut details = Details::new();
    let mut seen = BTreeSet::new();
    let mut count = 0;
    let mut notes = Vec::new();
    for node in nodes {
        let result: Result<(), Error> = (|| {
            if count >= 64 {
                return Err(Error::ByteLimit);
            }
            let hostname = string(node.get("hostname").ok_or(Error::InvalidResponse)?, 280)?;
            let identity = crate::targets::Target::parse(&format!("http://{hostname}"))
                .map_err(|_| Error::InvalidResponse)?;
            if identity.path != "/" || !hostname.contains(':') || !seen.insert(identity.key()) {
                return Err(Error::InvalidResponse);
            }
            let software = version(node.get("version").ok_or(Error::InvalidResponse)?)?;
            let platform = string(node.get("os").ok_or(Error::InvalidResponse)?, 128)?;
            let status = string(node.get("status").ok_or(Error::InvalidResponse)?, 32)?;
            if !status
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
            {
                return Err(Error::InvalidResponse);
            }
            let index = count + 1;
            if count < 16 {
                for (key, field) in [
                    ("Node identity advertisements", hostname),
                    ("Node version advertisements", software),
                    ("Node platform advertisements", platform),
                    ("Node status advertisements", status),
                ] {
                    details
                        .entry(key.into())
                        .or_default()
                        .push(format!("#{index} {field}"));
                }
                for (field, label) in [
                    ("uptime", "Node uptime advertisements"),
                    ("memoryTotal", "Node memory advertisements"),
                    ("memoryFree", "Node memory advertisements"),
                ] {
                    if let Some(value) = node.get(field) {
                        match number(value) {
                            Ok(value) => details
                                .entry(label.into())
                                .or_default()
                                .push(format!("#{index} {field}: {value}")),
                            Err(_) => notes.push(format!(
                                "#{index} {field} not assessed: unsupported numeric advertisement"
                            )),
                        }
                    }
                }
                if let Some(roles) = node.get("services") {
                    if let Some(roles) = roles.as_array().filter(|roles| roles.len() <= 16) {
                        let values = roles
                            .iter()
                            .map(|role| {
                                string(role, 24).and_then(|value| {
                                    if value.bytes().all(|byte| {
                                        byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
                                    }) {
                                        Ok(value)
                                    } else {
                                        Err(Error::InvalidResponse)
                                    }
                                })
                            })
                            .collect::<Result<BTreeSet<_>, _>>();
                        match values {
                            Ok(roles) => {
                                details
                                    .entry("Node role advertisements".into())
                                    .or_default()
                                    .push(format!(
                                        "#{index} {}",
                                        roles.into_iter().collect::<Vec<_>>().join(", ")
                                    ));
                            }
                            Err(_) => notes
                                .push(format!("#{index} roles not assessed: unsupported tokens")),
                        }
                    } else {
                        notes.push(format!("#{index} roles not assessed: unsupported list"));
                    }
                }
            }
            count += 1;
            Ok(())
        })();
        if let Err(error) = result {
            notes.push(format!(
                "Remaining nodes not assessed: {}; completed node advertisements retained",
                error.reason()
            ));
            break;
        }
    }
    if count == 0 && !nodes.is_empty() {
        return Err(Error::InvalidResponse);
    }
    details.insert("Validated node count".into(), vec![count.to_string()]);
    if !notes.is_empty() {
        details.insert("Node optional/remaining assessment".into(), notes);
    }
    Ok(details)
}
pub fn unavailable() -> ResultRow {
    ResultRow { id: "native-couchbase-http-info".into(), title: "Couchbase cluster and node advertisements".into(), status: "not_assessed".into(), severity: "info".into(), details: Details::new(),
        evidence: "Pinned selected JSON cluster/node metadata uses only fixed /pools and /pools/default paths; explicit URL scope/query is preserved and only a bare-host root profile may queue the fixed node stage. Complete status/MIME/schema, bounded unique JSON fields and typed node identities/version/platform/status are required. Shared JSON limits reject duplicate keys, excessive nesting/items and trailing input. Completed root/node advertisements survive later failures or unsupported records. First 16 of at most 64 nodes are displayed; optional invalid fields remain explicit. Pool/controller/streaming/service URIs, cluster UUIDs, OTP identities, authentication flags, passwords, bucket/configuration/data and unrequested properties are discarded. No returned endpoint, stream, bucket, query, credentials or state-changing controller is used. Platform/kernel/uptime values remain software/component advertisements, not installed OS, system uptime, effective access, patch state or CVE proof".into(), recommendation: "Review intended management metadata access and independently validate cluster identity, authorization and patch state".into() }
}
pub fn permits_nodes(row: &ResultRow) -> bool {
    row.details
        .get("Default pool advertised")
        .is_some_and(|values| values == &["true"])
}
pub fn update(
    row: &mut ResultRow,
    path: &str,
    status: u16,
    mime: Option<&str>,
    server: Option<&str>,
    body: &[u8],
) {
    let root_path = path.split('?').next() == Some("/pools");
    let scope = if root_path { "Cluster" } else { "Node" };
    let known = row
        .details
        .contains_key("Implementation version advertisement");
    let parsed = if status == 200
        && mime.is_some_and(|mime| {
            mime.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/json")
        }) {
        crate::native_json::parse(body)
            .ok_or(Error::InvalidResponse)
            .and_then(|value| {
                if root_path {
                    pools(&value)
                } else if known || server.is_some_and(advertised) {
                    nodes(&value)
                } else {
                    Err(Error::InvalidResponse)
                }
            })
    } else {
        Err(Error::InvalidResponse)
    };
    match parsed {
        Ok(details) => {
            row.details.remove(&format!("{scope} assessment"));
            row.details.extend(details);
            row.status = "observed".into();
        }
        Err(_) => {
            row.details.insert(format!("{scope} assessment"), vec![format!("Not assessed: HTTP {status}; unavailable/denied, incomplete or unsupported metadata; prior observations retained; no empty inventory or security inference")]);
        }
    }
    row.details.entry("Coverage".into()).or_default().push(if root_path {
        "Selected cluster profile only: at most 32 visible pools, six selected component versions; unknown/hidden pools and access policy remain unassessed; component kernel is not the operating-system kernel".into()
    } else {
        "Selected node profile only: at most 64 validated nodes, first 16 displayed; later unsupported/hidden nodes and optional fields remain unassessed; uptime is a server advertisement, not measured system uptime".into()
    });
}
#[cfg(test)]
#[path = "native_couchbase_tests.rs"]
mod tests;
