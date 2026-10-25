// SPDX-License-Identifier: AGPL-3.0-only
//! Read-only HTTP API inventories; response bodies, configuration secrets and data are discarded.
use crate::protocol_checks::ResultRow;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
pub fn paths(port: u16) -> &'static [&'static str] {
    match port {
        2375 | 2376 => &["/version"],
        5984 | 6984 => &["/_stats", "/_all_dbs", "/_config"],
        8098 => &["/stats"],
        _ => &[],
    }
}
pub fn selected(path: &str) -> bool {
    matches!(
        path.split('?').next().unwrap_or(path),
        "/version"
            | "/_stats"
            | "/_all_dbs"
            | "/_config"
            | "/_node/_local/_stats"
            | "/_node/_local/_config"
            | "/stats"
    )
}
pub fn fallback(path: &str, status: u16) -> Option<&'static str> {
    if ![404, 405, 501].contains(&status) {
        return None;
    }
    match path {
        "/_stats" => Some("/_node/_local/_stats"),
        "/_config" => Some("/_node/_local/_config"),
        _ => None,
    }
}
fn bounded(value: &str) -> Result<String, ()> {
    if value.chars().any(char::is_control) {
        return Err(());
    }
    if value.len() <= 380 {
        return Ok(value.into());
    }
    let mut end = 380;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    Ok(format!("{} [truncated]", &value[..end]))
}
fn scalar(value: &Value) -> Result<Option<String>, ()> {
    match value {
        Value::String(value) => Ok(Some(bounded(value)?)),
        Value::Number(value) => Ok(Some(value.to_string())),
        Value::Bool(value) => Ok(Some(value.to_string())),
        _ => Ok(None),
    }
}
fn fields(value: &Value, names: &[&str]) -> Result<Vec<String>, ()> {
    let mut values = Vec::new();
    for path in names {
        let mut item = Some(value);
        for key in path.split('.') {
            item = item.and_then(|value| value.get(key));
        }
        if let Some(text) = item.map(scalar).transpose()?.flatten() {
            values.push(format!("{path} = {text}"));
        }
    }
    Ok(values)
}
fn docker(value: &Value) -> Result<BTreeMap<String, Vec<String>>, ()> {
    for key in ["Version", "GitCommit", "ApiVersion"] {
        if value.get(key).and_then(Value::as_str).is_none() {
            return Err(());
        }
    }
    let mut values = fields(
        value,
        &[
            "Version",
            "ApiVersion",
            "MinAPIVersion",
            "GitCommit",
            "GoVersion",
            "Os",
            "Arch",
            "KernelVersion",
            "BuildTime",
            "Experimental",
            "Platform.Name",
        ],
    )?;
    if let Some(components) = value.get("Components") {
        let components = components.as_array().ok_or(())?;
        if components.len() > 32 {
            return Err(());
        }
        for component in components {
            for field in fields(component, &["Name", "Version"])? {
                values.push(format!("Component {field}"));
            }
        }
    }
    Ok(BTreeMap::from([("Version advertisements".into(), values)]))
}
fn metrics(
    value: &Value,
    path: &str,
    depth: usize,
    values: &mut Vec<String>,
    visited: &mut usize,
) -> Result<(), ()> {
    if depth > 8 || path.len() > 160 || values.len() > 128 || *visited >= 2048 {
        return Err(());
    }
    *visited += 1;
    if let Some(number) = value.as_number() {
        values.push(format!("{path} = {number}"));
    } else if let Some(object) = value.as_object() {
        for (key, value) in object {
            if key.is_empty()
                || key.len() > 80
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            {
                return Err(());
            }
            metrics(value, &format!("{path}.{key}"), depth + 1, values, visited)?;
        }
    }
    if values.len() > 128 {
        return Err(());
    }
    Ok(())
}
fn couch_stats(value: &Value) -> Result<BTreeMap<String, Vec<String>>, ()> {
    if !value.get("couchdb").is_some_and(Value::is_object) {
        return Err(());
    }
    let mut values = Vec::new();
    let mut visited = 0;
    for name in [
        "couchdb",
        "httpd",
        "httpd_request_methods",
        "httpd_status_codes",
    ] {
        if let Some(value) = value.get(name) {
            metrics(value, name, 0, &mut values, &mut visited)?;
        }
    }
    if values.is_empty() {
        return Err(());
    }
    Ok(BTreeMap::from([(
        "Numeric statistics advertisements".into(),
        values,
    )]))
}
fn couch_catalog(value: &Value) -> Result<BTreeMap<String, Vec<String>>, ()> {
    let array = value.as_array().ok_or(())?;
    if array.len() > 128 {
        return Err(());
    }
    let mut names = Vec::new();
    let mut seen = BTreeSet::new();
    for item in array {
        let name = item.as_str().ok_or(())?;
        if name.is_empty() || name.len() > 380 || !seen.insert(name) {
            return Err(());
        }
        names.push(bounded(name)?);
    }
    Ok(BTreeMap::from([("Database names".into(), names)]))
}
fn couch_config(value: &Value) -> Result<BTreeMap<String, Vec<String>>, ()> {
    if !value.get("couchdb").is_some_and(Value::is_object)
        || (!value.get("httpd").is_some_and(Value::is_object)
            && !value.get("chttpd").is_some_and(Value::is_object))
    {
        return Err(());
    }
    let mut details = BTreeMap::new();
    if let Some(admins) = value.get("admins") {
        details.insert(
            "Administrator entry count".into(),
            vec![admins.as_object().ok_or(())?.len().to_string()],
        );
    }
    let mut policy = Vec::new();
    for prefix in ["httpd", "chttpd"] {
        if let Some(required) = value
            .get(prefix)
            .and_then(|value| value.get("require_valid_user"))
        {
            let required = match required {
                Value::Bool(value) => *value,
                Value::String(value) if value == "true" => true,
                Value::String(value) if value == "false" => false,
                _ => return Err(()),
            };
            policy.push(format!("{prefix}.require_valid_user = {required}"));
        }
    }
    details.insert("Advertised authentication policy".into(), policy);
    Ok(details)
}
fn riak(value: &Value) -> Result<BTreeMap<String, Vec<String>>, ()> {
    if value.get("nodename").and_then(Value::as_str).is_none()
        || value
            .get("riak_kv_version")
            .and_then(Value::as_str)
            .is_none()
    {
        return Err(());
    }
    let values = fields(
        value,
        &[
            "nodename",
            "sys_system_architecture",
            "storage_backend",
            "mem_total",
            "crypto_version",
            "skerl_version",
            "os_mon_version",
            "basho_stats_version",
            "lager_version",
            "cluster_info_version",
            "luke_version",
            "sasl_version",
            "sys_driver_version",
            "bitcask_version",
            "riak_search_version",
            "kernel_version",
            "stdlib_version",
            "basho_metrics_version",
            "webmachine_version",
            "public_key_version",
            "riak_core_version",
            "riak_pipe_version",
            "runtime_tools_version",
            "ssl_version",
            "mochiweb_version",
            "erlang_js_version",
            "riak_kv_version",
            "luwak_version",
            "merge_index_version",
            "inets_version",
            "riak_sysmon_version",
        ],
    )?;
    Ok(BTreeMap::from([(
        "Node and component advertisements".into(),
        values,
    )]))
}
pub fn assess(path: &str, status: u16, body: &[u8]) -> Option<ResultRow> {
    type Parser = fn(&Value) -> Result<BTreeMap<String, Vec<String>>, ()>;
    let (id, title, parse): (&str, &str, Parser) = match path.split('?').next().unwrap_or(path) {
        "/version" => (
            "native-docker-version",
            "Container engine API version metadata",
            docker,
        ),
        "/_stats" | "/_node/_local/_stats" => (
            "native-couchdb-stats",
            "CouchDB statistics metadata",
            couch_stats,
        ),
        "/_all_dbs" => (
            "native-couchdb-databases",
            "HTTP database catalog metadata",
            couch_catalog,
        ),
        "/_config" | "/_node/_local/_config" => (
            "native-couchdb-auth-config",
            "CouchDB authentication configuration metadata",
            couch_config,
        ),
        "/stats" => (
            "native-riak-http-info",
            "Riak node and component metadata",
            riak,
        ),
        _ => return None,
    };
    let mut row=ResultRow{id:id.into(),title:title.into(),status:"observed".into(),severity:"info".into(),
        evidence:"Read a pinned, bounded API metadata response without credentials. Returned identities, versions and statistics are advertisements, not independent product/CVE proof. No database contents, writes, configuration changes or returned destinations were followed".into(),
        recommendation:"Review intentional API metadata exposure and independently validate authorization and software applicability".into(),details:BTreeMap::from([("HTTP outcome".into(),vec![status.to_string()])])};
    if [401, 403].contains(&status) {
        row.evidence="The selected API metadata endpoint denied the request; no credentials were sent. This is not an empty catalog or proof of secure application configuration".into();
        return Some(row);
    }
    let details = if status == 200 && body.len() <= 32768 {
        serde_json::from_slice::<Value>(body)
            .ok()
            .and_then(|value| parse(&value).ok())
    } else {
        None
    };
    if let Some(details) = details {
        row.details.extend(details);
    } else {
        row.status = "not_assessed".into();
        row.evidence="The selected API did not return a complete supported metadata schema within the configured status, byte and field limits; no product, empty-catalog or security conclusion was inferred".into();
    }
    Some(row)
}
pub fn unavailable(path: &str) -> Option<ResultRow> {
    let mut row = assess(path, 0, &[])?;
    row.details.remove("HTTP outcome");
    row.evidence="The pinned API request failed, was cancelled or exceeded its budget; no response status, product, empty catalog or security conclusion was inferred".into();
    Some(row)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn api_metadata_requires_expected_schemas_and_does_not_retain_configuration_secrets() {
        let docker = assess(
            "/version",
            200,
            br#"{"Version":"27.3","ApiVersion":"1.47","GitCommit":"abc123","Token":"PRIVATE"}"#,
        )
        .unwrap();
        assert_eq!(docker.status, "observed");
        let config=assess("/_config",200,br#"{"couchdb":{"database_dir":"PRIVATE_PATH"},"httpd":{"require_valid_user":"true"},"admins":{"alice":"PRIVATE_HASH"}}"#).unwrap();
        assert_eq!(config.details["Administrator entry count"], ["1"]);
        assert!(
            !serde_json::to_string(&[docker, config])
                .unwrap()
                .contains("PRIVATE")
        );
        for path in ["/version", "/_stats", "/_all_dbs", "/_config", "/stats"] {
            assert_eq!(
                assess(path, 200, b"<html>login</html>").unwrap().status,
                "not_assessed"
            );
            assert_eq!(assess(path, 404, b"{}").unwrap().status, "not_assessed");
            let denied = assess(path, 403, b"PRIVATE_ERROR").unwrap();
            assert_eq!(denied.status, "observed");
            assert!(!denied.details.contains_key("Database names"));
        }
    }
    #[test]
    fn couchdb_catalog_stats_and_riak_are_bounded_typed_advertisements() {
        let catalog = assess("/_all_dbs", 200, br#"["app","_users"]"#).unwrap();
        assert_eq!(catalog.details["Database names"], ["app", "_users"]);
        assert_eq!(
            assess("/_all_dbs", 200, br#"["a","a"]"#).unwrap().status,
            "not_assessed"
        );
        let stats=assess("/_stats",200,br#"{"couchdb":{"database_reads":{"current":12,"description":"PRIVATE"}},"httpd":{"requests":{"current":15}}}"#).unwrap();
        assert!(
            stats.details["Numeric statistics advertisements"]
                .contains(&"couchdb.database_reads.current = 12".into())
        );
        let riak=assess("/stats",200,br#"{"nodename":"riak@node-a","riak_kv_version":"2.2","private":"PRIVATE","storage_backend":"bitcask"}"#).unwrap();
        assert_eq!(riak.status, "observed");
        assert!(
            !serde_json::to_string(&[stats, riak])
                .unwrap()
                .contains("PRIVATE")
        );
        assert!(crate::protocol_checks::validate(&[catalog]));
        assert_eq!(fallback("/_stats", 404), Some("/_node/_local/_stats"));
        assert_eq!(fallback("/_config", 401), None);
    }
}
