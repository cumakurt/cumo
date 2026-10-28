// SPDX-License-Identifier: AGPL-3.0-only
//! Tolerant Cumo JSON import normalization. Proprietary binary formats remain unsupported.
use serde_json::{Map, Value};

/// Normalize a document before task import. Accepts version 1 objects and bare task arrays.
pub fn normalize_cumo_import(value: &mut Value) -> Result<(), String> {
    if value.is_null() {
        return Err("Import document is empty".into());
    }
    if let Some(bytes) = value.as_str() {
        let _ = bytes;
        return Err(
            "Import requires Cumo JSON format version 1 (object or task array); proprietary binary or non-Cumo task files are not supported"
                .into(),
        );
    }
    if let Value::Array(tasks) = value {
        let mut wrapped = Map::new();
        wrapped.insert("version".into(), Value::from(1));
        wrapped.insert("tasks".into(), Value::Array(tasks.clone()));
        *value = Value::Object(wrapped);
    }
    let object = value
        .as_object_mut()
        .ok_or("Import requires a JSON object or task array")?;
    match object.get("version") {
        None => {
            if object.contains_key("tasks") {
                object.insert("version".into(), Value::from(1));
            } else {
                return Err(
                    "Import requires Cumo JSON format version 1; proprietary non-Cumo task files are not supported"
                        .into(),
                );
            }
        }
        Some(Value::Number(n)) if n.as_u64() == Some(1) => {}
        Some(Value::String(s)) if s.trim() == "1" => {
            object.insert("version".into(), Value::from(1));
        }
        Some(_) => {
            return Err(
                "Import requires Cumo JSON format version 1; proprietary or newer formats are not supported"
                    .into(),
            );
        }
    }
    if !object.contains_key("tasks") {
        return Err("Import document must contain a tasks array".into());
    }
    if let Some(tasks) = object.get_mut("tasks").and_then(Value::as_array_mut) {
        for task in tasks {
            migrate_task_object(task);
        }
    }
    Ok(())
}

/// Normalize historical synthetic port-zero metadata without treating it as a service.
pub fn migrate_host_observations(document: &mut Value) {
    let Some(tasks) = document.get_mut("tasks").and_then(Value::as_array_mut) else {
        return;
    };
    for task in tasks {
        migrate_host_task(task);
    }
}
fn migrate_host_task(task: &mut Value) {
    let Some(assets) = task.get_mut("assets").and_then(Value::as_array_mut) else {
        return;
    };
    for asset in assets {
        let Some(object) = asset.as_object_mut() else {
            continue;
        };
        let Some(Value::Array(mut services)) = object.remove("services") else {
            continue;
        };
        let mut rows = Vec::new();
        services.retain(|service| {
            let synthetic = service.get("port").and_then(Value::as_u64) == Some(0)
                && matches!(
                    service.get("basis").and_then(Value::as_str),
                    Some("local_broadcast_discovery" | "extended_checks")
                );
            if !synthetic {
                return true;
            }
            let Some(checks) = service
                .pointer("/fingerprint/protocol_checks")
                .and_then(Value::as_array)
            else {
                return true;
            };
            let validated = serde_json::from_value::<Vec<crate::protocol_checks::ResultRow>>(
                Value::Array(checks.clone()),
            )
            .is_ok_and(|checks| crate::protocol_checks::validate(&checks));
            if !validated {
                return true;
            }
            rows.extend(checks.iter().cloned());
            false
        });
        object.insert("services".into(), Value::Array(services));
        if !rows.is_empty() {
            let discovery = object
                .entry("discovery")
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(discovery) = discovery.as_object_mut() {
                let checks = discovery
                    .entry("host_checks")
                    .or_insert_with(|| Value::Array(vec![]));
                if let Some(checks) = checks.as_array_mut() {
                    checks.extend(rows);
                }
            }
        }
    }
}

fn migrate_task_object(task: &mut Value) {
    migrate_host_task(task);
    let Some(object) = task.as_object_mut() else {
        return;
    };
    object
        .entry("network_interface".to_owned())
        .or_insert(Value::String(String::new()));
    object
        .entry("http_proxy".to_owned())
        .or_insert(Value::String(String::new()));
    object
        .entry("append_mode".to_owned())
        .or_insert(Value::Bool(false));
    if let Some(advanced) = object.get_mut("advanced").and_then(Value::as_object_mut) {
        advanced
            .entry("exclude_printers".to_owned())
            .or_insert(Value::Bool(false));
    }
    if let Some(findings) = object.get_mut("findings").and_then(Value::as_array_mut) {
        for finding in findings {
            let Some(finding) = finding.as_object_mut() else {
                continue;
            };
            if finding.get("status").and_then(Value::as_str) == Some("false_positive") {
                finding.insert("status".into(), Value::String("not_applicable".into()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn legacy_host_migration_preserves_malformed_evidence_for_rejection() {
        for checks in [
            json!(false),
            json!([{"id":"fixture","status":"invalid"}]),
            json!([{"id":"fixture","status":"observed","details":{"field":["private\u{0000}value"]}}]),
        ] {
            let service = json!({"port":0,"basis":"extended_checks","fingerprint":{"protocol_checks":checks}});
            let mut document =
                json!({"version":1,"tasks":[{"assets":[{"services":[service.clone()]}]}]});
            migrate_host_observations(&mut document);
            assert_eq!(
                document["tasks"][0]["assets"][0]["services"][0], service,
                "Malformed metadata must remain available to the existing import/load validators"
            );
        }
    }

    #[test]
    fn wraps_bare_task_array_and_fills_defaults() {
        let mut value = json!([{
            "id":"t1","name":"n","targets":"127.0.0.1","exclusions":"","ports":"80",
            "status":"completed","created_at":1,"scheduled_at":0,"finished_at":1,
            "checked":1,"total":1,"assets":[],"findings":[],"assessments":true
        }]);
        normalize_cumo_import(&mut value).unwrap();
        assert_eq!(value["version"], 1);
        assert!(value["tasks"][0]["network_interface"].is_string());
        assert_eq!(value["tasks"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn rejects_non_v1() {
        let mut value = json!({"version":2,"tasks":[]});
        assert!(normalize_cumo_import(&mut value).is_err());
    }
}
