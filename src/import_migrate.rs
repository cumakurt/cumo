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

fn migrate_task_object(task: &mut Value) {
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
