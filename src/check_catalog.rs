// SPDX-License-Identifier: AGPL-3.0-only
//! Inert migration coverage, explicitly separate from executable native checks.
use serde_json::{Value, json};
use std::sync::OnceLock;
fn inventory() -> &'static Value {
    static CATALOG: OnceLock<Value> = OnceLock::new();
    CATALOG.get_or_init(|| {
        serde_json::from_str(include_str!("../resources/native-behavior-inventory.json"))
            .expect("validated embedded behavior inventory")
    })
}
/// Transport classification only; this does not claim execution of inert catalog rows.
pub fn web_check_ids() -> &'static std::collections::BTreeSet<String> {
    static IDS: OnceLock<std::collections::BTreeSet<String>> = OnceLock::new();
    IDS.get_or_init(|| {
        inventory()["behaviors"]
            .as_array()
            .expect("validated inventory array")
            .iter()
            .filter(|row| {
                row["id"]
                    .as_str()
                    .is_some_and(|id| id.starts_with("http-") || id.starts_with("https-"))
                    || row["adapter"]
                        .as_str()
                        .is_some_and(|adapter| adapter.contains("http"))
            })
            .filter_map(|row| {
                row["native_check_id"]
                    .as_str()
                    .filter(|id| !id.is_empty())
                    .map(str::to_owned)
            })
            .collect()
    })
}
pub fn tls_check_ids() -> &'static std::collections::BTreeSet<String> {
    static IDS: OnceLock<std::collections::BTreeSet<String>> = OnceLock::new();
    IDS.get_or_init(|| {
        inventory()["behaviors"]
            .as_array()
            .expect("validated inventory array")
            .iter()
            .filter(|row| {
                row["id"]
                    .as_str()
                    .is_some_and(|id| id.starts_with("ssl-") || id.starts_with("tls-"))
            })
            .filter_map(|row| {
                row["native_check_id"]
                    .as_str()
                    .filter(|id| !id.is_empty())
                    .map(str::to_owned)
            })
            .collect()
    })
}
pub fn snapshot() -> Value {
    let entries = inventory()["behaviors"]
        .as_array()
        .expect("validated inventory array");
    let partial = entries
        .iter()
        .filter(|row| row["coverage"] == "partial")
        .count();
    let complete = entries
        .iter()
        .filter(|row| row["coverage"] == "implemented")
        .count();
    let offline_complete = entries
        .iter()
        .filter(|row| {
            row["coverage"] == "implemented" && row["workflow_kind"] == "target_preparation"
        })
        .count();
    let offline_exports = entries
        .iter()
        .filter(|row| row["coverage"] == "implemented" && row["workflow_kind"] == "offline_export")
        .count();
    json!({"offline_exports":[
        {"id":crate::native_geo_export::BEHAVIOR,"entrypoint":crate::native_geo_export::ENTRYPOINT},
        {"id":crate::native_unittest::BEHAVIOR,"entrypoint":crate::native_unittest::ENTRYPOINT},
    ],"target_preparation_modes":crate::native_target_planner::WORKFLOWS.iter().map(|(id,mode)|json!({"id":id,"mode":mode,"entrypoint":"POST /api/native/prepare-targets"})).collect::<Vec<_>>(),"offline_complete":offline_complete+offline_exports,"target_preparation_complete":offline_complete,"offline_export_complete":offline_exports,"protocol_complete":complete-offline_complete-offline_exports,"execution":"metadata-only","total":entries.len(),"full_parity":0,"native_complete":complete,"partial":partial,"pending":entries.len()-partial-complete,"behaviors":entries,"note":"This inventory cannot be executed. Native complete means a tested bounded protocol assessment or explicitly applied offline preparation/export, not reference CLI compatibility; full_parity is not asserted. Partial/pending entries are never clean scan results."})
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inventory_is_complete_unique_and_never_claims_placeholder_execution() {
        let snapshot = snapshot();
        let rows = snapshot["behaviors"].as_array().unwrap();
        assert_eq!(rows.len(), 619);
        let mut ids = std::collections::BTreeSet::new();
        let mut native_ids = std::collections::BTreeSet::new();
        for row in rows {
            assert!(ids.insert(row["id"].as_str().unwrap()));
            assert!(
                ["implemented", "partial", "pending"].contains(&row["coverage"].as_str().unwrap())
            );
            assert_eq!(row["reference_digest"].as_str().unwrap().len(), 64);
            assert!(!row["limits"].as_str().unwrap().is_empty());
            if row["coverage"] != "pending" {
                assert!(!row["adapter"].as_str().unwrap().is_empty());
            }
            if row["coverage"] == "implemented" && row["workflow_kind"] == "target_preparation" {
                assert_eq!(row["entrypoint"], "POST /api/native/prepare-targets");
                assert_eq!(row["native_check_id"], "");
                assert!(
                    crate::native_target_planner::WORKFLOWS
                        .iter()
                        .any(|(id, mode)| row["id"] == *id && row["preparation_mode"] == *mode)
                );
            } else if row["coverage"] == "implemented" && row["workflow_kind"] == "offline_export" {
                let offline = [
                    (
                        crate::native_geo_export::BEHAVIOR,
                        crate::native_geo_export::ENTRYPOINT,
                    ),
                    (
                        crate::native_unittest::BEHAVIOR,
                        crate::native_unittest::ENTRYPOINT,
                    ),
                ];
                assert!(
                    offline
                        .iter()
                        .any(|(id, entry)| row["id"] == *id && row["entrypoint"] == *entry),
                    "unexpected offline export {}",
                    row["id"]
                );
                assert_eq!(row["native_check_id"], "");
            } else if row["coverage"] == "implemented" {
                assert!(
                    native_ids.insert(row["native_check_id"].as_str().unwrap()),
                    "Shared native checks cannot be counted as distinct completed workflows"
                );
                assert!(
                    row["native_check_id"]
                        .as_str()
                        .unwrap()
                        .starts_with("native-")
                );
            }
        }
        assert_eq!(snapshot["full_parity"], 0);
        assert_eq!(
            snapshot["native_complete"].as_u64().unwrap()
                + snapshot["partial"].as_u64().unwrap()
                + snapshot["pending"].as_u64().unwrap(),
            619
        );
    }
}
