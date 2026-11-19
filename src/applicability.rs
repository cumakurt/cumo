// SPDX-License-Identifier: AGPL-3.0-only
//! Three-valued NVD Boolean applicability. Missing inventory is unknown, never false.
use crate::{
    fingerprint::Fingerprint,
    vuln_intel::{TargetPlatform, VulnerabilityRecord, product_matches, version_match_state},
};
use serde_json::Value;

/// Bind an affected CPE to branches that actually contain it. A sibling OR
/// branch must not satisfy prerequisites for the selected product.
pub(crate) fn bind(root: &Value, affected: &Value) -> Option<Value> {
    if root["negate"] == true {
        return None;
    }
    let mut selected = Vec::new();
    let mut prerequisites = Vec::new();
    for row in root["cpeMatch"].as_array().into_iter().flatten() {
        let leaf = serde_json::json!({"cpeMatch":[row]});
        if row == affected {
            selected.push(leaf.clone());
        }
        prerequisites.push(leaf);
    }
    for key in ["nodes", "children"] {
        for child in root[key].as_array().into_iter().flatten() {
            if let Some(bound) = bind(child, affected) {
                selected.push(bound);
            }
            prerequisites.push(child.clone());
        }
    }
    let branches = match selected.len() {
        0 => return None,
        1 => selected.pop()?,
        _ => serde_json::json!({"operator":"OR","nodes":selected}),
    };
    if root["operator"] != "AND" {
        return Some(branches);
    }
    // With conjunctive siblings, each matching subtree is required in its
    // entirety; at least one path through those subtrees must cover this CPE.
    if prerequisites.iter().any(|node| node == &branches) {
        return Some(root.clone());
    }
    prerequisites.push(branches);
    Some(serde_json::json!({"operator":"AND","nodes":prerequisites}))
}

pub(crate) fn repair_legacy_binding(condition: &Value) -> Option<Value> {
    let nodes = condition["nodes"].as_array()?;
    if condition["operator"] != "AND" || nodes.len() != 2 {
        return None;
    }
    let rows = nodes[1]["cpeMatch"].as_array()?;
    if nodes[1]["operator"] != "OR" || rows.len() != 1 || rows[0]["vulnerable"] != true {
        return None;
    }
    bind(&nodes[0], &rows[0]).filter(|tree| validate(tree).is_ok())
}
pub fn validate(root: &Value) -> Result<(), String> {
    fn node(v: &Value, depth: usize, total: &mut usize) -> Result<(), String> {
        *total += 1;
        if depth > 8 || *total > 128 || !v.is_object() {
            return Err("CPE applicability exceeds its structural bounds".into());
        }
        if v.get("operator")
            .is_some_and(|o| !matches!(o.as_str(), Some("AND" | "OR")))
            || v.get("negate").is_some_and(|n| !n.is_boolean())
        {
            return Err("Invalid CPE Boolean operator".into());
        }
        let mut members = 0;
        for key in ["nodes", "children"] {
            if let Some(children) = v.get(key) {
                let children = children.as_array().ok_or("Invalid CPE child array")?;
                members += children.len();
                for child in children {
                    node(child, depth + 1, total)?;
                }
            }
        }
        if let Some(rows) = v.get("cpeMatch") {
            let rows = rows.as_array().ok_or("Invalid CPE match array")?;
            members += rows.len();
            *total += rows.len();
            for row in rows {
                if !row.get("vulnerable").is_some_and(Value::is_boolean)
                    || !row
                        .get("criteria")
                        .and_then(Value::as_str)
                        .is_some_and(crate::inventory::valid_cpe)
                {
                    return Err("Unsupported CPE applicability criterion".into());
                }
                for k in [
                    "versionStartIncluding",
                    "versionStartExcluding",
                    "versionEndIncluding",
                    "versionEndExcluding",
                ] {
                    if row.get(k).is_some_and(|v| {
                        !v.as_str().is_some_and(|s| {
                            !s.is_empty() && s.len() <= 100 && !s.chars().any(char::is_control)
                        })
                    }) {
                        return Err("Invalid CPE applicability version bound".into());
                    }
                }
            }
        }
        if (members > 1 && v.get("operator").is_none()) || members == 0 || *total > 128 {
            return Err("Empty or oversized CPE applicability".into());
        }
        Ok(())
    }
    node(root, 0, &mut 0)
}
fn criterion(row: &Value, fp: &Fingerprint, inventory_only: bool) -> Option<bool> {
    let cpe = row.get("criteria")?.as_str()?;
    let required: Vec<_> = cpe.split(':').collect();
    let range = VulnerabilityRecord {
        exact_version: (!matches!(required[5], "*" | "-")).then(|| required[5].into()),
        version_start_including: row
            .get("versionStartIncluding")
            .and_then(Value::as_str)
            .map(str::to_owned),
        version_start_excluding: row
            .get("versionStartExcluding")
            .and_then(Value::as_str)
            .map(str::to_owned),
        version_end_including: row
            .get("versionEndIncluding")
            .and_then(Value::as_str)
            .map(str::to_owned),
        version_end_excluding: row
            .get("versionEndExcluding")
            .and_then(Value::as_str)
            .map(str::to_owned),
        ..Default::default()
    };
    let bounded = range.exact_version.is_some()
        || range.version_start_including.is_some()
        || range.version_start_excluding.is_some()
        || range.version_end_including.is_some()
        || range.version_end_excluding.is_some();
    let mut negative = false;
    let mut incomplete_match = false;
    for c in &fp.inventory_cpes {
        if !crate::inventory::valid_cpe(c) {
            continue;
        }
        let observed: Vec<_> = c.split(':').collect();
        if observed[2..5] != required[2..5] {
            continue;
        }
        let mut unknown = false;
        let mut mismatch = false;
        for index in [6, 7, 8, 9, 10, 11, 12] {
            if required[index] != "*" {
                if observed[index] == "*" {
                    unknown = true;
                } else if required[index] != observed[index] {
                    mismatch = true;
                }
            }
        }
        if bounded {
            if matches!(observed[5], "*" | "-") {
                unknown = true;
            } else {
                match version_match_state(observed[5], &range) {
                    Some(true) => {}
                    Some(false) => mismatch = true,
                    None => unknown = true,
                }
            }
        }
        if !mismatch && !unknown {
            return Some(true);
        }
        if mismatch {
            negative = true;
        } else if unknown {
            incomplete_match = true;
        }
    }
    if !inventory_only && required[2] == "a" {
        let mut products = fp
            .technologies
            .iter()
            .filter_map(|t| t.version.as_ref().map(|v| (t.name.as_str(), v.as_str())))
            .collect::<Vec<_>>();
        if let (Some(p), Some(v)) = (&fp.product, &fp.version) {
            products.push((p, v));
        }
        for (name, version) in products {
            if !product_matches(required[3], required[4], name) {
                continue;
            }
            // Hints cannot establish editions, architectures or nonstandard target software.
            if [6, 7, 8, 9, 11, 12].iter().any(|i| required[*i] != "*") {
                continue;
            }
            let platform = if required[10] == "*" {
                Some(true)
            } else {
                TargetPlatform::from_cpe(required[10])
                    .and_then(|p| TargetPlatform::observed(fp).map(|observed| p == observed))
            };
            match platform {
                Some(false) => {
                    negative = true;
                    continue;
                }
                None => {
                    incomplete_match = true;
                    continue;
                }
                _ => {}
            }
            if !bounded {
                return Some(true);
            }
            match version_match_state(version, &range) {
                Some(true) => return Some(true),
                Some(false) => negative = true,
                None => incomplete_match = true,
            }
        }
    }
    if negative && !incomplete_match {
        Some(false)
    } else {
        None
    }
}
pub fn evaluate(root: &Value, fp: &Fingerprint) -> Option<bool> {
    evaluate_with(root, fp, false)
}

pub fn evaluate_inventory(root: &Value, fp: &Fingerprint) -> Option<bool> {
    evaluate_with(root, fp, true)
}

pub fn missing_criteria(root: &Value, fp: &Fingerprint) -> Vec<String> {
    fn collect(root: &Value, fp: &Fingerprint, rows: &mut std::collections::BTreeSet<String>) {
        for item in root["cpeMatch"].as_array().into_iter().flatten() {
            if rows.len() == 8 {
                return;
            }
            if criterion(item, fp, true).is_none()
                && let Some(cpe) = item["criteria"].as_str()
            {
                rows.insert(cpe.to_owned());
            }
        }
        for key in ["nodes", "children"] {
            for child in root[key].as_array().into_iter().flatten() {
                collect(child, fp, rows);
            }
        }
    }
    let mut rows = std::collections::BTreeSet::new();
    collect(root, fp, &mut rows);
    rows.into_iter().collect()
}

fn evaluate_with(root: &Value, fp: &Fingerprint, inventory_only: bool) -> Option<bool> {
    fn walk(v: &Value, fp: &Fingerprint, inventory_only: bool, depth: usize) -> Option<bool> {
        if depth > 8 {
            return None;
        }
        let mut values = Vec::new();
        for key in ["nodes", "children"] {
            if let Some(nodes) = v.get(key).and_then(Value::as_array) {
                values.extend(nodes.iter().map(|n| walk(n, fp, inventory_only, depth + 1)));
            }
        }
        if let Some(rows) = v.get("cpeMatch").and_then(Value::as_array) {
            values.extend(rows.iter().map(|r| criterion(r, fp, inventory_only)));
        }
        if values.is_empty() {
            return None;
        }
        let result = if v.get("operator").and_then(Value::as_str) == Some("AND") {
            if values.contains(&Some(false)) {
                Some(false)
            } else if values.iter().all(|v| *v == Some(true)) {
                Some(true)
            } else {
                None
            }
        } else if values.contains(&Some(true)) {
            Some(true)
        } else if values.iter().all(|v| *v == Some(false)) {
            Some(false)
        } else {
            None
        };
        if v.get("negate").and_then(Value::as_bool) == Some(true) {
            result.map(|b| !b)
        } else {
            result
        }
    }
    walk(root, fp, inventory_only, 0)
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn and_requires_companion_and_exact_architecture() {
        let root = json!({"operator":"AND","nodes":[{"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:acme:widget:1:*:*:*:*:*:*:*"}]},{"operator":"OR","cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:o:acme:os:2:*:*:*:*:*:x64:*"}]}]});
        validate(&root).unwrap();
        let mut fp = Fingerprint {
            inventory_cpes: vec!["cpe:2.3:a:acme:widget:1:*:*:*:*:*:*:*".into()],
            ..Default::default()
        };
        assert_eq!(evaluate(&root, &fp), None);
        fp.inventory_cpes
            .push("cpe:2.3:o:acme:os:2:*:*:*:*:*:x64:*".into());
        assert_eq!(evaluate(&root, &fp), Some(true));
        fp.inventory_cpes[1] = "cpe:2.3:o:acme:os:2:*:*:*:*:*:arm64:*".into();
        assert_eq!(evaluate(&root, &fp), Some(false));
    }
    #[test]
    fn negated_absence_is_unknown() {
        let root = json!({"operator":"OR","negate":true,"cpeMatch":[{"criteria":"cpe:2.3:a:a:b:1:*:*:*:*:*:*:*","vulnerable":false}]});
        assert_eq!(evaluate(&root, &Fingerprint::default()), None);
    }
    #[test]
    fn uncomparable_version_stays_unknown_even_under_negation() {
        let root = json!({"operator":"OR","negate":true,"cpeMatch":[{"criteria":"cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*","versionEndExcluding":"2.0","vulnerable":false}]});
        let mut fp = Fingerprint {
            product: Some("widget".into()),
            version: Some("unknown-1".into()),
            ..Default::default()
        };
        assert_eq!(evaluate(&root, &fp), None);
        fp.version = Some("1.0".into());
        assert_eq!(evaluate(&root, &fp), Some(false));
        fp.version = Some("3.0".into());
        assert_eq!(evaluate(&root, &fp), Some(true));
        let inventory = Fingerprint {
            inventory_cpes: vec!["cpe:2.3:a:acme:widget:unknown-1:*:*:*:*:*:*:*".into()],
            ..Default::default()
        };
        assert!(crate::inventory::valid_cpe(&inventory.inventory_cpes[0]));
        assert_eq!(evaluate(&root, &inventory), None);
    }
}

#[cfg(test)]
mod review_tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn incomplete_matching_inventory_prevents_negated_false_positive() {
        let criterion = json!({"operator":"OR","negate":true,"cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:a:acme:widget:2:*:*:*:*:*:x64:*"}]});
        let fp = Fingerprint {
            inventory_cpes: vec![
                "cpe:2.3:a:acme:widget:1:*:*:*:*:*:x64:*".into(),
                "cpe:2.3:a:acme:widget:2:*:*:*:*:*:*:*".into(),
            ],
            ..Default::default()
        };
        assert_eq!(
            evaluate(&criterion, &fp),
            None,
            "An incomplete matching instance cannot establish absence"
        );
    }
}
