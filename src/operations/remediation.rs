// SPDX-License-Identifier: AGPL-3.0-only
//! Work grouped by an operator-documented shared change. A rule ID or generic
//! recommendation does not establish that two cases need the same fix.
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const MAX_CHANGE_BYTES: usize = 200;

pub(super) fn valid_change(change: &str) -> bool {
    change.len() <= MAX_CHANGE_BYTES
        && change.trim() == change
        && !change.chars().any(char::is_control)
}

pub(super) fn parse_change(value: Option<&Value>) -> Result<Option<&str>, String> {
    value
        .map(|value| {
            let change = value
                .as_str()
                .ok_or("Shared change must be a text label")?
                .trim();
            if !valid_change(change) {
                return Err(
                    "Shared change must contain at most 200 bytes and no control characters",
                );
            }
            Ok(change)
        })
        .transpose()
        .map_err(String::from)
}

#[derive(Serialize)]
pub(super) struct Group<'a> {
    change: &'a str,
    case_keys: Vec<&'a str>,
    asset_count: usize,
    priority: u64,
    overdue_count: usize,
    earliest_deadline: Option<u64>,
}

pub(super) fn groups(cases: &[Value], time: u64) -> Vec<Group<'_>> {
    let mut by_change = BTreeMap::<&str, Vec<&Value>>::new();
    for case in cases {
        if case["priority"]["active"].as_bool() == Some(true)
            && let Some(change) = case["remediation_change"]
                .as_str()
                .filter(|s| !s.is_empty())
        {
            by_change.entry(change).or_default().push(case);
        }
    }

    let mut groups = Vec::with_capacity(by_change.len());
    for (change, mut members) in by_change {
        let score = |case: &Value| case["priority"]["score"].as_u64().unwrap_or(0);
        let deadline = |case: &Value| {
            case["sla"]["deadline"]
                .as_u64()
                .filter(|due| *due > 0)
                .or_else(|| case["due_at"].as_u64().filter(|due| *due > 0))
        };
        members.sort_by(|a, b| {
            score(b)
                .cmp(&score(a))
                .then_with(|| {
                    deadline(a)
                        .unwrap_or(u64::MAX)
                        .cmp(&deadline(b).unwrap_or(u64::MAX))
                })
                .then_with(|| a["key"].as_str().cmp(&b["key"].as_str()))
        });
        let assets = members
            .iter()
            .filter_map(|case| {
                case["priority"]["operator_context"]["id"]
                    .as_str()
                    .map(|id| ("profile", id))
                    .or_else(|| case["host"].as_str().map(|host| ("host", host)))
            })
            .collect::<BTreeSet<_>>();
        groups.push(Group {
            change,
            case_keys: members
                .iter()
                .filter_map(|case| case["key"].as_str())
                .collect(),
            asset_count: assets.len(),
            priority: score(members[0]),
            overdue_count: members
                .iter()
                .filter(|case| deadline(case).is_some_and(|due| due <= time))
                .count(),
            earliest_deadline: members.iter().filter_map(|case| deadline(case)).min(),
        });
    }
    groups.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| b.overdue_count.cmp(&a.overdue_count))
            .then_with(|| b.asset_count.cmp(&a.asset_count))
            .then_with(|| {
                a.earliest_deadline
                    .unwrap_or(u64::MAX)
                    .cmp(&b.earliest_deadline.unwrap_or(u64::MAX))
            })
            .then_with(|| a.change.cmp(b.change))
    });
    groups
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn groups_active_cases_with_reviewed_change_and_counts_stable_assets_once() {
        let cases = [
            json!({"key":"old","host":"192.0.2.2","remediation_change":"PATCH-7","priority":{"active":true,"score":30,"operator_context":{"id":"server"}},"sla":{"deadline":100,"overdue":true}}),
            json!({"key":"new","host":"192.0.2.3","remediation_change":"PATCH-7","priority":{"active":true,"score":80,"operator_context":{"id":"server"}},"sla":{"deadline":140}}),
            json!({"key":"other","host":"192.0.2.4","remediation_change":"PATCH-7","priority":{"active":true,"score":50}}),
            json!({"key":"closed","remediation_change":"PATCH-7","priority":{"active":false,"score":100}}),
            json!({"key":"unlabelled","priority":{"active":true,"score":100}}),
            json!({"key":"second","remediation_change":"PATCH-2","priority":{"active":true,"score":60},"due_at":105,"sla":{"deadline":0}}),
        ];
        let groups = groups(&cases, 110);
        assert_eq!(groups.len(), 2);
        assert_eq!(
            json!(groups[0]),
            json!({"change":"PATCH-7","case_keys":["new","other","old"],"asset_count":2,"priority":80,"overdue_count":1,"earliest_deadline":100})
        );
        assert_eq!(groups[1].change, "PATCH-2");
        assert_eq!(groups[1].earliest_deadline, Some(105));
        assert_eq!(groups[1].overdue_count, 1);
    }

    #[test]
    fn validates_label_and_distinguishes_clear_from_omission() {
        assert_eq!(parse_change(None).unwrap(), None);
        assert_eq!(parse_change(Some(&json!("  "))).unwrap(), Some(""));
        assert_eq!(
            parse_change(Some(&json!(" PATCH-2 "))).unwrap(),
            Some("PATCH-2")
        );
        assert!(parse_change(Some(&json!("FIX\nME"))).is_err());
        assert!(parse_change(Some(&json!("ü".repeat(101)))).is_err());
        assert!(parse_change(Some(&json!(false))).is_err());
    }
}
