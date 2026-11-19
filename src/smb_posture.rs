// SPDX-License-Identifier: AGPL-3.0-only
//! A report of previously recorded SMB negotiation observations.
use crate::{model::Task, protocol_checks::ResultRow, scanner::SharedStore, targets::NetworkScope};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const MAX_ENDPOINTS: usize = 250;
const CHECKS: [&str; 4] = [
    "native-smb1-negotiate",
    "native-smb1-protocol-matrix",
    "native-smb2-capabilities",
    "native-smb2-security-mode",
];

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Request {
    scope: String,
    task_id: Option<String>,
}

#[derive(Serialize)]
struct Observation<'a> {
    host: &'a str,
    port: u16,
    task_id: &'a str,
    task_name: &'a str,
    task_status: &'a str,
    observed_at: u64,
    checks: BTreeMap<&'a str, &'a ResultRow>,
}

#[derive(Serialize)]
struct Report<'a> {
    scope: &'a str,
    task_id: Option<&'a str>,
    observations: Vec<Observation<'a>>,
    limited: bool,
}

fn report<'a>(tasks: &'a [Task], request: &'a Request) -> Result<Report<'a>, String> {
    let scope = (!request.scope.trim().is_empty())
        .then(|| NetworkScope::new(&request.scope))
        .transpose()?;
    let mut tasks: Vec<_> = tasks
        .iter()
        .filter(|task| request.task_id.as_ref().is_none_or(|id| task.id == *id))
        .collect();
    if request.task_id.is_some() && tasks.is_empty() {
        return Err("Source scan task not found".into());
    }
    let timestamp = |task: &Task| task.finished_at.unwrap_or(task.created_at);
    tasks.sort_unstable_by(|left, right| {
        timestamp(right)
            .cmp(&timestamp(left))
            .then_with(|| left.id.cmp(&right.id))
    });
    let mut report = Report {
        scope: &request.scope,
        task_id: request.task_id.as_deref(),
        observations: Vec::new(),
        limited: false,
    };
    let mut seen = BTreeSet::new();
    'tasks: for task in tasks {
        for asset in &task.assets {
            if scope
                .as_ref()
                .is_some_and(|scope| !scope.contains(&asset.host))
            {
                continue;
            }
            for service in &asset.services {
                let checks: BTreeMap<_, _> = service
                    .fingerprint
                    .protocol_checks
                    .iter()
                    .filter(|row| CHECKS.contains(&row.id.as_str()))
                    .map(|row| (row.id.as_str(), row))
                    .collect();
                if checks.is_empty() || !seen.insert((asset.host.as_str(), service.port)) {
                    continue;
                }
                if report.observations.len() == MAX_ENDPOINTS {
                    report.limited = true;
                    break 'tasks;
                }
                report.observations.push(Observation {
                    host: &asset.host,
                    port: service.port,
                    task_id: &task.id,
                    task_name: &task.name,
                    task_status: &task.status,
                    observed_at: timestamp(task),
                    checks,
                });
            }
        }
    }
    Ok(report)
}

pub(crate) fn review(store: &SharedStore, body: &[u8]) -> Result<Value, String> {
    if body.len() > 4096 {
        return Err("SMB posture scope exceeds 4 KiB".into());
    }
    let request: Request = serde_json::from_slice(body).map_err(|_| "Invalid SMB posture scope")?;
    if request.scope.len() > 2048 || request.task_id.as_ref().is_some_and(|id| id.len() > 128) {
        return Err("SMB posture scope or task identifier exceeds its length limit".into());
    }
    let db = store.lock().map_err(|_| "Workspace lock failed")?;
    serde_json::to_value(report(&db.workspace.tasks, &request)?).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_latest_recorded_check_without_inference_from_port() {
        let source: Value =
            serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
        let mut old: Task = serde_json::from_value(source["tasks"][0].clone()).unwrap();
        old.finished_at = Some(3);
        let service = &mut old.assets[0].services[0];
        service.port = 445;
        service.fingerprint.protocol_checks = vec![
            ResultRow {
                id: "native-smb2-security-mode".into(),
                status: "observed".into(),
                ..Default::default()
            },
            ResultRow {
                id: "unsupported-fixture-check".into(),
                ..Default::default()
            },
        ];
        let mut current = old.clone();
        current.id = "current".into();
        current.finished_at = Some(10);
        current.assets[0].services[0].fingerprint.protocol_checks[0].status = "not_assessed".into();
        current.assets[1].services[0].port = 445;
        let tasks = [old, current];
        let scoped = Request {
            scope: "192.0.2.0/24".into(),
            task_id: None,
        };
        let report = report(&tasks, &scoped).unwrap();
        assert_eq!(report.observations.len(), 1);
        let row = &report.observations[0];
        assert_eq!(row.task_id, "current");
        assert_eq!(
            row.checks["native-smb2-security-mode"].status,
            "not_assessed"
        );
        assert_eq!(row.checks.len(), 1);
    }
}
