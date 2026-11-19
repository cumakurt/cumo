// SPDX-License-Identifier: AGPL-3.0-only
//! Read-only assessment coverage. Task completion never substitutes for engine evidence.
use crate::{model::Task, scan_runtime::web_progress::families};
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    NotRequested,
    Pending,
    Running,
    Paused,
    Complete,
    Partial,
    Unassessed,
    Historical,
}
impl State {
    pub fn label(self) -> &'static str {
        match self {
            Self::NotRequested => "Not requested",
            Self::Pending => "Pending",
            Self::Running => "Running",
            Self::Paused => "Paused",
            Self::Complete => "Selected assessment completed",
            Self::Partial => "Partial coverage",
            Self::Unassessed => "Coverage unassessed",
            Self::Historical => "Historical coverage",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Summary {
    pub state: State,
    pub reports: usize,
    pub responses: usize,
    pub partial_reports: usize,
    pub unassessed_reports: usize,
    pub failed_reports: usize,
    pub cancelled_reports: usize,
    pub partial_families: usize,
    pub unassessed_families: usize,
}

pub fn summarize(task: &Task) -> Summary {
    let mut summary = Summary {
        state: State::Unassessed,
        reports: 0,
        responses: 0,
        partial_reports: 0,
        unassessed_reports: 0,
        failed_reports: 0,
        cancelled_reports: 0,
        partial_families: 0,
        unassessed_families: 0,
    };
    for report in task
        .assets
        .iter()
        .flat_map(|asset| &asset.services)
        .flat_map(|service| &service.fingerprint.web_scans)
    {
        summary.reports += 1;
        // Historical retained pages are not evidence of a successful current attempt.
        if report.status != "unassessed" {
            summary.responses = summary.responses.saturating_add(report.pages.len());
        }
        match report.status.as_str() {
            "complete" => {}
            "limited" => summary.partial_reports += 1,
            "failed" => summary.failed_reports += 1,
            "cancelled" => summary.cancelled_reports += 1,
            _ => summary.unassessed_reports += 1,
        }
        for family in families(report, &task.advanced.web_scanner, None, true) {
            match family.state {
                "partial" => summary.partial_families += 1,
                "not_assessed" => summary.unassessed_families += 1,
                _ => {}
            }
        }
    }
    let requested = task.web_scan || task.advanced.web_scanner.enabled || summary.reports > 0;
    summary.state = if !requested {
        State::NotRequested
    } else if task.status == "queued" {
        State::Pending
    } else if task.status == "running" {
        State::Running
    } else if task.status == "paused" {
        State::Paused
    } else if summary.reports == 0 || summary.responses == 0 {
        State::Unassessed
    } else if task.status == "imported" {
        State::Historical
    } else if task.status != "completed"
        || task.error.is_some()
        || summary.partial_reports
            + summary.unassessed_reports
            + summary.failed_reports
            + summary.cancelled_reports
            + summary.partial_families
            + summary.unassessed_families
            > 0
    {
        State::Partial
    } else {
        State::Complete
    };
    summary
}

#[cfg(test)]
mod tests {
    use super::*;
    fn task(status: &str, report_statuses: &[&str]) -> Task {
        let sample: serde_json::Value =
            serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
        let mut task: Task = serde_json::from_value(sample["tasks"][0].clone()).unwrap();
        task.web_scan = true;
        task.status = status.into();
        task.error = None;
        task.advanced = Default::default();
        task.advanced.web_scanner.enabled = true;
        task.assets.truncate(1);
        task.assets[0].services.truncate(1);
        task.assets[0].services[0].fingerprint.web_scans = report_statuses.iter().map(|status| {
            serde_json::from_value(serde_json::json!({
                "version":1,"assessed_at":1,"origin":"http://fixture.test:80","root":"/",
                "status":status,"requests":1,"bytes":0,"blocked":0,
                "pages":[{"path":"/","kind":"page","status":200,"media_type":"text/html","depth":0,"bytes":0,"body_complete":true,"body_hash":null,"checks":[]}],
                "surfaces":[],"limitations":[],"coverage":{},"api":{}
            })).unwrap()
        }).collect();
        task
    }
    #[test]
    fn task_completion_requires_complete_engine_and_family_evidence() {
        assert_eq!(
            summarize(&task("completed", &["complete"])).state,
            State::Complete
        );
        for status in ["limited", "failed", "cancelled"] {
            assert_eq!(
                summarize(&task("completed", &[status])).state,
                State::Partial
            );
        }
        assert_eq!(summarize(&task("completed", &[])).state, State::Unassessed);
        assert_eq!(
            summarize(&task("completed", &["unassessed"])).state,
            State::Unassessed
        );
        assert_eq!(
            summarize(&task("completed", &["complete", "limited"])).state,
            State::Partial
        );
        let mut selected = task("completed", &["complete"]);
        selected.advanced.web_scanner.redirect_checks = true;
        let summary = summarize(&selected);
        assert_eq!(summary.state, State::Partial);
        assert_eq!(summary.unassessed_families, 1);
    }
    #[test]
    fn lifecycle_historical_and_disabled_states_do_not_claim_current_completion() {
        for (status, expected) in [
            ("queued", State::Pending),
            ("running", State::Running),
            ("paused", State::Paused),
            ("imported", State::Historical),
            ("stopped", State::Partial),
            ("interrupted", State::Partial),
        ] {
            assert_eq!(summarize(&task(status, &["complete"])).state, expected);
        }
        let mut disabled = task("completed", &[]);
        disabled.web_scan = false;
        disabled.advanced.web_scanner.enabled = false;
        assert_eq!(summarize(&disabled).state, State::NotRequested);
        let mut empty = task("completed", &["complete"]);
        empty.assets[0].services[0].fingerprint.web_scans[0]
            .pages
            .clear();
        assert_eq!(summarize(&empty).state, State::Unassessed);
    }
    #[test]
    fn summary_is_derived_without_mutating_findings_or_persisted_reports() {
        let task = task("completed", &["complete", "unassessed"]);
        let before = serde_json::to_value(&task).unwrap();
        let summary = summarize(&task);
        assert_eq!(summary.reports, 2);
        assert_eq!(summary.responses, 1);
        assert_eq!(summary.state, State::Partial);
        assert_eq!(serde_json::to_value(task).unwrap(), before);
    }
}
