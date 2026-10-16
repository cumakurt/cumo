// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded per-task operational history, separate from lightweight state polling.
use crate::model::{Event, Task};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::VecDeque;
pub const LIMIT: usize = 1000;
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Log {
    pub generation: u64,
    pub total: u64,
    pub events: VecDeque<Event>,
}
impl Log {
    pub fn push(&mut self, event: Event) {
        self.total = self.total.saturating_add(1);
        self.events.push_back(event);
        while self.events.len() > LIMIT {
            self.events.pop_front();
        }
    }
    pub fn reset(&mut self) {
        self.generation = self.generation.saturating_add(1);
        self.total = 0;
        self.events.clear();
    }
    pub fn reply(&self, task: &Task, after: u64, generation: Option<u64>) -> Value {
        let first = self.total.saturating_sub(self.events.len() as u64);
        let reset = generation != Some(self.generation) || after > self.total || after < first;
        let entries:Vec<_>=self.events.iter().enumerate().filter_map(|(i,event)|{
            let sequence=first+i as u64+1;
            (reset||sequence>after).then(||json!({"sequence":sequence,"timestamp":event.timestamp,"message":event.message}))
        }).collect();
        json!({"task":{"id":task.id,"name":task.name,"status":task.status,"phase":task.phase,"checked":task.checked,"total":task.total,"scheduled_at":task.scheduled_at,"error":task.error,"asset_count":task.assets.len(),"finding_count":task.findings.len(),"nuclei_report":task.nuclei_report},"generation":self.generation,"cursor":self.total,"reset":reset,"dropped":first,"entries":entries,"limit":LIMIT})
    }
}
pub fn belongs(message: &str, id: &str) -> bool {
    message.match_indices(id).any(|(start, _)| {
        let end = start + id.len();
        let boundary = |c: char| !c.is_alphanumeric() && c != '-' && c != '_';
        message[..start].chars().next_back().is_none_or(boundary)
            && message[end..].chars().next().is_none_or(boundary)
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn history_is_bounded_and_task_identity_does_not_match_substrings() {
        let mut log = Log::default();
        for i in 0..LIMIT + 10 {
            log.push(Event {
                timestamp: i as u64,
                message: format!("Task exact-id: phase {i}"),
            });
        }
        assert_eq!(log.events.len(), LIMIT);
        assert_eq!(log.total, (LIMIT + 10) as u64);
        assert!(belongs("Scan started: exact-id", "exact-id"));
        assert!(!belongs("Task exact-id-other: done", "exact-id"));
        assert!(!belongs("Task other-exact-id: done", "exact-id"));
        log.reset();
        assert_eq!(log.generation, 1);
        assert_eq!(log.total, 0);
        assert!(log.events.is_empty());
    }
}

#[cfg(test)]
mod api_tests {
    use super::*;
    use crate::{api::dispatch, store::Store};
    use std::{
        fs,
        sync::{Arc, Mutex},
        time::{SystemTime, UNIX_EPOCH},
    };
    #[test]
    fn logs_are_incremental_persisted_isolated_and_reset_on_rerun() {
        let directory = std::env::temp_dir().join(format!(
            "cumo-task-log-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let store = Arc::new(Mutex::new(Store::open(&directory).unwrap()));
        let created = dispatch(
            &store,
            "POST",
            "/api/tasks",
            br#"{"name":"Log fixture","targets":"192.0.2.1","ports":"80","nuclei":false}"#,
        )
        .unwrap();
        let id = created["id"].as_str().unwrap();
        let route = format!("/api/tasks/{id}/logs");
        {
            let mut db = store.lock().unwrap();
            db.event(format!("Task {id}: first stage"));
            db.event(format!("Task {id}-other: must not leak"));
            db.save().unwrap();
        }
        let first = dispatch(&store, "GET", &route, b"").unwrap();
        assert_eq!(first["entries"].as_array().unwrap().len(), 2);
        assert_eq!(first["reset"], true);
        let cursor = first["cursor"].as_u64().unwrap();
        let generation = first["generation"].as_u64().unwrap();
        let poll = format!("{route}?after={cursor}&generation={generation}");
        assert!(
            dispatch(&store, "GET", &poll, b"").unwrap()["entries"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        {
            let mut db = store.lock().unwrap();
            db.event(format!("Task {id}: next stage"));
            db.save().unwrap();
        }
        let delta = dispatch(&store, "GET", &poll, b"").unwrap();
        assert_eq!(delta["entries"].as_array().unwrap().len(), 1);
        assert_eq!(delta["reset"], false);
        assert!(dispatch(&store, "GET", &format!("{route}?after=bad"), b"").is_err());
        assert!(dispatch(&store, "GET", "/api/tasks/missing/logs", b"").is_err());
        assert!(
            dispatch(&store, "GET", "/api/state", b"")
                .unwrap()
                .get("task_logs")
                .is_none()
        );
        {
            let mut db = store.lock().unwrap();
            for _ in 0..LIMIT + 5 {
                db.event(format!("Task {id}: bounded progress"));
            }
            db.workspace.tasks[0].status = "completed".into();
            db.save().unwrap();
        }
        let bounded = dispatch(&store, "GET", &poll, b"").unwrap();
        assert_eq!(bounded["entries"].as_array().unwrap().len(), LIMIT);
        assert_eq!(bounded["reset"], true);
        assert!(bounded["dropped"].as_u64().unwrap() > 0);
        drop(store);
        let store = Arc::new(Mutex::new(Store::open(&directory).unwrap()));
        assert_eq!(
            dispatch(&store, "GET", &route, b"").unwrap()["cursor"],
            bounded["cursor"]
        );
        dispatch(&store, "POST", &format!("/api/tasks/{id}/rerun"), b"{}").unwrap();
        let rerun = dispatch(&store, "GET", &poll, b"").unwrap();
        assert_eq!(rerun["generation"], generation + 1);
        assert_eq!(rerun["reset"], true);
        assert_eq!(rerun["entries"].as_array().unwrap().len(), 1);
        dispatch(&store, "POST", &format!("/api/tasks/{id}/delete"), b"{}").unwrap();
        assert!(!store.lock().unwrap().workspace.task_logs.contains_key(id));
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }
}
