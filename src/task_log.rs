// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded per-task operational history, separate from lightweight state polling.
use crate::model::{Event, Task};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::VecDeque;
pub const LIMIT: usize = 1000;
/// Maximum bytes retained from one log message.
///
/// The load path rejects a workspace whose logs exceed this bound, so the write
/// path must enforce the same bound. Otherwise a single long error string (an OS
/// error, a path, a target) is committed to disk and every later open fails.
pub const MAX_MESSAGE_BYTES: usize = 8192;

/// Truncate a message to [`MAX_MESSAGE_BYTES`] on a character boundary.
pub fn bounded_message(message: &str) -> String {
    if message.len() <= MAX_MESSAGE_BYTES {
        return message.to_owned();
    }
    let mut end = MAX_MESSAGE_BYTES - '…'.len_utf8();
    while end > 0 && !message.is_char_boundary(end) {
        end -= 1;
    }
    let mut bounded = message[..end].to_owned();
    bounded.push('…');
    bounded
}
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
        let event = Event {
            message: bounded_message(&event.message),
            ..event
        };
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

    #[test]
    fn an_oversized_message_is_truncated_instead_of_making_the_workspace_unopenable() {
        // The workspace loader rejects a log event over MAX_MESSAGE_BYTES, so the
        // writer must never store one: a single long error string used to be saved
        // to disk and every later `Store::open` failed.
        let mut log = Log::default();
        log.push(Event {
            timestamp: 1,
            message: "x".repeat(MAX_MESSAGE_BYTES * 3),
        });
        let stored = &log.events[0].message;
        assert!(
            stored.len() <= MAX_MESSAGE_BYTES,
            "stored message must respect the loader bound, got {} bytes",
            stored.len()
        );
        assert!(stored.ends_with('…'));

        // Multi-byte input must not be split mid-character.
        let mut unicode = Log::default();
        unicode.push(Event {
            timestamp: 1,
            message: "ğ".repeat(MAX_MESSAGE_BYTES),
        });
        assert!(
            unicode.events[0]
                .message
                .chars()
                .all(|c| c == 'ğ' || c == '…')
        );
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
    fn oversized_task_events_remain_within_the_persisted_loader_limit() {
        let directory = std::env::temp_dir().join(crate::operations::id("task-log-bounds"));
        let mut store = Store::open(&directory).unwrap();
        let sample: Value =
            serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
        let task: Task = serde_json::from_value(sample["tasks"][0].clone()).unwrap();
        let id = task.id.clone();
        store.workspace.tasks.push(task);
        for value in [
            "x".repeat(MAX_MESSAGE_BYTES * 2),
            "ğ".repeat(MAX_MESSAGE_BYTES),
        ] {
            store.event(format!("Task {id}: {value}"));
        }
        store.save().unwrap();
        drop(store);

        let store = Store::open(&directory)
            .expect("a bounded event must not make a saved workspace unopenable");
        let log = &store.workspace.task_logs[&id];
        assert_eq!(log.events.len(), 2);
        assert!(log.events.iter().all(|event| {
            event.message.len() <= MAX_MESSAGE_BYTES && event.message.ends_with('…')
        }));
        assert!(
            store
                .workspace
                .events
                .iter()
                .all(|event| event.message.len() <= MAX_MESSAGE_BYTES)
        );
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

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
