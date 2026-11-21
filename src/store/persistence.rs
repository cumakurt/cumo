// SPDX-License-Identifier: AGPL-3.0-only
//! Ordered snapshots: progress I/O runs without holding the workspace mutex.
use crate::model::Workspace;
use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum WriterMode {
    #[default]
    Accepting,
    /// Persistence is temporarily paused for a reversible metadata operation such
    /// as workspace deletion preflight. Callers must resume or stop explicitly.
    Paused,
    /// Persistence is permanently stopped for this workspace instance.
    Stopped,
}

#[derive(Default)]
struct WriterState {
    committed: u64,
    mode: WriterMode,
}

/// Outcome of a snapshot write. Only pre-commit failures are reported as errors;
/// a directory sync failure happens after the rename and therefore cannot be
/// rolled back in memory.
pub(super) enum WriteOutcome {
    Durable,
    CommittedButUncertain(String),
    Skipped,
}

#[derive(Default)]
pub(super) struct Writer {
    next: AtomicU64,
    progress_pending: AtomicBool,
    /// Monotonic count of committed snapshot writes in this process. Workspace
    /// polling uses it to avoid resynchronizing an unchanged document.
    generation: AtomicU64,
    state: Mutex<WriterState>,
}
impl Writer {
    pub(super) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }
    pub(super) fn reserve_progress(&self) -> bool {
        self.progress_pending
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Permanently stop writer activity, waiting for an in-progress rename.
    pub(super) fn stop(&self) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.mode = WriterMode::Stopped;
    }

    /// Suspend writes for a reversible operation without revoking runtime state.
    pub(super) fn pause(&self) -> Result<(), String> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| "Snapshot writer lock poisoned")?;
        if state.mode == WriterMode::Stopped {
            return Err("Workspace snapshot writer is stopped".into());
        }
        state.mode = WriterMode::Paused;
        Ok(())
    }

    pub(super) fn resume(&self) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state.mode == WriterMode::Paused {
            state.mode = WriterMode::Accepting;
        }
    }

    pub(super) fn revision(&self) -> u64 {
        self.next.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Foreground snapshot write. Fails explicitly when persistence is paused or
    /// stopped so a successful mutation cannot be silently discarded.
    pub(super) fn write(
        &self,
        path: &Path,
        workspace: &Workspace,
        revision: u64,
    ) -> Result<WriteOutcome, String> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| "Snapshot writer lock poisoned")?;
        if state.mode != WriterMode::Accepting {
            return Err("Workspace persistence is temporarily unavailable".into());
        }
        self.write_locked(&mut state, path, workspace, revision)
    }

    /// Progress snapshot write. A paused or stopped writer intentionally discards
    /// the update because a terminal snapshot already owns the durable state.
    pub(super) fn write_progress(
        &self,
        path: &Path,
        workspace: &Workspace,
        revision: u64,
    ) -> Result<WriteOutcome, String> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| "Snapshot writer lock poisoned")?;
        if state.mode != WriterMode::Accepting {
            return Ok(WriteOutcome::Skipped);
        }
        self.write_locked(&mut state, path, workspace, revision)
    }

    fn write_locked(
        &self,
        state: &mut WriterState,
        path: &Path,
        workspace: &Workspace,
        revision: u64,
    ) -> Result<WriteOutcome, String> {
        if revision <= state.committed {
            return Ok(WriteOutcome::Skipped);
        }
        // Also reject stale snapshots after a failed newer transaction. Its caller
        // owns error recovery; a delayed worker must not silently undo that state.
        state.committed = revision;
        let temporary = path.with_extension("json.tmp");
        // A killed writer can leave a partial file here. Unlink it before opening
        // the reserved name so the new write cannot modify a preexisting link target.
        super::remove_file_if_exists(&temporary)
            .map_err(|e| format!("Reset workspace snapshot: {e}"))?;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&temporary)
            .map_err(|e| format!("Open workspace snapshot: {e}"))?;
        {
            let mut writer = std::io::BufWriter::with_capacity(262144, &mut file);
            serde_json::to_writer(&mut writer, workspace)
                .map_err(|e| format!("Serialize workspace: {e}"))?;
            writer
                .flush()
                .map_err(|e| format!("Write workspace: {e}"))?;
        }
        file.sync_all()
            .map_err(|e| format!("Sync workspace: {e}"))?;
        drop(file);
        fs::rename(&temporary, path).map_err(|e| format!("Commit workspace snapshot: {e}"))?;
        self.generation.fetch_add(1, Ordering::AcqRel);
        // The rename is the commit point. A failing parent-directory sync leaves the
        // new snapshot visible but its durability unconfirmed, so it must not be
        // reported as a transaction failure that the caller could roll back.
        if let Some(parent) = path.parent()
            && let Err(error) = File::open(parent).and_then(|file| file.sync_all())
        {
            return Ok(WriteOutcome::CommittedButUncertain(format!(
                "Sync workspace directory: {error}"
            )));
        }
        Ok(WriteOutcome::Durable)
    }
}

pub(crate) struct ProgressSnapshot {
    pub(super) writer: Arc<Writer>,
    pub(super) path: PathBuf,
    pub(super) workspace: Workspace,
    pub(super) revision: u64,
}
impl Drop for ProgressSnapshot {
    fn drop(&mut self) {
        self.writer.progress_pending.store(false, Ordering::Release);
    }
}
impl ProgressSnapshot {
    pub(crate) fn commit(self) -> Result<(), String> {
        self.writer
            .write_progress(&self.path, &self.workspace, self.revision)
            .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_temporary_hard_link_does_not_truncate_its_target() {
        let directory = std::env::temp_dir().join(crate::operations::id("snapshot-temp-link"));
        fs::create_dir(&directory).unwrap();
        let path = directory.join("workspace.json");
        let other = directory.join("original.json");
        fs::write(&other, b"original").unwrap();
        fs::hard_link(&other, path.with_extension("json.tmp")).unwrap();

        let writer = Writer::default();
        writer
            .write(&path, &Workspace::default(), writer.revision())
            .unwrap();

        assert_eq!(fs::read(&other).unwrap(), b"original");
        assert!(path.is_file());
        assert!(!path.with_extension("json.tmp").exists());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn delayed_progress_cannot_overwrite_newer_snapshot() {
        let directory = std::env::temp_dir().join(crate::operations::id("snapshot-order"));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("workspace.json");
        let writer = Writer::default();
        let old = writer.revision();
        let new = writer.revision();
        let mut workspace = Workspace {
            version: 2,
            ..Default::default()
        };
        writer.write(&path, &workspace, new).unwrap();
        workspace.version = 1;
        writer.write(&path, &workspace, old).unwrap();
        let stored: Workspace = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(stored.version, 2);
        assert!(!path.with_extension("json.tmp").exists());
        fs::remove_dir_all(directory).unwrap();
    }
}

#[cfg(test)]
mod progress_tests {
    use super::*;
    use crate::store::Store;
    #[test]
    fn progress_snapshot_releases_workspace_lock_and_coalesces_updates() {
        let directory = std::env::temp_dir().join(crate::operations::id("progress-lock"));
        let store = Arc::new(Mutex::new(Store::open(&directory).unwrap()));
        let snapshot = store.lock().unwrap().prepare_progress().unwrap().unwrap();
        assert!(store.lock().unwrap().prepare_progress().unwrap().is_none());
        store.lock().unwrap().last_progress_snapshot =
            Some(std::time::Instant::now() - std::time::Duration::from_secs(31));
        assert!(
            store.lock().unwrap().prepare_progress().unwrap().is_none(),
            "Only one progress copy may be outstanding even after the interval"
        );
        let guard = store.lock().unwrap();
        let (sent, received) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || sent.send(snapshot.commit()).unwrap());
        // Persistence must finish even while another caller owns the Store mutex.
        let result = received.recv_timeout(std::time::Duration::from_secs(10));
        drop(guard);
        worker.join().unwrap();
        result.unwrap().unwrap();
        assert!(directory.join("workspace.json").exists());
        assert!(
            store.lock().unwrap().prepare_progress().unwrap().is_some(),
            "Committing releases the outstanding-copy reservation"
        );
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn shutdown_discards_pending_progress_without_recreating_workspace() {
        let directory = std::env::temp_dir().join(crate::operations::id("progress-shutdown"));
        let mut store = Store::open(&directory).unwrap();
        let snapshot = store.prepare_progress().unwrap().unwrap();
        store.request_shutdown();
        snapshot.commit().unwrap();
        assert!(!directory.join("workspace.json").exists());
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn revision_advances_on_committed_snapshots() {
        let directory = std::env::temp_dir().join(crate::operations::id("progress-revision"));
        let mut store = Store::open(&directory).unwrap();
        let before = store.revision();
        store.save().unwrap();
        let after_save = store.revision();
        assert!(
            after_save > before,
            "a durable save must advance the revision"
        );
        store.pause_persistence().unwrap();
        store.workspace.version = 99;
        assert!(store.save().is_err());
        assert_eq!(
            store.revision(),
            after_save,
            "a rejected save must not advance the revision"
        );
        store.resume_persistence();
        store.save().unwrap();
        assert!(store.revision() > after_save);
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn paused_writer_rejects_foreground_saves_until_resumed() {
        let directory = std::env::temp_dir().join(crate::operations::id("progress-pause"));
        let mut store = Store::open(&directory).unwrap();
        store.pause_persistence().unwrap();
        store.workspace.events.push(crate::model::Event {
            timestamp: 1,
            message: "While paused".into(),
        });
        assert!(
            store.save().is_err(),
            "a foreground save against a paused writer must fail explicitly"
        );
        store.resume_persistence();
        store.save().unwrap();
        let workspace: Workspace =
            serde_json::from_slice(&fs::read(directory.join("workspace.json")).unwrap()).unwrap();
        assert!(
            workspace
                .events
                .iter()
                .any(|event| event.message == "While paused")
        );
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn final_save_wins_over_delayed_progress() {
        let directory = std::env::temp_dir().join(crate::operations::id("progress-final"));
        let mut store = Store::open(&directory).unwrap();
        let snapshot = store.prepare_progress().unwrap().unwrap();
        store.workspace.events.push(crate::model::Event {
            timestamp: 1,
            message: "Final state".into(),
        });
        store.save().unwrap();
        snapshot.commit().unwrap();
        let workspace: Workspace =
            serde_json::from_slice(&fs::read(directory.join("workspace.json")).unwrap()).unwrap();
        assert!(
            workspace
                .events
                .iter()
                .any(|event| event.message == "Final state")
        );
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }
}

#[cfg(test)]
mod legacy_evidence_tests {
    use super::*;
    use crate::store::Store;
    use crate::web_scanner::browser::{
        MAX_POSTMESSAGE, MAX_POSTMESSAGE_PER_STATE, MAX_STORAGE, PostMessage, Report,
    };

    fn row() -> PostMessage {
        PostMessage {
            state: 1,
            context: "page".into(),
            outcome: "unassessed".into(),
            confidence: "unassessed".into(),
            origin_shape: "unobserved".into(),
            data_shape: "unobserved".into(),
            origin_checked: false,
            evidence_hash: "a".repeat(64),
        }
    }

    #[test]
    fn bounding_client_observations_drops_the_excess_and_discloses_it() {
        let mut report = Report {
            status: "complete".into(),
            postmessage: (0..MAX_POSTMESSAGE + 8).map(|_| row()).collect(),
            storage: Vec::new(),
            ..Default::default()
        };
        let summary = Report::bound_client_observations(&mut report)
            .expect("an oversized array must be reported");
        assert_eq!(report.postmessage.len(), MAX_POSTMESSAGE);
        assert!(
            summary.contains("postMessage"),
            "summary must name what was dropped: {summary}"
        );
        assert!(
            report
                .limitations
                .iter()
                .any(|line| line.contains("incomplete")),
            "the report must say its client-side evidence is incomplete: {:?}",
            report.limitations
        );
        assert_eq!(
            report.status, "limited",
            "a run that lost evidence cannot stay 'complete'"
        );
        // Nothing to do on a compliant report.
        assert!(Report::bound_client_observations(&mut report).is_none());
    }

    #[test]
    fn storage_rows_are_bounded_the_same_way() {
        let mut report = Report {
            status: "complete".into(),
            storage: (0..MAX_STORAGE + 5)
                .map(|_| crate::web_scanner::browser::Storage {
                    state: 1,
                    area: "local_storage".into(),
                    outcome: "unassessed".into(),
                    confidence: "unassessed".into(),
                    key_names: Vec::new(),
                    omitted_keys: 0,
                    evidence_hash: "a".repeat(64),
                })
                .collect(),
            ..Default::default()
        };
        assert!(Report::bound_client_observations(&mut report).is_some());
        assert_eq!(report.storage.len(), MAX_STORAGE);
        assert_eq!(report.status, "limited");
    }

    /// The operator-visible defect: one oversized legacy evidence array aborted the
    /// whole process with "Invalid browser client-observation envelope", leaving no
    /// GUI and no recovery path. That specific failure must be gone; a genuinely
    /// corrupt row may still fail its own integrity check, which is correct.
    #[test]
    fn oversized_client_observations_no_longer_abort_startup_with_the_envelope_error() {
        let directory = std::env::temp_dir().join(crate::operations::id("legacy-client-obs"));
        fs::create_dir_all(&directory).unwrap();
        let sample: serde_json::Value =
            serde_json::from_str(include_str!("../../examples/sample-tasks.json")).unwrap();
        let mut document = serde_json::json!({
            "version": 1,
            "tasks": [sample["tasks"][0].clone()],
        });
        let task = &mut document["tasks"][0];
        task["assets"].as_array_mut().unwrap().truncate(1);
        let asset = &mut task["assets"][0];
        asset["services"].as_array_mut().unwrap().truncate(1);
        let service = &mut asset["services"][0];
        let rows: Vec<serde_json::Value> = (0..MAX_POSTMESSAGE + 8)
            .map(|_| serde_json::to_value(row()).unwrap())
            .collect();
        service["fingerprint"]["web_scans"] = serde_json::json!([{
            "version": 1, "assessed_at": 1, "origin": "http://fixture.test:80", "root": "/",
            "status": "complete", "requests": 0, "bytes": 0, "blocked": 0,
            "pages": [], "surfaces": [], "limitations": [], "coverage": {}, "api": {},
            "browser": {
                "version": 1, "status": "complete", "isolation": "unix-ipc-only",
                "requests": 0, "bytes": 0, "peak_memory_mib": 1, "cpu_ms": 1,
                "interactions": 0, "omitted_events": 0, "states": [], "events": [],
                "limitations": [], "postmessage": rows,
            },
        }]);
        fs::write(
            directory.join("workspace.json"),
            serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();

        // The operator-visible guarantee: this workspace opens. Fabricated rows fail
        // their own integrity check, so the correct outcome is quarantine (set the
        // report aside, keep the workspace) rather than a refusal to start.
        let store = Store::open(&directory)
            .expect("startup must not fail with the client-observation envelope error");
        let scans = &store.workspace.tasks[0].assets[0].services[0]
            .fingerprint
            .web_scans;
        assert!(
            scans.len() <= 1,
            "at most the bounded report may be retained, found {}",
            scans.len()
        );
        if let Some(browser) = scans.first().and_then(|scan| scan.browser.as_ref()) {
            assert!(browser.postmessage.len() <= MAX_POSTMESSAGE);
        } else {
            assert!(
                store
                    .workspace
                    .quarantine
                    .iter()
                    .any(|entry| entry.kind == "web_scan_report"),
                "a rejected report must be recorded in the quarantine list"
            );
            assert!(
                store
                    .workspace
                    .events
                    .iter()
                    .any(|event| event.message.contains("set aside")),
                "the repair must be visible in the activity log"
            );
        }
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    /// The realistic operator case: rows are individually valid, there are simply
    /// more of them than this build retains. Startup must succeed and bound them.
    #[test]
    fn valid_but_excessive_client_observations_open_and_are_bounded() {
        let directory = std::env::temp_dir().join(crate::operations::id("legacy-valid-obs"));
        fs::create_dir_all(&directory).unwrap();
        let sample: serde_json::Value =
            serde_json::from_str(include_str!("../../examples/sample-tasks.json")).unwrap();
        let mut document = serde_json::json!({
            "version": 1,
            "tasks": [sample["tasks"][0].clone()],
        });
        let task = &mut document["tasks"][0];
        task["assets"].as_array_mut().unwrap().truncate(1);
        let asset = &mut task["assets"][0];
        asset["services"].as_array_mut().unwrap().truncate(1);
        let service = &mut asset["services"][0];

        // Eight rows per state, ten states worth of history, all individually valid.
        let mut rows = Vec::new();
        for state in 1..=5usize {
            for _ in 0..MAX_POSTMESSAGE_PER_STATE {
                rows.push(
                    serde_json::to_value(PostMessage::observe(
                        state,
                        "page",
                        "same-origin",
                        "string",
                        false,
                    ))
                    .unwrap(),
                );
            }
        }
        let states: Vec<serde_json::Value> = (1..=5usize)
            .map(|sequence| {
                serde_json::json!({
                    "sequence": sequence,
                    "id": format!("{sequence:064x}"),
                    "source": "navigation",
                    "path": "/",
                    "query_names": [],
                    "client_route": null,
                    "dom_hash": null,
                    "dom_complete": false,
                    "outcome": "not_assessed",
                })
            })
            .collect();
        service["fingerprint"]["web_scans"] = serde_json::json!([{
            "version": 1, "assessed_at": 1, "origin": "http://127.0.0.1:8080", "root": "/",
            "status": "complete", "requests": 0, "bytes": 0, "blocked": 0,
            "pages": [], "surfaces": [], "limitations": [], "coverage": {}, "api": {},
            "browser": {
                "version": 1, "status": "complete", "isolation": "unix-ipc-only",
                "requests": 0, "bytes": 0, "peak_memory_mib": 1, "cpu_ms": 1,
                "interactions": 0, "omitted_events": 0,
                "states": states, "events": [], "limitations": [],
                "postmessage": rows,
            },
        }]);
        fs::write(
            directory.join("workspace.json"),
            serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();

        let store =
            Store::open(&directory).expect("valid-but-excessive rows must not block startup");
        let report = store.workspace.tasks[0].assets[0].services[0]
            .fingerprint
            .web_scans[0]
            .browser
            .as_ref()
            .expect("browser report retained");
        assert!(
            report.postmessage.len() <= MAX_POSTMESSAGE,
            "not bounded: {}",
            report.postmessage.len()
        );
        assert_eq!(report.status, "limited", "coverage must not claim complete");
        assert!(
            report
                .limitations
                .iter()
                .any(|line| line.contains("incomplete")),
            "{:?}",
            report.limitations
        );
        assert!(
            store
                .workspace
                .events
                .iter()
                .any(|event| event.message.contains("postMessage")),
            "the repair must appear in the activity log"
        );
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    /// Exact operator regression: a persisted report whose page rows no longer
    /// satisfy the native-web page gate ("Invalid native web page evidence") must
    /// not abort startup. The report is quarantined and the workspace opens.
    #[test]
    fn invalid_native_web_page_evidence_is_quarantined_not_fatal() {
        let directory = std::env::temp_dir().join(crate::operations::id("legacy-page-evidence"));
        fs::create_dir_all(&directory).unwrap();
        let sample: serde_json::Value =
            serde_json::from_str(include_str!("../../examples/sample-tasks.json")).unwrap();
        let mut document = serde_json::json!({
            "version": 1,
            "tasks": [sample["tasks"][0].clone()],
        });
        let task = &mut document["tasks"][0];
        task["assets"].as_array_mut().unwrap().truncate(1);
        let asset = &mut task["assets"][0];
        asset["services"].as_array_mut().unwrap().truncate(1);
        let service = &mut asset["services"][0];
        // A page row with an impossible status: the native web page gate rejects it.
        service["fingerprint"]["web_scans"] = serde_json::json!([{
            "version": 1, "assessed_at": 1, "origin": "http://127.0.0.1:8080", "root": "/",
            "status": "complete", "requests": 0, "bytes": 0, "blocked": 0,
            "pages": [{
                "path": "/", "kind": "page", "status": 99, "media_type": "text/html",
                "depth": 0, "bytes": 0, "body_complete": true, "body_hash": null,
                "checks": []
            }],
            "surfaces": [], "limitations": [], "coverage": {}, "api": {},
        }]);
        fs::write(
            directory.join("workspace.json"),
            serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();

        let store = Store::open(&directory)
            .expect("startup must not fail with the native web page evidence error");
        let scans = &store.workspace.tasks[0].assets[0].services[0]
            .fingerprint
            .web_scans;
        assert!(
            scans.is_empty(),
            "the invalid report must be set aside, not kept"
        );
        let entry = store
            .workspace
            .quarantine
            .iter()
            .find(|entry| entry.kind == "web_scan_report")
            .expect("the rejected report must be recorded");
        assert!(
            entry.reason.contains("native web"),
            "the recorded reason must name the native-web gate that fired: {}",
            entry.reason
        );
        assert!(
            entry.payload.contains("\"status\":99"),
            "the rejected payload must be recoverable from the entry"
        );
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }
}
