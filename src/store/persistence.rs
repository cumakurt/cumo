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
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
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
