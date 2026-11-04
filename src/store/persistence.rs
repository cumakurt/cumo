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

#[derive(Default)]
pub(super) struct Writer {
    next: AtomicU64,
    progress_pending: AtomicBool,
    committed: Mutex<(u64, bool)>,
}
impl Writer {
    pub(super) fn reserve_progress(&self) -> bool {
        self.progress_pending
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    pub(super) fn stop(&self) {
        // Wait for an in-progress rename before workspace deletion can proceed.
        let mut state = self
            .committed
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        state.1 = true;
    }
    pub(super) fn revision(&self) -> u64 {
        self.next.fetch_add(1, Ordering::Relaxed) + 1
    }
    pub(super) fn write(
        &self,
        path: &Path,
        workspace: &Workspace,
        revision: u64,
    ) -> Result<(), String> {
        let mut committed = self
            .committed
            .lock()
            .map_err(|_| "Snapshot writer lock poisoned")?;
        if committed.1 || revision <= committed.0 {
            return Ok(());
        }
        // Also reject stale snapshots after a failed newer transaction. Its caller
        // owns error recovery; a delayed worker must not silently undo that state.
        committed.0 = revision;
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
        if let Some(parent) = path.parent() {
            File::open(parent)
                .and_then(|file| file.sync_all())
                .map_err(|e| format!("Sync workspace directory: {e}"))?;
        }
        Ok(())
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
            .write(&self.path, &self.workspace, self.revision)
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
