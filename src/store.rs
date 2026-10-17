// SPDX-License-Identifier: AGPL-3.0-only
use crate::model::*;
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub struct Store {
    pub workspace: Workspace,
    /// Absolute path to workspace.json (parent is the data directory).
    pub path: PathBuf,
    /// Task ids currently executing discovery/analysis in this workspace.
    pub active_tasks: BTreeSet<String>,
    /// Set when the workspace is being deleted so scheduler/ops workers exit.
    pub shutting_down: AtomicBool,
    pub nuclei: crate::nuclei::Runtime,
    pub nvd_mirror: crate::nvd_mirror::Mirror,
    _lock: File,
}

fn lock_workspace(directory: &Path) -> Result<File, String> {
    let path = directory.join(".cumo.lock");
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&path)
        .map_err(|e| format!("Open workspace lock: {e}"))?;
    file.try_lock().map_err(|e| {
        format!("Lock workspace: {e}. Close the other instance or choose a different --data-dir")
    })?;
    file.set_len(0)
        .map_err(|e| format!("Reset workspace lock metadata: {e}"))?;
    writeln!(file, "{}", std::process::id()).map_err(|e| format!("Write workspace lock: {e}"))?;
    Ok(file)
}

impl Store {
    /// Opens a standalone workspace directory (used by tests and single-store helpers).
    #[allow(dead_code)]
    pub fn open(directory: &Path) -> Result<Self, String> {
        Self::open_with(directory, None, None)
    }

    /// Open a workspace directory. Shared NVD/Nuclei come from the data-dir root when provided.
    pub fn open_with(
        directory: &Path,
        nvd_mirror: Option<crate::nvd_mirror::Mirror>,
        nuclei: Option<crate::nuclei::Runtime>,
    ) -> Result<Self, String> {
        fs::create_dir_all(directory).map_err(|e| format!("Create workspace: {e}"))?;
        let lock = lock_workspace(directory)?;
        crate::backup::recover_interrupted(directory)?;
        let path = directory.join("workspace.json");
        let mut workspace: Workspace = if path.exists() {
            let bytes = fs::read(&path).map_err(|e| format!("Read workspace: {e}"))?;
            let mut document: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| {
                format!("Invalid workspace; preserve the file before recovery: {e}")
            })?;
            crate::auth::migrate_legacy_audit_profiles(&mut document);
            serde_json::from_value(document)
                .map_err(|e| format!("Invalid workspace; preserve the file before recovery: {e}"))?
        } else {
            Workspace {
                version: 1,
                ..Workspace::default()
            }
        };
        if workspace.version != 1 {
            return Err("Unsupported workspace format version".into());
        }
        migrate_scan_rate_preset(&mut workspace.settings);
        if validate_persisted_settings(&workspace.settings).is_err() {
            return Err(
                "Workspace has invalid scanner settings; preserve the file before recovery".into(),
            );
        }
        if let Err(error) =
            crate::auth::validate_stored_dictionaries(&workspace.dictionary_overrides)
        {
            return Err(format!(
                "Workspace has an invalid credential dictionary; preserve the file before recovery: {error}"
            ));
        }
        crate::rules::validate(&workspace.custom_rules).map_err(|e| {
            format!("Invalid workspace rule library; preserve the file before recovery: {e}")
        })?;
        crate::vuln_intel::validate(&workspace.vulnerability_intel).map_err(|e| {
            format!("Invalid vulnerability intelligence; preserve the file before recovery: {e}")
        })?;
        crate::vuln_intel::validate_kev_ids(&workspace.kev_ids)?;
        for task in &mut workspace.tasks {
            crate::nuclei::validate_report(&task.nuclei_report)?;
            if let Some(config) = &task.nuclei {
                crate::nuclei::validate(config)?;
            }
            if task.nuclei_report.status == "running" {
                task.nuclei_report.status = "interrupted".into();
            }
            crate::advanced::validate(&task.advanced)?;
            crate::rules::validate(&task.custom_rule_snapshot).map_err(|e| {
                format!("Invalid task rule snapshot; preserve the file before recovery: {e}")
            })?;
            if ["running", "paused", "queued"].contains(&task.status.as_str()) {
                task.status = "interrupted".into();
            }
        }
        workspace
            .task_logs
            .retain(|id, _| workspace.tasks.iter().any(|t| &t.id == id));
        for (id, log) in &mut workspace.task_logs {
            if log.events.len() > crate::task_log::LIMIT {
                log.events
                    .drain(..log.events.len() - crate::task_log::LIMIT);
            }
            log.total = log.total.max(log.events.len() as u64);
            if log.events.iter().any(|event| event.message.len() > 8192) {
                return Err(format!("Invalid task log: {id}"));
            }
        }
        for task in &workspace.tasks {
            workspace
                .task_logs
                .entry(task.id.clone())
                .or_insert_with(|| {
                    let mut log = crate::task_log::Log::default();
                    for event in workspace
                        .events
                        .iter()
                        .rev()
                        .filter(|e| crate::task_log::belongs(&e.message, &task.id))
                    {
                        log.push(event.clone());
                    }
                    log
                });
        }
        crate::operations::validate(&workspace.operations)?;
        crate::assurance::validate(&workspace.assurance)?;
        crate::operations::bootstrap(&mut workspace);
        Ok(Self {
            workspace,
            path,
            active_tasks: BTreeSet::new(),
            shutting_down: AtomicBool::new(false),
            nuclei: nuclei.unwrap_or_default(),
            nvd_mirror: nvd_mirror.unwrap_or_else(|| crate::nvd_mirror::Mirror::new(directory)),
            _lock: lock,
        })
    }

    pub fn request_shutdown(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    pub fn has_active_scan(&self) -> bool {
        !self.active_tasks.is_empty()
            || self
                .workspace
                .tasks
                .iter()
                .any(|task| ["queued", "running", "paused"].contains(&task.status.as_str()))
    }

    pub fn directory(&self) -> &Path {
        self.path.parent().expect("workspace directory")
    }
    pub fn save(&self) -> Result<(), String> {
        if self.is_shutting_down() {
            return Err("Workspace is shutting down".into());
        }
        let bytes = serde_json::to_vec_pretty(&self.workspace)
            .map_err(|e| format!("Serialize workspace: {e}"))?;
        let temporary = self.path.with_extension("json.tmp");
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
        file.write_all(&bytes)
            .and_then(|_| file.sync_all())
            .map_err(|e| format!("Write workspace: {e}"))?;
        fs::rename(&temporary, &self.path)
            .map_err(|e| format!("Commit workspace snapshot: {e}"))?;
        if let Some(parent) = self.path.parent() {
            File::open(parent)
                .and_then(|f| f.sync_all())
                .map_err(|e| format!("Sync workspace directory: {e}"))?;
        }
        Ok(())
    }
    pub fn event(&mut self, message: String) {
        let event = Event {
            timestamp: now(),
            message: message.clone(),
        };
        for task in &self.workspace.tasks {
            if crate::task_log::belongs(&message, &task.id) {
                self.workspace
                    .task_logs
                    .entry(task.id.clone())
                    .or_default()
                    .push(event.clone());
            }
        }
        self.workspace.events.insert(
            0,
            Event {
                timestamp: now(),
                message,
            },
        );
        self.workspace.events.truncate(300);
    }
    pub fn task_progress(&mut self, id: &str) {
        let timestamp = now();
        if self
            .workspace
            .task_logs
            .get(id)
            .and_then(|log| log.events.back())
            .is_some_and(|event| timestamp.saturating_sub(event.timestamp) < 5)
        {
            return;
        }
        if let Some(task) = self.workspace.tasks.iter().find(|t| t.id == id) {
            let message = format!(
                "Task {id}: {} · {}/{} probes · {} assets · {} findings",
                task.phase.split(" · ").next().unwrap_or(&task.phase),
                task.checked,
                task.total,
                task.assets.len(),
                task.findings.len()
            );
            self.event(message);
        }
    }
    pub fn screenshot_dir(&self) -> Result<PathBuf, String> {
        let directory = self
            .path
            .parent()
            .ok_or("Workspace has no parent directory")?
            .join("screenshots");
        fs::create_dir_all(&directory).map_err(|e| format!("Create screenshot directory: {e}"))?;
        fs::canonicalize(directory).map_err(|e| format!("Resolve screenshot directory: {e}"))
    }
    pub fn remove_unreferenced_screenshots(&self, names: &[String]) {
        for name in names {
            if !crate::web::safe_filename(name) {
                continue;
            }
            if self
                .workspace
                .tasks
                .iter()
                .flat_map(|t| &t.assets)
                .flat_map(|a| &a.services)
                .flat_map(|s| &s.web_pages)
                .any(|page| page.screenshot.as_deref() == Some(name))
            {
                continue;
            }
            if let Some(parent) = self.path.parent()
                && let Err(error) = fs::remove_file(parent.join("screenshots").join(name))
                && error.kind() != std::io::ErrorKind::NotFound
            {
                eprintln!("Remove unused screenshot: {error}");
            }
        }
    }
    pub fn read_screenshot(&self, name: &str) -> Result<Vec<u8>, String> {
        if !crate::web::safe_filename(name)
            || !self
                .workspace
                .tasks
                .iter()
                .flat_map(|t| &t.assets)
                .flat_map(|a| &a.services)
                .flat_map(|s| &s.web_pages)
                .any(|p| p.screenshot.as_deref() == Some(name))
        {
            return Err("Screenshot is not referenced by this workspace".into());
        }
        let path = self
            .path
            .parent()
            .ok_or("Workspace has no parent directory")?
            .join("screenshots")
            .join(name);
        let metadata = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if !metadata.is_file() || metadata.len() > 5 * 1024 * 1024 {
            return Err("Invalid screenshot file".into());
        }
        let bytes = fs::read(path).map_err(|e| e.to_string())?;
        if !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
            return Err("Invalid PNG screenshot".into());
        }
        Ok(bytes)
    }
    pub fn change<T>(
        &mut self,
        operation: impl FnOnce(&mut Self) -> Result<T, String>,
    ) -> Result<T, String> {
        let snapshot = self.workspace.clone();
        match operation(self).and_then(|value| self.save().map(|_| value)) {
            Ok(value) => Ok(value),
            Err(error) => {
                self.workspace = snapshot;
                Err(error)
            }
        }
    }
}
